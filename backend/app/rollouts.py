"""v3.0 P6 — 단계 배포 (S5)

- 그룹(ring) 순서대로 설치: 한 단계가 끝나면 실패율을 보고 다음 단계로 (PKG-3: 기준(기본 10%)을 넘으면 자동 중단 + 알림)
- 일정: 시작 시각을 정하면 그때 첫 단계 시작
- 재시도: 실패한 PC는 RETRY_DELAY 뒤 최대 retry_max 번 다시 설치 (재시도까지 실패해야 실패로 셈)
- 꺼진 PC: stage_wait_h 시간까지 기다리고, 지나면 도달한 PC만으로 판정 (꺼진 PC의 명령은 대기열에 그대로 남음)
- 이미 같은 버전 이상 설치된 PC(감지 규칙)는 건너뜀
- 관리자·운영자 모두 만들 수 있다(프로그램 배포 권한). 스크립트는 관리자만. 운영자는 관리 범위 안 그룹만 (C7)
"""
import json
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .database import SessionLocal, get_db
from .models import Agent, AgentCommand, PackageDeployment, Policy, Rollout, SoftwarePackage
from .security import require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
RETRY_DELAY = 600
ACTIVE = ("scheduled", "running")
STATE_LABEL = {"scheduled": "예약", "running": "진행 중", "paused": "일시 중지", "halted": "자동 중단",
               "stopped": "중지", "done": "완료"}
_tick_lock = threading.Lock()


def _main():
    from . import main as m
    return m


def _pk():
    from . import packages
    return packages


def rings_of(r: Rollout) -> list[str]:
    try:
        return [str(x) for x in json.loads(r.rings_json or "[]")]
    except ValueError:
        return []


def _deps(db: Session, r: Rollout, stage: int | None = None) -> dict[str, PackageDeployment]:
    """단계(stage)별 PC 마지막 배포 (재시도 포함 최신 시도)"""
    q = db.query(PackageDeployment).filter(PackageDeployment.rollout_id == r.id)
    out: dict[str, PackageDeployment] = {}
    for d in q.order_by(PackageDeployment.id).all():
        st = _stage_of(d)
        if stage is None or st == stage:
            out[f"{st}:{d.machine_id}"] = d
    return out


def _stage_of(d: PackageDeployment) -> int:
    return d.rollout_stage if d.rollout_stage is not None else -1


def _who(r: Rollout, stage: int) -> str:
    return f"단계 배포 #{r.id} ({stage + 1}단계)"


def _start(db: Session, r: Rollout, p: SoftwarePackage, a: Agent, now: float, attempt: int = 1) -> PackageDeployment:
    dep = PackageDeployment(package_id=p.id, machine_id=a.machine_id, action="install", status="queued",
                            requested_by=_who(r, r.stage)[:64], created_at=now, updated_at=now, rollout_id=r.id,
                            rollout_stage=r.stage, attempt=attempt)
    db.add(dep)
    db.flush()
    return _pk().start_install(db, p, a, dep.requested_by, now, dep=dep)


def _stats(deps) -> dict:
    s = {"total": 0, "success": 0, "failed": 0, "pending": 0, "offline": 0}
    for d in deps:
        s["total"] += 1
        if d.status == "success":
            s["success"] += 1
        elif d.status in ("failed", "cancelled", "rejected"):
            s["failed"] += 1
        elif d.status == "queued":
            s["offline"] += 1
        else:
            s["pending"] += 1
    return s


def _start_stage(db: Session, r: Rollout, p: SoftwarePackage, now: float) -> list[str]:
    pk = _pk()
    rings = rings_of(r)
    ring = rings[r.stage]
    woke, skipped = [], 0
    for a in db.query(Agent).filter(Agent.status == "active", Agent.ring == ring).all():
        if p.kind == "script" and not pk.supports_p6(a):
            skipped += 1
            continue
        if p.kind != "script" and pk.install_state(p, a)[0] == "installed":
            skipped += 1  # 이미 같은 버전 이상 설치됨
            continue
        if pk._busy_dep(db, p.id, a.machine_id):
            skipped += 1
            continue
        dep = _start(db, r, p, a, now)
        if dep.status == "queued" and _main().is_online(a):
            woke.append(a.machine_id)
    r.stage_started_at, r.updated_at = now, now
    r.msg = f"{r.stage + 1}단계 '{ring}' 시작" + (f" (설치됨·진행 중·구버전 {skipped}대 건너뜀)" if skipped else "")
    _main().log_event(db, "console", f"단계 배포 #{r.id} [{p.name} {p.version}] {r.msg}")
    return woke


def _advance(db: Session, r: Rollout, p: SoftwarePackage, now: float) -> list[str]:
    m = _main()
    r.stage += 1
    if r.stage >= len(rings_of(r)):
        r.state, r.updated_at = "done", now
        r.msg = "모든 단계 완료"
        m.notify_console(db, "info", "deploy", f"단계 배포 완료: {p.name} {p.version}",
                         f"단계 배포 #{r.id} — {' → '.join(rings_of(r))} 모든 그룹에 배포를 마쳤습니다.")
        m.log_event(db, "console", f"단계 배포 #{r.id} 완료 [{p.name} {p.version}]")
        return []
    return _start_stage(db, r, p, now)


def _evaluate(db: Session, r: Rollout, p: SoftwarePackage, now: float) -> list[str]:
    """진행 중인 단계: 재시도 → 끝났는지 → 실패율 판정"""
    pk = _pk()
    woke = []
    latest = list(_deps(db, r, r.stage).values())
    for d in latest:  # 재시도
        if d.status == "failed" and (d.attempt or 1) <= (r.retry_max or 0) and (d.updated_at or 0) <= now - RETRY_DELAY:
            a = d.agent
            if a and a.status == "active" and pk._file_ok(p) and not pk._busy_dep(db, p.id, a.machine_id):
                nd = _start(db, r, p, a, now, attempt=(d.attempt or 1) + 1)
                if nd.status == "queued" and _main().is_online(a):
                    woke.append(a.machine_id)
    latest = list(_deps(db, r, r.stage).values())
    st = _stats(latest)
    retry_left = any(d.status == "failed" and (d.attempt or 1) <= (r.retry_max or 0) for d in latest)
    timed_out = (now - (r.stage_started_at or now)) > (r.stage_wait_h or 24) * 3600
    if st["pending"] or retry_left or (st["offline"] and not timed_out):
        return woke
    reached = st["success"] + st["failed"]
    rate = (st["failed"] * 100.0 / reached) if reached else 0.0
    ring = rings_of(r)[r.stage]
    summary = f"'{ring}' 성공 {st['success']} · 실패 {st['failed']}" + (f" · 미도달 {st['offline']}" if st["offline"] else "")
    if reached and rate > (r.fail_pct if r.fail_pct is not None else 10):
        m = _main()
        r.state, r.updated_at = "halted", now
        r.msg = f"{r.stage + 1}단계 실패율 {rate:.0f}% (기준 {r.fail_pct}%) — {summary}. 다음 그룹으로 진행하지 않음"
        m.notify_console(db, "warn", "deploy", f"단계 배포 자동 중단: {p.name} {p.version}",
                         f"단계 배포 #{r.id} {r.msg}. [프로그램 관리 › 단계 배포]에서 원인을 확인한 뒤 계속하거나 중지하세요.")
        m.log_event(db, "console", f"단계 배포 #{r.id} 자동 중단 [{p.name} {p.version}] {r.msg}")
        return woke
    _main().log_event(db, "console", f"단계 배포 #{r.id} {r.stage + 1}단계 통과 ({summary}, 실패율 {rate:.0f}%)")
    return woke + _advance(db, r, p, now)


def tick(db: Session, now: float | None = None, only: int | None = None) -> list[str]:
    now = now or time.time()
    woke = []
    q = db.query(Rollout).filter(Rollout.state.in_(ACTIVE))
    if only:
        q = q.filter(Rollout.id == only)
    for r in q.all():
        p = db.query(SoftwarePackage).filter(SoftwarePackage.id == r.package_id).first()
        if not p:
            r.state, r.msg = "stopped", "프로그램이 삭제됨"
            continue
        if r.state == "scheduled":
            if (r.start_at or 0) > now:
                continue
            r.state, r.stage = "running", 0
            woke += _start_stage(db, r, p, now)
        else:
            woke += _evaluate(db, r, p, now)
    return woke


def tick_safe(only: int | None = None) -> None:
    """요청 밖(주기 작업·진행 보고 직후)에서 실행. 같은 단계를 두 번 넘기지 않도록 잠금"""
    try:
        with _tick_lock, SessionLocal() as db:
            woke = tick(db, only=only)
            db.commit()
        for mid in dict.fromkeys(woke):
            _main().notify_agent_realtime(mid, "command")
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------------ API
class RolloutReq(BaseModel):
    package_id: int
    rings: list[str] = Field(min_length=1, max_length=10)
    start_at: float | None = None
    fail_pct: int = Field(10, ge=0, le=100)
    retry_max: int = Field(1, ge=0, le=3)
    stage_wait_h: int = Field(24, ge=1, le=168)
    note: str = Field("", max_length=200)


def _ser(db: Session, r: Rollout) -> dict:
    p = db.query(SoftwarePackage).filter(SoftwarePackage.id == r.package_id).first()
    deps = _deps(db, r)
    stages = []
    for i, ring in enumerate(rings_of(r)):
        st = _stats([d for k, d in deps.items() if k.startswith(f"{i}:")])
        st.update(ring=ring, index=i, retries=sum(1 for k, d in deps.items() if k.startswith(f"{i}:") and (d.attempt or 1) > 1))
        reached = st["success"] + st["failed"]
        st["fail_rate"] = round(st["failed"] * 100.0 / reached, 1) if reached else None
        st["phase"] = "done" if i < r.stage or r.state == "done" else ("current" if i == r.stage and r.state != "scheduled" else "next")
        stages.append(st)
    return {"id": r.id, "package_id": r.package_id, "package_name": p.name if p else "(삭제됨)",
            "package_version": p.version if p else "", "kind": p.kind if p else "", "rings": rings_of(r),
            "stage": r.stage, "state": r.state, "state_label": STATE_LABEL.get(r.state, r.state),
            "start_at": r.start_at, "stage_started_at": r.stage_started_at, "fail_pct": r.fail_pct,
            "retry_max": r.retry_max, "stage_wait_h": r.stage_wait_h, "note": r.note, "msg": r.msg,
            "created_by": r.created_by, "created_at": r.created_at, "updated_at": r.updated_at, "stages": stages}


@router.get("/api/rollouts", dependencies=ADMIN_DEPS)
def list_rollouts(package_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(Rollout)
    if package_id:
        q = q.filter(Rollout.package_id == package_id)
    return {"items": [_ser(db, r) for r in q.order_by(Rollout.id.desc()).limit(100).all()]}


@router.post("/api/rollouts", dependencies=ADMIN_DEPS)
def create_rollout(req: RolloutReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    p = db.query(SoftwarePackage).filter(SoftwarePackage.id == req.package_id).first()
    if not p:
        raise HTTPException(404, "프로그램을 찾을 수 없습니다.")
    if p.kind == "driver":
        raise HTTPException(400, "드라이버는 [드라이버 관리]에서 배포합니다.")
    if p.kind == "script":
        m._need_admin(actor, "스크립트 배포")
    if not _pk()._file_ok(p):
        raise HTTPException(410, "서버에 설치 파일이 없습니다.")
    rings = list(dict.fromkeys(x.strip() for x in req.rings if x.strip()))
    known = {x.ring for x in db.query(Policy).all()} | {a.ring for a in db.query(Agent).all()}
    bad = [x for x in rings if x not in known]
    if bad:
        raise HTTPException(400, f"없는 그룹입니다: {', '.join(bad)}")
    from . import auth_ext
    auth_ext.require_rings(actor, rings)
    if db.query(Rollout).filter(Rollout.package_id == p.id, Rollout.state.in_(ACTIVE + ("paused", "halted"))).first():
        raise HTTPException(409, "이 프로그램은 진행 중인 단계 배포가 있습니다. 먼저 끝내거나 중지하세요.")
    now = time.time()
    r = Rollout(package_id=p.id, rings_json=json.dumps(rings, ensure_ascii=False), stage=0,
                state="scheduled", start_at=req.start_at if req.start_at and req.start_at > now else now,
                fail_pct=req.fail_pct, retry_max=req.retry_max, stage_wait_h=req.stage_wait_h,
                note=req.note.strip()[:200], created_by=actor["username"], created_at=now, updated_at=now)
    db.add(r)
    db.flush()
    when = "즉시" if r.start_at <= now else time.strftime("%m/%d %H:%M", time.localtime(r.start_at))
    m.log_event(db, "console", f"단계 배포 #{r.id} 등록 [{p.name} {p.version}] {' → '.join(rings)} · 시작 {when} · "
                               f"실패율 기준 {r.fail_pct}% · 재시도 {r.retry_max}회 (by {actor['username']})")
    with _tick_lock:
        woke = tick(db, now, only=r.id)
        db.commit()
    for mid in dict.fromkeys(woke):
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "id": r.id, "rollout": _ser(db, r)}


class ActionReq(BaseModel):
    action: str  # pause | resume | stop | continue


@router.post("/api/rollouts/{rid}/action", dependencies=ADMIN_DEPS)
def rollout_action(rid: int, req: ActionReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    r = db.query(Rollout).filter(Rollout.id == rid).first()
    if not r:
        raise HTTPException(404, "단계 배포를 찾을 수 없습니다.")
    from . import auth_ext
    auth_ext.require_rings(actor, rings_of(r))
    p = db.query(SoftwarePackage).filter(SoftwarePackage.id == r.package_id).first()
    if p and p.kind == "script":
        m._need_admin(actor, "스크립트 배포")
    now = time.time()
    woke = []
    with _tick_lock:
        if req.action == "pause" and r.state in ACTIVE:
            r.state = "paused"
            r.msg = f"{actor['username']} 님이 일시 중지 (진행 중인 설치는 계속, 다음 단계로 넘어가지 않음)"
        elif req.action == "resume" and r.state == "paused":
            r.state = "running" if r.stage_started_at else "scheduled"
            r.msg = f"{actor['username']} 님이 다시 시작"
            woke = tick(db, now, only=r.id)
        elif req.action == "continue" and r.state == "halted" and p:
            r.state = "running"
            r.msg = f"{actor['username']} 님이 확인 후 다음 단계 진행"
            woke = _advance(db, r, p, now)
        elif req.action == "stop" and r.state not in ("done", "stopped"):
            n = 0
            for d in _deps(db, r).values():  # 아직 PC에 전달되지 않은 설치는 취소
                if d.status in ("queued", "waiting"):
                    if d.command_id:
                        db.query(AgentCommand).filter(AgentCommand.id == d.command_id).delete()
                    d.status, d.command_id, d.updated_at, d.message = "cancelled", None, now, "단계 배포 중지로 취소"
                    n += 1
            r.state = "stopped"
            r.msg = f"{actor['username']} 님이 중지 (전달 전 설치 {n}건 취소)"
        else:
            raise HTTPException(409, f"지금 상태({STATE_LABEL.get(r.state, r.state)})에서는 할 수 없는 작업입니다.")
        r.updated_at = now
        m.log_event(db, "console", f"단계 배포 #{r.id} {r.msg}")
        db.commit()
    for mid in dict.fromkeys(woke):
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "rollout": _ser(db, r)}
