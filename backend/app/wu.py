"""v3.0 P1 — Windows 업데이트 수집·설치 (UpdateID 규칙 · 설치 작업 · 업데이트별 결과 · 유지보수 시간대)

- 에이전트 1.4.0 이상: 서명된 제어 묶음으로 UpdateID 규칙(urules)과 유지보수 시간대(mwin)를 받고,
  'wu_install' 명령으로 설치 작업을 받아 진행률·업데이트별 결과를 체크인 때 보고한다.
- 에이전트 1.3.x 이하: 기존 install_all / install_kb 명령으로 대체 전달한다 (결과는 일괄 보고).
"""
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from .database import get_db
from .models import (Agent, AgentCommand, AgentUpdateState, KbRule, MaintWindow, Policy, UpdateRule, WuJob,
                     WuUpdate)
from .security import require_admin_role, require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
ADMIN_ONLY_DEPS = [Depends(require_admin_role), Depends(require_ready)]

JOB_MIN_AGENT = (1, 4, 0)
FINAL_STATES = ("done", "partial", "failed", "cancelled")
AGENT_STATES = ("window", "downloading", "installing", "reboot") + FINAL_STATES
UID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
JOB_KEEP_DAYS = 90
STALE_JOB_DAYS = 14        # 이 기간 동안 진행 보고가 없는 미완료 작업은 새 작업을 막지 않도록 실패 처리
FORCE_CANCEL_SEC = 600     # 취소 요청 후 이 시간 동안 PC 응답이 없으면 다시 누를 때 서버에서 강제 종료
FORCED_PREFIX = "강제 종료"

JOB_STATE_LABEL = {
    "queued": "전달 대기", "sent": "전달됨", "window": "시간대 대기", "downloading": "다운로드 중",
    "installing": "설치 중", "reboot": "재부팅 대기", "done": "완료", "partial": "일부 실패",
    "failed": "실패", "cancelled": "취소됨",
}
RC_TEXT = {0: "시작 안 됨", 1: "진행 중", 2: "성공", 3: "성공(일부 오류)", 4: "실패", 5: "중단"}
# 자주 보는 Windows Update 오류 (HResult → 원인 안내)
HR_TEXT = {
    "0x80240022": "모든 업데이트 실패",
    "0x80240034": "다운로드 실패",
    "0x8024200D": "다운로드 파일 불완전 (다시 받아야 함)",
    "0x80240017": "이 PC에 해당하지 않는 업데이트",
    "0x80240016": "다른 설치 작업이 진행 중",
    "0x8024001E": "Windows Update 서비스 종료로 중단",
    "0x8024402C": "업데이트 서버 연결 실패 (프록시·DNS 확인)",
    "0x80244022": "업데이트 서버 응답 없음 (HTTP 503)",
    "0x80072EE2": "네트워크 시간 초과",
    "0x80072EFD": "업데이트 서버에 연결할 수 없음",
    "0x80070070": "디스크 공간 부족",
    "0x80070005": "권한 거부",
    "0x80070643": "설치 프로그램 오류",
    "0x80073712": "구성 요소 저장소 손상 (DISM 복구 필요)",
    "0x800F081F": "원본 파일을 찾을 수 없음",
    "0x800F0922": "시스템 예약 파티션 공간 부족 또는 네트워크 문제",
    "COM": "Windows Update 호출 오류",
}


def _main():
    from . import main as m  # 순환 import 방지

    return m


def ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        try:
            out.append(int(re.sub(r"\D.*$", "", p) or 0))
        except ValueError:
            out.append(0)
    return tuple(out + [0] * (3 - len(out)))


def supports_jobs(agent: Agent) -> bool:
    return ver_tuple(agent.agent_ver) >= JOB_MIN_AGENT


def hr_text(hr: str) -> str:
    return HR_TEXT.get((hr or "").upper().replace("0X", "0x"), "")


def is_driver(item: dict) -> bool:
    return bool(item.get("drv")) or "driver" in str(item.get("cat") or "").lower()


# ==========================================================
# 체크인 처리
# ==========================================================
def ingest_scan(db: Session, agent: Agent, updates: list, now: float) -> None:
    """검색 결과(대기 업데이트) → 업데이트 메타데이터 + PC별 상태 갱신"""
    seen = {}
    for item in updates[:5000]:
        if not isinstance(item, dict):
            continue
        uid = str(item.get("id") or "").strip().lower()[:64]
        if not uid:
            continue
        seen[uid] = item
    if seen:
        known = {u.update_id: u for u in db.query(WuUpdate).filter(WuUpdate.update_id.in_(list(seen))).all()}
        for uid, item in seen.items():
            row = known.get(uid)
            if not row:
                row = WuUpdate(update_id=uid, first_seen=now)
                db.add(row)
            row.kb = str(item.get("kb") or "")[:32]
            row.title = str(item.get("title") or "")[:512]
            row.kind = "driver" if is_driver(item) else "software"
            row.category = str(item.get("cat") or "")[:256]
            row.severity = str(item.get("sev") or "")[:32]
            try:
                row.size = float(item.get("size") or 0)
            except (TypeError, ValueError):
                row.size = 0
            row.reboot = bool(item.get("rb"))
            row.last_seen = now
    states = {s.update_id: s for s in db.query(AgentUpdateState).filter(
        AgentUpdateState.machine_id == agent.machine_id).all()}
    for uid, item in seen.items():
        st = states.get(uid)
        want = "hidden" if item.get("hid") else "pending"
        if not st:
            db.add(AgentUpdateState(machine_id=agent.machine_id, update_id=uid, state=want, updated_at=now))
        elif st.state in ("pending", "hidden", "installed") or (st.state == "failed" and want == "hidden"):
            # 'installed' 로 기록됐는데 다시 대기에 나타나면 (설치 취소·제거 등) 대기로 되돌린다
            if st.state != want:
                st.state, st.updated_at = want, now
        # failed 는 그대로 유지: 아직 설치되지 않았고 마지막 실패 원인을 보여 줘야 함
    for uid, st in states.items():
        if uid not in seen and st.state in ("pending", "hidden", "failed"):
            db.delete(st)  # 대기 목록에서 사라짐 (설치 완료·대체됨)


def ingest_jobs(db: Session, agent: Agent, reports: list, now: float) -> None:
    """에이전트의 설치 작업 보고 (진행률 · 업데이트별 결과)"""
    m = _main()
    for rep in reports[:100]:
        if not isinstance(rep, dict):
            continue
        try:
            jid, rev = int(rep.get("job_id")), int(rep.get("rev") or 0)
        except (TypeError, ValueError):
            continue
        job = db.query(WuJob).filter(WuJob.id == jid, WuJob.machine_id == agent.machine_id).first()
        state = str(rep.get("state") or "")
        if not job or state not in AGENT_STATES or rev <= (job.agent_rev or 0):
            continue
        if job.state in FINAL_STATES and (job.detail or "").startswith(FORCED_PREFIX):
            continue  # 서버에서 강제 종료한 작업은 늦게 온 보고로 되살리지 않음
        was_final = job.state in FINAL_STATES
        job.agent_rev = rev
        job.state = state
        job.progress = max(0, min(int(rep.get("progress") or 0), 100))
        job.detail = str(rep.get("detail") or "")[:256]
        job.reboot_required = bool(rep.get("reboot"))
        job.updated_at = now
        results = [r for r in (rep.get("results") or []) if isinstance(r, dict)][:200]
        if results:
            job.results_json = json.dumps(results, ensure_ascii=False)
            _apply_results(db, agent, results, now)
        if state in FINAL_STATES and not was_final:
            job.finished_at = now
            label = JOB_STATE_LABEL.get(state, state)
            m.log_event(db, agent.hostname, f"업데이트 설치 작업 #{jid} {label}: {job.detail}")
            if state in ("failed", "partial"):
                fails = [r for r in results if r.get("phase") in ("download", "install") and r.get("rc") not in (2, 3)]
                lines = [f"- {r.get('kb') or (r.get('title') or '')[:50]}: {RC_TEXT.get(r.get('rc'), r.get('rc'))}"
                         f" {r.get('hr') or ''} {hr_text(r.get('hr'))}".rstrip() for r in fails[:10]]
                m.notify_console(db, "error", "command", f"업데이트 설치 {label}: {agent.hostname}",
                                 job.detail + ("\n" + "\n".join(lines) if lines else ""), agent.machine_id)
        elif state == "reboot" and not was_final:
            m.log_event(db, agent.hostname, f"업데이트 설치 작업 #{jid}: {job.detail} (재부팅 대기)")


def _apply_results(db: Session, agent: Agent, results: list, now: float) -> None:
    for r in results:
        uid = str(r.get("uid") or "").lower()[:64]
        phase = str(r.get("phase") or "")
        if not uid or phase not in ("download", "install"):
            continue
        rc = r.get("rc") if isinstance(r.get("rc"), int) else None
        st = db.query(AgentUpdateState).filter(AgentUpdateState.machine_id == agent.machine_id,
                                               AgentUpdateState.update_id == uid).first()
        if not st:
            st = AgentUpdateState(machine_id=agent.machine_id, update_id=uid)
            db.add(st)
        ok = phase == "install" and rc in (2, 3)
        st.state = "installed" if ok else "failed"
        st.result_code, st.hresult, st.phase, st.updated_at = rc, str(r.get("hr") or "")[:16], phase, now


def on_command_delivered(db: Session, cmd: AgentCommand) -> None:
    if cmd.cmd_type != "wu_install":
        return
    job = _job_of(db, cmd)
    if job and job.state == "queued":
        job.state, job.updated_at = "sent", time.time()


def on_command_expired(db: Session, cmd: AgentCommand) -> None:
    """대기 명령 만료(PC가 오래 켜지지 않음) → 작업도 실패로 끝내 다음 작업을 막지 않게 함"""
    if cmd.cmd_type != "wu_install":
        return
    job = _job_of(db, cmd)
    if job and job.state in ("queued", "sent"):
        job.state, job.detail, job.finished_at = "failed", "PC가 오래 켜지지 않아 명령이 만료됨", time.time()


def on_command_cancelled(db: Session, cmd: AgentCommand) -> None:
    if cmd.cmd_type != "wu_install":
        return
    job = _job_of(db, cmd)
    if job and job.state == "queued":
        job.state, job.detail, job.finished_at = "cancelled", "전달 전 취소", time.time()


def _job_of(db: Session, cmd: AgentCommand) -> WuJob | None:
    try:
        jid = int(json.loads(cmd.payload_json or "{}").get("job_id"))
    except (TypeError, ValueError):
        return None
    return db.query(WuJob).filter(WuJob.id == jid).first()


def rules_for(db: Session, ring: str) -> list[dict]:
    """에이전트로 보낼 UpdateID 규칙 (링 규칙이 전체(*) 규칙보다 우선)"""
    rows = db.query(UpdateRule).filter(UpdateRule.ring.in_(["*", ring])).all()
    out = {}
    for r in sorted(rows, key=lambda x: 0 if x.ring == "*" else 1):
        out[r.update_id.lower()] = r.action
    return [{"uid": k, "action": v} for k, v in sorted(out.items())]


def window_dict(w: MaintWindow | None) -> dict:
    if not w:
        return {"enabled": False, "days": [0, 1, 2, 3, 4], "start": "22:00", "end": "06:00",
                "grace_min": 60, "auto_reboot": False}
    days = [int(d) for d in (w.days or "").split(",") if d.strip().isdigit()]
    return {"enabled": bool(w.enabled), "days": days, "start": w.start or "22:00", "end": w.end or "06:00",
            "grace_min": int(w.grace_min or 0), "auto_reboot": bool(w.auto_reboot)}


def window_for(db: Session, ring: str) -> dict:
    return window_dict(db.query(MaintWindow).filter(MaintWindow.ring == ring).first())


def active_jobs_by_agent(db: Session, now: float) -> dict:
    """목록 표시용: PC별 진행 중 작업 또는 최근 3일 안에 끝난 마지막 작업"""
    rows = (db.query(WuJob).filter((~WuJob.state.in_(FINAL_STATES)) | (WuJob.updated_at > now - 3 * 86400))
            .order_by(WuJob.id.asc()).all())
    out = {}
    for j in rows:
        out[j.machine_id] = job_summary(j)
    return out


def job_summary(j: WuJob, with_results: bool = False) -> dict:
    d = {"id": j.id, "state": j.state, "state_label": JOB_STATE_LABEL.get(j.state, j.state),
         "progress": j.progress, "detail": j.detail, "mode": j.mode, "reboot_required": j.reboot_required,
         "created_by": j.created_by, "created_at": j.created_at, "updated_at": j.updated_at,
         "finished_at": j.finished_at, "count": len(json.loads(j.uids_json or "[]"))}
    if with_results:
        d["results"] = [dict(r, rc_text=RC_TEXT.get(r.get("rc"), ""), hr_text=hr_text(r.get("hr")))
                        for r in json.loads(j.results_json or "[]")]
    return d


def agent_jobs(db: Session, machine_id: str, limit: int = 10) -> list[dict]:
    rows = db.query(WuJob).filter(WuJob.machine_id == machine_id).order_by(WuJob.id.desc()).limit(limit).all()
    return [job_summary(j, with_results=True) for j in rows]


def agent_failed_updates(db: Session, machine_id: str) -> dict:
    """PC 상세의 대기 업데이트 옆에 표시할 마지막 실패 정보 {update_id: {...}}"""
    rows = db.query(AgentUpdateState).filter(AgentUpdateState.machine_id == machine_id,
                                             AgentUpdateState.state == "failed").all()
    return {r.update_id: {"rc": r.result_code, "rc_text": RC_TEXT.get(r.result_code, ""), "hr": r.hresult,
                          "hr_text": hr_text(r.hresult), "phase": r.phase, "at": r.updated_at} for r in rows}


def cleanup(db: Session, now: float) -> None:
    db.query(WuJob).filter(WuJob.state.in_(FINAL_STATES), WuJob.updated_at < now - JOB_KEEP_DAYS * 86400) \
        .delete(synchronize_session=False)
    used = db.query(AgentUpdateState.update_id).distinct()
    db.query(WuUpdate).filter(WuUpdate.last_seen < now - JOB_KEEP_DAYS * 86400, ~WuUpdate.update_id.in_(used)) \
        .delete(synchronize_session=False)


# ==========================================================
# 콘솔 API
# ==========================================================
class WuRuleRequest(BaseModel):
    update_id: str = Field(max_length=64)
    ring: str = Field(default="*", max_length=32)
    action: str  # block | allow | install | none
    note: str = Field(default="", max_length=256)


class WuJobRequest(BaseModel):
    machine_ids: list[str] = Field(max_length=1000)
    mode: str = "all"  # all | selected
    update_ids: list[str] = Field(default_factory=list, max_length=500)


class WindowRequest(BaseModel):
    enabled: bool = False
    days: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4], max_length=7)
    start: str = "22:00"
    end: str = "06:00"
    grace_min: int = Field(default=60, ge=0, le=1440)
    auto_reboot: bool = False


@router.get("/api/wu/updates", dependencies=ADMIN_DEPS)
def list_updates(kind: str = "", db: Session = Depends(get_db)):
    """사내 PC가 보고한 업데이트 (UpdateID 기준) + 대기·숨김·실패·설치 대수 + 적용 규칙"""
    active = {a.machine_id for a in db.query(Agent.machine_id).filter(Agent.status == "active").all()}
    counts: dict[str, dict] = {}
    for uid, mid, state in db.query(AgentUpdateState.update_id, AgentUpdateState.machine_id,
                                    AgentUpdateState.state).all():
        if mid in active:
            c = counts.setdefault(uid, {"pending": 0, "hidden": 0, "failed": 0, "installed": 0})
            if state in c:
                c[state] += 1
    q = db.query(WuUpdate)
    if kind in ("software", "driver"):
        q = q.filter(WuUpdate.kind == kind)
    rows = q.order_by(WuUpdate.last_seen.desc()).limit(1000).all()
    urules: dict[str, list] = {}
    for r in db.query(UpdateRule).all():
        urules.setdefault(r.update_id.lower(), []).append({"ring": r.ring, "action": r.action})
    krules: dict[str, list] = {}
    for r in db.query(KbRule).all():
        krules.setdefault(r.kb.upper(), []).append({"ring": r.ring, "action": r.action})
    out = []
    for u in rows:
        c = counts.get(u.update_id, {"pending": 0, "hidden": 0, "failed": 0, "installed": 0})
        if not any(c.values()):
            continue  # 지금 어느 PC에도 해당하지 않는 오래된 항목
        out.append({"update_id": u.update_id, "kb": u.kb, "title": u.title, "kind": u.kind,
                    "category": u.category, "severity": u.severity, "size": u.size, "reboot": u.reboot,
                    "last_seen": u.last_seen, **c,
                    "uid_rules": urules.get(u.update_id.lower(), []),
                    "kb_rules": krules.get((u.kb or "").upper(), []) if u.kb else []})
    out.sort(key=lambda x: (-(x["failed"] + x["pending"]), x["kb"] or "~", x["title"]))
    return {"updates": out}


@router.get("/api/wu/updates/{update_id}/agents", dependencies=ADMIN_DEPS)
def update_agents(update_id: str, db: Session = Depends(get_db)):
    """이 업데이트가 대기·실패·숨김·설치된 PC 목록"""
    m = _main()
    rows = (db.query(AgentUpdateState, Agent).join(Agent, Agent.machine_id == AgentUpdateState.machine_id)
            .filter(AgentUpdateState.update_id == update_id.lower(), Agent.status == "active")
            .order_by(Agent.hostname).all())
    return {"agents": [{"machine_id": a.machine_id, "hostname": a.hostname, "ring": a.ring, "online": m.is_online(a),
                        "state": s.state, "rc": s.result_code, "rc_text": RC_TEXT.get(s.result_code, ""),
                        "hr": s.hresult, "hr_text": hr_text(s.hresult), "phase": s.phase, "updated_at": s.updated_at}
                       for s, a in rows]}


@router.post("/api/wu/rules", dependencies=ADMIN_ONLY_DEPS)
def manage_uid_rule(req: WuRuleRequest, db: Session = Depends(get_db)):
    m = _main()
    uid = req.update_id.strip()
    if not UID_RE.fullmatch(uid) or req.action not in ("block", "allow", "install", "none"):
        raise HTTPException(status_code=400, detail="UpdateID 또는 동작 형식이 올바르지 않습니다.")
    if req.ring != "*" and not db.query(Policy).filter(Policy.ring == req.ring).first():
        raise HTTPException(status_code=400, detail="존재하지 않는 배포 그룹입니다.")
    existing = db.query(UpdateRule).filter(func.lower(UpdateRule.update_id) == uid.lower(),
                                           UpdateRule.ring == req.ring).first()
    meta = db.query(WuUpdate).filter(func.lower(WuUpdate.update_id) == uid.lower()).first()
    label = (meta.kb or meta.title[:60]) if meta else uid
    if req.action == "none":
        if existing:
            db.delete(existing)
    elif existing:
        existing.action, existing.note, existing.updated_at = req.action, req.note, time.time()
    else:
        db.add(UpdateRule(update_id=uid.lower(), ring=req.ring, action=req.action, note=req.note,
                          kb=meta.kb if meta else "", title=meta.title if meta else ""))
    m.log_event(db, "console", f"업데이트 규칙 {label} → {req.action} (범위: {req.ring})")
    db.commit()
    m.notify_ring_realtime(db, req.ring, "rules")
    return {"ok": True}


@router.get("/api/wu/rules", dependencies=ADMIN_DEPS)
def list_uid_rules(db: Session = Depends(get_db)):
    return {"rules": [{"update_id": r.update_id, "ring": r.ring, "action": r.action, "kb": r.kb, "title": r.title,
                       "note": r.note, "updated_at": r.updated_at}
                      for r in db.query(UpdateRule).order_by(UpdateRule.updated_at.desc()).all()]}


@router.get("/api/wu/windows", dependencies=ADMIN_DEPS)
def list_windows(db: Session = Depends(get_db)):
    rings = [p.ring for p in db.query(Policy).order_by(Policy.ring).all()]
    rows = {w.ring: w for w in db.query(MaintWindow).all()}
    return {"windows": {r: window_dict(rows.get(r)) for r in rings}}


@router.put("/api/wu/windows/{ring}", dependencies=ADMIN_ONLY_DEPS)
def save_window(ring: str, req: WindowRequest, db: Session = Depends(get_db),
                actor: dict = Depends(verify_admin)):
    m = _main()
    if not db.query(Policy).filter(Policy.ring == ring).first():
        raise HTTPException(status_code=404, detail="존재하지 않는 배포 그룹입니다.")
    days = sorted({d for d in req.days if 0 <= d <= 6})
    if req.enabled and not days:
        raise HTTPException(status_code=400, detail="요일을 하나 이상 선택하세요.")
    if not TIME_RE.fullmatch(req.start) or not TIME_RE.fullmatch(req.end) or req.start == req.end:
        raise HTTPException(status_code=400, detail="시작·종료 시각 형식(HH:MM)을 확인하세요 (같은 시각 불가).")
    w = db.query(MaintWindow).filter(MaintWindow.ring == ring).first() or MaintWindow(ring=ring)
    w.enabled, w.days, w.start, w.end = req.enabled, ",".join(str(d) for d in days), req.start, req.end
    w.grace_min, w.auto_reboot, w.updated_at = req.grace_min, req.auto_reboot, time.time()
    db.add(w)
    names = "월화수목금토일"
    desc = (f"{''.join(names[d] for d in days)} {req.start}~{req.end}, 자동 재부팅 "
            f"{'사용(유예 ' + str(req.grace_min) + '분)' if req.auto_reboot else '안 함'}") if req.enabled else "사용 안 함"
    m.log_event(db, "console", f"유지보수 시간대 [{ring}] → {desc} (by {actor['username']})")
    db.commit()
    m.notify_ring_realtime(db, ring, "policy")
    return {"ok": True, "window": window_dict(w)}


@router.post("/api/wu/jobs", dependencies=ADMIN_DEPS)
def create_jobs(req: WuJobRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    """설치 작업 생성. 1.4 이상 에이전트는 작업 단위로, 이전 버전은 기존 설치 명령으로 대체 전달"""
    m = _main()
    if req.mode not in ("all", "selected"):
        raise HTTPException(status_code=400, detail="mode 는 all 또는 selected 입니다.")
    uids = list(dict.fromkeys(u.strip().lower() for u in req.update_ids if UID_RE.fullmatch(u.strip())))
    if req.mode == "selected" and not uids:
        raise HTTPException(status_code=400, detail="설치할 업데이트를 선택하세요.")
    now = time.time()
    sent, queued, busy, legacy, notify = [], [], [], [], []
    for mid in dict.fromkeys(req.machine_ids):
        a = db.query(Agent).filter(Agent.machine_id == mid, Agent.status == "active").first()
        if not a:
            continue
        if not supports_jobs(a):
            legacy.append(a.hostname)
            _legacy_command(db, a, req.mode, uids)
        else:
            open_job = db.query(WuJob).filter(WuJob.machine_id == mid, ~WuJob.state.in_(FINAL_STATES)).first()
            if open_job and open_job.updated_at < now - STALE_JOB_DAYS * 86400:
                open_job.state, open_job.finished_at = "failed", now
                open_job.detail = f"{STALE_JOB_DAYS}일 동안 진행 보고가 없어 종료 (에이전트 재설치 등)"
                open_job = None
            if open_job:
                busy.append(a.hostname)
                continue
            job = WuJob(machine_id=mid, mode=req.mode, uids_json=json.dumps(uids), state="queued",
                        detail="전달 대기", created_by=actor["username"], created_at=now, updated_at=now)
            db.add(job)
            db.flush()
            m._queue_command(db, a, "wu_install", {"job_id": job.id, "uids": uids, "all": req.mode == "all"})
        (sent if m.is_online(a) else queued).append(a.hostname)
        if m.is_online(a):
            notify.append(mid)
    what = "대기 전체" if req.mode == "all" else f"{len(uids)}건 지정"
    msg = f"업데이트 설치 작업 [{what}] → 즉시 {len(sent)}대"
    if queued:
        msg += f" / 다음 부팅 시 {len(queued)}대"
    if busy:
        msg += f" / 진행 중 작업 있음 {len(busy)}대"
    if legacy:
        msg += f" / 구버전 에이전트(일괄 명령으로 대체) {len(legacy)}대"
    m.log_event(db, "console", f"{msg} (by {actor['username']})")
    db.commit()
    for mid in notify:
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "sent": len(sent), "queued": queued, "busy": busy, "legacy": legacy}


def _legacy_command(db: Session, a: Agent, mode: str, uids: list[str]) -> None:
    m = _main()
    if mode == "all":
        m._queue_command(db, a, "install_all", {})
        return
    kbs = {u.update_id.lower(): u.kb for u in db.query(WuUpdate).filter(WuUpdate.update_id.in_(uids)).all()}
    for uid in uids:
        if kbs.get(uid):
            m._queue_command(db, a, "install_kb", {"kb": kbs[uid]})


@router.get("/api/wu/jobs", dependencies=ADMIN_DEPS)
def list_jobs(machine_id: str = "", limit: int = 50, db: Session = Depends(get_db)):
    q = db.query(WuJob, Agent.hostname).join(Agent, Agent.machine_id == WuJob.machine_id)
    if machine_id:
        q = q.filter(WuJob.machine_id == machine_id)
    rows = q.order_by(WuJob.id.desc()).limit(max(1, min(limit, 500))).all()
    return {"jobs": [dict(job_summary(j, with_results=True), hostname=h, machine_id=j.machine_id) for j, h in rows]}


@router.post("/api/wu/jobs/{job_id}/cancel", dependencies=ADMIN_DEPS)
def cancel_job(job_id: int, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    job = db.query(WuJob).filter(WuJob.id == job_id).first()
    if not job or job.state in FINAL_STATES or job.state == "reboot":
        raise HTTPException(status_code=409, detail="이미 끝났거나 재부팅만 남은 작업은 취소할 수 없습니다.")
    agent = db.query(Agent).filter(Agent.machine_id == job.machine_id).first()
    now = time.time()
    if job.state != "queued" and (job.detail or "").startswith("취소 요청됨") and now - job.updated_at > FORCE_CANCEL_SEC:
        # 취소를 요청했는데 PC가 응답하지 않음 (꺼짐·에이전트 재설치 등) → 서버 기록만 종료해 새 작업을 허용
        job.state, job.finished_at = "cancelled", now
        job.detail = f"{FORCED_PREFIX}: 취소 요청 후 PC 응답 없음 (PC가 나중에 켜지면 남은 작업이 실행될 수 있음)"
        job.updated_at = now
        m.log_event(db, "console", f"업데이트 설치 작업 #{job.id} 강제 종료 (by {actor['username']})")
        db.commit()
        return {"ok": True, "result": "forced"}
    if job.state == "queued":
        for c in db.query(AgentCommand).filter(AgentCommand.machine_id == job.machine_id,
                                               AgentCommand.cmd_type == "wu_install",
                                               AgentCommand.status == "queued").all():
            if _job_of(db, c) is job:
                db.delete(c)
        job.state, job.detail, job.finished_at = "cancelled", "전달 전 취소", time.time()
        result = "cancelled"
    else:
        m._queue_command(db, agent, "wu_cancel", {"job_id": job.id})
        job.detail = "취소 요청됨 (다운로드 중이면 다음 업데이트 전에 멈춤, 설치가 시작됐으면 끝까지 진행)"
        result = "requested"
    job.updated_at = time.time()
    m.log_event(db, "console", f"업데이트 설치 작업 #{job.id} 취소 {'완료' if result == 'cancelled' else '요청'} "
                               f"→ {agent.hostname if agent else job.machine_id} (by {actor['username']})")
    db.commit()
    if result == "requested" and agent and m.is_online(agent):
        m.notify_agent_realtime(agent.machine_id, "command")
    return {"ok": True, "result": result}
