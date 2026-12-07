"""v3.0 P4 — 드라이버 관리 (서버)

- D1 인벤토리: 에이전트 보고(해시가 바뀐 경우만)를 PC 단위로 교체 저장, 하드웨어 ID 별 버전 분포
- D2 문제 장치: 오류 코드가 새로 생긴 장치를 알림 (사용 안 함(22)은 제외), 문제 장치 목록
- D3 INF 배포: 프로그램 배포 체계(packages.py)를 그대로 쓰고 종류만 'driver' (zip). 설치 확인은 인벤토리 버전으로
- D4 버전 고정·롤백: 고정 목록을 서명 제어 데이터(dpins)로 보내 Windows 업데이트 덮어쓰기를 막고,
     롤백은 드라이버 저장소에 이전 버전이 있을 때만 명령을 만든다
권한: 조회·재수집은 운영자도, 배포·고정·롤백은 관리자만 (계획서 10장)
"""
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .database import get_db
from .models import Agent, AgentCommand, DriverAction, DriverInv, DriverPin, Policy, SoftwarePackage
from .security import require_admin_role, require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
ADMIN_ONLY_DEPS = [Depends(require_admin_role), Depends(require_ready)]
DRV_MIN_AGENT = (1, 7, 0)
DISABLED_CODE = 22
MAX_DEVICES = 3000

# 장치 관리자 오류 코드 (CM_PROB_*) — 자주 보는 것만, 나머지는 번호로 표시
PROBLEM_LABEL = {
    1: "구성 오류", 3: "드라이버 손상 또는 메모리 부족", 10: "장치를 시작할 수 없음", 12: "사용 가능한 리소스 부족",
    14: "다시 시작해야 작동", 18: "드라이버 재설치 필요", 19: "레지스트리 구성 정보 손상", 21: "장치 제거 중",
    22: "사용 안 함", 24: "장치 없음 또는 드라이버 미설치", 28: "드라이버가 설치되지 않음", 29: "펌웨어에서 비활성화됨",
    31: "드라이버를 불러올 수 없음", 32: "드라이버 서비스 사용 안 함", 37: "드라이버 초기화 실패", 38: "이전 드라이버가 메모리에 남음",
    39: "드라이버 손상 또는 없음", 40: "레지스트리 서비스 키 오류", 41: "드라이버를 불러왔지만 장치를 찾지 못함",
    43: "장치가 문제를 보고해 중지됨", 47: "안전 제거 준비됨", 48: "알려진 문제로 차단된 드라이버", 52: "드라이버 서명 확인 실패",
}


def _main():
    from . import main as m
    return m


def ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:4]:
        mm = re.match(r"\d+", p.strip())
        out.append(int(mm.group()) if mm else 0)
    return tuple(out + [0] * (4 - len(out)))


def agent_ver(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        out.append(int(re.sub(r"\D.*$", "", p) or 0) if p else 0)
    return tuple(out + [0] * (3 - len(out)))


def supports_drv(a: Agent) -> bool:
    return agent_ver(a.agent_ver) >= DRV_MIN_AGENT


def hwid_match(pin: str, hwid: str) -> bool:
    """에이전트 wmi_inv.hwid_match 와 같은 규칙 ('&' 경계 앞부분 일치)"""
    a, b = str(pin or "").upper().strip(), str(hwid or "").upper().strip()
    if not a or not b:
        return False
    if a == b:
        return True
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return long_.startswith(short) and long_[len(short)] in "&\\"


def problem_label(code: int) -> str:
    return PROBLEM_LABEL.get(int(code or 0), f"오류 코드 {code}")


def is_problem(code) -> bool:
    return bool(code) and int(code) != DISABLED_CODE


def _store(a: Agent) -> list[dict]:
    try:
        return json.loads(a.drv_store_json) if a.drv_store_json else []
    except ValueError:
        return []


def rollback_candidate(row: DriverInv, store: list[dict]) -> dict | None:
    """에이전트 wmi_inv.rollback_candidate 와 같은 판단 (저장소에 같은 원본 INF 의 낮은 버전이 있는지)"""
    cur = next((s for s in store if s.get("inf") == (row.inf or "")), None)
    if not cur or not cur.get("orig"):
        return None
    older = [s for s in store if s.get("orig") == cur["orig"] and s.get("inf") != cur["inf"]
             and ver_tuple(s.get("ver")) < ver_tuple(row.ver or cur.get("ver"))]
    if not older:
        return None
    best = max(older, key=lambda s: ver_tuple(s.get("ver")))
    return {"from_inf": cur["inf"], "orig": cur["orig"], "to_inf": best["inf"], "to_ver": best.get("ver", ""),
            "to_date": best.get("date", "")}


# ==========================================================================
# 에이전트 보고 · 제어 데이터
# ==========================================================================
def _s(v, n: int) -> str:
    return "".join(ch for ch in str(v or "")[:n] if ord(ch) >= 32)


def ingest(db: Session, a: Agent, inv: dict | None, now: float) -> int:
    """인벤토리 교체 저장. 새로 생긴 문제 장치 수 반환 (알림)"""
    if not isinstance(inv, dict) or not isinstance(inv.get("devices"), list):
        return 0
    m = _main()
    old = {r.device_id: r for r in db.query(DriverInv).filter(DriverInv.machine_id == a.machine_id).all()}
    seen, new_problems = set(), []
    for d in inv["devices"][:MAX_DEVICES]:
        if not isinstance(d, dict) or not d.get("id"):
            continue
        dev_id = _s(d.get("id"), 400)
        if dev_id in seen:
            continue
        seen.add(dev_id)
        try:
            code = int(d.get("problem") or 0)
        except (TypeError, ValueError):
            code = 0
        prev = old.pop(dev_id, None)
        row = prev or DriverInv(machine_id=a.machine_id, device_id=dev_id)
        was = prev.problem if prev else 0
        row.name, row.cls, row.hwid = _s(d.get("name"), 200), _s(d.get("cls"), 64), _s(d.get("hwid"), 300)
        row.mfr, row.provider = _s(d.get("mfr"), 128), _s(d.get("provider"), 128)
        row.ver, row.date, row.inf = _s(d.get("ver"), 64), _s(d.get("date"), 16), _s(d.get("inf"), 64).lower()
        row.signed, row.signer, row.inbox = bool(d.get("signed")), _s(d.get("signer"), 128), bool(d.get("inbox"))
        row.problem, row.updated_at = code, now
        if is_problem(code):
            if not is_problem(was) or not row.problem_since:
                row.problem_since = now
            if not is_problem(was) and a.drv_ts:  # 첫 보고(기준)에서는 알리지 않음
                new_problems.append(row)
        else:
            row.problem_since = None
        if not prev:
            db.add(row)
    for r in old.values():
        db.delete(r)
    store = [{k: _s(s.get(k), 128) for k in ("inf", "orig", "provider", "cls", "ver", "date")}
             for s in (inv.get("store") or [])[:2000] if isinstance(s, dict) and s.get("inf")]
    a.drv_store_json = json.dumps(store, ensure_ascii=False)
    a.drv_hash, a.drv_ts = _s(inv.get("hash"), 32), now
    if new_problems:
        names = ", ".join(f"{r.name or r.device_id[:40]} ({problem_label(r.problem)})" for r in new_problems[:3])
        m.notify_console_merge(db, "warn", "driver", f"문제 장치 발생: {a.hostname}",
                               f"{names}{f' 외 {len(new_problems) - 3}개' if len(new_problems) > 3 else ''} — "
                               "[드라이버 관리 › 문제 장치]에서 확인하세요.", a.machine_id)
        m.log_event(db, a.hostname, f"문제 장치 {len(new_problems)}개 새로 감지")
    return len(new_problems)


def _pins_for(db: Session, a: Agent) -> list[DriverPin]:
    out = []
    for p in db.query(DriverPin).order_by(DriverPin.id).all():
        if p.scope == "all" or (p.scope == "ring" and p.target == a.ring) or (p.scope == "pc" and p.target == a.machine_id):
            out.append(p)
    return out


def control_pins(db: Session, a: Agent) -> list[dict]:
    """서명 제어 데이터 'dpins' (에이전트 1.7 이상이 Windows 업데이트 드라이버를 숨김)"""
    return [{"id": p.id, "hwid": p.hwid, "ver": p.version} for p in _pins_for(db, a)]


def on_result(db: Session, a: Agent, r: dict, now: float) -> None:
    """drv_rollback 결과"""
    try:
        act = db.get(DriverAction, int(r.get("ref") or 0))
    except (TypeError, ValueError):
        act = None
    ok = bool(r.get("ok"))
    if act and act.machine_id == a.machine_id:
        act.state, act.msg, act.done_at = ("done" if ok else "failed"), str(r.get("out") or "")[:256], now
    _main().notify_console(db, "info" if ok else "error", "driver",
                           f"드라이버 롤백 {'완료' if ok else '실패'}: {a.hostname}", str(r.get("out") or "")[:300],
                           a.machine_id)


def cleanup(db: Session, now: float) -> None:
    db.query(DriverAction).filter(DriverAction.created_at < now - 180 * 86400).delete(synchronize_session=False)


# ==========================================================================
# 드라이버 패키지 (INF zip) 설치 확인 — packages.py 에서 호출
# ==========================================================================
def installed_versions(db: Session, p: SoftwarePackage) -> dict[str, str]:
    """machine_id → 이 패키지 버전을 쓰는 장치가 있으면 그 버전 (제공자·버전 일치)"""
    if not p.version:
        return {}
    q = db.query(DriverInv.machine_id).filter(DriverInv.ver == p.version)
    if p.publisher:
        q = q.filter(DriverInv.provider == p.publisher)
    return {r[0]: p.version for r in q.distinct().all()}


# ==========================================================================
# API
# ==========================================================================
class ScanReq(BaseModel):
    machine_ids: list[str] = Field(default_factory=list, max_length=500)
    ring: str = ""


class PinReq(BaseModel):
    hwid: str
    version: str = ""
    name: str = ""
    scope: str = "all"
    target: str = ""
    note: str = ""


class RollbackReq(BaseModel):
    machine_id: str
    device_id: str
    pin_after: bool = True


def _agents(db: Session) -> dict[str, Agent]:
    return {a.machine_id: a for a in db.query(Agent).filter(Agent.status == "active").all()}


def _pin_for_row(pins: list[DriverPin], a: Agent, row: DriverInv) -> DriverPin | None:
    for p in pins:
        if (p.scope == "all" or (p.scope == "ring" and p.target == a.ring) or (p.scope == "pc" and p.target == a.machine_id)) \
                and hwid_match(p.hwid, row.hwid):
            return p
    return None


@router.get("/api/drivers/summary", dependencies=ADMIN_DEPS)
def summary(db: Session = Depends(get_db)):
    agents = _agents(db)
    rows = db.query(DriverInv).filter(DriverInv.machine_id.in_(list(agents))).all()
    third = [r for r in rows if not r.inbox]
    probs = [r for r in rows if is_problem(r.problem)]
    reported = {r.machine_id for r in rows}
    pins = db.query(DriverPin).all()
    drift = 0
    for r in third:
        p = _pin_for_row(pins, agents[r.machine_id], r)
        if p and p.version and r.ver != p.version:
            drift += 1
    return {"pcs": len(agents), "reported": len(reported), "legacy": sum(1 for a in agents.values() if not supports_drv(a)),
            "devices": len(rows), "third_party": len(third), "models": len({r.hwid for r in third}),
            "problems": len(probs), "problem_pcs": len({r.machine_id for r in probs}), "pins": len(pins),
            "pin_drift": drift, "unsigned": sum(1 for r in third if not r.signed),
            "packages": db.query(SoftwarePackage).filter(SoftwarePackage.kind == "driver").count(),
            "last_ts": max((a.drv_ts or 0) for a in agents.values()) if agents else None}


@router.get("/api/drivers/inventory", dependencies=ADMIN_DEPS)
def inventory(inbox: bool = False, q: str = "", db: Session = Depends(get_db)):
    """하드웨어 ID 별: 장치명·분류·PC 수·버전 분포·문제·고정 상태"""
    agents = _agents(db)
    pins = db.query(DriverPin).all()
    qq = q.strip().lower()
    groups: dict[str, dict] = {}
    for r in db.query(DriverInv).filter(DriverInv.machine_id.in_(list(agents))).all():
        if r.inbox and not inbox:
            continue
        if not r.hwid:
            continue
        if qq and qq not in f"{r.name} {r.hwid} {r.provider} {r.cls}".lower():
            continue
        g = groups.setdefault(r.hwid.upper(), {"hwid": r.hwid, "name": r.name, "cls": r.cls, "pcs": set(),
                                               "versions": {}, "problems": 0, "pins": set(), "drift": 0,
                                               "unsigned": 0, "inbox": r.inbox})
        g["pcs"].add(r.machine_id)
        v = g["versions"].setdefault(r.ver, {"ver": r.ver, "date": r.date, "provider": r.provider, "count": 0})
        v["count"] += 1
        g["problems"] += int(is_problem(r.problem))
        g["unsigned"] += int(not r.signed)
        p = _pin_for_row(pins, agents[r.machine_id], r)
        if p:
            g["pins"].add((p.id, p.version, p.scope))
            if p.version and r.ver != p.version:
                g["drift"] += 1
    out = []
    for g in groups.values():
        vs = sorted(g["versions"].values(), key=lambda x: ver_tuple(x["ver"]), reverse=True)
        out.append({"hwid": g["hwid"], "name": g["name"], "cls": g["cls"], "pcs": len(g["pcs"]), "versions": vs,
                    "problems": g["problems"], "unsigned": g["unsigned"], "inbox": g["inbox"],
                    "pins": [{"id": i, "ver": v, "scope": s} for i, v, s in sorted(g["pins"])], "drift": g["drift"]})
    out.sort(key=lambda x: (-x["problems"], -len(x["versions"]), x["cls"], x["name"]))
    return {"rows": out[:2000]}


@router.get("/api/drivers/devices", dependencies=ADMIN_DEPS)
def devices(hwid: str, db: Session = Depends(get_db)):
    """한 하드웨어 ID 의 PC별 버전 · 롤백 가능 여부"""
    agents = _agents(db)
    pins = db.query(DriverPin).all()
    out = []
    for r in db.query(DriverInv).filter(DriverInv.machine_id.in_(list(agents))).all():
        if r.hwid.upper() != hwid.upper():
            continue
        a = agents[r.machine_id]
        p = _pin_for_row(pins, a, r)
        out.append({"machine_id": a.machine_id, "hostname": a.hostname, "ring": a.ring, "device_id": r.device_id,
                    "name": r.name, "ver": r.ver, "date": r.date, "provider": r.provider, "inf": r.inf,
                    "signed": r.signed, "problem": r.problem, "problem_label": problem_label(r.problem) if r.problem else "",
                    "pin": {"id": p.id, "ver": p.version} if p else None, "drv": supports_drv(a),
                    "rollback": rollback_candidate(r, _store(a)) if supports_drv(a) else None})
    return {"rows": sorted(out, key=lambda x: x["hostname"])}


@router.get("/api/drivers/problems", dependencies=ADMIN_DEPS)
def problems(db: Session = Depends(get_db)):
    agents = _agents(db)
    rows = (db.query(DriverInv).filter(DriverInv.machine_id.in_(list(agents)), DriverInv.problem != 0,
                                       DriverInv.problem != DISABLED_CODE).all())
    return {"rows": sorted([{"machine_id": r.machine_id, "hostname": agents[r.machine_id].hostname,
                             "device_id": r.device_id, "name": r.name, "cls": r.cls, "hwid": r.hwid, "ver": r.ver,
                             "provider": r.provider, "code": r.problem, "label": problem_label(r.problem),
                             "since": r.problem_since} for r in rows],
                           key=lambda x: -(x["since"] or 0))}


@router.get("/api/drivers/pc/{machine_id}", dependencies=ADMIN_DEPS)
def pc(machine_id: str, db: Session = Depends(get_db)):
    a = db.get(Agent, machine_id)
    if not a:
        raise HTTPException(status_code=404, detail="PC를 찾을 수 없습니다.")
    pins = db.query(DriverPin).all()
    store = _store(a)
    rows = db.query(DriverInv).filter(DriverInv.machine_id == machine_id).all()
    third = []
    for r in rows:
        if r.inbox and not is_problem(r.problem):
            continue
        p = _pin_for_row(pins, a, r)
        third.append({"device_id": r.device_id, "name": r.name, "cls": r.cls, "hwid": r.hwid, "ver": r.ver,
                      "date": r.date, "provider": r.provider, "signed": r.signed, "problem": r.problem,
                      "problem_label": problem_label(r.problem) if r.problem else "",
                      "pin": {"id": p.id, "ver": p.version} if p else None,
                      "rollback": rollback_candidate(r, store)})
    acts = (db.query(DriverAction).filter(DriverAction.machine_id == machine_id)
            .order_by(DriverAction.id.desc()).limit(10).all())
    return {"drv": supports_drv(a), "ts": a.drv_ts, "total": len(rows), "inbox": sum(1 for r in rows if r.inbox),
            "devices": sorted(third, key=lambda x: (-int(is_problem(x["problem"])), x["cls"], x["name"])),
            "actions": [{"id": x.id, "device_name": x.device_name, "from_ver": x.from_ver, "to_ver": x.to_ver,
                         "state": x.state, "msg": x.msg, "created_by": x.created_by, "created_at": x.created_at}
                        for x in acts]}


@router.post("/api/drivers/scan", dependencies=ADMIN_DEPS)
def scan(req: ScanReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    """인벤토리 다시 수집 요청 (운영자도 가능)"""
    m = _main()
    q = db.query(Agent).filter(Agent.status == "active")
    if req.machine_ids:
        q = q.filter(Agent.machine_id.in_(req.machine_ids))
    elif req.ring:
        q = q.filter(Agent.ring == req.ring)
    now = time.time()
    sent, skipped = [], 0
    for a in q.all():
        if not supports_drv(a):
            skipped += 1
            continue
        db.add(AgentCommand(machine_id=a.machine_id, cmd_type="drv_scan", payload_json="{}", created_at=now))
        sent.append(a.machine_id)
    m.log_event(db, "console", f"드라이버 인벤토리 재수집 요청 {len(sent)}대 (by {actor['username']})")
    db.commit()
    for mid in sent:
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "sent": len(sent), "skipped": skipped}


@router.get("/api/drivers/pins", dependencies=ADMIN_DEPS)
def list_pins(db: Session = Depends(get_db)):
    agents = _agents(db)
    hosts = {mid: a.hostname for mid, a in agents.items()}
    rows = db.query(DriverInv).filter(DriverInv.machine_id.in_(list(agents))).all()
    out = []
    for p in db.query(DriverPin).order_by(DriverPin.id.desc()).all():
        hit = [r for r in rows if hwid_match(p.hwid, r.hwid) and (
            p.scope == "all" or (p.scope == "ring" and p.target == agents[r.machine_id].ring)
            or (p.scope == "pc" and p.target == r.machine_id))]
        out.append({"id": p.id, "hwid": p.hwid, "version": p.version, "name": p.name, "scope": p.scope,
                    "target": p.target, "target_label": hosts.get(p.target, p.target) if p.scope == "pc" else p.target,
                    "note": p.note, "created_by": p.created_by, "created_at": p.created_at,
                    "devices": len(hit), "drift": sum(1 for r in hit if p.version and r.ver != p.version)})
    return {"rows": out}


def _notify_scope(db: Session, scope: str, target: str) -> None:
    m = _main()
    q = db.query(Agent.machine_id).filter(Agent.status == "active")
    if scope == "ring":
        q = q.filter(Agent.ring == target)
    elif scope == "pc":
        q = q.filter(Agent.machine_id == target)
    for (mid,) in q.all():
        m.notify_agent_realtime(mid, "policy")


def add_pin(db: Session, req: PinReq, actor: dict) -> DriverPin:
    hwid = _s(req.hwid, 300).strip()
    if len(hwid) < 4 or "\\" not in hwid:
        raise HTTPException(status_code=400, detail="하드웨어 ID 형식이 올바르지 않습니다 (예: PCI\\VEN_10DE&DEV_2504).")
    if req.scope not in ("all", "ring", "pc"):
        raise HTTPException(status_code=400, detail="범위는 전체 · 그룹 · PC 중 하나입니다.")
    if req.scope == "ring" and not db.query(Policy).filter(Policy.ring == req.target).first():
        raise HTTPException(status_code=400, detail="배포 그룹을 선택하세요.")
    if req.scope == "pc" and not db.get(Agent, req.target):
        raise HTTPException(status_code=400, detail="PC를 선택하세요.")
    target = req.target if req.scope != "all" else ""
    dup = (db.query(DriverPin).filter(DriverPin.scope == req.scope, DriverPin.target == target).all())
    if any(p.hwid.upper() == hwid.upper() for p in dup):
        raise HTTPException(status_code=409, detail="같은 하드웨어 ID·범위의 고정이 이미 있습니다.")
    p = DriverPin(hwid=hwid, version=_s(req.version, 64), name=_s(req.name, 200), scope=req.scope, target=target,
                  note=_s(req.note, 200), created_by=actor["username"], created_at=time.time())
    db.add(p)
    db.flush()
    _main().log_event(db, "console", f"드라이버 버전 고정 #{p.id} {p.name or hwid} {p.version or ''} · 범위 {p.scope} "
                                     f"{target} (by {actor['username']})")
    return p


@router.post("/api/drivers/pins", dependencies=ADMIN_ONLY_DEPS)
def post_pin(req: PinReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    p = add_pin(db, req, actor)
    db.commit()
    _notify_scope(db, p.scope, p.target)
    return {"ok": True, "id": p.id}


@router.delete("/api/drivers/pins/{pid}", dependencies=ADMIN_ONLY_DEPS)
def del_pin(pid: int, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    p = db.get(DriverPin, pid)
    if not p:
        raise HTTPException(status_code=404, detail="고정 항목을 찾을 수 없습니다.")
    scope, target = p.scope, p.target
    _main().log_event(db, "console", f"드라이버 버전 고정 해제 #{p.id} {p.name or p.hwid} (by {actor['username']})")
    db.delete(p)
    db.commit()
    _notify_scope(db, scope, target)
    return {"ok": True}


@router.post("/api/drivers/rollback", dependencies=ADMIN_ONLY_DEPS)
def post_rollback(req: RollbackReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    a = db.get(Agent, req.machine_id)
    if not a or a.status != "active":
        raise HTTPException(status_code=404, detail="승인된 PC를 찾을 수 없습니다.")
    if not supports_drv(a):
        raise HTTPException(status_code=400, detail="에이전트 1.7.0 이상에서만 롤백할 수 있습니다.")
    row = db.get(DriverInv, (a.machine_id, req.device_id))
    if not row:
        raise HTTPException(status_code=404, detail="장치를 찾을 수 없습니다. 인벤토리를 다시 수집하세요.")
    cand = rollback_candidate(row, _store(a))
    if not cand:
        raise HTTPException(status_code=409, detail="이 PC의 드라이버 저장소에 이전 버전이 없어 롤백할 수 없습니다. "
                                                    "이전 버전 INF 를 [드라이버 배포]로 설치하세요.")
    busy = db.query(DriverAction).filter(DriverAction.machine_id == a.machine_id, DriverAction.device_id == row.device_id,
                                         DriverAction.state == "sent").first()
    if busy:
        raise HTTPException(status_code=409, detail="이 장치의 롤백이 이미 진행 중입니다.")
    now = time.time()
    pin_id = None
    if req.pin_after:
        # 롤백한 버전을 이 PC에 고정 → Windows 업데이트가 다시 새 버전으로 덮어쓰지 않게
        old = [p for p in db.query(DriverPin).filter(DriverPin.scope == "pc", DriverPin.target == a.machine_id).all()
               if p.hwid.upper() == row.hwid.upper()]
        for p in old:
            db.delete(p)
        db.flush()
        pin_id = add_pin(db, PinReq(hwid=row.hwid, version=cand["to_ver"], name=row.name, scope="pc",
                                    target=a.machine_id, note="롤백 후 자동 고정"), actor).id
    act = DriverAction(machine_id=a.machine_id, hostname=a.hostname, device_id=row.device_id, device_name=row.name,
                       from_ver=row.ver, to_ver=cand["to_ver"], from_inf=cand["from_inf"], state="sent",
                       pin_id=pin_id, created_by=actor["username"], created_at=now)
    db.add(act)
    db.flush()
    db.add(AgentCommand(machine_id=a.machine_id, cmd_type="drv_rollback", created_at=now,
                        payload_json=json.dumps({"ref": act.id, "device_id": row.device_id, "name": row.name,
                                                 "from_inf": cand["from_inf"], "to_ver": cand["to_ver"]},
                                                ensure_ascii=False)))
    m.log_event(db, "console", f"드라이버 롤백 요청 → {a.hostname}: {row.name} {row.ver} → {cand['to_ver']}"
                               f"{' (고정)' if pin_id else ''} (by {actor['username']})")
    db.commit()
    m.notify_agent_realtime(a.machine_id, "command")
    return {"ok": True, "action_id": act.id, "to_ver": cand["to_ver"], "pin_id": pin_id}


@router.get("/api/drivers/actions", dependencies=ADMIN_DEPS)
def actions(db: Session = Depends(get_db)):
    rows = db.query(DriverAction).order_by(DriverAction.id.desc()).limit(100).all()
    return {"rows": [{"id": x.id, "machine_id": x.machine_id, "hostname": x.hostname, "device_name": x.device_name,
                      "from_ver": x.from_ver, "to_ver": x.to_ver, "state": x.state, "msg": x.msg,
                      "created_by": x.created_by, "created_at": x.created_at, "done_at": x.done_at} for x in rows]}
