"""v3.0 P3 — USB 저장매체 (서버)

- U1 그룹 정책 + PC 예외: 그룹(링)마다 기본 모드, PC 예외가 있으면 그 PC만 다른 모드. 변경 즉시 SSE 로 깨움
- U2 승인 USB 목록: VID·PID·(시리얼), 범위(전체·그룹·PC), 모드(허용·읽기 전용)
- U3 임시 허용: 콘솔에서 모드·기간 지정, 남은 시간 표시, 즉시 회수
- U4 사용 요청: 에이전트 앱 요청 → 콘솔 승인(기간·모드 조정 가능)·거부, 결과는 트레이로 통보
- U5 변조·외부 차단 의심: 에이전트 보고를 장치 기록에 저장하고 알림 (main._store_endpoint_events)
- U6 오프라인 코드: PC 고정·1회용·최대 24시간 (usb_code.py, 에이전트와 같은 파일)

우선순위(USB-1): 임시 허용 > PC 예외 > 그룹 정책. 승인 목록 장치는 결과가 차단이어도 지정 모드까지 허용.
에이전트 1.5 이하에는 이전 형식(mode/temp_until/temp_prev)만 보낸다 → 그룹 정책·임시 허용은 적용, 승인 목록·요청·코드는 미지원.
"""
import json
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import usb_code
from .database import get_db
from .models import Agent, EndpointLog, Policy, UsbAllow, UsbGrant, UsbOfflineCode, UsbRingPolicy
from .security import require_admin_role, require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
ADMIN_ONLY_DEPS = [Depends(require_admin_role), Depends(require_ready)]

MODES = ("allow", "readonly", "block")
RANK = {"block": 0, "readonly": 1, "allow": 2}
LABEL = {"allow": "허용", "readonly": "읽기 전용", "block": "차단"}
GRANT_MODES = ("allow", "readonly")
USB2_MIN_AGENT = (1, 6, 0)
GRANT_MIN, GRANT_MAX = 5, 7 * 24 * 60
REQUEST_EXPIRE_SEC = 7 * 86400     # 처리되지 않은 요청 자동 종료
REQUEST_PENDING_MAX = 3
KEEP_DAYS = 180                    # 임시 허용·코드 이력 보관
SOURCE_LABEL = {"console": "콘솔", "request": "사용 요청", "offline": "오프라인 코드"}
STATE_LABEL = {"requested": "승인 대기", "active": "사용 중", "expired": "기간 만료", "revoked": "회수",
               "rejected": "거부"}
_HEX4 = re.compile(r"^[0-9A-Fa-f]{4}$")
_SERIAL = re.compile(r"^[0-9A-Za-z_.\-]{0,128}$")


def _main():
    from . import main as m
    return m


def ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        out.append(int(re.sub(r"\D.*$", "", p) or 0) if p else 0)
    return tuple(out + [0] * (3 - len(out)))


def supports_usb2(agent: Agent) -> bool:
    return ver_tuple(agent.agent_ver) >= USB2_MIN_AGENT


def most_permissive(*modes) -> str:
    ms = [m for m in modes if m in RANK]
    return max(ms, key=lambda m: RANK[m]) if ms else "block"


# ==========================================================================
# 모드 계산
# ==========================================================================
def base_mode(a: Agent) -> str:
    """기본 정책 (그룹 정책 또는 PC 예외). 이전 버전에서 차단만 설정한 PC는 '차단'"""
    if a.usb_mode in MODES:
        return a.usb_mode
    return "block" if a.usb_storage_blocked else "allow"


def effective_mode(a: Agent, now: float | None = None) -> str:
    now = time.time() if now is None else now
    if a.usb_grant_mode in GRANT_MODES and a.usb_grant_until and a.usb_grant_until > now:
        return most_permissive(base_mode(a), a.usb_grant_mode)
    return base_mode(a)


def default_mode() -> str:
    m = _main().SERVER_CONFIG.get("default_usb_mode", "allow")
    return m if m in MODES else "allow"


def ring_mode(db: Session, ring: str) -> str:
    row = db.get(UsbRingPolicy, ring)
    return row.mode if row and row.mode in MODES else default_mode()


def _set_base(a: Agent, mode: str) -> bool:
    if base_mode(a) == mode and a.usb_mode == mode:
        return False
    a.usb_mode = mode
    a.usb_storage_blocked = mode == "block"  # 이전 버전 에이전트 호환
    return True


def sync_base(db: Session, a: Agent) -> bool:
    """PC 예외가 없으면 그룹 정책을 따른다. 바뀌었으면 True"""
    if a.usb_exception:
        return False
    return _set_base(a, ring_mode(db, a.ring))


def refresh_grant(db: Session, a: Agent, now: float | None = None) -> None:
    """진행 중 임시 허용 요약(가장 넓은 모드·그 종료 시각)을 PC 행에 반영"""
    now = time.time() if now is None else now
    act = (db.query(UsbGrant).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.state == "active",
                                     UsbGrant.end > now).all())
    if not act:
        a.usb_grant_mode, a.usb_grant_until = "", None
        return
    best = max(act, key=lambda g: (RANK.get(g.mode, 0), g.end or 0))
    a.usb_grant_mode, a.usb_grant_until = best.mode, best.end


def _ensure_key(a: Agent) -> str:
    if not a.usb_ocode_key:
        a.usb_ocode_key = secrets.token_hex(32)
    return a.usb_ocode_key


# ==========================================================================
# 이전 버전 데이터 이전 (서버 시작 시 1회)
# ==========================================================================
def migrate(db: Session) -> dict:
    """v3.3 이하 → v3.4: PC별 모드를 '그룹 정책 + 예외'로, 이전 임시 허용을 임시 허용 기록으로 옮긴다.

    그룹마다 가장 많은 PC가 쓰는 모드를 그룹 정책으로 정하고, 다른 모드인 PC만 예외로 둔다 → 적용 결과는 그대로.
    그룹 정책 행이 하나라도 있으면 이미 이전한 것으로 보고 건너뛴다.
    """
    if db.query(UsbRingPolicy).first():
        return {"skipped": True}
    now = time.time()
    agents = db.query(Agent).filter(Agent.status == "active").all()
    grants = 0
    for a in agents:
        if a.usb_temp_until and a.usb_temp_until > now and base_mode(a) == "allow":
            prev = a.usb_temp_prev if a.usb_temp_prev in MODES else "block"
            db.add(UsbGrant(machine_id=a.machine_id, hostname=a.hostname, mode="allow",
                            minutes=max(1, int((a.usb_temp_until - now) // 60)), state="active", source="console",
                            reason="이전 버전에서 설정한 임시 허용", start=now, end=a.usb_temp_until,
                            decided_by="system", decided_at=now, created_at=now))
            _set_base(a, prev)
            a.usb_grant_mode, a.usb_grant_until = "allow", a.usb_temp_until
            grants += 1
        a.usb_temp_until, a.usb_temp_prev = None, ""
    rings = sorted({p.ring for p in db.query(Policy).all()} | {a.ring for a in agents if a.ring})
    exceptions = 0
    for ring in rings:
        members = [a for a in agents if a.ring == ring]
        counts = {m: sum(1 for a in members if base_mode(a) == m) for m in MODES}
        mode = max(MODES, key=lambda m: (counts[m], m == default_mode(), -RANK[m])) if members else default_mode()
        db.add(UsbRingPolicy(ring=ring, mode=mode, updated_by="system", updated_at=now))
        for a in members:
            a.usb_exception = base_mode(a) != mode
            exceptions += int(a.usb_exception)
            if not a.usb_exception:
                _set_base(a, mode)
    db.flush()
    _main().log_event(db, "console", f"저장장치 정책을 그룹 정책으로 이전: 그룹 {len(rings)}개, PC 예외 {exceptions}대, "
                                     f"임시 허용 {grants}건")
    return {"rings": len(rings), "exceptions": exceptions, "grants": grants}


# ==========================================================================
# 에이전트 제어 묶음
# ==========================================================================
def _allow_for(db: Session, a: Agent) -> list[dict]:
    rows = db.query(UsbAllow).all()
    out = []
    for r in rows:
        if r.scope == "all" or (r.scope == "ring" and r.target == a.ring) or (r.scope == "pc" and r.target == a.machine_id):
            out.append({"id": f"a{r.id}", "vid": r.vid.upper(), "pid": r.pid.upper(), "serial": (r.serial or "").upper(),
                        "mode": r.mode, "label": r.label or ""})
    return sorted(out, key=lambda e: e["id"])


def control_for(db: Session, a: Agent, now: float) -> dict:
    """서명 묶음의 'usb' 항목. 이전 필드(mode/temp_until/temp_prev)는 항상 넣어 1.5 이하 에이전트도 동작"""
    sync_base(db, a)
    refresh_grant(db, a, now)
    base = base_mode(a)
    eff = effective_mode(a, now)
    temp = eff != base
    out = {"mode": eff, "temp_until": a.usb_grant_until if temp else None, "temp_prev": base if temp else ""}
    if not supports_usb2(a):
        return out
    grants = (db.query(UsbGrant).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.state == "active",
                                        UsbGrant.end > now).order_by(UsbGrant.id).all())
    reqs = (db.query(UsbGrant).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.source == "request",
                                      UsbGrant.created_at > now - 7 * 86400)
            .order_by(UsbGrant.id.desc()).limit(10).all())
    revoked = (db.query(UsbGrant.rid).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.source == "offline",
                                             UsbGrant.state == "revoked", UsbGrant.decided_at > now - 86400).all())
    out.update({
        "v": 2,
        "base": base,
        "grants": [{"id": g.rid if g.source == "offline" and g.rid else f"g{g.id}", "mode": g.mode, "until": g.end,
                    "source": g.source} for g in grants],
        "allow": _allow_for(db, a),
        "okey": _ensure_key(a),
        "requests": [{"rid": g.rid, "state": g.state, "mode": g.mode, "minutes": g.minutes,
                      "until": g.end if g.state == "active" else None, "note": g.note or "",
                      "ts": g.created_at} for g in reqs],
        "revoked": [r[0] for r in revoked if r[0]],
    })
    out["hash"] = _main().policy_hash([out["base"], out["grants"], out["allow"]])
    return out


# ==========================================================================
# 에이전트 보고 수신
# ==========================================================================
def _clean(v, n: int) -> str:
    s = " ".join(str(v or "").split())[:n]
    return "".join(ch for ch in s if ord(ch) >= 32)


def ingest(db: Session, a: Agent, req, now: float) -> bool:
    """체크인의 USB 보고 처리. 제어 묶음이 바뀌었으면(요청·코드 사용) True"""
    m = _main()
    changed = False
    pending = db.query(UsbGrant).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.state == "requested").count()
    for r in (req.usb_requests or [])[:10]:
        if not isinstance(r, dict):
            continue
        rid = _clean(r.get("rid"), 40)
        if not rid or db.query(UsbGrant.id).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.rid == rid).first():
            continue  # 재전송된 요청
        mode = r.get("mode") if r.get("mode") in GRANT_MODES else "readonly"
        try:
            minutes = max(GRANT_MIN, min(GRANT_MAX, int(r.get("minutes") or 60)))
        except (TypeError, ValueError):
            minutes = 60
        g = UsbGrant(machine_id=a.machine_id, hostname=a.hostname, mode=mode, minutes=minutes,
                     state="requested" if pending < REQUEST_PENDING_MAX else "rejected", source="request",
                     reason=_clean(r.get("reason"), 200), requested_user=_clean(r.get("user"), 64), rid=rid,
                     created_at=now)
        if g.state == "rejected":
            g.note, g.decided_by, g.decided_at = "처리 대기 요청이 너무 많아 자동 거부", "system", now
        db.add(g)
        changed = True
        if g.state == "requested":
            pending += 1
            m.notify_console(db, "warn", "usb", f"USB 사용 요청: {a.hostname}",
                             f"{LABEL[mode]} {_dur(minutes)} · 사유: {g.reason or '-'} — [저장장치 정책 › 임시 허용·요청]에서 "
                             f"승인하거나 거부하세요.", a.machine_id)
            m.log_event(db, a.hostname, f"USB 사용 요청 접수 ({LABEL[mode]} {_dur(minutes)})")
    for o in (req.usb_offline or [])[:20]:
        if not isinstance(o, dict):
            continue
        gid = _clean(o.get("id"), 40)
        key = _clean(o.get("code_key"), 32)
        if not gid or db.query(UsbGrant.id).filter(UsbGrant.machine_id == a.machine_id, UsbGrant.rid == gid).first():
            continue
        try:
            start, end = float(o.get("start") or now), float(o.get("until") or now)
        except (TypeError, ValueError):
            continue
        code = (db.query(UsbOfflineCode).filter(UsbOfflineCode.machine_id == a.machine_id,
                                                UsbOfflineCode.code_key == key).first())
        if code and not code.used_at:
            code.used_at = start
        mode = o.get("mode") if o.get("mode") in GRANT_MODES else "readonly"
        db.add(UsbGrant(machine_id=a.machine_id, hostname=a.hostname, mode=mode,
                        minutes=int(max(1, (end - start) // 60)), state="active" if end > now else "expired",
                        source="offline", rid=gid, start=start, end=end,
                        reason=(code.reason if code else "") or "오프라인 코드",
                        decided_by=(code.issued_by if code else ""), decided_at=start, created_at=start,
                        note="" if code else "발급 기록이 없는 코드 (서버 DB 복원 등)"))
        changed = True
        m.log_event(db, a.hostname, f"오프라인 코드로 저장장치 임시 허용 ({LABEL[mode]}, "
                                    f"{time.strftime('%m/%d %H:%M', time.localtime(end))}까지)")
        m.notify_console(db, "info", "usb", f"오프라인 코드 사용: {a.hostname}",
                         f"{LABEL[mode]} · {time.strftime('%m/%d %H:%M', time.localtime(end))}까지", a.machine_id)
    if isinstance(req.usb_state, dict):
        st = dict(req.usb_state)
        st["devices"] = [d for d in (st.get("devices") or []) if isinstance(d, dict)][:20]
        a.usb_state_json = json.dumps(st, ensure_ascii=False)[:8000]
        a.usb_state_ts = now
    if changed:
        db.flush()
        refresh_grant(db, a, now)
    return changed


def _dur(minutes: int) -> str:
    minutes = int(minutes or 0)
    if minutes % 1440 == 0:
        return f"{minutes // 1440}일"
    if minutes % 60 == 0:
        return f"{minutes // 60}시간"
    return f"{minutes}분"


def expire(db: Session, now: float) -> list[str]:
    """기간이 끝난 임시 허용 종료 · 오래된 요청 자동 거부. 바뀐 PC 목록 반환 (호출 측이 SSE 알림)"""
    m = _main()
    touched = set()
    for g in db.query(UsbGrant).filter(UsbGrant.state == "active", UsbGrant.end <= now).all():
        g.state = "expired"
        touched.add(g.machine_id)
        m.log_event(db, g.hostname or g.machine_id, f"저장장치 임시 허용 종료 ({SOURCE_LABEL.get(g.source, g.source)})")
    for g in db.query(UsbGrant).filter(UsbGrant.state == "requested",
                                       UsbGrant.created_at < now - REQUEST_EXPIRE_SEC).all():
        g.state, g.note, g.decided_by, g.decided_at = "rejected", "7일 동안 처리되지 않아 자동 종료", "system", now
        touched.add(g.machine_id)
    for mid in touched:
        a = db.get(Agent, mid)
        if a:
            refresh_grant(db, a, now)
    return sorted(touched)


def cleanup(db: Session, now: float) -> None:
    cut = now - KEEP_DAYS * 86400
    db.query(UsbGrant).filter(UsbGrant.state.in_(["expired", "revoked", "rejected"]),
                              UsbGrant.created_at < cut).delete(synchronize_session=False)
    db.query(UsbOfflineCode).filter(UsbOfflineCode.issued_at < cut).delete(synchronize_session=False)


def on_ring_renamed(db: Session, old: str, new: str) -> None:
    row = db.get(UsbRingPolicy, old)
    if row and not db.get(UsbRingPolicy, new):
        db.add(UsbRingPolicy(ring=new, mode=row.mode, updated_by=row.updated_by, updated_at=row.updated_at))
        db.delete(row)
    for r in db.query(UsbAllow).filter(UsbAllow.scope == "ring", UsbAllow.target == old).all():
        r.target = new


# ==========================================================================
# 콘솔 표시용
# ==========================================================================
def _who(actor: dict, user: str) -> str:
    return user if actor.get("role") == "admin" else _main()._mask_user(user)


def grant_row(g: UsbGrant, actor: dict, now: float) -> dict:
    return {"id": g.id, "machine_id": g.machine_id, "hostname": g.hostname, "mode": g.mode, "minutes": g.minutes,
            "state": g.state, "source": g.source, "reason": g.reason or "", "user": _who(actor, g.requested_user or ""),
            "start": g.start, "end": g.end, "remaining": max(0, int((g.end or 0) - now)) if g.state == "active" else 0,
            "decided_by": g.decided_by or "", "decided_at": g.decided_at, "note": g.note or "",
            "created_at": g.created_at}


def agent_summary(a: Agent, now: float) -> dict:
    """대시보드 상태(PC 목록)에 붙는 USB 요약"""
    try:
        st = json.loads(a.usb_state_json) if a.usb_state_json else None
    except ValueError:
        st = None
    return {"usb_base": base_mode(a), "usb_exception": bool(a.usb_exception), "usb_grant_mode": a.usb_grant_mode or "",
            "usb_grant_until": a.usb_grant_until if a.usb_grant_until and a.usb_grant_until > now else None,
            "usb2": supports_usb2(a), "usb_devices": (st or {}).get("devices", []) if st else []}


# ==========================================================================
# API
# ==========================================================================
class RingPolicyReq(BaseModel):
    mode: str


class PcModeReq(BaseModel):
    mode: str | None = None  # None = 그룹 정책 따르기 (예외 해제)


class AllowReq(BaseModel):
    vid: str
    pid: str
    serial: str = ""
    label: str = ""
    mode: str = "allow"
    scope: str = "all"
    target: str = ""
    note: str = ""


class GrantReq(BaseModel):
    machine_ids: list[str] = Field(default_factory=list, max_length=200)
    mode: str = "allow"
    minutes: int = 60
    reason: str = ""


class DecideReq(BaseModel):
    minutes: int | None = None
    mode: str | None = None
    note: str = ""


class OfflineReq(BaseModel):
    machine_id: str
    mode: str = "allow"
    minutes: int = 60
    reason: str = ""


def _notify(mids) -> None:
    m = _main()
    for mid in mids:
        m.notify_agent_realtime(mid, "policy")


def _agent(db: Session, mid: str) -> Agent:
    a = db.get(Agent, mid)
    if not a or a.status != "active":
        raise HTTPException(status_code=404, detail="승인된 PC를 찾을 수 없습니다.")
    return a


def _rings(db: Session) -> list[str]:
    return sorted({p.ring for p in db.query(Policy).all()})


@router.get("/api/usb/overview", dependencies=ADMIN_DEPS)
def overview(db: Session = Depends(get_db)):
    now = time.time()
    agents = db.query(Agent).filter(Agent.status == "active").all()
    rings = []
    for ring in _rings(db):
        row = db.get(UsbRingPolicy, ring)
        members = [a for a in agents if a.ring == ring]
        rings.append({"ring": ring, "mode": row.mode if row else default_mode(), "set": bool(row),
                      "updated_by": row.updated_by if row else "", "updated_at": row.updated_at if row else None,
                      "pcs": len(members), "exceptions": sum(1 for a in members if a.usb_exception),
                      "legacy": sum(1 for a in members if not supports_usb2(a))})
    counts = {s: db.query(UsbGrant).filter(UsbGrant.state == s).count() for s in ("requested", "active")}
    since = now - 86400
    blocked = db.query(EndpointLog).filter(EndpointLog.category == "removable_storage", EndpointLog.event == "blocked",
                                           EndpointLog.occurred_at >= since).count()
    tamper = db.query(EndpointLog).filter(EndpointLog.category == "removable_storage",
                                          EndpointLog.event.in_(["tamper", "external"]),
                                          EndpointLog.occurred_at >= since).count()
    return {"rings": rings, "default_mode": default_mode(), "requested": counts["requested"],
            "active": counts["active"], "allowlist": db.query(UsbAllow).count(), "blocked_day": blocked,
            "tamper_day": tamper, "exceptions": sum(1 for a in agents if a.usb_exception),
            "legacy": sum(1 for a in agents if not supports_usb2(a))}


@router.put("/api/usb/policies/{ring}", dependencies=ADMIN_ONLY_DEPS)
def set_ring_policy(ring: str, req: RingPolicyReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    if req.mode not in MODES:
        raise HTTPException(status_code=400, detail="정책은 allow / readonly / block 중 하나여야 합니다.")
    if ring not in _rings(db):
        raise HTTPException(status_code=404, detail="배포 그룹을 찾을 수 없습니다.")
    m = _main()
    row = db.get(UsbRingPolicy, ring)
    before = row.mode if row else default_mode()
    if not row:
        row = UsbRingPolicy(ring=ring)
        db.add(row)
    row.mode, row.updated_by, row.updated_at = req.mode, actor["username"], time.time()
    db.flush()
    changed = []
    for a in db.query(Agent).filter(Agent.status == "active", Agent.ring == ring).all():
        if sync_base(db, a):
            a.usb_mode_applied = None if effective_mode(a) != a.usb_mode_applied else a.usb_mode_applied
            changed.append(a.machine_id)
    m.log_event(db, "console", f"저장장치 그룹 정책 [{ring}] {LABEL[before]} → {LABEL[req.mode]} "
                               f"(PC {len(changed)}대 변경) (by {actor['username']})")
    db.commit()
    _notify(changed)
    return {"ok": True, "ring": ring, "mode": req.mode, "changed": len(changed)}


def set_pc_mode(db: Session, a: Agent, mode: str | None, actor: dict) -> dict:
    """PC 예외 설정(mode) 또는 해제(None). 통제를 푸는 변경은 관리자만"""
    m = _main()
    before = base_mode(a)
    after = mode if mode is not None else ring_mode(db, a.ring)
    if mode is not None and mode not in MODES:
        raise HTTPException(status_code=400, detail="정책은 allow / readonly / block 중 하나여야 합니다.")
    if RANK[after] > RANK[before]:
        m._need_admin(actor, "저장장치 허용·읽기 전용으로 완화")
    a.usb_exception = mode is not None
    _set_base(a, after)
    a.usb_mode_applied = None if effective_mode(a) != a.usb_mode_applied else a.usb_mode_applied
    what = f"PC 예외 '{LABEL[after]}'" if mode is not None else f"그룹 정책 따르기 ('{LABEL[after]}')"
    m.log_event(db, "console", f"저장장치 {what} → {a.hostname} (by {actor['username']})")
    return {"ok": True, "mode": after, "exception": a.usb_exception}


@router.put("/api/usb/pc/{machine_id}", dependencies=ADMIN_DEPS)
def put_pc_mode(machine_id: str, req: PcModeReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    a = _agent(db, machine_id)
    out = set_pc_mode(db, a, req.mode, actor)
    db.commit()
    _notify([a.machine_id])
    return out


@router.get("/api/usb/pc/{machine_id}", dependencies=ADMIN_DEPS)
def get_pc(machine_id: str, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    a = _agent(db, machine_id)
    now = time.time()
    grants = (db.query(UsbGrant).filter(UsbGrant.machine_id == a.machine_id)
              .order_by(UsbGrant.id.desc()).limit(20).all())
    return {"machine_id": a.machine_id, "ring": a.ring, "ring_mode": ring_mode(db, a.ring), "base": base_mode(a),
            "effective": effective_mode(a, now), "exception": bool(a.usb_exception), "usb2": supports_usb2(a),
            "allow": _allow_for(db, a), "grants": [grant_row(g, actor, now) for g in grants],
            "state": json.loads(a.usb_state_json) if a.usb_state_json else None, "state_ts": a.usb_state_ts}


@router.get("/api/usb/allowlist", dependencies=ADMIN_DEPS)
def list_allow(db: Session = Depends(get_db)):
    hosts = {a.machine_id: a.hostname for a in db.query(Agent).all()}
    rows = db.query(UsbAllow).order_by(UsbAllow.id.desc()).all()
    return {"rows": [{"id": r.id, "vid": r.vid, "pid": r.pid, "serial": r.serial or "", "label": r.label or "",
                      "mode": r.mode, "scope": r.scope, "target": r.target or "",
                      "target_label": hosts.get(r.target, r.target) if r.scope == "pc" else r.target,
                      "note": r.note or "", "created_by": r.created_by, "created_at": r.created_at} for r in rows]}


def _scope_mids(db: Session, scope: str, target: str) -> list[str]:
    q = db.query(Agent.machine_id).filter(Agent.status == "active")
    if scope == "ring":
        q = q.filter(Agent.ring == target)
    elif scope == "pc":
        q = q.filter(Agent.machine_id == target)
    return [r[0] for r in q.all()]


@router.post("/api/usb/allowlist", dependencies=ADMIN_ONLY_DEPS)
def add_allow(req: AllowReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    if not (_HEX4.match(req.vid or "") and _HEX4.match(req.pid or "")):
        raise HTTPException(status_code=400, detail="VID·PID 는 16진수 4자리입니다 (예: 0781).")
    if not _SERIAL.match(req.serial or ""):
        raise HTTPException(status_code=400, detail="시리얼은 영문·숫자·_.- 128자 이내입니다.")
    if req.mode not in GRANT_MODES:
        raise HTTPException(status_code=400, detail="모드는 허용 또는 읽기 전용입니다.")
    if req.scope not in ("all", "ring", "pc"):
        raise HTTPException(status_code=400, detail="범위는 전체 · 그룹 · PC 중 하나입니다.")
    if req.scope == "ring" and req.target not in _rings(db):
        raise HTTPException(status_code=400, detail="배포 그룹을 선택하세요.")
    if req.scope == "pc":
        _agent(db, req.target)
    vid, pid, serial = req.vid.upper(), req.pid.upper(), (req.serial or "").upper()
    target = req.target if req.scope != "all" else ""
    dup = db.query(UsbAllow).filter(UsbAllow.vid == vid, UsbAllow.pid == pid, UsbAllow.serial == serial,
                                    UsbAllow.scope == req.scope, UsbAllow.target == target).first()
    if dup:
        raise HTTPException(status_code=409, detail="같은 장치·범위가 이미 승인 목록에 있습니다.")
    r = UsbAllow(vid=vid, pid=pid, serial=serial, label=_clean(req.label, 64), mode=req.mode, scope=req.scope,
                 target=target, note=_clean(req.note, 200), created_by=actor["username"], created_at=time.time())
    db.add(r)
    db.flush()
    what = f"{vid}:{pid}" + (f" S/N {serial}" if serial else " (같은 모델 전체)")
    _main().log_event(db, "console", f"승인 USB 추가 #{r.id} {what} {LABEL[req.mode]} · 범위 {req.scope} {target} "
                                     f"(by {actor['username']})")
    db.commit()
    mids = _scope_mids(db, req.scope, target)
    _notify(mids)
    return {"ok": True, "id": r.id, "targets": len(mids), "warn": "" if serial else
            "시리얼 없이 등록하면 같은 제조사·모델의 모든 장치가 허용됩니다."}


@router.delete("/api/usb/allowlist/{aid}", dependencies=ADMIN_ONLY_DEPS)
def del_allow(aid: int, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    r = db.get(UsbAllow, aid)
    if not r:
        raise HTTPException(status_code=404, detail="항목을 찾을 수 없습니다.")
    mids = _scope_mids(db, r.scope, r.target or "")
    _main().log_event(db, "console", f"승인 USB 삭제 #{r.id} {r.vid}:{r.pid} {r.serial or ''} (by {actor['username']})")
    db.delete(r)
    db.commit()
    _notify(mids)  # 이미 연결된 장치도 다시 평가 (USB-5)
    return {"ok": True, "targets": len(mids)}


@router.get("/api/usb/grants", dependencies=ADMIN_DEPS)
def list_grants(state: str = "", machine_id: str = "", limit: int = 300, db: Session = Depends(get_db),
                actor: dict = Depends(verify_admin)):
    now = time.time()
    q = db.query(UsbGrant)
    if state == "history":
        q = q.filter(UsbGrant.state.in_(["expired", "revoked", "rejected"]))
    elif state:
        q = q.filter(UsbGrant.state == state)
    if machine_id:
        q = q.filter(UsbGrant.machine_id == machine_id)
    rows = q.order_by(UsbGrant.id.desc()).limit(max(1, min(limit, 1000))).all()
    return {"rows": [grant_row(g, actor, now) for g in rows], "masked": actor.get("role") != "admin"}


def _check_grant(mode: str, minutes: int):
    if mode not in GRANT_MODES:
        raise HTTPException(status_code=400, detail="임시 허용 모드는 허용 또는 읽기 전용입니다.")
    if not GRANT_MIN <= int(minutes or 0) <= GRANT_MAX:
        raise HTTPException(status_code=400, detail="임시 허용 기간은 5분 ~ 7일 사이로 지정하세요.")


def create_grant(db: Session, a: Agent, mode: str, minutes: int, reason: str, actor: dict, now: float) -> UsbGrant:
    _check_grant(mode, minutes)
    g = UsbGrant(machine_id=a.machine_id, hostname=a.hostname, mode=mode, minutes=int(minutes), state="active",
                 source="console", reason=_clean(reason, 200), start=now, end=now + int(minutes) * 60,
                 decided_by=actor["username"], decided_at=now, created_at=now)
    db.add(g)
    db.flush()
    refresh_grant(db, a, now)
    _main().log_event(db, "console", f"저장장치 임시 {LABEL[mode]} {_dur(minutes)} → {a.hostname} (by {actor['username']})")
    return g


@router.post("/api/usb/grants", dependencies=ADMIN_DEPS)
def post_grants(req: GrantReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    _check_grant(req.mode, req.minutes)
    if not req.machine_ids:
        raise HTTPException(status_code=400, detail="PC를 선택하세요.")
    now = time.time()
    done = []
    for mid in dict.fromkeys(req.machine_ids):
        a = _agent(db, mid)
        create_grant(db, a, req.mode, req.minutes, req.reason, actor, now)
        done.append(a.machine_id)
    db.commit()
    _notify(done)
    return {"ok": True, "count": len(done), "end": now + req.minutes * 60}


@router.post("/api/usb/grants/{gid}/revoke", dependencies=ADMIN_DEPS)
def revoke(gid: int, req: DecideReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    g = db.get(UsbGrant, gid)
    if not g or g.state != "active":
        raise HTTPException(status_code=404, detail="사용 중인 임시 허용이 아닙니다.")
    now = time.time()
    g.state, g.note = "revoked", _clean(req.note, 200) or "관리자 회수"
    g.decided_by, g.decided_at = actor["username"], now
    if g.end and g.end > now:
        g.end = now
    a = db.get(Agent, g.machine_id)
    if a:
        refresh_grant(db, a, now)
    _main().log_event(db, "console", f"저장장치 임시 허용 즉시 회수 #{g.id} → {g.hostname} (by {actor['username']})")
    db.commit()
    _notify([g.machine_id])
    return {"ok": True}


@router.post("/api/usb/requests/{gid}/approve", dependencies=ADMIN_DEPS)
def approve(gid: int, req: DecideReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    g = db.get(UsbGrant, gid)
    if not g or g.state != "requested":
        raise HTTPException(status_code=404, detail="승인 대기 중인 요청이 아닙니다.")
    mode = req.mode or g.mode
    minutes = int(req.minutes or g.minutes)
    _check_grant(mode, minutes)
    now = time.time()
    g.mode, g.minutes, g.state = mode, minutes, "active"
    g.start, g.end = now, now + minutes * 60
    g.decided_by, g.decided_at, g.note = actor["username"], now, _clean(req.note, 200)
    a = db.get(Agent, g.machine_id)
    if a:
        refresh_grant(db, a, now)
    _main().log_event(db, "console", f"USB 사용 요청 승인 #{g.id} {LABEL[mode]} {_dur(minutes)} → {g.hostname} "
                                     f"(by {actor['username']})")
    db.commit()
    _notify([g.machine_id])
    return {"ok": True, "end": g.end}


@router.post("/api/usb/requests/{gid}/reject", dependencies=ADMIN_DEPS)
def reject(gid: int, req: DecideReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    g = db.get(UsbGrant, gid)
    if not g or g.state != "requested":
        raise HTTPException(status_code=404, detail="승인 대기 중인 요청이 아닙니다.")
    note = _clean(req.note, 200)
    if len(note) < 2:
        raise HTTPException(status_code=400, detail="거부 사유를 입력하세요 (임직원에게 표시됩니다).")
    g.state, g.note, g.decided_by, g.decided_at = "rejected", note, actor["username"], time.time()
    _main().log_event(db, "console", f"USB 사용 요청 거부 #{g.id} → {g.hostname} (by {actor['username']})")
    db.commit()
    _notify([g.machine_id])
    return {"ok": True}


@router.post("/api/usb/offline-codes", dependencies=ADMIN_DEPS)
def issue_code(req: OfflineReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    a = _agent(db, req.machine_id)
    if not supports_usb2(a):
        raise HTTPException(status_code=400, detail="에이전트 1.6.0 이상에서만 오프라인 코드를 쓸 수 있습니다.")
    if not a.usb_ocode_key:
        raise HTTPException(status_code=409, detail="이 PC는 아직 코드 키를 받지 않았습니다. PC가 한 번 연결된 뒤 발급하세요.")
    if len(_clean(req.reason, 200)) < 2:
        raise HTTPException(status_code=400, detail="발급 사유를 입력하세요.")
    now = time.time()
    try:
        nonce = secrets.randbelow(1 << 16)
        code = usb_code.encode(bytes.fromhex(a.usb_ocode_key), a.machine_id, req.mode, req.minutes, now, nonce)
    except usb_code.CodeError as e:
        raise HTTPException(status_code=400, detail=str(e))
    info = usb_code.decode(bytes.fromhex(a.usb_ocode_key), a.machine_id, code)
    row = UsbOfflineCode(machine_id=a.machine_id, hostname=a.hostname, mode=req.mode, minutes=req.minutes,
                         code_key=info["key"], reason=_clean(req.reason, 200), issued_by=actor["username"],
                         issued_at=now, valid_until=info["issued_at"] + usb_code.CODE_VALID_SEC)
    db.add(row)
    _main().log_event(db, "console", f"오프라인 코드 발급 → {a.hostname} ({LABEL[req.mode]} {_dur(req.minutes)}) "
                                     f"(by {actor['username']})")
    db.commit()
    return {"ok": True, "code": code, "valid_until": row.valid_until, "mode": req.mode, "minutes": req.minutes,
            "hostname": a.hostname}


@router.get("/api/usb/offline-codes", dependencies=ADMIN_DEPS)
def list_codes(machine_id: str = "", db: Session = Depends(get_db)):
    q = db.query(UsbOfflineCode)
    if machine_id:
        q = q.filter(UsbOfflineCode.machine_id == machine_id)
    rows = q.order_by(UsbOfflineCode.id.desc()).limit(200).all()
    now = time.time()
    return {"rows": [{"id": r.id, "machine_id": r.machine_id, "hostname": r.hostname, "mode": r.mode,
                      "minutes": r.minutes, "reason": r.reason, "issued_by": r.issued_by, "issued_at": r.issued_at,
                      "valid_until": r.valid_until, "used_at": r.used_at,
                      "state": "used" if r.used_at else ("expired" if (r.valid_until or 0) < now else "unused")}
                     for r in rows]}
