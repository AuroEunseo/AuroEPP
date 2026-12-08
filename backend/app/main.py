import asyncio
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import accounts, auth_ext, control_seq, drivers, hardware, packages, reg, reg_rules, rollouts, usb, wu
from .guards import RequestGuardMiddleware
from .catalog_sync import sync_catalog_database
from .database import BASE_DIR, SessionLocal, get_db, secure_data_dir
from .migrations import get_status, run_startup
from .models import (
    AccessLog,
    Agent,
    AgentCommand,
    EndpointLog,
    EventLog,
    KbRule,
    MaintWindow,
    Notification,
    Policy,
    RegistryChange,
    UpdateCatalog,
    UpdateObservation,
    UpdateRule,
    DriverPin,
    UsbAllow,
    UsbGrant,
    UsbRingPolicy,
)
from .schemas import (
    AccountCreateRequest,
    AccountRoleRequest,
    ScanRequest,
    CheckinRequest,
    CommandRequest,
    DecisionRequest,
    LoginRequest,
    PasswordChangeRequest,
    PolicySaveRequest,
    RegisterRequest,
    RingChangeRequest,
    RuleRequest,
    UsbStoragePolicyRequest,
)
from .security import (
    check_admin_ip,
    client_ip,
    current_admin,
    hash_token,
    require_admin_role,
    require_ready,
    verify_admin,
    verify_agent,
)
from .settings import (
    COMMAND_KEEP_DAYS,
    RECONNECT_WATCH_SEC,
    HISTORY_KEEP,
    ONLINE_WINDOW_SEC,
    PENDING_ALIVE_SEC,
    REGISTRY_CHANGE_KEEP,
    RETENTION_DAYS,
    UPDATE_RETENTION_DAYS,
    SERVER_CONFIG,
)

# 기능 업데이트 고정 버전 기본값 (서비스 종료된 버전에 고정되지 않도록 환경변수로 지정 가능)
DEFAULT_TARGET_RELEASE = os.getenv("AURORA_TARGET_RELEASE", "25H2").strip() or "25H2"
# 기존 DB에 남아 있는 지원 종료 버전 기본값 → DEFAULT_TARGET_RELEASE 로 자동 전환
LEGACY_TARGET_RELEASES = {"24H2"}

# 레지스트리 정책 경로 허용·금지·재확인 규칙은 reg_rules.py (에이전트와 같은 파일, v3.0 P2)
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
# 관리자 전용: 통제를 약화하거나(저장장치 허용·정책 변경) PC 신원을 바꾸는(승인·토큰 폐기·삭제) 기능
ADMIN_ONLY_DEPS = [Depends(require_admin_role), Depends(require_ready)]
OPERATOR_COMMANDS = {"scan", "install_all", "install_kb", "hide_kb", "unhide_kb"}  # 운영자도 보낼 수 있는 명령


def _need_admin(actor: dict, what: str) -> None:
    if actor.get("role") != "admin":
        raise HTTPException(status_code=403, detail=f"관리자 권한이 필요한 기능입니다 ({what}).")


def policy_hash(items: list) -> str:
    return hashlib.sha1(json.dumps(items, sort_keys=True).encode("utf-8")).hexdigest()[:12]


def log_event(db: Session, host: str, msg: str):
    db.add(EventLog(ts=time.time(), host=host, msg=msg[:500]))


def log_event_safe(host: str, msg: str) -> None:
    """요청 DB 세션 밖에서 기록 (실패해도 무시)"""
    try:
        with SessionLocal() as db:
            log_event(db, host, msg)
            db.commit()
    except Exception:  # noqa: BLE001
        pass


def notify_console_safe(level: str, category: str, title: str, message: str = "") -> None:
    """요청 DB 세션 밖에서 콘솔 알림 (실패해도 무시)"""
    try:
        with SessionLocal() as db:
            notify_console(db, level, category, title, message)
            db.commit()
    except Exception:  # noqa: BLE001
        pass


def _update_event_time(item: dict, fallback: float) -> float:
    try:
        return datetime.fromisoformat(str(item.get("date") or "")).timestamp()
    except (ValueError, OSError):
        return fallback


USB_MODES = ("allow", "readonly", "block")
USB_MODE_LABEL = {"allow": "허용", "readonly": "읽기 전용", "block": "차단"}
BOARD_SERIAL_PLACEHOLDERS = {"", "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "NONE", "N/A", "NOT APPLICABLE",
                             "BASE BOARD SERIAL NUMBER", "SYSTEM SERIAL NUMBER", "0", "00000000", "123456789"}
COMMAND_ACK_RESEND_SEC = 90  # 수신 확인이 없는 명령은 이 시간 뒤 다시 전달 (에이전트가 중복 실행을 막음)


def token_fingerprint(token_hash: str) -> str:
    return f"SHA256:{(token_hash or '')[:12]}"


def command_key(c: AgentCommand) -> str:
    """명령 고유 키 (SQLite 는 삭제된 ID 를 다시 쓸 수 있으므로 생성 시각과 함께 사용)"""
    return f"{c.id}:{int((c.created_at or 0) * 1000)}"


def effective_usb_mode(a: Agent) -> str:
    """지금 적용되는 저장장치 정책 = 기본(그룹 정책·PC 예외) + 진행 중 임시 허용 (v3.0 P3, usb.py)"""
    return usb.effective_mode(a)


def set_usb_mode(a: Agent, mode: str) -> None:
    """기본 정책 값만 바꾼다 (그룹 정책·PC 예외 판단은 usb.py)"""
    usb._set_base(a, mode)


def notify_console_once(db: Session, level: str, category: str, title: str, message: str = "",
                        machine_id: str = "", within_sec: int = 600) -> None:
    """같은 제목의 알림이 최근(within_sec) 이미 있으면 다시 만들지 않는다 (반복 알림 방지)"""
    recent = (
        db.query(Notification.id)
        .filter(Notification.title == title, Notification.ts > time.time() - within_sec)
        .first()
    )
    if not recent:
        notify_console(db, level, category, title, message, machine_id)


def notify_console_merge(db: Session, level: str, category: str, title: str, message: str = "",
                         machine_id: str = "", within_sec: int = 3600) -> None:
    """같은 제목의 확인하지 않은 알림이 최근에 있으면 새로 만들지 않고 '누적 N건'으로 합친다"""
    n = (
        db.query(Notification)
        .filter(Notification.title == title, Notification.ts > time.time() - within_sec)
        .order_by(Notification.id.desc())
        .first()
    )
    if not n:
        notify_console(db, level, category, title, message, machine_id)
        return
    m = re.match(r"^\[누적 (\d+)건\] ", n.message or "")
    count = (int(m.group(1)) if m else 1) + 1
    n.message = f"[누적 {count}건] {message}"[:1000]
    n.ts = time.time()


def notify_console(db: Session, level: str, category: str, title: str, message: str = "", machine_id: str = ""):
    """콘솔 알림 탭에 '확인 필요' 항목 추가 (관리자가 확인하면 삭제됨)"""
    db.add(
        Notification(
            ts=time.time(), level=level, category=category,
            title=title[:128], message=message[:1000], machine_id=machine_id or "",
        )
    )


def is_online(agent: Agent, now: float | None = None) -> bool:
    return ((now or time.time()) - (agent.last_seen or 0)) < ONLINE_WINDOW_SEC


# ==========================================
# 콘솔 접속 로그 (DB 준비 전 발생분은 메모리에 잠시 보관 후 기록)
# ==========================================
_access_buffer: list[dict] = []
_access_lock = threading.Lock()


def write_access_log(username: str, ip: str, action: str, ok: bool, detail: str = ""):
    with _access_lock:
        _access_buffer.append(
            {"ts": time.time(), "username": (username or "")[:64], "ip": ip, "action": action, "ok": ok,
             "detail": detail[:256]}
        )
    if get_status()["ready"]:
        flush_access_logs()


def flush_access_logs():
    with _access_lock:
        items = list(_access_buffer)
        _access_buffer.clear()
    if not items:
        return
    try:
        with SessionLocal() as db:
            for it in items:
                db.add(AccessLog(**it))
            db.commit()
    except Exception:
        with _access_lock:
            _access_buffer[:0] = items


# ==========================================
# 시작 시 데이터 준비 / 주기 작업
# ==========================================
def init_default_data():
    db = SessionLocal()
    try:
        wu = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate"

        def default_policy(days: int):
            return [
                {"path": wu, "name": "DeferQualityUpdates", "type": "DWORD", "value": 1 if days else 0},
                {"path": wu, "name": "DeferQualityUpdatesPeriodInDays", "type": "DWORD", "value": days},
                {"path": wu, "name": "ProductVersion", "type": "SZ", "value": "Windows 11"},
                {"path": wu, "name": "TargetReleaseVersion", "type": "DWORD", "value": 1},
                {"path": wu, "name": "TargetReleaseVersionInfo", "type": "SZ", "value": DEFAULT_TARGET_RELEASE},
                {"path": wu, "name": "ExcludeWUDriversInQualityUpdate", "type": "DWORD", "value": 1},
                {"path": wu + "\\AU", "name": "NoAutoRebootWithLoggedOnUsers", "type": "DWORD", "value": 1},
            ]

        for ring_name, defer_days in (("ring0", 0), ("ring1", 7)):
            if not db.query(Policy).filter(Policy.ring == ring_name).first():
                db.add(Policy(ring=ring_name, items_json=json.dumps(default_policy(defer_days))))

        # 지원 종료된 버전(24H2 등)에 고정된 기존 정책을 기본 대상 버전으로 이관
        # (의도적으로 유지하려면 AURORA_KEEP_TARGET_RELEASE=1 설정)
        if os.getenv("AURORA_KEEP_TARGET_RELEASE", "0") != "1":
            for pol in db.query(Policy).all():
                items = json.loads(pol.items_json or "[]")
                changed_from = None
                for it in items:
                    val = str(it.get("value", "")).upper()
                    if (
                        it.get("name") == "TargetReleaseVersionInfo"
                        and val in LEGACY_TARGET_RELEASES
                        and val != DEFAULT_TARGET_RELEASE.upper()
                    ):
                        changed_from = it.get("value")
                        it["value"] = DEFAULT_TARGET_RELEASE
                if changed_from is not None:
                    pol.items_json = json.dumps(items, ensure_ascii=False)
                    log_event(
                        db, "server",
                        f"{pol.ring} 정책의 고정 버전 {changed_from} → {DEFAULT_TARGET_RELEASE} 자동 변경 (지원 종료 버전)",
                    )
        db.flush()
        # v3.0 P3: PC별 저장장치 정책 → 그룹 정책 + PC 예외 (처음 한 번, 적용 결과는 그대로)
        usb.migrate(db)
        db.commit()
    finally:
        db.close()


def cleanup_old_records():
    """30일 운영 로그와 90일 Windows Update 이력을 정리하고 만료 명령·세션을 제거"""
    now = time.time()
    cutoff = now - RETENTION_DAYS * 86400
    with SessionLocal() as db:
        db.query(EventLog).filter(EventLog.ts < cutoff).delete(synchronize_session=False)
        db.query(AccessLog).filter(AccessLog.ts < cutoff).delete(synchronize_session=False)
        db.query(Notification).filter(Notification.ts < cutoff).delete(synchronize_session=False)
        db.query(EndpointLog).filter(EndpointLog.occurred_at < cutoff).delete(synchronize_session=False)
        update_cutoff = now - UPDATE_RETENTION_DAYS * 86400
        db.query(UpdateObservation).filter(UpdateObservation.observed_at < update_cutoff).delete(synchronize_session=False)
        # 명령 대기열: COMMAND_KEEP_DAYS 동안 한 번도 켜지지 않은 PC의 명령은 만료 처리
        expired = (
            db.query(AgentCommand)
            .filter(AgentCommand.created_at < now - COMMAND_KEEP_DAYS * 86400)
            .all()
        )
        for c in expired:
            host = c.agent.hostname if c.agent else c.machine_id
            reason = "PC가 켜지지 않음" if c.status == "queued" else "에이전트 수신 확인 없음"
            log_event(db, host, f"대기 명령 만료 [{c.cmd_type}] ({COMMAND_KEEP_DAYS}일 동안 {reason})")
            packages.on_command_expired(db, c)
            wu.on_command_expired(db, c)
            db.delete(c)
        packages.cleanup(db)
        wu.cleanup(db, now)
        reg.cleanup(db, now)
        usb.cleanup(db, now)
        drivers.cleanup(db, now)
        hardware.cleanup(db, now)
        db.commit()
    accounts.purge_expired_sessions()
    # 보관 기간이 지난 DB 백업도 함께 정리 (서버를 오래 재시작하지 않아도 기간을 넘기지 않도록)
    from .migrations import prune_backups

    prune_backups()


def warm_load():
    with SessionLocal() as db:
        db.query(Agent).count()
    flush_access_logs()


def _periodic_worker():
    """준비 완료 후: 1시간마다 로그 정리, 6시간마다 업데이트 카탈로그 수집"""
    last_catalog = 0.0
    while True:
        if get_status()["ready"]:
            try:
                cleanup_old_records()
                flush_access_logs()
            except Exception:
                pass
            if time.time() - last_catalog > 6 * 3600:
                last_catalog = time.time()
                try:
                    with SessionLocal() as db:
                        sync_catalog_database(db, fetch_online=True)
                except Exception:
                    pass
            time.sleep(3600)
        else:
            time.sleep(2)


def _presence_worker():
    """재부팅 명령 후 재연결 확인: 기한 안에 다시 연결되지 않으면 콘솔 알림"""
    while True:
        time.sleep(30)
        if not get_status()["ready"]:
            continue
        try:
            now = time.time()
            with SessionLocal() as db:
                overdue = (
                    db.query(Agent)
                    .filter(Agent.reconnect_watch_until.isnot(None), Agent.reconnect_watch_until < now)
                    .all()
                )
                for a in overdue:
                    mins = int((now - (a.reconnect_watch_since or now)) // 60)
                    notify_console(
                        db, "warn", "agent", f"재부팅 후 재연결되지 않음: {a.hostname}",
                        f"재부팅 명령 전달 후 {mins}분이 지났지만 에이전트가 다시 연결되지 않았습니다. "
                        "PC 전원, 네트워크, 'AuroraUpdateAgent' 서비스 상태를 확인하세요. "
                        "(연결되면 자동으로 '재연결 완료' 알림이 표시됩니다)",
                        a.machine_id,
                    )
                    log_event(db, a.hostname, f"재부팅 후 {mins}분 동안 재연결 없음")
                    a.reconnect_watch_until = None  # 알림은 1회만, since 는 유지해 늦은 재연결도 감지
                # 저장장치 임시 허용 기간 종료 · 오래된 요청 자동 종료 (PC도 만료 시각을 보관해 스스로 복귀)
                expired_mids = usb.expire(db, now)
                db.commit()
                for mid in expired_mids:
                    notify_agent_realtime(mid, "policy")
        except Exception:
            pass
        rollouts.tick_safe()  # v3.0 P6 단계 배포: 일정 시작 · 단계 판정 · 재시도 (30초마다)


_DATA_DIR_WARNING = ""
_SIGNING_KEY_EXISTED = True
KEY_STATE_FILE = os.path.join(BASE_DIR, "key_state.json")


def _check_signing_key(db: Session) -> None:
    """서명 키가 바뀌었는지 확인 (서버 재설치·키 분실 시 기존 PC가 모든 정책·명령을 거부하게 됨)"""
    fp = packages.signing_fingerprint()
    try:
        with open(KEY_STATE_FILE, "r", encoding="utf-8") as f:
            prev = json.load(f).get("signing_fp", "")
    except (OSError, ValueError):
        prev = ""
    active = db.query(func.count(Agent.machine_id)).filter(Agent.status == "active").scalar() or 0
    if active and ((prev and prev != fp) or (not prev and not _SIGNING_KEY_EXISTED)):
        notify_console(
            db, "error", "security", "서버 서명 키가 새로 만들어졌습니다",
            f"관리 중인 PC {active}대는 이전 서명 키를 고정하고 있어 정책·명령·프로그램 배포를 거부합니다. "
            "백업해 둔 signing.key(서버 데이터 폴더)를 복원한 뒤 서버를 다시 시작하세요. "
            "복원할 수 없다면 각 PC의 에이전트 앱 [서버 연결 관리 › 서버 키 다시 고정]을 관리자 권한으로 실행해야 합니다.",
        )
        log_event(db, "server", f"서명 키 변경 감지: {prev[:12] or '(기록 없음)'} → {fp[:12]}")
    try:
        with open(KEY_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({"signing_fp": fp, "checked": time.time()}, f)
    except OSError:
        pass


def _startup_sequence():
    run_startup(
        warning=_DATA_DIR_WARNING,
        post_steps=[
            ("seed", "기본 배포 정책을 확인하는 중입니다...", init_default_data),
            ("cleanup", f"{RETENTION_DAYS}일이 지난 로그를 정리하는 중입니다...", cleanup_old_records),
            ("load", "PC 목록을 불러오는 중입니다...", warm_load),
        ]
    )
    st = get_status()
    if st["ready"]:
        with SessionLocal() as db:
            try:
                _check_signing_key(db)
            except Exception:  # noqa: BLE001
                pass
            back = control_seq.check_clock_on_start()
            if back:
                notify_console(
                    db, "warn", "system", "서버 시계가 과거로 이동했습니다",
                    f"서버 PC 시계가 마지막 실행 때보다 약 {int(back // 60)}분 이르게 맞춰져 있습니다. "
                    "에이전트 1.3 이상은 서명 일련번호로 판단해 정상 동작하지만, 1.2 에이전트는 그 시간만큼 "
                    "정책·명령을 거부할 수 있습니다. 시계(시간 동기화) 설정을 확인하세요.",
                )
            if st["rebuilt_tables"]:
                notify_console(
                    db, "info", "system", "DB 구조가 갱신되었습니다",
                    f"갱신된 테이블: {', '.join(st['rebuilt_tables'])} / 백업: {os.path.basename(st['backup_file'])}",
                )
            db.commit()


# ==========================================
# 실시간 에이전트 알림 스트림 큐 (SSE)
# ==========================================
# machine_id -> (이벤트 루프, 큐). 동기 API(스레드풀)에서도 안전하게 넣을 수 있도록 루프를 함께 보관.
# 큐의 알림은 에이전트에 1회 전달되면 즉시 사라지며, 연결 종료·토큰 폐기·삭제 시 항목 자체를 정리한다.
AGENT_STREAMS: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = {}


def _queue_put(q: asyncio.Queue, msg: dict):
    try:
        q.put_nowait(msg)
    except asyncio.QueueFull:
        # 에이전트는 이벤트 종류와 무관하게 '즉시 체크인'만 하므로 밀린 알림은 버려도 무방
        pass


def notify_agent_realtime(machine_id: str, event_type: str = "sync"):
    entry = AGENT_STREAMS.get(machine_id)
    if not entry:
        return
    loop, q = entry
    msg = {"type": event_type, "ts": time.time()}
    try:
        loop.call_soon_threadsafe(_queue_put, q, msg)
    except RuntimeError:
        AGENT_STREAMS.pop(machine_id, None)


def close_agent_stream(machine_id: str):
    """토큰 폐기/거부/삭제 시 열려 있는 스트림을 종료하고 메모리에서 제거"""
    entry = AGENT_STREAMS.pop(machine_id, None)
    if entry:
        loop, q = entry
        try:
            loop.call_soon_threadsafe(_queue_put, q, {"type": "close"})
        except RuntimeError:
            pass


def _verify_stream_agent(machine_id: str, raw_token: str) -> bool:
    """짧은 세션으로 검증만 하고 즉시 반환 (스트림이 DB 연결을 붙잡지 않도록)"""
    with SessionLocal() as db:
        agent = db.query(Agent).filter(Agent.machine_id == machine_id).first()
        return bool(
            agent
            and agent.status == "active"
            and raw_token
            and secrets.compare_digest(agent.token_hash, hash_token(raw_token))
        )


def notify_ring_realtime(db: Session, ring: str, event_type: str = "policy"):
    targets = (
        db.query(Agent).filter(Agent.status == "active").all()
        if ring == "*"
        else db.query(Agent).filter(Agent.status == "active", Agent.ring == ring).all()
    )
    for a in targets:
        notify_agent_realtime(a.machine_id, event_type)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _DATA_DIR_WARNING, _SIGNING_KEY_EXISTED
    _DATA_DIR_WARNING = secure_data_dir()
    _SIGNING_KEY_EXISTED = os.path.exists(packages.SIGNING_KEY_FILE)
    accounts.init_accounts_db()
    auth_ext.init_db()  # v3.0 P6: 2단계 인증 · 운영자 관리 범위 (계정 DB)
    threading.Thread(target=_startup_sequence, daemon=True).start()
    threading.Thread(target=_periodic_worker, daemon=True).start()
    threading.Thread(target=_presence_worker, daemon=True).start()
    print("=" * 60)
    print("  AURORA Endpoint Control Server 가동됨")
    print(f"  주소: http://{SERVER_CONFIG['host']}:{SERVER_CONFIG['port']}  (설정: server_config.json)")
    if os.path.exists(accounts.INITIAL_PASSWORD_FILE):
        print(f"  최초 관리자 계정 정보: {accounts.INITIAL_PASSWORD_FILE}")
    print("=" * 60)
    yield


app = FastAPI(title="AURORA Endpoint Control API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

# 콘솔 화면은 같은 서버가 제공하므로(같은 출처) 교차 출처 호출은 기본 차단.
# 다른 주소에서 API 를 써야 할 때만 server_config.json 의 cors_origins 에 명시한다.
if SERVER_CONFIG.get("cors_origins"):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=SERVER_CONFIG["cors_origins"],
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type", "X-Session-Token", "X-File-Name"],
    )

SECURITY_HEADERS = {
    # React 화면은 인라인 style 속성을 쓰므로 style-src 에만 'unsafe-inline' 허용 (스크립트는 같은 출처만)
    # 화면 글꼴은 콘솔 정적 파일에 포함 — 외부 출처(Google Fonts)를 열지 않는다
    "content-security-policy": "default-src 'self'; script-src 'self'; "
                               "style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
                               "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("cache-control", "no-store")
    if SERVER_CONFIG.get("tls"):
        resp.headers.setdefault("strict-transport-security", "max-age=31536000")
    return resp

# v3.0 P6 운영자 관리 범위(C7): 범위 밖 PC 요청은 404, 응답 목록에서 제외
app.add_middleware(auth_ext.ScopeMiddleware)
# 본문 크기 상한·Range 제거·정적 경로 방어 (가장 바깥에서 먼저 실행되도록 마지막에 등록)
app.add_middleware(RequestGuardMiddleware)

# 프로그램 배포 API (SPA 기본 경로보다 먼저 등록해야 함)
app.include_router(packages.router)
app.include_router(wu.router)
app.include_router(reg.router)
app.include_router(usb.router)
app.include_router(drivers.router)
app.include_router(hardware.router)
app.include_router(rollouts.router)
app.include_router(auth_ext.router)


# ==========================================
# 0. 상태 확인 (로그인 전/후 공용)
# ==========================================
@app.get("/api/health")
def health():
    st = get_status()
    return {"ok": True, "ready": st["ready"]}


# ==========================================
# 1. 에이전트 통신 API (무인 등록, 체크인, 실시간 스트림, 종료 보고)
# ==========================================

_register_hits: dict[str, list[float]] = {}
_register_lock = threading.Lock()


def _register_guard(db: Session, request: Request, ip: str, x_enroll_key: str) -> None:
    """새 등록(또는 새 토큰 재등록) 요청 남용 방지: 등록 키 · IP별 빈도 · 승인 대기 상한"""
    key = SERVER_CONFIG.get("enrollment_key") or ""
    if key and not secrets.compare_digest(key.encode(), (x_enroll_key or "").encode()):
        notify_console_once(db, "warn", "security", f"등록 키 불일치: {ip}",
                            f"등록 키가 없거나 다른 에이전트 등록 요청을 거부했습니다 (요청 IP {ip}). "
                            "정상 PC라면 에이전트 설치 시 등록 키(agent_config.json 의 enroll_key)를 확인하세요.",
                            within_sec=3600)
        db.commit()
        raise HTTPException(status_code=403, detail="등록 키가 올바르지 않습니다. 관리자에게 문의하세요.")
    now = time.time()
    with _register_lock:
        hits = [t for t in _register_hits.get(ip, []) if now - t < 60]
        if len(hits) >= SERVER_CONFIG.get("register_per_min", 20):
            _register_hits[ip] = hits
            raise HTTPException(status_code=429, detail="등록 요청이 너무 많습니다. 잠시 후 다시 시도하세요.")
        hits.append(now)
        _register_hits[ip] = hits
        if len(_register_hits) > 5000:
            for k in [k for k, v in _register_hits.items() if not v or now - v[-1] > 60]:
                _register_hits.pop(k, None)
    pending = db.query(func.count(Agent.machine_id)).filter(Agent.status == "pending").scalar() or 0
    if pending >= SERVER_CONFIG.get("max_pending", 200):
        notify_console_once(db, "warn", "security", "승인 대기 PC 상한 도달",
                            f"승인 대기 PC가 {pending}대로 상한에 도달해 새 등록 요청을 받지 않습니다. "
                            "승인 대기 목록에서 불필요한 요청을 거부하거나 일괄 정리하세요.", within_sec=3600)
        db.commit()
        raise HTTPException(status_code=429, detail="승인 대기 PC가 너무 많아 등록을 받을 수 없습니다.")


@app.post("/api/agents/register", dependencies=[Depends(require_ready)])
def register_agent(req: RegisterRequest, request: Request, db: Session = Depends(get_db),
                   x_enroll_key: str = Header(default="")):
    """에이전트 PC가 자체 생성한 토큰 + PC이름 + OS버전을 전송해 등록 요청 (승인 대기 중 15초마다 반복)"""
    t_hash = hash_token(req.agent_token)
    # 화면에는 토큰 대신 지문(토큰 SHA-256 앞 12자리)만 표시 — 에이전트 앱의 '토큰 지문'과 대조
    preview = token_fingerprint(t_hash)
    ip = client_ip(request)

    agent = db.query(Agent).filter(Agent.machine_id == req.machine_id).first()
    if agent:
        if agent.status == "rejected":
            agent.last_seen = time.time()  # 거부 목록에서도 '응답 중'인지 확인할 수 있도록 갱신
            agent.ip = ip
            db.commit()
            raise HTTPException(status_code=403, detail="관리자에 의해 등록이 거부된 PC입니다.")
        if agent.status == "active" and agent.token_hash == t_hash:
            agent.last_seen = time.time()
            agent.ip = ip
            db.commit()
            # 서버 서명 공개키: 에이전트가 처음 받은 값을 고정해 프로그램 배포 명령 검증에 사용
            return {"status": "active", "ring": agent.ring, "signing_pubkey": packages.public_key_b64()}
        if agent.status == "pending" and agent.token_hash == t_hash:
            # 승인 대기 중 주기적 재요청: 응답 시각만 갱신 (승인 시 '통신 확인'에 사용)
            agent.last_seen = time.time()
            agent.ip = ip
            agent.hostname = req.hostname
            db.commit()
            return {"status": "pending", "message": "콘솔 관리자의 승인을 기다리는 중입니다."}

        if agent.status == "active":
            # 활성 PC의 토큰은 등록 요청만으로 바꾸지 않는다 (토큰 소유 증명 없이 관리 상태를 뺏기지 않도록)
            # PC 재설치 등 정상적인 경우: 관리자가 콘솔에서 [토큰 폐기] 후 다시 승인
            log_event(db, req.hostname, f"활성 PC에 다른 토큰으로 등록 요청 거부 (요청 IP {ip})")
            notify_console_once(
                db, "warn", "security", f"다른 토큰으로 등록 시도: {agent.hostname}",
                f"이미 관리 중인 PC(machine_id 동일)에 다른 인증 토큰으로 등록 요청이 들어왔습니다 (요청 IP {ip}). "
                "에이전트를 다시 설치한 경우라면 PC 상세에서 [토큰 폐기] 후 승인하세요. 아니라면 무시하세요.",
                agent.machine_id, within_sec=3600,
            )
            db.commit()
            raise HTTPException(status_code=409, detail="이미 다른 토큰으로 등록된 PC입니다. 관리자에게 토큰 폐기를 요청하세요.")

        _register_guard(db, request, ip, x_enroll_key)
        was_active = False
        agent.hostname = req.hostname
        agent.os_name = req.os_name
        agent.os_build = req.os_build
        agent.ip = ip
        agent.token_hash = t_hash
        agent.token_preview = preview
        agent.agent_ver = req.agent_ver
        agent.status = "pending"
        agent.last_seen = time.time()
        log_event(db, req.hostname, f"에이전트 재등록 요청 (토큰: {preview})")
        notify_console(
            db, "warn" if was_active else "info", "register",
            f"재등록 요청: {req.hostname}",
            "등록된 PC가 새 토큰으로 재등록을 요청했습니다. 본인 PC가 맞는지 확인 후 승인하세요."
            if was_active else "승인 대기 PC 목록에서 확인하세요.",
            req.machine_id,
        )
        if was_active:
            close_agent_stream(req.machine_id)
    else:
        _register_guard(db, request, ip, x_enroll_key)
        agent = Agent(
            machine_id=req.machine_id,
            hostname=req.hostname,
            ip=ip,
            os_name=req.os_name,
            os_build=req.os_build,
            token_hash=t_hash,
            token_preview=preview,
            status="pending",
            ring="ring1",
            agent_ver=req.agent_ver,
            last_seen=time.time(),
        )
        db.add(agent)
        log_event(db, req.hostname, f"신규 PC 등록 대기 ({req.os_name} / {req.os_build})")
        # 여러 대가 한꺼번에 등록을 요청해도 알림은 1건으로 합쳐서 표시 (최근 요청 PC 표시)
        notify_console_merge(db, "info", "register", "신규 PC 등록 요청",
                             f"최근 요청: {req.hostname} ({req.os_name} / {req.os_build} · {ip}) — 승인 대기 PC 목록에서 확인하세요.",
                             req.machine_id)

    db.commit()
    return {"status": "pending", "message": "콘솔 관리자의 승인을 기다리는 중입니다."}


def _hist_key(h: dict) -> tuple:
    return (h.get("id") or h.get("kb") or h.get("title") or "", h.get("date") or "", h.get("op"))


def _fmt_duration(sec: float) -> str:
    sec = int(max(0, sec))
    if sec < 120:
        return f"{sec}초"
    if sec < 7200:
        return f"{sec // 60}분"
    if sec < 172800:
        return f"{sec // 3600}시간"
    return f"{sec // 86400}일"


def _track_reconnect(db: Session, agent: Agent, req: CheckinRequest, now: float):
    """체크인 시 재연결/재부팅 여부를 판별해 이벤트·알림을 남긴다 (콘솔 자동 재연결 확인)"""
    prev_seen = agent.last_seen or 0
    prev_boot = agent.boot_ts
    was_offline = now - prev_seen > ONLINE_WINDOW_SEC
    rebooted = bool(req.boot_ts and prev_boot and req.boot_ts - prev_boot > 60)

    if req.boot_ts:
        agent.boot_ts = req.boot_ts
    if req.service_started_at:
        agent.service_started_at = req.service_started_at

    if agent.reconnect_watch_since and (
        (req.boot_ts and req.boot_ts > agent.reconnect_watch_since - 5) or req.first_checkin
    ):
        notify_console(
            db, "info", "agent", f"재부팅 후 재연결 완료: {agent.hostname}",
            f"재부팅 명령 후 {_fmt_duration(now - agent.reconnect_watch_since)} 만에 다시 연결되었습니다.",
            agent.machine_id,
        )
        agent.reconnect_watch_since = None
        agent.reconnect_watch_until = None

    if req.first_checkin or was_offline:
        reason = "PC 부팅 후" if rebooted else ("에이전트 서비스 재시작 후" if req.first_checkin else "네트워크 복구 후")
        gap = f" (오프라인 {_fmt_duration(now - prev_seen)})" if prev_seen and was_offline else ""
        log_event(db, req.hostname or agent.hostname, f"재연결됨: {reason}{gap}")


def _merge_history(stored: list, incoming: list, replace: bool) -> list:
    """설치(op=1)/제거(op=2) 이력만 보관, 날짜 내림차순 최대 HISTORY_KEEP 건"""
    incoming = [h for h in incoming if h.get("op") in (1, 2)]
    merged = {} if replace else {_hist_key(h): h for h in stored}
    for h in incoming:
        merged[_hist_key(h)] = h
    return sorted(merged.values(), key=lambda h: h.get("date") or "", reverse=True)[:HISTORY_KEEP]


def _reg_path_ok(path: str) -> bool:
    """변경 기록·롤백 경로 검사 (HKLM 경로 또는 'HKU\\<SID>\\경로'), 보호 경로는 거부 (v3.0 P2)"""
    try:
        hive, _sid, p = reg_rules.split_hku(path)
    except reg_rules.RuleError:
        return False
    return reg_rules.classify(hive, p)[0] != "deny"


def _store_reg_changes(db: Session, agent: Agent, changes: list[dict]):
    added = 0
    for ch in changes[:200]:
        cid = str(ch.get("cid") or "")[:64]
        path = str(ch.get("path") or "")
        if not cid or not _reg_path_ok(path):
            continue
        if db.query(RegistryChange.id).filter(RegistryChange.cid == cid).first():
            continue
        db.add(
            RegistryChange(
                machine_id=agent.machine_id,
                cid=cid,
                ts=float(ch.get("ts") or time.time()),
                source=str(ch.get("source") or "policy")[:16],
                policy_hash=str(ch.get("policy_hash") or "")[:32],
                path=path[:512],
                name=str(ch.get("name") or "")[:256],
                op=str(ch.get("op") or "set")[:16],
                old_exists=bool(ch.get("old_exists")),
                old_type=ch.get("old_type"),
                old_value=json.dumps(ch.get("old_value"), ensure_ascii=False),
                new_exists=bool(ch.get("new_exists", True)),
                new_type=ch.get("new_type"),
                new_value=json.dumps(ch.get("new_value"), ensure_ascii=False),
            )
        )
        added += 1
    if added:
        db.flush()
        keep_ids = [
            r.id
            for r in db.query(RegistryChange.id)
            .filter(RegistryChange.machine_id == agent.machine_id)
            .order_by(RegistryChange.ts.desc())
            .limit(REGISTRY_CHANGE_KEEP)
            .all()
        ]
        db.query(RegistryChange).filter(
            RegistryChange.machine_id == agent.machine_id, ~RegistryChange.id.in_(keep_ids)
        ).delete(synchronize_session=False)


RESULT_CATEGORY = {"policy": "policy", "reg_tamper": "security", "reg_rollback": "rollback", "security_check": "security",
                   "control_signature": "security", "endpoint_queue": "security", "dlp_audit": "security",
                   "security_log": "security",
                   "usb_storage_policy": "security"}
RESULT_TITLE = {
    "policy": "정책 적용 실패",
    "reg_tamper": "레지스트리 정책 반복 변조",
    "control_signature": "서명 검증 실패 — 정책·명령 적용 거부",
    "endpoint_queue": "장치 기록 대기열 경고",
    "dlp_audit": "파일 반출 감사 경고",
    "security_log": "Windows 보안 로그 크기 설정 실패",
    "usb_storage_policy": "저장장치 정책 적용 실패",
    "security_check": "에이전트 보안 점검 경고",
    "reg_rollback": "레지스트리 롤백",
    "update": "업데이트 작업 실패",
    "install_all": "업데이트 설치 실패",
    "single_kb": "KB 단독 작업 실패",
    "reboot": "원격 재부팅 실패",
    "shutdown": "원격 종료 실패",
    "history_full": "전체 이력 조회 실패",
}


ENDPOINT_CATEGORIES = {"network", "removable_storage", "file_transfer"}
TAMPER_LABEL = {"policy": "저장장치 정책 키 값 삭제·변경", "device_enabled": "차단한 USB 장치를 다시 사용으로 변경",
                "readonly_cleared": "읽기 전용 디스크의 쓰기 금지 해제", "device_error": "장치 오류 상태",
                "readonly_external": "AuroEPP 가 걸지 않은 읽기 전용"}


def _store_endpoint_events(db: Session, agent: Agent, items: list, now: float) -> None:
    """장치·네트워크·파일 반출 기록 저장 (재전송된 같은 기록은 한 번만)"""
    uids = [str(i.get("uid"))[:40] for i in items if isinstance(i, dict) and i.get("uid")]
    seen = set()
    if uids:
        seen = {r[0] for r in db.query(EndpointLog.event_uid).filter(
            EndpointLog.machine_id == agent.machine_id, EndpointLog.event_uid.in_(uids)).all()}
    blocked = []
    tampered = []
    writes = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        category = str(item.get("category") or "")[:32]
        event = str(item.get("event") or "")[:32]
        if category not in ENDPOINT_CATEGORIES or not event:
            continue
        uid = str(item.get("uid") or "")[:40] or None
        if uid and uid in seen:
            continue
        if uid:
            seen.add(uid)
        details = item.get("details") if isinstance(item.get("details"), dict) else {}
        try:
            ts = float(item.get("ts") or now)
        except (TypeError, ValueError):
            ts = now
        db.add(EndpointLog(
            machine_id=agent.machine_id, hostname=agent.hostname, category=category, event=event,
            event_uid=uid, details_json=json.dumps(details, ensure_ascii=False)[:4000], occurred_at=ts,
        ))
        if category == "removable_storage" and event == "blocked":
            blocked.append(str(details.get("model") or "저장장치"))
        if category == "removable_storage" and event in ("tamper", "external"):
            tampered.append((event, details))
        if category == "file_transfer" and event == "write":
            writes += int(details.get("count") or 1)
    if blocked:
        notify_console_once(
            db, "warn", "security", f"저장장치 차단: {agent.hostname}",
            f"차단 정책이 적용된 PC에 저장장치가 연결되어 차단했습니다: {', '.join(blocked[:3])}", agent.machine_id,
        )
    if writes:
        log_event(db, agent.hostname, f"이동식 저장장치 파일 쓰기 {writes}건 기록 (장치 보안 › 파일 반출 기록)")
    # v3.0 P3 (U5): 정책 변조는 즉시 되돌린 뒤 보고, 외부 제품 차단 의심은 확인 요청
    for event, d in tampered[:5]:
        what = TAMPER_LABEL.get(str(d.get("what")), str(d.get("what") or ""))
        target = d.get("label") or d.get("name") or d.get("key") or ""
        if event == "tamper":
            notify_console_once(db, "error", "security", f"저장장치 정책 변조 감지: {agent.hostname}",
                                f"{what}{f' ({target})' if target else ''} — 에이전트가 즉시 회사 정책으로 되돌렸습니다. "
                                "PC 관리자 권한 사용 여부를 확인하세요.", agent.machine_id, within_sec=600)
        else:
            notify_console_once(db, "warn", "security", f"외부 제품 차단 의심: {agent.hostname}",
                                f"AuroEPP 판정은 허용인데 장치를 쓸 수 없습니다: {what}{f' ({target})' if target else ''}. "
                                "Kaspersky 장치 제어 정책이 바뀌었는지 협력업체에 확인하세요 (AuroEPP 는 다른 제품 설정을 "
                                "바꾸지 않습니다).", agent.machine_id, within_sec=3600)


@app.post("/api/agents/checkin", dependencies=[Depends(require_ready)])
def agent_checkin(
    req: CheckinRequest,
    request: Request,
    agent: Agent = Depends(verify_agent),
    db: Session = Depends(get_db),
):
    """승인된 에이전트의 정기/즉시 상태 보고 및 명령/정책 수신"""
    now = time.time()
    _track_reconnect(db, agent, req, now)
    agent.hostname = req.hostname
    if req.os_name:
        agent.os_name = req.os_name
    if req.os_build:
        agent.os_build = req.os_build
    agent.ip = client_ip(request)

    agent.last_seen = now
    if not (agent.token_preview or "").startswith("SHA256:"):
        agent.token_preview = token_fingerprint(agent.token_hash)  # 이전 버전의 토큰 일부 표시 제거
    agent.applied_hash = req.applied_hash
    agent.reboot_required = req.reboot_required
    agent.hotfix = req.hotfix
    agent.agent_ver = req.agent_ver

    if req.mac_addr:
        agent.mac_addr = req.mac_addr
    if req.cpu_info:
        agent.cpu_info = req.cpu_info
    if req.ram_gb:
        agent.ram_gb = req.ram_gb

    if req.reg_changes:
        _store_reg_changes(db, agent, req.reg_changes)
    if req.software is not None:
        agent.software_json = json.dumps(req.software[:3000], ensure_ascii=False)
        agent.software_ts = now
    if req.pkg_detect is not None:
        packages.ingest_detect(agent, req.pkg_detect)  # v3.0 P6 감지 규칙(파일·레지스트리) 결과

    serial = (req.board_serial or "").strip()[:128]
    if serial and serial.upper() not in BOARD_SERIAL_PLACEHOLDERS:
        agent.board_serial = serial
    elif serial and not agent.board_serial:
        agent.board_serial = "미기록"  # 제조사가 메인보드 시리얼을 기록하지 않은 PC

    _store_endpoint_events(db, agent, req.endpoint_events[:300], now)
    usb.ingest(db, agent, req, now)  # v3.0 P3: USB 사용 요청 · 오프라인 코드 사용 · 장치 판정 요약
    if req.drivers is not None:
        drivers.ingest(db, agent, req.drivers, now)  # v3.0 P4: 드라이버 인벤토리 · 문제 장치
    if req.hw is not None:
        hardware.ingest(db, agent, req.hw, now)  # v3.0 P5: 하드웨어 자산 · 부품 변경 · 디스크 경고

    for r in req.results:
        rtype = str(r.get("type"))
        ok = bool(r.get("ok"))
        out = str(r.get("out", ""))
        if rtype == "drv_rollback":
            drivers.on_result(db, agent, r, now)
            log_event(db, agent.hostname, f"{'OK' if ok else 'FAIL'} [drv_rollback #{r.get('ref')}] {out[:200]}")
            continue
        if rtype == "reg_query":
            reg.ingest_query_result(db, agent, r, now)  # 조회 결과는 값 표로 저장 (로그에는 요약만)
            log_event(db, agent.hostname, f"{'OK' if ok else 'FAIL'} [reg_query #{r.get('qid')}] "
                                          f"{len(r.get('values') or [])}건 {out[:120]}")
            continue
        if rtype == "usb_storage_policy":
            mode = str(r.get("mode") or ("block" if agent.usb_storage_blocked else "allow"))
            agent.usb_mode_applied = mode if ok else None
            agent.usb_apply_msg = "" if ok else out[:256]
            agent.usb_storage_applied = (mode == "block") if ok else None
        log_event(db, agent.hostname, f"{'OK' if ok else 'FAIL'} [{rtype}]: {out}")

        if rtype == "reg_rollback" and r.get("ref"):
            ch = db.query(RegistryChange).filter(
                RegistryChange.id == int(r["ref"]), RegistryChange.machine_id == agent.machine_id
            ).first()
            if ch:
                ch.rollback_state = "done" if ok else "failed"
                ch.rollback_ts = now
                ch.rollback_msg = out[:256]
            notify_console(
                db, "info" if ok else "error", "rollback",
                f"{RESULT_TITLE['reg_rollback']} {'완료' if ok else '실패'}: {agent.hostname}", out, agent.machine_id,
            )
        elif not ok:
            notify_console(
                db, "error", RESULT_CATEGORY.get(rtype, "command"),
                f"{RESULT_TITLE.get(rtype, '명령 실행 실패')}: {agent.hostname}", out, agent.machine_id,
            )

    if req.updates is not None:
        agent.pend_json = json.dumps(req.updates, ensure_ascii=False)
        agent.upd_ts = now
        update_keys = {r[0] for r in db.query(UpdateObservation.event_key).filter(
            UpdateObservation.machine_id == agent.machine_id
        ).all()}
        for item in req.updates[:1000]:
            if not isinstance(item, dict):
                continue
            update_id = str(item.get("id") or item.get("kb") or item.get("title") or "")[:128]
            key = hashlib.sha256(f"{agent.machine_id}|{update_id}|available".encode()).hexdigest()
            if key not in update_keys:
                db.add(UpdateObservation(
                    event_key=key, machine_id=agent.machine_id, hostname=agent.hostname,
                    update_id=str(item.get("id") or "")[:128], kb=str(item.get("kb") or "")[:32],
                    title=str(item.get("title") or "")[:512], category=str(item.get("cat") or "")[:256],
                    state="available", observed_at=now,
                ))
                update_keys.add(key)
    if req.updates is not None:
        wu.ingest_scan(db, agent, req.updates, now)  # UpdateID 기준 메타데이터 + PC별 상태 (v3.0 P1)
    if req.wu_jobs:
        wu.ingest_jobs(db, agent, req.wu_jobs, now)
    if req.reg_compliance is not None:
        reg.ingest_compliance(db, agent, req.reg_compliance, now)
    if req.history is not None:
        if req.updates is None:
            update_keys = {r[0] for r in db.query(UpdateObservation.event_key).filter(
                UpdateObservation.machine_id == agent.machine_id
            ).all()}
        for item in req.history[:1000]:
            if not isinstance(item, dict):
                continue
            op = item.get("op")
            rc = item.get("rc")
            state = "installed" if op == 1 and rc in (2, 3) else ("uninstalled" if op == 2 and rc in (2, 3) else "failed")
            update_id = str(item.get("id") or item.get("kb") or item.get("title") or "")[:128]
            key = hashlib.sha256(f"{agent.machine_id}|{update_id}|{item.get('date','')}|{op}|{rc}".encode()).hexdigest()
            if key not in update_keys:
                db.add(UpdateObservation(
                    event_key=key, machine_id=agent.machine_id, hostname=agent.hostname,
                    update_id=str(item.get("id") or "")[:128], kb=str(item.get("kb") or "")[:32],
                    title=str(item.get("title") or "")[:512], category="",
                    state=state, result_code=int(rc) if isinstance(rc, int) else None,
                    observed_at=_update_event_time(item, now),
                ))
                update_keys.add(key)
    if req.history_full is not None:
        agent.hist_json = json.dumps(_merge_history([], req.history_full, replace=True), ensure_ascii=False)
        agent.hist_ts = now
    elif req.history is not None:
        stored = json.loads(agent.hist_json or "[]")
        agent.hist_json = json.dumps(_merge_history(stored, req.history[:30], replace=False), ensure_ascii=False)
        agent.hist_ts = now

    # 수신 확인된 명령은 대기열에서 삭제
    if req.ack_supported and req.acks:
        acked = {str(k) for k in req.acks[:500]}
        for c in db.query(AgentCommand).filter(AgentCommand.machine_id == agent.machine_id,
                                               AgentCommand.status == "delivered").all():
            if command_key(c) in acked:
                db.delete(c)

    # 대기열 명령 전달 (오프라인 중 쌓인 명령은 부팅 후 첫 체크인에서 바로 전달)
    # 수신 확인을 지원하는 에이전트는 확인이 올 때까지 기록을 남기고, 확인이 없으면 다시 전달한다
    queued_cmds = (
        db.query(AgentCommand)
        .filter(AgentCommand.machine_id == agent.machine_id, AgentCommand.status == "queued")
        .order_by(AgentCommand.id.asc())
        .all()
    )
    resend = []
    if req.ack_supported:
        resend = (
            db.query(AgentCommand)
            .filter(AgentCommand.machine_id == agent.machine_id, AgentCommand.status == "delivered",
                    AgentCommand.delivered_at < now - COMMAND_ACK_RESEND_SEC)
            .order_by(AgentCommand.id.asc())
            .all()
        )
    commands_out = []
    for c in resend:
        commands_out.append({"id": c.id, "key": command_key(c), "type": c.cmd_type,
                             "payload": json.loads(c.payload_json or "{}")})
        c.delivered_at = now
    for c in queued_cmds:
        waited = now - (c.created_at or now)
        if c.cmd_type == "reboot" and agent.boot_ts and agent.boot_ts > (c.created_at or 0):
            # 명령을 보낸 뒤 PC가 이미 꺼졌다 켜졌으므로 재부팅 목적이 달성됨 → 중복 재부팅 방지
            log_event(db, agent.hostname, "대기 중이던 재부팅 명령 생략 (명령 이후 이미 부팅됨)")
            db.delete(c)
            continue
        commands_out.append({"id": c.id, "key": command_key(c), "type": c.cmd_type,
                             "payload": json.loads(c.payload_json or "{}")})
        packages.on_command_delivered(db, c)
        wu.on_command_delivered(db, c)
        if waited > ONLINE_WINDOW_SEC:
            log_event(db, agent.hostname, f"대기 명령 전달 [{c.cmd_type}] (보관 {_fmt_duration(waited)} 후 적용)")
        if c.cmd_type == "reboot":
            agent.reconnect_watch_since = now
            agent.reconnect_watch_until = now + RECONNECT_WATCH_SEC
        if req.ack_supported:
            c.status, c.delivered_at = "delivered", now
        else:
            db.delete(c)

    # 그룹 정책 + PC 전용 정책. 에이전트 1.4 이하에는 처리할 수 있는 항목만 (v3.0 P2)
    eff = reg.effective_policy(db, agent)
    pol_items = eff["items"]

    rule_map = {}
    rules_rows = db.query(KbRule).filter(KbRule.ring.in_(["*", agent.ring])).all()
    for r in sorted(rules_rows, key=lambda x: 0 if x.ring == "*" else 1):
        rule_map[r.kb] = r.action
    rules_out = [{"kb": k, "action": v} for k, v in sorted(rule_map.items())]
    # UpdateID 규칙 (에이전트 1.4+). 규칙이 없으면 해시를 이전과 같게 유지해 불필요한 재검색을 막는다
    urules_out = wu.rules_for(db, agent.ring)
    rules_hash = policy_hash(rules_out) if not urules_out else policy_hash([rules_out, urules_out])
    # 드라이버 버전 고정(v3.0 P4): 고정이 있으면 해시에 포함 → 바뀌면 에이전트가 규칙을 다시 적용(드라이버 업데이트 숨김)
    dpins_out = drivers.control_pins(db, agent)
    if dpins_out:
        rules_hash = policy_hash([rules_out, urules_out, sorted(p["hwid"].upper() for p in dpins_out)])

    usb_out = usb.control_for(db, agent, now)  # 그룹 정책·PC 예외·임시 허용·승인 목록 (1.5 이하는 이전 형식만)
    usb_mode = usb_out["mode"]
    policy_out = {"items": pol_items, "hash": policy_hash(pol_items)}
    # 정책·규칙·저장장치·명령 전체를 서버 서명 키로 서명 (에이전트 1.2.0 이상은 서명이 맞을 때만 적용).
    # 대상 PC(mid)와 발행 시각(iat)을 함께 서명해 다른 PC로 옮기거나 예전 응답을 다시 보내는 것을 막는다.
    # seq: 서버 시계와 무관하게 항상 커지는 일련번호 — 에이전트 1.3 이상은 이 값으로 재전송을 판단
    # (서버 PC 시계를 바로잡아 과거로 돌아가도 정책·명령 적용이 멈추지 않음)
    control = {
        "v": 1, "mid": agent.machine_id, "iat": now, "seq": control_seq.next_seq(),
        "policy": policy_out, "rules": rules_out, "rules_hash": rules_hash,
        "urules": urules_out, "mwin": wu.window_for(db, agent.ring),
        "usb": usb_out,
        "dpins": dpins_out,
        "pdet": packages.control_detects(db),  # v3.0 P6 에이전트가 평가할 감지 규칙
        "commands": commands_out,
        "security_log_mb": SERVER_CONFIG.get("security_log_mb", 128),
    }
    db.commit()
    return {
        # 이전 버전 에이전트 호환 필드 (서명 없음)
        "policy": policy_out,
        "rules": rules_out,
        "rules_hash": policy_hash(rules_out),
        "commands": commands_out,
        "usb_storage_blocked": usb_mode == "block",
        "usb_mode": usb_mode,
        "signing_pubkey": packages.public_key_b64(),
        "control": packages.sign_payload(control),
    }


@app.get("/api/agent/stream")
async def agent_realtime_stream(
    machine_id: str,
    x_agent_token: str = Header(default=""),
):
    """승인된 에이전트와 상시 연결되는 실시간 정책/명령 푸시 채널"""
    if not get_status()["ready"]:
        raise HTTPException(status_code=503, detail="서버 준비 중")
    ok = await run_in_threadpool(_verify_stream_agent, machine_id, x_agent_token)
    if not ok:
        raise HTTPException(status_code=401, detail="미승인 또는 유효하지 않은 에이전트 토큰")

    old = AGENT_STREAMS.get(machine_id)
    if old:  # 같은 PC의 이전 연결은 종료
        close_agent_stream(machine_id)
    q: asyncio.Queue = asyncio.Queue(maxsize=8)
    AGENT_STREAMS[machine_id] = (asyncio.get_running_loop(), q)

    async def event_generator():
        try:
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=20.0)
                    if msg.get("type") == "close":
                        break
                    yield f"data: {json.dumps(msg)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            entry = AGENT_STREAMS.get(machine_id)
            if entry and entry[1] is q:
                AGENT_STREAMS.pop(machine_id, None)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/agent/shutdown", dependencies=[Depends(require_ready)])
def agent_shutdown_log(
    payload: dict,
    x_agent_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """트레이 완전 종료 시 감사 로그 기록 및 오프라인 전환"""
    machine_id = payload.get("machine_id", "unknown")
    reason = payload.get("reason", "관리자/사용자 트레이 완전 종료")
    agent = db.query(Agent).filter(Agent.machine_id == machine_id).first()

    if agent and secrets.compare_digest(agent.token_hash, hash_token(x_agent_token)):
        agent.last_seen = 0
        log_event(db, agent.hostname, f"에이전트 완전 종료 보고 ({reason})")
        notify_console(db, "warn", "agent", f"에이전트 종료됨: {agent.hostname}", reason, machine_id)
        db.commit()
        close_agent_stream(machine_id)
    return {"ok": True}


# ==========================================
# 2. 관리자 로그인 / 계정
# ==========================================

@app.post("/api/auth/login", dependencies=[Depends(check_admin_ip)])
def login(req: LoginRequest, request: Request):
    ip = client_ip(request)
    ok, msg, must_change = accounts.authenticate(req.username, req.password, ip)
    write_access_log(req.username, ip, "login" if ok else "login_fail", ok, "" if ok else msg)
    if not ok:
        remain = accounts.lock_remaining(req.username, ip)
        if remain:
            msg = accounts.LOCK_MSG.get(accounts.lock_kind(req.username, ip), msg)  # 이번 실패로 잠긴 경우 안내 문구 통일
        if remain and get_status()["ready"]:
            with SessionLocal() as db:
                # 같은 계정·IP 잠금 알림은 잠금 기간 동안 한 번만
                notify_console_once(db, "warn", "security", f"콘솔 로그인 잠금: {req.username[:32]} / {ip}",
                                    f"계정 '{req.username[:32]}' / {ip} 에서 로그인 실패가 반복되어 잠겼습니다. ({msg})",
                                    within_sec=accounts.LOGIN_ACCOUNT_LOCK_SEC)
                db.commit()
            m, sec = divmod(remain, 60)
            msg = f"{msg} (남은 시간 약 {m}분 {sec:02d}초)"
        raise HTTPException(status_code=401, detail=msg)
    username = accounts.canonical_username(req.username)
    if auth_ext.totp_enabled(username):
        # v3.0 P6 (C6): 2단계 인증을 등록한 계정은 인증 코드까지 맞아야 세션 발급
        return {"mfa_required": True, "mfa_token": auth_ext.start_mfa(username, ip, must_change), "username": username}
    token = accounts.create_session(username, ip)
    _trigger_initial_scan()
    user = accounts.get_session_user(token) or {}
    role = user.get("role", "operator")
    return {"token": token, "username": username, "must_change": must_change, "role": role,
            "totp_setup": role == "admin" and auth_ext.admin_required()}


@app.post("/api/auth/logout")
def logout(request: Request, user: dict = Depends(current_admin)):
    accounts.delete_session(user["token"])
    write_access_log(user["username"], client_ip(request), "logout", True)
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_admin)):
    return {"username": user["username"], "must_change": user["must_change"], "role": user.get("role", "operator"),
            "totp": user.get("totp", False), "totp_setup": user.get("totp_setup", False), "scope": user.get("scope")}


@app.post("/api/auth/password")
def change_password(req: PasswordChangeRequest, request: Request, user: dict = Depends(current_admin)):
    ok, msg = accounts.change_password(user["username"], req.current_password, req.new_password, user["token"])
    write_access_log(user["username"], client_ip(request), "password_change", ok, "" if ok else msg)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.get("/api/system/status")
def system_status(_: dict = Depends(current_admin)):
    """로그인 직후 로딩 화면용: DB 백업/마이그레이션 진행 상황"""
    st = get_status()
    st["backup_file"] = os.path.basename(st.get("backup_file") or "")
    return st


@app.post("/api/system/retry")
def system_retry(_: dict = Depends(current_admin)):
    """DB 준비 실패 시 로딩 화면의 [다시 시도] 버튼: 백업/마이그레이션을 처음부터 다시 실행"""
    st = get_status()
    if st["ready"]:
        return {"ok": True, "ready": True}
    if st["phase"] != "error":
        raise HTTPException(status_code=409, detail="이미 진행 중입니다.")
    threading.Thread(target=_startup_sequence, daemon=True).start()
    return {"ok": True}


# ==========================================
# 업데이트 검색: 에이전트는 스스로 주기 검색하지 않고, 콘솔이 요청할 때만 검색한다
# ==========================================
_initial_scan_lock = threading.Lock()
_initial_scan_done = False


def _scan_online_agents(db: Session, machine_ids: list[str] | None = None) -> tuple[list[str], list[str]]:
    """온라인 PC에만 '업데이트 검색' 명령 전달 (오프라인 PC는 대기열에 넣지 않음). (전달, 제외) 호스트명 반환"""
    q = db.query(Agent).filter(Agent.status == "active")
    if machine_ids:
        q = q.filter(Agent.machine_id.in_(machine_ids))
    sent, skipped, sent_ids = [], [], []
    for a in q.all():
        if not is_online(a):
            skipped.append(a.hostname)
            continue
        if _queue_command(db, a, "scan", {}) in ("sent", "duplicate"):
            sent.append(a.hostname)
            sent_ids.append(a.machine_id)
    db.commit()
    for mid in sent_ids:
        notify_agent_realtime(mid, "command")
    return sent, skipped


def _trigger_initial_scan():
    """콘솔 실행(서버 시작) 후 첫 로그인 때 1회: 온라인 PC 전체에 업데이트 검색 요청"""
    global _initial_scan_done
    with _initial_scan_lock:
        if _initial_scan_done:
            return
        _initial_scan_done = True

    def run():
        for _ in range(120):  # DB 준비(백업/마이그레이션) 완료까지 최대 2분 대기
            if get_status()["ready"]:
                break
            time.sleep(1)
        else:
            return
        try:
            with SessionLocal() as db:
                sent, skipped = _scan_online_agents(db)
                log_event(db, "console", f"콘솔 시작 시 업데이트 검색 요청 → 온라인 {len(sent)}대 (오프라인 {len(skipped)}대 제외)")
                db.commit()
        except Exception:
            pass

    threading.Thread(target=run, daemon=True).start()


@app.post("/api/scan", dependencies=ADMIN_DEPS)
def request_scan(req: ScanRequest, db: Session = Depends(get_db)):
    """[업데이트 다시 검색] 버튼: 업데이트 검색만 수행 (설치·규칙 적용 없음). machine_ids 를 비우면 온라인 PC 전체"""
    sent, skipped = _scan_online_agents(db, req.machine_ids or None)
    log_event(db, "console", f"업데이트 검색 요청 → 온라인 {len(sent)}대" + (f" (오프라인 {len(skipped)}대 제외)" if skipped else ""))
    db.commit()
    return {"ok": True, "sent": len(sent), "skipped": skipped}


# ==========================================
# 경량 상태 조회 (10초 주기): 온라인 판정 + 변경 감지
# ==========================================
@app.get("/api/presence", dependencies=ADMIN_DEPS)
def presence(db: Session = Depends(get_db)):
    """콘솔이 10초마다 호출하는 가벼운 응답.
    - last_seen: PC별 마지막 통신 시각 → 온라인/오프라인 표시를 10초 단위로 갱신
    - rev: 데이터 변경 지표. 값이 바뀌었을 때만 콘솔이 전체 상태(/api/state)를 다시 받는다
    """
    from sqlalchemy import func

    rows = db.query(Agent.machine_id, Agent.status, Agent.last_seen, Agent.upd_ts, Agent.hist_ts,
                    Agent.applied_hash, Agent.ring, Agent.reconnect_watch_since).all()
    sig = hashlib.sha1()
    last_seen = {}
    for r in rows:
        last_seen[r.machine_id] = r.last_seen
        sig.update(f"{r.machine_id}|{r.status}|{r.upd_ts}|{r.hist_ts}|{r.applied_hash}|{r.ring}|"
                   f"{bool(r.reconnect_watch_since)}".encode())
    max_event = db.query(func.max(EventLog.id)).scalar() or 0
    max_endpoint_log = db.query(func.max(EndpointLog.id)).scalar() or 0
    cmd_count = db.query(func.count(AgentCommand.id)).scalar() or 0
    notif_count = db.query(func.count(Notification.id)).scalar() or 0
    sig.update(f"{max_event}|{max_endpoint_log}|{cmd_count}|{notif_count}".encode())
    return {
        "now": time.time(),
        "rev": sig.hexdigest()[:16],
        "last_seen": last_seen,
        "notification_count": notif_count,
        "online_sec": ONLINE_WINDOW_SEC,
    }


# ==========================================
# 콘솔 계정 관리 (관리자 권한 전용)
# ==========================================
ACCOUNT_DEPS = [Depends(require_ready)]


def _account_audit(actor: dict, request: Request, action: str, ok: bool, detail: str):
    write_access_log(actor["username"], client_ip(request), action, ok, detail)


@app.get("/api/accounts", dependencies=ACCOUNT_DEPS)
def list_accounts(_: dict = Depends(require_admin_role)):
    return auth_ext.decorate_accounts(accounts.list_accounts())  # + 2단계 인증 · 관리 범위 (v3.0 P6)


@app.post("/api/accounts", dependencies=ACCOUNT_DEPS)
def create_account(req: AccountCreateRequest, request: Request, actor: dict = Depends(require_admin_role)):
    ok, msg, temp = accounts.create_account(req.username, req.role, actor["username"], req.password)
    _account_audit(actor, request, "account_create", ok, f"{req.username.strip()[:32]} ({req.role})" + ("" if ok else f": {msg}"))
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    with SessionLocal() as db:
        notify_console(db, "info", "security", f"콘솔 계정 생성: {req.username.strip()}",
                       f"{actor['username']} 님이 {accounts.ROLE_LABEL[req.role]} 계정을 만들었습니다.")
        db.commit()
    return {"ok": True, "message": msg, "temp_password": temp}


@app.delete("/api/accounts/{username}", dependencies=ACCOUNT_DEPS)
def delete_account(username: str, request: Request, actor: dict = Depends(require_admin_role)):
    ok, msg = accounts.delete_account(username, actor["username"])
    _account_audit(actor, request, "account_delete", ok, username[:32] + ("" if ok else f": {msg}"))
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    auth_ext.purge_user(username)
    with SessionLocal() as db:
        notify_console(db, "warn", "security", f"콘솔 계정 삭제: {username}", f"{actor['username']} 님이 삭제했습니다.")
        db.commit()
    return {"ok": True, "message": msg}


@app.post("/api/accounts/{username}/reset-password", dependencies=ACCOUNT_DEPS)
def reset_account_password(username: str, request: Request, actor: dict = Depends(require_admin_role)):
    if username.strip().lower() == actor["username"].lower():
        raise HTTPException(status_code=400, detail="본인 비밀번호는 위의 '비밀번호 변경'에서 바꾸세요.")
    ok, msg, temp = accounts.admin_reset_password(username)
    _account_audit(actor, request, "account_reset", ok, username[:32] + ("" if ok else f": {msg}"))
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg, "temp_password": temp}


@app.put("/api/accounts/{username}/role", dependencies=ACCOUNT_DEPS)
def change_account_role(username: str, req: AccountRoleRequest, request: Request,
                        actor: dict = Depends(require_admin_role)):
    ok, msg = accounts.set_role(username, req.role, actor["username"])
    _account_audit(actor, request, "account_role", ok, f"{username[:32]} → {req.role}" + ("" if ok else f": {msg}"))
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.get("/api/access-logs", dependencies=ADMIN_ONLY_DEPS)
def list_access_logs(db: Session = Depends(get_db)):
    rows = db.query(AccessLog).order_by(AccessLog.id.desc()).limit(200).all()
    return [
        {"id": r.id, "ts": r.ts, "username": r.username, "ip": r.ip, "action": r.action, "ok": r.ok,
         "detail": r.detail}
        for r in rows
    ]


# ==========================================
# 3. 관리자 콘솔 API
# ==========================================

def _serialize_agent(a: Agent, pol_dict: dict, now: float) -> dict:
    pend = json.loads(a.pend_json or "[]")
    return {
        "machine_id": a.machine_id,
        "hostname": a.hostname,
        "ip": a.ip,
        "os_name": a.os_name,
        "os_build": a.os_build,
        "mac_addr": a.mac_addr or "-",
        "cpu_info": a.cpu_info or "-",
        "ram_gb": a.ram_gb or "-",
        "token_preview": a.token_preview,
        "status": a.status,
        "ring": a.ring,
        "last_seen": a.last_seen,
        "online": is_online(a, now),
        "alive": (now - (a.last_seen or 0)) < PENDING_ALIVE_SEC,
        "applied_hash": a.applied_hash,
        "target_hash": pol_dict.get(a.ring, {}).get("hash"),
        "reboot_required": a.reboot_required,
        "hotfix": a.hotfix,
        "agent_ver": a.agent_ver,
        "pend": pend,
        "upd_ts": a.upd_ts,
        # 이력 본문은 상세 모달(/api/agents/{id}/detail)에서만 조회
        "hist_count": len(json.loads(a.hist_json or "[]")),
        "queued_count": sum(1 for c in a.commands if c.status == "queued"),
        "boot_ts": a.boot_ts,
        "reconnect_waiting": bool(a.reconnect_watch_since),
        "usb_storage_blocked": effective_usb_mode(a) == "block",
        "usb_storage_applied": a.usb_storage_applied,
        "usb_mode": effective_usb_mode(a),
        "usb_mode_applied": a.usb_mode_applied,
        "usb_apply_msg": a.usb_apply_msg or "",
        "usb_temp_until": a.usb_grant_until if a.usb_grant_until and a.usb_grant_until > now else None,
        **usb.agent_summary(a, now),
        "board_serial": a.board_serial or "",
    }


@app.get("/api/state", dependencies=ADMIN_DEPS)
def get_dashboard_state(db: Session = Depends(get_db)):
    now = time.time()
    pol_dict = {}
    for p in db.query(Policy).all():
        items = json.loads(p.items_json or "[]")
        pol_dict[p.ring] = {"items": items, "hash": policy_hash(items)}

    raw_active = db.query(Agent).filter(Agent.status == "active").order_by(Agent.hostname).all()
    active_agents = [_serialize_agent(a, pol_dict, now) for a in raw_active]
    wu_jobs = wu.active_jobs_by_agent(db, now)
    pc_map = reg.pc_items_map(db)
    comp = reg.compliance_summary(db)
    for a, d in zip(raw_active, active_agents):
        d["wu_job"] = wu_jobs.get(d["machine_id"])
        # 정책 적용 여부 비교 기준: 그룹 + PC 전용 정책, 에이전트 버전에 맞춘 항목 (v3.0 P2)
        eff = reg.effective_policy(db, a, pol_dict.get(a.ring, {}).get("items", []), pc_map.get(a.machine_id, []))
        d["target_hash"], d["policy_skipped"] = eff["hash"], eff["skipped"]
        d["pc_policy_count"] = len(pc_map.get(a.machine_id, []))
        d["reg_comp"] = comp.get(a.machine_id)
    pending_agents = [
        _serialize_agent(a, pol_dict, now)
        for a in db.query(Agent).filter(Agent.status == "pending").order_by(Agent.last_seen.desc()).all()
    ]
    rejected_agents = [
        _serialize_agent(a, pol_dict, now)
        for a in db.query(Agent).filter(Agent.status == "rejected").order_by(Agent.hostname).all()
    ]
    rules = [
        {"kb": r.kb, "ring": r.ring, "action": r.action, "note": r.note}
        for r in db.query(KbRule).order_by(KbRule.kb).all()
    ]
    events = [
        {"id": e.id, "ts": e.ts, "host": e.host, "msg": e.msg}
        for e in db.query(EventLog).order_by(EventLog.id.desc()).limit(80).all()
    ]

    # 수집된 Windows 11 업데이트 카탈로그 + 사내 설치/대기 대수 집계
    catalog_rows = db.query(UpdateCatalog).order_by(UpdateCatalog.updated_at.desc()).limit(100).all()
    installed_sets: list[set[str]] = []
    pending_sets: list[set[str]] = []
    for a in raw_active:
        inst = {t.strip().upper() for t in (a.hotfix or "").split(",") if t.strip()}
        for h in json.loads(a.hist_json or "[]"):
            if h.get("kb") and h.get("op") == 1 and h.get("rc") in (2, 3):
                inst.add(str(h["kb"]).upper())
        installed_sets.append(inst)
        pending_sets.append(
            {str(u.get("kb") or "").upper() for u in json.loads(a.pend_json or "[]") if u.get("kb")}
        )

    catalog_list = []
    for c in catalog_rows:
        kb = (c.kb or "").upper()
        catalog_list.append({
            "kb": c.kb,
            "title": c.title,
            "category": c.category,
            "summary": c.summary,
            "release_date": c.release_date,
            "source": c.source,
            "installed_count": sum(1 for s_ in installed_sets if kb in s_),
            "pending_count": sum(1 for s_ in pending_sets if kb in s_),
        })

    return {
        "now": now,
        "agents": active_agents,
        "pending_agents": pending_agents,
        "rejected_agents": rejected_agents,
        "policies": pol_dict,
        "rules": rules,
        "events": events,
        "catalog": catalog_list,
        "notification_count": db.query(Notification).count(),
        "defaults": {"target_release": DEFAULT_TARGET_RELEASE},
        "server": {"host": SERVER_CONFIG["host"], "port": SERVER_CONFIG["port"]},
        "limits": {"online_sec": ONLINE_WINDOW_SEC, "pending_alive_sec": PENDING_ALIVE_SEC,
                   "retention_days": RETENTION_DAYS, "update_retention_days": UPDATE_RETENTION_DAYS,
                   "history_keep": HISTORY_KEEP},
    }


def _get_agent_or_404(db: Session, machine_id: str) -> Agent:
    agent = db.query(Agent).filter(Agent.machine_id == machine_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="대상 PC를 찾을 수 없습니다.")
    return agent


@app.get("/api/agents/{machine_id}/detail", dependencies=ADMIN_DEPS)
def agent_detail(machine_id: str, db: Session = Depends(get_db)):
    """상세 모달 전용: 업데이트 이력(최대 100건) + 레지스트리 변경 이력"""
    agent = _get_agent_or_404(db, machine_id)
    changes = (
        db.query(RegistryChange)
        .filter(RegistryChange.machine_id == machine_id)
        .order_by(RegistryChange.ts.desc())
        .limit(100)
        .all()
    )
    return {
        "machine_id": agent.machine_id,
        "online": is_online(agent),
        "hist": json.loads(agent.hist_json or "[]")[:HISTORY_KEEP],
        "hist_ts": agent.hist_ts,
        "boot_ts": agent.boot_ts,
        "reconnect_waiting": bool(agent.reconnect_watch_since),
        "queued_commands": [
            {
                "id": c.id, "type": c.cmd_type, "label": CMD_LABEL.get(c.cmd_type, c.cmd_type),
                "payload": json.loads(c.payload_json or "{}"), "created_at": c.created_at,
            }
            for c in sorted(agent.commands, key=lambda x: x.id) if c.status == "queued"
        ],
        "deployments": packages.agent_deployments(db, machine_id),
        "wu_jobs": wu.agent_jobs(db, machine_id),
        "wu_failed": wu.agent_failed_updates(db, machine_id),
        "wu_supports_jobs": wu.supports_jobs(agent),
        "reg_compliance": reg.agent_compliance(db, machine_id),
        "pc_policy": reg.agent_pc_items(db, machine_id),
        "reg2": reg.supports_reg2(agent),
        "registry_changes": [
            {
                "id": c.id, "ts": c.ts, "source": c.source, "policy_hash": c.policy_hash,
                "path": c.path, "name": c.name, "op": c.op,
                "old_exists": c.old_exists, "old_type": c.old_type, "old_value": json.loads(c.old_value or "null"),
                "new_exists": c.new_exists, "new_type": c.new_type, "new_value": json.loads(c.new_value or "null"),
                "rollback_state": c.rollback_state, "rollback_ts": c.rollback_ts, "rollback_msg": c.rollback_msg,
            }
            for c in changes
        ],
    }


def _queue_command(db: Session, agent: Agent, cmd_type: str, payload: dict) -> str:
    """명령 적재. 반환값: 'sent'(온라인, 즉시 전달) | 'queued'(오프라인, 다음 부팅 시 적용) | 'duplicate' | 'inactive'

    오프라인 PC의 명령은 대기열에 보관했다가 PC가 켜져 첫 체크인할 때 바로 전달한다.
    같은 명령(종류+내용)이 이미 대기 중이면 중복으로 쌓지 않는다.
    """
    if agent.status != "active":
        return "inactive"
    payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    dup = (
        db.query(AgentCommand.id)
        .filter(
            AgentCommand.machine_id == agent.machine_id,
            AgentCommand.status == "queued",
            AgentCommand.cmd_type == cmd_type,
            AgentCommand.payload_json == payload_json,
        )
        .first()
    )
    if dup:
        return "duplicate"
    db.add(AgentCommand(machine_id=agent.machine_id, cmd_type=cmd_type, payload_json=payload_json,
                        created_at=time.time()))
    return "sent" if is_online(agent) else "queued"


@app.post("/api/agents/{machine_id}/history/refresh", dependencies=ADMIN_DEPS)
def refresh_history(machine_id: str, db: Session = Depends(get_db)):
    """상세 모달을 열 때 호출: 에이전트에 전체 설치/제거 이력(최대 100건) 재보고 요청"""
    agent = _get_agent_or_404(db, machine_id)
    # 전체 이력 요청은 지금 열어 둔 모달을 위한 것이므로 온라인일 때만 보낸다
    queued = is_online(agent) and _queue_command(db, agent, "report_history", {}) in ("sent", "duplicate")
    db.commit()
    if queued:
        notify_agent_realtime(machine_id, "command")
    return {"ok": True, "queued": queued}


@app.post("/api/agents/{machine_id}/registry/{change_id}/rollback", dependencies=ADMIN_ONLY_DEPS)
def rollback_registry_change(machine_id: str, change_id: int, db: Session = Depends(get_db)):
    agent = _get_agent_or_404(db, machine_id)
    ch = db.query(RegistryChange).filter(
        RegistryChange.id == change_id, RegistryChange.machine_id == machine_id
    ).first()
    if not ch:
        raise HTTPException(status_code=404, detail="변경 이력을 찾을 수 없습니다.")
    if not _reg_path_ok(ch.path):
        raise HTTPException(status_code=400, detail="허용되지 않은 레지스트리 경로입니다.")
    if ch.rollback_state == "requested":
        raise HTTPException(status_code=409, detail="이미 롤백을 요청한 항목입니다.")
    payload = {
        "ref": ch.id,
        "path": ch.path,
        "name": ch.name,
        "restore_exists": ch.old_exists,
        "restore_type": ch.old_type,
        "restore_value": json.loads(ch.old_value or "null"),
    }
    result = _queue_command(db, agent, "reg_rollback", payload)
    if result == "inactive":
        raise HTTPException(status_code=409, detail="관리 중(승인된) PC가 아니라 롤백할 수 없습니다.")
    ch.rollback_state = "requested"
    ch.rollback_ts = time.time()
    ch.rollback_msg = "PC가 오프라인이라 다음 부팅 시 적용됩니다." if result == "queued" else ""
    log_event(db, "console", f"레지스트리 롤백 요청: {agent.hostname} {ch.path}\\{ch.name}")
    db.commit()
    notify_agent_realtime(machine_id, "command")
    return {"ok": True, "queued": result == "queued"}


CMD_LABEL = {
    "scan": "업데이트 스캔", "install_all": "차단 외 일괄 설치", "install_kb": "KB 단독 설치",
    "hide_kb": "KB 숨기기", "unhide_kb": "KB 숨김 해제", "reboot": "재부팅", "shutdown": "전원 종료",
    "report_history": "전체 이력 보고", "reg_rollback": "레지스트리 롤백",
    "pkg_install": "프로그램 설치", "pkg_uninstall": "프로그램 삭제",
    "wu_install": "업데이트 설치 작업", "wu_cancel": "업데이트 작업 취소",
    "reg_query": "레지스트리 값 조회",
    "drv_scan": "드라이버 인벤토리 수집", "drv_rollback": "드라이버 롤백", "hw_scan": "하드웨어 자산 수집",
}


@app.delete("/api/agents/{machine_id}/commands/{command_id}", dependencies=ADMIN_DEPS)
def cancel_queued_command(machine_id: str, command_id: int, db: Session = Depends(get_db)):
    """다음 부팅 시 적용 예정인 대기 명령 취소"""
    agent = _get_agent_or_404(db, machine_id)
    c = db.query(AgentCommand).filter(
        AgentCommand.id == command_id, AgentCommand.machine_id == machine_id
    ).first()
    if not c or c.status != "queued":
        raise HTTPException(status_code=404, detail="이미 전달되었거나 존재하지 않는 명령입니다.")
    if c.cmd_type == "reg_rollback":
        ref = json.loads(c.payload_json or "{}").get("ref")
        ch = db.query(RegistryChange).filter(RegistryChange.id == ref).first() if ref else None
        if ch and ch.rollback_state == "requested":
            ch.rollback_state = ""
            ch.rollback_msg = "롤백 요청 취소됨"
    packages.on_command_cancelled(db, c)
    wu.on_command_cancelled(db, c)
    db.delete(c)
    log_event(db, "console", f"대기 명령 취소 [{CMD_LABEL.get(c.cmd_type, c.cmd_type)}] → {agent.hostname}")
    db.commit()
    return {"ok": True}


@app.get("/api/notifications", dependencies=ADMIN_DEPS)
def list_notifications(db: Session = Depends(get_db)):
    rows = db.query(Notification).order_by(Notification.id.desc()).limit(300).all()
    return [
        {"id": n.id, "ts": n.ts, "level": n.level, "category": n.category, "title": n.title,
         "message": n.message, "machine_id": n.machine_id}
        for n in rows
    ]


@app.post("/api/notifications/ack", dependencies=ADMIN_DEPS)
def ack_notifications(payload: dict, db: Session = Depends(get_db)):
    """확인한 알림은 보관하지 않고 즉시 삭제 (ids 미지정 시 전체 확인)"""
    ids = payload.get("ids")
    q = db.query(Notification)
    if ids:
        q = q.filter(Notification.id.in_([int(i) for i in ids]))
    removed = q.delete(synchronize_session=False)
    db.commit()
    return {"ok": True, "removed": removed}


@app.post("/api/catalog/sync", dependencies=ADMIN_DEPS)
def trigger_catalog_sync(db: Session = Depends(get_db)):
    added = sync_catalog_database(db, fetch_online=True)
    log_event(db, "console", f"Windows 11 업데이트 카탈로그 동기화 완료 (신규 {added}건)")
    db.commit()
    return {"ok": True, "added": added}


@app.post("/api/agents/{machine_id}/decision", dependencies=ADMIN_DEPS)
def decide_pending_agent(machine_id: str, req: DecisionRequest, db: Session = Depends(get_db),
                         actor: dict = Depends(verify_admin)):
    agent = _get_agent_or_404(db, machine_id)

    if req.approve:
        _need_admin(actor, "PC 승인")
        # 승인 전 통신 확인: 승인 대기 중인 에이전트는 15초마다 등록 요청을 보내므로
        # 최근 PENDING_ALIVE_SEC 이내에 요청이 없으면 에이전트가 응답하지 않는 것으로 판단
        if time.time() - (agent.last_seen or 0) > PENDING_ALIVE_SEC:
            raise HTTPException(
                status_code=409,
                detail=f"{agent.hostname} 에이전트의 응답이 없습니다. PC 전원과 에이전트 서비스 상태를 확인한 뒤 다시 시도하세요.",
            )
        agent.status = "active"
        agent.ring = req.ring
        if not agent.usb_mode:  # 새로 승인한 PC는 그룹의 저장장치 정책을 따른다 (v3.0 P3)
            agent.usb_exception = False
        usb.sync_base(db, agent)
        db.add(AgentCommand(machine_id=agent.machine_id, cmd_type="scan", payload_json="{}", created_at=time.time()))
        log_event(db, "console", f"에이전트 승인 완료: {agent.hostname} ({req.ring}, 저장장치 {USB_MODE_LABEL[effective_usb_mode(agent)]}) (by {actor['username']})")
    else:
        agent.status = "rejected"
        log_event(db, "console", f"에이전트 등록 거부됨: {agent.hostname} (by {actor['username']})")

    db.commit()
    if req.approve:
        notify_agent_realtime(machine_id, "approved")
    else:
        close_agent_stream(machine_id)
    return {"ok": True}


@app.post("/api/agents/bulk-reject", dependencies=ADMIN_DEPS)
def bulk_reject_pending(payload: dict, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    """승인 대기 PC 여러 대를 한 번에 거부 (등록 폭주·잘못된 요청 정리용, 운영자도 가능)"""
    ids = [str(x) for x in (payload.get("machine_ids") or [])][:5000]
    if not ids:
        raise HTTPException(status_code=400, detail="거부할 PC를 선택하세요.")
    rows = db.query(Agent).filter(Agent.machine_id.in_(ids), Agent.status == "pending").all()
    for a in rows:
        a.status = "rejected"
        close_agent_stream(a.machine_id)
    log_event(db, "console", f"승인 대기 PC 일괄 거부 {len(rows)}대 (by {actor['username']})")
    db.commit()
    return {"ok": True, "rejected": len(rows)}


@app.post("/api/agents/{machine_id}/unreject", dependencies=ADMIN_ONLY_DEPS)
def unreject_agent(machine_id: str, db: Session = Depends(get_db)):
    """거부 PC 목록에서 제거 → 승인 대기로 되돌림 (에이전트의 다음 등록 요청부터 '응답 확인됨'으로 표시)"""
    agent = _get_agent_or_404(db, machine_id)
    if agent.status != "rejected":
        raise HTTPException(status_code=400, detail="거부 상태인 PC가 아닙니다.")
    agent.status = "pending"
    log_event(db, "console", f"거부 해제 → 승인 대기 전환: {agent.hostname}")
    db.commit()
    return {"ok": True}


@app.post("/api/agents/{machine_id}/revoke", dependencies=ADMIN_ONLY_DEPS)
def revoke_agent_token(machine_id: str, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    agent = _get_agent_or_404(db, machine_id)
    agent.status = "pending"
    agent.token_hash = "REVOKED"
    log_event(db, "console", f"토큰 폐기 및 재인증 대기 전환: {agent.hostname} (by {actor['username']})")
    db.commit()
    close_agent_stream(machine_id)
    return {"ok": True}


@app.post("/api/agents/bulk-delete", dependencies=ADMIN_ONLY_DEPS)
def bulk_delete_unregistered(payload: dict, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    """미등록 PC(승인 대기·거부) 목록에서 영구 삭제 (관리자 전용).
    관리 중(active) PC는 이 기능으로 지우지 않는다 → PC 상세의 [PC 삭제] 사용.
    에이전트가 아직 실행 중인 PC는 다음 등록 요청 때 승인 대기로 다시 나타난다."""
    ids = [str(x) for x in (payload.get("machine_ids") or [])][:5000]
    if not ids:
        raise HTTPException(status_code=400, detail="삭제할 PC를 선택하세요.")
    rows = db.query(Agent).filter(Agent.machine_id.in_(ids)).all()
    targets = [a for a in rows if a.status in ("pending", "rejected")]
    skipped = [a.hostname for a in rows if a.status not in ("pending", "rejected")]
    now = time.time()
    alive = [a.hostname for a in targets if now - (a.last_seen or 0) <= PENDING_ALIVE_SEC]
    tids = [a.machine_id for a in targets]
    if tids:
        db.query(AgentCommand).filter(AgentCommand.machine_id.in_(tids)).delete(synchronize_session=False)
        db.query(RegistryChange).filter(RegistryChange.machine_id.in_(tids)).delete(synchronize_session=False)
        db.query(Notification).filter(Notification.machine_id.in_(tids)).delete(synchronize_session=False)
    names = [a.hostname for a in targets]
    for a in targets:
        db.delete(a)
    if names:
        log_event(db, "console", f"미등록 PC 영구 삭제 {len(names)}대: {', '.join(names[:10])}"
                                 f"{' 외' if len(names) > 10 else ''} (by {actor['username']})")
    db.commit()
    for mid in tids:
        close_agent_stream(mid)
    return {"ok": True, "deleted": len(names), "skipped_active": skipped, "still_running": alive}


@app.delete("/api/agents/{machine_id}", dependencies=ADMIN_ONLY_DEPS)
def delete_agent(machine_id: str, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    agent = _get_agent_or_404(db, machine_id)
    hostname = agent.hostname
    db.query(AgentCommand).filter(AgentCommand.machine_id == machine_id).delete()
    db.query(RegistryChange).filter(RegistryChange.machine_id == machine_id).delete()
    db.delete(agent)
    log_event(db, "console", f"관리 대상 PC 영구 삭제 완료: {hostname} ({machine_id}) (by {actor['username']})")
    db.commit()
    close_agent_stream(machine_id)
    return {"ok": True}


@app.post("/api/agents/{machine_id}/ring", dependencies=ADMIN_ONLY_DEPS)
def change_agent_ring(machine_id: str, req: RingChangeRequest, db: Session = Depends(get_db),
                      actor: dict = Depends(verify_admin)):
    agent = db.query(Agent).filter(Agent.machine_id == machine_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="대상 PC를 찾을 수 없습니다.")
    agent.ring = req.ring
    usb.sync_base(db, agent)  # 그룹 정책을 따르는 PC는 새 그룹의 저장장치 정책으로
    log_event(db, "console", f"{agent.hostname} 링 변경 → {req.ring} (by {actor['username']})")
    db.commit()
    notify_agent_realtime(machine_id, "policy")
    return {"ok": True}


@app.post("/api/policies", dependencies=ADMIN_ONLY_DEPS)
def save_policy(req: PolicySaveRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    # v3.0 P2: 범용 검사 (HKLM·HKCU, 6가지 형식, 보호 경로 거부, 보안 경로 재확인) — reg_rules.py
    items = reg.validate_items(req.items, req.confirm_risky)
    old = db.query(Policy).filter(Policy.ring == req.ring).first()
    old_items = json.loads(old.items_json) if old else []
    # 이전 형식 항목은 그대로 두어(정규화로 키만 추가되는 변화 방지) 정책 해시가 불필요하게 바뀌지 않게 한다
    old_by_key = {reg_rules.item_key(i): i for i in old_items if isinstance(i, dict)}
    req.items = [old_by_key[reg_rules.item_key(i)]
                 if reg_rules.item_key(i) in old_by_key and reg_rules.validate_item(old_by_key[reg_rules.item_key(i)]) == i
                 else i for i in items]
    pol = db.query(Policy).filter(Policy.ring == req.ring).first()
    if not pol:
        pol = Policy(ring=req.ring)
        db.add(pol)
    pol.items_json = json.dumps(req.items, ensure_ascii=False)
    log_event(db, "console", f"{req.ring} 정책 저장 ({policy_hash(req.items)}, {len(req.items)}개 항목) (by {actor['username']})")
    db.commit()
    notify_ring_realtime(db, req.ring, "policy")
    return {"ok": True}


@app.post("/api/rings", dependencies=ADMIN_ONLY_DEPS)
def create_ring(payload: dict, db: Session = Depends(get_db)):
    ring_name = str(payload.get("ring", "")).strip()
    if not ring_name or ring_name == "*":
        raise HTTPException(status_code=400, detail="올바른 링(그룹) 이름을 입력하세요.")
    if db.query(Policy).filter(Policy.ring == ring_name).first():
        raise HTTPException(status_code=400, detail="이미 존재하는 링 이름입니다.")

    base_ring = payload.get("copy_from", "ring1")
    base_pol = db.query(Policy).filter(Policy.ring == base_ring).first()
    items_json = base_pol.items_json if base_pol else "[]"

    db.add(Policy(ring=ring_name, items_json=items_json))
    base_usb = db.get(UsbRingPolicy, base_ring)
    if base_usb:  # 저장장치 그룹 정책도 복사 원본 그룹과 같게 시작
        db.add(UsbRingPolicy(ring=ring_name, mode=base_usb.mode, updated_by="system", updated_at=time.time()))
    log_event(db, "console", f"새 배포 링 생성: {ring_name}")
    db.commit()
    return {"ok": True}


@app.delete("/api/rings/{ring_name}", dependencies=ADMIN_ONLY_DEPS)
def delete_ring(ring_name: str, db: Session = Depends(get_db)):
    if ring_name in ("ring0", "ring1"):
        raise HTTPException(status_code=400, detail="기본 링(ring0, ring1)은 삭제할 수 없습니다.")

    db.query(Agent).filter(Agent.ring == ring_name).update({"ring": "ring1"})
    db.query(KbRule).filter(KbRule.ring == ring_name).delete()
    db.query(UpdateRule).filter(UpdateRule.ring == ring_name).delete()
    db.query(MaintWindow).filter(MaintWindow.ring == ring_name).delete()
    db.query(UsbRingPolicy).filter(UsbRingPolicy.ring == ring_name).delete()
    db.query(UsbAllow).filter(UsbAllow.scope == "ring", UsbAllow.target == ring_name).delete()
    db.query(DriverPin).filter(DriverPin.scope == "ring", DriverPin.target == ring_name).delete()
    db.query(Policy).filter(Policy.ring == ring_name).delete()

    log_event(db, "console", f"배포 링 삭제 완료: {ring_name} (소속 PC → ring1 이동)")
    db.commit()
    return {"ok": True}


@app.put("/api/rings/{old_ring}", dependencies=ADMIN_ONLY_DEPS)
def rename_ring(old_ring: str, payload: dict, db: Session = Depends(get_db)):
    new_ring = str(payload.get("new_ring", "")).strip()
    if not new_ring or new_ring == "*":
        raise HTTPException(status_code=400, detail="새 그룹 이름을 올바르게 입력하세요.")
    if old_ring == new_ring:
        return {"ok": True}
    if db.query(Policy).filter(Policy.ring == new_ring).first():
        raise HTTPException(status_code=400, detail="이미 존재하는 그룹 이름입니다.")

    pol = db.query(Policy).filter(Policy.ring == old_ring).first()
    if not pol:
        raise HTTPException(status_code=404, detail="대상 그룹을 찾을 수 없습니다.")

    pol.ring = new_ring
    db.query(Agent).filter(Agent.ring == old_ring).update({"ring": new_ring})
    db.query(KbRule).filter(KbRule.ring == old_ring).update({"ring": new_ring})
    db.query(UpdateRule).filter(UpdateRule.ring == old_ring).update({"ring": new_ring})
    db.query(MaintWindow).filter(MaintWindow.ring == old_ring).update({"ring": new_ring})
    usb.on_ring_renamed(db, old_ring, new_ring)
    db.query(DriverPin).filter(DriverPin.scope == "ring", DriverPin.target == old_ring).update({"target": new_ring})
    log_event(db, "console", f"배포 그룹 이름 변경: {old_ring} → {new_ring}")
    db.commit()
    return {"ok": True}


@app.post("/api/rules", dependencies=ADMIN_ONLY_DEPS)
def manage_kb_rule(req: RuleRequest, db: Session = Depends(get_db)):
    kb = req.kb.upper().strip()
    if not re.fullmatch(r"KB\d{5,8}", kb) or req.action not in ("block", "allow", "install", "none"):
        raise HTTPException(status_code=400, detail="KB 번호 또는 동작 형식이 올바르지 않습니다.")

    existing = db.query(KbRule).filter(KbRule.kb == kb, KbRule.ring == req.ring).first()
    if req.action == "none":
        if existing:
            db.delete(existing)
    else:
        if existing:
            existing.action = req.action
            existing.note = req.note
            existing.updated_at = time.time()
        else:
            db.add(KbRule(kb=kb, ring=req.ring, action=req.action, note=req.note))

    log_event(db, "console", f"KB 규칙 {kb} → {req.action} (범위: {req.ring})")
    db.commit()
    notify_ring_realtime(db, req.ring, "rules")
    return {"ok": True}




VALID_COMMANDS = {"scan", "install_all", "install_kb", "hide_kb", "unhide_kb", "reboot", "shutdown"}


@app.post("/api/commands", dependencies=ADMIN_DEPS)
def dispatch_commands(req: CommandRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    """온라인 PC는 즉시 전달, 오프라인 PC는 대기열에 보관했다가 다음 부팅(재연결) 시 바로 적용"""
    if req.type not in VALID_COMMANDS:
        raise HTTPException(status_code=400, detail="지원하지 않는 명령 유형입니다.")
    if req.type not in OPERATOR_COMMANDS:
        _need_admin(actor, "원격 재부팅·종료")
    if len(req.machine_ids) > 1000:
        raise HTTPException(status_code=400, detail="한 번에 1000대까지 보낼 수 있습니다.")

    dispatched_ids, queued, duplicate = [], [], []
    for mid in req.machine_ids:
        agent = db.query(Agent).filter(Agent.machine_id == mid, Agent.status == "active").first()
        if not agent:
            continue
        result = _queue_command(db, agent, req.type, req.payload)
        if result == "sent":
            dispatched_ids.append(mid)
        elif result == "queued":
            # 재부팅을 예약한 경우: 다음 부팅으로 목적이 달성되므로 부팅 시 실제 재부팅은 생략됨
            queued.append(agent.hostname)
        elif result == "duplicate":
            duplicate.append(agent.hostname)

    detail = f" ({req.payload.get('kb')})" if req.payload.get("kb") else ""
    msg = f"명령 전송 [{req.type}{detail}] → 즉시 {len(dispatched_ids)}대"
    if queued:
        msg += f" / 다음 부팅 시 적용 {len(queued)}대: {', '.join(queued[:10])}{' 외' if len(queued) > 10 else ''}"
    if duplicate:
        msg += f" / 이미 대기 중 {len(duplicate)}대"
    log_event(db, "console", f"{msg} (by {actor['username']})")
    db.commit()
    for mid in dispatched_ids:
        notify_agent_realtime(mid, "command")
    return {"ok": True, "dispatched": len(dispatched_ids), "queued": queued, "duplicate": duplicate,
            "skipped": []}


@app.put("/api/agents/{machine_id}/usb-storage", dependencies=ADMIN_DEPS)
def set_usb_storage_policy(machine_id: str, req: UsbStoragePolicyRequest, db: Session = Depends(get_db),
                           actor: dict = Depends(verify_admin)):
    """선택한 PC의 저장장치 정책: 모드만 주면 'PC 예외', 기간을 주면 '임시 허용' (v3.0 P3: usb.py)"""
    agent = _get_agent_or_404(db, machine_id)
    mode = req.mode or ("block" if req.blocked else "allow" if req.blocked is not None else "")
    if mode not in USB_MODES:
        raise HTTPException(status_code=400, detail="정책은 allow / readonly / block 중 하나여야 합니다.")
    minutes = int(req.minutes or 0)
    if minutes:
        if mode == "block":
            raise HTTPException(status_code=400, detail="기간 지정은 '임시 허용'에만 사용할 수 있습니다.")
        usb.create_grant(db, agent, mode, minutes, "", actor, time.time())
    else:
        usb.set_pc_mode(db, agent, mode, actor)
    db.commit()
    notify_agent_realtime(machine_id, "policy")
    return {"ok": True, "mode": effective_usb_mode(agent), "blocked": effective_usb_mode(agent) == "block",
            "temp_until": agent.usb_grant_until}


@app.get("/api/security/status", dependencies=ADMIN_DEPS)
def security_status(request: Request, db: Session = Depends(get_db)):
    """설정 화면의 '보안 상태' 카드: 통신·접근 제한·등록 보호·키 정보"""
    from . import tls as tls_mod

    agents = db.query(Agent.agent_ver).filter(Agent.status == "active").all()
    old = sum(1 for (v,) in agents if _ver_tuple(v) < (1, 2, 0))
    key_path = packages.SIGNING_KEY_FILE
    return {
        "tls": bool(SERVER_CONFIG.get("tls")),
        "request_scheme": request.url.scheme,
        "tls_fingerprint": tls_mod.fingerprint() if SERVER_CONFIG.get("tls") else "",
        "host": SERVER_CONFIG["host"],
        "admin_allowed_ips": SERVER_CONFIG.get("admin_allowed_ips", []),
        "cors_origins": SERVER_CONFIG.get("cors_origins", []),
        "enrollment_key_set": bool(SERVER_CONFIG.get("enrollment_key")),
        "max_pending": SERVER_CONFIG.get("max_pending"),
        "register_per_min": SERVER_CONFIG.get("register_per_min"),
        "require_signed_packages": SERVER_CONFIG.get("require_signed_packages"),
        "default_usb_mode": SERVER_CONFIG.get("default_usb_mode"),
        "security_log_mb": SERVER_CONFIG.get("security_log_mb", 128),
        "signing_fingerprint": packages.signing_fingerprint(),
        "signing_key_created": os.path.getmtime(key_path) if os.path.exists(key_path) else None,
        "agents_total": len(agents), "agents_legacy": old,
        "retention_days": RETENTION_DAYS, "update_retention_days": UPDATE_RETENTION_DAYS,
        "require_malware_scan": SERVER_CONFIG.get("require_malware_scan"),
        "setup_incomplete": setup_incomplete(),
        "agent_install_hint": agent_install_hint(request),
    }


def setup_incomplete() -> list[str]:
    """운영 전환 전에 켜야 하는 보안 설정 중 아직 켜지 않은 항목 (대시보드 배너·설정 화면 표시)"""
    todo = []
    if not SERVER_CONFIG.get("tls"):
        todo.append("HTTPS 사용")
    if not SERVER_CONFIG.get("admin_allowed_ips"):
        todo.append("콘솔 접속 허용 IP")
    if not SERVER_CONFIG.get("enrollment_key"):
        todo.append("에이전트 등록 키")
    if not SERVER_CONFIG.get("require_signed_packages"):
        todo.append("설치 파일 코드 서명 필수")
    return todo


def agent_install_hint(request: Request) -> dict:
    """에이전트 설치 명령에 넣을 값: 첫 연결부터 이 서버의 서명 키·인증서만 신뢰하도록 지문을 미리 지정"""
    from . import tls as tls_mod

    host = (request.url.hostname or "").strip()
    if not host or host in ("127.0.0.1", "localhost", "::1"):
        host = "<관제 서버 IP>"
    args = [f"/SERVER={host}", f"/PORT={SERVER_CONFIG['port']}", f"/SIGNFP={packages.signing_fingerprint()}"]
    tls_fp = tls_mod.fingerprint() if SERVER_CONFIG.get("tls") else ""
    if tls_fp:  # 인증서가 아직 없으면(HTTPS 전환 후 재시작 전) 넣지 않는다
        args.append(f"/TLSFP={tls_fp}")
    if SERVER_CONFIG.get("enrollment_key"):
        args.append("/ENROLLKEY=<등록 키>")
    return {"args": args, "command": '"AURORA Endpoint Agent Setup.exe" /S ' + " ".join(args)}


def _ver_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v or "0").split(".")[:3])
    except ValueError:
        return (0,)


@app.put("/api/security/settings", dependencies=ADMIN_ONLY_DEPS)
def update_security_settings(payload: dict, request: Request, db: Session = Depends(get_db),
                             actor: dict = Depends(verify_admin)):
    """관리자 전용: 보안 설정 저장 (tls 는 서버 재시작 후 적용)"""
    allowed = {"tls", "admin_allowed_ips", "enrollment_key", "max_pending", "register_per_min",
               "require_signed_packages", "require_malware_scan", "default_usb_mode", "security_log_mb"}
    changes = {k: v for k, v in (payload or {}).items() if k in allowed}
    if "admin_allowed_ips" in changes:
        ips = changes["admin_allowed_ips"] or []
        me = client_ip(request)
        import ipaddress as _ip
        try:
            ok_me = not ips or _ip.ip_address(me).is_loopback or any(
                _ip.ip_address(me) in _ip.ip_network(str(n).strip(), strict=False) for n in ips)
        except ValueError:
            ok_me = False
        if not ok_me:
            raise HTTPException(status_code=400, detail=f"현재 접속한 IP({me})가 허용 목록에 없어 저장하면 접속이 끊깁니다.")
    if "security_log_mb" in changes:
        from .settings import SECURITY_LOG_CHOICES
        if changes["security_log_mb"] not in SECURITY_LOG_CHOICES:
            raise HTTPException(status_code=400, detail="보안 로그 크기는 0(관리 안 함)·128·256·512·1024·2048·4096MB 중 하나여야 합니다.")
    if changes.get("tls") is True:
        agents = db.query(Agent.agent_ver).filter(Agent.status == "active").all()
        old = [v for (v,) in agents if _ver_tuple(v) < (1, 2, 0)]
        if old and not payload.get("force"):
            raise HTTPException(status_code=409, detail=f"에이전트 1.2.0 미만 PC {len(old)}대는 HTTPS 전환 후 연결이 끊깁니다. "
                                                        "먼저 에이전트를 업데이트하세요.")
    from .settings import save_server_config

    valid = save_server_config(changes)
    shown = {k: ("(설정됨)" if k == "enrollment_key" and v else v) for k, v in changes.items()}
    log_event(db, "console", f"보안 설정 변경 {shown} (by {actor['username']})")
    db.commit()
    if "security_log_mb" in changes:  # 켜져 있는 PC에 바로 반영 (다음 체크인 응답에 서명되어 전달)
        notify_ring_realtime(db, "*", "policy")
    return {"ok": True, "restart_required": "tls" in changes and bool(changes["tls"]) != bool(SERVER_CONFIG.get("tls")),
            "config": {k: v for k, v in valid.items() if k != "enrollment_key"}}


def _mask_user(v: str) -> str:
    v = str(v or "")
    dom, _, name = v.rpartition("\\")
    shown = name[:2] + "*" * max(1, len(name) - 2) if name else ""
    return f"{dom}\\{shown}" if dom else shown


@app.get("/api/endpoint-logs", dependencies=ADMIN_DEPS)
def list_endpoint_logs(category: str = "", machine_id: str = "", limit: int = 500, since: float = 0,
                       until: float = 0, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    q = db.query(EndpointLog)
    if category in ENDPOINT_CATEGORIES:
        q = q.filter(EndpointLog.category == category)
    if machine_id:
        q = q.filter(EndpointLog.machine_id == machine_id)
    if since:
        q = q.filter(EndpointLog.occurred_at >= since)
    if until:
        q = q.filter(EndpointLog.occurred_at < until)
    rows = q.order_by(EndpointLog.occurred_at.desc()).limit(max(1, min(limit, 5000))).all()
    is_admin = actor.get("role") == "admin"
    out = []
    for r in rows:
        d = json.loads(r.details_json or "{}")
        if not is_admin and d.get("user"):
            d["user"] = _mask_user(d["user"])  # 운영자에게는 사용자 계정명을 가려서 표시 (개인정보 최소화)
        out.append({"id": r.id, "machine_id": r.machine_id, "hostname": r.hostname, "category": r.category,
                    "event": r.event, "details": d, "ts": r.occurred_at})
    return {"rows": out, "retention_days": RETENTION_DAYS, "masked": not is_admin, "can_export": is_admin,
            # 기록 종류별 최대 지연 (화면 안내용)
            "latency": {"network": "변경 즉시 (알림 등록 실패 시 최대 15초)",
                        "removable_storage": "연결 즉시 (알림 등록 실패 시 최대 15초)",
                        "file_transfer": "최대 약 75초 (15초마다 수집 · 1분 단위 묶음)"}}


@app.get("/api/device-security/summary", dependencies=ADMIN_DEPS)
def device_security_summary(db: Session = Depends(get_db)):
    """장치 보안 요약: 정책별 PC 수, 최근 24시간·7일 저장장치 연결/차단/파일 쓰기 건수"""
    now = time.time()
    agents = db.query(Agent).filter(Agent.status == "active").all()
    modes = {m: 0 for m in USB_MODES}
    pending = 0
    for a in agents:
        m = effective_usb_mode(a)
        modes[m] += 1
        if a.usb_mode_applied != m:
            pending += 1

    def count(category, event, since):
        q = db.query(func.count(EndpointLog.id)).filter(EndpointLog.category == category,
                                                        EndpointLog.occurred_at >= since)
        if event:
            q = q.filter(EndpointLog.event == event)
        return q.scalar() or 0

    out = {}
    for key, since in (("day", now - 86400), ("week", now - 7 * 86400)):
        out[key] = {
            "connected": count("removable_storage", "connected", since),
            "blocked": count("removable_storage", "blocked", since),
            "file_writes": count("file_transfer", "write", since),
            "file_deletes": count("file_transfer", "delete", since),
        }
    temp = sum(1 for a in agents if a.usb_grant_until and a.usb_grant_until > now)
    requested = db.query(UsbGrant).filter(UsbGrant.state == "requested").count()
    return {"modes": modes, "pending": pending, "temporary": temp, "requested": requested,
            "exceptions": sum(1 for a in agents if a.usb_exception), **out}


@app.get("/api/update-history", dependencies=ADMIN_DEPS)
def list_update_history(machine_id: str = "", limit: int = 1000, db: Session = Depends(get_db)):
    q = db.query(UpdateObservation).filter(UpdateObservation.observed_at >= time.time() - UPDATE_RETENTION_DAYS * 86400)
    if machine_id:
        q = q.filter(UpdateObservation.machine_id == machine_id)
    rows = q.order_by(UpdateObservation.observed_at.desc()).limit(max(1, min(limit, 5000))).all()
    return {"rows": [{"machine_id": r.machine_id, "hostname": r.hostname, "update_id": r.update_id,
                       "kb": r.kb, "title": r.title, "category": r.category, "state": r.state,
                       "result_code": r.result_code, "ts": r.observed_at} for r in rows],
            "retention_days": UPDATE_RETENTION_DAYS}



# ==========================================
# 3. 빌드된 Vite 정적 웹 콘솔 서빙 (.exe 패키징 호환)
# ==========================================

def find_static_dir() -> str:
    candidates = [
        os.path.join(getattr(sys, "_MEIPASS", ""), "static"),
        os.path.join(BASE_DIR, "static"),
    ]
    for path in candidates:
        if path and os.path.exists(os.path.join(path, "index.html")):
            return path
    return ""


STATIC_DIR = find_static_dir()

if STATIC_DIR and os.path.isdir(os.path.join(STATIC_DIR, "assets")):
    app.mount("/assets", StaticFiles(directory=os.path.join(STATIC_DIR, "assets")), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API 경로를 찾을 수 없습니다.")
    if STATIC_DIR:
        index_file = os.path.join(STATIC_DIR, "index.html")
        if os.path.exists(index_file):
            # 화면 업데이트 후 예전 화면이 캐시에서 열리지 않도록 index.html 은 매번 서버에 확인
            # (assets/ 의 JS·CSS 는 파일명에 해시가 붙어 있어 캐시해도 안전)
            return FileResponse(index_file, headers={"Cache-Control": "no-cache"})
    return {
        "error": "static 폴더(index.html)를 찾지 못했습니다.",
        "meipass": getattr(sys, "_MEIPASS", None),
        "base_dir": BASE_DIR,
    }
