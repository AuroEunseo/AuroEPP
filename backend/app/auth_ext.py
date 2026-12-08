"""v3.0 P6 — 콘솔 보안 확장 (C6 · C7)

C6 관리자 2단계 인증 (TOTP, RFC 6238)
 - 관리자는 필수(server_config admin_totp_required, 기본 true), 운영자는 본인이 선택해 켤 수 있다
 - 등록된 계정은 비밀번호가 맞으면 세션 대신 1회용 대기 토큰(5분)을 받고, 6자리 코드가 맞아야 세션이 생긴다
 - 관리자가 아직 등록하지 않았으면 로그인은 되지만 등록 전까지 다른 API 는 403 TOTP_SETUP_REQUIRED
   (임시 비밀번호의 PASSWORD_CHANGE_REQUIRED 와 같은 방식)
 - 비밀키는 계정 DB(aurora_accounts.db)에 계정 정보와 같은 방식(AES-256-GCM, 키는 DPAPI 보호)으로 암호화 저장
 - 같은 코드(30초 구간)는 두 번 쓸 수 없다. 코드 5회 오류면 대기 토큰 폐기 + 로그인 실패로 집계(잠금 규칙 공유)
 - 분실: 다른 관리자가 [계정 관리]에서 초기화, 관리자가 한 명뿐이면 서버 PC에서 --reset-totp <아이디>

C7 운영자 관리 범위
 - 운영자별로 관리할 그룹(ring)을 지정. 지정하지 않으면 전체(기존 동작)
 - 범위 밖 PC는 목록에서 빠지고, 그 PC를 가리키는 API 는 404 (계획서 10장)
 - 구현: ScopeMiddleware 가 요청 경로·본문의 PC·그룹을 검사하고, JSON 응답에서 범위 밖 PC 항목을 걸러낸다
   (machine_id · hostname/host 가 범위 밖 PC 인 객체). 모든 API 에 같은 규칙이 적용되도록 한 곳에서 처리한다
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import accounts
from .security import check_admin_ip, client_ip, current_admin, require_admin_role
from .settings import SERVER_CONFIG

router = APIRouter()
ISSUER = "AURORA Endpoint"
STEP = 30
PENDING_SEC = 300
SETUP_SEC = 600
MAX_CODE_FAILS = 5
_pending: dict[str, dict] = {}
_plock = threading.Lock()


def _main():
    from . import main as m
    return m


def admin_required() -> bool:
    return bool(SERVER_CONFIG.get("admin_totp_required", True))


# ==========================================================
# TOTP
# ==========================================================
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def match_step(secret: str, code: str, last_step: int = 0, now: float | None = None) -> int | None:
    """앞뒤 1구간(±30초)까지 허용, 이미 쓴 구간(last_step 이하)은 거부. 맞으면 구간 번호"""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", code):
        return None
    cur = int((now or time.time()) // STEP)
    for st in (cur - 1, cur, cur + 1):
        if st > (last_step or 0) and hmac.compare_digest(totp_code(secret, st), code):
            return st
    return None


def otpauth_uri(username: str, secret: str) -> str:
    label = urllib.parse.quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(ISSUER)}&algorithm=SHA1&digits=6&period=30"


# ==========================================================
# 저장 (계정 DB)
# ==========================================================
def init_db() -> None:
    with accounts._lock, accounts._conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS mfa (
                user_key    TEXT PRIMARY KEY,
                secret_enc  TEXT,
                last_step   INTEGER NOT NULL DEFAULT 0,
                enabled_at  REAL,
                pending_enc TEXT,
                pending_at  REAL
            );
            CREATE TABLE IF NOT EXISTS operator_scope (
                user_key   TEXT PRIMARY KEY,
                rings_json TEXT NOT NULL DEFAULT '[]',
                updated_by TEXT,
                updated_at REAL
            );
            """
        )


def _row(c, username: str, table: str):
    return c.execute(f"SELECT * FROM {table} WHERE user_key=?", (accounts._user_key(username),)).fetchone()


def totp_enabled(username: str) -> bool:
    with accounts._lock, accounts._conn() as c:
        r = _row(c, username, "mfa")
    return bool(r and r["secret_enc"] and r["enabled_at"])


def _verify_user_code(username: str, code: str) -> bool:
    """등록된 비밀키로 코드 확인 + 쓴 구간 기록"""
    with accounts._lock, accounts._conn() as c:
        r = _row(c, username, "mfa")
        if not r or not r["secret_enc"]:
            return False
        st = match_step(accounts._dec("totp", r["secret_enc"]), code, r["last_step"])
        if st is None:
            return False
        c.execute("UPDATE mfa SET last_step=? WHERE user_key=?", (st, r["user_key"]))
    return True


def get_scope(username: str) -> list[str] | None:
    with accounts._lock, accounts._conn() as c:
        r = _row(c, username, "operator_scope")
    if not r:
        return None
    try:
        rings = [str(x) for x in json.loads(r["rings_json"] or "[]")]
    except ValueError:
        return None
    return rings or None


def set_scope(username: str, rings: list[str], actor: str) -> None:
    uk = accounts._user_key(username)
    with accounts._lock, accounts._conn() as c:
        if rings:
            c.execute("INSERT OR REPLACE INTO operator_scope(user_key, rings_json, updated_by, updated_at) VALUES (?,?,?,?)",
                      (uk, json.dumps(rings, ensure_ascii=False), actor, time.time()))
        else:
            c.execute("DELETE FROM operator_scope WHERE user_key=?", (uk,))


def purge_user(username: str) -> None:
    """계정 삭제 시 2단계 인증·관리 범위도 삭제 (같은 아이디로 다시 만들 때 남지 않도록)"""
    uk = accounts._user_key(username)
    with accounts._lock, accounts._conn() as c:
        c.execute("DELETE FROM mfa WHERE user_key=?", (uk,))
        c.execute("DELETE FROM operator_scope WHERE user_key=?", (uk,))


def reset_totp(username: str) -> bool:
    """2단계 인증 해제 + 그 계정의 세션 종료 (관리자 초기화 · 비상용 --reset-totp)"""
    accounts.init_accounts_db()
    init_db()
    uk = accounts._user_key(username)
    with accounts._lock, accounts._conn() as c:
        if not c.execute("SELECT 1 FROM accounts WHERE user_key=?", (uk,)).fetchone():
            return False
        c.execute("DELETE FROM mfa WHERE user_key=?", (uk,))
        c.execute("DELETE FROM sessions WHERE user_key=?", (uk,))
    return True


def decorate(user: dict) -> dict:
    """세션 사용자 정보에 2단계 인증 상태·관리 범위를 붙인다 (security.current_admin 에서 호출)"""
    name = user.get("username", "")
    enabled = totp_enabled(name)
    user["totp"] = enabled
    user["totp_setup"] = user.get("role") == "admin" and admin_required() and not enabled
    user["scope"] = get_scope(name) if user.get("role") == "operator" else None
    return user


def decorate_accounts(rows: list[dict]) -> list[dict]:
    for r in rows:
        r["totp"] = totp_enabled(r["username"])
        r["totp_required"] = r.get("role") == "admin" and admin_required()
        r["scope"] = get_scope(r["username"]) if r.get("role") == "operator" else None
    return rows


# ==========================================================
# 로그인 2단계
# ==========================================================
def start_mfa(username: str, ip: str, must_change: bool) -> str:
    token = secrets.token_urlsafe(24)
    now = time.time()
    with _plock:
        for k, v in list(_pending.items()):
            if v["exp"] < now:
                _pending.pop(k, None)
        _pending[hashlib.sha256(token.encode()).hexdigest()] = {"u": username, "ip": ip, "exp": now + PENDING_SEC,
                                                                 "fails": 0, "must_change": must_change}
    return token


class MfaLoginReq(BaseModel):
    mfa_token: str = Field(max_length=128)
    code: str = Field(max_length=16)


@router.post("/api/auth/login/totp", dependencies=[Depends(check_admin_ip)])
def login_totp(req: MfaLoginReq, request: Request):
    m = _main()
    ip = client_ip(request)
    key = hashlib.sha256(req.mfa_token.encode()).hexdigest()
    with _plock:
        p = _pending.get(key)
        if not p or p["exp"] < time.time() or p["ip"] != ip:
            _pending.pop(key, None)
            raise HTTPException(401, "인증 시간이 지났습니다. 처음부터 다시 로그인하세요.")
    if not _verify_user_code(p["u"], req.code):
        with _plock:
            p["fails"] += 1
            gone = p["fails"] >= MAX_CODE_FAILS
            if gone:
                _pending.pop(key, None)
        m.write_access_log(p["u"], ip, "login_totp_fail", False, f"{p['fails']}회")
        if gone:  # 비밀번호 실패와 같은 잠금 규칙에 넣는다
            with accounts._lock, accounts._conn() as c:
                now = time.time()
                c.executemany("INSERT INTO login_fails(k, ts) VALUES (?,?)",
                              [(k, now) for k in accounts._fail_keys(p["u"], ip)])
            raise HTTPException(401, "인증 코드가 여러 번 틀렸습니다. 처음부터 다시 로그인하세요.")
        raise HTTPException(400, f"인증 코드가 올바르지 않습니다 ({MAX_CODE_FAILS - p['fails']}회 남음).")
    with _plock:
        _pending.pop(key, None)
    token = accounts.create_session(p["u"], ip)
    m.write_access_log(p["u"], ip, "login", True, "2단계 인증")
    m._trigger_initial_scan()
    user = accounts.get_session_user(token) or {}
    return {"token": token, "username": p["u"], "must_change": p["must_change"], "role": user.get("role", "operator")}


# ==========================================================
# 등록 · 해제 (본인)
# ==========================================================
@router.get("/api/auth/totp/status")
def totp_status(user: dict = Depends(current_admin)):
    return {"enabled": user.get("totp", False), "required": user.get("role") == "admin" and admin_required(),
            "setup_required": user.get("totp_setup", False)}


class CodeReq(BaseModel):
    code: str = Field("", max_length=16)


@router.post("/api/auth/totp/setup")
def totp_setup(req: CodeReq, user: dict = Depends(current_admin)):
    """새 비밀키 발급 (아직 적용 전). 이미 등록했다면 현재 코드를 넣어야 새 기기로 바꿀 수 있다"""
    if user.get("must_change"):
        raise HTTPException(403, "PASSWORD_CHANGE_REQUIRED")
    name = user["username"]
    if totp_enabled(name) and not _verify_user_code(name, req.code):
        raise HTTPException(400, "이미 등록되어 있습니다. 다른 기기로 바꾸려면 지금 기기의 인증 코드를 입력하세요.")
    secret = new_secret()
    with accounts._lock, accounts._conn() as c:
        uk = accounts._user_key(name)
        c.execute("INSERT OR IGNORE INTO mfa(user_key, last_step) VALUES (?, 0)", (uk,))
        c.execute("UPDATE mfa SET pending_enc=?, pending_at=? WHERE user_key=?",
                  (accounts._enc("totp_pending", secret), time.time(), uk))
    uri = otpauth_uri(name, secret)
    from . import qr
    return {"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri, "qr_svg": qr.svg(uri)}


@router.post("/api/auth/totp/enable")
def totp_enable(req: CodeReq, request: Request, user: dict = Depends(current_admin)):
    name = user["username"]
    with accounts._lock, accounts._conn() as c:
        r = _row(c, name, "mfa")
        if not r or not r["pending_enc"] or time.time() - (r["pending_at"] or 0) > SETUP_SEC:
            raise HTTPException(400, "등록 시간이 지났습니다. [등록 시작]부터 다시 하세요.")
        secret = accounts._dec("totp_pending", r["pending_enc"])
        st = match_step(secret, req.code, 0)
        if st is None:
            raise HTTPException(400, "인증 코드가 맞지 않습니다. 휴대폰 시간이 자동으로 맞춰져 있는지 확인하세요.")
        c.execute("UPDATE mfa SET secret_enc=?, last_step=?, enabled_at=?, pending_enc=NULL, pending_at=NULL "
                  "WHERE user_key=?", (accounts._enc("totp", secret), st, time.time(), r["user_key"]))
        # 다른 곳에 열려 있던 세션 종료 (지금 세션만 유지)
        c.execute("DELETE FROM sessions WHERE user_key=? AND token_hash<>?", (r["user_key"], accounts._sha(user["token"])))
    m = _main()
    m.write_access_log(name, client_ip(request), "totp_enable", True)
    with m.SessionLocal() as db:
        m.notify_console(db, "info", "security", f"2단계 인증 등록: {name}", f"{name} 님이 2단계 인증(OTP 앱)을 등록했습니다.")
        db.commit()
    return {"ok": True}


class DisableReq(BaseModel):
    password: str = Field(max_length=256)
    code: str = Field(max_length=16)


@router.post("/api/auth/totp/disable")
def totp_disable(req: DisableReq, request: Request, user: dict = Depends(current_admin)):
    name = user["username"]
    if user.get("role") == "admin" and admin_required():
        raise HTTPException(400, "관리자는 2단계 인증을 끌 수 없습니다. 기기를 바꾸려면 [다른 기기로 다시 등록]을 쓰세요.")
    with accounts._lock, accounts._conn() as c:
        row = accounts._get_row(c, name)
    if not row or not accounts._check_secret(row["secret_enc"], req.password) or not _verify_user_code(name, req.code):
        raise HTTPException(400, "비밀번호 또는 인증 코드가 올바르지 않습니다.")
    purge = accounts._user_key(name)
    with accounts._lock, accounts._conn() as c:
        c.execute("DELETE FROM mfa WHERE user_key=?", (purge,))
    _main().write_access_log(name, client_ip(request), "totp_disable", True)
    return {"ok": True}


# ==========================================================
# 계정 관리 (관리자)
# ==========================================================
@router.post("/api/accounts/{username}/totp/reset")
def admin_reset_totp(username: str, request: Request, actor: dict = Depends(require_admin_role)):
    if username.strip().lower() == actor["username"].lower():
        raise HTTPException(400, "본인 기기는 [2단계 인증 › 다른 기기로 다시 등록]으로 바꾸세요.")
    if not reset_totp(username):
        raise HTTPException(404, "계정을 찾을 수 없습니다.")
    m = _main()
    m.write_access_log(actor["username"], client_ip(request), "account_totp_reset", True, username[:32])
    with m.SessionLocal() as db:
        m.notify_console(db, "warn", "security", f"2단계 인증 초기화: {username}",
                         f"{actor['username']} 님이 초기화했습니다. 다음 로그인 때 다시 등록합니다.")
        db.commit()
    return {"ok": True, "message": f"'{username}' 계정의 2단계 인증을 초기화했습니다 (다음 로그인 때 다시 등록)."}


class ScopeReq(BaseModel):
    rings: list[str] = Field(default_factory=list, max_length=50)


@router.get("/api/operators/{username}/scope")
def get_operator_scope(username: str, _: dict = Depends(require_admin_role)):
    return {"username": username, "rings": get_scope(username) or []}


@router.put("/api/operators/{username}/scope")
def put_operator_scope(username: str, req: ScopeReq, request: Request, actor: dict = Depends(require_admin_role)):
    rows = {r["username"].lower(): r for r in accounts.list_accounts()}
    r = rows.get(username.strip().lower())
    if not r:
        raise HTTPException(404, "계정을 찾을 수 없습니다.")
    if r["role"] != "operator":
        raise HTTPException(400, "관리 범위는 운영자 계정에만 지정합니다 (관리자는 전체).")
    m = _main()
    rings = list(dict.fromkeys(x.strip() for x in req.rings if x.strip()))
    with m.SessionLocal() as db:
        known = {p.ring for p in db.query(m.Policy).all()} | {a.ring for a in db.query(m.Agent).all()}
        bad = [x for x in rings if x not in known]
        if bad:
            raise HTTPException(400, f"없는 그룹입니다: {', '.join(bad)}")
        set_scope(r["username"], rings, actor["username"])
        text = ", ".join(rings) if rings else "전체"
        m.log_event(db, "console", f"운영자 관리 범위 변경: {r['username']} → {text} (by {actor['username']})")
        db.commit()
    m.write_access_log(actor["username"], client_ip(request), "operator_scope", True, f"{r['username']}: {text}"[:200])
    return {"ok": True, "rings": rings}


# ==========================================================
# C7 범위 검사 (코드에서 직접 쓰는 곳: 단계 배포·엑셀 내보내기)
# ==========================================================
def require_rings(actor: dict, rings: list[str]) -> None:
    scope = actor.get("scope")
    if scope is None:
        return
    bad = [r for r in rings if r not in scope]
    if bad:
        raise HTTPException(403, f"관리 범위 밖 그룹입니다: {', '.join(bad)}")


def allowed_mids(db, actor: dict) -> set[str] | None:
    scope = actor.get("scope")
    if scope is None:
        return None
    from .models import Agent
    return {a.machine_id for a in db.query(Agent).filter(Agent.ring.in_(scope)).all()}


# ==========================================================
# C7 미들웨어
# ==========================================================
EXEMPT = ("/api/agent/", "/api/agents/register", "/api/agents/checkin", "/api/auth/", "/api/system/", "/api/health",
          "/api/accounts", "/api/operators/", "/api/packages/upload")
PATH_MID = re.compile(r"^/api/(?:agents|reg/pc|usb/pc|drivers/pc|hardware/pc)/([^/]+)")
PATH_REF = [
    (re.compile(r"^/api/deployments/(\d+)/"), "package_deployments"),
    (re.compile(r"^/api/usb/(?:grants|requests)/(\d+)/"), "usb_grants"),
    (re.compile(r"^/api/wu/jobs/(\d+)/"), "wu_jobs"),
]
ALL_WHEN_EMPTY = ("/api/scan", "/api/drivers/scan", "/api/hardware/scan")
NOT_FOUND = "PC를 찾을 수 없습니다."


def _scope_ctx(token: str):
    """(scope, 허용 PC, 범위 밖 PC, 범위 밖 호스트 이름) — 제한 없는 계정이면 None"""
    user = accounts.get_session_user(token) if token else None
    if not user or user.get("role") != "operator":
        return None
    scope = get_scope(user["username"])
    if scope is None:
        return None
    m = _main()
    with m.SessionLocal() as db:
        rows = db.query(m.Agent.machine_id, m.Agent.hostname, m.Agent.ring).all()
    allow = {r[0] for r in rows if r[2] in scope}
    deny = {r[0] for r in rows if r[2] not in scope}
    allow_hosts = {r[1] for r in rows if r[2] in scope}
    deny_hosts = {r[1] for r in rows if r[2] not in scope} - allow_hosts
    return {"scope": scope, "allow": allow, "deny": deny, "deny_hosts": deny_hosts}


def _ref_mid(table: str, rid: int) -> str | None:
    m = _main()
    from sqlalchemy import text
    with m.SessionLocal() as db:
        r = db.execute(text(f"SELECT machine_id FROM {table} WHERE id=:i"), {"i": rid}).fetchone()
    return r[0] if r else None


def _change_mids(ids: list) -> set[str]:
    m = _main()
    with m.SessionLocal() as db:
        from .models import HwChange
        return {c.machine_id for c in db.query(HwChange).filter(HwChange.id.in_([int(i) for i in ids[:500]])).all()}


def _filter(obj, ctx):
    """JSON 응답에서 범위 밖 PC 항목 제거"""
    if isinstance(obj, list):
        out = []
        for x in obj:
            if isinstance(x, dict) and (x.get("machine_id") in ctx["deny"]
                                        or x.get("hostname") in ctx["deny_hosts"] or x.get("host") in ctx["deny_hosts"]):
                continue
            out.append(_filter(x, ctx))
        return out
    if isinstance(obj, dict):
        return {k: _filter(v, ctx) for k, v in obj.items()}
    return obj


async def _reply(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class ScopeMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "") if scope["type"] == "http" else ""
        if not path.startswith("/api/") or path.startswith(EXEMPT):
            return await self.app(scope, receive, send)
        token = ""
        for k, v in scope.get("headers", []):
            if k.lower() == b"x-session-token":
                token = v.decode("latin-1")
        ctx = await run_in_threadpool(_scope_ctx, token)
        if ctx is None:
            return await self.app(scope, receive, send)
        # 1) 경로의 PC
        mm = PATH_MID.match(path)
        if mm and not path.startswith(("/api/agents/bulk-",)) and urllib.parse.unquote(mm.group(1)) not in ctx["allow"]:
            return await _reply(send, 404, NOT_FOUND)
        for rx, table in PATH_REF:
            mr = rx.match(path)
            if mr:
                mid = await run_in_threadpool(_ref_mid, table, int(mr.group(1)))
                if mid is not None and mid not in ctx["allow"]:
                    return await _reply(send, 404, NOT_FOUND)
        # 2) 본문의 PC·그룹
        if scope.get("method") in ("POST", "PUT", "DELETE"):
            chunks, more = [], True
            while more:
                msg = await receive()
                chunks.append(msg.get("body", b""))
                more = msg.get("more_body", False)
            raw = b"".join(chunks)
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = None
            if isinstance(body, dict):
                ids = body.get("machine_ids")
                if isinstance(ids, list) and any(str(x) not in ctx["allow"] for x in ids):
                    return await _reply(send, 404, NOT_FOUND)
                if isinstance(body.get("machine_id"), str) and body["machine_id"] not in ctx["allow"]:
                    return await _reply(send, 404, NOT_FOUND)
                rings = [body["ring"]] if isinstance(body.get("ring"), str) else []
                rings += [x for x in body.get("rings") or [] if isinstance(x, str)] if isinstance(body.get("rings"), list) else []
                if body.get("scope") == "ring" and isinstance(body.get("target"), str):
                    rings.append(body["target"])
                bad = [r for r in rings if r and r != "*" and r not in ctx["scope"]]
                if bad or body.get("scope") == "all":
                    return await _reply(send, 403, f"관리 범위 밖 그룹입니다: {', '.join(bad) or '전체'}")
                if path == "/api/hardware/changes/ack" and isinstance(body.get("ids"), list):
                    mids = await run_in_threadpool(_change_mids, body["ids"])
                    if any(x not in ctx["allow"] for x in mids):
                        return await _reply(send, 404, NOT_FOUND)
                if path in ALL_WHEN_EMPTY and not ids and not body.get("ring"):
                    body["machine_ids"] = sorted(ctx["allow"]) or ["-"]  # '전체' = 범위 안 PC 전체
                    raw = json.dumps(body).encode("utf-8")
                    scope = dict(scope, headers=[(k, v) for k, v in scope["headers"] if k.lower() != b"content-length"]
                                 + [(b"content-length", str(len(raw)).encode())])
            sent = False

            async def replay():
                nonlocal sent
                if sent:
                    return {"type": "http.disconnect"}
                sent = True
                return {"type": "http.request", "body": raw, "more_body": False}
            receive = replay
        # 3) 응답에서 범위 밖 PC 제거 (JSON 만, 스트림·파일은 그대로)
        start, parts = {}, []

        async def filtering_send(msg):
            if msg["type"] == "http.response.start":
                ctype = dict((k.lower(), v) for k, v in msg.get("headers", [])).get(b"content-type", b"")
                if not ctype.startswith(b"application/json"):
                    start["pass"] = True
                    return await send(msg)
                start["msg"] = msg
                return
            if start.get("pass"):
                return await send(msg)
            parts.append(msg.get("body", b""))
            if msg.get("more_body"):
                return
            data = b"".join(parts)
            try:
                data = json.dumps(_filter(json.loads(data), ctx), ensure_ascii=False).encode("utf-8")
            except ValueError:
                pass
            h = [(k, v) for k, v in start["msg"].get("headers", []) if k.lower() != b"content-length"]
            await send(dict(start["msg"], headers=h + [(b"content-length", str(len(data)).encode())]))
            await send({"type": "http.response.body", "body": data})

        return await self.app(scope, receive, filtering_send)
