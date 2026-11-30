"""관리자 콘솔 계정 DB (업데이트 관제 DB와 분리된 별도 SQLite 파일)

저장 방식
- 파일: <데이터 폴더>/aurora_accounts.db
- 계정 정보 암호화: 아이디·비밀번호 해시·생성자 등은 AES-256-GCM 으로 암호화해 저장
    · 암호화 키: <데이터 폴더>/accounts.key
      Windows 에서는 DPAPI(이 PC 전용, LocalMachine)로 한 번 더 보호 → DB·키 파일을 다른 PC로 복사해도 복호화 불가
    · 아이디 조회용 값: HMAC-SHA256(아이디) — DB에 아이디 원문이 남지 않음
- 비밀번호: PBKDF2-HMAC-SHA256(솔트 16바이트, 310,000회) 해시를 만든 뒤, 그 해시를 다시 암호화해 저장
- 세션: 무작위 토큰을 발급하고 DB에는 SHA-256 해시만 저장 (마지막 사용 후 SESSION_HOURS 동안 유효)
- 권한(role): admin(관리자: 계정 관리 포함 전체) | operator(운영자: 계정 관리 제외 전체)
- 최초 실행 시 admin 계정을 만들고 임시 비밀번호를 initial_admin_password.txt 에 기록
  → 첫 로그인 후 비밀번호를 변경하면 파일은 자동 삭제
- 로그인 5회 연속 실패 시 해당 (계정, IP) 조합을 5분간 잠금, IP와 관계없이 계정에 15분간 20회 실패 시 계정 잠금
  (실패 기록은 계정 DB에 저장 → 서버 재시작 후에도 유지)
- 세션은 마지막 사용 후 SESSION_HOURS, 로그인 후 최대 SESSION_MAX_HOURS 가 지나면 끝남

※ 키가 같은 서버 PC에 있으므로, 서버 PC의 관리자 권한을 가진 사람은 복호화할 수 있다.
   이 암호화는 DB 파일·백업이 외부로 유출됐을 때를 대비한 것이다.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .database import BASE_DIR
from .keystore import unwrap_key as _unwrap_key, wrap_key as _wrap_key
from .settings import LOGIN_ACCOUNT_LOCK_SEC, LOGIN_ACCOUNT_MAX_FAILS, SESSION_HOURS, SESSION_MAX_HOURS

ACCOUNTS_DB = os.path.join(BASE_DIR, "aurora_accounts.db")
KEY_FILE = os.path.join(BASE_DIR, "accounts.key")
INITIAL_PASSWORD_FILE = os.path.join(BASE_DIR, "initial_admin_password.txt")

SCHEMA_VERSION = 2
PBKDF2_ITER = 310_000
MIN_PASSWORD_LEN = 12
# 흔한 비밀번호의 영문 부분 (대소문자·숫자·기호를 붙여도 거부): 'Password1234!', 'aurora2026!!' 등
COMMON_PASSWORD_WORDS = {
    "password", "passwd", "passw", "pass", "aurora", "auroraworld", "auroraadmin", "admin", "administrator",
    "qwerty", "qwertyuiop", "asdf", "asdfgh", "zxcv", "zxcvbn", "letmein", "welcome", "iloveyou", "abc", "abcd",
    "abcdef", "test", "guest", "root", "user", "manager", "changeme", "korea", "love", "monkey", "dragon", "secret",
}
MAX_FAILS = 5
LOCK_SEC = 300
ROLES = ("admin", "operator")
ROLE_LABEL = {"admin": "관리자", "operator": "운영자"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

_lock = threading.RLock()
_key_cache: bytes | None = None


# ==========================================================
# 키 관리 (Windows DPAPI 보호)
# ==========================================================
def _master_key() -> bytes:
    global _key_cache
    if _key_cache:
        return _key_cache
    with _lock:
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, "rb") as f:
                _key_cache = _unwrap_key(f.read())
        else:
            key = secrets.token_bytes(32)
            tmp = KEY_FILE + ".tmp"
            with open(tmp, "wb") as f:
                f.write(_wrap_key(key))
            os.replace(tmp, KEY_FILE)
            _key_cache = key
    return _key_cache


def _enc(field: str, value) -> str:
    raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_master_key()).encrypt(nonce, raw, field.encode())
    return base64.b64encode(nonce + ct).decode("ascii")


def _dec(field: str, token: str):
    data = base64.b64decode(token)
    raw = AESGCM(_master_key()).decrypt(data[:12], data[12:], field.encode())
    return json.loads(raw.decode("utf-8"))


def _user_key(username: str) -> str:
    """아이디 조회용 키 (원문 대신 HMAC 저장, 대소문자 구분 없음)"""
    hkey = hashlib.sha256(b"aurora-user-key:" + _master_key()).digest()
    return hmac.new(hkey, (username or "").strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


def _sha(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _hash_pw(password: str, salt: bytes, iterations: int = PBKDF2_ITER) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def _make_secret(password: str) -> str:
    salt = secrets.token_bytes(16)
    return _enc("secret", {"pw_hash": _hash_pw(password, salt), "salt": salt.hex(), "iterations": PBKDF2_ITER})


_DUMMY_SALT = secrets.token_bytes(16)


def _dummy_check(password: str) -> None:
    """없는 계정도 같은 시간만큼 해시를 계산해 응답 시간으로 계정 존재 여부를 알 수 없게 한다"""
    _hash_pw(password or "", _DUMMY_SALT)


def password_problem(password: str, username: str = "") -> str:
    """비밀번호 정책 위반 사유 ('' = 통과): 12자 이상, 아이디·흔한 단어 기반 금지, 2종류 이상 문자"""
    pw = password or ""
    if len(pw) < MIN_PASSWORD_LEN:
        return f"비밀번호는 {MIN_PASSWORD_LEN}자 이상이어야 합니다."
    low = pw.lower()
    user = (username or "").strip().lower()
    if len(user) >= 3 and user in low:
        return "비밀번호에 아이디를 넣을 수 없습니다."
    letters = re.sub(r"[^a-z]", "", low)
    if letters in COMMON_PASSWORD_WORDS or any(letters.startswith(w) and len(letters) - len(w) <= 2
                                               for w in COMMON_PASSWORD_WORDS if len(w) >= 5):
        return "흔히 쓰이는 단어를 바탕으로 한 비밀번호는 사용할 수 없습니다."
    if len(set(pw)) < 5:
        return "같은 문자가 반복되는 비밀번호는 사용할 수 없습니다."
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 2:
        return "영문 대·소문자, 숫자, 기호 중 2종류 이상을 섞어 주세요."
    return ""


def _check_secret(secret_enc: str, password: str) -> bool:
    try:
        s = _dec("secret", secret_enc)
    except Exception:
        return False
    return hmac.compare_digest(s["pw_hash"], _hash_pw(password or "", bytes.fromhex(s["salt"]), s["iterations"]))


# ==========================================================
# DB 초기화 / 이전 형식(평문 아이디) 이관
# ==========================================================
def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(ACCOUNTS_DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA secure_delete=ON")  # 삭제·수정된 데이터가 파일에 남지 않도록 0으로 덮어씀
    return c


def _create_tables(c: sqlite3.Connection) -> None:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            user_key      TEXT PRIMARY KEY,
            username_enc  TEXT NOT NULL,
            secret_enc    TEXT NOT NULL,
            role          TEXT NOT NULL DEFAULT 'operator',
            must_change   INTEGER NOT NULL DEFAULT 1,
            created_by_enc TEXT,
            created_at    REAL NOT NULL,
            updated_at    REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash  TEXT PRIMARY KEY,
            user_key    TEXT NOT NULL,
            ip          TEXT,
            created_at  REAL NOT NULL,
            last_used   REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS login_fails (k TEXT NOT NULL, ts REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_login_fails_k ON login_fails(k);
        """
    )


def _migrate_v1(c: sqlite3.Connection) -> None:
    """이전 형식(아이디 평문 + PBKDF2 해시) → 암호화 형식. 기존 비밀번호는 그대로 사용 가능"""
    rows = c.execute("SELECT * FROM accounts").fetchall()
    c.execute("ALTER TABLE accounts RENAME TO accounts_v1")
    c.execute("DROP TABLE IF EXISTS sessions")  # 기존 세션은 폐기 → 다시 로그인
    _create_tables(c)
    for r in rows:
        secret = _enc("secret", {"pw_hash": r["pw_hash"], "salt": r["salt"], "iterations": r["iterations"]})
        c.execute(
            "INSERT INTO accounts(user_key, username_enc, secret_enc, role, must_change, created_by_enc, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (_user_key(r["username"]), _enc("username", r["username"]), secret, "admin",
             int(r["must_change"]), None, r["created_at"], r["updated_at"]),
        )
    c.execute("DROP TABLE accounts_v1")


def init_accounts_db() -> None:
    os.makedirs(BASE_DIR, exist_ok=True)
    _master_key()
    migrated = False
    with _lock, _conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(accounts)")]
        if cols and "username" in cols:
            _migrate_v1(c)
            migrated = True
        _create_tables(c)
        c.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
        if c.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0:
            _insert_account(c, "admin", _write_initial_password(), "admin", True, created_by="system")
    if migrated:
        # 이전 형식의 평문 아이디가 빈 페이지에 남지 않도록 파일 재작성
        with _lock:
            c = _conn()
            try:
                c.execute("VACUUM")
            finally:
                c.close()


def _write_initial_password() -> str:
    pw = secrets.token_urlsafe(12)
    with open(INITIAL_PASSWORD_FILE, "w", encoding="utf-8") as f:
        f.write(
            "AURORA Endpoint Control Console 최초 관리자 계정\n"
            "아이디: admin\n"
            f"임시 비밀번호: {pw}\n\n"
            "첫 로그인 후 비밀번호를 변경하면 이 파일은 자동으로 삭제됩니다.\n"
        )
    return pw


def _insert_account(c, username: str, password: str, role: str, must_change: bool, created_by: str = "") -> None:
    now = time.time()
    c.execute(
        "INSERT INTO accounts(user_key, username_enc, secret_enc, role, must_change, created_by_enc, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (_user_key(username), _enc("username", username), _make_secret(password), role,
         1 if must_change else 0, _enc("created_by", created_by) if created_by else None, now, now),
    )


def _get_row(c, username: str):
    return c.execute("SELECT * FROM accounts WHERE user_key=?", (_user_key(username),)).fetchone()


# ==========================================================
# 로그인 / 세션
# ==========================================================
def _fail_keys(username: str, ip: str) -> tuple[str, str]:
    uk = _user_key((username or "").strip().lower() or "-")
    return f"{uk}|{ip}", f"{uk}|*"


def _trusted_ip(ip: str) -> bool:
    """계정 단위 잠금을 적용하지 않는 접속 위치: 서버 PC 자신, 그리고 콘솔 접속 허용 IP 대역(설정한 경우).
    외부에서 실패를 쌓아 관리자를 계속 잠가 두는 공격(잠금 악용)을 서버 PC·관리 대역에서는 막는다.
    (IP 단위 5회 잠금은 모든 위치에 그대로 적용)"""
    import ipaddress

    from .settings import SERVER_CONFIG

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    nets = SERVER_CONFIG.get("admin_allowed_ips") or []
    return bool(nets) and any(addr in ipaddress.ip_network(n) for n in nets)


def _clear_fails(c, username: str) -> None:
    uk = _user_key((username or "").strip().lower() or "-")
    c.execute("DELETE FROM login_fails WHERE k LIKE ?", (uk + "|%",))


def _lock_state(c, username: str, ip: str) -> str:
    """'' | 'ip' | 'account' — 잠금 종류"""
    now = time.time()
    k_ip, k_acc = _fail_keys(username, ip)
    c.execute("DELETE FROM login_fails WHERE ts < ?", (now - max(LOCK_SEC, LOGIN_ACCOUNT_LOCK_SEC),))
    n_ip = c.execute("SELECT COUNT(*) FROM login_fails WHERE k=? AND ts>=?", (k_ip, now - LOCK_SEC)).fetchone()[0]
    if n_ip >= MAX_FAILS:
        return "ip"
    if _trusted_ip(ip):
        return ""
    n_acc = c.execute("SELECT COUNT(*) FROM login_fails WHERE k=? AND ts>=?",
                      (k_acc, now - LOGIN_ACCOUNT_LOCK_SEC)).fetchone()[0]
    return "account" if n_acc >= LOGIN_ACCOUNT_MAX_FAILS else ""


LOCK_MSG = {
    "ip": "로그인 실패가 반복되어 5분간 잠겼습니다. 잠시 후 다시 시도하세요.",
    "account": "여러 곳에서 로그인 실패가 반복되어 이 계정을 15분간 잠갔습니다. 관리자에게 문의하세요.",
}


def lock_kind(username: str, ip: str) -> str:
    with _lock, _conn() as c:
        return _lock_state(c, username, ip)


def lock_remaining(username: str, ip: str) -> int:
    """잠금이 풀리기까지 남은 초 (잠기지 않았으면 0)"""
    now = time.time()
    k_ip, k_acc = _fail_keys(username, ip)
    with _lock, _conn() as c:
        st = _lock_state(c, username, ip)
        if not st:
            return 0
        if st == "ip":
            rows = [r[0] for r in c.execute("SELECT ts FROM login_fails WHERE k=? AND ts>=? ORDER BY ts DESC",
                                             (k_ip, now - LOCK_SEC)).fetchall()]
            return int(rows[MAX_FAILS - 1] + LOCK_SEC - now) + 1 if len(rows) >= MAX_FAILS else 0
        rows = [r[0] for r in c.execute("SELECT ts FROM login_fails WHERE k=? AND ts>=? ORDER BY ts DESC",
                                         (k_acc, now - LOGIN_ACCOUNT_LOCK_SEC)).fetchall()]
        return int(rows[LOGIN_ACCOUNT_MAX_FAILS - 1] + LOGIN_ACCOUNT_LOCK_SEC - now) + 1 \
            if len(rows) >= LOGIN_ACCOUNT_MAX_FAILS else 0


def authenticate(username: str, password: str, ip: str) -> tuple[bool, str, bool]:
    """(성공여부, 메시지, 비밀번호 변경 필요 여부)"""
    with _lock, _conn() as c:
        st = _lock_state(c, username, ip)
        if st:
            return False, LOCK_MSG[st], False
        row = _get_row(c, username)
        if not row:
            _dummy_check(password)
        if not row or not _check_secret(row["secret_enc"], password):
            now = time.time()
            c.executemany("INSERT INTO login_fails(k, ts) VALUES (?,?)",
                          [(k, now) for k in _fail_keys(username, ip)])
            return False, "아이디 또는 비밀번호가 올바르지 않습니다.", False
        c.execute("DELETE FROM login_fails WHERE k=?", (_fail_keys(username, ip)[0],))
        return True, "OK", bool(row["must_change"])


def is_locked_out(username: str, ip: str) -> bool:
    with _lock, _conn() as c:
        return bool(_lock_state(c, username, ip))


def canonical_username(username: str) -> str:
    """로그인 시 입력한 대소문자와 관계없이 저장된 아이디 표기로 반환"""
    with _lock, _conn() as c:
        row = _get_row(c, username)
    return _dec("username", row["username_enc"]) if row else (username or "").strip()


def create_session(username: str, ip: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock, _conn() as c:
        c.execute(
            "INSERT INTO sessions(token_hash, user_key, ip, created_at, last_used) VALUES (?,?,?,?,?)",
            (_sha(token), _user_key(username), ip, now, now),
        )
    return token


def get_session_user(token: str) -> dict | None:
    if not token:
        return None
    now = time.time()
    with _lock, _conn() as c:
        row = c.execute(
            "SELECT s.last_used, s.created_at, a.username_enc, a.must_change, a.role FROM sessions s "
            "JOIN accounts a ON a.user_key = s.user_key WHERE s.token_hash=?",
            (_sha(token),),
        ).fetchone()
        if not row:
            return None
        if now - row["last_used"] > SESSION_HOURS * 3600 or now - row["created_at"] > SESSION_MAX_HOURS * 3600:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (_sha(token),))
            return None
        if now - row["last_used"] > 60:
            c.execute("UPDATE sessions SET last_used=? WHERE token_hash=?", (now, _sha(token)))
        return {
            "username": _dec("username", row["username_enc"]),
            "must_change": bool(row["must_change"]),
            "role": row["role"],
        }


def delete_session(token: str) -> None:
    with _lock, _conn() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (_sha(token or ""),))


def purge_expired_sessions() -> None:
    with _lock, _conn() as c:
        now = time.time()
        c.execute("DELETE FROM sessions WHERE last_used < ? OR created_at < ?",
                  (now - SESSION_HOURS * 3600, now - SESSION_MAX_HOURS * 3600))


# ==========================================================
# 비밀번호 변경 (본인)
# ==========================================================
def change_password(username: str, old_pw: str, new_pw: str, keep_token: str = "") -> tuple[bool, str]:
    problem = password_problem(new_pw, username)
    if problem:
        return False, "새 " + problem
    if new_pw == old_pw:
        return False, "새 비밀번호가 현재 비밀번호와 같습니다."
    with _lock, _conn() as c:
        row = _get_row(c, username)
        if not row or not _check_secret(row["secret_enc"], old_pw):
            return False, "현재 비밀번호가 올바르지 않습니다."
        c.execute(
            "UPDATE accounts SET secret_enc=?, must_change=0, updated_at=? WHERE user_key=?",
            (_make_secret(new_pw), time.time(), row["user_key"]),
        )
        # 비밀번호 변경 시 현재 세션을 제외한 모든 세션 종료
        c.execute("DELETE FROM sessions WHERE user_key=? AND token_hash<>?", (row["user_key"], _sha(keep_token or "")))
    if username.lower() == "admin" and os.path.exists(INITIAL_PASSWORD_FILE):
        try:
            os.remove(INITIAL_PASSWORD_FILE)
        except OSError:
            pass
    return True, "비밀번호가 변경되었습니다."


# ==========================================================
# 계정 관리 (관리자 권한)
# ==========================================================
def list_accounts() -> list[dict]:
    with _lock, _conn() as c:
        rows = c.execute("SELECT * FROM accounts ORDER BY created_at").fetchall()
        last_used = {
            r["user_key"]: r["lu"]
            for r in c.execute("SELECT user_key, MAX(last_used) AS lu FROM sessions GROUP BY user_key")
        }
    out = []
    for r in rows:
        out.append({
            "username": _dec("username", r["username_enc"]),
            "role": r["role"],
            "role_label": ROLE_LABEL.get(r["role"], r["role"]),
            "must_change": bool(r["must_change"]),
            "created_by": _dec("created_by", r["created_by_enc"]) if r["created_by_enc"] else "",
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "last_active": last_used.get(r["user_key"]),
        })
    return out


def _admin_count(c) -> int:
    return c.execute("SELECT COUNT(*) FROM accounts WHERE role='admin'").fetchone()[0]


def create_account(username: str, role: str, created_by: str, password: str = "") -> tuple[bool, str, str]:
    """(성공, 메시지, 발급한 임시 비밀번호). password 를 비우면 임시 비밀번호를 발급하고 첫 로그인 시 변경을 강제"""
    username = (username or "").strip()
    if not USERNAME_RE.fullmatch(username):
        return False, "아이디는 영문·숫자·. _ - 조합 3~32자로 입력하세요.", ""
    if role not in ROLES:
        return False, "권한 값이 올바르지 않습니다.", ""
    if password and password_problem(password, username):
        return False, password_problem(password, username), ""
    temp = "" if password else secrets.token_urlsafe(9)
    with _lock, _conn() as c:
        if _get_row(c, username):
            return False, "이미 존재하는 아이디입니다.", ""
        # 관리자가 정한 비밀번호도 첫 로그인 때 본인이 바꾸도록 강제
        _insert_account(c, username, password or temp, role, True, created_by=created_by)
    return True, f"'{username}' 계정을 만들었습니다.", temp


def delete_account(username: str, actor: str) -> tuple[bool, str]:
    if (username or "").strip().lower() == (actor or "").strip().lower():
        return False, "현재 로그인한 본인 계정은 삭제할 수 없습니다."
    with _lock, _conn() as c:
        row = _get_row(c, username)
        if not row:
            return False, "계정을 찾을 수 없습니다."
        if row["role"] == "admin" and _admin_count(c) <= 1:
            return False, "마지막 관리자 계정은 삭제할 수 없습니다."
        c.execute("DELETE FROM sessions WHERE user_key=?", (row["user_key"],))
        c.execute("DELETE FROM accounts WHERE user_key=?", (row["user_key"],))
    return True, f"'{username}' 계정을 삭제했습니다."


def set_role(username: str, role: str, actor: str) -> tuple[bool, str]:
    if role not in ROLES:
        return False, "권한 값이 올바르지 않습니다."
    with _lock, _conn() as c:
        row = _get_row(c, username)
        if not row:
            return False, "계정을 찾을 수 없습니다."
        if row["role"] == "admin" and role != "admin" and _admin_count(c) <= 1:
            return False, "마지막 관리자 계정의 권한은 낮출 수 없습니다."
        if (username or "").strip().lower() == (actor or "").strip().lower() and role != "admin":
            return False, "본인 계정의 관리자 권한은 해제할 수 없습니다."
        c.execute("UPDATE accounts SET role=?, updated_at=? WHERE user_key=?", (role, time.time(), row["user_key"]))
    return True, f"'{username}' 계정 권한을 {ROLE_LABEL[role]}(으)로 변경했습니다."


def admin_reset_password(username: str) -> tuple[bool, str, str]:
    """관리자가 다른 계정의 비밀번호를 초기화 → 임시 비밀번호 발급, 해당 계정의 세션 모두 종료"""
    temp = secrets.token_urlsafe(9)
    with _lock, _conn() as c:
        row = _get_row(c, username)
        if not row:
            return False, "계정을 찾을 수 없습니다.", ""
        c.execute(
            "UPDATE accounts SET secret_enc=?, must_change=1, updated_at=? WHERE user_key=?",
            (_make_secret(temp), time.time(), row["user_key"]),
        )
        c.execute("DELETE FROM sessions WHERE user_key=?", (row["user_key"],))
        # 잠금(로그인 실패 기록)도 함께 해제 — 비상용 --reset-password 로 잠긴 관리자를 복구할 수 있도록
        _clear_fails(c, username)
    return True, f"'{username}' 계정의 비밀번호를 초기화했습니다.", temp


def reset_password(username: str) -> str:
    """비상용(서버 PC에서 관리자 권한으로 실행): 임시 비밀번호를 새로 발급. 계정이 없으면 관리자 계정으로 생성"""
    init_accounts_db()
    with _lock, _conn() as c:
        exists = _get_row(c, username)
    if not exists:
        ok, msg, temp = create_account(username, "admin", "reset-password")
        if not ok:
            raise ValueError(msg)
        return temp
    return admin_reset_password(username)[2]
