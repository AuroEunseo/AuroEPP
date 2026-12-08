"""AURORA 관제 서버 설정 (단일 설정 지점)

모든 서버 실행 설정은 데이터 폴더의 server_config.json 한 곳에서만 읽는다.
  - 패키징(.exe) 실행: C:\\ProgramData\\AURORA\\Server\\server_config.json
  - 개발 실행:         backend\\server_config.json

{
  "host": "0.0.0.0",             // 허용값: "0.0.0.0"(전체 네트워크) | "127.0.0.1"(서버 PC 내부 전용)
  "port": 1557,
  "admin_allowed_ips": [],       // 관리자 콘솔 접근 허용 IP/대역(CIDR). 비어 있으면 제한 없음
  "tls": false,                  // true: HTTPS 로만 서비스 (자체 서명 인증서 자동 생성, 에이전트 1.2.0 이상은 인증서 고정)
  "cors_origins": [],            // 다른 출처에서 콘솔 API 호출을 허용할 주소 (기본: 없음 = 같은 출처만)
  "enrollment_key": "",          // 비어 있지 않으면 에이전트 등록 시 이 키가 일치해야 등록 요청을 받음
  "max_pending": 200,            // 승인 대기 PC 최대 수 (초과 등록 요청은 거부)
  "register_per_min": 20,        // IP 1개가 1분에 보낼 수 있는 신규 등록 요청 수
  "require_signed_packages": false,  // true: 코드 서명(Authenticode)이 유효한 설치 파일만 등록
  "require_malware_scan": false, // true: Defender 검사를 하지 못한 설치 파일은 등록 거부 (false 여도 콘솔에 경고)
  "default_usb_mode": "allow",   // 새로 승인한 PC의 저장장치 정책 (allow | readonly | block)
  "security_log_mb": 128,        // PC의 Windows 보안 로그 최대 크기(MB). 작을 때만 늘림, 0 = 관리 안 함
  "admin_totp_required": true,   // v3.0 P6: 관리자 2단계 인증(OTP) 필수. 서버 PC에서만 바꿀 수 있음 (콘솔 설정 아님)
  "max_concurrent_downloads": 20 // v3.0 P6: 설치 파일 동시 다운로드 PC 수 (넘으면 에이전트가 기다렸다 이어받음)
}
"""
import ipaddress
import json
import os
import re

from .database import BASE_DIR

CONFIG_FILE = os.path.join(BASE_DIR, "server_config.json")

DEFAULT_PORT = 1557
ALLOWED_HOSTS = ("0.0.0.0", "127.0.0.1")
DEFAULTS = {
    "host": "0.0.0.0", "port": DEFAULT_PORT, "admin_allowed_ips": [], "tls": False, "cors_origins": [],
    "enrollment_key": "", "max_pending": 200, "register_per_min": 20, "require_signed_packages": False,
    "require_malware_scan": False, "default_usb_mode": "allow", "security_log_mb": 128,
    "admin_totp_required": True, "max_concurrent_downloads": 20,
}
# 설정 파일이 아예 없는 새 설치는 HTTPS 로 시작한다 (기존 설치는 파일이 있으므로 그대로 유지 →
# 1.2 미만 에이전트가 끊기지 않음). 새 설치는 에이전트도 새로 깔리므로 처음부터 인증서를 고정한다.
NEW_INSTALL_DEFAULTS = {"tls": True}
SECURITY_LOG_CHOICES = (0, 128, 256, 512, 1024, 2048, 4096)
USB_MODE_VALUES = ("allow", "readonly", "block")

# ---- 운영 상수 ----
ONLINE_WINDOW_SEC = 60          # 마지막 체크인 후 이 시간 이내면 온라인으로 판단
PENDING_ALIVE_SEC = 45          # 승인 대기 PC가 이 시간 이내에 등록 요청을 보냈으면 "응답 확인됨"
# 오프라인 PC에 보낸 명령은 대기열에 보관했다가 다음 부팅(재연결) 시 바로 적용.
# 이 기간 안에 PC가 한 번도 켜지지 않으면 만료 처리
COMMAND_KEEP_DAYS = 7
RECONNECT_WATCH_SEC = 600       # 재부팅 명령 전달 후 이 시간 안에 재연결되지 않으면 콘솔 알림
RETENTION_DAYS = 30             # 일반 운영 로그 보관 기간
UPDATE_RETENTION_DAYS = 90      # 업데이트 관찰·설치 이력 보관 기간
HISTORY_KEEP = 1000             # 호환용 PC별 이력 표시 상한 (영속 이력은 별도 테이블)
REGISTRY_CHANGE_KEEP = 200      # PC별 레지스트리 변경 이력 최대 보관 건수
PACKAGE_MAX_BYTES = 4 * 1024**3  # 업로드 가능한 설치 파일 최대 크기 (4GB)
DEPLOY_KEEP_DAYS = 30           # 프로그램 배포 기록 보관 기간
SESSION_HOURS = 12              # 콘솔 로그인 세션 유효 시간(마지막 사용 기준)
SESSION_MAX_HOURS = 24          # 로그인 후 사용 여부와 관계없이 세션이 끝나는 최대 시간
LOGIN_ACCOUNT_MAX_FAILS = 20    # IP와 관계없이 한 계정에 대한 실패가 이 횟수를 넘으면 계정 단위 잠금
LOGIN_ACCOUNT_LOCK_SEC = 900


def _validate(cfg: dict) -> dict:
    out = dict(DEFAULTS)
    host = str(cfg.get("host", DEFAULTS["host"])).strip()
    out["host"] = host if host in ALLOWED_HOSTS else DEFAULTS["host"]
    try:
        port = int(cfg.get("port", DEFAULT_PORT))
        out["port"] = port if 1 <= port <= 65535 else DEFAULT_PORT
    except (TypeError, ValueError):
        out["port"] = DEFAULT_PORT
    nets = []
    for raw in cfg.get("admin_allowed_ips") or []:
        try:
            nets.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError:
            pass
    out["admin_allowed_ips"] = nets
    out["tls"] = cfg.get("tls") is True
    out["cors_origins"] = [str(o).strip().rstrip("/") for o in (cfg.get("cors_origins") or [])
                           if re.match(r"^https?://[^\s/]+$", str(o).strip().rstrip("/"))][:20]
    key = str(cfg.get("enrollment_key") or "").strip()
    out["enrollment_key"] = key if 0 < len(key) <= 128 else ""
    for name, lo, hi in (("max_pending", 10, 5000), ("register_per_min", 1, 600)):
        try:
            v = int(cfg.get(name, DEFAULTS[name]))
            out[name] = v if lo <= v <= hi else DEFAULTS[name]
        except (TypeError, ValueError):
            out[name] = DEFAULTS[name]
    out["require_signed_packages"] = cfg.get("require_signed_packages") is True
    out["require_malware_scan"] = cfg.get("require_malware_scan") is True
    mode = str(cfg.get("default_usb_mode") or "allow")
    out["default_usb_mode"] = mode if mode in USB_MODE_VALUES else "allow"
    try:
        mb = int(cfg.get("security_log_mb", 128))
    except (TypeError, ValueError):
        mb = 128
    out["security_log_mb"] = mb if mb in SECURITY_LOG_CHOICES else 128
    out["admin_totp_required"] = cfg.get("admin_totp_required") is not False
    try:
        dl = int(cfg.get("max_concurrent_downloads", 20))
    except (TypeError, ValueError):
        dl = 20
    out["max_concurrent_downloads"] = dl if 1 <= dl <= 500 else 20
    return out


def load_server_config() -> dict:
    """설정 파일을 읽고(없으면 기본값으로 생성) 검증된 값을 반환"""
    cfg = {} if os.path.exists(CONFIG_FILE) else dict(NEW_INSTALL_DEFAULTS)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            cfg = {}
    valid = _validate(cfg)
    if valid != cfg:
        try:
            os.makedirs(BASE_DIR, exist_ok=True)
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(valid, f, indent=2, ensure_ascii=False)
        except OSError:
            pass
    return valid


SERVER_CONFIG = load_server_config()


def save_server_config(changes: dict) -> dict:
    """콘솔 설정 화면에서 바꾼 값을 저장 (검증 후 파일에 기록). tls·host·port 는 서버 재시작 후 적용"""
    cur = {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cur = json.load(f)
    except (OSError, ValueError):
        cur = dict(SERVER_CONFIG)
    cur.update(changes)
    valid = _validate(cur)
    os.makedirs(BASE_DIR, exist_ok=True)
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(valid, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_FILE)
    for k in ("admin_allowed_ips", "cors_origins", "enrollment_key", "max_pending", "register_per_min",
              "require_signed_packages", "require_malware_scan", "default_usb_mode", "security_log_mb"):
        SERVER_CONFIG[k] = valid[k]  # 즉시 적용되는 값
    return valid


def is_admin_ip_allowed(ip: str) -> bool:
    nets = SERVER_CONFIG.get("admin_allowed_ips") or []
    if not nets:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True  # 서버 PC 본인(콘솔 앱)은 항상 허용
    return any(addr in ipaddress.ip_network(n) for n in nets)
