"""에이전트 서버 주소 설정 (단일 설정 지점)

관제 서버 주소는 C:\\ProgramData\\AURORA\\agent_config.json 한 곳에서만 읽는다.
이 파일은 트레이 앱(설정 창)이 저장하며, 서비스/워커/트레이가 모두 같은 파일을 사용한다.

{
  "server_ip": "192.168.0.10",
  "server_port": 1557,
  "enroll_key": "",            // (선택) 서버 enrollment_key
  "tls_fingerprint": "",       // (선택) 서버 HTTPS 인증서 SHA-256 — 첫 연결부터 이 인증서만 신뢰
  "signing_fingerprint": ""    // (선택) 서버 서명 공개키 SHA-256 — 첫 연결부터 이 키만 신뢰
}
"""
import json
import os
import re
import sys

DEFAULT_SERVER_IP = "127.0.0.1"
DEFAULT_SERVER_PORT = 1557

DATA_DIR = (
    os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "AURORA")
    if sys.platform == "win32"
    else os.path.expanduser("~/.aurora")
)
CONFIG_FILE = os.path.join(DATA_DIR, "agent_config.json")


def _normalize_host(raw: str) -> str:
    host = re.sub(r"^https?://", "", str(raw or "").strip(), flags=re.I)
    host = host.split("/")[0]
    host = re.sub(r":\d+$", "", host)
    return host or DEFAULT_SERVER_IP


def load_server_address() -> tuple[str, int]:
    ip, port = DEFAULT_SERVER_IP, DEFAULT_SERVER_PORT
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if cfg.get("server_ip"):
            ip = _normalize_host(cfg["server_ip"])
            port = int(cfg.get("server_port") or DEFAULT_SERVER_PORT)
        elif cfg.get("server_url"):  # 이전 버전 설정 파일 호환
            m = re.match(r"^(?:https?://)?([^/:]+)(?::(\d+))?", str(cfg["server_url"]).strip())
            if m:
                ip = m.group(1)
                port = int(m.group(2) or DEFAULT_SERVER_PORT)
    except (OSError, ValueError, TypeError):
        pass
    return ip, port


def load_enroll_key() -> str:
    """등록 키 (서버 설정 enrollment_key 와 같아야 등록 요청이 받아들여짐). 설치 시 agent_config.json 에 기록"""
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return str(json.load(f).get("enroll_key") or "")[:128]
    except (OSError, ValueError, AttributeError):
        return ""


def _hex_fp(v) -> str:
    fp = re.sub(r"[\s:]", "", str(v or "")).lower()
    return fp if re.fullmatch(r"[0-9a-f]{64}", fp) else ""


def load_signing_fingerprint() -> str:
    """설치 시 지정한 관제 서버 서명 공개키 지문(SHA-256, 64자리 16진수).
    값이 있으면 첫 연결에서도 이 지문과 같은 키만 고정한다 (첫 응답 바꿔치기로 공격자 키를 고정하는 것 방지).
    설치 명령: AURORA Endpoint Agent Setup.exe /SIGNFP=<콘솔 설정 › 보안 상태의 서명 키 지문>"""
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return _hex_fp(json.load(f).get("signing_fingerprint"))
    except (OSError, ValueError, AttributeError):
        return ""


def load_server_url() -> str:
    """https://주소:포트 또는 http://주소:포트 (HTTPS 여부와 인증서 고정은 transport 가 판단)"""
    import transport

    return transport.server_url()
