"""관제 서버 통신 (HTTPS 인증서 고정 + HTTP 하위 호환)

- 서버가 HTTPS(server_config.json "tls": true)면 처음 연결한 인증서의 SHA-256 지문을 고정한다(TOFU).
  설치 시 agent_config.json 에 "tls_fingerprint" 를 넣어 두면 첫 연결부터 그 지문만 신뢰한다.
- 한 번이라도 HTTPS 지문을 고정하면 이후에는 HTTP 로 내려가지 않는다(다운그레이드 방지).
  지문이 다르면 연결을 거부하고 경고를 남긴다 → 서버 인증서를 교체했다면 관리자가
  에이전트 앱 [서버 연결 관리 › 서버 키 다시 고정] 으로 고정값을 지운다.
- 서버가 아직 HTTP 만 제공하면 HTTP 로 통신하고, 10분마다 HTTPS 전환 여부를 다시 확인한다.
"""
import hashlib
import http.client
import json
import os
import socket
import ssl
import threading
import time
import urllib.request

from agent_log import get_logger
from config import CONFIG_FILE, DATA_DIR, load_server_address

log = get_logger()

PIN_FILE = os.path.join(DATA_DIR, "server_tls.json")
PROBE_INTERVAL = 600

_lock = threading.Lock()
_state = {"scheme": None, "probe_ts": 0.0, "addr": None}


class TlsPinError(ssl.SSLError):
    pass


def _preset_fingerprint() -> str:
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            fp = str(json.load(f).get("tls_fingerprint") or "")
        return fp.replace(":", "").strip().lower()
    except (OSError, ValueError, AttributeError):
        return ""


def load_pin() -> dict:
    try:
        with open(PIN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) and data.get("fp") else {}
    except (OSError, ValueError):
        return {}


def save_pin(fp: str, pem: str) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = PIN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"fp": fp, "pem": pem, "pinned_at": time.time()}, f)
    os.replace(tmp, PIN_FILE)


def _ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # 신뢰는 아래의 인증서 지문 고정으로 판단 (사설 인증서·IP 주소 접속 지원)
    return ctx


def _expected_fp() -> str:
    return load_pin().get("fp") or _preset_fingerprint()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        kwargs["context"] = _ctx()
        super().__init__(*args, **kwargs)

    def connect(self):
        super().connect()
        der = self.sock.getpeercert(binary_form=True) or b""
        fp = hashlib.sha256(der).hexdigest()
        expected = _expected_fp()
        if not expected:
            pem = ssl.DER_cert_to_PEM_cert(der)
            save_pin(fp, pem)
            log.info("관제 서버 HTTPS 인증서 고정 (SHA-256 %s…)", fp[:16])
        elif fp != expected:
            self.sock.close()
            raise TlsPinError(f"관제 서버 인증서가 고정된 인증서와 다릅니다 (받은 지문 {fp[:16]}…) — 연결 거부")
        elif not load_pin():
            save_pin(fp, ssl.DER_cert_to_PEM_cert(der))


class _PinnedHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req)


_opener = urllib.request.build_opener(_PinnedHandler)


def _probe_https(host: str, port: int) -> bool:
    """서버가 HTTPS 를 제공하는지 확인 (TLS 핸드셰이크만)"""
    try:
        with socket.create_connection((host, port), timeout=5) as raw:
            with _ctx().wrap_socket(raw, server_hostname=host):
                return True
    except (OSError, ssl.SSLError):
        return False


def scheme() -> str:
    """현재 사용할 프로토콜 ('https' | 'http')"""
    host, port = load_server_address()
    with _lock:
        if _state["addr"] != (host, port):
            _state.update(addr=(host, port), scheme=None, probe_ts=0.0)
        if load_pin() or _preset_fingerprint():
            _state["scheme"] = "https"  # 고정 후에는 HTTP 로 내려가지 않음
            return "https"
        now = time.time()
        if _state["scheme"] is None or (_state["scheme"] == "http" and now - _state["probe_ts"] > PROBE_INTERVAL):
            _state["probe_ts"] = now
            _state["scheme"] = "https" if _probe_https(host, port) else "http"
            if _state["scheme"] == "http":
                log.info("관제 서버가 HTTPS 를 제공하지 않아 HTTP 로 통신합니다 (서버 설정에서 HTTPS 를 켜는 것을 권장)")
        return _state["scheme"]


def server_url() -> str:
    host, port = load_server_address()
    return f"{scheme()}://{host}:{port}"


def urlopen(req, timeout: float = 15):
    """urllib.request.urlopen 대체: HTTPS 는 인증서 지문을 확인한다"""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    if url.startswith("https://"):
        return _opener.open(req, timeout=timeout)
    if load_pin() or _preset_fingerprint():
        raise TlsPinError("HTTPS 인증서를 고정한 서버에 HTTP 로 연결하지 않습니다 (다운그레이드 차단)")
    return urllib.request.urlopen(req, timeout=timeout)


def reset_pin() -> bool:
    """관리자 요청 시 고정값 삭제 (서버 인증서 교체 후)"""
    try:
        os.remove(PIN_FILE)
    except FileNotFoundError:
        pass
    with _lock:
        _state.update(scheme=None, probe_ts=0.0)
    return True
