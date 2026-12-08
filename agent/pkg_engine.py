"""사내 프로그램 배포 실행 엔진 (에이전트 측)

- 서버 서명 공개키 고정(최초 연결 시 저장, 이후 변경 거부) + 명령 서명 검증
- 설치된 프로그램 목록 수집 ('프로그램 추가/제거' 레지스트리)
- 설치 파일 다운로드(진행률) + SHA-256·크기 검증, 같은 파일은 캐시 재사용
- MSI: msiexec /qn 무인 설치·삭제, EXE: 등록된 무인 옵션으로 실행, 드라이버(zip): 서명 확인 후 pnputil (v3.0 P4)
- 제한 시간 초과 시 설치 프로세스를 강제 종료 (SYSTEM 권한이라 설치 화면이 보이지 않아 멈출 수 있음)
- v3.0 P6: 감지 규칙(ProductCode·파일 버전·레지스트리)으로 설치 여부·업그레이드 판정, 끊긴 다운로드 이어받기
  (받은 부분은 보관하고 Range 로 나머지만, 끝나면 파일 전체 SHA-256 재확인 — PKG-1), 스크립트(ps1·cmd) 실행과
  출력 끝 4KB 수집 (PKG-2)
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agent_log import get_logger
from config import DATA_DIR, load_signing_fingerprint
import transport

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
if IS_WIN:
    import winreg

PUBKEY_FILE = os.path.join(DATA_DIR, "server_signing.pub")
CACHE_DIR = os.path.join(DATA_DIR, "packages")
LOG_DIR = os.path.join(DATA_DIR, "logs")
SEEN_FILE = os.path.join(DATA_DIR, "pkg_seen.json")  # 이미 받은 배포 명령 (재전송 방지)
CACHE_KEEP = 5  # 최근 설치 파일 캐시 보관 개수
SEEN_KEEP = 1000
CMD_MAX_AGE = 8 * 86400  # 서버 대기열 보관 기간(7일) + 여유 1일. 이보다 오래된 명령은 재전송으로 보고 거부
SYSTEM_PROFILE_SID = "S-1-5-18"

log = get_logger()

SUCCESS_CODES = {0: "", 3010: "재부팅 후 적용됩니다", 1641: "설치 프로그램이 재부팅을 시작했습니다"}
MSI_ERRORS = {
    1602: "사용자가 설치를 취소함",
    1603: "설치 중 치명적 오류 (상세 내용은 PC의 설치 로그 확인)",
    1605: "설치되어 있지 않은 제품",
    1618: "다른 설치가 진행 중이라 시작하지 못함 (잠시 후 다시 시도)",
    1619: "설치 파일을 열 수 없음",
    1620: "설치 파일 형식이 올바르지 않음",
    1633: "이 PC 플랫폼(32/64비트)을 지원하지 않는 설치 파일",
    1638: "다른 버전이 이미 설치되어 있음",
    1639: "설치 옵션(명령줄)이 올바르지 않음",
}


class PackageError(Exception):
    def __init__(self, msg: str, exit_code: int | None = None):
        super().__init__(msg)
        self.exit_code = exit_code


# ==========================================================
# 서버 서명 공개키 고정 + 명령 검증
# ==========================================================
_PIN_WARNED: list = []


def key_fingerprint(b64: str) -> str:
    try:
        return hashlib.sha256(base64.b64decode(b64.strip())).hexdigest()
    except (ValueError, TypeError):
        return ""


def pin_pubkey(b64: str) -> None:
    """최초 1회만 저장. 이후 다른 키가 오면 무시하고 경고만 남긴다 (서버 사칭 방지).
    설치 시 서명 키 지문(signing_fingerprint)을 지정했다면 그 지문과 같은 키만 저장한다."""
    if not b64:
        return
    preset = load_signing_fingerprint()
    if preset and key_fingerprint(b64) != preset:
        if not _PIN_WARNED:
            _PIN_WARNED.append(1)
            log.warning("서버가 보낸 서명 키가 설치 시 지정한 지문과 다릅니다 → 고정하지 않음 (다른 서버이거나 "
                        "응답이 바뀌었을 수 있음. 지정 지문: %s…)", preset[:16])
        return
    try:
        if os.path.exists(PUBKEY_FILE):
            with open(PUBKEY_FILE, "r", encoding="ascii") as f:
                if f.read().strip() != b64.strip() and not _PIN_WARNED:
                    _PIN_WARNED.append(1)  # 같은 경고를 체크인마다 반복하지 않음
                    log.warning("서버 서명 키가 저장된 키와 다릅니다 → 무시 (서버를 새로 설치했다면 에이전트 앱 "
                                "[서버 연결 관리 › 서버 키 다시 고정] 실행 필요: %s)", PUBKEY_FILE)
            return
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(PUBKEY_FILE, "w", encoding="ascii") as f:
            f.write(b64.strip())
        log.info("서버 서명 공개키 저장 (이후 변경 불가)")
    except OSError as e:
        log.warning("서명 공개키 저장 실패: %s", e)


def _pinned_key() -> Ed25519PublicKey:
    """고정된 서버 서명 공개키. 설치 시 지정한 지문과 다르면(예: 지정 전에 다른 키가 고정됨) 사용하지 않는다."""
    with open(PUBKEY_FILE, "r", encoding="ascii") as f:
        b64 = f.read().strip()
    preset = load_signing_fingerprint()
    if preset and key_fingerprint(b64) != preset:
        raise PackageError("고정된 서버 서명 키가 설치 시 지정한 지문과 달라 정책·명령을 적용하지 않음 "
                           "(에이전트 앱 [서버 연결 관리 › 서버 키 다시 고정] 후 다시 연결)")
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))


def verify_command(payload: dict, machine_id: str) -> dict:
    """서명 검증에 성공한 경우에만 명령 내용(dict)을 돌려준다"""
    if not os.path.exists(PUBKEY_FILE):
        raise PackageError("서버 서명 공개키가 없어 명령을 검증할 수 없습니다 (에이전트 서비스를 다시 시작하세요)")
    pub = _pinned_key()
    try:
        blob = base64.b64decode(payload["signed"])
        pub.verify(base64.b64decode(payload["sig"]), blob)
    except (InvalidSignature, KeyError, ValueError) as e:
        raise PackageError(f"서명 검증 실패 — 위조되었거나 다른 서버가 보낸 명령이라 실행하지 않음 ({type(e).__name__})")
    body = json.loads(blob.decode("utf-8"))
    if body.get("v") != 1 or body.get("action") not in ("install", "uninstall"):
        raise PackageError("지원하지 않는 명령 형식")
    if body.get("machine_id") != machine_id:
        raise PackageError("다른 PC 대상 명령이라 실행하지 않음")
    return body


CONTROL_STATE_FILE = os.path.join(DATA_DIR, "control_state.json")
CONTROL_CLOCK_SLACK = 120  # 서버 시계가 조금 뒤로 조정돼도 정상 응답을 거부하지 않도록 허용하는 범위(초)


def load_control_state() -> dict:
    try:
        with open(CONTROL_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_control_state(**kv) -> dict:
    data = load_control_state()
    data.update(kv)
    tmp = CONTROL_STATE_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, CONTROL_STATE_FILE)
    except OSError as e:
        log.warning("제어 상태 저장 실패: %s", e)
    return data


def verify_control(res: dict, machine_id: str) -> dict | None:
    """체크인 응답의 서명된 제어 묶음(정책·규칙·저장장치·명령) 검증.

    반환: 검증된 제어 내용 / None(서명 기능이 없는 이전 서버 → 기존 필드 사용)
    서명이 한 번이라도 확인된 뒤에는 서명 없는 응답도 거부한다 (서명 제거 공격 방지).
    """
    ctl = res.get("control")
    state = load_control_state()
    if not ctl:
        if state.get("signed_seen"):
            raise PackageError("서명이 없는 서버 응답이라 정책·명령을 적용하지 않음 (서명 제거 의심)")
        return None
    if not os.path.exists(PUBKEY_FILE):
        raise PackageError("서버 서명 공개키가 없어 정책·명령을 검증할 수 없음")
    pub = _pinned_key()
    try:
        blob = base64.b64decode(ctl["signed"])
        pub.verify(base64.b64decode(ctl["sig"]), blob)
        body = json.loads(blob.decode("utf-8"))
    except (InvalidSignature, KeyError, ValueError, TypeError) as e:
        raise PackageError(f"정책·명령 서명 검증 실패 — 위조되었거나 다른 서버의 응답이라 적용하지 않음 ({type(e).__name__})")
    if body.get("v") != 1 or body.get("mid") != machine_id:
        raise PackageError("다른 PC 대상의 정책·명령이라 적용하지 않음")
    iat = float(body.get("iat") or 0)
    last = float(state.get("iat") or 0)
    seq = body.get("seq")
    last_seq = state.get("seq")
    if isinstance(seq, int) and not isinstance(seq, bool):
        # 서버 1.3 이상: 시계와 무관한 일련번호로 판단 → 서버 시계를 과거로 바로잡아도 정상 응답은 계속 적용
        if isinstance(last_seq, int) and seq <= last_seq:  # 서버는 같은 번호를 두 번 쓰지 않는다
            raise PackageError("이전에 받은 응답이 다시 들어와 적용하지 않음 (재전송 의심 · 일련번호)")
        save_control_state(signed_seen=True, seq=seq, iat=max(iat, last), clock_offset=iat - time.time())
        return body
    if isinstance(last_seq, int):
        # 일련번호를 쓰는 서버를 본 뒤 번호 없는 응답 = 업그레이드 전 응답의 재전송으로 본다
        raise PackageError("일련번호가 없는 이전 형식 응답이라 적용하지 않음 (재전송 의심)")
    if iat < last - CONTROL_CLOCK_SLACK:
        raise PackageError("이전에 받은 응답이 다시 들어와 적용하지 않음 (재전송 의심)")
    save_control_state(signed_seen=True, iat=max(iat, last), clock_offset=iat - time.time())
    return body


def _seen_key(body: dict) -> str:
    return f"{body.get('deployment_id')}:{body.get('issued_at')}"


def check_and_mark_fresh(body: dict) -> None:
    """같은 명령을 다시 보내는 재전송 공격 방지: 오래된 명령·이미 받은 명령은 거부하고, 통과하면 기록"""
    issued = float(body.get("issued_at") or 0)
    if not issued or time.time() - issued > CMD_MAX_AGE:
        raise PackageError("발행된 지 너무 오래된 명령이라 실행하지 않음 (재전송 의심)")
    key = _seen_key(body)
    try:
        with open(SEEN_FILE, "r", encoding="utf-8") as f:
            seen = json.load(f)
        if not isinstance(seen, list):
            seen = []
    except (OSError, ValueError):
        seen = []
    if key in seen:
        raise PackageError("이미 받은 명령이 다시 들어와 실행하지 않음 (재전송 의심)")
    seen = (seen + [key])[-SEEN_KEEP:]
    tmp = SEEN_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(seen, f)
        os.replace(tmp, SEEN_FILE)
    except OSError as e:
        log.warning("배포 명령 기록 저장 실패: %s", e)


# ==========================================================
# 설치된 프로그램 목록
# ==========================================================
UNINSTALL_KEYS = (
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0x0100),  # 64비트 보기
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0x0200),  # 32비트 보기
)


def _uninstall_roots(include_system_profile: bool):
    """(루트, 경로, 보기, 범위) — 범위 'machine' = PC 전체, 'system_profile' = SYSTEM 계정 전용 설치"""
    for path, view in UNINSTALL_KEYS:
        yield winreg.HKEY_LOCAL_MACHINE, path, view, "machine"
    if include_system_profile:
        # 사용자별(per-user) 설치 프로그램을 SYSTEM 권한으로 설치하면 SYSTEM 계정 영역에만 등록된다
        yield winreg.HKEY_USERS, SYSTEM_PROFILE_SID + "\\" + UNINSTALL_KEYS[0][0], 0, "system_profile"


def collect_software(include_system_profile: bool = False) -> list[dict]:
    """[{name, version, publisher, uninstall, quiet_uninstall, product_code, scope}] (시스템 구성요소 제외)"""
    if not IS_WIN:
        return []
    out, seen = [], set()
    for hive, path, view, scope in _uninstall_roots(include_system_profile):
        try:
            root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def val(n, default=""):
                            try:
                                return winreg.QueryValueEx(k, n)[0]
                            except OSError:
                                return default
                        name = str(val("DisplayName")).strip()
                        if not name or val("SystemComponent", 0) == 1 or val("ParentKeyName"):
                            continue
                        version = str(val("DisplayVersion")).strip()
                        if (name, version, scope) in seen:
                            continue
                        seen.add((name, version, scope))
                        out.append({
                            "name": name, "version": version, "publisher": str(val("Publisher")).strip(),
                            "uninstall": str(val("UninstallString")).strip(),
                            "quiet_uninstall": str(val("QuietUninstallString")).strip(),
                            "product_code": sub if re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", sub) and val("WindowsInstaller", 0) == 1 else "",
                            "scope": scope,
                        })
                except OSError:
                    continue
    out.sort(key=lambda x: x["name"].lower())
    return out


def public_software(items: list[dict]) -> list[dict]:
    """서버로 보낼 때는 이름·버전·게시자 + MSI ProductCode (v3.0 P6 감지 규칙)"""
    return [{"name": s["name"], "version": s["version"], "publisher": s["publisher"],
             "product_code": s.get("product_code", "")} for s in items]


# ==========================================================
# 감지 규칙 (v3.0 P6, S2)
# ==========================================================
def ver_tuple(v: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", v or "")][:4]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def file_version(path: str) -> str:
    """실행 파일·DLL 의 파일 버전 (없으면 '')"""
    try:
        import win32api

        info = win32api.GetFileVersionInfo(path, "\\")
        ms, ls = info["FileVersionMS"], info["FileVersionLS"]
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:  # noqa: BLE001
        return ""


def _reg_value(spec: str) -> tuple[bool, str]:
    """'HKLM\\경로|값이름' — 64비트 보기 먼저, 없으면 32비트 보기"""
    if not IS_WIN or "|" not in spec or not spec.upper().startswith("HKLM\\"):
        return False, ""
    path, name = spec[5:].split("|", 1)
    for view in (0x0100, 0x0200):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view) as k:
                return True, str(winreg.QueryValueEx(k, name)[0]).strip()[:64]
        except OSError:
            continue
    return False, ""


def eval_detect(t: str, v: str, name: str = "", software: list[dict] | None = None) -> tuple[bool, str]:
    """(설치됨, 버전)"""
    t = t or "name"
    if t == "none":
        return False, ""
    if t == "msi":
        code = (v or "").upper()
        for s in software if software is not None else collect_software():
            if s.get("product_code", "").upper() == code:
                return True, s.get("version", "")
        return False, ""
    if t == "file":
        path = os.path.expandvars(v or "")
        if "%" in path or not os.path.isfile(path):
            return False, ""
        return True, file_version(path)
    if t == "reg":
        return _reg_value(v or "")
    hit = find_installed(name)
    return (True, hit["version"]) if hit else (False, "")


def eval_control_detects(pdet: list, software: list[dict] | None = None) -> dict:
    """서버가 보낸 감지 규칙(파일·레지스트리) 평가 결과 {package_id: [설치됨, 버전]}"""
    out = {}
    for d in (pdet or [])[:200]:
        if isinstance(d, dict) and d.get("t") in ("file", "reg", "msi") and str(d.get("id", "")).isdigit():
            try:
                found, ver = eval_detect(d["t"], str(d.get("v") or ""), software=software)
            except Exception:  # noqa: BLE001
                found, ver = False, ""
            out[str(d["id"])] = [found, ver]
    return out


def already_installed(body: dict) -> str:
    """설치 전 확인: 같은 버전 이상이 이미 있으면 그 설명, 아니면 ''"""
    det = body.get("detect") or {}
    t = det.get("t") or "name"
    if t == "none" or not body.get("version"):
        return ""
    found, ver = eval_detect(t, det.get("v", ""), body.get("detect_name") or body.get("name", ""))
    if found and ver and ver_tuple(ver) >= ver_tuple(body["version"]):
        return f"이미 같은 버전 이상 설치됨 ({ver}) — 설치를 건너뜀"
    return ""


def find_installed(detect_name: str, include_system_profile: bool = False) -> dict | None:
    """PC 전체 설치를 먼저 찾고, 없으면 (요청 시) SYSTEM 계정 전용 설치도 찾는다"""
    key = (detect_name or "").strip().lower()
    if not key:
        return None
    items = [s for s in collect_software(include_system_profile) if key in s["name"].lower()]
    return next((s for s in items if s["scope"] == "machine"), None) or (items[0] if items else None)


SYSTEM_PROFILE_HINT = (
    "PC 전체가 아니라 SYSTEM 계정 전용으로 설치되어 사용자에게 보이지 않습니다. "
    "사용자별 설치 프로그램입니다 — 설치 인자에 '/allusers'(Electron·NSIS) 등 모든 사용자용 옵션을 추가하거나 "
    "PC 전체 설치용 설치 파일을 사용하세요"
)


# ==========================================================
# 다운로드
# ==========================================================
def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(server_url: str, ident: dict, body: dict, on_progress) -> str:
    folder = os.path.join(CACHE_DIR, body["sha256"])
    safe_name = re.sub(r'[\\/:*?"<>|]', "_", body["filename"])[:200]
    path = os.path.join(folder, safe_name)
    if os.path.exists(path) and os.path.getsize(path) == body["size"] and _sha256(path) == body["sha256"]:
        on_progress(100, "캐시된 설치 파일 사용")
        return path
    os.makedirs(folder, exist_ok=True)
    url = f"{server_url}/api/agent/packages/{body['package_id']}/file"
    tmp = path + ".part"  # 받은 부분은 지우지 않고 남겨 두었다가 이어받는다 (서비스 재시작 후에도)
    size = int(body["size"])
    last_err, fails, waited = None, 0, 0.0
    while True:
        have = os.path.getsize(tmp) if os.path.exists(tmp) else 0
        if have > size:
            os.remove(tmp)
            have = 0
        if have == size:
            break
        headers = {"X-Machine-ID": ident["machine_id"], "X-Agent-Token": ident["agent_token"]}
        if have:
            headers["Range"] = f"bytes={have}-"
        try:
            req = urllib.request.Request(url, headers=headers)
            with transport.urlopen(req, timeout=60) as resp:
                status = getattr(resp, "status", 200)
                mode = "ab" if have and status == 206 else "wb"
                got = have if mode == "ab" else 0
                if have and mode == "wb":
                    log.info("서버가 이어받기를 지원하지 않아 처음부터 받습니다")
                elif have:
                    on_progress(int(have * 100 / max(1, size)), f"이어받기 {have / 1048576:.1f} MB 부터")
                last_pct = -1
                with open(tmp, mode) as f:
                    while True:
                        chunk = resp.read(1024 * 256)
                        if not chunk:
                            break
                        f.write(chunk)
                        got += len(chunk)
                        pct = int(got * 100 / max(1, size))
                        if pct >= last_pct + 2:
                            last_pct = pct
                            on_progress(min(pct, 100), f"{got / 1048576:.1f} / {size / 1048576:.1f} MB")
            fails = 0
        except urllib.error.HTTPError as e:
            if e.code == 503 and waited < 3600:  # 동시 다운로드 상한 — 받은 부분은 두고 기다렸다 이어받는다
                delay = min(60.0, float(e.headers.get("Retry-After") or 30))
                on_progress(int(have * 100 / max(1, size)), "다른 PC 다운로드가 많아 잠시 후 이어받음")
                time.sleep(delay)
                waited += delay
                continue
            if e.code == 416:  # 받은 부분이 서버 파일과 맞지 않음 → 처음부터
                os.remove(tmp)
                continue
            if e.code in (403, 404, 410):
                raise PackageError(f"설치 파일을 받을 수 없음 (서버 응답 {e.code}) — 배포가 취소되었거나 파일이 삭제됨")
            last_err, fails = e, fails + 1
        except Exception as e:  # noqa: BLE001 (연결 끊김 등: 받은 부분을 두고 다시)
            last_err, fails = e, fails + 1
        if fails:
            if fails > 5:
                raise PackageError(f"설치 파일 다운로드 실패 (받은 부분은 보관, 다시 배포하면 이어받음): {last_err}")
            log.warning("설치 파일 다운로드 끊김 (%d/5): %s — 받은 부분부터 다시", fails, last_err)
            time.sleep(min(30, 3 * fails))
    # PKG-1: 이어받은 경우에도 파일 전체를 다시 계산해 서버 해시와 같을 때만 사용
    if os.path.getsize(tmp) != size or _sha256(tmp) != body["sha256"]:
        os.remove(tmp)
        raise PackageError("받은 파일이 서버에 등록된 파일과 다릅니다 (크기 또는 SHA-256 불일치) — 실행하지 않음")
    os.replace(tmp, path)
    _trim_cache()
    return path


def _trim_cache():
    try:
        dirs = sorted((os.path.join(CACHE_DIR, d) for d in os.listdir(CACHE_DIR)), key=os.path.getmtime)
        for d in dirs[:-CACHE_KEEP]:
            shutil.rmtree(d, ignore_errors=True)
    except OSError:
        pass


# ==========================================================
# 실행 (설치·삭제)
# ==========================================================
def _run(cmdline: str, timeout_min: int) -> int:
    log.info("실행: %s", cmdline)
    proc = subprocess.Popen(cmdline, creationflags=NOWIN, shell=False)
    try:
        return proc.wait(timeout=timeout_min * 60)
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=NOWIN)
        raise PackageError(
            f"{timeout_min}분 안에 끝나지 않아 강제 종료했습니다. 무인 설치 옵션이 맞는지 확인하세요 "
            "(옵션이 없으면 설치 화면이 보이지 않는 곳에서 입력을 기다리며 멈춥니다)"
        )


def _result(code: int, action: str, kind: str = "msi", log_path: str = "") -> str:
    if code in SUCCESS_CODES:
        return SUCCESS_CODES[code]
    if action == "uninstall" and code == 1605:
        return "이미 설치되어 있지 않음"
    if kind == "msi" or code in MSI_ERRORS:
        msg = MSI_ERRORS.get(code, f"종료 코드 {code}")
    else:
        # EXE 종료 코드는 제조사마다 의미가 달라 임의로 해석하지 않는다 (예: 코드 4)
        msg = (f"종료 코드 {code} (0x{code & 0xFFFFFFFF:08X}) — 설치 프로그램 고유 코드입니다. "
               "제조사 문서와 설치 로그로 원인을 확인하세요")
    tail = log_tail(log_path)
    if tail:
        msg += f" | 설치 로그: {tail}"
    raise PackageError(msg[:900], exit_code=code)


def log_tail(path: str, max_chars: int = 600) -> str:
    """설치 로그 끝부분 (MSI 로그는 'Return value 3' 주변 오류 줄을 우선)"""
    if not path or not os.path.exists(path):
        return ""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - 256 * 1024))
            raw = f.read()
        text = raw.decode("utf-16-le", errors="ignore") if raw[:200].count(b"\x00") > 50 else raw.decode(
            "utf-8", errors="ignore")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        err = [ln for ln in lines if re.search(r"Return value 3|error \d{4}|오류|failed|fatal", ln, re.I)]
        pick = (err[-3:] if err else lines[-3:])
        return " / ".join(pick)[-max_chars:]
    except OSError:
        return ""


OUTPUT_MAX = 4096


def _decode_output(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(raw) > 8 and raw[1:8:2] == b"\x00\x00\x00\x00"):
        try:
            return raw.decode("utf-16", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    for enc in ("utf-8", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def script_command(path: str, args: str) -> list[str]:
    """ps1 = PowerShell (실행 정책 무시, 프로필 없음) / cmd·bat = cmd.exe. 인자는 등록된 '설치 옵션'"""
    ext = os.path.splitext(path)[1].lower()
    extra = args.split() if args else []
    if ext == ".ps1":
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path] + extra
    if ext in (".cmd", ".bat"):
        return ["cmd.exe", "/d", "/c", path] + extra
    raise PackageError(f"지원하지 않는 스크립트 형식: {ext}")


def run_script(path: str, body: dict) -> tuple[int, str, str]:
    """(종료 코드, 결과 설명, 출력 끝 4KB). 0 이 아니면 실패로 본다"""
    out_path = os.path.join(LOG_DIR, f"script_{body['deployment_id']}.log")
    os.makedirs(LOG_DIR, exist_ok=True)
    cmd = script_command(path, (body.get("install_args") or "").strip())
    timeout = int(body.get("timeout_min") or 30) * 60
    log.info("스크립트 실행: %s", " ".join(cmd))
    with open(out_path, "wb") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                creationflags=NOWIN, cwd=os.path.dirname(path) or None)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=NOWIN)
            else:
                proc.kill()
            proc.wait()
            code = None
    with open(out_path, "rb") as f:
        f.seek(max(0, os.path.getsize(out_path) - OUTPUT_MAX * 2))
        text = _decode_output(f.read())[-OUTPUT_MAX:]
    if code is None:
        raise ScriptError(f"{timeout // 60}분 안에 끝나지 않아 강제 종료했습니다", None, text)
    if code != 0:
        raise ScriptError("스크립트가 오류로 끝남 (0 이 아닌 종료 코드)", code, text)
    return code, "스크립트 정상 종료", text


class ScriptError(PackageError):
    def __init__(self, msg: str, exit_code: int | None, output: str):
        super().__init__(msg, exit_code)
        self.output = output


def install(path: str, body: dict) -> tuple[int, str]:
    os.makedirs(LOG_DIR, exist_ok=True)
    if body["kind"] == "script":
        # v3.0 P6: 스크립트 — 서명된 명령으로만 실행, 출력 끝 4KB 를 body["_output"] 에 담아 보고 (PKG-2)
        if not os.path.exists(path) or _sha256(path) != body["sha256"]:
            raise PackageError("실행 직전 스크립트 파일 확인 실패 (SHA-256 불일치) — 실행하지 않음")
        code, note, out = run_script(path, body)
        body["_output"] = out
        return code, note
    if body["kind"] == "driver":
        # v3.0 P4: INF 드라이버 묶음(zip) — 카탈로그 서명 확인 후 pnputil 로 설치 (wmi_inv.py)
        if not os.path.exists(path) or _sha256(path) != body["sha256"]:
            raise PackageError("실행 직전 설치 파일 확인 실패 (SHA-256 불일치) — 실행하지 않음")
        import wmi_inv
        try:
            return wmi_inv.install_zip(path, body)
        except wmi_inv.DriverError as e:
            raise PackageError(str(e)[:900], exit_code=e.exit_code)
    args = (body.get("install_args") or "").strip()
    # 설치 옵션의 {LOG} 는 이 PC의 설치 로그 경로로 바뀐다 (예: Kaspersky "/s /pLOG={LOG}", InstallShield "/l*v {LOG}")
    exe_log = os.path.join(LOG_DIR, f"install_{body['deployment_id']}.log")
    args = args.replace("{LOG}", exe_log)
    if body["kind"] == "msi":
        log_path = os.path.join(LOG_DIR, f"msi_{body['deployment_id']}.log")
        cmd = f'msiexec.exe /i "{path}" /qn /norestart /l*v "{log_path}" {args}'.strip()
    else:
        log_path = exe_log
        cmd = f'"{path}" {args}'.strip()
    # 실행 직전에 한 번 더 확인 (다운로드·캐시 확인 이후 파일이 바뀌지 않았는지)
    if not os.path.exists(path) or _sha256(path) != body["sha256"]:
        raise PackageError("실행 직전 설치 파일 확인 실패 (SHA-256 불일치) — 실행하지 않음")
    code = _run(cmd, int(body.get("timeout_min") or 30))
    return code, _result(code, "install", body["kind"], log_path)


# 일반 사용자가 쓸 수 있는 계정(그룹) SID: Everyone, Authenticated Users, Users, INTERACTIVE
_USER_SIDS = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4"}
# 파일 내용·권한·소유자를 바꿀 수 있는 권한 비트 (FILE_WRITE_DATA, FILE_APPEND_DATA, WRITE_DAC, WRITE_OWNER,
# DELETE, GENERIC_WRITE, GENERIC_ALL)
_WRITE_MASK = 0x0002 | 0x0004 | 0x00040000 | 0x00080000 | 0x00010000 | 0x40000000 | 0x10000000


def exe_from_cmdline(cmd: str) -> str:
    """삭제 명령 문자열에서 실행 파일 경로만 꺼낸다 ("C:\\a b\\x.exe" /S → C:\\a b\\x.exe)"""
    cmd = (cmd or "").strip()
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    m = re.match(r"(.+?\.exe)(?:\s|$)", cmd, re.I)
    return m.group(1) if m else cmd.split(" ", 1)[0]


def user_writable_location(path: str) -> bool:
    """경로만으로 판단: 사용자 프로필(공용 폴더 포함)·AppData·임시 폴더 아래는 일반 사용자가 바꿀 수 있는 위치.
    레지스트리의 삭제 명령은 항상 Windows 경로이므로 ntpath 로 비교한다."""
    import ntpath

    p = ntpath.normcase(ntpath.normpath(path or ""))
    users = ntpath.normcase(os.environ.get("SystemDrive", "C:") + "\\Users\\")
    return p.startswith(users) or "\\temp\\" in p or "\\appdata\\" in p


def _acl_user_writable(path: str) -> bool:
    """파일 또는 그 폴더의 ACL 에서 일반 사용자 그룹에 쓰기 권한이 있으면 True (확인 불가 시 False)"""
    try:
        import win32security
    except ImportError:
        return False
    for target in (path, os.path.dirname(path)):
        try:
            sd = win32security.GetFileSecurity(target, win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
            if dacl is None:
                return True  # DACL 없음 = 모든 사용자 전체 권한
            for i in range(dacl.GetAceCount()):
                (ace_type, _flags), mask, sid = dacl.GetAce(i)[:3]
                if ace_type == 0 and win32security.ConvertSidToStringSid(sid) in _USER_SIDS and mask & _WRITE_MASK:
                    return True
        except Exception:  # noqa: BLE001
            continue
    return False


def check_uninstaller(cmd: str) -> None:
    """레지스트리의 삭제 명령을 SYSTEM 으로 실행하기 전 확인: 일반 사용자가 바꿀 수 있는 실행 파일이면 실행하지 않음
    (사용자 폴더에 있는 삭제 프로그램을 바꿔치기해 SYSTEM 권한을 얻는 권한 상승 방지)"""
    exe = exe_from_cmdline(cmd)
    if re.search(r"(^|\\)msiexec(\.exe)?$", exe, re.I):
        return
    if user_writable_location(exe) or (IS_WIN and os.path.exists(exe) and _acl_user_writable(exe)):
        raise PackageError(
            f"삭제 프로그램이 일반 사용자가 바꿀 수 있는 위치에 있어 SYSTEM 권한으로 실행하지 않았습니다 ({exe[:160]}). "
            "콘솔의 프로그램 정보에 '삭제 명령'을 직접 입력하세요")


def uninstall(body: dict) -> tuple[int, str]:
    if body.get("kind") == "script":
        raise PackageError("스크립트는 삭제할 수 없습니다 (실행만 가능).")
    if body.get("kind") == "driver":
        raise PackageError("드라이버는 삭제 대신 [드라이버 관리 › 롤백]으로 이전 버전으로 되돌립니다.")
    timeout = int(body.get("timeout_min") or 30)
    if (body.get("uninstall_cmd") or "").strip():
        code = _run(body["uninstall_cmd"].strip(), timeout)
        return code, _result(code, "uninstall", "exe")
    entry = find_installed(body.get("detect_name") or body.get("name"), include_system_profile=True)
    if not entry:
        return 0, "설치되어 있지 않음 (삭제할 항목 없음)"
    if entry["product_code"]:
        cmd = f"msiexec.exe /x {entry['product_code']} /qn /norestart"
    elif entry["quiet_uninstall"]:
        cmd = entry["quiet_uninstall"]
        check_uninstaller(cmd)
    elif re.search(r"msiexec", entry["uninstall"], re.I):
        cmd = re.sub(r"/I", "/X", entry["uninstall"], flags=re.I) + " /qn /norestart"
    elif entry["uninstall"]:
        raise PackageError(
            "이 프로그램은 무인 삭제 방법을 알 수 없습니다. 콘솔의 프로그램 정보에 '삭제 명령'(무인 옵션 포함)을 입력하세요"
        )
    else:
        raise PackageError("삭제 정보가 없는 프로그램입니다")
    code = _run(cmd, timeout)
    return code, _result(code, "uninstall")
