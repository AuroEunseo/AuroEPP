"""레지스트리 정책 경로·값 규칙 (v3.0 P2) — 서버(backend/app/reg_rules.py)와 에이전트(agent/reg_rules.py)가 같은 파일을 쓴다.

두 파일은 내용이 똑같아야 한다 (tests/reg 시험이 확인). 한쪽만 고치지 말 것.

- 허용 루트: HKLM\\SOFTWARE, HKLM\\SYSTEM\\CurrentControlSet\\Control, HKCU\\Software, HKCU\\Control Panel
- 금지 경로(R2): 서비스·로그온·자동 실행·코드 주입에 쓰이는 키, 보안 공급자, Kaspersky 키 → 저장·적용·조회 모두 거부
- 재확인 경로: 보안 기능을 끌 수 있는 정책 → 관리자가 한 번 더 확인해야 저장
- 형식: DWORD · QWORD · SZ · EXPAND_SZ · MULTI_SZ · BINARY, 동작: 값 설정(기본) · 값 삭제(op=delete)
"""
import re

TYPE_CODES = {"SZ": 1, "EXPAND_SZ": 2, "BINARY": 3, "DWORD": 4, "MULTI_SZ": 7, "QWORD": 11}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
HIVES = ("HKLM", "HKCU")
LEGACY_ROOT = "SOFTWARE\\POLICIES\\"

ROOT_LABELS = {
    "HKLM": "HKLM\\SOFTWARE, HKLM\\SYSTEM\\CurrentControlSet\\Control",
    "HKCU": "HKCU\\Software, HKCU\\Control Panel",
}
ALLOWED_ROOTS = {
    "HKLM": ("SOFTWARE", "SYSTEM\\CURRENTCONTROLSET\\CONTROL"),
    "HKCU": ("SOFTWARE", "CONTROL PANEL"),
}

_WIN = "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION"
_NT = "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"
_W64 = "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS\\CURRENTVERSION"
_NT64 = "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"
_AUTORUN = ("RUN", "RUNONCE", "RUNONCEEX", "RUNSERVICES", "RUNSERVICESONCE")

# 키 자체와 그 하위 전체를 금지 (대문자, 앞뒤 역슬래시 없음)
DENIED = {
    "HKLM": (
        "SYSTEM\\CURRENTCONTROLSET\\SERVICES",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\LSA",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SECURITYPROVIDERS",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SAFEBOOT",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\NETWORKPROVIDER",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\PRINT\\MONITORS",
        "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\WMI\\AUTOLOGGER",
        "SOFTWARE\\CLASSES",
        "SOFTWARE\\WOW6432NODE\\CLASSES",
        "SOFTWARE\\MICROSOFT\\COMMAND PROCESSOR",
        "SOFTWARE\\MICROSOFT\\ACTIVE SETUP",
        "SOFTWARE\\MICROSOFT\\CRYPTOGRAPHY",
        "SOFTWARE\\MICROSOFT\\WINDOWS DEFENDER",
        "SOFTWARE\\KASPERSKYLAB",
        "SOFTWARE\\WOW6432NODE\\KASPERSKYLAB",
        "SOFTWARE\\POLICIES\\KASPERSKYLAB",
        _NT + "\\WINLOGON",
        _NT + "\\IMAGE FILE EXECUTION OPTIONS",
        _NT + "\\SILENTPROCESSEXIT",
        _NT + "\\WINDOWS",
        _NT + "\\APPCOMPATFLAGS",
        _NT64 + "\\WINDOWS",
        _NT64 + "\\IMAGE FILE EXECUTION OPTIONS",
        _WIN + "\\EXPLORER\\BROWSER HELPER OBJECTS",
        _WIN + "\\SHELLSERVICEOBJECTDELAYLOAD",
        _WIN + "\\AUTHENTICATION",
        *(_WIN + "\\" + k for k in _AUTORUN),
        *(_W64 + "\\" + k for k in _AUTORUN),
    ),
    "HKCU": (
        "SOFTWARE\\CLASSES",
        "SOFTWARE\\MICROSOFT\\COMMAND PROCESSOR",
        "SOFTWARE\\KASPERSKYLAB",
        _NT + "\\WINLOGON",
        _NT + "\\WINDOWS",
        *(_WIN + "\\" + k for k in _AUTORUN),
    ),
}

# 보안 기능에 영향 → 관리자 재확인 (기존 RISKY_POLICY_PATHS 를 포함·확장)
CONFIRM = (
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER",
    "SOFTWARE\\POLICIES\\MICROSOFT\\MICROSOFT ANTIMALWARE",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWSFIREWALL",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\EVENTLOG",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\SYSTEM",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\TERMINAL SERVICES",
    "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEGUARD",
    "SOFTWARE\\POLICIES\\MICROSOFT\\FVE",
    _WIN + "\\POLICIES\\SYSTEM",
    "SYSTEM\\CURRENTCONTROLSET\\CONTROL",
)

# USB 저장장치 기능(v3.0 P3)이 직접 관리하는 키 — 레지스트리 정책으로 넣으면 서로 덮어쓰므로 금지
USB_OWNED = ("SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\REMOVABLESTORAGEDEVICES",)

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})*$")
_SID = re.compile(r"^S-1-(5-21|12-1)-[0-9-]+$", re.IGNORECASE)
MAX_STR = 4096
MAX_MULTI = 64
MAX_BIN_BYTES = 4096


class RuleError(ValueError):
    pass


def _under(path_u: str, prefix: str) -> bool:
    return path_u == prefix or path_u.startswith(prefix + "\\")


def normalize_path(path: str) -> str:
    p = str(path or "").strip()
    if (not p or len(p) > 512 or "/" in p or "\\\\" in p or p.startswith("\\") or p.endswith("\\")
            or _CTRL.search(p)):
        raise RuleError("레지스트리 경로 형식이 올바르지 않습니다 (역슬래시로 구분, 앞뒤 역슬래시 없이 512자 이내).")
    return p


def split_hku(path: str) -> tuple[str, str, str]:
    """변경 기록 경로 → (hive, sid, path). 'HKU\\<SID>\\Software\\..' 는 HKCU 로 본다"""
    p = str(path or "")
    if p.upper().startswith("HKU\\"):
        parts = p.split("\\", 2)
        if len(parts) == 3 and _SID.match(parts[1]):
            return "HKCU", parts[1], parts[2]
        raise RuleError("사용자 하이브 경로 형식이 올바르지 않습니다.")
    return "HKLM", "", p


def classify(hive: str, path: str) -> tuple[str, str]:
    """('deny' | 'confirm' | 'ok', 사유)"""
    hive = str(hive or "HKLM").upper()
    if hive not in HIVES:
        return "deny", "HKLM 또는 HKCU 만 사용할 수 있습니다."
    try:
        orig = normalize_path(path)
    except RuleError as e:
        return "deny", str(e)
    p = orig.upper()
    if not any(_under(p, r) for r in ALLOWED_ROOTS[hive]):
        return "deny", f"허용된 위치({ROOT_LABELS[hive]}) 밖의 경로입니다."
    if hive == "HKLM":
        for u in USB_OWNED:
            if _under(p, u):
                return "deny", f"USB 저장장치 정책 화면에서 관리하는 경로입니다 ({hive}\\{orig[:len(u)]})."
    for d in DENIED[hive]:
        if _under(p, d):
            return "deny", f"보호 경로라 변경·조회할 수 없습니다 ({hive}\\{orig[:len(d)]})."
    if hive == "HKLM":
        for c in CONFIRM:
            if _under(p, c):
                return "confirm", f"보안 기능에 영향을 줄 수 있는 경로입니다 ({hive}\\{orig[:len(c)]})."
    return "ok", ""


def _check_text(v, what: str):
    if not isinstance(v, str) or len(v) > MAX_STR or _CTRL.search(v):
        raise RuleError(f"{what} 값은 제어 문자 없이 {MAX_STR}자 이내 문자열이어야 합니다.")


def validate_item(item: dict) -> dict:
    """정책 항목 검사 + 정규화. 반환: {hive, path, name, type, value, op?, note?}. 잘못되면 RuleError"""
    if not isinstance(item, dict):
        raise RuleError("정책 항목 형식이 올바르지 않습니다.")
    hive = str(item.get("hive") or "HKLM").upper()
    path = normalize_path(item.get("path"))
    name = str(item.get("name") or "")
    if not name or len(name) > 256 or _CTRL.search(name):
        raise RuleError("값 이름은 제어 문자 없이 1~256자여야 합니다.")
    verdict, why = classify(hive, path)
    if verdict == "deny":
        raise RuleError(why)
    out = {"hive": hive, "path": path, "name": name}
    if item.get("note"):
        out["note"] = str(item["note"])[:200]
    op = item.get("op")
    if op == "delete":
        out.update(op="delete", type=str(item.get("type") or "DWORD").upper())
        if out["type"] not in TYPE_CODES:
            out["type"] = "DWORD"
        return out
    if op not in (None, ""):
        raise RuleError("작업은 값 설정(기본) 또는 delete 만 쓸 수 있습니다.")
    typ = str(item.get("type") or "").upper()
    if typ not in TYPE_CODES:
        raise RuleError("형식은 DWORD · QWORD · SZ · EXPAND_SZ · MULTI_SZ · BINARY 중 하나여야 합니다.")
    v = item.get("value")
    if typ in ("DWORD", "QWORD"):
        if isinstance(v, str) and v.strip().isdigit():
            v = int(v.strip())
        hi = 0xFFFFFFFF if typ == "DWORD" else 0xFFFFFFFFFFFFFFFF
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= hi:
            raise RuleError(f"{typ} 값은 0~{hi} 범위의 정수여야 합니다.")
    elif typ in ("SZ", "EXPAND_SZ"):
        _check_text(v, "문자열")
    elif typ == "MULTI_SZ":
        if not isinstance(v, list) or len(v) > MAX_MULTI:
            raise RuleError(f"다중 문자열은 {MAX_MULTI}줄 이내 목록이어야 합니다.")
        for line in v:
            _check_text(line, "다중 문자열의 각 줄")
            if not line:
                raise RuleError("다중 문자열에 빈 줄은 넣을 수 없습니다.")
    elif typ == "BINARY":
        if not isinstance(v, str) or not _HEX.match(v.replace(" ", "")) or len(v.replace(" ", "")) > MAX_BIN_BYTES * 2:
            raise RuleError(f"바이너리 값은 16진수 문자열(최대 {MAX_BIN_BYTES}바이트)이어야 합니다.")
        v = v.replace(" ", "").lower()
    out.update(type=typ, value=v)
    return out


def item_key(item: dict) -> str:
    return f"{str(item.get('hive') or 'HKLM').upper()}\\{item.get('path')}\\{item.get('name')}".upper()


def usb_owned(item: dict) -> bool:
    """USB 저장장치 기능이 관리하는 키의 항목인지 (예전에 저장된 정책에서 걸러 낼 때 사용)"""
    hive = str(item.get("hive") or "HKLM").upper()
    try:
        p = normalize_path(item.get("path") or "").upper()
    except RuleError:
        return False
    return hive == "HKLM" and any(_under(p, u) for u in USB_OWNED)


def legacy_ok(item: dict) -> bool:
    """에이전트 1.4 이하가 처리할 수 있는 항목 (HKLM\\SOFTWARE\\Policies, DWORD·SZ, 설정·삭제)"""
    return (str(item.get("hive") or "HKLM").upper() == "HKLM"
            and str(item.get("path") or "").upper().startswith(LEGACY_ROOT)
            and (item.get("op") == "delete" or item.get("type") in ("DWORD", "SZ")))
