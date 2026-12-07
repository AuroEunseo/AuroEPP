"""v3.0 P4 — 드라이버 인벤토리 · 문제 장치 · INF 설치 · 롤백 (에이전트)

- D1 인벤토리: WMI(COM) Win32_PnPSignedDriver → 장치명·하드웨어 ID·버전·날짜·INF·서명 여부
         드라이버 저장소(Get-WindowsDriver -Online, DISM) → 같은 드라이버의 이전 버전 보관 여부 (롤백 가능 판단)
- D2 문제 장치: Win32_PnPEntity.ConfigManagerErrorCode ≠ 0 (사용 안 함(22)은 문제로 치지 않음)
- D3 INF 설치: zip 을 안전하게 풀고(경로 탈출·크기 검사) 카탈로그(.cat) 서명이 유효할 때만 pnputil /add-driver /install
- D4 롤백: 현재 드라이버 패키지(oemNN.inf)를 저장소에서 지우고(/uninstall) Windows 가 남은 이전 버전으로 다시 설치
         버전 고정은 wua_com 의 드라이버 고정 목록으로 Windows 업데이트가 덮어쓰지 못하게 숨긴다 (장치 사용은 막지 않음)
- INV-1: 인벤토리 해시가 같으면 서버로 보내지 않는다
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from agent_log import get_logger

log = get_logger()

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
DISABLED_CODE = 22             # 사용 안 함 (관리자·AuroEPP USB 차단 등) — 문제 장치로 보지 않음
NOT_PRESENT_CODE = 45          # 연결 안 됨
ZIP_MAX_FILES = 3000
ZIP_MAX_BYTES = 2 * 1024 ** 3
PNPUTIL_CODES = {0: "", 3010: "재부팅 후 적용됩니다",
                 259: "드라이버를 저장소에 추가했지만 이 PC에 맞는 장치가 없어 설치하지 않았습니다"}


class DriverError(Exception):
    def __init__(self, msg: str, exit_code: int | None = None):
        super().__init__(msg)
        self.exit_code = exit_code


# ------------------------------------------------------------------ 공용
def ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:4]:
        m = re.match(r"\d+", p.strip())
        out.append(int(m.group()) if m else 0)
    return tuple(out + [0] * (4 - len(out)))


def cim_date(v) -> str:
    """'20230115000000.******+000' / datetime → '2023-01-15'"""
    s = str(v or "")
    m = re.match(r"(\d{4})(\d{2})(\d{2})", s) or re.match(r"(\d{4})-(\d{2})-(\d{2})", s)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else ""


def hwid_match(pin: str, hwid: str) -> bool:
    """고정 하드웨어 ID 와 장치·업데이트 하드웨어 ID 가 같은 장치를 가리키는지 ('&' 경계 앞부분 일치)"""
    a, b = str(pin or "").upper().strip(), str(hwid or "").upper().strip()
    if not a or not b:
        return False
    if a == b:
        return True
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return long_.startswith(short) and long_[len(short)] in "&\\"


def normalize_device(r: dict) -> dict | None:
    dev = str(r.get("DeviceID") or "")[:400]
    if not dev:
        return None
    hwid = r.get("HardWareID") or r.get("HardwareID") or ""
    if isinstance(hwid, (list, tuple)):
        hwid = hwid[0] if hwid else ""
    provider = str(r.get("DriverProviderName") or "")[:128]
    inf = str(r.get("InfName") or "")[:64].lower()
    return {
        "id": dev,
        "name": str(r.get("DeviceName") or r.get("FriendlyName") or "")[:200],
        "cls": str(r.get("DeviceClass") or "")[:64],
        "hwid": str(hwid)[:300],
        "mfr": str(r.get("Manufacturer") or "")[:128],
        "provider": provider,
        "ver": str(r.get("DriverVersion") or "")[:64],
        "date": cim_date(r.get("DriverDate")),
        "inf": inf,
        "signed": bool(r.get("IsSigned")),
        "signer": str(r.get("Signer") or "")[:128],
        # Windows 기본(받은 편지함) 드라이버: 저장소의 oemNN.inf 가 아님
        "inbox": not inf.startswith("oem"),
        "problem": 0,
    }


def normalize_store(r: dict) -> dict | None:
    pub = str(r.get("Driver") or r.get("published") or "").lower()
    if not pub.startswith("oem"):
        return None
    orig = re.split(r"[\\/]", str(r.get("OriginalFileName") or r.get("original") or ""))[-1].lower()
    return {"inf": pub[:64], "orig": orig[:128], "provider": str(r.get("ProviderName") or "")[:128],
            "cls": str(r.get("ClassName") or "")[:64], "ver": str(r.get("Version") or "")[:64],
            "date": cim_date(r.get("Date"))}


def build_inventory(devices: list[dict], problems: dict, store: list[dict]) -> dict:
    """장치·문제 코드·저장소를 합쳐 보고 형식으로 (정렬해 해시가 안정적이도록)"""
    by_id = {d["id"]: d for d in devices}
    extra = []
    for dev_id, p in problems.items():
        code = int(p.get("code") or 0)
        if dev_id in by_id:
            by_id[dev_id]["problem"] = code
        else:
            # 드라이버가 아예 없는 장치(코드 28 등)도 문제 장치로 포함
            extra.append({"id": dev_id, "name": p.get("name", "")[:200], "cls": p.get("cls", "")[:64],
                          "hwid": p.get("hwid", "")[:300], "mfr": "", "provider": "", "ver": "", "date": "",
                          "inf": "", "signed": False, "signer": "", "inbox": False, "problem": code})
    devs = sorted(list(by_id.values()) + extra, key=lambda d: d["id"])
    st = sorted(store, key=lambda s: s["inf"])
    inv = {"devices": devs, "store": st}
    inv["hash"] = hashlib.sha1(json.dumps(inv, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
    return inv


def rollback_candidate(device: dict, store: list[dict]) -> dict | None:
    """롤백하면 설치될 이전 버전: 지금 패키지와 원래 INF 이름이 같고 버전이 낮은 저장소 패키지 중 가장 높은 것"""
    cur = next((s for s in store if s["inf"] == device.get("inf")), None)
    if not cur or not cur["orig"]:
        return None
    older = [s for s in store if s["orig"] == cur["orig"] and s["inf"] != cur["inf"]
             and ver_tuple(s["ver"]) < ver_tuple(device.get("ver") or cur["ver"])]
    if not older:
        return None
    best = max(older, key=lambda s: ver_tuple(s["ver"]))
    return {"from_inf": cur["inf"], "orig": cur["orig"], "to_inf": best["inf"], "to_ver": best["ver"],
            "to_date": best["date"]}


# ------------------------------------------------------------------ 수집 (Windows)
def _wmi_rows(query: str, fields: tuple) -> list[dict]:
    import pythoncom
    import win32com.client

    pythoncom.CoInitialize()
    try:
        svc = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
        out = []
        for o in svc.ExecQuery(query):
            row = {}
            for f in fields:
                try:
                    row[f] = getattr(o, f)
                except Exception:  # noqa: BLE001
                    row[f] = None
            out.append(row)
        return out
    finally:
        pythoncom.CoUninitialize()


DEV_FIELDS = ("DeviceID", "DeviceName", "DeviceClass", "HardWareID", "Manufacturer", "DriverProviderName",
              "DriverVersion", "DriverDate", "InfName", "IsSigned", "Signer")


def collect() -> dict:
    """현재 PC 인벤토리 (Windows 아니면 빈 목록)"""
    if not IS_WIN:
        return build_inventory([], {}, [])
    devices = [d for d in (normalize_device(r) for r in _wmi_rows(
        "SELECT " + ",".join(DEV_FIELDS) + " FROM Win32_PnPSignedDriver", DEV_FIELDS)) if d]
    problems = {}
    for r in _wmi_rows("SELECT DeviceID, Name, PNPClass, HardwareID, ConfigManagerErrorCode FROM Win32_PnPEntity "
                       "WHERE ConfigManagerErrorCode <> 0",
                       ("DeviceID", "Name", "PNPClass", "HardwareID", "ConfigManagerErrorCode")):
        code = int(r.get("ConfigManagerErrorCode") or 0)
        if code in (0, NOT_PRESENT_CODE):
            continue
        hw = r.get("HardwareID") or ""
        problems[str(r.get("DeviceID") or "")] = {"code": code, "name": str(r.get("Name") or ""),
                                                  "cls": str(r.get("PNPClass") or ""),
                                                  "hwid": str(hw[0] if isinstance(hw, (list, tuple)) and hw else hw)}
    return build_inventory(devices, problems, collect_store())


PS_STORE = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$rows = @(Get-WindowsDriver -Online -ErrorAction Stop | ForEach-Object {
  [pscustomobject]@{ Driver = [string]$_.Driver; OriginalFileName = [string]$_.OriginalFileName;
    ProviderName = [string]$_.ProviderName; ClassName = [string]$_.ClassName; Version = [string]$_.Version;
    Date = $(if ($_.Date) { $_.Date.ToString('yyyy-MM-dd') } else { '' }) } })
ConvertTo-Json -InputObject $rows -Compress
"""


def collect_store() -> list[dict]:
    """드라이버 저장소의 타사(oemNN.inf) 패키지 목록. 실패하면 빈 목록 (롤백 가능 판단만 빠짐)"""
    if not IS_WIN:
        return []
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_STORE],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
                           creationflags=NOWIN)
        rows = json.loads(p.stdout.strip() or "[]") if p.returncode == 0 else []
    except Exception as e:  # noqa: BLE001
        log.warning("드라이버 저장소 조회 실패: %s", e)
        return []
    if isinstance(rows, dict):
        rows = [rows]
    return [s for s in (normalize_store(r) for r in rows if isinstance(r, dict)) if s]


# ------------------------------------------------------------------ INF 설치 (D3)
def safe_extract(zip_path: str, dest: str) -> list[str]:
    """경로 탈출·절대 경로·과도한 크기를 거부하고 푼다. 반환: .inf 경로 목록"""
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > ZIP_MAX_FILES:
            raise DriverError(f"압축 안의 파일이 너무 많습니다 ({len(infos)}개).")
        if sum(i.file_size for i in infos) > ZIP_MAX_BYTES:
            raise DriverError("압축을 풀면 크기가 너무 큽니다 (최대 2GB).")
        root = os.path.realpath(dest)
        for i in infos:
            name = i.filename.replace("\\", "/")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
                raise DriverError(f"허용되지 않는 경로가 들어 있습니다: {i.filename[:80]}")
            target = os.path.realpath(os.path.join(dest, name))
            if not (target == root or target.startswith(root + os.sep)):
                raise DriverError(f"허용되지 않는 경로가 들어 있습니다: {i.filename[:80]}")
        z.extractall(dest)
    infs, cats = [], []
    for dirpath, _, files in os.walk(dest):
        for f in files:
            low = f.lower()
            if low.endswith(".inf"):
                infs.append(os.path.join(dirpath, f))
            elif low.endswith(".cat"):
                cats.append(os.path.join(dirpath, f))
    if not infs:
        raise DriverError("압축 안에 .inf 파일이 없습니다.")
    if not cats:
        raise DriverError("압축 안에 카탈로그(.cat) 파일이 없습니다 — 서명되지 않은 드라이버는 설치하지 않습니다.")
    return infs


PS_SIG = ("Get-ChildItem -LiteralPath $env:AURORA_DRV -Recurse -Filter *.cat | ForEach-Object { "
          "$s = Get-AuthenticodeSignature -LiteralPath $_.FullName; "
          "Write-Output ($_.Name + '|' + [string]$s.Status + '|' + [string]$s.SignerCertificate.Subject) }")


def verify_catalogs(folder: str) -> str:
    """모든 .cat 서명이 유효하면 서명자, 아니면 DriverError (DRV-1)"""
    if not IS_WIN:
        raise DriverError("드라이버 서명 확인은 Windows 에서만 할 수 있습니다.")
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_SIG],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
                       creationflags=NOWIN, env=dict(os.environ, AURORA_DRV=folder))
    lines = [ln.split("|", 2) for ln in (p.stdout or "").splitlines() if "|" in ln]
    if not lines:
        raise DriverError("카탈로그 서명을 확인하지 못했습니다.")
    bad = [f"{n} ({st or '확인 불가'})" for n, st, *_ in lines if st != "Valid"]
    if bad:
        raise DriverError("서명이 유효하지 않은 카탈로그가 있어 설치하지 않습니다: " + ", ".join(bad[:3]))
    return lines[0][2][:200] if len(lines[0]) > 2 else ""


def run_pnputil(args: list[str], timeout_min: int = 30) -> tuple[int, str]:
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "pnputil.exe")
    log.info("실행: pnputil %s", " ".join(args))
    try:
        p = subprocess.run([exe] + args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout_min * 60, creationflags=NOWIN)
    except subprocess.TimeoutExpired:
        raise DriverError(f"{timeout_min}분 안에 pnputil 이 끝나지 않았습니다.")
    out = " / ".join(ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip())[-600:]
    return p.returncode, out


def install_zip(zip_path: str, body: dict) -> tuple[int, str]:
    """INF zip 설치. 반환 (종료 코드, 메모). 실패는 DriverError"""
    work = tempfile.mkdtemp(prefix=f"aurora_drv_{body.get('deployment_id', 'x')}_")
    try:
        safe_extract(zip_path, work)
        signer = verify_catalogs(work)
        code, out = run_pnputil(["/add-driver", os.path.join(work, "*.inf"), "/subdirs", "/install"],
                                int(body.get("timeout_min") or 30))
        if code in PNPUTIL_CODES:
            note = PNPUTIL_CODES[code]
            return code, " · ".join(x for x in (note, f"서명 {signer}" if signer else "") if x)
        raise DriverError(f"pnputil 종료 코드 {code}: {out}", exit_code=code)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------ 롤백 (D4)
def rollback(payload: dict, inv: dict) -> tuple[bool, str]:
    """현재 드라이버 패키지를 저장소에서 지워 이전 버전으로. 실행 전 서버가 본 상태와 지금 상태가 같은지 다시 확인"""
    dev = next((d for d in inv.get("devices", []) if d["id"] == payload.get("device_id")), None)
    if not dev:
        return False, "장치를 찾지 못했습니다 (분리되었거나 ID가 바뀜)"
    cand = rollback_candidate(dev, inv.get("store", []))
    if not cand or cand["from_inf"] != str(payload.get("from_inf", "")).lower():
        return False, "롤백할 이전 버전이 드라이버 저장소에 없거나 현재 드라이버가 바뀌었습니다 (인벤토리를 다시 수집하세요)"
    if not re.fullmatch(r"oem\d+\.inf", cand["from_inf"]):
        return False, "Windows 기본 드라이버는 롤백 대상이 아닙니다"
    code, out = run_pnputil(["/delete-driver", cand["from_inf"], "/uninstall", "/force"], 15)
    if code in (0, 3010):
        return True, (f"{dev['ver']} → {cand['to_ver']} ({cand['to_inf']})"
                      + (" · 재부팅 후 적용" if code == 3010 else ""))
    return False, f"pnputil 종료 코드 {code}: {out}"
