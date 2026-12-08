"""v3.0 P5 — 하드웨어 자산 수집 (에이전트)

- H1 디스크 건강: Get-PhysicalDisk + Get-StorageReliabilityCounter → 종류·버스·용량·상태·마모율·온도·사용 시간·오류
- H2 보안 상태(조회만): TPM(버전·사용), Secure Boot(UEFI), BitLocker(C: 보호 상태) / Win11 준비도
- H3 부품 정보: RAM 슬롯별(용량·제조사·시리얼), 내장 디스크(모델·시리얼·용량), 메인보드·CPU·BIOS → 서버가 이전 값과 비교
- H4 자산 식별: 제조사·모델·BIOS 시리얼·메인보드 시리얼
- INV-1: 해시가 같으면 보내지 않는다 (온도·사용 시간처럼 늘 바뀌는 값은 해시에서 빼고, 상태 판정만 반영)
- 설정을 바꾸지 않는 읽기 전용 조회. PowerShell 한 번(일반적으로 수 초)으로 끝낸다
"""
import hashlib
import json
import re
import subprocess
import sys

from agent_log import get_logger

log = get_logger()

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
WEAR_WARN = 80        # 마모율(수명 사용률) % 경고
TEMP_WARN = 70        # 현재 온도 ℃ 경고
EXTERNAL_BUS = {"USB", "SD", "MMC", "1394", "VIRTUAL", "FILEBACKEDVIRTUAL", "UNKNOWN"}
WIN11_MIN_BUILD = 22000
VOLATILE = ("temp", "temp_max", "hours")  # 해시에서 빼는 값
# Get-PhysicalDisk 값은 보통 이름(SSD·NVMe·Healthy)으로 나오지만, 환경에 따라 숫자로 나오는 경우를 대비
HEALTH_CODE = {"0": "Healthy", "1": "Warning", "2": "Unhealthy", "5": "Unknown"}
MEDIA_CODE = {"0": "Unspecified", "3": "HDD", "4": "SSD", "5": "SCM"}
BUS_CODE = {"0": "Unknown", "1": "SCSI", "2": "ATAPI", "3": "ATA", "4": "1394", "5": "SSA", "6": "Fibre Channel",
            "7": "USB", "8": "RAID", "9": "iSCSI", "10": "SAS", "11": "SATA", "12": "SD", "13": "MMC", "14": "Virtual",
            "15": "FileBackedVirtual", "16": "Storage Spaces", "17": "NVMe"}

PS_HW = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$bb = Get-CimInstance Win32_BaseBoard
$os = Get-CimInstance Win32_OperatingSystem
$cpu = @(Get-CimInstance Win32_Processor | ForEach-Object {
  [pscustomobject]@{ name = ([string]$_.Name).Trim(); cores = [int]$_.NumberOfCores; threads = [int]$_.NumberOfLogicalProcessors } })
$mem = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  [pscustomobject]@{ slot = [string]$_.DeviceLocator; bank = [string]$_.BankLabel; bytes = [double]$_.Capacity;
    mfr = ([string]$_.Manufacturer).Trim(); part = ([string]$_.PartNumber).Trim(); serial = ([string]$_.SerialNumber).Trim();
    speed = [int]$_.ConfiguredClockSpeed } })
$disks = @(Get-PhysicalDisk | ForEach-Object {
  $r = $_ | Get-StorageReliabilityCounter
  [pscustomobject]@{ id = [string]$_.DeviceId; model = ([string]$_.FriendlyName).Trim(); serial = ([string]$_.SerialNumber).Trim();
    media = [string]$_.MediaType; bus = [string]$_.BusType; bytes = [double]$_.Size; health = [string]$_.HealthStatus;
    op = (@($_.OperationalStatus) | ForEach-Object { [string]$_ }) -join ','; fw = [string]$_.FirmwareVersion;
    wear = $(if ($r) { $r.Wear } else { $null }); temp = $(if ($r) { $r.Temperature } else { $null });
    temp_max = $(if ($r) { $r.TemperatureMax } else { $null }); hours = $(if ($r) { $r.PowerOnHours } else { $null });
    rerr = $(if ($r) { $r.ReadErrorsUncorrected } else { $null }); werr = $(if ($r) { $r.WriteErrorsUncorrected } else { $null }) } })
$tpm = Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm
$sb = 'unknown'
try { $sb = $(if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'on' } else { 'off' }) }
catch [System.PlatformNotSupportedException] { $sb = 'unsupported' } catch { $sb = 'unknown' }
$bl = Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'"
$appr = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators' |
  ForEach-Object { $p = Get-ItemProperty $_.PSPath; [pscustomobject]@{ key = $_.PSChildName; red = [string]$p.RedReason } })
[pscustomobject]@{
  sys = [pscustomobject]@{ mfr = [string]$cs.Manufacturer; model = [string]$cs.Model; family = [string]$cs.SystemFamily;
    ram_bytes = [double]$cs.TotalPhysicalMemory; serial = [string]$bios.SerialNumber; bios_vendor = [string]$bios.Manufacturer;
    bios_version = [string]$bios.SMBIOSBIOSVersion; bios_date = $(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' });
    board_mfr = [string]$bb.Manufacturer; board_product = [string]$bb.Product; board_serial = [string]$bb.SerialNumber;
    os = [string]$os.Caption; os_build = [string]$os.BuildNumber; os_ver = [string]$os.Version }
  cpu = $cpu; mem = $mem; disks = $disks
  tpm = $(if ($tpm) { [pscustomobject]@{ enabled = [bool]$tpm.IsEnabled_InitialValue; activated = [bool]$tpm.IsActivated_InitialValue;
          spec = [string]$tpm.SpecVersion; mfr_ver = [string]$tpm.ManufacturerVersion } } else { $null })
  sb = $sb
  bl = $(if ($bl) { [pscustomobject]@{ prot = [int]$bl.ProtectionStatus; conv = [int]$bl.ConversionStatus } } else { $null })
  appr = $appr
} | ConvertTo-Json -Depth 5 -Compress
"""


# ------------------------------------------------------------------ 정규화 (Windows 없이 시험)
def _s(v, n: int = 128) -> str:
    return " ".join(str(v or "").split())[:n]


def _num(v):
    try:
        if v is None or v == "":
            return None
        return int(round(float(v)))
    except (TypeError, ValueError):
        return None


def _list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def disk_status(d: dict) -> tuple[str, str]:
    """(ok | warning | unhealthy | unknown, 이유)"""
    health = str(d.get("health") or "").lower()
    rerr, werr = d.get("rerr") or 0, d.get("werr") or 0
    if health == "unhealthy":
        return "unhealthy", "Windows 가 디스크 상태를 '비정상'으로 보고"
    if rerr > 0 or werr > 0:
        return "unhealthy", f"복구되지 않은 읽기·쓰기 오류 {rerr + werr}건"
    reasons = []
    if health == "warning":
        reasons.append("Windows 가 디스크 상태를 '경고'로 보고")
    if d.get("wear") is not None and d["wear"] >= WEAR_WARN:
        reasons.append(f"마모율 {d['wear']}%")
    if d.get("temp") is not None and d["temp"] >= TEMP_WARN:
        reasons.append(f"온도 {d['temp']}℃")
    if reasons:
        return "warning", " · ".join(reasons)
    if health == "healthy":
        return "ok", ""
    return "unknown", "상태를 읽지 못함"


def tpm_version(spec: str) -> str:
    m = re.match(r"\s*(\d+\.\d+)", str(spec or ""))
    return m.group(1) if m else ""


def bitlocker_state(bl: dict | None) -> str:
    if not bl:
        return "unknown"
    conv, prot = int(bl.get("conv", -1)), int(bl.get("prot", 2))
    if conv in (2, 5):
        return "encrypting"
    if conv in (3, 4):
        return "decrypting"
    if prot == 1:
        return "on"
    if conv == 0:
        return "off"
    return "suspended" if conv == 1 and prot == 0 else "unknown"


def win11_readiness(system: dict, tpm: dict, secure_boot: str, ram_gb: float, disks: list[dict], appr: list) -> dict:
    """Windows 11 사용 중이면 using, 아니면 TPM 2.0 · UEFI/Secure Boot · RAM 4GB · 디스크 64GB · (Windows 호환성 평가의) CPU"""
    try:
        build = int(system.get("os_build") or 0)
    except ValueError:
        build = 0
    checks = []
    checks.append({"key": "tpm", "label": "TPM 2.0",
                   "ok": tpm.get("present") and tpm.get("version", "").startswith("2") and tpm.get("enabled")})
    checks.append({"key": "uefi", "label": "UEFI · Secure Boot 지원",
                   "ok": None if secure_boot == "unknown" else secure_boot in ("on", "off")})
    checks.append({"key": "ram", "label": "메모리 4GB 이상", "ok": ram_gb >= 4 if ram_gb else None})
    sys_disk = max((d["gb"] for d in disks if d.get("gb")), default=0)
    checks.append({"key": "disk", "label": "디스크 64GB 이상", "ok": sys_disk >= 64 if sys_disk else None})
    reds = [a for a in appr if isinstance(a, dict) and a.get("key") and a.get("red") not in (None, "", "None")]
    cpu_bad = any(re.search(r"cpu|processor|fms", str(a["red"]), re.I) for a in reds)
    cpu_known = bool(appr)
    checks.append({"key": "cpu", "label": "지원 CPU (Windows 호환성 평가)", "ok": (not cpu_bad) if cpu_known else None})
    if build >= WIN11_MIN_BUILD:
        state = "using"
    elif any(c["ok"] is False for c in checks):
        state = "not_ready"
    elif all(c["ok"] for c in checks):
        state = "ready"
    else:
        state = "unknown"
    return {"state": state, "checks": checks, "appraiser": [f"{a['key']}: {a['red']}" for a in reds][:5]}


def normalize(raw: dict) -> dict:
    """PowerShell 결과 → 보고 형식 (해시 포함)"""
    sy = raw.get("sys") or {}
    system = {k: _s(sy.get(k)) for k in ("mfr", "model", "family", "serial", "bios_vendor", "bios_version", "bios_date",
                                         "board_mfr", "board_product", "board_serial", "os", "os_build", "os_ver")}
    cpus = [c for c in _list(raw.get("cpu")) if isinstance(c, dict)]
    cpu = {"name": _s(cpus[0].get("name")) if cpus else "", "count": len(cpus),
           "cores": sum(_num(c.get("cores")) or 0 for c in cpus), "threads": sum(_num(c.get("threads")) or 0 for c in cpus)}
    slots = []
    for m in _list(raw.get("mem")):
        if not isinstance(m, dict):
            continue
        b = float(m.get("bytes") or 0)
        slots.append({"slot": _s(m.get("slot"), 64), "bank": _s(m.get("bank"), 64), "gb": round(b / 1024 ** 3, 1),
                      "mfr": _s(m.get("mfr"), 64), "part": _s(m.get("part"), 64), "serial": _s(m.get("serial"), 64),
                      "speed": _num(m.get("speed")) or 0})
    slots.sort(key=lambda x: (x["slot"], x["bank"]))
    total = round(sum(x["gb"] for x in slots), 1) or round(float(sy.get("ram_bytes") or 0) / 1024 ** 3, 1)
    disks = []
    for d in _list(raw.get("disks")):
        if not isinstance(d, dict):
            continue
        bus = _s(d.get("bus"), 32)
        bus = BUS_CODE.get(bus, bus)
        if bus.upper() in EXTERNAL_BUS:
            continue  # USB·SD 등 이동식은 자산·변경 감지 대상에서 제외 (USB 저장매체 기능이 다룸)
        media, health = _s(d.get("media"), 32), _s(d.get("health"), 32)
        x = {"model": _s(d.get("model")), "serial": _s(d.get("serial"), 64), "media": MEDIA_CODE.get(media, media),
             "bus": bus, "gb": round(float(d.get("bytes") or 0) / 1000 ** 3), "health": HEALTH_CODE.get(health, health),
             "fw": _s(d.get("fw"), 32),
             "wear": _num(d.get("wear")), "temp": _num(d.get("temp")), "temp_max": _num(d.get("temp_max")),
             "hours": _num(d.get("hours")), "rerr": _num(d.get("rerr")) or 0, "werr": _num(d.get("werr")) or 0}
        x["status"], x["why"] = disk_status(x)
        disks.append(x)
    disks.sort(key=lambda x: (x["model"], x["serial"]))
    t = raw.get("tpm") if isinstance(raw.get("tpm"), dict) else None
    tpm = {"present": bool(t), "enabled": bool(t and t.get("enabled")), "activated": bool(t and t.get("activated")),
           "version": tpm_version(t.get("spec")) if t else "", "spec": _s(t.get("spec"), 64) if t else ""}
    sb = raw.get("sb") if raw.get("sb") in ("on", "off", "unsupported") else "unknown"
    # Confirm-SecureBootUEFI 가 '지원 안 함'이면 레거시 BIOS, 켜짐/꺼짐을 답하면 UEFI
    system["firmware"] = "Legacy" if sb == "unsupported" else ("UEFI" if sb in ("on", "off") else "")
    security = {"tpm": tpm, "secure_boot": sb, "firmware": system["firmware"],
                "bitlocker": bitlocker_state(raw.get("bl") if isinstance(raw.get("bl"), dict) else None)}
    inv = {"system": system, "cpu": cpu, "ram": {"total_gb": total, "slots": slots}, "disks": disks,
           "security": security,
           "win11": win11_readiness(system, tpm, sb, total, disks, _list(raw.get("appr")))}
    stable = json.loads(json.dumps(inv))
    for d in stable["disks"]:
        for k in VOLATILE:
            d.pop(k, None)
    inv["hash"] = hashlib.sha1(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
    return inv


def collect() -> dict | None:
    """현재 PC 하드웨어 (Windows 아니면 None)"""
    if not IS_WIN:
        return None
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_HW], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=120, creationflags=NOWIN)
    out = (p.stdout or "").strip()
    if not out:
        raise RuntimeError(f"하드웨어 조회 결과 없음 (종료 코드 {p.returncode}) {(p.stderr or '')[-200:]}")
    return normalize(json.loads(out))
