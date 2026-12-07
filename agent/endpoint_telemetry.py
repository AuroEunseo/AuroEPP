"""장치 보안: 네트워크 연결·이동식 저장장치 감지와 저장장치 정책(허용 / 읽기 전용 / 차단)

- 감지: Windows 장치 알림(디스크·휴대 기기 도착/제거, 네트워크 인터페이스 변경)으로 깨어나
        현재 상태를 조회하고 직전 스냅샷과 비교해 변경분만 이벤트로 만든다.
        알림 등록에 실패한 PC에서는 15초마다 조회한다.
- 대상: USB 버스 디스크(UAS 방식 USB SSD 포함), SD 카드, 휴대폰·카메라(MTP/WPD)
- 정책 (v3.0 P3 부터 장치별 판정: usb_control 이 승인 목록·임시 허용을 반영해 장치마다 결정):
    allow    — 회사 정책으로 바꾼 값을 모두 원래대로 되돌린다.
    readonly — 이동식 디스크·휴대 기기·CD/DVD 쓰기 거부 정책 + USB 디스크 읽기 전용 속성
    block    — 모든 이동식 저장장치 접근 거부 정책(Deny_All) + 연결된 USB·SD 디스크 장치 비활성화
  정책값은 처음 바꾸기 전의 원래 값을 기록해 두었다가 허용으로 돌아갈 때 그대로 복원한다.
"""
import json
import os
import subprocess
import sys
import threading
import time
import uuid

from agent_log import get_logger
from config import DATA_DIR

log = get_logger()

IS_WIN = sys.platform == "win32"
SNAPSHOT_FILE = os.path.join(DATA_DIR, "endpoint_snapshot.json")
USB_POLICY_STATE_FILE = os.path.join(DATA_DIR, "usb_storage_policy_state.json")
NOWIN = 0x08000000 if IS_WIN else 0
POLL_FALLBACK_SEC = 15

MODES = ("allow", "readonly", "block")
MODE_LABEL = {"allow": "허용", "readonly": "읽기 전용", "block": "차단"}

POLICY_ROOT = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
CLASS_REMOVABLE_DISK = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
CLASS_CDROM = "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"
CLASS_WPD_1 = "{6AC27878-A6FA-4155-BA85-F98F491D4F33}"
CLASS_WPD_2 = "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"

# 모드별로 '1'로 설정할 정책값 (하위 키, 값 이름)
POLICY_VALUES = {
    "allow": [],
    "readonly": [(CLASS_REMOVABLE_DISK, "Deny_Write"), (CLASS_CDROM, "Deny_Write"),
                 (CLASS_WPD_1, "Deny_Write"), (CLASS_WPD_2, "Deny_Write")],
    "block": [("", "Deny_All")],
}
# 승인 목록이 있는 PC (v3.0 P3): 이동식 디스크 클래스 전체를 막는 값은 쓰지 않는다.
# 클래스 정책은 장치를 가리지 않으므로, USB·SD 디스크는 장치별로 비활성화·읽기 전용 처리해
# 승인된 장치만 열어 둔다. 휴대 기기(MTP)·CD/DVD 는 승인 목록 대상이 아니라 클래스 정책을 그대로 쓴다.
POLICY_VALUES_DEVICE = {
    "allow": [],
    "readonly": [(CLASS_CDROM, "Deny_Write"), (CLASS_WPD_1, "Deny_Write"), (CLASS_WPD_2, "Deny_Write")],
    "block": [(CLASS_CDROM, "Deny_Read"), (CLASS_CDROM, "Deny_Write"),
              (CLASS_WPD_1, "Deny_Read"), (CLASS_WPD_1, "Deny_Write"),
              (CLASS_WPD_2, "Deny_Read"), (CLASS_WPD_2, "Deny_Write")],
}
ALL_MANAGED = sorted({v for table in (POLICY_VALUES, POLICY_VALUES_DEVICE) for vals in table.values() for v in vals})


def policy_plan(mode: str, has_allow: bool = False) -> list[tuple[str, str]]:
    """이 모드에서 '1'이어야 하는 정책값 목록"""
    return list((POLICY_VALUES_DEVICE if has_allow else POLICY_VALUES).get(mode, []))


CM_DISABLE_ABSOLUTE = 0x1
CM_DISABLE_UI_NOT_OK = 0x4
CM_LOCATE_DEVNODE_PHANTOM = 0x1
CR_SUCCESS = 0


# ----------------------------------------------------------------------------
# 조회
# ----------------------------------------------------------------------------
def _powershell_json(script: str, timeout: int = 20):
    if not IS_WIN:
        return {}
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, creationflags=NOWIN)
    except Exception as e:  # noqa: BLE001
        log.warning("PowerShell 조회 실패: %s", e)
        return {}
    if p.returncode != 0:
        return {}
    try:
        return json.loads(p.stdout.strip() or "{}")
    except ValueError:
        return {}


def _as_list(rows) -> list:
    if isinstance(rows, dict):
        return [rows] if rows else []
    return rows if isinstance(rows, list) else []


PS_NETWORK = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ssid = ''
try {
  $w = netsh wlan show interfaces
  if ($w -match '^\s*(State|상태)\s*:\s*(connected|연결됨)') {
    $m = $w | Select-String -Pattern '^\s*SSID\s*:\s*(.+?)\s*$' | Select-Object -First 1
    if ($m) { $ssid = $m.Matches[0].Groups[1].Value }
  }
} catch {}
$rows = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
  $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
  $ips = @(Get-NetIPAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
           ForEach-Object { [string]$_.IPAddress })
  [pscustomobject]@{
    interface    = [string]$_.InterfaceAlias
    profile      = [string]$_.Name
    connectivity = [string]$_.IPv4Connectivity
    media        = [string]$a.PhysicalMediaType
    ssid         = $ssid
    ipv4         = ($ips -join ',')
  }
})
ConvertTo-Json -InputObject $rows -Compress
"""

# USB 버스(7) · SD(12) 디스크: MSFT_Disk 의 BusType 으로 찾고 Win32_DiskDrive 와 디스크 번호로 연결
# (UAS 방식 USB SSD 는 Win32_DiskDrive 에서 InterfaceType 이 SCSI 로 보이므로 BusType 기준으로 판단)
PS_STORAGE = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
function UsbParent([string]$id) {
  # 디스크 → (UAS·USBSTOR) → USB\VID_xxxx&PID_xxxx\시리얼 까지 부모 장치를 따라 올라간다 (승인 목록 판정용)
  $p = $id
  for ($i = 0; $i -lt 4 -and $p; $i++) {
    try { $p = [string](Get-PnpDeviceProperty -InstanceId $p -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data }
    catch { return '' }
    if ($p -like 'USB\VID_*') { return $p }
  }
  return ''
}
$out = @()
$drives = @{}
Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object { $drives[[int]$_.Index] = $_ }
Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Disk -ErrorAction SilentlyContinue |
  Where-Object { $_.BusType -eq 7 -or $_.BusType -eq 12 } | ForEach-Object {
    $disk = $_
    $d = $drives[[int]$disk.Number]
    $letters = @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue |
                 Where-Object { $_.DriveLetter } | ForEach-Object { [string]$_.DriveLetter + ':' })
    $out += [pscustomobject]@{
      kind = $(if ($disk.BusType -eq 12) { 'sd_card' } else { 'usb_disk' })
      model = [string]$disk.FriendlyName
      serial = ([string]$disk.SerialNumber).Trim()
      device_id = [string]$d.PNPDeviceID
      disk_number = [int]$disk.Number
      size_gb = [math]::Round($disk.Size / 1GB, 1)
      read_only = [bool]$disk.IsReadOnly
      drives = ($letters -join ',')
      usb_parent = $(if ($d.PNPDeviceID) { UsbParent ([string]$d.PNPDeviceID) } else { '' })
      cm_error = [int]$d.ConfigManagerErrorCode
    }
  }
# 연결은 됐지만 동작하지 않는 USB 디스크 (비활성화·드라이버 차단 등) — 외부 제품 차단 의심 판단에 사용
Get-CimInstance Win32_PnPEntity -Filter "PNPClass='DiskDrive' AND ConfigManagerErrorCode<>0" -ErrorAction SilentlyContinue |
  Where-Object { $_.PNPDeviceID -like 'USBSTOR\*' -or $_.PNPDeviceID -like 'SCSI\*' } | ForEach-Object {
    $parent = UsbParent ([string]$_.PNPDeviceID)
    if ($parent) {
      $out += [pscustomobject]@{ kind = 'usb_disk'; model = [string]$_.Name; serial = '';
        device_id = [string]$_.PNPDeviceID; disk_number = -1; size_gb = 0; read_only = $false; drives = '';
        usb_parent = $parent; cm_error = [int]$_.ConfigManagerErrorCode }
    }
  }
Get-CimInstance Win32_PnPEntity -Filter "PNPClass='WPD'" -ErrorAction SilentlyContinue |
  Where-Object { $_.Status -eq 'OK' } | ForEach-Object {
    $out += [pscustomobject]@{ kind = 'portable'; model = [string]$_.Name; serial = '';
      device_id = [string]$_.PNPDeviceID; disk_number = -1; size_gb = 0; read_only = $false; drives = '';
      usb_parent = $(if ($_.PNPDeviceID -like 'USB\VID_*') { [string]$_.PNPDeviceID } else { UsbParent ([string]$_.PNPDeviceID) });
      cm_error = 0 }
  }
ConvertTo-Json -InputObject @($out) -Compress
"""


def _network_state() -> list[dict]:
    out = []
    for r in _as_list(_powershell_json(PS_NETWORK)):
        media = str(r.get("media") or "")
        alias = str(r.get("interface") or "")[:128]
        wireless = "802.11" in media or any(t in alias.lower() for t in ("wi-fi", "wifi", "wireless", "wlan", "무선"))
        out.append({
            "interface": alias,
            "connection_type": "wifi" if wireless else "ethernet",
            "ssid": (str(r.get("ssid") or "") or str(r.get("profile") or ""))[:128] if wireless else "",
            "profile": str(r.get("profile") or "")[:128],
            "connectivity": str(r.get("connectivity") or "")[:32],
            "ipv4": str(r.get("ipv4") or "")[:128],
        })
    return sorted(out, key=lambda x: (x["interface"], x["profile"]))


def storage_devices() -> list[dict]:
    out = []
    for r in _as_list(_powershell_json(PS_STORAGE)):
        dev = str(r.get("device_id") or "")[:512]
        if not dev:
            continue
        ids = usb_ids(str(r.get("usb_parent") or ""))
        try:
            cm_error = int(r.get("cm_error") or 0)
        except (TypeError, ValueError):
            cm_error = 0
        out.append({
            "kind": str(r.get("kind") or "usb_disk"),
            "model": str(r.get("model") or "")[:128],
            "serial": str(r.get("serial") or "")[:128],
            "device_id": dev,
            "disk_number": int(r.get("disk_number") if r.get("disk_number") is not None else -1),
            "size_gb": r.get("size_gb") or 0,
            "drives": str(r.get("drives") or "")[:32],
            "read_only": bool(r.get("read_only")),
            "vid": ids["vid"], "pid": ids["pid"], "usb_serial": ids["serial"],
            "cm_error": cm_error,
        })
    return sorted(out, key=lambda x: x["device_id"])


def usb_ids(instance_id: str) -> dict:
    """USB 부모 장치 ID에서 VID·PID·시리얼 추출 (usb_control 과 같은 규칙)"""
    try:
        import usb_control
        return usb_control.parse_usb_instance(instance_id)
    except Exception:  # noqa: BLE001
        return {"vid": "", "pid": "", "serial": ""}


# 이전 버전 호환용 이름
_usb_storage_state = storage_devices


def _load_snapshot() -> dict:
    try:
        with open(SNAPSHOT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_snapshot(data: dict) -> None:
    tmp = SNAPSHOT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, SNAPSHOT_FILE)


def _event(category: str, event: str, details: dict, now: float) -> dict:
    return {"uid": uuid.uuid4().hex, "category": category, "event": event, "details": details, "ts": now}


def diff_states(previous: dict, current: dict, now: float) -> list[dict]:
    """직전 스냅샷과 현재 상태를 비교해 연결/해제 이벤트 목록을 만든다"""
    events = []

    def net_key(x: dict) -> str:  # IP 를 뺀 연결 정체성 (같은 연결에서 IP 만 바뀌면 'ip_changed')
        return json.dumps({k: v for k, v in x.items() if k != "ipv4"}, sort_keys=True)

    old_net = {net_key(x): x for x in previous.get("network", [])}
    new_net = {net_key(x): x for x in current.get("network", [])}
    for key in sorted(old_net.keys() - new_net.keys()):
        events.append(_event("network", "disconnected", old_net[key], now))
    for key in sorted(new_net.keys() - old_net.keys()):
        events.append(_event("network", "connected", new_net[key], now))
    for key in sorted(old_net.keys() & new_net.keys()):
        if old_net[key].get("ipv4", "") != new_net[key].get("ipv4", "") and "ipv4" in old_net[key]:
            events.append(_event("network", "ip_changed", dict(new_net[key], previous_ipv4=old_net[key].get("ipv4", "")),
                                 now))
    old_dev = {x.get("device_id"): x for x in previous.get("usb", []) if x.get("device_id")}
    new_dev = {x.get("device_id"): x for x in current.get("usb", []) if x.get("device_id")}
    for key in sorted(old_dev.keys() - new_dev.keys()):
        events.append(_event("removable_storage", "disconnected", old_dev[key], now))
    for key in sorted(new_dev.keys() - old_dev.keys()):
        events.append(_event("removable_storage", "connected", new_dev[key], now))
    return events


def collect_changes() -> list[dict]:
    """현재 네트워크·저장장치 상태를 조회해 직전 스냅샷과 다른 부분만 이벤트로 돌려준다"""
    if not IS_WIN:
        return []
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        current = {"network": _network_state(), "usb": storage_devices()}
        previous = _load_snapshot()
        events = diff_states({"network": previous.get("network", []), "usb": previous.get("usb", [])},
                             current, time.time())
        _save_snapshot(current)
        return events
    except Exception as e:  # noqa: BLE001
        log.warning("장치 상태 조회 실패: %s", e)
        return []


def current_storage_snapshot() -> list[dict]:
    """마지막으로 조회한 저장장치 목록 (파일 반출 기록에 장치 이름을 붙일 때 사용)"""
    return list(_load_snapshot().get("usb", []))


# ----------------------------------------------------------------------------
# 감시 스레드
# ----------------------------------------------------------------------------
def _register_notifications(changed: threading.Event):
    """디스크·휴대 기기 장치 알림과 네트워크 인터페이스 변경 알림 등록. (해제 정보, 콜백 보관) 반환"""
    handles, keepalive = [], []
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                        ("Data4", ctypes.c_ubyte * 8)]

        class DEVICE_INTERFACE(ctypes.Structure):
            _fields_ = [("ClassGuid", GUID)]

        class DEVICE_INSTANCE(ctypes.Structure):
            _fields_ = [("InstanceId", wintypes.WCHAR * 200)]

        class FILTER_UNION(ctypes.Union):
            _fields_ = [("Device", DEVICE_INTERFACE), ("DeviceHandle", ctypes.c_void_p),
                        ("DeviceInstance", DEVICE_INSTANCE)]

        class CM_NOTIFY_FILTER(ctypes.Structure):
            _anonymous_ = ("u",)
            _fields_ = [("cbSize", wintypes.DWORD), ("Flags", wintypes.DWORD),
                        ("FilterType", wintypes.DWORD), ("Reserved", wintypes.DWORD),
                        ("u", FILTER_UNION)]

        cm = ctypes.WinDLL("CfgMgr32.dll")
        cm.CM_Register_Notification.argtypes = [ctypes.POINTER(CM_NOTIFY_FILTER), ctypes.c_void_p,
                                                 ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        cm.CM_Register_Notification.restype = wintypes.DWORD
        cm.CM_Unregister_Notification.argtypes = [ctypes.c_void_p]
        cb = ctypes.WINFUNCTYPE(wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)(lambda *_a: (changed.set() or 0))
        keepalive.append(cb)
        guids = [
            (0x53F56307, 0xB6BF, 0x11D0, (0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B)),  # 디스크
            (0x6AC27878, 0xA6FA, 0x4155, (0xBA, 0x85, 0xF9, 0x8F, 0x49, 0x1D, 0x4F, 0x33)),  # 휴대 기기(WPD)
        ]
        for d1, d2, d3, d4 in guids:
            flt = CM_NOTIFY_FILTER()
            flt.cbSize = ctypes.sizeof(CM_NOTIFY_FILTER)
            flt.FilterType = 0  # CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE
            flt.Device.ClassGuid = GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))
            h = ctypes.c_void_p()
            if cm.CM_Register_Notification(ctypes.byref(flt), None, cb, ctypes.byref(h)) == 0:
                handles.append(("cm", cm, h))

        iphlp = ctypes.WinDLL("Iphlpapi.dll")
        ip_cb = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)(lambda *_a: changed.set())
        keepalive.append(ip_cb)
        iphlp.NotifyIpInterfaceChange.argtypes = [wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p,
                                                   wintypes.BOOLEAN, ctypes.POINTER(ctypes.c_void_p)]
        iphlp.NotifyIpInterfaceChange.restype = wintypes.DWORD
        iphlp.CancelMibChangeNotify2.argtypes = [ctypes.c_void_p]
        h = ctypes.c_void_p()
        if iphlp.NotifyIpInterfaceChange(0, ip_cb, None, False, ctypes.byref(h)) == 0:
            handles.append(("ip", iphlp, h))
    except Exception as e:  # noqa: BLE001
        log.warning("장치 알림 등록 실패 → %d초 주기 조회로 대체: %s", POLL_FALLBACK_SEC, e)
    return handles, keepalive


def start_event_monitor(stop_event, on_events):
    """장치·네트워크 변경을 감시하는 백그라운드 스레드 시작.

    Windows 알림 콜백은 깨우기만 하고, PowerShell 조회와 보고는 이 스레드에서 처리한다.
    """
    if not IS_WIN:
        return None
    changed = threading.Event()

    def monitor():
        handles, keepalive = _register_notifications(changed)
        _ = keepalive  # 콜백 객체가 해제되지 않도록 스레드가 살아 있는 동안 보관
        last_poll = 0.0
        try:
            events = collect_changes()
            if events:
                on_events(events)
            last_poll = time.time()
            while not stop_event.is_set():
                fired = changed.wait(1.0)
                if stop_event.is_set():
                    break
                if fired:
                    # 장치 연결 직후에는 드라이브 문자 할당 등이 이어지므로 잠시 모아서 한 번에 조회
                    time.sleep(1.5)
                    changed.clear()
                elif handles and time.time() - last_poll < 300:
                    continue  # 알림이 동작하면 5분마다 한 번만 확인 (놓친 변경 보정)
                elif not handles and time.time() - last_poll < POLL_FALLBACK_SEC:
                    continue
                last_poll = time.time()
                events = collect_changes()
                if events:
                    on_events(events)
        except Exception:  # noqa: BLE001
            log.exception("장치 감시 스레드 오류")
        finally:
            for kind, dll, h in handles:
                try:
                    if kind == "cm":
                        dll.CM_Unregister_Notification(h)
                    else:
                        dll.CancelMibChangeNotify2(h)
                except Exception:  # noqa: BLE001
                    pass

    t = threading.Thread(target=monitor, name="AuroEPP-EndpointEvents", daemon=True)
    t.start()
    return t


# ----------------------------------------------------------------------------
# 저장장치 정책
# ----------------------------------------------------------------------------
def _load_state() -> dict:
    try:
        with open(USB_POLICY_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        # 이전 버전 형식({"baseline": {...}, "disabled_ids": [...]}) 변환
        if "baseline" in data and "values" not in data:
            b = data.get("baseline") or {}
            data = {"values": {"|Deny_All": b}, "disabled_ids": data.get("disabled_ids", []), "readonly_ids": []}
        data.setdefault("values", {})
        data.setdefault("disabled_ids", [])
        data.setdefault("readonly_ids", [])
        data.setdefault("disabled_meta", {})
        return data
    except (OSError, ValueError):
        return {"values": {}, "disabled_ids": [], "readonly_ids": [], "disabled_meta": {}}


def _save_state(state: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    if not state.get("values") and not state.get("disabled_ids") and not state.get("readonly_ids"):
        try:
            os.remove(USB_POLICY_STATE_FILE)
        except FileNotFoundError:
            pass
        return
    tmp = USB_POLICY_STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False)
    os.replace(tmp, USB_POLICY_STATE_FILE)


def _reg():
    import winreg
    return winreg


def _key_path(sub: str) -> str:
    return POLICY_ROOT + ("\\" + sub if sub else "")


def _read_value(sub: str, name: str):
    winreg = _reg()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _key_path(sub), 0,
                            winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as k:
            value, typ = winreg.QueryValueEx(k, name)
            return {"exists": True, "value": value, "type": typ}
    except FileNotFoundError:
        return {"exists": False, "value": None, "type": None}


def _write_value(sub: str, name: str, record: dict) -> None:
    winreg = _reg()
    acc = winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    if record.get("exists"):
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _key_path(sub), 0, acc) as k:
            winreg.SetValueEx(k, name, 0, int(record.get("type") or winreg.REG_DWORD), record.get("value"))
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _key_path(sub), 0, acc) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass


def _apply_policy_values(mode: str, state: dict, has_allow: bool = False) -> None:
    """모드에 맞게 정책값을 설정하고, 모드에서 빠진 값은 처음 기록한 원래 값으로 되돌린다"""
    wanted = set(policy_plan(mode, has_allow))
    for sub, name in ALL_MANAGED:
        key = f"{sub}|{name}"
        if (sub, name) in wanted:
            cur = _read_value(sub, name)
            if key not in state["values"]:
                state["values"][key] = cur  # 처음 바꾸기 전 원래 값
                _save_state(state)
            if not (cur["exists"] and cur["value"] == 1):
                _write_value(sub, name, {"exists": True, "value": 1, "type": _reg().REG_DWORD})
        elif key in state["values"]:
            _write_value(sub, name, state["values"].pop(key))
            _save_state(state)


def _cfgmgr():
    import ctypes
    from ctypes import wintypes
    cm = ctypes.WinDLL("CfgMgr32.dll")
    cm.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.ULONG), wintypes.LPWSTR, wintypes.ULONG]
    cm.CM_Locate_DevNodeW.restype = wintypes.DWORD
    cm.CM_Disable_DevNode.argtypes = [wintypes.ULONG, wintypes.ULONG]
    cm.CM_Enable_DevNode.argtypes = [wintypes.ULONG, wintypes.ULONG]
    cm.CM_Disable_DevNode.restype = cm.CM_Enable_DevNode.restype = wintypes.DWORD
    return cm, ctypes, wintypes


def _disable_device(instance_id: str) -> int:
    cm, ctypes, wintypes = _cfgmgr()
    devinst = wintypes.ULONG()
    cr = cm.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id, 0)
    if cr != CR_SUCCESS:
        return cr
    # 먼저 정상 분리를 시도하고, 파일 사용 중 등으로 거부되면 강제 분리 (차단 정책이므로 반출 경로를 확실히 닫음)
    cr = cm.CM_Disable_DevNode(devinst, CM_DISABLE_UI_NOT_OK)
    if cr != CR_SUCCESS:
        cr = cm.CM_Disable_DevNode(devinst, CM_DISABLE_UI_NOT_OK | CM_DISABLE_ABSOLUTE)
    return cr


def _enable_device(instance_id: str) -> int:
    cm, ctypes, wintypes = _cfgmgr()
    devinst = wintypes.ULONG()
    cr = cm.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id, CM_LOCATE_DEVNODE_PHANTOM)
    if cr != CR_SUCCESS:
        return cr
    return cm.CM_Enable_DevNode(devinst, 0)


def _set_disk_readonly(disk_number: int, readonly: bool) -> bool:
    if disk_number < 0:
        return False
    flag = "$true" if readonly else "$false"
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"Set-Disk -Number {int(disk_number)} -IsReadOnly {flag} -ErrorAction Stop"],
                           capture_output=True, text=True, timeout=20, creationflags=NOWIN)
        return p.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _label(dev: dict) -> str:
    return dev.get("model") or dev.get("device_id", "")[:40]


DISK_KINDS = ("usb_disk", "sd_card")
DECISION_OF_MODE = {"allow": "allowed", "readonly": "readonly", "block": "blocked"}


def _meta(d: dict) -> dict:
    return {k: d.get(k, "") for k in ("kind", "model", "vid", "pid", "usb_serial")}


def apply_storage_policy(mode: str, devices: list[dict] | None = None, decide=None, has_allow: bool = False) -> dict:
    """정책 적용. 반환: {ok, mode, message, blocked: [장치], readonly: [장치], decisions: [...]}

    devices: 방금 연결된 장치만 처리할 때 전달 (없으면 현재 연결된 전체 장치를 조회)
    decide:  장치별 판정 함수 dev → (allowed|readonly|blocked, 근거). 없으면 모드 그대로 (이전 동작)
    has_allow: 승인 목록이 있으면 이동식 디스크 클래스 정책 대신 장치별로 처리
    """
    if mode not in MODES:
        mode = "allow"
    if not IS_WIN:
        return {"ok": False, "mode": mode, "message": "저장장치 정책은 Windows에서만 적용할 수 있습니다.",
                "blocked": [], "readonly": [], "decisions": []}
    if decide is None:
        def decide(_d):
            return DECISION_OF_MODE[mode], "policy"
    state = _load_state()
    failures, blocked, readonly, decisions = [], [], [], []
    try:
        _apply_policy_values(mode, state, has_allow)
        present = storage_devices() if devices is None else devices
        disks = [d for d in present if d.get("kind") in DISK_KINDS]
        meta = state.setdefault("disabled_meta", {})

        if devices is None:
            # 재열거 (USB-5): 예전에 비활성화한 장치 중 이제 허용·읽기 전용인 장치는 다시 켠다
            # (연결돼 있지 않으면 다음 정책 확인 때 다시 시도)
            remaining = []
            for dev_id in state["disabled_ids"]:
                m = meta.get(dev_id) or {"kind": "usb_disk"}
                verdict = decide(dict(m, device_id=dev_id))[0]
                if verdict == "blocked":
                    remaining.append(dev_id)
                    continue
                if _enable_device(dev_id) != CR_SUCCESS:
                    remaining.append(dev_id)
                else:
                    meta.pop(dev_id, None)
            state["disabled_ids"] = remaining

        known = set(state["disabled_ids"])
        ro_ids = set(state["readonly_ids"])
        for d in disks:
            verdict, why = decide(d)
            decisions.append({"device_id": d["device_id"], "label": _label(d), "decision": verdict, "why": why,
                              **_meta(d)})
            if verdict == "blocked":
                if d.get("cm_error") == 22 and d["device_id"] in known:
                    blocked.append(_label(d))
                    continue  # 이미 비활성화됨
                cr = _disable_device(d["device_id"])
                if cr == CR_SUCCESS:
                    known.add(d["device_id"])
                    meta[d["device_id"]] = _meta(d)
                    blocked.append(_label(d))
                else:
                    failures.append(f"{_label(d)}: 장치 비활성화 실패(CR={cr})")
                continue
            if d["device_id"] in known:  # 차단했던 장치가 허용으로 바뀜
                if _enable_device(d["device_id"]) == CR_SUCCESS:
                    known.discard(d["device_id"])
                    meta.pop(d["device_id"], None)
            if verdict == "readonly":
                if d.get("disk_number", -1) < 0:
                    continue  # 방금 다시 켠 장치: 디스크 번호가 생기면 연결 알림으로 다시 처리
                if d.get("read_only") and d["device_id"] in ro_ids:
                    readonly.append(_label(d))
                elif _set_disk_readonly(d.get("disk_number", -1), True):
                    ro_ids.add(d["device_id"])
                    readonly.append(_label(d))
                else:
                    failures.append(f"{_label(d)}: 읽기 전용 설정 실패")
            elif d["device_id"] in ro_ids and _set_disk_readonly(d.get("disk_number", -1), False):
                ro_ids.discard(d["device_id"])
        for d in present:
            if d.get("kind") == "portable":
                if mode == "block":
                    blocked.append(_label(d))
                elif mode == "readonly":
                    readonly.append(_label(d))
                decisions.append({"device_id": d["device_id"], "label": _label(d),
                                  "decision": DECISION_OF_MODE[mode], "why": "class", **_meta(d)})
        state["disabled_ids"] = sorted(known)
        state["readonly_ids"] = sorted(ro_ids)
        state["has_allow"] = bool(has_allow)
        _save_state(state)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "mode": mode, "message": f"저장장치 정책 적용 실패: {e}", "blocked": blocked,
                "readonly": readonly, "decisions": decisions}

    label = MODE_LABEL[mode]
    if failures:
        msg = f"저장장치 '{label}' 정책은 저장했지만 일부 장치 처리 실패: " + "; ".join(failures[:3])
        return {"ok": False, "mode": mode, "message": msg, "blocked": blocked, "readonly": readonly,
                "decisions": decisions}
    detail = ""
    if blocked:
        detail = f" (차단: {', '.join(blocked[:3])})"
    elif readonly:
        detail = f" (읽기 전용: {', '.join(readonly[:3])})"
    return {"ok": True, "mode": mode, "message": f"저장장치 정책 '{label}' 적용 완료{detail}",
            "blocked": blocked, "readonly": readonly, "decisions": decisions}


def apply_usb_storage_policy(blocked: bool) -> tuple[bool, str]:
    """이전 버전 호환: 차단/허용 두 가지만 사용하는 호출"""
    r = apply_storage_policy("block" if blocked else "allow")
    return r["ok"], r["message"]


# ----------------------------------------------------------------------------
# 변조·외부 차단 감지 (v3.0 P3 · U5)
# ----------------------------------------------------------------------------
def audit_policy_values(mode: str, has_allow: bool = False) -> list[dict]:
    """정책 키 점검: 이 모드에서 1이어야 하는 값이 지워지거나 바뀌었으면 목록으로 돌려준다"""
    if not IS_WIN and not _FAKE_REG:
        return []
    out = []
    for sub, name in policy_plan(mode, has_allow):
        try:
            cur = _read_value(sub, name)
        except OSError:
            continue
        if not (cur["exists"] and cur["value"] == 1):
            out.append({"what": "policy", "key": _key_path(sub), "name": name,
                        "found": cur["value"] if cur["exists"] else None})
    return out


def audit_devices(present: list[dict], decide) -> tuple[list[dict], list[dict]]:
    """장치 점검. 반환: (변조, 외부 차단 의심)

    변조: AuroEPP가 비활성화한 장치가 다시 켜져 있음 / 읽기 전용으로 만든 디스크가 쓰기 가능으로 바뀜
    외부 차단 의심 (USB-6): AuroEPP 판정은 허용인데 장치가 오류 상태이거나, 우리가 걸지 않은 읽기 전용
      (AuroEPP 는 다른 제품의 설정을 바꾸지 않고 보고만 한다)
    """
    state = _load_state()
    disabled, ro_ids = set(state["disabled_ids"]), set(state["readonly_ids"])
    tamper, external = [], []
    for d in present:
        if d.get("kind") not in DISK_KINDS:
            continue
        verdict = decide(d)[0]
        dev_id = d["device_id"]
        if verdict == "blocked" and dev_id in disabled and d.get("cm_error", 0) != 22:
            tamper.append(dict(_meta(d), what="device_enabled", device_id=dev_id, label=_label(d)))
        elif verdict == "readonly" and dev_id in ro_ids and not d.get("read_only") and d.get("disk_number", -1) >= 0:
            tamper.append(dict(_meta(d), what="readonly_cleared", device_id=dev_id, label=_label(d)))
        elif verdict == "allowed" and dev_id not in disabled:
            if d.get("cm_error", 0) not in (0, None):
                external.append(dict(_meta(d), what="device_error", code=d.get("cm_error"), device_id=dev_id,
                                     label=_label(d)))
            elif d.get("read_only") and dev_id not in ro_ids and d.get("kind") == "usb_disk":
                external.append(dict(_meta(d), what="readonly_external", device_id=dev_id, label=_label(d)))
    return tamper, external


_FAKE_REG = False  # 시험에서 가짜 winreg 를 쓸 때 True


def wait_policy_change(timeout: float, stop_event=None) -> bool:
    """저장장치 정책 키(상위 키 포함) 변경 알림을 기다린다. 알림을 못 쓰면 timeout 동안 대기. 변경 시 True"""
    if not IS_WIN:
        if stop_event is not None:
            stop_event.wait(timeout)
        else:
            time.sleep(timeout)
        return False
    try:
        import win32api
        import win32con
        import win32event

        winreg = _reg()
        parent = POLICY_ROOT.rsplit("\\", 1)[0]  # ...\Windows (정책 키가 지워져도 감시가 유지되도록 상위 키)
        key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE, parent, 0,
                                    win32con.KEY_NOTIFY | winreg.KEY_WOW64_64KEY)
        ev = win32event.CreateEvent(None, True, False, None)
        try:
            win32api.RegNotifyChangeKeyValue(key, True, win32con.REG_NOTIFY_CHANGE_LAST_SET |
                                             win32con.REG_NOTIFY_CHANGE_NAME, ev, True)
            r = win32event.WaitForSingleObject(ev, int(timeout * 1000))
            return r == win32event.WAIT_OBJECT_0
        finally:
            win32api.RegCloseKey(key)
    except Exception:  # noqa: BLE001
        if stop_event is not None:
            stop_event.wait(timeout)
        else:
            time.sleep(timeout)
        return False
