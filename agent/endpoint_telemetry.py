"""Small, change-based endpoint telemetry for network links and USB storage."""
import json
import os
import re
import subprocess
import sys
import threading
import time

from config import DATA_DIR

IS_WIN = sys.platform == "win32"
SNAPSHOT_FILE = os.path.join(DATA_DIR, "endpoint_snapshot.json")
USB_POLICY_STATE_FILE = os.path.join(DATA_DIR, "usb_storage_policy_state.json")
NOWIN = 0x08000000 if IS_WIN else 0


def _powershell_json(script: str):
    if not IS_WIN:
        return {}
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=15, creationflags=NOWIN)
    if p.returncode != 0:
        return {}
    try:
        return json.loads(p.stdout.strip() or "{}")
    except ValueError:
        return {}


def _network_state() -> list[dict]:
    rows = _powershell_json(
        "@(Get-NetConnectionProfile -ErrorAction SilentlyContinue | "
        "Select-Object Name,InterfaceAlias,NetworkCategory,IPv4Connectivity) | ConvertTo-Json -Compress"
    )
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        rows = []
    wlan = ""
    try:
        p = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True,
                           text=True, timeout=5, creationflags=NOWIN)
        if "State                  : connected" in p.stdout:
            match = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", p.stdout, re.MULTILINE)
            wlan = match.group(1)[:128] if match else ""
    except Exception:
        pass
    out = []
    for row in rows:
        alias = str(row.get("InterfaceAlias") or "")[:128]
        alias_lower = alias.lower()
        wireless = any(token in alias_lower for token in ("wi-fi", "wifi", "wireless", "wlan", "무선"))
        out.append({"interface": alias, "connection_type": "wifi" if wireless else "ethernet",
                    "ssid": (wlan or str(row.get("Name") or ""))[:128] if wireless else "",
                    "profile": str(row.get("Name") or "")[:128],
                    "connectivity": str(row.get("IPv4Connectivity") or "")[:32]})
    return sorted(out, key=lambda x: (x["interface"], x["profile"]))


def _usb_storage_state() -> list[dict]:
    rows = _powershell_json(
        "@(Get-CimInstance Win32_DiskDrive -Filter \"InterfaceType='USB'\" -ErrorAction SilentlyContinue | "
        "Select-Object Model,SerialNumber,PNPDeviceID) | ConvertTo-Json -Compress"
    )
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        rows = []
    return sorted([{"model": str(r.get("Model") or "")[:128],
                    "serial": str(r.get("SerialNumber") or "")[:128],
                    "device_id": str(r.get("PNPDeviceID") or "")[:512]}
                   for r in rows], key=lambda x: x["device_id"])


def collect_changes() -> list[dict]:
    """Compare current network and USB state against the last event snapshot."""
    if not IS_WIN:
        return []


def start_event_monitor(stop_event, on_events):
    """Watch Windows network-interface and disk-interface notifications.

    Native callbacks only wake a worker thread. PowerShell/CIM queries and HTTP
    reporting stay off the Windows notification callback thread.
    """
    if not IS_WIN:
        return None

    changed = threading.Event()
    handles = []
    keepalive = []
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

        # GUID_DEVINTERFACE_DISK — arrival/removal of disk interfaces, including USB disks.
        disk_guid = GUID(0x53F56307, 0xB6BF, 0x11D0,
                         (ctypes.c_ubyte * 8)(0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B))
        filter_data = CM_NOTIFY_FILTER()
        filter_data.cbSize = ctypes.sizeof(CM_NOTIFY_FILTER)
        filter_data.FilterType = 0  # CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE
        filter_data.Device.ClassGuid = disk_guid
        cm = ctypes.WinDLL("CfgMgr32.dll")
        cm.CM_Register_Notification.argtypes = [ctypes.POINTER(CM_NOTIFY_FILTER), ctypes.c_void_p,
                                                 ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        cm.CM_Register_Notification.restype = wintypes.DWORD
        cm.CM_Unregister_Notification.argtypes = [ctypes.c_void_p]
        notify_cb = ctypes.WINFUNCTYPE(wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                       wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)(
            lambda *_args: (changed.set() or 0)
        )
        disk_handle = ctypes.c_void_p()
        if cm.CM_Register_Notification(ctypes.byref(filter_data), None, notify_cb, ctypes.byref(disk_handle)) == 0:
            handles.append((cm, disk_handle))
            keepalive.append(notify_cb)

        # NotifyIpInterfaceChange wakes on wired/Wi-Fi interface state and profile transitions.
        class IP_INTERFACE_ROW(ctypes.Structure):
            _fields_ = [("_opaque", ctypes.c_byte * 512)]

        iphlp = ctypes.WinDLL("Iphlpapi.dll")
        ip_cb = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)(
            lambda *_args: changed.set()
        )
        ip_handle = ctypes.c_void_p()
        iphlp.NotifyIpInterfaceChange.argtypes = [wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p,
                                                   wintypes.BOOLEAN, ctypes.POINTER(ctypes.c_void_p)]
        iphlp.NotifyIpInterfaceChange.restype = wintypes.DWORD
        if iphlp.NotifyIpInterfaceChange(0, ip_cb, None, False, ctypes.byref(ip_handle)) == 0:
            handles.append((iphlp, ip_handle))
            keepalive.append(ip_cb)
    except Exception:
        # Keep the service alive if a Windows build lacks one of the notification APIs.
        pass

    def monitor():
        _ = keepalive  # keep native callback function objects alive for the registration lifetime
        try:
            initial = collect_changes()
            if initial:
                on_events(initial)
            while not stop_event.is_set():
                changed.wait(1.0)
                if stop_event.is_set():
                    break
                if not changed.is_set():
                    if not handles:
                        events = collect_changes()
                        if events:
                            on_events(events)
                    continue
                changed.clear()
                events = collect_changes()
                if events:
                    on_events(events)
        finally:
            for dll, handle in handles:
                try:
                    if getattr(dll, "_name", "").lower().startswith("cfgmgr32"):
                        dll.CM_Unregister_Notification(handle)
                    else:
                        dll.CancelMibChangeNotify2(handle)
                except Exception:
                    pass

    t = threading.Thread(target=monitor, name="AuroEPP-EndpointEvents", daemon=True)
    t.start()
    return t
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        current = {"network": _network_state(), "usb": _usb_storage_state()}
        try:
            with open(SNAPSHOT_FILE, "r", encoding="utf-8") as f:
                previous = json.load(f)
        except (OSError, ValueError):
            previous = {"network": [], "usb": []}
        now = time.time()
        events = []
        old_net = {json.dumps(x, sort_keys=True): x for x in previous.get("network", [])}
        new_net = {json.dumps(x, sort_keys=True): x for x in current["network"]}
        for key in old_net.keys() - new_net.keys():
            events.append({"category": "network", "event": "disconnected", "details": old_net[key], "ts": now})
        for key in new_net.keys() - old_net.keys():
            events.append({"category": "network", "event": "connected", "details": new_net[key], "ts": now})
        old_usb = {x.get("device_id"): x for x in previous.get("usb", []) if x.get("device_id")}
        new_usb = {x.get("device_id"): x for x in current["usb"] if x.get("device_id")}
        for key in old_usb.keys() - new_usb.keys():
            events.append({"category": "removable_storage", "event": "disconnected", "details": old_usb[key], "ts": now})
        for key in new_usb.keys() - old_usb.keys():
            events.append({"category": "removable_storage", "event": "connected", "details": new_usb[key], "ts": now})
        tmp = SNAPSHOT_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(current, f, ensure_ascii=False)
        os.replace(tmp, SNAPSHOT_FILE)
        return events
    except Exception:
        return []


def apply_usb_storage_policy(blocked: bool) -> tuple[bool, str]:
    """Enforce USB mass-storage policy and immediately disable/enable its disk devices."""
    if not IS_WIN:
        return False, "USB 저장장치 정책은 Windows에서만 적용할 수 있습니다."
    import winreg
    path = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
    try:
        access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
        current = None
        current_type = None
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                current, current_type = winreg.QueryValueEx(key, "Deny_All")
        except FileNotFoundError:
            pass
        try:
            with open(USB_POLICY_STATE_FILE, "r", encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError):
            state = None

        import ctypes
        from ctypes import wintypes
        cm = ctypes.WinDLL("CfgMgr32.dll")
        cm.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.ULONG), wintypes.LPWSTR, wintypes.ULONG]
        cm.CM_Locate_DevNodeW.restype = wintypes.DWORD
        cm.CM_Disable_DevNode.argtypes = [wintypes.ULONG, wintypes.ULONG]
        cm.CM_Enable_DevNode.argtypes = [wintypes.ULONG, wintypes.ULONG]
        cm.CM_Disable_DevNode.restype = cm.CM_Enable_DevNode.restype = wintypes.DWORD

        if blocked:
            if state is None:
                state = {"baseline": {"exists": current is not None, "value": current, "type": current_type},
                         "disabled_ids": []}
                with open(USB_POLICY_STATE_FILE, "w", encoding="utf-8") as f:
                    json.dump(state, f, ensure_ascii=False)
            if current != 1:
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                    winreg.SetValueEx(key, "Deny_All", 0, winreg.REG_DWORD, 1)

            known = set(state.get("disabled_ids", []))
            failures = []
            for disk in _usb_storage_state():
                instance_id = disk.get("device_id", "")
                if not instance_id or instance_id in known:
                    continue
                devinst = wintypes.ULONG()
                cr = cm.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id, 0)
                if cr == 0:
                    # CM_DISABLE_PERSIST keeps the selected device blocked through reboot until the policy is lifted.
                    cr = cm.CM_Disable_DevNode(devinst, 0x1 | 0x4)
                if cr == 0:
                    known.add(instance_id)
                    state["disabled_ids"] = sorted(known)
                    with open(USB_POLICY_STATE_FILE, "w", encoding="utf-8") as f:
                        json.dump(state, f, ensure_ascii=False)
                else:
                    failures.append(f"{disk.get('model') or instance_id}: 장치 분리 실패(CR={cr})")
            state["disabled_ids"] = sorted(known)
            with open(USB_POLICY_STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False)
            if failures:
                return False, "차단 정책은 저장했지만 일부 USB 저장장치가 아직 연결되어 있습니다. " + "; ".join(failures[:3])
            return True, "USB 차단 정책을 적용하고 연결된 USB 저장장치를 분리했습니다."

        if state is None:
            return True, ""

        baseline = state.get("baseline", {})
        if baseline.get("exists"):
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                winreg.SetValueEx(key, "Deny_All", 0, int(baseline.get("type") or winreg.REG_DWORD), baseline.get("value"))
        elif current is not None:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                winreg.DeleteValue(key, "Deny_All")

        failures = []
        remaining = []
        for instance_id in state.get("disabled_ids", []):
            devinst = wintypes.ULONG()
            cr = cm.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id, 0)
            if cr == 0:
                cr = cm.CM_Enable_DevNode(devinst, 0)
            if cr != 0:
                failures.append(f"{instance_id}: 재연결 실패(CR={cr})")
                remaining.append(instance_id)
        if remaining:
            state["disabled_ids"] = remaining
            with open(USB_POLICY_STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False)
            return False, "허용 정책은 저장했지만 일부 장치를 다시 연결하지 못했습니다. " + "; ".join(failures[:3])
        try:
            os.remove(USB_POLICY_STATE_FILE)
        except FileNotFoundError:
            pass
        return True, "USB 차단 정책을 해제하고 연결된 장치를 다시 활성화했습니다."
    except Exception as e:
        return False, f"USB 저장장치 정책 적용 실패: {e}"
