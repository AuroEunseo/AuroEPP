"""Small, change-based endpoint telemetry for network links and USB storage."""
import json
import os
import re
import subprocess
import sys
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
                    "device_id": str(r.get("PNPDeviceID") or "")[:256]}
                   for r in rows], key=lambda x: x["device_id"])


def collect_changes() -> list[dict]:
    """Poll current state and return change events; called by the service every ~10 sec."""
    if not IS_WIN:
        return []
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
    """Enforce the Windows removable-storage policy for this PC only."""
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
                baseline = json.load(f)
        except (OSError, ValueError):
            baseline = None
        if blocked and baseline is None:
            baseline = {"exists": current is not None, "value": current, "type": current_type}
            with open(USB_POLICY_STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(baseline, f)
        if blocked and current != 1:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                winreg.SetValueEx(key, "Deny_All", 0, winreg.REG_DWORD, 1)
            return True, "USB 대용량 저장장치 차단 정책을 적용했습니다."
        if not blocked and baseline is not None:
            if baseline.get("exists"):
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                    winreg.SetValueEx(key, "Deny_All", 0, int(baseline.get("type") or winreg.REG_DWORD), baseline.get("value"))
            elif current is not None:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
                    winreg.DeleteValue(key, "Deny_All")
            try:
                os.remove(USB_POLICY_STATE_FILE)
            except FileNotFoundError:
                pass
            return True, "USB 대용량 저장장치 차단 정책을 해제하고 원래 설정을 복구했습니다."
        return True, ""
    except Exception as e:
        return False, f"USB 저장장치 정책 적용 실패: {e}"
