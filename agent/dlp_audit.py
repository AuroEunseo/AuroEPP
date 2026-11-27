"""이동식 저장장치 파일 반출 기록

Windows 고급 감사 정책의 '이동식 저장소(Removable Storage)' 항목을 켜면, 이동식 저장장치의
파일에 접근할 때마다 보안 로그에 이벤트 4663(작업 범주 12812)이 남는다. (파일별 SACL 설정 불필요)
에이전트는 이 이벤트 중 '쓰기·추가·삭제'만 골라 1분 단위로 묶어 서버에 보고한다.

- 보고 항목: 파일 경로(드라이브 문자로 변환), 파일 이름, 동작(쓰기/삭제), 사용자, 프로세스, 횟수
- 파일 내용은 읽지 않는다.
"""
import json
import os
import re
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

from agent_log import get_logger
from config import DATA_DIR

log = get_logger()

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
BOOKMARK_FILE = os.path.join(DATA_DIR, "dlp_bookmark.json")
SUBCATEGORY_GUID = "{0CCE9245-69AE-11D9-BED3-505054503030}"  # 이동식 저장소
TASK_REMOVABLE_STORAGE = 12812
MAX_EVENTS_PER_POLL = 2000
GROUP_WINDOW_SEC = 60

ACCESS_WRITE = 0x2       # WriteData / AddFile
ACCESS_APPEND = 0x4      # AppendData / AddSubdirectory
ACCESS_DELETE = 0x10000  # DELETE
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


# ----------------------------------------------------------------------------
# 감사 정책
# ----------------------------------------------------------------------------
def ensure_audit_policy() -> tuple[bool, str]:
    """'이동식 저장소' 감사(성공)를 켠다. 이미 켜져 있으면 그대로 둔다."""
    if not IS_WIN:
        return False, ""
    try:
        q = subprocess.run(["auditpol", "/get", f"/subcategory:{SUBCATEGORY_GUID}", "/r"],
                           capture_output=True, text=True, timeout=15, creationflags=NOWIN)
        # CSV 마지막 열 앞의 'Inclusion Setting' 값에 Success(성공) 포함 여부 확인
        if q.returncode == 0 and re.search(r"Success|성공", q.stdout.splitlines()[-1] if q.stdout.strip() else ""):
            return True, ""
        s = subprocess.run(["auditpol", "/set", f"/subcategory:{SUBCATEGORY_GUID}", "/success:enable"],
                           capture_output=True, text=True, timeout=15, creationflags=NOWIN)
        if s.returncode == 0:
            log.info("이동식 저장소 감사 정책을 켰습니다 (파일 반출 기록)")
            return True, "이동식 저장장치 파일 반출 기록을 시작했습니다."
        return False, f"감사 정책 설정 실패: {(s.stdout or s.stderr).strip()[:200]}"
    except Exception as e:  # noqa: BLE001
        return False, f"감사 정책 설정 실패: {e}"


# ----------------------------------------------------------------------------
# 경로 변환 (\Device\HarddiskVolume7\a.txt → E:\a.txt)
# ----------------------------------------------------------------------------
def _volume_map() -> dict:
    if not IS_WIN:
        return {}
    import ctypes
    out = {}
    buf = ctypes.create_unicode_buffer(1024)
    for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
        n = ctypes.windll.kernel32.QueryDosDeviceW(f"{letter}:", buf, 1024)
        if n:
            out[buf.value.lower()] = f"{letter}:"
    return out


def to_dos_path(object_name: str, volumes: dict) -> tuple[str, str]:
    """(드라이브 문자, 변환된 경로). 변환할 수 없으면 원래 경로 유지"""
    low = object_name.lower()
    for dev, letter in sorted(volumes.items(), key=lambda x: -len(x[0])):
        if low.startswith(dev + "\\") or low == dev:
            return letter, letter + object_name[len(dev):]
    return "", object_name


# ----------------------------------------------------------------------------
# 이벤트 해석
# ----------------------------------------------------------------------------
def parse_event_xml(xml_text: str) -> dict | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    sysn = root.find("e:System", NS)
    if sysn is None:
        return None
    rid = int(sysn.findtext("e:EventRecordID", "0", NS) or 0)
    tc = sysn.find("e:TimeCreated", NS)
    ts = time.time()
    if tc is not None and tc.get("SystemTime"):
        raw = tc.get("SystemTime")
        try:
            from datetime import datetime, timezone
            raw = re.sub(r"(\.\d{6})\d*", r"\1", raw.replace("Z", "+00:00"))
            ts = datetime.fromisoformat(raw).astimezone(timezone.utc).timestamp()
        except ValueError:
            pass
    data = {d.get("Name"): (d.text or "") for d in root.findall("e:EventData/e:Data", NS)}
    try:
        mask = int(str(data.get("AccessMask", "0")), 16)
    except ValueError:
        mask = 0
    return {
        "record_id": rid,
        "ts": ts,
        "user": data.get("SubjectUserName", ""),
        "domain": data.get("SubjectDomainName", ""),
        "object": data.get("ObjectName", ""),
        "object_type": data.get("ObjectType", ""),
        "process": data.get("ProcessName", ""),
        "mask": mask,
    }


def classify(mask: int) -> str:
    if mask & ACCESS_DELETE:
        return "delete"
    if mask & (ACCESS_WRITE | ACCESS_APPEND):
        return "write"
    return ""


def group_events(raw: list[dict], volumes: dict, devices: list[dict]) -> list[dict]:
    """쓰기·삭제 이벤트만 골라 (사용자, 프로세스, 파일, 동작) 기준으로 1분 단위로 묶는다"""
    by_drive = {}
    for d in devices:
        for letter in str(d.get("drives") or "").split(","):
            if letter:
                by_drive[letter.upper()] = d
    groups = {}
    for ev in raw:
        action = classify(ev["mask"])
        if not action or not ev["object"] or ev["user"].endswith("$"):
            continue  # 읽기 전용 접근 · 시스템 계정(컴퓨터 계정) 접근 제외
        drive, path = to_dos_path(ev["object"], volumes)
        if path.endswith("\\"):
            continue  # 폴더 자체
        bucket = int(ev["ts"] // GROUP_WINDOW_SEC)
        key = (ev["user"], ev["process"].lower(), path.lower(), action, bucket)
        g = groups.get(key)
        if g:
            g["details"]["count"] += 1
            continue
        dev = by_drive.get(drive.upper(), {})
        groups[key] = {
            "uid": uuid.uuid4().hex,
            "category": "file_transfer",
            "event": action,
            "ts": ev["ts"],
            "details": {
                "path": path[:400],
                "file_name": os.path.basename(path.replace("\\", "/"))[:200],
                "drive": drive,
                "device": dev.get("model", "")[:128],
                "device_serial": dev.get("serial", "")[:128],
                "user": f"{ev['domain']}\\{ev['user']}" if ev["domain"] else ev["user"],
                "process": os.path.basename(ev["process"].replace("\\", "/"))[:128],
                "count": 1,
            },
        }
    return sorted(groups.values(), key=lambda x: x["ts"])


# ----------------------------------------------------------------------------
# 보안 로그 읽기
# ----------------------------------------------------------------------------
def _load_bookmark() -> int | None:
    try:
        with open(BOOKMARK_FILE, "r", encoding="utf-8") as f:
            return int(json.load(f).get("record_id", 0))
    except (OSError, ValueError, TypeError):
        return None


def _save_bookmark(rid: int) -> None:
    tmp = BOOKMARK_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"record_id": rid, "ts": time.time()}, f)
    os.replace(tmp, BOOKMARK_FILE)


def _query(xpath: str, reverse: bool = False, limit: int = MAX_EVENTS_PER_POLL) -> list[str]:
    import win32evtlog
    flags = win32evtlog.EvtQueryChannelPath | (win32evtlog.EvtQueryReverseDirection if reverse
                                               else win32evtlog.EvtQueryForwardDirection)
    h = win32evtlog.EvtQuery("Security", flags, xpath)
    out = []
    while len(out) < limit:
        batch = win32evtlog.EvtNext(h, min(100, limit - len(out)))
        if not batch:
            break
        for ev in batch:
            out.append(win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml))
    return out


SECURITY_LOG_DEFAULT_MB = 128  # 콘솔 설정(security_log_mb)이 오기 전 기본값


def _security_log_size() -> int:
    r = subprocess.run(["wevtutil", "gl", "Security"], capture_output=True, text=True, timeout=15, creationflags=NOWIN)
    m = re.search(r"maxSize:\s*(\d+)", r.stdout or "")
    return int(m.group(1)) if m else 0


def ensure_security_log_size(min_mb: int) -> tuple[bool | None, str]:
    """보안 로그 최대 크기를 min_mb 이상으로 맞춘다 (작을 때만 늘리고 줄이지는 않음).

    반환: (None, '') 변경 없음 / (True, 메시지) 늘림 / (False, 메시지) 실패(그룹 정책 고정 등)
    min_mb = 0 이면 관리하지 않음.
    """
    if not IS_WIN or not min_mb:
        return None, ""
    want = int(min_mb) * 1024 * 1024
    try:
        cur = _security_log_size()
        if cur and cur >= want:
            return None, ""
        r = subprocess.run(["wevtutil", "sl", "Security", f"/ms:{want}"], capture_output=True, text=True, timeout=15,
                           creationflags=NOWIN)
        after = _security_log_size()
        if r.returncode == 0 and after >= want:
            log.info("보안 로그 최대 크기 %dMB → %dMB", cur // 1048576, after // 1048576)
            return True, f"Windows 보안 로그 최대 크기를 {cur // 1048576}MB → {after // 1048576}MB 로 늘렸습니다."
        hint = (" 그룹 정책(이벤트 로그 › 보안 › 최대 로그 크기)이 값을 고정하고 있는지 확인하세요."
                if after and after == cur else "")
        return False, (f"Windows 보안 로그 최대 크기를 {min_mb}MB 로 바꾸지 못했습니다 (현재 {after // 1048576}MB). "
                       f"{(r.stderr or r.stdout).strip()[:120]}{hint}")
    except Exception as e:  # noqa: BLE001
        return False, f"보안 로그 크기 설정 실패: {e}"


def check_security_log() -> str:
    """(이전 버전 호환) 기본 크기로 맞추고, 실패했을 때만 경고 문구를 돌려준다"""
    ok, msg = ensure_security_log_size(SECURITY_LOG_DEFAULT_MB)
    return msg if ok is False else ""


def commit_bookmark(rid: int) -> None:
    """수집한 기록을 대기열(디스크)에 저장한 뒤 호출 → 다음 수집 위치 확정"""
    try:
        _save_bookmark(rid)
    except OSError as e:
        log.warning("파일 반출 기록 위치 저장 실패: %s", e)


def collect_file_batch(devices: list[dict]) -> dict:
    """마지막으로 읽은 위치 이후의 파일 반출 이벤트.

    반환: {"events": [...], "bookmark": 다음 위치(대기열 저장 후 commit_bookmark 로 확정) | None, "warnings": [...]}
    """
    out = {"events": [], "bookmark": None, "warnings": []}
    if not IS_WIN:
        return out
    try:
        last = _load_bookmark()
        newest = _query("*", reverse=True, limit=1)
        newest_id = parse_event_xml(newest[0])["record_id"] if newest else 0
        if last is None:
            out["bookmark"] = newest_id  # 처음 실행: 지금부터 기록
            return out
        if newest_id < last:
            out["bookmark"] = newest_id
            out["warnings"].append("Windows 보안 로그가 지워져 그 사이의 파일 반출 기록을 확인할 수 없습니다 (로그 삭제 감지).")
            return out
        oldest = _query("*", reverse=False, limit=1)
        oldest_id = parse_event_xml(oldest[0])["record_id"] if oldest else 0
        if oldest_id > last + 1:
            out["warnings"].append(
                f"보안 로그가 덮어쓰여 기록 {oldest_id - last - 1}건을 읽기 전에 잃었습니다. "
                "콘솔 설정 › 보안 상태의 'Windows 보안 로그 최대 크기'를 늘리세요.")
        xml_rows = _query(f"*[System[EventID=4663 and Task={TASK_REMOVABLE_STORAGE} and EventRecordID>{last}]]")
        raw = [e for e in (parse_event_xml(x) for x in xml_rows) if e]
        # 반출 이벤트가 없어도 위치는 최신으로 (다음 조회 범위를 줄임). 한 번에 다 못 읽었으면 읽은 곳까지만
        out["bookmark"] = max(e["record_id"] for e in raw) if len(raw) >= MAX_EVENTS_PER_POLL else max(
            [newest_id] + [e["record_id"] for e in raw])
        out["events"] = group_events(raw, _volume_map(), devices)
    except Exception as e:  # noqa: BLE001
        log.warning("파일 반출 기록 수집 실패: %s", e)
    return out


def collect_file_events(devices: list[dict]) -> list[dict]:
    """(이전 버전 호환) 수집과 동시에 위치를 확정"""
    b = collect_file_batch(devices)
    if b["bookmark"] is not None:
        commit_bookmark(b["bookmark"])
    return b["events"]
