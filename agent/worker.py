import json
import queue
import socket
import ctypes
import sys
import platform
import uuid
import winreg
import subprocess
import threading
import time
from datetime import datetime
import urllib.error
import urllib.request

import os

from agent_log import get_logger
from config import DATA_DIR, load_server_url
from identity import wait_for_approval, get_os_info, get_or_create_identity
from task_status import TaskBoard
import pkg_engine
import transport
import endpoint_telemetry
import dlp_audit
import wua_com
import wu_jobs
import reg_engine
import usb_control
import wmi_inv
import hw_inv
import user_pipe
from wua_engine import (
    NOWIN,
    is_reboot_pending,
    scan_updates,
    enforce_updates,
)

AGENT_VER = "1.9.0"  # electron-agent/package.json 의 version 과 맞춰 관리
CHECKIN_INTERVAL = 20
# Windows Update 검색은 무거운 작업(CPU·네트워크)이라 주기적으로 하지 않는다.
# 검색 시점: ① 콘솔이 요청할 때(콘솔 첫 접속 시 자동 1회, [업데이트 다시 검색] 버튼, PC별 [즉시 스캔])
#           ② 관리자가 KB 규칙을 바꿨을 때(숨김/허용 적용 후 결과 확인) ③ 설치 명령 실행 후

REPORT_HISTORY_MAX = 500      # 업데이트 조회 시 최근 이력을 서버에 대조 보고
FULL_HISTORY_MAX = 500        # 상세 조회 요청 시 보고하는 최대 이력 건수
REG_HISTORY_FILE = os.path.join(DATA_DIR, "registry_history.json")
CMD_SEEN_FILE = os.path.join(DATA_DIR, "cmd_seen.json")  # 이미 실행한 명령 ID (재전달 시 중복 실행 방지)
# 에이전트 앱(트레이) 표시용 상태: 표준 사용자도 읽을 수 있는 공개 폴더에 기록 (토큰 등 비밀값은 넣지 않음)
PUBLIC_DIR = os.path.join(DATA_DIR, "public")
STATUS_FILE = os.path.join(PUBLIC_DIR, "agent_status.json")
ENDPOINT_QUEUE_FILE = os.path.join(DATA_DIR, "endpoint_queue.json")  # 미전송 장치·파일 기록 (재시작·재부팅 대비)
ENDPOINT_QUEUE_MAX = 5000
GUARD_INTERVAL = 6 * 3600   # KB 차단 규칙 재확인 주기 (새로 나타난 업데이트도 숨김)
POLICY_RETRY_SEC = 600       # 레지스트리 정책 적용 실패 시 재시도 간격
FILE_AUDIT_INTERVAL = 15     # 파일 반출 기록 수집 주기
REG_HISTORY_KEEP = 200
WU_JOBS_FILE = os.path.join(DATA_DIR, "wu_jobs.json")  # Windows 업데이트 설치 작업 (재부팅 후 이어서 보고)
WU_PROGRESS_PUSH_SEC = 5      # 설치 진행률을 서버에 알리는 최소 간격
REG_STATE_FILE = os.path.join(DATA_DIR, "reg_policy_state.json")  # 레지스트리 기준 정책·롤백 일시 해제 (v3.0 P2)
REG_GUARD_INTERVAL = 60       # 레지스트리 정책 차이 점검 주기 (수동 변경 후 1분 이내 재적용)
USB_STATE_FILE = os.path.join(DATA_DIR, "usb_state.json")  # USB 그룹/PC 정책·임시 허용·승인 목록 (v3.0 P3)
USB_REQ_FILE = os.path.join(DATA_DIR, "usb_requests.json")  # 서버로 보내지 못한 USB 사용 요청
USB_REG_WAIT = 20             # 저장장치 정책 키 변경 알림 대기 (알림이 오면 즉시 점검)
USB_DEVICE_AUDIT = 60         # 연결된 USB 디스크 변조·외부 차단 점검 주기
USB_REQUEST_MINUTES = (60, 240, 480, 1440, 4320)  # 임직원이 고를 수 있는 사용 기간
USB_PENDING_MAX = 3           # 처리 대기 요청 최대 개수 (PC당)
USB_ALERT_REPEAT = 600        # 같은 변조 보고 최소 간격
DRV_STATE_FILE = os.path.join(DATA_DIR, "drv_state.json")  # 드라이버 인벤토리 마지막 전송 해시·수집 시각 (v3.0 P4)
DRV_SCAN_INTERVAL = 24 * 3600  # 드라이버 인벤토리 정기 수집 (하루 1회 + 요청 시 + 설치·롤백 후)
DRV_FIRST_DELAY = 180         # 서비스 시작 직후 부하를 피해 첫 수집을 늦춘다
HW_STATE_FILE = os.path.join(DATA_DIR, "hw_state.json")  # 하드웨어 자산 마지막 전송 해시·수집 시각 (v3.0 P5)
HW_SCAN_INTERVAL = 24 * 3600  # 하드웨어 자산 정기 수집 (하루 1회 + 요청 시)
HW_FIRST_DELAY = 240          # 드라이버 수집과 겹치지 않게 시작 4분 뒤 첫 수집

# 트레이 '진행 중인 작업'에 보여줄 Windows 업데이트 작업 이름 (이력 조회는 표시하지 않음)
WU_TASK_TITLE = {
    "scan": "Windows 업데이트 검색",
    "rules": "업데이트 규칙 적용",
    "install_all": "Windows 업데이트 설치",
    "single_kb": "업데이트 개별 작업",
}

log = get_logger()


def active_user_session() -> bool:
    """로그인해 화면을 쓰는 사용자가 있는지. 판단할 수 없으면 True (즉시 재부팅을 막는 쪽으로)"""
    if sys.platform != "win32":
        return False
    try:
        import win32ts

        h = win32ts.WTS_CURRENT_SERVER_HANDLE
        for sess in win32ts.WTSEnumerateSessions(h):
            if sess.get("State") == win32ts.WTSActive and \
                    win32ts.WTSQuerySessionInformation(h, sess["SessionId"], win32ts.WTSUserName):
                return True
        return False
    except Exception:  # noqa: BLE001
        return True


def get_boot_ts() -> float | None:
    """PC 마지막 부팅 시각(epoch). 서버가 '부팅 후 재연결'과 대기 중 재부팅 명령 생략 여부를 판단하는 데 사용"""
    try:
        if sys.platform == "win32":
            ms = ctypes.windll.kernel32.GetTickCount64
            ms.restype = ctypes.c_ulonglong
            return round(time.time() - ms() / 1000.0, -1)  # 10초 단위로 맞춰 매 보고마다 흔들리지 않게
        with open("/proc/uptime") as f:
            return round(time.time() - float(f.read().split()[0]), -1)
    except Exception:
        return None


def _install_uninstall_only(hist: list[dict], limit: int) -> list[dict]:
    """Windows Update 이력 중 설치(op=1)/제거(op=2)만 최신순으로 limit 건"""
    rows = [h for h in hist if h.get("op") in (1, 2)]
    rows.sort(key=lambda h: h.get("date") or "", reverse=True)
    return rows[:limit]


def _within_90_days(row: dict, cutoff: float) -> bool:
    raw = str(row.get("date") or "")
    if not raw:
        return False
    try:
        return datetime.fromisoformat(raw).timestamp() >= cutoff
    except (ValueError, OSError):
        return False


class AgentWorker:
    def __init__(self, stop_event: threading.Event):
        self.stop_event = stop_event
        self.server_url = load_server_url()
        self.job_queue: queue.Queue = queue.Queue()
        self.lock = threading.Lock()
        self.busy = threading.Event()
        self.global_rules: list[dict] = []
        self.global_urules: list[dict] = []  # UpdateID 규칙 (서버 1.4 이상, KB 번호 없는 업데이트용)
        self.wu_store = wu_jobs.WuJobStore(WU_JOBS_FILE)
        self.mwin: dict = pkg_engine.load_control_state().get("mwin") or {}  # 유지보수 시간대 (서명 확인된 값)
        self.reboot_scheduled: set[int] = set()
        self.reg = reg_engine.RegEngine(REG_STATE_FILE)  # 범용 레지스트리 정책 엔진 (v3.0 P2)
        self.usb = usb_control.UsbControl(USB_STATE_FILE)  # USB 판정기 (v3.0 P3)
        self.storage_sig: str | None = None  # 마지막으로 적용한 판정 기준 (승인 목록·임시 허용 포함)
        self.usb_decisions: list[dict] = []
        self.usb_state_sent = ""
        self.usb_alerted: dict[str, float] = {}
        self.pending_usb_requests: list[dict] = self._load_usb_requests()
        # 드라이버 인벤토리 (v3.0 P4): 마지막 수집 결과 · 서버로 보낼 인벤토리(해시가 바뀐 경우만)
        self.drv_inv: dict | None = None
        self.drv_pending: dict | None = None
        self.drv_event = threading.Event()
        self.drv_state = self._load_drv_state()
        # 하드웨어 자산 (v3.0 P5)
        self.hw_pending: dict | None = None
        self.hw_event = threading.Event()
        self.hw_state = self._load_json_state(HW_STATE_FILE)
        wua_com.set_driver_pins([p.get("hwid") for p in pkg_engine.load_control_state().get("dpins") or []
                                 if isinstance(p, dict)])
        self.pending_report: dict | None = None
        self.cmd_results: list[dict] = []
        # SSE 푸시 수신 시 체크인 대기를 즉시 깨우기 위한 이벤트
        self.wake_event = threading.Event()
        self.approved = False
        self.service_started_at = time.time()
        self.first_checkin = True
        # 서버 전송 대기 중인 레지스트리 변경 기록 (전송 성공 시에만 비움)
        self.pending_reg_changes: list[dict] = self._load_unsent_reg_changes()
        # 프로그램 배포: 설치 작업 전용 큐(Windows 업데이트 작업과 별도로 한 번에 하나씩 실행)
        self.tasks = TaskBoard()
        self.pkg_queue: queue.Queue = queue.Queue()
        self.ident: dict | None = None
        self.software_dirty = True  # 설치 프로그램 목록을 다음 체크인 때 보고할지
        self.pdet: list = pkg_engine.load_control_state().get("pdet") or []  # v3.0 P6 감지 규칙(파일·레지스트리)
        self.pending_progress: list[dict] = []  # 전송 실패한 배포 결과 (다음 체크인 전에 재전송)
        self.pending_endpoint_events: list[dict] = self._load_endpoint_queue()
        self.queue_overflow = 0  # 대기열 상한을 넘어 버린 기록 수 (콘솔에 보고)
        self.control_fail_msg = ""
        self.storage_mode: str | None = None  # 마지막으로 적용에 성공한 저장장치 정책 (allow/readonly/block)
        self.seen_cmds: list[str] = self._load_seen_cmds()
        self.pending_acks: list[str] = []
        self.storage_fail = {"mode": None, "ts": 0.0, "msg": ""}  # 저장장치 정책 적용 실패 시 재시도 간격 조절
        self.last_guard = time.time()
        # 서비스 시작 시 데이터 폴더 권한 점검에서 발견한 경고 → 첫 체크인 때 콘솔 알림으로 보고
        try:
            import acl

            for w in acl.LAST_WARNINGS:
                self.cmd_results.append({"type": "security_check", "ok": False, "out": w[:250]})
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # 레지스트리 변경 이력 (로컬 보관 + 서버 보고)
    # ------------------------------------------------------------------
    def _load_unsent_reg_changes(self) -> list[dict]:
        try:
            with open(REG_HISTORY_FILE, "r", encoding="utf-8") as f:
                return [c for c in json.load(f) if not c.get("sent")]
        except (OSError, ValueError):
            return []

    def _record_reg_changes(self, changes: list[dict]):
        if not changes:
            return
        with self.lock:
            self.pending_reg_changes.extend(changes)
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            try:
                with open(REG_HISTORY_FILE, "r", encoding="utf-8") as f:
                    hist = json.load(f)
            except (OSError, ValueError):
                hist = []
            hist.extend(changes)
            with open(REG_HISTORY_FILE, "w", encoding="utf-8") as f:
                json.dump(hist[-REG_HISTORY_KEEP:], f, ensure_ascii=False, indent=1)
        except OSError:
            pass

    def _mark_reg_changes_sent(self, cids: set[str]):
        if not cids:
            return
        try:
            with open(REG_HISTORY_FILE, "r", encoding="utf-8") as f:
                hist = json.load(f)
            for c in hist:
                if c.get("cid") in cids:
                    c["sent"] = True
            with open(REG_HISTORY_FILE, "w", encoding="utf-8") as f:
                json.dump(hist[-REG_HISTORY_KEEP:], f, ensure_ascii=False, indent=1)
        except (OSError, ValueError):
            pass

    def _bg_worker(self):
        while not self.stop_event.is_set():
            try:
                task = self.job_queue.get(timeout=1)
            except queue.Empty:
                continue

            self.busy.set()
            kind = task["kind"]
            extra_rules = task.get("rules", [])
            title = WU_TASK_TITLE.get(kind)
            tid = self.tasks.start("update", title) if title else None
            if tid:
                self.tasks.update(tid, status="진행 중")
            ok, detail = True, ""
            try:
                msgs = []
                # Merge global rules + one-time command rules
                merged_map = {r["kb"]: r["action"] for r in self.global_rules if r.get("kb")}
                for r in extra_rules:
                    merged_map[r["kb"]] = r["action"]
                merged_rules = [{"kb": k, "action": v} for k, v in merged_map.items()]
                urules = list(self.global_urules)

                # 규칙 적용: 규칙 변경·설치 명령은 전체 규칙(설치 포함),
                # 검색·정기 확인은 차단/허용만 다시 적용 (규칙 이후 새로 나타난 업데이트도 숨김)
                if kind == "wu_job":
                    msgs = self._run_wu_job(task["job_id"], merged_rules, urules)
                elif kind in ("rules", "install_all", "single_kb") and (merged_rules or urules or kind == "install_all"
                                                                     or wua_com.driver_pins() or wua_com.has_unpinned()):
                    msgs = self._wu_enforce(merged_rules, urules, install_all=(kind == "install_all"))
                elif kind in ("scan", "guard"):
                    guard_rules = [r for r in merged_rules if r["action"] in ("block", "allow")]
                    guard_urules = [r for r in urules if r.get("action") in ("block", "allow")]
                    if any(r["action"] == "block" for r in guard_rules + guard_urules) or wua_com.driver_pins():
                        msgs = self._wu_enforce(guard_rules, guard_urules, install_all=False)
                if kind == "guard":
                    # 정기 확인은 숨김 처리한 것이 있을 때만 보고하고 검색 결과는 올리지 않는다
                    msgs = [m for m in msgs if m]
                    if msgs:
                        with self.lock:
                            for m in msgs:
                                self.cmd_results.append({"type": "update", "ok": True, "out": f"[정기 차단 확인] {m}"})
                    continue

                scan_data = self._wu_scan()
                all_hist = scan_data.get("hist", [])
                cutoff = time.time() - 90 * 86400
                all_hist = [h for h in all_hist if _within_90_days(h, cutoff)]
                done_kbs = [
                    h["kb"]
                    for h in all_hist
                    if h.get("op") == 1 and h.get("rc") in (2, 3) and h.get("kb")
                ]
                hotfix_str = ",".join(dict.fromkeys(done_kbs))

                report = {
                    "updates": scan_data.get("pend", []),
                    "history": _install_uninstall_only(all_hist, REPORT_HISTORY_MAX),
                    "hotfix": hotfix_str,
                }
                if kind == "history_full":
                    report["history_full"] = _install_uninstall_only(all_hist, FULL_HISTORY_MAX)

                with self.lock:
                    # 아직 전송되지 않은 전체 이력 요청 결과는 덮어쓰지 않고 유지
                    if self.pending_report and "history_full" in self.pending_report and "history_full" not in report:
                        report["history_full"] = self.pending_report["history_full"]
                    self.pending_report = report
                    for m in msgs:
                        self.cmd_results.append({"type": "update", "ok": True, "out": m})
                detail = f"대기 중인 업데이트 {len(report['updates'])}건"
                if kind == "scan":
                    self.software_dirty = True  # 검색 요청 시 설치 프로그램 목록도 함께 갱신
            except Exception as e:
                ok, detail = False, str(e)[:200]
                with self.lock:
                    self.cmd_results.append({"type": kind, "ok": False, "out": str(e)[:250]})
            finally:
                if tid:
                    self.tasks.finish(tid, ok, detail)
                self.busy.clear()
                # 스캔/설치 결과를 다음 주기까지 기다리지 않고 즉시 보고
                self.wake_event.set()

    def get_hardware_specs(self) -> dict:
        # 1. MAC address (XX:XX:XX:XX:XX:XX)
        mac_num = uuid.getnode()
        mac_addr = ":".join(f"{(mac_num >> ele) & 0xff:02X}" for ele in range(40, -1, -8))

        # 2. CPU model name
        cpu_info = platform.processor() or "Unknown CPU"
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if val:
                    cpu_info = str(val).strip()
        except Exception:
            pass

        # 3. Total RAM (GB)
        ram_gb = "-"
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            gb = round(stat.ullTotalPhys / (1024 ** 3))
            ram_gb = f"{gb} GB"
        except Exception:
            pass

        # 4. 메인보드 시리얼 (자산 식별용, 제조사가 기록하지 않은 PC는 빈 값)
        board_serial = ""
        if sys.platform == "win32":
            try:
                p = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                     "[Console]::OutputEncoding=[Text.Encoding]::UTF8; (Get-CimInstance Win32_BaseBoard).SerialNumber"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, creationflags=NOWIN,
                )
                board_serial = (p.stdout or "").strip().splitlines()[0].strip()[:128] if p.stdout.strip() else ""
            except Exception:
                pass

        return {"mac_addr": mac_addr, "cpu_info": cpu_info, "ram_gb": ram_gb, "board_serial": board_serial}

    def _enqueue_job(self, kind: str, rules: list[dict] = None):
        # 단순 검색은 이미 작업 중이거나 대기 중이면 생략 (작업 끝에 어차피 검색 결과를 보고함)
        if kind != "scan" or (not self.busy.is_set() and self.job_queue.empty()):
            self.job_queue.put({"kind": kind, "rules": rules or []})

    # ------------------------------------------------------------------
    # Windows 업데이트 (v3.0 P1): WUA COM 직접 호출 + 설치 작업 대기열 + 유지보수 시간대
    # ------------------------------------------------------------------
    def _wu_scan(self) -> dict:
        """COM 으로 검색하고, COM 을 쓸 수 없거나 실패하면 이전 PowerShell 방식으로 검색"""
        if wua_com.available():
            try:
                with wua_com.com_thread():
                    return wua_com.scan()
            except Exception as e:  # noqa: BLE001
                log.warning("WUA COM 검색 실패 → PowerShell 방식으로 재시도: %s", e)
        return scan_updates()

    def _wu_enforce(self, rules: list[dict], urules: list[dict], install_all: bool) -> list[str]:
        """차단·허용 적용 + ('install' 규칙 또는 일괄 설치 명령이면) 설치. 업데이트별 실패는 메시지로 남긴다"""
        if not wua_com.available():
            return enforce_updates(rules, install_all=install_all)  # UpdateID 규칙은 COM 에서만 지원
        with wua_com.com_thread():
            msgs = wua_com.apply_rules(rules, urules)
            if install_all or any(r.get("action") == "install" for r in rules + urules):
                res = wua_com.install(rules=rules, urules=urules, install_all=install_all, rule_installs=True)
                msgs.append(res["summary"])
                for r in res["results"]:
                    if r["phase"] in ("download", "install") and r["rc"] not in wua_com.OK_CODES:
                        msgs.append(f"실패: {r['kb'] or r['title'][:40]} ({r['phase']}, 결과 {r['rc']}, {r['hr'] or '-'})")
        return msgs

    def _run_wu_job(self, job_id: int, rules: list[dict], urules: list[dict]) -> list[str]:
        """서버가 만든 설치 작업 1건 실행 → 진행률·업데이트별 결과를 작업 대기열에 기록 (다음 체크인 때 보고)"""
        job = self.wu_store.get(job_id)
        if not job or job["state"] not in wu_jobs.WAITING:
            return []
        tid = self.tasks.start("update", "Windows 업데이트 설치", ref=f"wu{job_id}")
        self.wu_store.update(job_id, state="downloading", progress=0, detail="설치 준비",
                             attempts=int(job.get("attempts", 0)) + 1)
        self.wake_event.set()
        last_push = [0.0]

        def on_progress(pct: int, text: str):
            installing = pct >= 60
            self.tasks.update(tid, status="설치 중" if installing else "다운로드 중", progress=pct, detail=text)
            self.wu_store.update(job_id, state="installing" if installing else "downloading",
                                 progress=pct, detail=text)
            if time.time() - last_push[0] >= WU_PROGRESS_PUSH_SEC:
                last_push[0] = time.time()
                self.wake_event.set()  # 진행률을 다음 체크인 주기(20초)까지 기다리지 않고 보고

        try:
            if not wua_com.available():
                raise RuntimeError("이 PC에서 Windows 업데이트 COM 을 사용할 수 없습니다 (pywin32 설치 상태 확인 필요)")
            with wua_com.com_thread():
                res = wua_com.install(rules=rules, urules=urules, install_all=bool(job.get("all")),
                                      uids=job.get("uids") or [], on_progress=on_progress,
                                      should_cancel=lambda: job_id in self.wu_store.cancel_requested)
            tried = [r for r in res["results"] if r["phase"] in ("download", "install")]
            fails = [r for r in tried if r["rc"] not in wua_com.OK_CODES]
            if res["reboot"]:
                state = "reboot"
            elif fails:
                state = "partial" if len(fails) < len(tried) else "failed"
            else:
                state = "done"
            self.wu_store.update(job_id, state=state, progress=100, detail=res["summary"], results=res["results"],
                                 reboot=res["reboot"], reboot_mark=time.time() if res["reboot"] else None)
            self.tasks.finish(tid, not fails, res["summary"] + (" — 재부팅하면 설치가 마무리됩니다." if res["reboot"] else ""))
            log.info("업데이트 설치 작업 #%s → %s (%s)", job_id, state, res["summary"])
            return []
        except wua_com.Cancelled as e:
            self.wu_store.update(job_id, state="cancelled", detail=str(e))
            self.tasks.finish(tid, False, str(e))
            return []
        except Exception as e:  # noqa: BLE001
            self.wu_store.update(job_id, state="failed", detail=f"에이전트 오류: {e}"[:250])
            self.tasks.finish(tid, False, str(e)[:200])
            log.exception("업데이트 설치 작업 #%s 오류", job_id)
            return []
        finally:
            self.wu_store.cancel_requested.discard(job_id)
            self.wake_event.set()

    def _reg_guard_loop(self):
        """레지스트리 정책 차이 점검: 바뀐 값은 되돌리고 기록, 새로 로그인한 사용자에게 HKCU 정책 적용 (v3.0 P2)"""
        if reg_engine.winreg is None:
            return
        while not self.stop_event.wait(REG_GUARD_INTERVAL):
            try:
                changes, tamper = self.reg.enforce()
            except Exception:  # noqa: BLE001
                log.exception("레지스트리 정책 점검 오류")
                continue
            if changes:
                self._record_reg_changes(changes)
                drift = [c for c in changes if c["source"] == "drift"]
                if drift:
                    log.info("레지스트리 정책 값 %d건이 바뀌어 다시 적용", len(drift))
            for msg in tamper:
                with self.lock:
                    self.cmd_results.append({"type": "reg_tamper", "ok": False, "out": msg[:250]})
            if changes or tamper or self.reg.compliance_report():
                self.wake_event.set()

    def _wu_tick(self):
        """체크인 주기마다: 시간대 안이면 대기 작업 실행, 재부팅 대기 작업은 설정에 따라 재부팅 예약"""
        window_open = wu_jobs.in_window(self.mwin)
        if not self.busy.is_set() and self.job_queue.empty() and not self.wu_store.has_active():
            nxt = wu_jobs.next_start(self.mwin)
            job = self.wu_store.next_runnable(
                window_open, "유지보수 시간대 대기" + (f" (다음 시작 {nxt:%m/%d %H:%M})" if nxt else ""))
            if job:
                self.job_queue.put({"kind": "wu_job", "job_id": job["id"], "rules": []})
        w = wu_jobs.normalize_window(self.mwin)
        if sys.platform != "win32" or not (w["auto_reboot"] and w["enabled"] and window_open):
            return
        waiting = [j for j in self.wu_store.reboot_jobs() if j["id"] not in self.reboot_scheduled]
        if not waiting or not is_reboot_pending():
            return
        user = active_user_session()
        delay = max(60, w["grace_min"] * 60) if user else 60
        try:
            subprocess.run(["shutdown", "/r", "/t", str(delay), "/c",
                            f"AURORA: Windows 업데이트를 마무리하려고 {delay // 60}분 뒤 다시 시작합니다. 작업을 저장하세요."],
                           creationflags=NOWIN, check=True)
        except Exception as e:  # noqa: BLE001
            log.warning("업데이트 후 재부팅 예약 실패: %s", e)
            return
        at = time.strftime("%H:%M", time.localtime(time.time() + delay))
        for j in waiting:
            self.reboot_scheduled.add(j["id"])
            self.wu_store.update(j["id"], detail=f"{j.get('detail', '')} · {at} 재부팅 예약")
        tid = self.tasks.start("update", "업데이트 마무리를 위한 재부팅 예약")
        self.tasks.finish(tid, True, f"{at}에 PC가 다시 시작됩니다. 작업 중인 파일을 저장하세요.")
        self.wake_event.set()

    # ------------------------------------------------------------------
    # 실시간 푸시(SSE) 연동
    # ------------------------------------------------------------------
    def sync_once(self):
        """SSE 푸시 수신 시 호출: 메인 루프의 대기를 깨워 즉시 체크인하도록 요청.

        체크인 자체는 항상 메인 루프 스레드에서만 수행되므로 applied_hash 등
        상태값을 두 스레드가 동시에 건드리는 경쟁 조건이 생기지 않는다.
        """
        self.wake_event.set()

    # ------------------------------------------------------------------
    # 장치 보안 (저장장치 정책 · 연결 기록 · 파일 반출 기록)
    # ------------------------------------------------------------------
    def _queue_endpoint_events(self, events: list[dict]):
        if not events:
            return
        # 차단/읽기 전용 정책 중에 새로 연결된 저장장치는 바로 처리하고, 처리 결과도 기록으로 남긴다
        mode = self.storage_mode
        arrived = [e["details"] for e in events
                   if e.get("category") == "removable_storage" and e.get("event") == "connected"]
        if arrived and self.usb.active and mode:
            self._usb_on_arrival(arrived, mode, events)
        elif arrived and mode in ("block", "readonly"):
            r = endpoint_telemetry.apply_storage_policy(mode, devices=arrived)
            verb = "blocked" if mode == "block" else "readonly"
            now = time.time()
            for d in arrived:
                events.append({"uid": uuid.uuid4().hex, "category": "removable_storage", "event": verb,
                               "details": dict(d, result=("ok" if r["ok"] else r["message"][:200])), "ts": now})
            names = ", ".join((d.get("model") or "저장장치") for d in arrived)[:120]
            tid = self.tasks.start("security", f"저장장치 {'차단' if mode == 'block' else '읽기 전용'}: {names}")
            self.tasks.finish(tid, False if mode == "block" else True,
                              "회사 보안 정책에 따라 사용할 수 없습니다." if mode == "block"
                              else "회사 보안 정책에 따라 파일을 읽기만 할 수 있습니다 (복사·저장 불가).")
            if not r["ok"]:
                with self.lock:
                    self.cmd_results.append({"type": "usb_storage_policy", "ok": False, "mode": mode,
                                             "out": r["message"][:250]})
        self._push_endpoint_events(events)
        self.sync_once()

    def _usb_on_arrival(self, arrived: list[dict], mode: str, events: list[dict]):
        """새로 연결된 장치를 장치별로 판정해 처리 (승인 목록 장치는 차단 정책이어도 허용·읽기 전용)"""
        now = time.time()
        decide = self._usb_kw()["decide"]
        verdicts = [(d, *decide(d)) for d in arrived]
        restrict = [d for d, v, _ in verdicts if v != "allowed"]
        r = {"ok": True, "message": ""}
        if restrict:
            r = endpoint_telemetry.apply_storage_policy(mode, devices=restrict, **self._usb_kw())
        for d, v, why in verdicts:
            if v == "allowed" and not why.startswith("allowlist"):
                continue
            ev = {"blocked": "blocked", "readonly": "readonly"}.get(v, "allowlisted")
            if v != "allowed" and why.startswith("allowlist"):
                ev = "allowlisted"
            events.append({"uid": uuid.uuid4().hex, "category": "removable_storage", "event": ev,
                           "details": dict(d, result=("ok" if r["ok"] else r["message"][:200]), why=why, decision=v),
                           "ts": now})
        blocked = [d for d, v, _ in verdicts if v == "blocked"]
        ro = [d for d, v, _ in verdicts if v == "readonly"]
        for group, ok, title, msg in ((blocked, False, "차단", "회사 보안 정책에 따라 사용할 수 없습니다. 꼭 필요하면 "
                                       "에이전트 앱에서 [USB 사용 요청]을 보내세요."),
                                      (ro, True, "읽기 전용", "회사 보안 정책에 따라 파일을 읽기만 할 수 있습니다 (복사·저장 불가).")):
            if group:
                names = ", ".join((d.get("model") or "저장장치") for d in group)[:120]
                tid = self.tasks.start("security", f"저장장치 {title}: {names}")
                self.tasks.finish(tid, ok, msg)
        if not r["ok"]:
            with self.lock:
                self.cmd_results.append({"type": "usb_storage_policy", "ok": False, "mode": mode,
                                         "out": r["message"][:250]})

    def _load_endpoint_queue(self) -> list[dict]:
        try:
            with open(ENDPOINT_QUEUE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            rows = [x for x in data if isinstance(x, dict) and x.get("uid")] if isinstance(data, list) else []
            if rows:
                log.info("미전송 장치·파일 기록 %d건을 이어서 전송합니다", len(rows))
            return rows[-ENDPOINT_QUEUE_MAX:]
        except (OSError, ValueError):
            return []

    def _save_endpoint_queue_locked(self):
        try:
            tmp = ENDPOINT_QUEUE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.pending_endpoint_events, f, ensure_ascii=False)
            os.replace(tmp, ENDPOINT_QUEUE_FILE)
        except OSError as e:
            log.warning("장치 기록 대기열 저장 실패: %s", e)

    def _push_endpoint_events(self, events: list[dict]):
        """기록을 디스크 대기열에 먼저 저장한다 (서버가 받았다고 확인한 뒤에만 지움)"""
        if not events:
            return
        with self.lock:
            self.pending_endpoint_events.extend(events)
            over = len(self.pending_endpoint_events) - ENDPOINT_QUEUE_MAX
            if over > 0:
                self.pending_endpoint_events = self.pending_endpoint_events[over:]
                self.queue_overflow += over
            self._save_endpoint_queue_locked()

    def _file_audit_loop(self):
        """이동식 저장장치 파일 반출(쓰기·삭제) 기록 수집"""
        ok, msg = dlp_audit.ensure_audit_policy()
        if msg:
            with self.lock:
                self.cmd_results.append({"type": "dlp_audit", "ok": ok, "out": msg[:250]})
        self._apply_security_log_size(pkg_engine.load_control_state().get("security_log_mb",
                                                                          dlp_audit.SECURITY_LOG_DEFAULT_MB))
        while not self.stop_event.is_set():
            if self.stop_event.wait(FILE_AUDIT_INTERVAL):
                break
            batch = dlp_audit.collect_file_batch(endpoint_telemetry.current_storage_snapshot())
            # 기록을 디스크 대기열에 저장한 다음에 읽은 위치(bookmark)를 넘긴다 → 중간에 꺼져도 유실 없음
            self._push_endpoint_events(batch["events"])
            if batch.get("bookmark") is not None:
                dlp_audit.commit_bookmark(batch["bookmark"])
            for w in batch.get("warnings", []):
                with self.lock:
                    self.cmd_results.append({"type": "dlp_audit", "ok": False, "out": w[:250]})
            if batch["events"] or batch.get("warnings"):
                self.sync_once()

    def _usb_sig(self, mode: str) -> str:
        return f"{mode}|{self.usb.signature()}" if self.usb.active else mode

    def _usb_kw(self) -> dict:
        """v2 USB 묶음을 받은 PC: 장치별 판정(승인 목록·임시 허용)과 승인 목록 여부를 함께 넘긴다"""
        if not self.usb.active:
            return {}
        off = float(pkg_engine.load_control_state().get("clock_offset") or 0)  # 서버 시계 기준 (만료 판단)
        return {"decide": lambda d: self.usb.decide(d, time.time() + off), "has_allow": self.usb.has_allowlist()}

    def _apply_storage_mode(self, mode: str, force: bool = False):
        """정책 적용. 실패하면 10분 뒤 다시 시도하고, 같은 실패는 한 번만 보고한다"""
        sig = self._usb_sig(mode)
        if sys.platform != "win32":
            self.storage_mode, self.storage_sig = mode, sig
            return
        f = self.storage_fail
        if not force and f["mode"] == sig and time.time() - f["ts"] < POLICY_RETRY_SEC:
            return
        r = endpoint_telemetry.apply_storage_policy(mode, **self._usb_kw())
        self.usb_decisions = r.get("decisions") or []
        self.storage_mode = mode if r["ok"] else None
        self.storage_sig = sig if r["ok"] else None
        if r["ok"] or (sig, r["message"]) != (f["mode"], f["msg"]):
            with self.lock:
                self.cmd_results.append({"type": "usb_storage_policy", "ok": r["ok"], "mode": mode,
                                         "out": r["message"][:250]})
            self.wake_event.set()
        self.storage_fail = {"mode": None, "ts": 0.0, "msg": ""} if r["ok"] else \
            {"mode": sig, "ts": time.time(), "msg": r["message"]}
        self._write_status(storage_mode=mode, storage_ok=r["ok"])

    # ------------------------------------------------------------------
    # USB 저장매체 (v3.0 P3): 판정기 · 임시 허용 만료 · 변조 감지 · 사용 요청 · 오프라인 코드
    # ------------------------------------------------------------------
    def _server_now(self) -> float:
        return time.time() + float(pkg_engine.load_control_state().get("clock_offset") or 0)

    def _write_usb_status(self):
        if not self.usb.active:
            return
        st = self.usb.app_status(self._server_now())
        with self.lock:
            st["pending_local"] = [{k: r[k] for k in ("rid", "mode", "minutes", "ts")} for r in self.pending_usb_requests]
        self._write_status(usb=st)

    def _usb_tick(self):
        """임시 허용 만료를 PC에서 집행 (USB-3: 서버 연결과 무관하게 정시에 원래 정책으로)"""
        if not self.usb.active:
            return
        ended = self.usb.expire(self._server_now())
        if not ended:
            return
        mode = self.usb.effective_mode(self._server_now())
        log.info("저장장치 임시 허용 %d건 종료 → '%s' 정책으로 복귀 (서버 연결 여부와 무관)", len(ended), mode)
        self._apply_storage_mode(mode, force=True)
        tid = self.tasks.start("security", "저장장치 임시 허용 종료")
        self.tasks.finish(tid, True, "허용 기간이 끝나 회사 보안 정책으로 돌아갔습니다.")
        self._write_usb_status()
        self.wake_event.set()

    def _usb_alert(self, kind: str, items: list[dict], repeat: float):
        """변조·외부 차단 의심 기록 (같은 장치·같은 항목은 repeat 초에 한 번만)"""
        now = time.time()
        events = []
        for it in items:
            key = f"{kind}|{it.get('what')}|{it.get('device_id') or it.get('key', '')}|{it.get('name', '')}"
            if now - self.usb_alerted.get(key, 0) < repeat:
                continue
            self.usb_alerted[key] = now
            events.append({"uid": uuid.uuid4().hex, "category": "removable_storage", "event": kind,
                           "details": {k: v for k, v in it.items() if v not in (None, "")}, "ts": now})
        if events:
            self._push_endpoint_events(events)
            self.wake_event.set()
        return events

    def _usb_guard_loop(self):
        """정책 키 변조는 변경 알림으로 즉시, 연결된 디스크 상태는 1분마다 점검 (U5)"""
        if sys.platform != "win32":
            return
        last_dev = 0.0
        while not self.stop_event.is_set():
            changed = endpoint_telemetry.wait_policy_change(USB_REG_WAIT, self.stop_event)
            if self.stop_event.is_set():
                break
            try:
                self._usb_tick()
                mode = self.storage_mode
                if not self.usb.active or mode is None:
                    continue
                has_allow = self.usb.has_allowlist()
                tamper = endpoint_telemetry.audit_policy_values(mode, has_allow)
                external, unprocessed = [], False
                st0 = endpoint_telemetry._load_state()
                # 연결된 이동식 장치도, 비활성화·읽기 전용으로 만든 장치도 없으면 장치 조회(PowerShell)를 건너뛴다
                need_dev = bool(endpoint_telemetry.current_storage_snapshot() or st0["disabled_ids"] or st0["readonly_ids"])
                if need_dev and time.time() - last_dev >= USB_DEVICE_AUDIT:
                    last_dev = time.time()
                    present = endpoint_telemetry.storage_devices()
                    decide = self._usb_kw()["decide"]
                    t2, external = endpoint_telemetry.audit_devices(present, decide)
                    tamper += t2
                    st = endpoint_telemetry._load_state()
                    for d in present:
                        if d.get("kind") not in endpoint_telemetry.DISK_KINDS:
                            continue
                        v = decide(d)[0]
                        if (v == "blocked" and d["device_id"] not in st["disabled_ids"] and d.get("cm_error", 0) == 0) \
                                or (v == "readonly" and not d.get("read_only") and d.get("disk_number", -1) >= 0
                                    and d["device_id"] not in st["readonly_ids"]):
                            unprocessed = True
                if tamper or unprocessed:
                    if tamper:
                        log.warning("저장장치 정책 변조 감지 %d건 → 즉시 다시 적용%s", len(tamper),
                                    " (정책 키 알림)" if changed else "")
                    self._apply_storage_mode(mode, force=True)
                    sent = self._usb_alert("tamper", tamper, USB_ALERT_REPEAT)
                    if sent:
                        tid = self.tasks.start("security", "저장장치 정책 변조 감지")
                        self.tasks.finish(tid, False, "바뀐 보안 설정을 회사 정책으로 되돌렸습니다.")
                if external:
                    self._usb_alert("external", external, 6 * 3600)
            except Exception:  # noqa: BLE001
                log.exception("저장장치 정책 점검 오류")
                self.stop_event.wait(USB_REG_WAIT)

    def _load_usb_requests(self) -> list[dict]:
        try:
            with open(USB_REQ_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return [r for r in data if isinstance(r, dict) and r.get("rid")][-10:] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save_usb_requests_locked(self):
        try:
            tmp = USB_REQ_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.pending_usb_requests, f, ensure_ascii=False)
            os.replace(tmp, USB_REQ_FILE)
        except OSError:
            pass

    def _pipe_handler(self, msg: dict, user: str) -> dict:
        """에이전트 앱 요청 처리 (user: 파이프 가장으로 확인한 Windows 계정)"""
        op = msg.get("op")
        if op == "status":
            return {"ok": True, "usb": self.usb.app_status(self._server_now()) if self.usb.active else None}
        if not self.usb.active:
            return {"ok": False, "message": "관제 서버가 아직 이 기능을 지원하지 않습니다 (서버 v3.4 이상 필요)."}
        if op == "usb_request":
            mode = msg.get("mode")
            try:
                minutes = int(msg.get("minutes") or 0)
            except (TypeError, ValueError):
                minutes = 0
            reason = " ".join(str(msg.get("reason") or "").split())[:200]
            reason = "".join(ch for ch in reason if ord(ch) >= 32)
            if mode not in ("allow", "readonly") or minutes not in USB_REQUEST_MINUTES:
                return {"ok": False, "message": "사용 방식과 기간을 다시 선택하세요."}
            if len(reason) < 2:
                return {"ok": False, "message": "사용 사유를 입력하세요."}
            server_pending = [r for r in self.usb.s.get("requests", []) if r.get("state") == "requested"]
            with self.lock:
                if len(self.pending_usb_requests) + len(server_pending) >= USB_PENDING_MAX:
                    return {"ok": False, "message": f"처리를 기다리는 요청이 {USB_PENDING_MAX}건 있습니다. 결과를 기다려 주세요."}
                rid = uuid.uuid4().hex
                self.pending_usb_requests.append({"rid": rid, "mode": mode, "minutes": minutes, "reason": reason,
                                                  "user": str(user or "")[:64], "ts": time.time()})
                self._save_usb_requests_locked()
            self._write_usb_status()
            self.wake_event.set()
            log.info("USB 사용 요청 접수 (%s, %d분) → 서버 전달", mode, minutes)
            return {"ok": True, "rid": rid, "message": "요청을 보냈습니다. 관리자가 승인하면 바로 사용할 수 있습니다."}
        if op == "offline_code":
            mid = (self.ident or {}).get("machine_id") or ""
            if not mid:
                return {"ok": False, "message": "PC 등록 정보를 확인할 수 없습니다."}
            ok, message, grant = self.usb.redeem(str(msg.get("code") or ""), mid, self._server_now())
            if not ok:
                log.warning("오프라인 코드 확인 실패: %s", message)
                return {"ok": False, "message": message}
            log.info("오프라인 코드로 저장장치 임시 허용 시작 (%s, %s분)", grant["mode"], grant["minutes"])
            self._apply_storage_mode(self.usb.effective_mode(self._server_now()), force=True)
            tid = self.tasks.start("security", "오프라인 코드로 저장장치 임시 허용")
            self.tasks.finish(tid, True, message)
            self._write_usb_status()
            self.wake_event.set()
            return {"ok": True, "message": message, "until": grant["until"]}
        return {"ok": False, "message": "지원하지 않는 요청입니다."}

    # ------------------------------------------------------------------
    # 드라이버 관리 (v3.0 P4): 인벤토리 · 문제 장치 · 롤백 · 버전 고정
    # ------------------------------------------------------------------
    def _load_drv_state(self) -> dict:
        try:
            with open(DRV_STATE_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_drv_state(self):
        try:
            tmp = DRV_STATE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.drv_state, f)
            os.replace(tmp, DRV_STATE_FILE)
        except OSError:
            pass

    def _drv_scan(self, reason: str) -> dict:
        inv = wmi_inv.collect()
        self.drv_inv = inv
        self.drv_state["last_scan"] = time.time()
        self._save_drv_state()
        probs = sum(1 for d in inv["devices"] if d["problem"] and d["problem"] != wmi_inv.DISABLED_CODE)
        if inv["hash"] != self.drv_state.get("sent_hash"):
            with self.lock:
                self.drv_pending = inv
            self.wake_event.set()
            log.info("드라이버 인벤토리 수집 (%s): 장치 %d · 저장소 %d · 문제 %d → 변경분 보고",
                     reason, len(inv["devices"]), len(inv["store"]), probs)
        else:
            log.info("드라이버 인벤토리 수집 (%s): 변경 없음 (보고 생략)", reason)
        return inv

    def _drv_loop(self):
        if sys.platform != "win32":
            return
        first = True
        while not self.stop_event.is_set():
            due = float(self.drv_state.get("last_scan") or 0) + DRV_SCAN_INTERVAL - time.time()
            wait = max(DRV_FIRST_DELAY if first else 5, due) if self.drv_state.get("last_scan") or not first \
                else DRV_FIRST_DELAY
            first = False
            fired = self.drv_event.wait(max(1.0, wait))
            if self.stop_event.is_set():
                break
            self.drv_event.clear()
            try:
                self._drv_scan("요청" if fired else "정기")
            except Exception:  # noqa: BLE001
                log.exception("드라이버 인벤토리 수집 오류")

    def _drv_rollback(self, payload: dict):
        title = f"드라이버 롤백: {str(payload.get('name') or payload.get('device_id') or '')[:60]}"
        tid = self.tasks.start("driver", title)
        try:
            inv = wmi_inv.collect()  # 서버가 본 상태와 지금 상태가 같은지 다시 확인한 뒤 실행
            ok, msg = wmi_inv.rollback(payload, inv)
        except Exception as e:  # noqa: BLE001
            ok, msg = False, f"롤백 오류: {e}"[:250]
        self.tasks.finish(tid, ok, msg)
        log.info("드라이버 롤백 %s: %s", "완료" if ok else "실패", msg)
        with self.lock:
            self.cmd_results.append({"type": "drv_rollback", "ok": ok, "ref": payload.get("ref"), "out": msg[:250]})
        self.drv_event.set()  # 결과를 인벤토리로 다시 확인
        self.wake_event.set()

    # ------------------------------------------------------------------
    # 하드웨어 자산 (v3.0 P5): 디스크 건강 · 보안 상태 · Win11 준비도 · 부품 정보
    # ------------------------------------------------------------------
    @staticmethod
    def _load_json_state(path: str) -> dict:
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_hw_state(self):
        try:
            tmp = HW_STATE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.hw_state, f)
            os.replace(tmp, HW_STATE_FILE)
        except OSError:
            pass

    def _hw_scan(self, reason: str) -> dict | None:
        t0 = time.time()
        inv = hw_inv.collect()
        if inv is None:
            return None
        self.hw_state["last_scan"] = time.time()
        self._save_hw_state()
        warn = [d for d in inv["disks"] if d["status"] in ("warning", "unhealthy")]
        if inv["hash"] != self.hw_state.get("sent_hash"):
            with self.lock:
                self.hw_pending = inv
            self.wake_event.set()
            log.info("하드웨어 자산 수집 (%s, %.1f초): 디스크 %d · 경고 %d · Win11 %s → 변경분 보고", reason,
                     time.time() - t0, len(inv["disks"]), len(warn), inv["win11"]["state"])
        else:
            log.info("하드웨어 자산 수집 (%s, %.1f초): 변경 없음 (보고 생략)", reason, time.time() - t0)
        return inv

    def _hw_loop(self):
        if sys.platform != "win32":
            return
        first = True
        while not self.stop_event.is_set():
            last = float(self.hw_state.get("last_scan") or 0)
            wait = max(HW_FIRST_DELAY if first else 5, last + HW_SCAN_INTERVAL - time.time()) if last else HW_FIRST_DELAY
            first = False
            fired = self.hw_event.wait(max(1.0, wait))
            if self.stop_event.is_set():
                break
            self.hw_event.clear()
            try:
                self._hw_scan("요청" if fired else "정기")
            except Exception:  # noqa: BLE001
                log.exception("하드웨어 자산 수집 오류")

    def _apply_security_log_size(self, mb):
        """콘솔 설정의 보안 로그 최대 크기 적용 (작을 때만 늘림). 같은 실패는 한 번만 보고"""
        try:
            mb = int(mb)
        except (TypeError, ValueError):
            return
        ok, msg = dlp_audit.ensure_security_log_size(mb)
        self._seclog_applied = mb
        if ok is None or (ok is False and msg == getattr(self, "_seclog_msg", "")):
            return
        self._seclog_msg = msg
        with self.lock:
            self.cmd_results.append({"type": "security_log", "ok": bool(ok), "out": msg[:250]})
        self.wake_event.set()

    def _conn_status(self, ok: bool, err: str):
        cur = (ok, err[:200], self.server_url.split(":", 1)[0])
        if getattr(self, "_last_conn", None) != cur:
            self._last_conn = cur
            self._write_status(server_ok=ok, server_error=cur[1], scheme=cur[2])

    def _remember_storage(self, mode: str, temp_until, temp_prev: str):
        """서명 확인된 저장장치 정책을 보관 → 서버와 연결되지 않아도(재부팅 포함) 같은 정책을 유지"""
        if mode not in ("allow", "readonly", "block"):
            return
        st = pkg_engine.load_control_state().get("usb") or {}
        new = {"mode": mode, "temp_until": temp_until, "temp_prev": temp_prev if temp_until else ""}
        if st != new:
            pkg_engine.save_control_state(usb=new)

    def _check_storage_expiry(self):
        if self.usb.active:
            self._usb_tick()
            return
        st = pkg_engine.load_control_state()
        usb = st.get("usb") or {}
        until = usb.get("temp_until")
        if not until or usb.get("mode") != "allow":
            return
        server_now = time.time() + float(st.get("clock_offset") or 0)  # 서버 시계 기준으로 비교
        if server_now < float(until):
            return
        prev = usb.get("temp_prev") if usb.get("temp_prev") in ("readonly", "block") else "block"
        log.info("저장장치 임시 허용 기간 종료 → '%s' 정책으로 복귀 (서버 연결 여부와 무관)", prev)
        pkg_engine.save_control_state(usb={"mode": prev, "temp_until": None, "temp_prev": ""})
        self._apply_storage_mode(prev)
        tid = self.tasks.start("security", "저장장치 임시 허용 종료")
        self.tasks.finish(tid, True, "허용 기간이 끝나 회사 보안 정책으로 돌아갔습니다.")

    def _restore_storage_on_start(self):
        """서비스 시작 시 마지막으로 받은 정책을 먼저 적용 (서버가 꺼져 있어도 통제 유지)"""
        if self.usb.active:
            self.usb.expire(time.time())
            mode = self.usb.effective_mode(time.time())
            if mode in ("readonly", "block") or self.usb.has_allowlist():
                log.info("마지막 저장장치 정책 '%s' 을(를) 시작 시 다시 적용 (승인 목록 %d건)", mode,
                         len(self.usb.s.get("allow", [])))
                self._apply_storage_mode(mode)
            self._write_usb_status()
            return
        usb = pkg_engine.load_control_state().get("usb") or {}
        if usb.get("mode") in ("readonly", "block"):
            log.info("마지막 저장장치 정책 '%s' 을(를) 시작 시 다시 적용", usb["mode"])
            self._apply_storage_mode(usb["mode"])
        self._check_storage_expiry()

    def _write_status(self, **kv):
        """에이전트 앱이 읽는 상태 파일 (저장장치 정책 등)"""
        try:
            os.makedirs(PUBLIC_DIR, exist_ok=True)
            try:
                with open(STATUS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError):
                data = {}
            data.update(kv, updated=time.time())
            tmp = STATUS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, STATUS_FILE)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # 명령 수신 확인 (재전달 시 중복 실행 방지)
    # ------------------------------------------------------------------
    def _load_seen_cmds(self) -> list[str]:
        try:
            with open(CMD_SEEN_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return [str(x) for x in data][-500:] if isinstance(data, list) else []
        except (OSError, ValueError, TypeError):
            return []

    def _mark_cmd_seen(self, cid: str) -> bool:
        """처음 받은 명령이면 True. 이미 받은 명령이면 False (실행하지 않고 수신 확인만 다시 보냄)"""
        self.pending_acks.append(cid)
        if cid in self.seen_cmds:
            return False
        self.seen_cmds = (self.seen_cmds + [cid])[-500:]
        try:
            tmp = CMD_SEEN_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.seen_cmds, f)
            os.replace(tmp, CMD_SEEN_FILE)
        except OSError:
            pass
        return True

    def _wait(self, timeout: float):
        """timeout 동안 대기하되 서비스 중지 또는 즉시 동기화 요청 시 바로 깨어남"""
        deadline = time.time() + timeout
        while not self.stop_event.is_set():
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            if self.wake_event.wait(min(1.0, remaining)):
                break
        self.wake_event.clear()

    # ------------------------------------------------------------------
    # 프로그램 배포 (서명 검증 → 다운로드 → 해시 확인 → 무인 설치/삭제)
    # ------------------------------------------------------------------
    def _report_progress(self, did: int, status: str, progress: int = 0, message: str = "", exit_code=None,
                         output: str = ""):
        item = {"deployment_id": did, "status": status, "progress": progress, "message": message[:500],
                "exit_code": exit_code}
        if output:
            item["output"] = output[-4096:]  # 스크립트 출력 끝 4KB (v3.0 P6)
        if not self._post_progress(item) and status in ("success", "failed"):
            with self.lock:
                self.pending_progress.append(item)  # 최종 결과는 반드시 전달되도록 보관 후 재전송

    def _post_progress(self, item: dict) -> bool:
        ident = self.ident
        if not ident:
            return False
        try:
            req = urllib.request.Request(
                f"{self.server_url}/api/agent/progress",
                data=json.dumps(item, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Machine-ID": ident["machine_id"],
                         "X-Agent-Token": ident["agent_token"]},
            )
            with transport.urlopen(req, timeout=10) as resp:
                resp.read()
            return True
        except Exception:
            return False

    def _flush_progress(self):
        with self.lock:
            items, self.pending_progress = self.pending_progress, []
        for it in items:
            if not self._post_progress(it):
                with self.lock:
                    self.pending_progress.append(it)

    def _pkg_worker(self):
        while not self.stop_event.is_set():
            try:
                body = self.pkg_queue.get(timeout=1)
            except queue.Empty:
                continue
            self._run_pkg_job(body)

    def _run_pkg_job(self, body: dict):
        did = body["deployment_id"]
        action = body["action"]
        verb = "설치" if action == "install" else "삭제"
        title = f"{body['name']} {body.get('version', '')} {verb}".replace("  ", " ")
        tid = self.tasks.start("package", title, ref=did)
        log.info("프로그램 %s 시작: %s (배포 #%s)", verb, title, did)
        try:
            if action == "install" and body.get("kind") not in ("driver",):
                skip = pkg_engine.already_installed(body)  # v3.0 P6 감지 규칙: 같은 버전 이상이면 건너뜀
                if skip:
                    self._report_progress(did, "success", 100, skip, 0)
                    self.tasks.finish(tid, True, skip)
                    log.info("프로그램 설치 건너뜀: %s — %s", title, skip)
                    return
            if action == "install":
                self.tasks.update(tid, status="다운로드 중", progress=0)
                self._report_progress(did, "downloading", 0, "다운로드 시작")

                def on_dl(pct, text):
                    self.tasks.update(tid, progress=pct, detail=text)
                    if pct % 10 == 0 or pct == 100:
                        self._post_progress({"deployment_id": did, "status": "downloading", "progress": pct,
                                             "message": text, "exit_code": None})

                path = pkg_engine.download(self.server_url, self.ident, body, on_dl)
                self.tasks.update(tid, status="설치 중", progress=None, detail="무인 설치 실행 중")
                self._report_progress(did, "installing", 100, "무인 설치 실행 중")
                code, note = pkg_engine.install(path, body)
            else:
                self.tasks.update(tid, status="삭제 중", detail="무인 삭제 실행 중")
                self._report_progress(did, "uninstalling", 0, "무인 삭제 실행 중")
                code, note = pkg_engine.uninstall(body)

            if body.get("kind") == "driver":
                # 드라이버: 인벤토리를 다시 수집해 이 버전을 쓰는 장치가 있는지 확인 (v3.0 P4)
                inv = self._drv_scan("드라이버 설치 후") if sys.platform == "win32" else {"devices": []}
                n = sum(1 for d in inv["devices"] if d.get("ver") == body.get("version"))
                check = f"이 버전을 쓰는 장치 {n}개 확인" if n else "이 버전을 쓰는 장치를 찾지 못함 (저장소에만 추가되었을 수 있음)"
                msg = " · ".join(x for x in (note, check) if x)
                self._report_progress(did, "success", 100, msg, code)
                self.tasks.finish(tid, True, msg)
                log.info("드라이버 설치 완료: %s (종료 코드 %s) %s", title, code, msg)
                return
            if body.get("kind") == "script":
                out = body.get("_output", "")
                self._report_progress(did, "success", 100, note, code, output=out)
                self.tasks.finish(tid, True, note)
                log.info("스크립트 실행 완료: %s (종료 코드 %s)", title, code)
                return
            det = body.get("detect") or {}
            if action == "install" and det.get("t") in ("msi", "file", "reg"):
                # v3.0 P6: 감지 규칙으로 설치 확인 (표시 이름보다 정확)
                ok, ver = pkg_engine.eval_detect(det["t"], det.get("v", ""))
                if not ok:
                    raise pkg_engine.PackageError(
                        f"설치 프로그램은 끝났지만 감지 규칙({det['t']})으로 설치가 확인되지 않음 — 규칙 또는 설치 옵션 점검 필요",
                        exit_code=code)
                if ver and body.get("version") and pkg_engine.ver_tuple(ver) < pkg_engine.ver_tuple(body["version"]):
                    raise pkg_engine.PackageError(
                        f"설치 후 버전이 {ver} 로 등록 버전 {body['version']} 보다 낮음 (업그레이드되지 않음)", exit_code=code)
                msg = " · ".join(x for x in (note, f"감지 규칙으로 설치 확인 ({ver or '버전 정보 없음'})") if x)
                self._report_progress(did, "success", 100, msg, code)
                self.tasks.finish(tid, True, msg)
                log.info("프로그램 설치 완료: %s (종료 코드 %s) %s", title, code, msg)
                return
            # 설치 여부 확인: '프로그램 추가/제거' 목록에서 다시 찾아본다
            found = pkg_engine.find_installed(body.get("detect_name") or body["name"], include_system_profile=True)
            if action == "install" and found and found.get("scope") == "system_profile":
                raise pkg_engine.PackageError(pkg_engine.SYSTEM_PROFILE_HINT, exit_code=code)
            if action == "install":
                check = f"설치 확인됨 ({found['name']} {found['version']})" if found else \
                    "설치 프로그램은 정상 종료했지만 '프로그램 추가/제거' 목록에서 찾지 못함 (확인용 이름 점검 필요)"
            else:
                check = "삭제 확인됨" if not found else f"삭제 후에도 목록에 남아 있음 ({found['name']})"
                if found and found.get("scope") == "system_profile":
                    check += " — SYSTEM 계정 전용 설치 항목"
            msg = " · ".join(x for x in (note, check) if x)
            self._report_progress(did, "success", 100, msg, code)
            self.tasks.finish(tid, True, msg)
            log.info("프로그램 %s 완료: %s (종료 코드 %s) %s", verb, title, code, msg)
        except pkg_engine.PackageError as e:
            self._report_progress(did, "failed", 0, str(e), e.exit_code, output=getattr(e, "output", ""))
            self.tasks.finish(tid, False, str(e))
            log.warning("프로그램 %s 실패: %s — %s", verb, title, e)
        except Exception as e:
            self._report_progress(did, "failed", 0, f"에이전트 오류: {e}")
            self.tasks.finish(tid, False, str(e)[:200])
            log.exception("프로그램 작업 오류")
        finally:
            self.software_dirty = True
            self.wake_event.set()

    def _accept_pkg_command(self, ctype: str, cpayload: dict):
        """서명을 검증한 명령만 설치 큐에 넣는다. 검증 실패 시 실행하지 않고 실패로 보고"""
        did = cpayload.get("deployment_id")
        try:
            body = pkg_engine.verify_command(cpayload, (self.ident or {}).get("machine_id", ""))
            if f"pkg_{body['action']}" != ctype or body["deployment_id"] != did:
                raise pkg_engine.PackageError("명령 종류와 서명된 내용이 일치하지 않음")
            pkg_engine.check_and_mark_fresh(body)
        except pkg_engine.PackageError as e:
            log.warning("프로그램 배포 명령 거부: %s", e)
            if did:
                self._report_progress(did, "failed", 0, str(e))
            with self.lock:
                self.cmd_results.append({"type": ctype, "ok": False, "out": str(e)[:250]})
            return
        self.pkg_queue.put(body)

    def _restore_unsent(self, report_payload, results_payload):
        """체크인 실패 시 보고 내용/명령 결과를 다음 체크인에서 다시 보내도록 되돌림"""
        with self.lock:
            if report_payload and not self.pending_report:
                self.pending_report = report_payload
            if results_payload:
                self.cmd_results[:0] = results_payload[-50:]

    def _run_command(self, cmd: dict):
        ctype = cmd.get("type")
        cpayload = cmd.get("payload") or {}
        log.info("명령 수신: %s %s", ctype, cpayload.get("kb", "") if isinstance(cpayload, dict) else "")
        kb = cpayload.get("kb", "")

        if ctype == "scan":
            self._enqueue_job("scan")
        elif ctype == "install_all":
            self._enqueue_job("install_all")
        elif ctype == "install_kb" and kb:
            self._enqueue_job("single_kb", [{"kb": kb, "action": "install"}])
        elif ctype == "hide_kb" and kb:
            self._enqueue_job("single_kb", [{"kb": kb, "action": "block"}])
        elif ctype == "unhide_kb" and kb:
            self._enqueue_job("single_kb", [{"kb": kb, "action": "allow"}])
        elif ctype == "wu_install":
            jid = cpayload.get("job_id")
            if isinstance(jid, int) and self.wu_store.add(jid, cpayload.get("uids") or [], bool(cpayload.get("all"))):
                log.info("업데이트 설치 작업 #%s 접수 (%s)", jid,
                         "대기 전체" if cpayload.get("all") else f"{len(cpayload.get('uids') or [])}건 지정")
                self.wake_event.set()
        elif ctype == "wu_cancel":
            jid = cpayload.get("job_id")
            if isinstance(jid, int):
                r = self.wu_store.cancel(jid)
                log.info("업데이트 설치 작업 #%s 취소 요청 → %s", jid, r)
        elif ctype in ("pkg_install", "pkg_uninstall"):
            self._accept_pkg_command(ctype, cpayload)
        elif ctype == "report_history":
            self._enqueue_job("history_full")
        elif ctype == "drv_scan":
            self.drv_event.set()
        elif ctype == "hw_scan":
            self.hw_event.set()
        elif ctype == "drv_rollback":
            threading.Thread(target=self._drv_rollback, args=(cpayload,), daemon=True).start()
        elif ctype == "reg_rollback":
            # 정책이 관리하는 값이면 다음 정책 변경 전까지 재적용하지 않는다 (차이 점검이 롤백을 되돌리지 않도록)
            err, change = self.reg.restore(
                cpayload.get("path", ""),
                cpayload.get("name", ""),
                bool(cpayload.get("restore_exists")),
                cpayload.get("restore_type"),
                cpayload.get("restore_value"),
            )
            if change:
                self._record_reg_changes([change])
            target = f"{cpayload.get('path', '')}\\{cpayload.get('name', '')}"
            with self.lock:
                self.cmd_results.append({
                    "type": "reg_rollback",
                    "ok": not err,
                    "ref": cpayload.get("ref"),
                    "out": err or f"{target} 변경 전 값으로 복원 완료",
                })
        elif ctype == "reg_query":
            r = self.reg.query(str(cpayload.get("hive") or "HKLM").upper(), str(cpayload.get("path") or ""),
                               str(cpayload.get("name") or ""))
            with self.lock:
                self.cmd_results.append({"type": "reg_query", "ok": r["ok"], "qid": cpayload.get("qid"),
                                         "values": r["values"], "out": r["msg"][:250]})
            self.wake_event.set()
        elif ctype in ("reboot", "shutdown"):
            flag, verb, label = (
                ("/r", "Rebooting", "Reboot") if ctype == "reboot" else ("/s", "Shutting down", "Shutdown")
            )
            try:
                subprocess.run(
                    ["shutdown", flag, "/t", "30", "/c", f"AURORA: {verb} in 30 seconds by admin request."],
                    creationflags=NOWIN,
                    check=True,
                )
                result = {"type": ctype, "ok": True, "out": f"{label} scheduled in 30s"}
            except Exception as e:
                result = {"type": ctype, "ok": False, "out": str(e)[:250]}
            with self.lock:
                self.cmd_results.append(result)
        else:
            with self.lock:
                self.cmd_results.append({"type": str(ctype), "ok": False, "out": "Unsupported command"})

    def run(self):
        threading.Thread(target=self._bg_worker, daemon=True).start()
        threading.Thread(target=self._pkg_worker, daemon=True).start()
        threading.Thread(target=self._reg_guard_loop, name="AuroEPP-RegGuard", daemon=True).start()
        threading.Thread(target=self._usb_guard_loop, name="AuroEPP-UsbGuard", daemon=True).start()
        threading.Thread(target=self._drv_loop, name="AuroEPP-DriverInv", daemon=True).start()
        threading.Thread(target=self._hw_loop, name="AuroEPP-HwInv", daemon=True).start()
        user_pipe.serve(self.stop_event, self._pipe_handler)
        endpoint_telemetry.start_event_monitor(self.stop_event, self._queue_endpoint_events)
        if sys.platform == "win32":
            threading.Thread(target=self._file_audit_loop, name="AuroEPP-FileAudit", daemon=True).start()
        self._restore_storage_on_start()
        resumed = self.wu_store.resume_after_start(get_boot_ts())
        if resumed:
            log.info("재부팅 전 업데이트 설치 작업 %s 마무리 → 결과 보고 예정", resumed)
            self._enqueue_job("scan")  # 재부팅 후 실제 설치 상태를 다시 검색해 보고
        hw_specs = self.get_hardware_specs()
        log.info("에이전트 시작 (버전 %s, 서버 %s, 부팅 시각 %s)", AGENT_VER, load_server_url(),
                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(get_boot_ts() or 0)))

        while not self.stop_event.is_set():
            # Step 1: Wait for admin approval in console
            self.approved = False
            ident = wait_for_approval(load_server_url, AGENT_VER, self.stop_event, wait_fn=self._wait)
            self.approved = True
            self.ident = ident
            log.info("승인 확인 → 체크인 시작")
            fail_count = 0

            applied_hash = ""
            policy_fail = {"hash": "", "ts": 0.0, "msg": ""}  # 정책 적용 실패 시 재시도 간격 조절
            seen_rules_hash = None  # 첫 체크인 응답 값으로 초기화만 하고 검색하지 않음
            hotfix = ""

            # Step 2: Check-in loop after approval
            while not self.stop_event.is_set():
                report_payload = None
                results_payload = []

                with self.lock:
                    if self.pending_report:
                        report_payload = self.pending_report
                        self.pending_report = None
                    if self.queue_overflow:
                        self.cmd_results.append({"type": "endpoint_queue", "ok": False,
                                                 "out": f"서버와 오래 연결되지 않아 장치·파일 기록 대기열(최대 {ENDPOINT_QUEUE_MAX}건)을 "
                                                        f"넘은 오래된 기록 {self.queue_overflow}건을 버렸습니다."})
                        self.queue_overflow = 0
                    if self.cmd_results:
                        results_payload = list(self.cmd_results)
                        self.cmd_results.clear()

                    reg_payload = list(self.pending_reg_changes)
                    endpoint_payload = list(self.pending_endpoint_events)[:200]
                    ack_payload = list(dict.fromkeys(self.pending_acks))
                wu_payload = self.wu_store.unsent()

                self._flush_progress()
                software_payload = None
                detect_payload = None
                if self.software_dirty:
                    try:
                        sw = pkg_engine.collect_software()
                        software_payload = pkg_engine.public_software(sw)
                        detect_payload = pkg_engine.eval_control_detects(self.pdet, sw)  # v3.0 P6
                    except Exception as e:
                        log.warning("설치 프로그램 목록 수집 실패: %s", e)

                if report_payload:
                    hotfix = report_payload["hotfix"]

                # 임시 허용 기간이 끝났으면 서버와 연결되지 않아도 이전 정책으로 되돌린다
                self._check_storage_expiry()
                # 서버 주소는 매 체크인마다 agent_config.json(단일 설정 지점)에서 다시 읽는다
                self.server_url = load_server_url()
                os_name, os_build = get_os_info()
                body = {
                    "hostname": socket.gethostname(),
                    "os_name": os_name,
                    "os_build": os_build,
                    "mac_addr": hw_specs["mac_addr"],
                    "cpu_info": hw_specs["cpu_info"],
                    "ram_gb": hw_specs["ram_gb"],
                    "applied_hash": applied_hash,
                    "reboot_required": is_reboot_pending(),
                    "hotfix": hotfix,
                    "agent_ver": AGENT_VER,
                    "results": results_payload,
                    "boot_ts": get_boot_ts(),
                    "service_started_at": self.service_started_at,
                    "first_checkin": self.first_checkin,
                    "board_serial": hw_specs.get("board_serial", ""),
                    "ack_supported": True,
                    "acks": ack_payload,
                    "caps": ["wu_job", "urules", "mwin", "reg2", "usb2", "drv", "hw", "p6"],
                }
                with self.lock:
                    hw_payload = self.hw_pending
                if hw_payload is not None:
                    body["hw"] = hw_payload
                with self.lock:
                    drv_payload = self.drv_pending
                if drv_payload is not None:
                    body["drivers"] = drv_payload
                with self.lock:
                    usb_req_payload = list(self.pending_usb_requests)
                usb_off_payload = self.usb.offline_unreported() if self.usb.active else []
                usb_state_payload = None
                if self.usb.active:
                    usb_state_payload = {"mode": self.storage_mode, "applied_sig": self.storage_sig == self._usb_sig(
                        self.usb.effective_mode(self._server_now())), "devices": self.usb_decisions[:20],
                        "allow_count": len(self.usb.s.get("allow", [])), "hash": self.usb.s.get("hash", "")}
                    if json.dumps(usb_state_payload, sort_keys=True) == self.usb_state_sent:
                        usb_state_payload = None
                if usb_req_payload:
                    body["usb_requests"] = usb_req_payload
                if usb_off_payload:
                    body["usb_offline"] = usb_off_payload
                if usb_state_payload is not None:
                    body["usb_state"] = usb_state_payload
                if wu_payload:
                    body["wu_jobs"] = wu_payload
                reg_report = self.reg.compliance_report()
                if reg_report:
                    body["reg_compliance"] = reg_report
                if report_payload:
                    body["updates"] = report_payload["updates"]
                    body["history"] = report_payload["history"]
                    if "history_full" in report_payload:
                        body["history_full"] = report_payload["history_full"]
                if reg_payload:
                    body["reg_changes"] = reg_payload
                if endpoint_payload:
                    body["endpoint_events"] = endpoint_payload
                if software_payload is not None:
                    body["software"] = software_payload
                    if detect_payload is not None:
                        body["pkg_detect"] = detect_payload

                try:
                    req = urllib.request.Request(
                        f"{self.server_url}/api/agents/checkin",
                        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "X-Machine-ID": ident["machine_id"],
                            "X-Agent-Token": ident["agent_token"],
                        },
                    )
                    with transport.urlopen(req, timeout=15) as resp:
                        res = json.loads(resp.read().decode("utf-8"))
                    if self.first_checkin or fail_count:
                        log.info("체크인 성공%s (대기 명령 %d건 수신)",
                                 f" (실패 {fail_count}회 후 복구)" if fail_count else " (서비스 시작 후 첫 연결)",
                                 len(res.get("commands", [])))
                    self.first_checkin = False
                    fail_count = 0
                    self._conn_status(True, "")

                    if software_payload is not None:
                        self.software_dirty = False
                    # 서버 서명 공개키 고정 (명령 처리 전에 먼저)
                    pkg_engine.pin_pubkey(res.get("signing_pubkey", ""))
                    # 정책·규칙·저장장치·명령은 서버 서명이 맞을 때만 적용 (서버 1.2 이상)
                    try:
                        ctl = pkg_engine.verify_control(res, ident["machine_id"])
                        self.control_fail_msg = ""
                    except pkg_engine.PackageError as e:
                        ctl = None
                        if str(e) != self.control_fail_msg:  # 같은 실패는 한 번만 보고
                            self.control_fail_msg = str(e)
                            log.warning("체크인 응답 거부: %s", e)
                            with self.lock:
                                self.cmd_results.append({"type": "control_signature", "ok": False, "out": str(e)[:250]})
                            self.wake_event.set()
                        self._write_status(control_ok=False, control_error=str(e)[:200])
                        res = {"commands": [], "policy": {}, "rules": self.global_rules, "urules": self.global_urules,
                               "rules_hash": seen_rules_hash, "_rejected": True}
                    if ctl is not None:
                        res = dict(res, policy=ctl.get("policy") or {}, rules=ctl.get("rules") or [],
                                   rules_hash=ctl.get("rules_hash"), commands=ctl.get("commands") or [],
                                   usb_mode=(ctl.get("usb") or {}).get("mode"), _usb=ctl.get("usb") or {},
                                   _seclog=ctl.get("security_log_mb"), urules=ctl.get("urules") or [],
                                   _mwin=ctl.get("mwin"), _dpins=ctl.get("dpins"), _pdet=ctl.get("pdet"))
                        self._write_status(control_ok=True, control_error="")

                    # 전송 성공한 레지스트리 변경 기록은 대기 목록에서 제거
                    if reg_payload:
                        sent = {c["cid"] for c in reg_payload}
                        with self.lock:
                            self.pending_reg_changes = [
                                c for c in self.pending_reg_changes if c["cid"] not in sent
                            ]
                        self._mark_reg_changes_sent(sent)

                    if endpoint_payload:
                        # 서버가 응답(=저장 완료)한 기록만 대기열에서 지운다 (같은 uid 재전송은 서버가 무시)
                        sent_uids = {x.get("uid") for x in endpoint_payload}
                        with self.lock:
                            self.pending_endpoint_events = [x for x in self.pending_endpoint_events
                                                            if x.get("uid") not in sent_uids]
                            self._save_endpoint_queue_locked()
                    if ack_payload:
                        with self.lock:
                            self.pending_acks = [c for c in self.pending_acks if c not in set(ack_payload)]
                    if wu_payload:
                        self.wu_store.mark_sent(wu_payload)
                    if reg_report:
                        self.reg.mark_sent(reg_report)
                    if usb_req_payload:
                        sent_r = {r["rid"] for r in usb_req_payload}
                        with self.lock:
                            self.pending_usb_requests = [r for r in self.pending_usb_requests if r["rid"] not in sent_r]
                            self._save_usb_requests_locked()
                    if usb_off_payload:
                        self.usb.mark_reported({g["id"] for g in usb_off_payload})
                    if hw_payload is not None:
                        with self.lock:
                            if self.hw_pending is hw_payload:
                                self.hw_pending = None
                        self.hw_state["sent_hash"] = hw_payload["hash"]
                        self._save_hw_state()
                    if drv_payload is not None:
                        with self.lock:
                            if self.drv_pending is drv_payload:
                                self.drv_pending = None
                        self.drv_state["sent_hash"] = drv_payload["hash"]
                        self._save_drv_state()
                    if usb_state_payload is not None:
                        self.usb_state_sent = json.dumps(usb_state_payload, sort_keys=True)

                    if not res.get("_rejected"):
                        self.global_rules = res.get("rules", [])
                        self.global_urules = [r for r in res.get("urules", []) if isinstance(r, dict) and r.get("uid")]
                        dpins = res.get("_dpins")
                        if isinstance(dpins, list):
                            dp = [p for p in dpins if isinstance(p, dict) and p.get("hwid")]
                            if sorted({p["hwid"].upper() for p in dp}) != wua_com.driver_pins():
                                wua_com.set_driver_pins([p["hwid"] for p in dp])
                                pkg_engine.save_control_state(dpins=dp)  # 서버와 끊겨도 고정 유지
                                # 고정이 바뀌면 서버 규칙 해시도 바뀌어 아래에서 규칙 적용 작업이 돈다 (새 고정 숨김·해제분 숨김 풀기)
                                log.info("드라이버 버전 고정 %d건 반영 (Windows 업데이트 덮어쓰기 차단)", len(dp))
                        pdet = res.get("_pdet")
                        if isinstance(pdet, list) and pdet != self.pdet:
                            # 감지 규칙이 바뀌면 설치 목록과 함께 다시 평가해 보고 (v3.0 P6)
                            self.pdet = [d for d in pdet if isinstance(d, dict)][:200]
                            pkg_engine.save_control_state(pdet=self.pdet)
                            self.software_dirty = True
                            self.wake_event.set()
                        mwin = res.get("_mwin")
                        if isinstance(mwin, dict) and mwin != self.mwin:
                            self.mwin = mwin
                            pkg_engine.save_control_state(mwin=mwin)  # 서버와 연결이 끊겨도 같은 시간대를 지킴
                            log.info("유지보수 시간대 갱신: %s", wu_jobs.normalize_window(mwin))
                        # 저장장치 정책 (허용 / 읽기 전용 / 차단) — 이전 서버는 차단 여부만 보냄
                        desired_mode = res.get("usb_mode") or ("block" if res.get("usb_storage_blocked") else "allow")
                        usb = res.get("_usb") or {}
                        seclog = res.get("_seclog")
                        if seclog is not None and seclog != getattr(self, "_seclog_applied", None):
                            pkg_engine.save_control_state(security_log_mb=seclog)
                            if sys.platform == "win32":
                                threading.Thread(target=self._apply_security_log_size, args=(seclog,), daemon=True).start()
                        if usb.get("v") == 2:
                            # v3.0 P3: 그룹/PC 정책 + 임시 허용 + 승인 목록 → PC에서 장치별 판정
                            self.usb.set_control(usb)
                            self.usb.expire(self._server_now())
                            desired_mode = self.usb.effective_mode(self._server_now())
                            if desired_mode != self.storage_mode or self._usb_sig(desired_mode) != self.storage_sig:
                                self._apply_storage_mode(desired_mode)
                            self._write_usb_status()
                        else:
                            self._remember_storage(desired_mode, usb.get("temp_until"), usb.get("temp_prev") or "")
                            if desired_mode != self.storage_mode:
                                self._apply_storage_mode(desired_mode)

                    # 서버 명령 처리 (같은 명령이 다시 와도 한 번만 실행하고 수신 확인만 다시 보냄)
                    for cmd in res.get("commands", []):
                        key = cmd.get("key")  # 수신 확인을 지원하는 서버만 보냄
                        if key and not self._mark_cmd_seen(str(key)):
                            log.info("이미 실행한 명령 재수신 → 실행 생략 (%s)", key)
                            continue
                        self._run_command(cmd)
                    if res.get("commands") or self.pending_acks:
                        self.wake_event.set()

                    # Sync update list on rule change or periodic interval
                    # KB 규칙이 바뀐 경우에만 규칙 적용 + 검색 (서비스 시작 직후 첫 응답은 기준값만 기록)
                    if seen_rules_hash is None:
                        seen_rules_hash = res.get("rules_hash")
                    elif res.get("rules_hash") != seen_rules_hash:
                        seen_rules_hash = res.get("rules_hash")
                        self._enqueue_job("rules")
                    if time.time() - self.last_guard > GUARD_INTERVAL:
                        self.last_guard = time.time()
                        if any(r.get("action") == "block" for r in self.global_rules) or wua_com.driver_pins():
                            self._enqueue_job("guard")

                    # Apply registry policy
                    pol = res.get("policy", {})
                    retry_wait = (pol.get("hash") == policy_fail["hash"]
                                  and time.time() - policy_fail["ts"] < POLICY_RETRY_SEC)
                    if pol.get("hash") and pol["hash"] != applied_hash and not retry_wait:
                        # 범용 엔진: 모든 형식·HKCU·금지 경로 재확인, 적용 후 기준값으로 보관해 주기적으로 차이 점검
                        errs, changes = self.reg.set_policy(pol.get("items", []), pol["hash"])
                        self._record_reg_changes(changes)
                        msg = "; ".join(errs)
                        # 같은 정책의 같은 오류는 한 번만 보고하고 10분 뒤에 다시 시도 (알림 반복 방지)
                        if not errs or (pol["hash"], msg) != (policy_fail["hash"], policy_fail["msg"]):
                            with self.lock:
                                self.cmd_results.append({
                                    "type": "policy",
                                    "ok": not errs,
                                    "out": f"{pol['hash']} " + (msg if errs else f"{len(pol['items'])} items applied"),
                                })
                        if not errs:
                            applied_hash = pol["hash"]
                            policy_fail = {"hash": "", "ts": 0.0, "msg": ""}
                            continue
                        policy_fail = {"hash": pol["hash"], "ts": time.time(), "msg": msg}

                except urllib.error.HTTPError as e:
                    self._restore_unsent(report_payload, results_payload)
                    # 토큰을 새로 만드는 것은 서버가 '토큰 불일치(401)'를 알린 경우뿐.
                    # 404(서버 기록 없음)·403(승인 대기/거부)은 기존 토큰으로 재등록 → 토큰을 잃고 재승인이 필요해지는 일을 방지
                    if e.code == 401:
                        log.warning("체크인 401: 토큰 불일치(폐기됨) → 새 토큰으로 재등록")
                        get_or_create_identity(force_new_token=True)
                        break
                    if e.code in (403, 404):
                        log.warning("체크인 %s: %s → 기존 토큰으로 재등록 대기", e.code,
                                    "승인 대기/거부 상태" if e.code == 403 else "서버에 PC 기록 없음")
                        break
                    fail_count += 1
                    log.warning("체크인 실패: HTTP %s (%d회째)", e.code, fail_count)
                except Exception as e:
                    self._restore_unsent(report_payload, results_payload)
                    self._conn_status(False, str(getattr(e, "reason", e)))
                    fail_count += 1
                    if fail_count in (1, 3) or fail_count % 30 == 0:
                        log.warning("체크인 실패: %s (%d회째)", e, fail_count)

                # 설치 작업 대기열: 서버 연결과 무관하게 시간대가 열리면 실행 (작업은 서명된 명령으로만 들어옴)
                try:
                    self._wu_tick()
                except Exception:  # noqa: BLE001
                    log.exception("업데이트 작업 확인 오류")

                # 연결 실패 시에는 짧게(3→6→12초) 재시도해 부팅·네트워크 복구 직후 빠르게 재연결
                self._wait(min(3 * (2 ** (fail_count - 1)), CHECKIN_INTERVAL) if fail_count else CHECKIN_INTERVAL)
