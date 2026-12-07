"""Windows 업데이트 설치 작업 대기열 + 유지보수 시간대 (v3.0 P1)

- 작업은 서버가 만든 job_id 로 식별하고 디스크(wu_jobs.json)에 보관한다 → 서비스 재시작·재부팅 후에도 이어서 처리
- 상태: queued → window(시간대 대기) → downloading → installing → reboot(재부팅 대기) → done | partial | failed | cancelled
- 바뀐 작업만(dirty) 다음 체크인 때 서버로 보고하고, 서버가 받은 뒤에 dirty 를 지운다
"""
import json
import os
import threading
import time
from datetime import datetime, timedelta

FINAL = ("done", "partial", "failed", "cancelled")
ACTIVE = ("downloading", "installing")
WAITING = ("queued", "window")
KEEP_FINISHED = 30
MAX_ATTEMPTS = 2  # 설치 도중 서비스가 꺼진 작업은 한 번 더 시도


# ------------------------------------------------------------------ 유지보수 시간대
def _hm(s: str, default: str) -> tuple[int, int]:
    """'HH:MM' → (시, 분). 형식이 틀리면 default"""
    for v in (s, default):
        try:
            h, m = (int(x) for x in str(v).split(":", 1))
            if 0 <= h <= 23 and 0 <= m <= 59:
                return h, m
        except (TypeError, ValueError):
            continue
    return 0, 0


def normalize_window(w: dict | None) -> dict:
    w = w or {}
    days = [int(d) for d in (w.get("days") or []) if str(d).lstrip("-").isdigit() and 0 <= int(d) <= 6]
    return {
        "enabled": bool(w.get("enabled")),
        "days": sorted(set(days)) if days else [0, 1, 2, 3, 4, 5, 6],
        "start": str(w.get("start") or "00:00"),
        "end": str(w.get("end") or "23:59"),
        "grace_min": max(0, min(int(w.get("grace_min") or 0), 24 * 60)),
        "auto_reboot": bool(w.get("auto_reboot")),
    }


def _spans(w: dict, day: datetime):
    """day(자정) 에 시작하는 시간대 구간 [start, end). 자정을 넘기면 end 는 다음 날"""
    sh, sm = _hm(w["start"], "00:00")
    eh, em = _hm(w["end"], "23:59")
    start = day + timedelta(hours=sh, minutes=sm)
    end = day + timedelta(hours=eh, minutes=em)
    if end <= start:
        end += timedelta(days=1)
    return start, end


def in_window(w: dict | None, now: datetime | None = None) -> bool:
    """시간대를 쓰지 않으면 항상 True. 요일은 '시작 시각이 속한 날' 기준 (월=0 … 일=6)"""
    w = normalize_window(w)
    if not w["enabled"]:
        return True
    now = now or datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    for day in (today, today - timedelta(days=1)):
        if day.weekday() not in w["days"]:
            continue
        start, end = _spans(w, day)
        if start <= now < end:
            return True
    return False


def next_start(w: dict | None, now: datetime | None = None) -> datetime | None:
    w = normalize_window(w)
    if not w["enabled"]:
        return None
    now = now or datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    for k in range(0, 8):
        day = today + timedelta(days=k)
        if day.weekday() in w["days"]:
            start, _ = _spans(w, day)
            if start > now:
                return start
    return None


# ------------------------------------------------------------------ 작업 대기열
class WuJobStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.jobs: list[dict] = self._load()
        self.cancel_requested: set[int] = set()

    def _load(self) -> list[dict]:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return [j for j in data if isinstance(j, dict) and isinstance(j.get("id"), int)] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save_locked(self):
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.jobs, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def get(self, job_id: int) -> dict | None:
        with self._lock:
            j = self._find(job_id)
            return dict(j) if j else None

    def _find(self, job_id):
        return next((j for j in self.jobs if j["id"] == job_id), None)

    def add(self, job_id: int, uids: list[str] | None, install_all: bool) -> bool:
        """새 작업 등록. 이미 받은 job_id 면 False (재전달 대비)"""
        with self._lock:
            if self._find(job_id):
                return False
            now = time.time()
            self.jobs.append({
                "id": job_id, "uids": [str(u) for u in (uids or [])][:500], "all": bool(install_all),
                "state": "queued", "progress": 0, "detail": "대기", "results": [], "reboot": False,
                "attempts": 0, "created": now, "updated": now, "rev": 1, "sent_rev": 0, "reboot_mark": None,
            })
            self._prune_locked()
            self._save_locked()
            return True

    def update(self, job_id: int, **kv):
        with self._lock:
            j = self._find(job_id)
            if not j:
                return
            changed = any(j.get(k) != v for k, v in kv.items())
            if not changed:
                return
            j.update(kv)
            j["updated"] = time.time()
            j["rev"] = int(j.get("rev", 0)) + 1
            self._save_locked()

    def cancel(self, job_id: int) -> str:
        """대기 중이면 즉시 취소, 실행 중이면 다운로드 사이에 멈추도록 표시. 반환: cancelled | requested | none"""
        with self._lock:
            j = self._find(job_id)
            state = j["state"] if j else None
        if state in WAITING:
            self.update(job_id, state="cancelled", detail="관리자 취소", progress=0)
            return "cancelled"
        if state in ACTIVE:
            self.cancel_requested.add(job_id)
            return "requested"
        return "none"

    def next_runnable(self, window_open: bool, wait_detail: str = "유지보수 시간대 대기") -> dict | None:
        """실행할 작업 1건. 시간대 밖이면 대기 작업을 'window' 로 표시하고 None"""
        with self._lock:
            waiting = [j for j in self.jobs if j["state"] in WAITING]
        waiting.sort(key=lambda j: j["created"])
        if not waiting:
            return None
        if not window_open:
            for j in waiting:
                self.update(j["id"], state="window", detail=wait_detail)
            return None
        return dict(waiting[0])

    def has_active(self) -> bool:
        with self._lock:
            return any(j["state"] in ACTIVE for j in self.jobs)

    def reboot_jobs(self) -> list[dict]:
        with self._lock:
            return [dict(j) for j in self.jobs if j["state"] == "reboot"]

    def resume_after_start(self, boot_ts: float | None) -> list[int]:
        """서비스 시작 시: 재부팅 대기 작업 마무리, 도중에 끊긴 작업 재시도. 마무리한 job_id 목록 반환"""
        finished = []
        with self._lock:
            jobs = [dict(j) for j in self.jobs]
        for j in jobs:
            if j["state"] == "reboot" and boot_ts and j.get("reboot_mark") and boot_ts > j["reboot_mark"]:
                failed = any(r.get("phase") in ("download", "install") and r.get("rc") not in (2, 3)
                             for r in j.get("results", []))
                self.update(j["id"], state="partial" if failed else "done", progress=100,
                            detail=(j.get("detail") or "").replace(" · 재부팅 필요", "") + " · 재부팅 후 완료")
                finished.append(j["id"])
            elif j["state"] in ACTIVE:
                if j.get("attempts", 0) < MAX_ATTEMPTS:
                    self.update(j["id"], state="queued", progress=0, detail="에이전트 재시작으로 다시 대기")
                else:
                    self.update(j["id"], state="failed", detail="설치 도중 에이전트가 여러 번 중단됨")
                    finished.append(j["id"])
        return finished

    def unsent(self) -> list[dict]:
        with self._lock:
            return [self._public(j) for j in self.jobs if j.get("rev", 0) != j.get("sent_rev", 0)]

    def mark_sent(self, sent: list[dict]):
        """서버가 받은 보고만 확인 처리 (보고 이후 또 바뀐 작업은 다시 보냄)"""
        revs = {s["job_id"]: s["rev"] for s in sent}
        with self._lock:
            for j in self.jobs:
                if j["id"] in revs and j.get("rev") == revs[j["id"]]:
                    j["sent_rev"] = j["rev"]
            self._prune_locked()
            self._save_locked()

    def _prune_locked(self):
        done = [j for j in self.jobs if j["state"] in FINAL and j.get("rev") == j.get("sent_rev")]
        if len(done) > KEEP_FINISHED:
            drop = {j["id"] for j in sorted(done, key=lambda x: x["updated"])[:len(done) - KEEP_FINISHED]}
            self.jobs = [j for j in self.jobs if j["id"] not in drop]

    @staticmethod
    def _public(j: dict) -> dict:
        return {"job_id": j["id"], "rev": j.get("rev", 0), "state": j["state"], "progress": j.get("progress", 0),
                "detail": str(j.get("detail", ""))[:250], "results": j.get("results", [])[:200],
                "reboot": bool(j.get("reboot")), "updated": j.get("updated")}
