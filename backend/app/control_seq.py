"""서명 응답 일련번호 (재전송 방지 기준을 서버 시계에서 분리)

에이전트는 서명된 체크인 응답의 발행 시각(iat)이 이전보다 이르면 재전송으로 보고 거부했다.
서버 PC 시계가 앞서 있다가 바로잡히면 그 시간만큼 모든 PC가 정책·명령을 거부하는 문제가 있어,
시계와 무관하게 항상 커지는 번호(seq)를 서명 본문에 넣고 에이전트는 이 번호로 비교한다.

- 번호는 파일(control_seq.json)에 '예약 상한'을 먼저 기록한 뒤 메모리에서 하나씩 발급한다.
  서버가 갑자기 꺼져도 다시 시작하면 예약 상한 다음부터 발급하므로 번호가 줄어들지 않는다.
- 같은 파일에 마지막으로 본 벽시계 시각을 남겨, 시작 시 시계가 과거로 이동했는지 알려 준다.
"""
import json
import os
import threading
import time

from .database import BASE_DIR

SEQ_FILE = os.path.join(BASE_DIR, "control_seq.json")
RESERVE = 10_000           # 한 번에 예약하는 번호 수 (파일 쓰기 빈도 제한)
CLOCK_BACK_WARN_SEC = 120  # 이보다 크게 시계가 과거로 가면 경고

_lock = threading.Lock()
_state = {"next": 0, "limit": 0, "loaded": False}


def _read() -> dict:
    try:
        with open(SEQ_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(limit: int, wall: float) -> None:
    tmp = SEQ_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"reserved": limit, "wall": wall}, f)
    os.replace(tmp, SEQ_FILE)


def _reserve_locked() -> None:
    data = _read()
    # 밀리초 시각을 하한으로 둔다: control_seq.json 없이 서버를 복원(서명 키만 복원)해도 새 번호가
    # 예전 번호보다 커서 에이전트가 거부하지 않는다 (체크인 빈도는 초당 1000건보다 훨씬 적음)
    base = max(int(data.get("reserved") or 0), _state["limit"], int(time.time() * 1000))
    limit = base + RESERVE
    _write(limit, max(time.time(), float(data.get("wall") or 0)))
    _state.update(next=base + 1, limit=limit, loaded=True)


def next_seq() -> int:
    with _lock:
        if not _state["loaded"] or _state["next"] > _state["limit"]:
            _reserve_locked()
        n = _state["next"]
        _state["next"] += 1
        return n


def check_clock_on_start() -> float:
    """시계가 과거로 이동한 초 (경고 대상이 아니면 0). 확인 후 현재 시각을 기록"""
    with _lock:
        data = _read()
        last = float(data.get("wall") or 0)
        now = time.time()
        back = last - now if last and last - now > CLOCK_BACK_WARN_SEC else 0.0
        try:
            _write(int(data.get("reserved") or 0), now if not back else last)
        except OSError:
            pass
        return back
