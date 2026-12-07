"""v3.0 P3 — 에이전트 앱(표준 사용자) → 에이전트 서비스(SYSTEM) 요청 통로

에이전트 앱은 표준 사용자 권한으로 실행되어 PC 인증 정보(데이터 폴더)를 읽을 수 없다.
그래서 USB 사용 요청·오프라인 코드 입력은 이 로컬 명명된 파이프로 서비스에 넘기고,
서비스가 서버로 전달하거나(요청) 직접 확인(오프라인 코드)한다.

- 파이프: \\\\.\\pipe\\AuroraEPP-User · 원격 접속 거부 · 로그인한 사용자 읽기/쓰기, SYSTEM·관리자 전체
- 메시지: JSON 한 건(최대 4KB) 요청 → JSON 한 건 응답
- 요청한 계정은 파이프 클라이언트 가장(impersonation)으로 서비스가 직접 확인한다 (앱이 보낸 이름을 믿지 않음)
- 서비스가 항상 인스턴스 하나를 쥐고 있어 다른 프로그램이 같은 이름의 파이프를 먼저 만들 수 없다
  (서비스 시작 전에 이미 있으면 생성 실패를 기록 · 같은 PC 다른 사용자의 추가 인스턴스 생성은 P7 보안 점검 항목)
"""
import json
import threading

from agent_log import get_logger

log = get_logger()

PIPE_NAME = r"\\.\pipe\AuroraEPP-User"
MAX_MSG = 4096
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"


def handle_raw(raw: bytes, user: str, handler) -> bytes:
    """요청 바이트 → 응답 바이트 (Windows 없이 시험할 수 있게 분리)"""
    try:
        msg = json.loads(raw[:MAX_MSG].decode("utf-8"))
        if not isinstance(msg, dict):
            raise ValueError
    except (ValueError, UnicodeDecodeError):
        return json.dumps({"ok": False, "message": "요청 형식이 올바르지 않습니다."}, ensure_ascii=False).encode()
    try:
        out = handler(msg, user)
    except Exception as e:  # noqa: BLE001
        log.exception("앱 요청 처리 오류")
        out = {"ok": False, "message": f"처리 중 오류: {e}"[:200]}
    return json.dumps(out, ensure_ascii=False).encode("utf-8")


def _client_user(h) -> str:
    import win32api
    import win32pipe
    import win32security

    try:
        win32pipe.ImpersonateNamedPipeClient(h)
        try:
            return win32api.GetUserName()
        finally:
            win32security.RevertToSelf()
    except Exception:  # noqa: BLE001
        return ""


def serve(stop_event: threading.Event, handler) -> threading.Thread | None:
    """파이프 서버 스레드 시작 (Windows 전용)"""
    try:
        import pywintypes
        import win32file
        import win32pipe
        import win32security
    except ImportError:
        return None

    def create(first: bool):
        sa = pywintypes.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(SDDL, 1)
        return win32pipe.CreateNamedPipe(
            PIPE_NAME, win32pipe.PIPE_ACCESS_DUPLEX | (FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0),
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT
            | PIPE_REJECT_REMOTE_CLIENTS,
            4, MAX_MSG, MAX_MSG, 0, sa)

    def loop():
        # 첫 인스턴스는 '이미 같은 이름이 있으면 실패'로 만들고(다른 프로그램이 먼저 차지했는지 확인),
        # 이후에는 다음 인스턴스를 먼저 만든 뒤 현재 연결을 닫아 이름이 비는 순간이 없게 한다.
        h = None
        while not stop_event.is_set() and h is None:
            try:
                h = create(True)
            except Exception as e:  # noqa: BLE001
                log.warning("앱 요청 통로(파이프) 생성 실패 — 다른 프로그램이 같은 이름을 쓰는지 확인 필요: %s", e)
                stop_event.wait(30)
        while not stop_event.is_set():
            nxt = None
            try:
                win32pipe.ConnectNamedPipe(h, None)
                if stop_event.is_set():
                    break
                nxt = create(False)
                _, data = win32file.ReadFile(h, MAX_MSG)
                win32file.WriteFile(h, handle_raw(bytes(data), _client_user(h), handler))
                win32file.FlushFileBuffers(h)
            except Exception as e:  # noqa: BLE001
                log.debug("앱 요청 연결 종료: %s", e)
            finally:
                try:
                    win32pipe.DisconnectNamedPipe(h)
                except Exception:  # noqa: BLE001
                    pass
                if nxt is not None:
                    win32file.CloseHandle(h)
                    h = nxt
                # nxt 를 못 만들었으면 같은 인스턴스를 다시 대기에 쓴다 (이름을 놓지 않음)

    def unblock():
        # 서비스 중지 시 대기 중인 ConnectNamedPipe 를 깨운다
        stop_event.wait()
        try:
            import win32file as wf
            hh = wf.CreateFile(PIPE_NAME, wf.GENERIC_READ | wf.GENERIC_WRITE, 0, None, wf.OPEN_EXISTING, 0, None)
            wf.CloseHandle(hh)
        except Exception:  # noqa: BLE001
            pass

    t = threading.Thread(target=loop, name="AuroEPP-UserPipe", daemon=True)
    t.start()
    threading.Thread(target=unblock, daemon=True).start()
    return t
