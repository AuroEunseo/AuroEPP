"""요청 단계 방어 (ASGI 미들웨어)

1) 요청 본문 크기 상한
   - 로그인·에이전트 등록처럼 로그인 없이 열린 입구: 16KB
   - 에이전트 체크인(장치 기록·설치 목록 포함): 8MB
   - 설치 파일 업로드: 여기서는 제한하지 않음 (packages.py 가 4GB 상한을 따로 검사)
   - 그 밖의 API: 2MB
   Content-Length 로 먼저 거르고, 길이를 밝히지 않은 전송(chunked)은 받는 동안 세어서 넘으면 끊는다.

2) 정적 파일 보호 (Starlette 알려진 취약점 완화 — 업그레이드와 별개로 유지)
   - Range 헤더 제거: 여러 구간 요청의 처리 시간이 급증하는 문제(PYSEC-2026-1942). 콘솔 화면 파일은
     부분 요청이 필요 없다. 예외: 에이전트 설치 파일 다운로드(/api/agent/packages/{id}/file)의 한 구간 요청은
     이어받기(v3.0 P6, PKG-1)를 위해 남기고, packages.py 가 직접 처리한다.
   - /assets 경로에 역슬래시·콜론·연속 슬래시가 있으면 거부: Windows 에서 UNC 경로(\\\\서버\\공유)를
     해석하며 외부 SMB 접속·NTLM 유출로 이어지는 문제(PYSEC-2026-2281).
"""
import json
import re
from urllib.parse import unquote

KB = 1024
MB = 1024 * KB

UNAUTH_LIMIT = 16 * KB
CHECKIN_LIMIT = 8 * MB
DEFAULT_LIMIT = 2 * MB

# 로그인 없이 호출되는 POST 입구
UNAUTH_PATHS = ("/api/auth/login", "/api/auth/login/totp", "/api/agents/register")
# v3.0 P6 이어받기(PKG-1): Range 는 에이전트 설치 파일 다운로드 경로에서만, 한 구간(bytes=N- 또는 N-M)만 허용
RANGE_PATH = re.compile(r"^/api/agent/packages/\d+/file$")
RANGE_VALUE = re.compile(rb"^\s*bytes=\d{1,15}-\d{0,15}\s*$")
# 본문을 스트리밍으로 따로 검사하는 경로 (packages.py)
UNLIMITED_PREFIXES = ("/api/packages/upload",)


def body_limit(path: str) -> int | None:
    if path.startswith(UNLIMITED_PREFIXES):
        return None
    if path in UNAUTH_PATHS:
        return UNAUTH_LIMIT
    if path == "/api/agents/checkin":
        return CHECKIN_LIMIT
    return DEFAULT_LIMIT


def bad_static_path(path: str) -> bool:
    """/assets/ 아래에 UNC·드라이브·상위 경로로 해석될 수 있는 문자가 있으면 True"""
    if not path.startswith("/assets/"):
        return False
    rest = unquote(path[len("/assets/"):])
    return "\\" in rest or ":" in rest or "//" in rest or rest.startswith("/") or ".." in rest.split("/")


async def _reply(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"),
                            (b"content-length", str(len(body)).encode()),
                            (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})


class _TooLarge(Exception):
    pass


class RequestGuardMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        if bad_static_path(path):
            return await _reply(send, 400, "잘못된 경로입니다.")
        # Range 헤더 제거 (정적 파일은 전체 응답). 설치 파일 다운로드 경로의 한 구간 요청만 남긴다 (PKG-1)
        keep_range = bool(RANGE_PATH.match(path))
        headers = [(k, v) for k, v in scope.get("headers", [])
                   if k.lower() != b"range" or (keep_range and RANGE_VALUE.match(v))]
        if len(headers) != len(scope.get("headers", [])):
            scope = dict(scope, headers=headers)

        limit = body_limit(path)
        if limit is None or scope.get("method") in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)
        for k, v in headers:
            if k.lower() == b"content-length":
                try:
                    if int(v) > limit:
                        return await _reply(send, 413, f"요청 본문이 너무 큽니다 (최대 {limit // KB}KB).")
                except ValueError:
                    return await _reply(send, 400, "Content-Length 값이 올바르지 않습니다.")

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            if not started:
                await _reply(send, 413, f"요청 본문이 너무 큽니다 (최대 {limit // KB}KB).")
