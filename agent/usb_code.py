"""v3.0 P3 — USB 오프라인 코드 (서버·에이전트 공용, 두 위치에 같은 파일)

서버와 연결되지 않은 PC(출장·현장)에서 저장장치를 잠시 쓰게 해 주는 일회용 코드.
관리자가 콘솔에서 발급해 전화·메신저로 불러 주고, 임직원이 에이전트 앱에 입력한다.

- PC 고정: PC마다 다른 비밀키(서버가 만들어 서명된 제어 데이터로 전달)로 계산한 HMAC-SHA256 인증값을 붙인다.
- 1회용: 발급 시각 + 난수(nonce)를 에이전트가 사용 기록으로 남겨 같은 코드를 다시 받지 않는다.
- 최대 24시간: 사용 기간은 15분 단위 최대 24시간, 코드는 발급 후 24시간 안에만 입력할 수 있다.
- 형식: 18자 (Crockford Base32, 헷갈리는 I·L·O·U 제외) → 'XXXXXX-XXXXXX-XXXXXX'
  비트 구성: 모드 1 · 기간(15분 단위) 7 · 발급 시각(시간 단위) 22 · nonce 16 · 인증값 44 = 90비트

계획서는 Ed25519 서명을 적었지만 서명(64바이트)을 넣으면 코드가 100자를 넘어 불러 주기 어렵다.
그래서 PC별 비밀키 HMAC 으로 바꾸고, 인증값이 짧은 대신 에이전트가 잘못된 입력을 1시간에 5회로 제한한다.
"""
import hashlib
import hmac

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
EPOCH = 1767225600  # 2026-01-01 00:00:00 UTC (발급 시각 기준점)
MODES = ("allow", "readonly")
UNIT_MIN = 15
MAX_UNITS = 96  # 24시간
CODE_VALID_SEC = 24 * 3600  # 발급 후 입력 가능 시간
MAC_BITS = 44
LEN = 18


class CodeError(ValueError):
    pass


def _mac(key: bytes, mid: str, payload: int) -> int:
    msg = b"AUROEPP-OC1|" + str(mid).strip().upper().encode("utf-8") + b"|" + payload.to_bytes(6, "big")
    d = hmac.new(key, msg, hashlib.sha256).digest()
    return int.from_bytes(d[:6], "big") >> (48 - MAC_BITS)


def _b32(n: int) -> str:
    out = []
    for _ in range(LEN):
        out.append(ALPHABET[n & 31])
        n >>= 5
    return "".join(reversed(out))


def normalize(code: str) -> str:
    s = str(code or "").upper().replace("-", "").replace(" ", "")
    return s.replace("O", "0").replace("I", "1").replace("L", "1")


def fmt(code: str) -> str:
    s = normalize(code)
    return "-".join(s[i:i + 6] for i in range(0, len(s), 6))


def encode(key: bytes, mid: str, mode: str, minutes: int, issued_at: float, nonce: int) -> str:
    if mode not in MODES:
        raise CodeError("모드는 allow / readonly 만 가능합니다.")
    units = int(minutes) // UNIT_MIN
    if units < 1 or units > MAX_UNITS or int(minutes) % UNIT_MIN:
        raise CodeError("사용 기간은 15분 단위로 15분 ~ 24시간입니다.")
    hour = int((issued_at - EPOCH) // 3600)
    if not 0 <= hour < (1 << 22):
        raise CodeError("발급 시각이 범위를 벗어났습니다.")
    payload = (MODES.index(mode) << 45) | (units << 38) | (hour << 16) | (int(nonce) & 0xFFFF)
    return fmt(_b32((payload << MAC_BITS) | _mac(key, mid, payload)))


def decode(key: bytes, mid: str, code: str) -> dict:
    """코드 확인. 반환: {mode, minutes, issued_at, nonce, key}. 인증값이 다르면 CodeError"""
    s = normalize(code)
    if len(s) != LEN or any(c not in ALPHABET for c in s):
        raise CodeError("코드 형식이 올바르지 않습니다 (18자리).")
    n = 0
    for c in s:
        n = (n << 5) | ALPHABET.index(c)
    payload, mac = n >> MAC_BITS, n & ((1 << MAC_BITS) - 1)
    if payload >> 46 or not hmac.compare_digest(_mac(key, mid, payload).to_bytes(6, "big"), mac.to_bytes(6, "big")):
        raise CodeError("이 PC용 코드가 아니거나 잘못 입력했습니다.")
    mode = MODES[(payload >> 45) & 1]
    units = (payload >> 38) & 0x7F
    hour = (payload >> 16) & 0x3FFFFF
    nonce = payload & 0xFFFF
    if not 1 <= units <= MAX_UNITS:
        raise CodeError("코드의 사용 기간이 올바르지 않습니다.")
    issued = EPOCH + hour * 3600
    return {"mode": mode, "minutes": units * UNIT_MIN, "issued_at": issued, "nonce": nonce,
            "key": f"{hour}:{nonce}"}
