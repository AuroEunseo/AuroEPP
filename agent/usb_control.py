"""v3.0 P3 — USB 저장매체 판정기 (에이전트)

서버가 서명해 보낸 USB 묶음(그룹/PC 정책, 임시 허용, 승인 목록, 오프라인 코드 키, 요청 처리 결과)을 보관하고
'지금 이 장치를 어떻게 다룰지'를 서버 연결과 무관하게 PC에서 판단한다.

적용 우선순위 (USB-1)
  1) 임시 허용 (콘솔 직접 · 요청 승인 · 오프라인 코드) — 기간 안이면 기본 정책보다 넓게
  2) PC 예외 · 그룹 정책 — 서버가 계산해 'base' 로 보냄
  승인 목록 장치는 위 결과가 차단·읽기 전용이어도 목록에 지정한 모드까지 허용 (더 좁히지는 않음)

만료 (USB-3): 임시 허용 종료 시각을 파일에 보관해 서버와 끊겨도(재부팅 포함) 정시에 원래 정책으로 되돌린다.
오프라인 코드 (USB-4): usb_code.py 로 확인. PC 고정 · 1회용 · 최대 24시간. 사용 기록은 다음 연결 때 보고.
"""
import json
import os
import re
import threading
import time

import usb_code

MODES = ("allow", "readonly", "block")
RANK = {"block": 0, "readonly": 1, "allow": 2}
DECISION = {"allow": "allowed", "readonly": "readonly", "block": "blocked"}
CODE_FAIL_LIMIT = 5         # 오프라인 코드 오입력 허용 횟수 (1시간)
CODE_FAIL_WINDOW = 3600
USED_KEEP = 300             # 사용한 코드 기록 보관 개수
_HEX4 = re.compile(r"^[0-9A-F]{4}$")


def most_permissive(*modes) -> str:
    ms = [m for m in modes if m in RANK]
    return max(ms, key=lambda m: RANK[m]) if ms else "block"


def parse_usb_instance(instance_id: str) -> dict:
    """'USB\\VID_0781&PID_5581\\4C530001230405' → {vid, pid, serial}. 시리얼이 없으면(Windows 가 만든 ID) ''"""
    parts = str(instance_id or "").upper().split("\\")
    out = {"vid": "", "pid": "", "serial": ""}
    if len(parts) < 2 or parts[0] not in ("USB", "USBSTOR", "SCSI"):
        return out
    m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", parts[1])
    if m:
        out["vid"], out["pid"] = m.group(1), m.group(2)
    if len(parts) >= 3 and "&" not in parts[2] and m:
        out["serial"] = parts[2][:128]
    return out


def norm_entry(e: dict) -> dict | None:
    """서버가 보낸 승인 목록 항목 확인 (형식이 틀리면 무시)"""
    if not isinstance(e, dict):
        return None
    vid, pid = str(e.get("vid") or "").upper(), str(e.get("pid") or "").upper()
    if not (_HEX4.match(vid) and _HEX4.match(pid)):
        return None
    mode = e.get("mode") if e.get("mode") in ("allow", "readonly") else "readonly"
    return {"id": str(e.get("id") or "")[:40], "vid": vid, "pid": pid,
            "serial": str(e.get("serial") or "").upper()[:128], "mode": mode, "label": str(e.get("label") or "")[:64]}


def match_allow(dev: dict, entries: list[dict]) -> dict | None:
    """장치(vid·pid·serial)에 맞는 승인 목록 항목. 시리얼을 지정한 항목을 먼저, 같은 조건이면 더 넓은 모드"""
    vid, pid = str(dev.get("vid") or "").upper(), str(dev.get("pid") or "").upper()
    if not vid or not pid:
        return None
    serial = str(dev.get("usb_serial") or dev.get("serial_usb") or "").upper()
    best = None
    for e in entries:
        if e["vid"] != vid or e["pid"] != pid:
            continue
        if e["serial"] and e["serial"] != serial:
            continue
        key = (1 if e["serial"] else 0, RANK[e["mode"]])
        if best is None or key > best[0]:
            best = (key, e)
    return best[1] if best else None


class UsbControl:
    def __init__(self, state_file: str):
        self.state_file = state_file
        self.lock = threading.Lock()
        self.s = self._load()

    # ------------------------------------------------------------------ 저장
    def _load(self) -> dict:
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            if not isinstance(d, dict):
                d = {}
        except (OSError, ValueError):
            d = {}
        d.setdefault("v2", False)
        d.setdefault("base", "")
        d.setdefault("grants", [])      # 서버가 보낸 임시 허용 [{id, mode, until, source}]
        d.setdefault("local", [])       # 오프라인 코드로 PC가 직접 시작한 임시 허용 (서버 보고 전·후 모두)
        d.setdefault("allow", [])
        d.setdefault("okey", "")
        d.setdefault("requests", [])    # 서버가 알려준 요청 처리 결과 (에이전트 앱 표시용)
        d.setdefault("used", [])        # 사용한 오프라인 코드 (hour:nonce)
        d.setdefault("fails", [])       # 오프라인 코드 오입력 시각
        d.setdefault("hash", "")
        return d

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.state_file) or ".", exist_ok=True)
            tmp = self.state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.s, f, ensure_ascii=False)
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    @property
    def active(self) -> bool:
        """v2 USB 묶음을 받은 적이 있는지 (이전 서버면 False → 기존 방식 사용)"""
        return bool(self.s.get("v2"))

    # ------------------------------------------------------------------ 서버 묶음
    def set_control(self, usb: dict) -> bool:
        """서명 확인된 v2 USB 묶음 반영. 판정에 영향을 주는 값이 바뀌었으면 True"""
        if not isinstance(usb, dict) or usb.get("v") != 2:
            return False
        with self.lock:
            before = self.signature()
            base = usb.get("base") if usb.get("base") in MODES else "block"
            grants = []
            for g in usb.get("grants") or []:
                if isinstance(g, dict) and g.get("mode") in ("allow", "readonly"):
                    try:
                        until = float(g.get("until"))
                    except (TypeError, ValueError):
                        continue
                    grants.append({"id": str(g.get("id") or "")[:40], "mode": g["mode"], "until": until,
                                   "source": str(g.get("source") or "console")[:16]})
            allow = [e for e in (norm_entry(x) for x in usb.get("allow") or []) if e]
            server_ids = {g["id"] for g in grants}
            # 서버가 받아 기록한 오프라인 허용은 서버 목록으로 대체 (회수되면 서버 목록에서 빠짐 → 로컬도 종료)
            local = []
            for g in self.s["local"]:
                if g["id"] in server_ids:
                    continue
                if g.get("reported") and (g["id"] in set(usb.get("revoked") or []) or g["until"] <= time.time()):
                    continue
                local.append(g)
            self.s.update(v2=True, base=base, grants=grants, local=local, allow=allow,
                          okey=str(usb.get("okey") or "")[:128],
                          requests=[r for r in (usb.get("requests") or []) if isinstance(r, dict)][:20],
                          hash=str(usb.get("hash") or ""))
            self._save()
            return self.signature() != before

    def signature(self) -> str:
        """판정에 영향을 주는 값 요약 (바뀌면 다시 적용)"""
        return json.dumps([self.s.get("base"), sorted((g["mode"], g["until"]) for g in self._grants_all()),
                           sorted((e["vid"], e["pid"], e["serial"], e["mode"]) for e in self.s.get("allow", []))])

    def _grants_all(self) -> list[dict]:
        return list(self.s.get("grants", [])) + list(self.s.get("local", []))

    # ------------------------------------------------------------------ 판정
    def active_grants(self, now: float) -> list[dict]:
        return [g for g in self._grants_all() if g["until"] > now]

    def effective_mode(self, now: float) -> str:
        base = self.s.get("base") or "block"
        return most_permissive(base, *[g["mode"] for g in self.active_grants(now)])

    def has_allowlist(self) -> bool:
        return bool(self.s.get("allow"))

    def decide(self, dev: dict, now: float) -> tuple[str, str]:
        """장치 판정 (allowed / readonly / blocked, 근거)"""
        base = self.s.get("base") or "block"
        mode = self.effective_mode(now)
        why = "grant" if mode != base else "policy"
        if dev.get("kind") in ("usb_disk", "sd_card", "") or dev.get("vid"):
            e = match_allow(dev, self.s.get("allow", []))
            if e and RANK[e["mode"]] > RANK[mode]:
                return DECISION[e["mode"]], f"allowlist:{e['id']}"
        return DECISION[mode], why

    def next_change(self, now: float) -> float | None:
        ends = [g["until"] for g in self.active_grants(now)]
        return min(ends) if ends else None

    def expire(self, now: float) -> list[dict]:
        """방금 끝난 임시 허용 목록 (로컬 기록은 정리). 서버 목록은 다음 체크인 때 서버가 정리"""
        with self.lock:
            ended = [g for g in self._grants_all() if g["until"] <= now and not g.get("ended")]
            if not ended:
                return []
            for g in self.s["grants"] + self.s["local"]:
                if g["until"] <= now:
                    g["ended"] = True
            self.s["local"] = [g for g in self.s["local"] if not (g["until"] <= now and g.get("reported"))]
            self._save()
            return ended

    # ------------------------------------------------------------------ 오프라인 코드
    def redeem(self, code: str, machine_id: str, now: float) -> tuple[bool, str, dict | None]:
        with self.lock:
            self.s["fails"] = [t for t in self.s["fails"] if now - t < CODE_FAIL_WINDOW]
            if len(self.s["fails"]) >= CODE_FAIL_LIMIT:
                self._save()
                return False, "잘못된 코드를 여러 번 입력해 1시간 동안 입력할 수 없습니다.", None
            key = self.s.get("okey") or ""
            if not key:
                return False, "이 PC는 아직 오프라인 코드를 받을 준비가 되지 않았습니다 (서버에 한 번 연결 필요).", None
            try:
                info = usb_code.decode(bytes.fromhex(key), machine_id, code)
            except (usb_code.CodeError, ValueError) as e:
                self.s["fails"].append(now)
                self._save()
                return False, str(e), None
            if info["key"] in self.s["used"]:
                return False, "이미 사용한 코드입니다.", None
            if now > info["issued_at"] + 3600 + usb_code.CODE_VALID_SEC:
                return False, "코드 입력 기한(발급 후 24시간)이 지났습니다. 관리자에게 새 코드를 요청하세요.", None
            if now < info["issued_at"] - 2 * 3600:
                return False, "PC 시계가 맞지 않아 코드를 확인할 수 없습니다. 날짜·시간을 확인하세요.", None
            g = {"id": f"oc:{info['key']}", "mode": info["mode"], "until": now + info["minutes"] * 60,
                 "source": "offline", "start": now, "minutes": info["minutes"], "code_key": info["key"],
                 "reported": False}
            self.s["used"] = (self.s["used"] + [info["key"]])[-USED_KEEP:]
            self.s["local"].append(g)
            self._save()
            return True, f"{'허용' if g['mode'] == 'allow' else '읽기 전용'} {info['minutes'] // 60}시간 " \
                         f"{info['minutes'] % 60}분 사용 가능".replace(" 0분", ""), dict(g)

    def offline_unreported(self) -> list[dict]:
        return [{"id": g["id"], "code_key": g.get("code_key"), "mode": g["mode"], "start": g.get("start"),
                 "until": g["until"], "minutes": g.get("minutes")}
                for g in self.s["local"] if not g.get("reported")]

    def mark_reported(self, ids: set[str]):
        with self.lock:
            for g in self.s["local"]:
                if g["id"] in ids:
                    g["reported"] = True
            self._save()

    # ------------------------------------------------------------------ 표시
    def app_status(self, now: float) -> dict:
        """에이전트 앱(표준 사용자 읽기)용 요약 — 비밀키는 넣지 않음"""
        act = sorted(self.active_grants(now), key=lambda g: -g["until"])
        return {"v2": True, "base": self.s.get("base") or "block", "mode": self.effective_mode(now),
                "grants": [{"mode": g["mode"], "until": g["until"], "source": g.get("source", "console")} for g in act],
                "allow_count": len(self.s.get("allow", [])),
                "offline_ready": bool(self.s.get("okey")),
                "requests": self.s.get("requests", [])[:10]}
