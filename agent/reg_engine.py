"""범용 레지스트리 정책 엔진 (v3.0 P2)

- R1 모든 값 형식(DWORD·QWORD·SZ·EXPAND_SZ·MULTI_SZ·BINARY), 값 설정·삭제, HKLM·HKCU
- R2 금지 경로는 서버 검사와 별도로 에이전트도 한 번 더 거부 (reg_rules.py 공용)
- R3 정책 기준값을 보관하고 주기적으로 비교 → 바뀐 값은 즉시 되돌리고 'drift' 변경 기록·준수 현황 보고,
     같은 값이 1시간에 3번 이상 바뀌면 '반복 변조'로 알림
- R4 HKCU 정책: 지금 불러와진 사용자 하이브(HKEY_USERS\\<SID>) 전체에 적용. 로그인하지 않은 사용자는
     로그인해 하이브가 불러와지면 다음 점검 주기에 적용 (로그온 대기)
- R5 값 조회: 금지 경로가 아니면 지정한 값(HKCU 는 사용자별)을 읽어 돌려준다
- 롤백한 값은 다음 정책 변경 전까지 재적용하지 않는다 (일시 해제)

상태(기준 정책·롤백 일시 해제·변조 기록)는 보호된 데이터 폴더의 파일에 남겨 서비스 재시작 후에도 이어 간다.
"""
import json
import os
import re
import sys
import threading
import time
import uuid

import reg_rules

IS_WIN = sys.platform == "win32"
try:  # 시험에서는 가짜 winreg 를 sys.modules 에 넣는다
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

SID_RE = re.compile(r"^S-1-(5-21|12-1)-[0-9-]+$", re.IGNORECASE)
TAMPER_WINDOW = 3600
TAMPER_COUNT = 3
QUERY_MAX_VALUE = 4096


def _to_json(v):
    if isinstance(v, (bytes, bytearray)):
        return {"__hex__": bytes(v).hex()}
    return v


def _from_json(v):
    if isinstance(v, dict) and "__hex__" in v:
        return bytes.fromhex(v["__hex__"])
    return v


def _root(hive: str, sid: str = ""):
    if hive == "HKLM":
        return winreg.HKEY_LOCAL_MACHINE, ""
    return winreg.HKEY_USERS, sid + "\\"


def _wow(hive: str) -> int:
    return winreg.KEY_WOW64_64KEY if hive == "HKLM" else 0


def read(hive: str, path: str, name: str, sid: str = "") -> tuple[bool, int | None, object]:
    """(존재 여부, 형식 코드, 값[JSON 호환])"""
    root, pre = _root(hive, sid)
    try:
        with winreg.OpenKey(root, pre + path, 0, winreg.KEY_READ | _wow(hive)) as k:
            val, typ = winreg.QueryValueEx(k, name)
            return True, typ, _to_json(val)
    except OSError:
        return False, None, None


def _write(hive: str, path: str, name: str, sid: str, exists: bool, typ, value) -> None:
    root, pre = _root(hive, sid)
    acc = winreg.KEY_SET_VALUE | _wow(hive)
    if not exists:
        try:
            with winreg.OpenKey(root, pre + path, 0, acc) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass
        return
    with winreg.CreateKeyEx(root, pre + path, 0, acc) as k:
        winreg.SetValueEx(k, name, 0, int(typ), _from_json(value))


def desired(item: dict) -> tuple[bool, int | None, object]:
    """정책 항목이 원하는 상태 (존재, 형식 코드, JSON 호환 값)"""
    if item.get("op") == "delete":
        return False, None, None
    t = item.get("type", "SZ")
    code = reg_rules.TYPE_CODES[t]
    v = item.get("value")
    if t in ("DWORD", "QWORD"):
        v = int(v)
    elif t == "BINARY":
        v = {"__hex__": str(v).lower()}
    elif t == "MULTI_SZ":
        v = [str(x) for x in v]
    else:
        v = str(v)
    return True, code, v


def _same(cur, want) -> bool:
    if not cur[0] and not want[0]:
        return True
    if cur[0] != want[0] or cur[1] != want[1]:
        return False
    a, b = cur[2], want[2]
    if isinstance(a, dict) and isinstance(b, dict):
        return str(a.get("__hex__", "")).lower() == str(b.get("__hex__", "")).lower()
    return a == b


def loaded_user_sids() -> list[str]:
    """지금 불러와진 사용자 하이브 (로그인 사용자 등). '_Classes' 하이브와 시스템 계정 제외"""
    out = []
    try:
        i = 0
        while True:
            name = winreg.EnumKey(winreg.HKEY_USERS, i)
            i += 1
            if SID_RE.match(name):
                out.append(name)
    except OSError:
        pass
    return out


def sid_user(sid: str) -> str:
    """SID → '도메인\\계정' (콘솔에는 서버가 가려서 표시). 찾지 못하면 빈 값"""
    if not sid or not IS_WIN:
        return ""
    try:
        import win32security

        name, dom, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
        return f"{dom}\\{name}" if dom else name
    except Exception:  # noqa: BLE001
        return ""


def change_path(hive: str, path: str, sid: str) -> str:
    """서버 변경 기록용 경로: HKLM 은 그대로, HKCU 는 'HKU\\<SID>\\경로' (롤백 시 같은 사용자에게 되돌림)"""
    return f"HKU\\{sid}\\{path}" if hive == "HKCU" else path


def _change(hive, path, name, sid, old, new, source, policy_hash="") -> dict:
    return {
        "cid": uuid.uuid4().hex, "ts": time.time(), "source": source, "policy_hash": policy_hash,
        "path": change_path(hive, path, sid), "name": name, "op": "set" if new[0] else "delete",
        "old_exists": old[0], "old_type": old[1], "old_value": old[2],
        "new_exists": new[0], "new_type": new[1], "new_value": new[2],
    }


class RegEngine:
    """기준 정책 보관 · 적용 · 차이 감지 · 준수 현황"""

    def __init__(self, state_file: str):
        self.state_file = state_file
        self.lock = threading.RLock()
        st = self._load()
        self.items: list[dict] = st.get("items", [])
        self.policy_hash: str = st.get("hash", "")
        self.suspended: set[str] = set(st.get("suspended", []))  # 롤백으로 일시 해제한 '키|SID'
        self.applied: dict[str, list[str]] = st.get("applied", {})  # HKCU 항목별로 적용을 마친 SID
        self.drifts: dict[str, list[float]] = {}
        self.status: dict[str, dict] = {}
        self.report_hash = ""
        self.sent_hash = st.get("sent_hash", "")

    # ------------------------------------------------------------ 상태 파일
    def _load(self) -> dict:
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.state_file) or ".", exist_ok=True)
            tmp = self.state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"items": self.items, "hash": self.policy_hash, "suspended": sorted(self.suspended),
                           "applied": self.applied, "sent_hash": self.sent_hash}, f, ensure_ascii=False)
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    # ------------------------------------------------------------ 적용
    def _targets(self, item: dict) -> list[str]:
        return [""] if item["hive"] == "HKLM" else loaded_user_sids()

    def _apply_one(self, item: dict, sid: str, source: str) -> tuple[str | None, dict | None]:
        want = desired(item)
        try:
            cur = read(item["hive"], item["path"], item["name"], sid)
            if _same(cur, want):
                return None, None
            _write(item["hive"], item["path"], item["name"], sid, *want)
            return None, _change(item["hive"], item["path"], item["name"], sid, cur, want, source, self.policy_hash)
        except Exception as e:  # noqa: BLE001
            return f"{item['hive']}\\{item['path']}\\{item['name']}{' (' + sid + ')' if sid else ''}: {e}", None

    def set_policy(self, items: list, policy_hash: str) -> tuple[list[str], list[dict]]:
        """새 정책 적용. (오류 목록, 변경 기록). 금지·형식 오류 항목은 건너뛰고 오류로 남긴다"""
        errs, changes, valid = [], [], []
        for raw in items or []:
            try:
                valid.append(reg_rules.validate_item(raw))
            except reg_rules.RuleError as e:
                errs.append(f"{raw.get('path', '') if isinstance(raw, dict) else ''}\\"
                            f"{raw.get('name', '') if isinstance(raw, dict) else ''}: {e}")
        with self.lock:
            if policy_hash != self.policy_hash:
                self.suspended.clear()  # 정책이 바뀌면 롤백 일시 해제도 끝난다
                self.applied = {}
            self.items, self.policy_hash = valid, policy_hash
            self.status = {}
            for it in valid:
                key = reg_rules.item_key(it)
                done = self.applied.setdefault(key, [])
                for sid in self._targets(it):
                    if f"{key}|{sid}" in self.suspended:
                        continue
                    err, ch = self._apply_one(it, sid, "policy")
                    if err:
                        errs.append(err)
                    else:
                        if ch:
                            changes.append(ch)
                        if sid and sid not in done:
                            done.append(sid)
            self._refresh_status(errs)
            self._save()
        return errs, changes

    # ------------------------------------------------------------ 차이 감지 (주기 점검)
    def enforce(self, now: float | None = None) -> tuple[list[dict], list[str]]:
        """기준 정책과 실제 값을 비교해 되돌린다. (변경 기록, 반복 변조 경고 메시지)"""
        now = now or time.time()
        changes, tamper, errs = [], [], []
        with self.lock:
            for it in self.items:
                key = reg_rules.item_key(it)
                done = self.applied.setdefault(key, [])
                for sid in self._targets(it):
                    if f"{key}|{sid}" in self.suspended:
                        continue
                    first = bool(sid) and sid not in done  # 새로 로그인한 사용자 → 처음 적용 (변조 아님)
                    err, ch = self._apply_one(it, sid, "policy" if first else "drift")
                    if err:
                        errs.append(err)
                        continue
                    if sid and sid not in done:
                        done.append(sid)
                    if ch:
                        changes.append(ch)
                        if not first:
                            hits = [t for t in self.drifts.get(f"{key}|{sid}", []) if now - t < TAMPER_WINDOW] + [now]
                            self.drifts[f"{key}|{sid}"] = hits
                            if len(hits) == TAMPER_COUNT:
                                who = f" (사용자 {sid})" if sid else ""
                                tamper.append(f"{it['hive']}\\{it['path']}\\{it['name']}{who} 값이 1시간 안에 "
                                              f"{TAMPER_COUNT}번 바뀌어 다시 적용했습니다.")
            self._refresh_status(errs, now)
            if changes:
                self._save()
        return changes, tamper

    # ------------------------------------------------------------ 롤백 · 조회
    def restore(self, path: str, name: str, exists: bool, typ, value) -> tuple[str | None, dict | None]:
        """서버 롤백 명령: 변경 전 값으로 되돌리고, 정책이 바뀔 때까지 이 값은 재적용하지 않는다"""
        try:
            hive, sid, p = reg_rules.split_hku(path)
        except reg_rules.RuleError as e:
            return str(e), None
        verdict, why = reg_rules.classify(hive, p)
        if verdict == "deny":
            return why, None
        if exists and typ is None:
            return "복원할 값의 형식 정보가 없습니다.", None
        with self.lock:
            try:
                old = read(hive, p, name, sid)
                new = (bool(exists), typ if exists else None, value if exists else None)
                _write(hive, p, name, sid, *new)
            except Exception as e:  # noqa: BLE001
                return f"{path}\\{name}: {e}", None
            key = f"{hive}\\{p}\\{name}".upper()
            if any(reg_rules.item_key(it) == key for it in self.items):
                self.suspended.add(f"{key}|{sid}")
                self._refresh_status([])
                self._save()
            return None, _change(hive, p, name, sid, old, new, "rollback")

    def query(self, hive: str, path: str, name: str) -> dict:
        """값 조회 (R5). HKCU 는 불러와진 사용자 하이브마다 1줄"""
        verdict, why = reg_rules.classify(hive, path)
        if verdict == "deny":
            return {"ok": False, "msg": why, "values": []}
        rows = []
        for sid in ([""] if hive == "HKLM" else loaded_user_sids()):
            exists, typ, val = read(hive, path, name, sid)
            if isinstance(val, dict) and "__hex__" in val:
                val = val["__hex__"]  # 바이너리는 16진수 문자열로 (콘솔 표·CSV 에서 그대로 읽히게)
            text = json.dumps(val, ensure_ascii=False) if not isinstance(val, str) else val
            rows.append({"sid": sid, "user": sid_user(sid), "exists": exists, "type": reg_rules.CODE_TYPES.get(typ, typ),
                         "value": (val if len(text) <= QUERY_MAX_VALUE else text[:QUERY_MAX_VALUE] + "…")})
        msg = "" if rows else "불러와진 사용자 하이브가 없습니다 (로그인한 사용자 없음)"
        return {"ok": True, "msg": msg, "values": rows}

    # ------------------------------------------------------------ 준수 현황
    def _refresh_status(self, errs: list[str], now: float | None = None):
        now = now or time.time()
        status = {}
        for it in self.items:
            key = reg_rules.item_key(it)
            targets = self._targets(it)
            sus = [s for s in targets if f"{key}|{s}" in self.suspended]
            prefix = f"{it['hive']}\\{it['path']}\\{it['name']}".upper()
            err = next((e for e in errs if e.upper().startswith(prefix)), "")
            drift_n = sum(len([t for t in self.drifts.get(f"{key}|{s}", []) if now - t < 86400]) for s in targets)
            if err:
                state = "failed"
            elif it["hive"] == "HKCU" and not targets:
                state = "pending"
            elif sus and len(sus) == len(targets):
                state = "suspended"
            elif drift_n:
                state = "reapplied"
            else:
                state = "compliant"
            status[key] = {"key": key, "hive": it["hive"], "path": it["path"], "name": it["name"], "state": state,
                           "msg": err[:200], "drifts": drift_n, "users": len(targets) if it["hive"] == "HKCU" else 0}
        self.status = status
        self.report_hash = json.dumps([self.policy_hash, sorted((k, v["state"], v["drifts"], v["users"], v["msg"])
                                                               for k, v in status.items())], ensure_ascii=False)

    def compliance_report(self) -> dict | None:
        """바뀐 경우에만 보고 내용 (None 이면 보낼 것 없음)"""
        with self.lock:
            if not self.policy_hash or self.report_hash == self.sent_hash:
                return None
            return {"hash": self.policy_hash, "sig": self.report_hash, "items": list(self.status.values())}

    def mark_sent(self, report: dict):
        with self.lock:
            if report and report.get("sig") == self.report_hash:
                self.sent_hash = self.report_hash
                self._save()
