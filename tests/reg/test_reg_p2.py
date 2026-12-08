"""v3.0 P2 — 범용 레지스트리 정책 엔진 시험

실행:  python -m pytest tests/reg -q
- 규칙: 서버·에이전트 규칙 파일 동일성, 허용·금지·재확인 경로, 6가지 형식 검사, 기본 템플릿 유효성
- 에이전트: 메모리 위의 가짜 winreg 로 적용·차이 감지·반복 변조·HKCU(로그인 사용자별)·롤백 일시 해제·값 조회
- 서버: 임시 폴더 서버 + 실제 API 로 저장 검사·구버전 호환·PC 전용 정책·준수 현황·템플릿·값 조회·변경 기록
- 모든 PC·계정·SID·값은 시험용 합성 데이터
"""
import base64
import filecmp
import json
import os
import shutil
import sys
import time
import types

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SID_A = "S-1-5-21-1000-2000-3000-1001"   # 합성 사용자 A
SID_B = "S-1-5-21-1000-2000-3000-1002"   # 합성 사용자 B
SID_C = "S-1-5-21-1000-2000-3000-1003"   # 나중에 로그인하는 사용자 C
WU = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate"
DESK = "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop"


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


# ====================================================================== 가짜 winreg (메모리)
def make_fake_winreg():
    m = types.ModuleType("winreg")
    m.HKEY_LOCAL_MACHINE, m.HKEY_USERS = "HKLM", "HKU"
    m.KEY_READ, m.KEY_SET_VALUE, m.KEY_WOW64_64KEY = 0x20019, 0x2, 0x100
    m.REG_SZ, m.REG_EXPAND_SZ, m.REG_BINARY, m.REG_DWORD, m.REG_MULTI_SZ, m.REG_QWORD = 1, 2, 3, 4, 7, 11
    m.store = {}          # (root, KEY_UPPER) -> {NAME_UPPER: (value, type)}
    m.hives = [".DEFAULT", "S-1-5-18", SID_A, SID_A + "_Classes", SID_B]

    class H:
        def __init__(self, root, sub):
            self.k = (root, sub.upper())

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(root, sub, reserved=0, access=0):
        if (root, sub.upper()) not in m.store:
            raise FileNotFoundError(2, "key not found")
        return H(root, sub)

    def CreateKeyEx(root, sub, reserved=0, access=0):
        m.store.setdefault((root, sub.upper()), {})
        return H(root, sub)

    def QueryValueEx(h, name):
        v = m.store[h.k].get(name.upper())
        if v is None:
            raise FileNotFoundError(2, "value not found")
        return v

    def SetValueEx(h, name, reserved, typ, value):
        assert typ in (1, 2, 3, 4, 7, 11)
        if typ == 3:
            assert isinstance(value, (bytes, bytearray))
        m.store[h.k][name.upper()] = (value, typ)

    def DeleteValue(h, name):
        if name.upper() not in m.store[h.k]:
            raise FileNotFoundError(2, "value not found")
        del m.store[h.k][name.upper()]

    def EnumKey(root, i):
        if root != "HKU" or i >= len(m.hives):
            raise OSError("no more")
        return m.hives[i]

    for f in (OpenKey, CreateKeyEx, QueryValueEx, SetValueEx, DeleteValue, EnumKey):
        setattr(m, f.__name__, f)

    def get(root, sub, name):
        return m.store.get((root, sub.upper()), {}).get(name.upper())

    def put(root, sub, name, value, typ):
        m.store.setdefault((root, sub.upper()), {})[name.upper()] = (value, typ)

    m.get, m.put = get, put
    return m


@pytest.fixture()
def eng(tmp_path, monkeypatch):
    fake = make_fake_winreg()
    monkeypatch.setitem(sys.modules, "winreg", fake)
    _purge(["reg_engine", "reg_rules"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import reg_engine

    yield reg_engine, fake, str(tmp_path / "reg_state.json")
    _purge(["reg_engine", "reg_rules"])


ITEMS = [
    {"path": WU, "name": "DeferQualityUpdates", "type": "DWORD", "value": 1},                     # 이전 형식 (hive 없음)
    {"hive": "HKLM", "path": "SOFTWARE\\Synthetic\\Q", "name": "Big", "type": "QWORD", "value": 2 ** 40},
    {"hive": "HKLM", "path": "SOFTWARE\\Synthetic\\S", "name": "Exp", "type": "EXPAND_SZ", "value": "%ProgramData%\\x"},
    {"hive": "HKLM", "path": "SOFTWARE\\Synthetic\\M", "name": "List", "type": "MULTI_SZ", "value": ["a", "b"]},
    {"hive": "HKLM", "path": "SOFTWARE\\Synthetic\\B", "name": "Blob", "type": "BINARY", "value": "00ff10"},
    {"hive": "HKCU", "path": DESK, "name": "ScreenSaveTimeOut", "type": "SZ", "value": "600"},
]


# ====================================================================== 규칙
def test_rules_file_identical_on_server_and_agent():
    assert filecmp.cmp(os.path.join(ROOT, "agent", "reg_rules.py"),
                       os.path.join(ROOT, "backend", "app", "reg_rules.py"), shallow=False)


def test_rules_classify_and_validate(eng):
    import reg_rules as R

    ok = [("HKLM", WU), ("HKLM", "SOFTWARE\\Synthetic"), ("HKCU", DESK), ("HKCU", "Control Panel\\Desktop")]
    for h, p in ok:
        assert R.classify(h, p)[0] == "ok", (h, p)
    deny = [("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Synthetic"), ("HKLM", "SAM\\SAM"),
            ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
            ("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"),
            ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\x.exe"),
            ("HKLM", "SOFTWARE\\KasperskyLab\\protected"), ("HKLM", "SOFTWARE\\Classes\\exefile"),
            ("HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"), ("HKCU", "Environment"),
            ("HKLM", "SOFTWARE\\Microsoft\\Command Processor"), ("HKU", WU), ("HKLM", "SOFTWARE\\\\x"),
            ("HKLM", "\\SOFTWARE\\x"), ("HKLM", "SOFTWARE/x")]
    for h, p in deny:
        assert R.classify(h, p)[0] == "deny", (h, p)
    # 'Run' 과 이름이 비슷한 키는 막지 않음 (경계 확인)
    assert R.classify("HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Runtime")[0] == "ok"
    for p in ("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "SYSTEM\\CurrentControlSet\\Control\\Synthetic",
              "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"):
        assert R.classify("HKLM", p)[0] == "confirm", p
    for it in ITEMS:
        R.validate_item(it)
    bad = [{"path": WU, "name": "x", "type": "DWORD", "value": -1}, {"path": WU, "name": "x", "type": "DWORD", "value": True},
           {"path": WU, "name": "x", "type": "QWORD", "value": 2 ** 64}, {"path": WU, "name": "x", "type": "SZ", "value": "a\nb"},
           {"path": WU, "name": "x", "type": "MULTI_SZ", "value": ["ok", ""]}, {"path": WU, "name": "x", "type": "BINARY", "value": "0g"},
           {"path": WU, "name": "", "type": "SZ", "value": "a"}, {"path": WU, "name": "x", "type": "REG_LINK", "value": "a"},
           {"path": WU, "name": "x", "op": "rename"}]
    for b in bad:
        with pytest.raises(R.RuleError):
            R.validate_item(b)
    assert R.validate_item({"path": WU, "name": "x", "type": "QWORD", "value": "18446744073709551615"})["value"] == 2 ** 64 - 1
    assert R.legacy_ok(ITEMS[0]) and not any(R.legacy_ok(i) for i in ITEMS[1:])
    assert R.split_hku(f"HKU\\{SID_A}\\{DESK}") == ("HKCU", SID_A, DESK)


# ====================================================================== 에이전트 엔진
def test_engine_applies_all_types_and_users(eng):
    E, W, state = eng
    e = E.RegEngine(state)
    errs, changes = e.set_policy(ITEMS + [
        {"path": "SYSTEM\\CurrentControlSet\\Services\\x", "name": "Start", "type": "DWORD", "value": 4},
        {"path": "SYSTEM\\CurrentControlSet\\Control\\Lsa", "name": "RunAsPPL", "type": "DWORD", "value": 0}], "h1")
    assert len(errs) == 2 and "허용된 위치" in errs[0] and "보호 경로" in errs[1]   # 서버를 거치지 않아도 에이전트가 거부
    assert "Control\\Lsa" in errs[1]                                     # 사용자가 쓴 대소문자 그대로 안내
    assert W.get("HKLM", "SYSTEM\\CurrentControlSet\\Services\\x", "Start") is None
    assert W.get("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL") is None
    assert W.get("HKLM", WU, "DeferQualityUpdates") == (1, 4)
    assert W.get("HKLM", "SOFTWARE\\Synthetic\\Q", "Big") == (2 ** 40, 11)
    assert W.get("HKLM", "SOFTWARE\\Synthetic\\S", "Exp") == ("%ProgramData%\\x", 2)
    assert W.get("HKLM", "SOFTWARE\\Synthetic\\M", "List") == (["a", "b"], 7)
    assert W.get("HKLM", "SOFTWARE\\Synthetic\\B", "Blob") == (b"\x00\xff\x10", 3)
    for sid in (SID_A, SID_B):                                            # 불러와진 사용자 하이브마다 (Classes·시스템 제외)
        assert W.get("HKU", f"{sid}\\{DESK}", "ScreenSaveTimeOut") == ("600", 1)
    assert W.get("HKU", f"S-1-5-18\\{DESK}", "ScreenSaveTimeOut") is None
    assert len(changes) == 7 and {c["path"] for c in changes if c["path"].startswith("HKU")} == \
        {f"HKU\\{SID_A}\\{DESK}", f"HKU\\{SID_B}\\{DESK}"}
    rep = e.compliance_report()
    assert rep and {i["state"] for i in rep["items"]} == {"compliant"}
    e.mark_sent(rep)
    assert e.compliance_report() is None                                  # 바뀐 것이 없으면 보고 안 함
    assert e.set_policy(ITEMS, "h1")[1] == []                             # 같은 값이면 변경 기록 없음


def test_engine_drift_tamper_new_user_and_delete(eng):
    E, W, state = eng
    e = E.RegEngine(state)
    items = ITEMS + [{"path": WU, "name": "NoAutoUpdate", "op": "delete"}]
    W.put("HKLM", WU, "NoAutoUpdate", 1, 4)
    e.set_policy(items, "h2")
    assert W.get("HKLM", WU, "NoAutoUpdate") is None
    now = time.time()
    tamper_msgs = []
    for k in range(3):                                                    # 사용자가 값을 3번 되돌림
        W.put("HKLM", WU, "DeferQualityUpdates", 0, 4)
        W.put("HKLM", WU, "NoAutoUpdate", 1, 4)
        ch, tm = e.enforce(now + k * 60)
        assert {c["source"] for c in ch} == {"drift"} and len(ch) == 2
        tamper_msgs += tm
        assert W.get("HKLM", WU, "DeferQualityUpdates") == (1, 4) and W.get("HKLM", WU, "NoAutoUpdate") is None
    assert len(tamper_msgs) == 2 and "3번" in tamper_msgs[0]              # 항목마다 1번씩만 경고
    st = {i["name"]: i for i in e.compliance_report()["items"]}
    assert st["DeferQualityUpdates"]["state"] == "reapplied" and st["DeferQualityUpdates"]["drifts"] == 3
    # 새 사용자 로그인 → 변조가 아니라 첫 적용
    W.hives.append(SID_C)
    ch, tm = e.enforce(now + 400)
    assert [(c["source"], c["path"]) for c in ch] == [("policy", f"HKU\\{SID_C}\\{DESK}")] and not tm
    # HKCU 항목인데 로그인 사용자가 없으면 '로그온 대기'
    W.hives[:] = [".DEFAULT", "S-1-5-18"]
    e.enforce(now + 500)
    assert {i["name"]: i["state"] for i in e.compliance_report()["items"]}["ScreenSaveTimeOut"] == "pending"


def test_engine_rollback_suspends_until_policy_changes(eng):
    E, W, state = eng
    e = E.RegEngine(state)
    e.set_policy(ITEMS, "h3")
    err, ch = e.restore(WU, "DeferQualityUpdates", True, 4, 0)            # 관리자 롤백: 0 으로
    assert not err and ch["source"] == "rollback"
    assert e.enforce()[0] == [] and W.get("HKLM", WU, "DeferQualityUpdates") == (0, 4)  # 되돌리지 않음
    assert {i["name"]: i["state"] for i in e.compliance_report()["items"]}["DeferQualityUpdates"] == "suspended"
    err, _ = e.restore(f"HKU\\{SID_A}\\{DESK}", "ScreenSaveTimeOut", False, None, None)  # 사용자 A 만 롤백
    assert not err and W.get("HKU", f"{SID_A}\\{DESK}", "ScreenSaveTimeOut") is None
    assert W.get("HKU", f"{SID_B}\\{DESK}", "ScreenSaveTimeOut") == ("600", 1)
    e2 = E.RegEngine(state)                                               # 서비스 재시작 후에도 유지
    assert e2.enforce()[0] == []
    e2.set_policy(ITEMS, "h4")                                            # 정책이 바뀌면 일시 해제 종료
    assert W.get("HKLM", WU, "DeferQualityUpdates") == (1, 4)
    assert W.get("HKU", f"{SID_A}\\{DESK}", "ScreenSaveTimeOut") == ("600", 1)
    assert e2.restore("SOFTWARE\\Classes\\exefile", "x", True, 1, "evil")[0]  # 보호 경로 롤백 거부


def test_engine_query(eng):
    E, W, state = eng
    e = E.RegEngine(state)
    e.set_policy(ITEMS, "h5")
    r = e.query("HKLM", "SOFTWARE\\Synthetic\\B", "Blob")
    assert r["ok"] and r["values"][0]["type"] == "BINARY" and r["values"][0]["value"] == "00ff10"
    r = e.query("HKCU", DESK, "ScreenSaveTimeOut")
    assert [(v["sid"], v["value"]) for v in r["values"]] == [(SID_A, "600"), (SID_B, "600")]
    assert e.query("HKLM", WU, "Missing")["values"][0]["exists"] is False
    r = e.query("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "DefaultPassword")
    assert not r["ok"] and r["values"] == []                              # 보호 경로는 읽지도 않음


# ====================================================================== 서버 API
@pytest.fixture()
def api(tmp_path, monkeypatch):
    shutil.copytree(os.path.join(ROOT, "backend", "app"), tmp_path / "app")
    (tmp_path / "server_config.json").write_text(json.dumps({"host": "127.0.0.1", "port": 1557, "admin_totp_required": False}), encoding="utf-8")
    _purge(["app"])
    monkeypatch.syspath_prepend(str(tmp_path))
    from fastapi.testclient import TestClient

    from app import main

    with TestClient(main.app) as c:
        end = time.time() + 30
        while not c.get("/api/health").json().get("ready"):
            assert time.time() < end
            time.sleep(0.2)
        text = (tmp_path / "initial_admin_password.txt").read_text(encoding="utf-8")
        temp = [l.split(": ", 1)[1].strip() for l in text.splitlines() if "임시" in l][0]
        tok = c.post("/api/auth/login", json={"username": "admin", "password": temp}).json()["token"]
        c.post("/api/auth/password", json={"current_password": temp, "new_password": "Qa-Synthetic!2026reg"},
               headers={"X-Session-Token": tok})
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026reg"}).json()["token"]
        yield c, {"X-Session-Token": tok}, main
    _purge(["app"])


def _enroll(c, h, mid, ver, ring="ring1"):
    token = (mid.replace("-", "") * 8)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 11 Pro",
                                         "os_build": "25H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": ring}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver, **extra):
    r = c.post("/api/agents/checkin", json={"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra},
               headers=ah)
    assert r.status_code == 200, r.text
    res = r.json()
    res["_ctl"] = json.loads(base64.b64decode(res["control"]["signed"]))
    return res


def _operator(c):
    from app import accounts

    accounts.create_account("qa.op2", "operator", "qa", "Qa-Operator!2026reg")
    t = c.post("/api/auth/login", json={"username": "qa.op2", "password": "Qa-Operator!2026reg"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026reg", "new_password": "Qa-Operator!2026reg-b"},
           headers={"X-Session-Token": t})
    return {"X-Session-Token": c.post("/api/auth/login", json={"username": "qa.op2",
                                                               "password": "Qa-Operator!2026reg-b"}).json()["token"]}


def test_server_save_validation_and_legacy_agents(api):
    c, h, main = api
    ah_new = _enroll(c, h, "QA-REG-NEW", "1.5.0")
    ah_old = _enroll(c, h, "QA-REG-OLD", "1.4.0")
    before = _checkin(c, ah_old, "QA-REG-OLD", "1.4.0")["_ctl"]["policy"]["hash"]
    ring1 = c.get("/api/state", headers=h).json()["policies"]["ring1"]["items"]

    # 기존 항목을 그대로 다시 저장 → 해시 그대로 (업그레이드해도 재적용 없음)
    assert c.post("/api/policies", json={"ring": "ring1", "items": ring1}, headers=h).status_code == 200
    assert _checkin(c, ah_old, "QA-REG-OLD", "1.4.0")["_ctl"]["policy"]["hash"] == before

    bad = c.post("/api/policies", json={"ring": "ring1", "items": ring1 + [
        {"hive": "HKLM", "path": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "x", "type": "SZ", "value": "y"}]},
        headers=h)
    assert bad.status_code == 400 and "보호 경로" in bad.json()["detail"]
    dup = c.post("/api/policies", json={"ring": "ring1", "items": ring1 + [ring1[0]]}, headers=h)
    assert dup.status_code == 400
    risky = ring1 + [{"hive": "HKLM", "path": "SYSTEM\\CurrentControlSet\\Control\\Synthetic", "name": "x",
                      "type": "DWORD", "value": 1}]
    r = c.post("/api/policies", json={"ring": "ring1", "items": risky}, headers=h)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "RISKY_POLICY"
    new_items = ring1 + ITEMS[1:]
    assert c.post("/api/policies", json={"ring": "ring1", "items": new_items}, headers=h).status_code == 200

    new = _checkin(c, ah_new, "QA-REG-NEW", "1.5.0")["_ctl"]["policy"]
    old = _checkin(c, ah_old, "QA-REG-OLD", "1.4.0")["_ctl"]["policy"]
    assert len(new["items"]) == len(ring1) + 5
    assert len(old["items"]) == len(ring1) and old["hash"] == before        # 구버전은 이전 형식 항목만
    agents = {a["machine_id"]: a for a in c.get("/api/state", headers=h).json()["agents"]}
    assert agents["QA-REG-NEW"]["target_hash"] == new["hash"] and agents["QA-REG-NEW"]["policy_skipped"] == 0
    assert agents["QA-REG-OLD"]["target_hash"] == old["hash"] and agents["QA-REG-OLD"]["policy_skipped"] == 5

    oh = _operator(c)
    assert c.post("/api/policies", json={"ring": "ring1", "items": ring1}, headers=oh).status_code == 403


def test_server_pc_policy_override(api):
    c, h, main = api
    ah = _enroll(c, h, "QA-REG-PC", "1.5.0")
    override = [{"hive": "HKLM", "path": WU, "name": "DeferQualityUpdatesPeriodInDays", "type": "DWORD", "value": 30},
                {"hive": "HKCU", "path": DESK, "name": "ScreenSaveTimeOut", "type": "SZ", "value": "300"}]
    assert c.put("/api/reg/pc/QA-REG-PC", json={"items": override}, headers=h).status_code == 200
    items = _checkin(c, ah, "QA-REG-PC", "1.5.0")["_ctl"]["policy"]["items"]
    days = [i for i in items if i["name"] == "DeferQualityUpdatesPeriodInDays"]
    assert len(days) == 1 and days[0]["value"] == 30                       # PC 값이 그룹 값을 덮어씀
    assert any(i["name"] == "ScreenSaveTimeOut" for i in items)
    assert c.get("/api/agents/QA-REG-PC/detail", headers=h).json()["pc_policy"] == override
    assert c.put("/api/reg/pc/QA-REG-PC", json={"items": [{"hive": "HKLM", "path": "SOFTWARE\\Classes\\x", "name": "y",
                                                           "type": "SZ", "value": "z"}]}, headers=h).status_code == 400
    oh = _operator(c)
    assert c.put("/api/reg/pc/QA-REG-PC", json={"items": []}, headers=oh).status_code == 403
    assert c.put("/api/reg/pc/QA-REG-PC", json={"items": []}, headers=h).status_code == 200
    assert not [i for i in _checkin(c, ah, "QA-REG-PC", "1.5.0")["_ctl"]["policy"]["items"] if i["name"] == "ScreenSaveTimeOut"]


def test_server_compliance_changes_and_rollback(api):
    c, h, main = api
    ah = _enroll(c, h, "QA-REG-C", "1.5.0")
    key = f"HKLM\\{WU}\\DeferQualityUpdates".upper()
    report = {"hash": "abc", "sig": "s1", "items": [
        {"key": key, "hive": "HKLM", "path": WU, "name": "DeferQualityUpdates", "state": "reapplied", "drifts": 2},
        {"key": f"HKCU\\{DESK}\\SCREENSAVETIMEOUT", "hive": "HKCU", "path": DESK, "name": "ScreenSaveTimeOut",
         "state": "pending", "users": 0},
        {"key": "X", "state": "bogus"}]}
    drift_change = {"cid": "c-drift-1", "ts": time.time(), "source": "drift", "policy_hash": "abc", "path": WU,
                    "name": "DeferQualityUpdates", "op": "set", "old_exists": True, "old_type": 4, "old_value": 0,
                    "new_exists": True, "new_type": 4, "new_value": 1}
    hku_change = dict(drift_change, cid="c-hku-1", source="policy", path=f"HKU\\{SID_A}\\{DESK}", name="ScreenSaveTimeOut",
                      old_exists=False, old_type=None, old_value=None, new_type=1, new_value="600")
    evil = dict(drift_change, cid="c-evil", path="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
    _checkin(c, ah, "QA-REG-C", "1.5.0", reg_compliance=report, reg_changes=[drift_change, hku_change, evil],
             results=[{"type": "reg_tamper", "ok": False, "out": "값이 1시간 안에 3번 바뀌어 다시 적용"}])
    comp = c.get("/api/reg/compliance?ring=ring1", headers=h).json()
    by = {i["key"]: i for i in comp["items"]}
    assert by[key]["reapplied"] == 1 and by[key]["agents"][0]["drifts"] == 2 and len(by) == 2
    assert comp["agents_reporting"] == 1
    st = {a["machine_id"]: a for a in c.get("/api/state", headers=h).json()["agents"]}["QA-REG-C"]["reg_comp"]
    assert st["reapplied"] == 1 and st["pending"] == 1 and st["total"] == 2
    detail = c.get("/api/agents/QA-REG-C/detail", headers=h).json()
    paths = {x["path"] for x in detail["registry_changes"]}
    assert paths == {WU, f"HKU\\{SID_A}\\{DESK}"} and detail["reg2"]       # 보호 경로 기록은 저장 안 함
    notes = c.get("/api/notifications", headers=h).json()
    notes = notes.get("items", notes) if isinstance(notes, dict) else notes
    assert any("반복 변조" in n["title"] for n in notes)
    # HKCU 변경 롤백 → 같은 사용자 경로로 명령
    hid = [x for x in detail["registry_changes"] if x["path"].startswith("HKU")][0]["id"]
    assert c.post(f"/api/agents/QA-REG-C/registry/{hid}/rollback", headers=h).status_code == 200
    cmds = _checkin(c, ah, "QA-REG-C", "1.5.0")["_ctl"]["commands"]
    rb = [x for x in cmds if x["type"] == "reg_rollback"][0]["payload"]
    assert rb["path"] == f"HKU\\{SID_A}\\{DESK}" and rb["restore_exists"] is False
    # 다음 보고가 오면 교체
    _checkin(c, ah, "QA-REG-C", "1.5.0", reg_compliance={"hash": "abc", "sig": "s2", "items": [
        {"key": key, "hive": "HKLM", "path": WU, "name": "DeferQualityUpdates", "state": "compliant"}]})
    assert c.get("/api/reg/compliance", headers=h).json()["items"][0]["compliant"] == 1


def test_server_blocks_templates(api):
    c, h, main = api
    from app import reg, reg_rules

    for t in reg.BUILTIN_TEMPLATES:
        for it in t["items"]:
            reg_rules.validate_item(it)                                     # 기본 템플릿은 모두 유효
    for b in reg.BUILTIN_BLOCKS:
        assert reg_rules.classify(b["hive"], b["path"])[0] == "ok"
    assert len(c.get("/api/reg/blocks", headers=h).json()["blocks"]) == 6
    tpl = c.get("/api/reg/templates", headers=h).json()["templates"]
    assert sum(1 for t in tpl if t["builtin"]) == 7
    oh = _operator(c)
    body = {"name": "합성 템플릿", "items": [ITEMS[2]]}
    assert c.post("/api/reg/templates", json=body, headers=oh).status_code == 403
    tid = c.post("/api/reg/templates", json=body, headers=h).json()["id"]
    assert c.post("/api/reg/templates", json={"name": "x", "items": [{"hive": "HKCU", "path": "Environment", "name": "a",
                                                                      "type": "SZ", "value": "b"}]}, headers=h).status_code == 400
    assert c.delete("/api/reg/templates/builtin:do_lan", headers=h).status_code == 400
    assert c.delete(f"/api/reg/templates/{tid}", headers=h).status_code == 200


def test_server_value_query(api):
    c, h, main = api
    ah_new = _enroll(c, h, "QA-REG-Q1", "1.5.0")
    _enroll(c, h, "QA-REG-Q2", "1.4.0")
    oh = _operator(c)
    assert c.post("/api/reg/queries", json={"hive": "HKLM", "path": "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                                            "name": "DefaultPassword"}, headers=oh).status_code == 400
    r = c.post("/api/reg/queries", json={"hive": "HKCU", "path": DESK, "name": "ScreenSaveTimeOut", "ring": "ring1"},
               headers=oh).json()                                            # 운영자도 조회 가능
    assert r["sent"] == 1 and r["skipped"] == 1
    cmd = [x for x in _checkin(c, ah_new, "QA-REG-Q1", "1.5.0")["_ctl"]["commands"] if x["type"] == "reg_query"][0]
    assert cmd["payload"] == {"qid": r["id"], "hive": "HKCU", "path": DESK, "name": "ScreenSaveTimeOut"}
    _checkin(c, ah_new, "QA-REG-Q1", "1.5.0", acks=[cmd["key"]], results=[{
        "type": "reg_query", "ok": True, "qid": r["id"], "out": "",
        "values": [{"sid": SID_A, "user": "SYN\\user01", "exists": True, "type": "SZ", "value": "600"},
                   {"sid": SID_B, "user": "SYN\\user02", "exists": False, "type": None, "value": None}]}])
    res = c.get(f"/api/reg/queries/{r['id']}", headers=h).json()
    vals = res["results"][0]["values"]
    assert res["received"] == 1 and vals[0]["value"] == "600" and vals[1]["exists"] is False
    assert vals[0]["user"] == "SYN\\us****"                                # 계정명은 가려서 표시
    assert c.get("/api/reg/queries", headers=h).json()["queries"][0]["received"] == 1


# ====================================================================== 에이전트 명령 흐름 (worker.py)
def test_worker_reg_commands(tmp_path, monkeypatch):
    import threading

    fake = make_fake_winreg()
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["worker", "reg_engine", "reg_rules", "wua_com", "wu_jobs", "config", "pkg_engine", "transport",
            "agent_log", "task_status", "identity", "endpoint_telemetry", "dlp_audit", "wua_engine"]
    _purge(mods)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import worker

    w = worker.AgentWorker(threading.Event())
    errs, changes = w.reg.set_policy(ITEMS, "hw")
    assert not errs
    w._run_command({"type": "reg_query", "payload": {"qid": 7, "hive": "HKLM", "path": WU, "name": "DeferQualityUpdates"}})
    q = [r for r in w.cmd_results if r["type"] == "reg_query"][0]
    assert q["qid"] == 7 and q["values"][0]["value"] == 1
    w._run_command({"type": "reg_rollback", "payload": {"ref": 3, "path": WU, "name": "DeferQualityUpdates",
                                                        "restore_exists": True, "restore_type": 4, "restore_value": 0}})
    rb = [r for r in w.cmd_results if r["type"] == "reg_rollback"][0]
    assert rb["ok"] and fake.get("HKLM", WU, "DeferQualityUpdates") == (0, 4)
    assert w.reg.enforce()[0] == []                                         # 롤백 값은 점검이 되돌리지 않음
    _purge(mods)
