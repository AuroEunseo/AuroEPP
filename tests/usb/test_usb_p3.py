"""v3.0 P3 — USB 저장매체 시험

실행:  python -m pytest tests/usb -q
- 공용: 오프라인 코드 형식(서버·에이전트 같은 파일), PC 고정·변조 거부
- 에이전트: 판정 우선순위(임시 허용 > PC 예외·그룹 > 승인 목록 확장), 만료 PC 집행, 오프라인 코드 1회용·오입력 제한
- 에이전트: 장치별 적용(승인 목록이 있으면 클래스 정책 대신 장치 단위), 재열거, 변조·외부 차단 감지 — 가짜 winreg·장치
- 에이전트: 앱 요청 통로(파이프 처리기) · 새 장치 연결 처리
- 서버: 이전 데이터 이전, 그룹 정책·PC 예외·권한, 승인 목록 범위, 임시 허용·회수·만료, 요청 승인·거부,
        오프라인 코드 발급→사용 보고, 변조 알림, 레지스트리 정책과의 경로 분리
- 모든 PC·계정·장치 ID·시리얼은 시험용 합성 데이터
"""
import base64
import filecmp
import json
import os
import shutil
import sys
import threading
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "reg"))
from test_reg_p2 import make_fake_winreg  # noqa: E402

MID = "SYN-PC-0001"
KEY = bytes(range(32))
DISK_OK = {"kind": "usb_disk", "model": "Synthetic Flash 32G", "device_id": "USBSTOR\\DISK&VEN_SYN&PROD_FLASH\\AA01&0",
           "disk_number": 3, "read_only": False, "vid": "0781", "pid": "5581", "usb_serial": "SYN0001", "cm_error": 0}
DISK_OTHER = dict(DISK_OK, model="Synthetic Unknown Disk", device_id="USBSTOR\\DISK&VEN_SYN&PROD_X\\BB02&0",
                  disk_number=4, vid="1234", pid="ABCD", usb_serial="ZZ9")


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


@pytest.fixture()
def amod(monkeypatch):
    _purge(["usb_code", "usb_control"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import usb_code
    import usb_control

    yield usb_code, usb_control
    _purge(["usb_code", "usb_control"])


def _ctl(base="block", grants=(), allow=(), okey=KEY.hex(), **kw):
    return dict({"v": 2, "base": base, "grants": list(grants), "allow": list(allow), "okey": okey, "requests": []}, **kw)


# ====================================================================== 공용 코드
def test_code_file_identical_and_roundtrip(amod):
    code, _ = amod
    assert filecmp.cmp(os.path.join(ROOT, "agent", "usb_code.py"), os.path.join(ROOT, "backend", "app", "usb_code.py"),
                       shallow=False)
    now = 1767225600 + 50 * 86400 + 1234
    c = code.encode(KEY, MID, "readonly", 90, now, 4242)
    assert len(c) == 20 and c.count("-") == 2
    info = code.decode(KEY, MID, c.lower().replace("-", " "))
    assert info["mode"] == "readonly" and info["minutes"] == 90 and info["nonce"] == 4242
    assert info["issued_at"] <= now < info["issued_at"] + 3600
    with pytest.raises(code.CodeError):
        code.decode(KEY, "SYN-PC-0002", c)                       # 다른 PC
    bad = c[:-1] + ("0" if c[-1] != "0" else "1")
    with pytest.raises(code.CodeError):
        code.decode(KEY, MID, bad)                                # 한 글자 변조
    for mode, minutes in (("block", 60), ("allow", 0), ("allow", 20), ("allow", 24 * 60 + 15)):
        with pytest.raises(code.CodeError):
            code.encode(KEY, MID, mode, minutes, now, 1)
    assert code.decode(KEY, MID, code.encode(KEY, MID, "allow", 1440, now, 0))["minutes"] == 1440


# ====================================================================== 에이전트 판정기
def test_decide_priority_allowlist_and_expiry(amod, tmp_path):
    _, U = amod
    assert U.parse_usb_instance("USB\\VID_0781&PID_5581\\SYN0001") == {"vid": "0781", "pid": "5581", "serial": "SYN0001"}
    assert U.parse_usb_instance("USB\\VID_0781&PID_5581\\6&2A1B&0&1")["serial"] == ""   # Windows 가 만든 ID
    u = U.UsbControl(str(tmp_path / "usb_state.json"))
    assert not u.active
    now = time.time()
    allow = [{"id": "a1", "vid": "0781", "pid": "5581", "serial": "syn0001", "mode": "allow"},
             {"id": "a2", "vid": "1234", "pid": "ABCD", "serial": "", "mode": "readonly"},
             {"id": "bad", "vid": "XYZ", "pid": "1", "mode": "allow"}]
    assert u.set_control(_ctl("block", allow=allow))
    assert u.active and len(u.s["allow"]) == 2                     # 형식이 틀린 항목은 무시
    assert u.decide(DISK_OK, now) == ("allowed", "allowlist:a1")   # 시리얼 일치
    assert u.decide(dict(DISK_OK, usb_serial="OTHER"), now)[0] == "blocked"
    assert u.decide(DISK_OTHER, now) == ("readonly", "allowlist:a2")  # 모델 전체 항목
    assert u.decide({"kind": "usb_disk", "vid": "", "pid": ""}, now)[0] == "blocked"
    # 그룹이 허용이면 승인 목록 '읽기 전용'이 더 좁히지 않음
    u.set_control(_ctl("allow", allow=allow))
    assert u.decide(DISK_OTHER, now) == ("allowed", "policy")
    # 임시 허용(읽기 전용) > 차단, 만료되면 PC가 스스로 복귀
    u.set_control(_ctl("block", grants=[{"id": "g1", "mode": "readonly", "until": now + 60, "source": "console"}]))
    assert u.effective_mode(now) == "readonly" and u.decide(DISK_OTHER, now) == ("readonly", "grant")
    assert u.expire(now) == [] and len(u.expire(now + 61)) == 1 and u.effective_mode(now + 61) == "block"
    assert U.UsbControl(str(tmp_path / "usb_state.json")).effective_mode(now + 61) == "block"   # 재시작 후에도 유지
    assert not u.set_control({"mode": "block"})                     # 이전 형식은 무시
    st = u.app_status(now)
    assert "okey" not in json.dumps(st) and st["base"] == "block"   # 앱 표시용에 비밀키 없음


def test_offline_code_one_time_pc_bound_and_lockout(amod, tmp_path):
    code, U = amod
    u = U.UsbControl(str(tmp_path / "usb_state.json"))
    now = time.time()
    ok, msg, _ = u.redeem("AAAAAA-AAAAAA-AAAAAA", MID, now)
    assert not ok and "준비" in msg                                  # 키를 받기 전
    u.set_control(_ctl("block"))
    c = code.encode(KEY, MID, "allow", 120, now - 600, 77)
    ok, msg, g = u.redeem(c, MID, now)
    assert ok and g["mode"] == "allow" and abs(g["until"] - (now + 7200)) < 1 and "2시간" in msg
    assert u.effective_mode(now + 10) == "allow"
    assert u.redeem(c, MID, now + 5)[1] == "이미 사용한 코드입니다."
    assert not u.redeem(code.encode(KEY, "SYN-PC-0002", "allow", 60, now, 78), MID, now)[0]   # 다른 PC 코드
    old = code.encode(KEY, MID, "allow", 60, now - 27 * 3600, 79)
    assert "기한" in u.redeem(old, MID, now)[1]
    rep = u.offline_unreported()
    assert len(rep) == 1 and rep[0]["code_key"] and rep[0]["id"].startswith("oc:")
    u.mark_reported({rep[0]["id"]})
    assert u.offline_unreported() == []
    # 서버가 기록해 돌려주면 로컬 사본은 서버 목록으로 대체
    u.set_control(_ctl("block", grants=[{"id": rep[0]["id"], "mode": "allow", "until": g["until"], "source": "offline"}]))
    assert u.s["local"] == [] and u.effective_mode(now + 10) == "allow"
    # 오입력 5회 → 1시간 잠금 (정상 코드도 거부)
    for _ in range(4):
        assert not u.redeem("ZZZZZZ-ZZZZZZ-ZZZZZZ", MID, now)[0]
    good = code.encode(KEY, MID, "readonly", 30, now, 80)
    assert "1시간" in u.redeem(good, MID, now)[1]
    assert u.redeem(good, MID, now + 3601)[0]


# ====================================================================== 에이전트 장치 적용·감시
@pytest.fixture()
def tele(tmp_path, monkeypatch):
    fake = make_fake_winreg()
    fake.KEY_QUERY_VALUE = 0x1
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setitem(sys.modules, "winreg", fake)
    mods = ["endpoint_telemetry", "config", "agent_log", "usb_control", "usb_code"]
    _purge(mods)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import endpoint_telemetry as T

    T.IS_WIN, T._FAKE_REG = True, True
    T.USB_POLICY_STATE_FILE = str(tmp_path / "usb_policy_state.json")
    dev = {"present": [], "disabled": set(), "ro": set(), "calls": []}

    def disable(i):
        dev["disabled"].add(i)
        dev["calls"].append(("disable", i))
        return 0

    def enable(i):
        dev["disabled"].discard(i)
        dev["calls"].append(("enable", i))
        return 0

    def set_ro(n, ro):
        dev["calls"].append(("ro" if ro else "rw", n))
        (dev["ro"].add if ro else dev["ro"].discard)(n)
        return True

    monkeypatch.setattr(T, "_disable_device", disable)
    monkeypatch.setattr(T, "_enable_device", enable)
    monkeypatch.setattr(T, "_set_disk_readonly", set_ro)
    monkeypatch.setattr(T, "storage_devices", lambda: [dict(d) for d in dev["present"]])
    yield T, fake, dev
    _purge(mods)


def _val(fake, T, sub, name):
    return fake.get("HKLM", T._key_path(sub), name)


def test_device_level_apply_reenumerate_and_audit(tele, tmp_path):
    T, fake, dev = tele
    import usb_control as U

    u = U.UsbControl(str(tmp_path / "usb_state.json"))
    u.set_control(_ctl("block"))
    decide = lambda d: u.decide(d, time.time())  # noqa: E731
    dev["present"] = [DISK_OK, DISK_OTHER]
    # 승인 목록 없음: 이전과 같이 Deny_All + 모든 디스크 비활성화
    r = T.apply_storage_policy("block", decide=decide, has_allow=False)
    assert r["ok"] and _val(fake, T, "", "Deny_All") == (1, 4)
    assert dev["disabled"] == {DISK_OK["device_id"], DISK_OTHER["device_id"]}
    # 승인 목록 추가 → 클래스 정책 대신 장치별: Deny_All 원래대로, CD·MTP 는 클래스 차단, 승인 장치만 다시 켬 (재열거)
    u.set_control(_ctl("block", allow=[{"id": "a1", "vid": "0781", "pid": "5581", "serial": "SYN0001", "mode": "allow"}]))
    dev["present"] = [dict(DISK_OTHER, cm_error=22, disk_number=-1)]   # 비활성화된 장치는 오류 상태로 보임
    r = T.apply_storage_policy("block", decide=decide, has_allow=True)
    assert r["ok"] and _val(fake, T, "", "Deny_All") is None
    assert _val(fake, T, T.CLASS_CDROM, "Deny_Read") == (1, 4) and _val(fake, T, T.CLASS_REMOVABLE_DISK, "Deny_Write") is None
    assert dev["disabled"] == {DISK_OTHER["device_id"]} and ("enable", DISK_OK["device_id"]) in dev["calls"]
    # 승인 장치가 다시 나타나면 허용, 승인 안 된 장치 연결 → 장치만 비활성화
    dev["present"] = [DISK_OK, dict(DISK_OTHER, cm_error=22, disk_number=-1)]
    r = T.apply_storage_policy("block", devices=[DISK_OK], decide=decide, has_allow=True)
    assert {d["decision"] for d in r["decisions"]} == {"allowed"} and DISK_OK["device_id"] not in dev["disabled"]
    # 변조 감지: 정책 값 삭제 / 차단 장치를 다시 켬 / 읽기 전용 해제
    assert T.audit_policy_values("block", True) == []
    fake.store[("HKLM", T._key_path(T.CLASS_CDROM).upper())].pop("DENY_READ")
    assert [f["name"] for f in T.audit_policy_values("block", True)] == ["Deny_Read"]
    tamper, ext = T.audit_devices([DISK_OK, dict(DISK_OTHER, cm_error=0)], decide)
    assert [t["what"] for t in tamper] == ["device_enabled"] and ext == []
    # 읽기 전용 모드: 디스크 단위 쓰기 금지, 해제되면 변조
    u.set_control(_ctl("readonly", allow=[]))
    dev["present"] = [DISK_OK]
    r = T.apply_storage_policy("readonly", decide=decide, has_allow=False)
    assert r["ok"] and 3 in dev["ro"] and _val(fake, T, T.CLASS_REMOVABLE_DISK, "Deny_Write") == (1, 4)
    tamper, _ = T.audit_devices([dict(DISK_OK, read_only=False)], decide)
    assert [t["what"] for t in tamper] == ["readonly_cleared"]
    # 외부 차단 의심: AuroEPP 는 허용인데 장치 오류 / 우리가 걸지 않은 읽기 전용
    u.set_control(_ctl("allow"))
    T.apply_storage_policy("allow", decide=decide, has_allow=False)
    assert _val(fake, T, "", "Deny_All") is None and 3 not in dev["ro"]
    _, ext = T.audit_devices([dict(DISK_OK, cm_error=43), dict(DISK_OTHER, read_only=True)], decide)
    assert sorted(e["what"] for e in ext) == ["device_error", "readonly_external"]


def test_worker_pipe_requests_offline_and_arrival(tmp_path, monkeypatch):
    fake = make_fake_winreg()
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["worker", "reg_engine", "reg_rules", "wua_com", "wu_jobs", "config", "pkg_engine", "transport",
            "agent_log", "task_status", "identity", "endpoint_telemetry", "dlp_audit", "wua_engine", "usb_control",
            "usb_code", "user_pipe"]
    _purge(mods)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import usb_code
    import user_pipe
    import worker

    monkeypatch.setattr(worker, "USB_REQ_FILE", str(tmp_path / "usb_requests.json"))
    w = worker.AgentWorker(threading.Event())
    w.ident = {"machine_id": MID}
    assert w._pipe_handler({"op": "usb_request"}, "u")["ok"] is False            # v2 묶음 전에는 미지원 안내
    w.usb.set_control(_ctl("block"))
    bad = [{"op": "usb_request", "mode": "block", "minutes": 60, "reason": "업무"},
           {"op": "usb_request", "mode": "allow", "minutes": 61, "reason": "업무"},
           {"op": "usb_request", "mode": "allow", "minutes": 60, "reason": " "}]
    assert all(not w._pipe_handler(m, "SYN\\user01")["ok"] for m in bad)
    for i in range(3):
        assert w._pipe_handler({"op": "usb_request", "mode": "readonly", "minutes": 240,
                                "reason": f"고객사 자료 수령 {i}\x07"}, "SYN\\user01")["ok"]
    assert "3건" in w._pipe_handler({"op": "usb_request", "mode": "allow", "minutes": 60, "reason": "추가"}, "u")["message"]
    assert len(w.pending_usb_requests) == 3 and "\x07" not in w.pending_usb_requests[0]["reason"]
    assert w.pending_usb_requests[0]["user"] == "SYN\\user01"
    assert json.loads(open(worker.USB_REQ_FILE, encoding="utf-8").read())[0]["minutes"] == 240
    # 오프라인 코드: 앱 → 서비스 → 즉시 허용
    c = usb_code.encode(KEY, MID, "allow", 60, time.time(), 5)
    r = w._pipe_handler({"op": "offline_code", "code": c}, "SYN\\user01")
    assert r["ok"] and w.usb.effective_mode(time.time()) == "allow" and w.storage_mode == "allow"
    assert not w._pipe_handler({"op": "offline_code", "code": c}, "u")["ok"]
    # 파이프 원문 처리
    out = json.loads(user_pipe.handle_raw(b'{"op":"status"}', "u", w._pipe_handler))
    assert out["ok"] and out["usb"]["mode"] == "allow"
    assert not json.loads(user_pipe.handle_raw(b"not json", "u", w._pipe_handler))["ok"]
    # 새 장치 연결: 승인 목록 장치는 허용 기록, 나머지는 차단 처리 요청 (Windows 아님 → 적용 결과만 실패 메시지)
    w.usb.s["local"] = []
    w.usb.set_control(_ctl("block", allow=[{"id": "a1", "vid": "0781", "pid": "5581", "serial": "", "mode": "allow"}]))
    w.storage_mode = "block"
    events = [{"category": "removable_storage", "event": "connected", "details": DISK_OK},
              {"category": "removable_storage", "event": "connected", "details": DISK_OTHER}]
    pushed = []
    monkeypatch.setattr(w, "_push_endpoint_events", lambda ev: pushed.extend(ev))
    w._queue_endpoint_events(list(events))
    kinds = {(e["event"], e["details"].get("model")) for e in pushed}
    assert ("allowlisted", DISK_OK["model"]) in kinds and ("blocked", DISK_OTHER["model"]) in kinds
    _purge(mods)


# ====================================================================== 서버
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
        c.post("/api/auth/password", json={"current_password": temp, "new_password": "Qa-Synthetic!2026usb"},
               headers={"X-Session-Token": tok})
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026usb"}).json()["token"]
        yield c, {"X-Session-Token": tok}, main
    _purge(["app"])


def _enroll(c, h, mid, ver="1.6.0", ring="ring1"):
    token = (mid.replace("-", "") * 8)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 11 Pro",
                                         "os_build": "25H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": ring}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver="1.6.0", **extra):
    r = c.post("/api/agents/checkin", json={"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra},
               headers=ah)
    assert r.status_code == 200, r.text
    return json.loads(base64.b64decode(r.json()["control"]["signed"]))["usb"]


def _operator(c):
    from app import accounts

    accounts.create_account("qa.usbop", "operator", "qa", "Qa-Operator!2026usb")
    t = c.post("/api/auth/login", json={"username": "qa.usbop", "password": "Qa-Operator!2026usb"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026usb", "new_password": "Qa-Operator!2026usb-b"},
           headers={"X-Session-Token": t})
    return {"X-Session-Token": c.post("/api/auth/login", json={"username": "qa.usbop",
                                                               "password": "Qa-Operator!2026usb-b"}).json()["token"]}


def test_server_migration_keeps_effective_modes(api):
    c, h, main = api
    from app.database import SessionLocal
    from app.models import Agent, UsbGrant, UsbRingPolicy
    from app import usb

    for i in range(4):
        _enroll(c, h, f"SYN-MG-{i}", "1.5.0")
    with SessionLocal() as db:
        db.query(UsbRingPolicy).delete()
        rows = {a.machine_id: a for a in db.query(Agent).all()}
        for mid, mode in (("SYN-MG-0", "block"), ("SYN-MG-1", "block"), ("SYN-MG-2", "readonly")):
            rows[mid].usb_mode, rows[mid].usb_exception = mode, False
        a3 = rows["SYN-MG-3"]   # 이전 버전 임시 허용 (차단 → 2시간 허용)
        a3.usb_mode, a3.usb_temp_until, a3.usb_temp_prev = "allow", time.time() + 7200, "block"
        db.commit()
        before = {m: "allow" if m == "SYN-MG-3" else rows[m].usb_mode for m in rows}
        out = usb.migrate(db)
        db.commit()
        assert out["grants"] == 1 and usb.migrate(db) == {"skipped": True}
        assert db.get(UsbRingPolicy, "ring1").mode == "block"
        after = {a.machine_id: usb.effective_mode(a) for a in db.query(Agent).all()}
        assert after == before
        assert db.get(Agent, "SYN-MG-2").usb_exception and not db.get(Agent, "SYN-MG-3").usb_exception
        g = db.query(UsbGrant).one()
        assert g.state == "active" and g.mode == "allow" and db.get(Agent, "SYN-MG-3").usb_temp_until is None


def test_server_ring_policy_exception_permissions_and_legacy(api):
    c, h, main = api
    op = _operator(c)
    ah_new, ah_old = _enroll(c, h, "SYN-RP-NEW"), _enroll(c, h, "SYN-RP-OLD", "1.5.0")
    ov = c.get("/api/usb/overview", headers=h).json()
    assert {r["ring"] for r in ov["rings"]} >= {"ring0", "ring1"} and ov["legacy"] == 1
    assert c.put("/api/usb/policies/ring1", json={"mode": "block"}, headers=op).status_code == 403
    assert c.put("/api/usb/policies/nope", json={"mode": "block"}, headers=h).status_code == 404
    r = c.put("/api/usb/policies/ring1", json={"mode": "block"}, headers=h).json()
    assert r["changed"] == 2
    new = _checkin(c, ah_new, "SYN-RP-NEW")
    old = _checkin(c, ah_old, "SYN-RP-OLD", "1.5.0")
    assert new["v"] == 2 and new["base"] == "block" and new["mode"] == "block" and len(new["okey"]) == 64
    assert old == {"mode": "block", "temp_until": None, "temp_prev": ""}          # 1.5 이하는 이전 형식만
    # PC 예외: 운영자는 강화만, 완화는 관리자
    assert c.put("/api/usb/pc/SYN-RP-NEW", json={"mode": "allow"}, headers=op).status_code == 403
    assert c.put("/api/usb/pc/SYN-RP-NEW", json={"mode": "readonly"}, headers=h).json()["exception"] is True
    c.put("/api/usb/policies/ring1", json={"mode": "allow"}, headers=h)
    assert _checkin(c, ah_new, "SYN-RP-NEW")["base"] == "readonly"                 # 예외는 그룹 변경 영향 없음
    assert _checkin(c, ah_old, "SYN-RP-OLD", "1.5.0")["mode"] == "allow"
    assert c.put("/api/usb/pc/SYN-RP-NEW", json={"mode": "block"}, headers=op).status_code == 200
    assert c.put("/api/usb/pc/SYN-RP-NEW", json={"mode": None}, headers=op).status_code == 403   # 해제 = 허용으로 완화
    assert c.put("/api/usb/pc/SYN-RP-NEW", json={"mode": None}, headers=h).json()["mode"] == "allow"
    # 이전 API (PC별 모드 버튼) 는 PC 예외로 동작
    c.put("/api/agents/SYN-RP-OLD/usb-storage", json={"mode": "block"}, headers=h)
    st = {a["machine_id"]: a for a in c.get("/api/state", headers=h).json()["agents"]}
    assert st["SYN-RP-OLD"]["usb_exception"] and st["SYN-RP-OLD"]["usb_mode"] == "block"
    assert st["SYN-RP-NEW"]["usb_mode"] == "allow" and not st["SYN-RP-NEW"]["usb_exception"]
    # 그룹 이동 시 새 그룹 정책을 따름
    c.put("/api/usb/policies/ring0", json={"mode": "readonly"}, headers=h)
    c.post("/api/agents/SYN-RP-NEW/ring", json={"ring": "ring0"}, headers=h)
    assert _checkin(c, ah_new, "SYN-RP-NEW")["base"] == "readonly"


def test_server_allowlist_scope_and_validation(api):
    c, h, main = api
    op = _operator(c)
    a1, a2 = _enroll(c, h, "SYN-AL-1"), _enroll(c, h, "SYN-AL-2", ring="ring0")
    body = {"vid": "0781", "pid": "5581", "serial": "SYN0001", "label": "보안 USB 01 (합성)", "mode": "allow"}
    assert c.post("/api/usb/allowlist", json=body, headers=op).status_code == 403
    for bad in ({"vid": "78"}, {"serial": "a b"}, {"mode": "block"}, {"scope": "ring", "target": "nope"},
                {"scope": "pc", "target": "SYN-NONE"}):
        assert c.post("/api/usb/allowlist", json=dict(body, **bad), headers=h).status_code in (400, 404), bad
    r = c.post("/api/usb/allowlist", json=body, headers=h).json()
    assert r["targets"] == 2 and r["warn"] == ""
    assert c.post("/api/usb/allowlist", json=body, headers=h).status_code == 409
    c.post("/api/usb/allowlist", json=dict(body, serial="", scope="ring", target="ring0", mode="readonly"), headers=h)
    c.post("/api/usb/allowlist", json=dict(body, vid="1234", pid="abcd", serial="", scope="pc", target="SYN-AL-1"),
           headers=h)
    u1, u2 = _checkin(c, a1, "SYN-AL-1"), _checkin(c, a2, "SYN-AL-2")
    assert sorted((e["vid"], e["serial"]) for e in u1["allow"]) == [("0781", "SYN0001"), ("1234", "")]
    assert sorted((e["vid"], e["serial"], e["mode"]) for e in u2["allow"]) == [("0781", "", "readonly"),
                                                                              ("0781", "SYN0001", "allow")]
    rows = c.get("/api/usb/allowlist", headers=op).json()["rows"]
    assert len(rows) == 3 and any(r["target_label"] == "PC-SYN-AL-1" for r in rows)
    first_hash = u1["hash"]
    c.delete(f"/api/usb/allowlist/{rows[-1]['id']}", headers=h)
    assert _checkin(c, a1, "SYN-AL-1")["hash"] != first_hash


def test_server_grants_revoke_expire(api):
    c, h, main = api
    op = _operator(c)
    an, ao = _enroll(c, h, "SYN-GR-NEW"), _enroll(c, h, "SYN-GR-OLD", "1.5.0")
    c.put("/api/usb/policies/ring1", json={"mode": "block"}, headers=h)
    assert c.post("/api/usb/grants", json={"machine_ids": ["SYN-GR-NEW"], "mode": "allow", "minutes": 2},
                  headers=op).status_code == 400
    r = c.post("/api/usb/grants", json={"machine_ids": ["SYN-GR-NEW", "SYN-GR-OLD"], "mode": "readonly",
                                        "minutes": 120, "reason": "외부 감사 자료 (합성)"}, headers=op)
    assert r.status_code == 200 and r.json()["count"] == 2
    new, old = _checkin(c, an, "SYN-GR-NEW"), _checkin(c, ao, "SYN-GR-OLD", "1.5.0")
    assert new["mode"] == "readonly" and new["base"] == "block" and new["grants"][0]["mode"] == "readonly"
    assert old["mode"] == "readonly" and old["temp_prev"] == "block" and old["temp_until"] > time.time() + 7000
    rows = c.get("/api/usb/grants?state=active", headers=op).json()["rows"]
    assert len(rows) == 2 and 7000 < rows[0]["remaining"] <= 7200
    gid = [g for g in rows if g["machine_id"] == "SYN-GR-NEW"][0]["id"]
    assert c.post(f"/api/usb/grants/{gid}/revoke", json={"note": "업무 종료"}, headers=op).status_code == 200
    assert c.post(f"/api/usb/grants/{gid}/revoke", json={}, headers=op).status_code == 404
    assert _checkin(c, an, "SYN-GR-NEW")["grants"] == [] and _checkin(c, an, "SYN-GR-NEW")["mode"] == "block"
    # 기간 만료 (서버 측 정리)
    from app.database import SessionLocal
    from app import usb

    with SessionLocal() as db:
        assert usb.expire(db, time.time() + 7300) == ["SYN-GR-OLD"]
        db.commit()
    hist = c.get("/api/usb/grants?state=history", headers=h).json()["rows"]
    assert {g["state"] for g in hist} == {"revoked", "expired"}


def test_server_request_approve_reject(api):
    c, h, main = api
    op = _operator(c)
    ah = _enroll(c, h, "SYN-RQ-1")
    c.put("/api/usb/policies/ring1", json={"mode": "block"}, headers=h)
    reqs = [{"rid": f"r{i}", "mode": "allow", "minutes": 240, "reason": f"발표 자료 반출 {i} (합성)",
             "user": "SYN\\employee01", "ts": time.time()} for i in range(4)]
    _checkin(c, ah, "SYN-RQ-1", usb_requests=reqs)
    _checkin(c, ah, "SYN-RQ-1", usb_requests=reqs[:1])                       # 재전송은 무시
    pend = c.get("/api/usb/grants?state=requested", headers=op).json()
    assert len(pend["rows"]) == 3 and pend["masked"] and pend["rows"][0]["user"] == "SYN\\em********"
    assert c.get("/api/usb/grants?state=requested", headers=h).json()["rows"][0]["user"] == "SYN\\employee01"
    auto = c.get("/api/usb/grants?state=rejected", headers=h).json()["rows"]
    assert len(auto) == 1 and "자동" in auto[0]["note"]
    notes = c.get("/api/notifications", headers=h).json()
    notes = notes.get("rows", notes) if isinstance(notes, dict) else notes
    assert any("USB 사용 요청" in n.get("title", "") for n in notes)
    ids = sorted(g["id"] for g in pend["rows"])
    r = c.post(f"/api/usb/requests/{ids[0]}/approve", json={"minutes": 60, "mode": "readonly"}, headers=op)
    assert r.status_code == 200
    assert c.post(f"/api/usb/requests/{ids[1]}/reject", json={"note": ""}, headers=op).status_code == 400
    assert c.post(f"/api/usb/requests/{ids[1]}/reject", json={"note": "보안 USB 사용 바람"}, headers=op).status_code == 200
    u = _checkin(c, ah, "SYN-RQ-1")
    assert u["mode"] == "readonly" and u["grants"][0]["source"] == "request"
    states = {r["rid"]: (r["state"], r["note"]) for r in u["requests"]}
    assert states["r0"][0] == "active" and states["r1"] == ("rejected", "보안 USB 사용 바람") and states["r2"][0] == "requested"
    assert c.post(f"/api/usb/requests/{ids[0]}/approve", json={}, headers=op).status_code == 404


def test_server_offline_code_issue_and_report(api, tmp_path, monkeypatch):
    c, h, main = api
    op = _operator(c)
    ah, _ = _enroll(c, h, "SYN-OC-1"), _enroll(c, h, "SYN-OC-OLD", "1.5.0")
    c.put("/api/usb/policies/ring1", json={"mode": "block"}, headers=h)
    assert c.post("/api/usb/offline-codes", json={"machine_id": "SYN-OC-OLD", "mode": "allow", "minutes": 60,
                                                  "reason": "출장"}, headers=op).status_code == 400
    usb_ctl = _checkin(c, ah, "SYN-OC-1")
    for bad in ({"minutes": 1500}, {"minutes": 20}, {"mode": "block"}, {"reason": ""}):
        body = dict({"machine_id": "SYN-OC-1", "mode": "allow", "minutes": 60, "reason": "현장 점검 (합성)"}, **bad)
        assert c.post("/api/usb/offline-codes", json=body, headers=op).status_code == 400, bad
    r = c.post("/api/usb/offline-codes", json={"machine_id": "SYN-OC-1", "mode": "readonly", "minutes": 180,
                                               "reason": "현장 점검 (합성)"}, headers=op).json()
    assert len(r["code"]) == 20 and r["valid_until"] > time.time() + 22 * 3600
    # 에이전트가 같은 키로 코드를 확인 → 사용 기록 보고
    _purge(["usb_code", "usb_control"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import usb_control

    u = usb_control.UsbControl(str(tmp_path / "usb_state.json"))
    u.set_control(usb_ctl)
    ok, msg, g = u.redeem(r["code"], "SYN-OC-1", time.time())
    assert ok and g["mode"] == "readonly"
    after = _checkin(c, ah, "SYN-OC-1", usb_offline=u.offline_unreported())
    assert after["grants"][0]["id"] == g["id"] and after["mode"] == "readonly"
    u.mark_reported({g["id"]})
    u.set_control(after)
    assert u.s["local"] == [] and u.effective_mode(time.time()) == "readonly"
    codes = c.get("/api/usb/offline-codes", headers=op).json()["rows"]
    assert codes[0]["state"] == "used" and "code" not in codes[0]          # 코드 원문은 저장·조회하지 않음
    gr = c.get("/api/usb/grants?state=active", headers=h).json()["rows"]
    assert gr[0]["source"] == "offline" and gr[0]["reason"] == "현장 점검 (합성)"
    # 회수하면 PC 목록에서도 빠짐
    c.post(f"/api/usb/grants/{gr[0]['id']}/revoke", json={}, headers=op)
    last = _checkin(c, ah, "SYN-OC-1")
    u.set_control(last)
    assert last["grants"] == [] and g["id"] in last["revoked"] and u.effective_mode(time.time()) != "readonly"
    _purge(["usb_code", "usb_control"])


def test_server_tamper_events_and_registry_path_owned(api):
    c, h, main = api
    ah = _enroll(c, h, "SYN-TP-1")
    ev = [{"uid": "t1", "category": "removable_storage", "event": "tamper", "ts": time.time(),
           "details": {"what": "policy", "key": "SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices",
                       "name": "Deny_All"}},
          {"uid": "t2", "category": "removable_storage", "event": "external", "ts": time.time(),
           "details": {"what": "device_error", "label": "Synthetic Flash 32G", "code": 43}}]
    _checkin(c, ah, "SYN-TP-1", endpoint_events=ev,
             usb_state={"mode": "block", "devices": [{"label": "Synthetic Flash 32G", "decision": "blocked"}]})
    notes = c.get("/api/notifications", headers=h).json()
    notes = notes.get("rows", notes) if isinstance(notes, dict) else notes
    titles = [n.get("title", "") for n in notes]
    assert any("변조 감지" in t for t in titles) and any("외부 제품 차단 의심" in t for t in titles)
    assert c.get("/api/usb/overview", headers=h).json()["tamper_day"] == 2
    pc = c.get("/api/usb/pc/SYN-TP-1", headers=h).json()
    assert pc["state"]["devices"][0]["decision"] == "blocked"
    # 저장장치 정책 키는 레지스트리 정책으로 넣을 수 없음 (USB 기능과 서로 덮어쓰기 방지)
    item = {"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices", "name": "Deny_All",
            "type": "DWORD", "value": 1}
    r = c.post("/api/policies", json={"ring": "ring1", "items": [item], "confirm_risky": True}, headers=h)
    assert r.status_code == 400 and "USB" in r.text
    from app import reg
    keep, _ = reg.effective_items([item, {"path": "SOFTWARE\\Policies\\Synthetic", "name": "x", "type": "DWORD",
                                          "value": 1}], [], True)
    assert len(keep) == 1 and keep[0]["name"] == "x"
