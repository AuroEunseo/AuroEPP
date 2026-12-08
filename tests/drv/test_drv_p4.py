"""v3.0 P4 — 드라이버 관리 시험

실행:  python -m pytest tests/drv -q
- 에이전트: 인벤토리 정규화·문제 장치 합치기·해시 안정성, 하드웨어 ID 일치 규칙, 롤백 후보(저장소 이전 버전)
- 에이전트: INF zip 안전 풀기(경로 탈출·.cat 없음 거부), 서명 확인·pnputil 종료 코드 처리 (가짜 함수)
- 에이전트: 버전 고정 → Windows 업데이트 드라이버 숨김·설치 제외 (가짜 WUA COM), 작업자 롤백 명령·재수집·고정 복원
- 서버: 인벤토리 수신·문제 장치 알림(기준 보고·사용 안 함 제외), 분포·장치·문제 목록, 버전 고정 권한·제어 데이터·
        규칙 해시, 롤백 명령(저장소 확인·자동 고정·결과), 드라이버 zip 업로드·등록·배포 권한·설치 확인
- 모든 PC·장치·하드웨어 ID·버전은 시험용 합성 데이터
"""
import base64
import io
import json
import os
import shutil
import sys
import threading
import time
import zipfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "wu"))
sys.path.insert(0, os.path.join(ROOT, "tests", "reg"))
from test_wu_p1 import Coll, FakeSession, FakeUpdate  # noqa: E402
from test_reg_p2 import make_fake_winreg  # noqa: E402

GPU = "PCI\\VEN_10DE&DEV_2504&SUBSYS_00001234&REV_A1"
GPU_PIN = "PCI\\VEN_10DE&DEV_2504"
NIC = "PCI\\VEN_8086&DEV_15F3&SUBSYS_00008086&REV_03"
INF = ("[Version]\nSignature=\"$WINDOWS NT$\"\nClass=Display\nProvider=%Mfg%\nDriverVer=03/15/2026,31.0.15.2000\n"
       "CatalogFile=syn.cat\n[Strings]\nMfg=\"Synthetic Graphics\"\n")


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


def _dev(dev_id, hwid, ver, inf="oem12.inf", name="Synthetic GPU", cls="Display", provider="Synthetic Graphics",
         problem=0, inbox=False):
    return {"id": dev_id, "name": name, "cls": cls, "hwid": hwid, "mfr": "Synthetic", "provider": provider, "ver": ver,
            "date": "2026-03-15", "inf": inf, "signed": True, "signer": "Synthetic Signer", "inbox": inbox,
            "problem": problem}


STORE = [{"inf": "oem12.inf", "orig": "syn_disp.inf", "provider": "Synthetic Graphics", "cls": "Display",
          "ver": "31.0.15.2000", "date": "2026-03-15"},
         {"inf": "oem7.inf", "orig": "syn_disp.inf", "provider": "Synthetic Graphics", "cls": "Display",
          "ver": "31.0.15.1000", "date": "2025-11-01"},
         {"inf": "oem9.inf", "orig": "syn_disp.inf", "provider": "Synthetic Graphics", "cls": "Display",
          "ver": "30.0.1.5", "date": "2025-01-01"},
         {"inf": "oem3.inf", "orig": "syn_net.inf", "provider": "Synthetic Net", "cls": "Net", "ver": "1.0.0.0",
          "date": "2024-01-01"}]


@pytest.fixture()
def inv_mod(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    _purge(["wmi_inv", "config", "agent_log"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import wmi_inv

    yield wmi_inv
    _purge(["wmi_inv", "config", "agent_log"])


def _zip(files: dict) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, data in files.items():
            z.writestr(n, data)
    return b.getvalue()


# ====================================================================== 에이전트: 인벤토리
def test_inventory_normalize_merge_hash_and_rollback_candidate(inv_mod):
    W = inv_mod
    assert W.ver_tuple("31.0.15.2000") > W.ver_tuple("31.0.15.1000") > W.ver_tuple("30.0.1.5")
    assert W.cim_date("20260315000000.******+000") == "2026-03-15" and W.cim_date(None) == ""
    assert W.hwid_match(GPU_PIN, GPU) and W.hwid_match(GPU, GPU_PIN)
    assert not W.hwid_match("PCI\\VEN_10DE&DEV_25", GPU)            # '&' 경계가 아닌 앞부분은 다른 장치
    assert not W.hwid_match(GPU_PIN, NIC) and not W.hwid_match("", GPU)
    raw = {"DeviceID": "PCI\\VEN_10DE&DEV_2504\\4&SYN&0&0008", "DeviceName": "Synthetic GPU", "DeviceClass": "DISPLAY",
           "HardWareID": GPU, "DriverProviderName": "Synthetic Graphics", "DriverVersion": "31.0.15.2000",
           "DriverDate": "20260315000000.******+000", "InfName": "OEM12.INF", "IsSigned": True, "Signer": "Syn"}
    d = W.normalize_device(raw)
    assert d["inf"] == "oem12.inf" and not d["inbox"] and d["date"] == "2026-03-15"
    assert W.normalize_device(dict(raw, InfName="display.inf"))["inbox"]
    assert W.normalize_device({"DeviceID": ""}) is None
    assert W.normalize_store({"Driver": "oem12.inf", "OriginalFileName": "C:\\W\\FileRepository\\x\\SYN_DISP.INF",
                              "Version": "1"})["orig"] == "syn_disp.inf"
    assert W.normalize_store({"Driver": "display.inf"}) is None      # Windows 기본 드라이버는 저장소 목록에서 제외
    nic = dict(_dev("PCI\\NIC\\1", NIC, "1.0.0.0", inf="oem3.inf", name="Synthetic NIC", cls="Net"))
    problems = {"PCI\\NIC\\1": {"code": 10}, "USB\\NODRV\\9": {"code": 28, "name": "알 수 없는 장치", "hwid": "USB\\VID_1234"}}
    inv = W.build_inventory([d, nic], problems, STORE)
    by = {x["id"]: x for x in inv["devices"]}
    assert by["PCI\\NIC\\1"]["problem"] == 10 and by["USB\\NODRV\\9"]["problem"] == 28
    assert W.build_inventory([nic, d], dict(reversed(list(problems.items()))), list(reversed(STORE)))["hash"] == inv["hash"]
    c = W.rollback_candidate(d, STORE)
    assert c == {"from_inf": "oem12.inf", "orig": "syn_disp.inf", "to_inf": "oem7.inf", "to_ver": "31.0.15.1000",
                 "to_date": "2025-11-01"}
    assert W.rollback_candidate(nic, STORE) is None                   # 같은 원본 INF 의 이전 버전 없음
    assert W.rollback_candidate(dict(d, inf="display.inf"), STORE) is None


def test_inf_zip_extract_signature_and_pnputil(inv_mod, tmp_path, monkeypatch):
    W = inv_mod
    good = tmp_path / "good.zip"
    good.write_bytes(_zip({"drv/syn.inf": INF, "drv/syn.cat": b"CAT", "drv/syn.sys": b"SYS"}))
    out = tmp_path / "x"
    out.mkdir()
    assert [os.path.basename(p) for p in W.safe_extract(str(good), str(out))] == ["syn.inf"]
    for name, files, msg in (("slip", {"../evil.inf": "x", "a.cat": "c"}, "경로"),
                             ("abs", {"C:/evil.inf": "x", "a.cat": "c"}, "경로"),
                             ("nocat", {"a.inf": INF}, "카탈로그"), ("noinf", {"a.cat": "c"}, ".inf")):
        z = tmp_path / f"{name}.zip"
        z.write_bytes(_zip(files))
        d = tmp_path / f"o_{name}"
        d.mkdir()
        with pytest.raises(W.DriverError, match=msg):
            W.safe_extract(str(z), str(d))
    with pytest.raises(W.DriverError, match="Windows"):
        W.verify_catalogs(str(out))                                  # 서명 확인 불가 → 설치하지 않음
    monkeypatch.setattr(W, "verify_catalogs", lambda folder: "CN=Synthetic Signer")
    calls = []
    for code, ok, note in ((0, True, "CN=Synthetic Signer"), (3010, True, "재부팅"), (259, True, "맞는 장치가 없어"),
                           (5, False, "종료 코드 5")):
        monkeypatch.setattr(W, "run_pnputil", lambda args, t=30, c=code: (calls.append(args), (c, "out"))[1])
        if ok:
            rc, msg = W.install_zip(str(good), {"deployment_id": 1})
            assert rc == code and note in msg
        else:
            with pytest.raises(W.DriverError, match=note):
                W.install_zip(str(good), {"deployment_id": 1})
    assert calls[0][0] == "/add-driver" and calls[0][-2:] == ["/subdirs", "/install"]
    # 롤백: 서버가 본 상태와 다르면 실행하지 않음
    inv = W.build_inventory([_dev("D1", GPU, "31.0.15.2000")], {}, STORE)
    monkeypatch.setattr(W, "run_pnputil", lambda args, t=30: (calls.append(args), (0, ""))[1])
    assert not W.rollback({"device_id": "D1", "from_inf": "oem99.inf"}, inv)[0]
    assert not W.rollback({"device_id": "NOPE", "from_inf": "oem12.inf"}, inv)[0]
    ok, msg = W.rollback({"device_id": "D1", "from_inf": "oem12.inf"}, inv)
    assert ok and "31.0.15.2000 → 31.0.15.1000" in msg and calls[-1] == ["/delete-driver", "oem12.inf", "/uninstall", "/force"]


def test_wua_pins_hide_and_exclude_driver_updates(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    _purge(["wua_com", "wmi_inv", "config", "agent_log"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import wua_com

    drv = FakeUpdate("22222222-aaaa-4bbb-8ccc-000000000002", "Synthetic Graphics - Display - 31.0.15.3000", driver=True)
    drv.DriverHardwareID = GPU
    other = FakeUpdate("44444444-aaaa-4bbb-8ccc-000000000004", "Synthetic Net - 2.0", driver=True)
    other.DriverHardwareID = NIC
    cu = FakeUpdate("11111111-aaaa-4bbb-8ccc-000000000001", "2026-12 누적 업데이트 KB5099001 (합성)", kb="5099001")
    sess = FakeSession([drv, other, cu])
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    try:
        assert wua_com.describe(drv)["dhwid"] == GPU and wua_com.describe(cu)["dhwid"] == ""
        assert wua_com.apply_rules([], []) == []                        # 규칙·고정이 없으면 아무것도 안 함
        wua_com.set_driver_pins([GPU_PIN.lower()])
        assert wua_com.driver_pins() == [GPU_PIN]
        msgs = wua_com.apply_rules([], [])
        assert drv.IsHidden and not other.IsHidden and "드라이버 버전 고정" in msgs[0]
        infos = [wua_com.describe(u) for u in (drv, other, cu)]
        drv.IsHidden = False
        infos[0]["hid"] = False
        # 지정 설치에 넣어도 고정된 드라이버는 제외
        picked, skipped = wua_com.select_targets(infos, {}, {}, install_all=True,
                                                 uids=[infos[0]["id"]], rule_installs=False)
        assert [infos[i]["id"] for i in picked] == [infos[1]["id"], infos[2]["id"]]
        assert skipped[0]["note"] == "드라이버 버전 고정으로 제외"
        # 고정 해제 → 다음 규칙 적용 때 숨김을 풀어 다시 설치할 수 있게 (다른 숨김은 그대로)
        drv.IsHidden, other.IsHidden = True, True
        wua_com.set_driver_pins([])
        msgs = wua_com.apply_rules([], [])
        assert not drv.IsHidden and other.IsHidden and "고정 해제" in msgs[0]
        assert wua_com.apply_rules([], []) == []                        # 한 번 푼 뒤에는 다시 건드리지 않음
    finally:
        wua_com.set_factories()
        wua_com.set_driver_pins([])
        _purge(["wua_com", "wmi_inv"])


def test_worker_driver_commands_scan_pins_and_pkg(tmp_path, monkeypatch):
    fake = make_fake_winreg()
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["worker", "reg_engine", "reg_rules", "wua_com", "wu_jobs", "config", "pkg_engine", "transport",
            "agent_log", "task_status", "identity", "endpoint_telemetry", "dlp_audit", "wua_engine", "usb_control",
            "usb_code", "user_pipe", "wmi_inv"]
    _purge(mods)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import pkg_engine
    import wmi_inv
    import wua_com
    import worker

    # 서버와 끊겨도 고정 유지: 저장된 고정 목록을 서비스 시작 때 다시 읽는다
    pkg_engine.save_control_state(dpins=[{"id": 1, "hwid": GPU_PIN, "ver": "31.0.15.1000"}])
    monkeypatch.setattr(worker, "DRV_STATE_FILE", str(tmp_path / "drv_state.json"))
    w = worker.AgentWorker(threading.Event())
    assert wua_com.driver_pins() == [GPU_PIN]
    inv = wmi_inv.build_inventory([_dev("D1", GPU, "31.0.15.2000")], {}, STORE)
    monkeypatch.setattr(wmi_inv, "collect", lambda: inv)
    w._drv_scan("시험")
    assert w.drv_pending is inv and w.wake_event.is_set()
    w.drv_state["sent_hash"], w.drv_pending = inv["hash"], None
    w._drv_scan("시험")
    assert w.drv_pending is None                                    # 해시가 같으면 보내지 않음 (INV-1)
    monkeypatch.setattr(wmi_inv, "run_pnputil", lambda args, t=30: (0, ""))
    w._drv_rollback({"ref": 5, "device_id": "D1", "from_inf": "oem12.inf", "name": "Synthetic GPU"})
    r = [x for x in w.cmd_results if x["type"] == "drv_rollback"][0]
    assert r["ok"] and r["ref"] == 5 and w.drv_event.is_set()
    w._run_command({"type": "drv_scan", "payload": {}})
    assert w.drv_event.is_set()
    # 드라이버 패키지: 설치는 wmi_inv 로, 삭제는 거부
    monkeypatch.setattr(wmi_inv, "install_zip", lambda path, body: (0, "ok"))
    p = tmp_path / "d.zip"
    p.write_bytes(b"zip")
    import hashlib
    body = {"kind": "driver", "sha256": hashlib.sha256(b"zip").hexdigest(), "deployment_id": 1}
    assert pkg_engine.install(str(p), body) == (0, "ok")
    with pytest.raises(pkg_engine.PackageError, match="롤백"):
        pkg_engine.uninstall({"kind": "driver"})
    wua_com.set_driver_pins([])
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
        c.post("/api/auth/password", json={"current_password": temp, "new_password": "Qa-Synthetic!2026drv"},
               headers={"X-Session-Token": tok})
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026drv"}).json()["token"]
        yield c, {"X-Session-Token": tok}, main
    _purge(["app"])


def _enroll(c, h, mid, ver="1.7.0", ring="ring1"):
    token = (mid.replace("-", "") * 8)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 11 Pro",
                                         "os_build": "25H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": ring}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver="1.7.0", **extra):
    r = c.post("/api/agents/checkin", json={"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra},
               headers=ah)
    assert r.status_code == 200, r.text
    return json.loads(base64.b64decode(r.json()["control"]["signed"]))


def _operator(c):
    from app import accounts

    accounts.create_account("qa.drvop", "operator", "qa", "Qa-Operator!2026drv")
    t = c.post("/api/auth/login", json={"username": "qa.drvop", "password": "Qa-Operator!2026drv"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026drv", "new_password": "Qa-Operator!2026drv-b"},
           headers={"X-Session-Token": t})
    return {"X-Session-Token": c.post("/api/auth/login", json={"username": "qa.drvop",
                                                               "password": "Qa-Operator!2026drv-b"}).json()["token"]}


def _inv(devices, store=STORE, h="h1"):
    return {"hash": h, "devices": devices, "store": store}


def _notes(c, h):
    n = c.get("/api/notifications", headers=h).json()
    n = n.get("rows", n) if isinstance(n, dict) else n
    return [x.get("title", "") for x in n]


def test_server_inventory_problems_and_distribution(api):
    c, h, main = api
    op = _operator(c)
    a1, a2 = _enroll(c, h, "SYN-DV-1"), _enroll(c, h, "SYN-DV-2")
    base = [_dev("GPU-1", GPU, "31.0.15.2000"), _dev("NIC-1", NIC, "1.0.0.0", inf="oem3.inf", name="Synthetic NIC", cls="Net"),
            _dev("ACPI-1", "ACPI\\PNP0A08", "10.0.26100.1", inf="machine.inf", name="PCI Express Root", cls="System",
                 provider="Microsoft", inbox=True)]
    _checkin(c, a1, "SYN-DV-1", drivers=_inv(base))
    assert not any("문제 장치" in t for t in _notes(c, h))           # 첫 보고는 기준값 (알리지 않음)
    _checkin(c, a2, "SYN-DV-2", drivers=_inv([_dev("GPU-2", GPU, "31.0.15.1000", inf="oem7.inf")], h="h2"))
    # 두 번째 보고: NIC 오류 43 새로 발생, GPU 는 사용 안 함(22) → 문제로 치지 않음
    nxt = [dict(base[0], problem=22), dict(base[1], problem=43), base[2]]
    _checkin(c, a1, "SYN-DV-1", drivers=_inv(nxt, h="h3"))
    titles = _notes(c, h)
    assert sum("문제 장치 발생: PC-SYN-DV-1" in t for t in titles) == 1
    s = c.get("/api/drivers/summary", headers=op).json()
    assert s["reported"] == 2 and s["third_party"] == 3 and s["models"] == 2 and s["problems"] == 1
    inv = c.get("/api/drivers/inventory", headers=op).json()["rows"]
    gpu = [r for r in inv if r["hwid"] == GPU][0]
    assert gpu["pcs"] == 2 and [v["ver"] for v in gpu["versions"]] == ["31.0.15.2000", "31.0.15.1000"]
    assert all(not r["inbox"] for r in inv) and len(c.get("/api/drivers/inventory?inbox=true", headers=op).json()["rows"]) == 3
    assert [r["hwid"] for r in c.get("/api/drivers/inventory?q=nic", headers=op).json()["rows"]] == [NIC]
    pr = c.get("/api/drivers/problems", headers=op).json()["rows"]
    assert len(pr) == 1 and pr[0]["code"] == 43 and pr[0]["label"] == "장치가 문제를 보고해 중지됨" and pr[0]["since"]
    devs = c.get("/api/drivers/devices", params={"hwid": GPU}, headers=op).json()["rows"]
    rb = {d["machine_id"]: d["rollback"] for d in devs}
    assert rb["SYN-DV-1"]["to_ver"] == "31.0.15.1000" and rb["SYN-DV-2"]["to_ver"] == "30.0.1.5"
    # 장치가 빠지면 행도 지워짐
    _checkin(c, a1, "SYN-DV-1", drivers=_inv([base[0]], h="h4"))
    assert c.get("/api/drivers/pc/SYN-DV-1", headers=op).json()["total"] == 1
    assert c.post("/api/drivers/scan", json={"ring": "ring1"}, headers=op).json()["sent"] == 2
    assert [x["type"] for x in _checkin(c, a1, "SYN-DV-1")["commands"]] == ["drv_scan"]


def test_server_pins_control_and_rules_hash(api):
    c, h, main = api
    op = _operator(c)
    a1, a2 = _enroll(c, h, "SYN-PN-1"), _enroll(c, h, "SYN-PN-2", ring="ring0")
    _checkin(c, a1, "SYN-PN-1", drivers=_inv([_dev("GPU-1", GPU, "31.0.15.2000")]))
    before = _checkin(c, a1, "SYN-PN-1")
    assert before["dpins"] == []
    body = {"hwid": GPU_PIN, "version": "31.0.15.1000", "name": "Synthetic GPU", "scope": "ring", "target": "ring1"}
    assert c.post("/api/drivers/pins", json=body, headers=op).status_code == 403
    for bad in ({"hwid": "abc"}, {"scope": "x"}, {"scope": "ring", "target": "nope"}, {"scope": "pc", "target": "nope"}):
        assert c.post("/api/drivers/pins", json=dict(body, **bad), headers=h).status_code == 400, bad
    pid = c.post("/api/drivers/pins", json=body, headers=h).json()["id"]
    assert c.post("/api/drivers/pins", json=body, headers=h).status_code == 409
    after = _checkin(c, a1, "SYN-PN-1")
    assert after["dpins"] == [{"id": pid, "hwid": GPU_PIN, "ver": "31.0.15.1000"}]
    assert after["rules_hash"] != before["rules_hash"]               # 해시가 바뀌어 에이전트가 숨김 규칙을 다시 적용
    assert _checkin(c, a2, "SYN-PN-2")["dpins"] == []                # 다른 그룹은 대상 아님
    rows = c.get("/api/drivers/pins", headers=op).json()["rows"]
    assert rows[0]["devices"] == 1 and rows[0]["drift"] == 1         # 고정 버전과 다른 장치 1대
    assert c.get("/api/drivers/summary", headers=h).json()["pin_drift"] == 1
    assert c.delete(f"/api/drivers/pins/{pid}", headers=h).status_code == 200
    assert _checkin(c, a1, "SYN-PN-1")["rules_hash"] == before["rules_hash"]


def test_server_rollback_command_pin_and_result(api):
    c, h, main = api
    op = _operator(c)
    a1, _ = _enroll(c, h, "SYN-RB-1"), _enroll(c, h, "SYN-RB-OLD", "1.6.0")
    _checkin(c, a1, "SYN-RB-1", drivers=_inv([_dev("GPU-1", GPU, "31.0.15.2000"),
                                               _dev("NIC-1", NIC, "1.0.0.0", inf="oem3.inf", cls="Net")]))
    req = {"machine_id": "SYN-RB-1", "device_id": "GPU-1", "pin_after": True}
    assert c.post("/api/drivers/rollback", json=req, headers=op).status_code == 403
    assert c.post("/api/drivers/rollback", json=dict(req, machine_id="SYN-RB-OLD"), headers=h).status_code == 400
    assert c.post("/api/drivers/rollback", json=dict(req, device_id="NIC-1"), headers=h).status_code == 409
    r = c.post("/api/drivers/rollback", json=req, headers=h).json()
    assert r["to_ver"] == "31.0.15.1000" and r["pin_id"]
    assert c.post("/api/drivers/rollback", json=req, headers=h).status_code == 409      # 진행 중
    ctl = _checkin(c, a1, "SYN-RB-1")
    cmd = [x for x in ctl["commands"] if x["type"] == "drv_rollback"][0]
    assert cmd["payload"]["from_inf"] == "oem12.inf" and cmd["payload"]["ref"] == r["action_id"]
    assert ctl["dpins"][0]["ver"] == "31.0.15.1000"                  # 롤백한 버전을 이 PC에 고정
    _checkin(c, a1, "SYN-RB-1", results=[{"type": "drv_rollback", "ok": True, "ref": r["action_id"],
                                           "out": "31.0.15.2000 → 31.0.15.1000 (oem7.inf)"}])
    acts = c.get("/api/drivers/actions", headers=op).json()["rows"]
    assert acts[0]["state"] == "done" and acts[0]["to_ver"] == "31.0.15.1000"
    assert any("드라이버 롤백 완료" in t for t in _notes(c, h))
    pcv = c.get("/api/drivers/pc/SYN-RB-1", headers=op).json()
    assert pcv["actions"][0]["state"] == "done" and pcv["devices"][0]["pin"]["ver"] == "31.0.15.1000"


def test_server_driver_package_upload_deploy_and_detect(api):
    c, h, main = api
    op = _operator(c)
    ah = _enroll(c, h, "SYN-PK-1")

    def up(data, name="syn_driver.zip"):
        return c.post("/api/packages/upload", content=data,
                      headers=dict(h, **{"X-File-Name": name, "Content-Type": "application/octet-stream"}))

    assert "경로" in up(_zip({"../x.inf": INF, "a.cat": "c"})).json()["detail"]
    assert "카탈로그" in up(_zip({"a.inf": INF})).json()["detail"]
    assert "zip" in up(b"not a zip at all").json()["detail"]
    r = up(_zip({"syn/syn.inf": INF.encode("utf-16"), "syn/syn.cat": b"CAT", "syn/syn.sys": b"SYS"})).json()
    assert r["kind"] == "driver" and r["drv"]["version"] == "31.0.15.2000" and r["drv"]["provider"] == "Synthetic Graphics"
    assert r["drv"]["cls"] == "Display" and r["drv"]["infs"] == ["syn.inf"]
    pid = c.post("/api/packages", json={"upload_id": r["upload_id"], "name": "Synthetic GPU Driver",
                                        "version": r["drv"]["version"], "publisher": r["drv"]["provider"],
                                        "self_service": True}, headers=h).json()["id"]
    assert all(p["kind"] != "driver" for p in c.get("/api/packages", headers=h).json()["packages"])  # 프로그램 목록과 분리
    pk = c.get("/api/packages?kind=driver", headers=h).json()["packages"]
    assert pk[0]["id"] == pid and pk[0]["self_service"] is False and pk[0]["installed_count"] == 0
    assert c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["SYN-PK-1"], "action": "install"},
                  headers=op).status_code == 403
    assert c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["SYN-PK-1"], "action": "uninstall"},
                  headers=h).status_code == 400
    _enroll(c, h, "SYN-PK-OLD", "1.6.0")
    dep = c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["SYN-PK-1", "SYN-PK-OLD"], "action": "install"},
                 headers=h).json()
    assert dep["sent"] + len(dep["queued"]) == 1 and dep["skipped"] == ["PC-SYN-PK-OLD(에이전트 1.7 미만)"]
    cmd = [x for x in _checkin(c, ah, "SYN-PK-1")["commands"] if x["type"] == "pkg_install"][0]
    signed = json.loads(base64.b64decode(cmd["payload"]["signed"]))
    assert signed["kind"] == "driver" and signed["filename"] == "syn_driver.zip"
    assert c.get("/api/agent/catalog", headers=ah).json()["items"] == []   # 설치 센터에 공개하지 않음
    _checkin(c, ah, "SYN-PK-1", drivers=_inv([_dev("GPU-1", GPU, "31.0.15.2000")]))
    st = c.get(f"/api/packages/{pid}/status", headers=h).json()["rows"]
    assert st[0]["installed"] and st[0]["installed_version"] == "31.0.15.2000"
    assert c.get("/api/packages?kind=driver", headers=h).json()["packages"][0]["installed_count"] == 1
