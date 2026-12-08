"""v3.0 P5 — 하드웨어 자산 시험

실행:  python -m pytest tests/hw -q
- 에이전트: PowerShell 결과 정규화(이동식 디스크 제외·RAM 합계), 디스크 판정(마모·온도·오류·Windows 상태),
            TPM/BitLocker/Secure Boot 해석, Win11 준비도, 해시 안정성(온도·사용 시간 변화 무시)
- 에이전트: 작업자 수집 → 해시가 같으면 보고하지 않음(INV-1), hw_scan 명령, 보고 성공 후 전송 해시 기록
- 서버: 첫 보고는 기준(알림 없음), RAM·디스크·메인보드 변경 감지·알림, BIOS 변경은 이력만, 디스크 경고 알림,
        요약·자산·디스크·보안 조회, 변경 확인(운영자 가능), 재수집 명령(1.8 미만 제외), xlsx 내보내기(openpyxl 로 검증)
- 모든 PC·시리얼·모델은 시험용 합성 데이터
"""
import base64
import io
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


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


def raw_hw(ram=(("DIMM0", 8), ("DIMM1", 8)), disks=None, board="SYN-BOARD-0001", bios="1.02", build="19045",
           tpm_spec="2.0, 0, 1.59", sb="on", bl=(1, 1), appr=None):
    """합성 PowerShell 결과"""
    if disks is None:
        disks = [{"model": "Synthetic NVMe 512", "serial": "SYN-NVME-0001", "media": "SSD", "bus": "NVMe",
                  "bytes": 512e9, "health": "Healthy", "wear": 3, "temp": 38, "temp_max": 70, "hours": 1200,
                  "rerr": 0, "werr": 0},
                 {"model": "Synthetic USB Stick", "serial": "SYN-USB-1", "media": "Unspecified", "bus": "USB",
                  "bytes": 32e9, "health": "Healthy"}]
    return {"sys": {"mfr": "Synthetic Corp", "model": "SynBook 14", "family": "SynBook", "ram_bytes": 17e9,
                    "serial": "SYN-BIOS-SN-01", "bios_vendor": "SynBIOS", "bios_version": bios,
                    "bios_date": "2026-01-10", "board_mfr": "Synthetic Corp", "board_product": "SB14-MB",
                    "board_serial": board, "os": "Microsoft Windows 10 Pro", "os_build": build, "os_ver": f"10.0.{build}",
                    "firmware": "UEFI"},
            "cpu": {"name": "Synthetic CPU 8C  @ 3.0GHz", "cores": 8, "threads": 16},
            "mem": [{"slot": s, "bank": "BANK", "bytes": g * 1024 ** 3, "mfr": "SynRAM", "part": f"SR{g}G",
                     "serial": f"SYN-RAM-{s}-{g}", "speed": 3200} for s, g in ram],
            "disks": disks,
            "tpm": {"enabled": True, "activated": True, "spec": tpm_spec, "mfr_ver": "1.0"} if tpm_spec else None,
            "sb": sb, "bl": {"prot": bl[0], "conv": bl[1]} if bl else None,
            "appr": appr if appr is not None else [{"key": "NI22H2", "red": ""}]}


@pytest.fixture()
def hw_mod(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    _purge(["hw_inv", "config", "agent_log"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import hw_inv

    yield hw_inv
    _purge(["hw_inv", "config", "agent_log"])


# ====================================================================== 에이전트
def test_normalize_disks_security_and_hash(hw_mod):
    H = hw_mod
    inv = H.normalize(raw_hw())
    assert [d["model"] for d in inv["disks"]] == ["Synthetic NVMe 512"]       # USB 이동식은 제외
    d = inv["disks"][0]
    assert d["gb"] == 512 and d["status"] == "ok" and d["wear"] == 3
    assert inv["ram"]["total_gb"] == 16.0 and len(inv["ram"]["slots"]) == 2
    assert inv["cpu"] == {"name": "Synthetic CPU 8C @ 3.0GHz", "count": 1, "cores": 8, "threads": 16}
    sec = inv["security"]
    assert sec["tpm"]["version"] == "2.0" and sec["secure_boot"] == "on" and sec["bitlocker"] == "on"
    assert inv["win11"]["state"] == "ready"
    # 온도·사용 시간만 바뀌면 해시가 같다, 마모율이 바뀌면 다르다
    r2 = raw_hw()
    r2["disks"][0].update(temp=45, hours=1300)
    assert H.normalize(r2)["hash"] == inv["hash"]
    r2["disks"][0]["wear"] = 4
    assert H.normalize(r2)["hash"] != inv["hash"]
    # 숫자 코드로 온 경우 (MediaType 4 = SSD, BusType 17 = NVMe / 7 = USB, HealthStatus 1 = Warning)
    r4 = raw_hw()
    r4["disks"][0].update(media=4, bus=17, health=1)
    r4["disks"][1].update(bus=7)
    d4 = H.normalize(r4)["disks"]
    assert len(d4) == 1 and (d4[0]["media"], d4[0]["bus"], d4[0]["status"]) == ("SSD", "NVMe", "warning")
    # 단일 값(배열 아님)도 받아들인다 (ConvertTo-Json 이 원소 1개 배열을 풀어버리는 경우)
    r3 = raw_hw()
    r3["mem"] = r3["mem"][0]
    r3["disks"] = r3["disks"][0]
    assert H.normalize(r3)["ram"]["total_gb"] == 8.0 and len(H.normalize(r3)["disks"]) == 1


def test_disk_status_rules(hw_mod):
    H = hw_mod
    base = {"health": "Healthy", "wear": 10, "temp": 40, "rerr": 0, "werr": 0}
    assert H.disk_status(base)[0] == "ok"
    assert H.disk_status(dict(base, wear=85)) == ("warning", "마모율 85%")
    assert H.disk_status(dict(base, temp=72))[0] == "warning"
    assert H.disk_status(dict(base, health="Warning"))[0] == "warning"
    assert H.disk_status(dict(base, rerr=2))[0] == "unhealthy"
    assert H.disk_status(dict(base, health="Unhealthy"))[0] == "unhealthy"
    assert H.disk_status({"health": ""})[0] == "unknown"


def test_security_and_win11_readiness(hw_mod):
    H = hw_mod
    assert H.bitlocker_state({"prot": 0, "conv": 0}) == "off"
    assert H.bitlocker_state({"prot": 0, "conv": 1}) == "suspended"
    assert H.bitlocker_state({"prot": 0, "conv": 2}) == "encrypting"
    assert H.bitlocker_state(None) == "unknown"
    inv = H.normalize(raw_hw(tpm_spec="1.2, 2, 3", sb="unsupported"))
    w = inv["win11"]
    assert w["state"] == "not_ready"
    assert {c["key"] for c in w["checks"] if c["ok"] is False} == {"tpm", "uefi"}
    assert inv["system"]["firmware"] == "Legacy" and H.normalize(raw_hw())["system"]["firmware"] == "UEFI"
    assert H.normalize(raw_hw(tpm_spec=None))["security"]["tpm"]["present"] is False
    assert H.normalize(raw_hw(build="26100"))["win11"]["state"] == "using"
    cpu = H.normalize(raw_hw(appr=[{"key": "GE24H2", "red": "CpuFms"}]))["win11"]
    assert cpu["state"] == "not_ready" and cpu["appraiser"]
    assert H.normalize(raw_hw(appr=[]))["win11"]["state"] == "unknown"   # CPU 평가 정보 없음 → 판단 보류
    assert H.normalize(raw_hw(ram=(("DIMM0", 2),)))["win11"]["state"] == "not_ready"


def test_collect_off_windows_and_worker(tmp_path, monkeypatch):
    fake = make_fake_winreg()
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["worker", "reg_engine", "reg_rules", "wua_com", "wu_jobs", "config", "pkg_engine", "transport",
            "agent_log", "task_status", "identity", "endpoint_telemetry", "dlp_audit", "wua_engine", "usb_control",
            "usb_code", "user_pipe", "wmi_inv", "hw_inv"]
    _purge(mods)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import hw_inv
    import worker

    assert hw_inv.collect() is None                                   # Windows 가 아니면 수집하지 않음
    assert tuple(int(x) for x in worker.AGENT_VER.split(".")) >= (1, 8, 0)
    monkeypatch.setattr(worker, "HW_STATE_FILE", str(tmp_path / "hw_state.json"))
    w = worker.AgentWorker(threading.Event())
    inv = hw_inv.normalize(raw_hw())
    monkeypatch.setattr(hw_inv, "collect", lambda: inv)
    w._hw_scan("시험")
    assert w.hw_pending is inv and w.wake_event.is_set()
    assert json.loads((tmp_path / "hw_state.json").read_text())["last_scan"] > 0
    w.hw_state["sent_hash"], w.hw_pending = inv["hash"], None
    w._hw_scan("시험")
    assert w.hw_pending is None                                       # 해시가 같으면 보내지 않음 (INV-1)
    w._run_command({"type": "hw_scan", "payload": {}})
    assert w.hw_event.is_set()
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
        c.post("/api/auth/password", json={"current_password": temp, "new_password": "Qa-Synthetic!2026hw"},
               headers={"X-Session-Token": tok})
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026hw"}).json()["token"]
        yield c, {"X-Session-Token": tok}, main
    _purge(["app"])


def _enroll(c, h, mid, ver="1.8.0"):
    token = (mid.replace("-", "") * 8)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 10 Pro",
                                         "os_build": "22H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": "ring1"}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver="1.8.0", **extra):
    r = c.post("/api/agents/checkin", json={"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra},
               headers=ah)
    assert r.status_code == 200, r.text
    return json.loads(base64.b64decode(r.json()["control"]["signed"]))


def _operator(c):
    from app import accounts

    accounts.create_account("qa.hwop", "operator", "qa", "Qa-Operator!2026hw")
    t = c.post("/api/auth/login", json={"username": "qa.hwop", "password": "Qa-Operator!2026hw"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026hw", "new_password": "Qa-Operator!2026hw-b"},
           headers={"X-Session-Token": t})
    return {"X-Session-Token": c.post("/api/auth/login", json={"username": "qa.hwop",
                                                               "password": "Qa-Operator!2026hw-b"}).json()["token"]}


def _notes(c, h):
    n = c.get("/api/notifications", headers=h).json()
    n = n.get("rows", n) if isinstance(n, dict) else n
    return [x.get("title", "") for x in n]


def _inv(**kw):
    sys.path.insert(0, os.path.join(ROOT, "agent"))
    _purge(["hw_inv", "agent_log"])
    import hw_inv

    return hw_inv.normalize(raw_hw(**kw))


def test_server_baseline_changes_alerts_and_ack(api):
    c, h, _ = api
    ah = _enroll(c, h, "hw-01")
    _checkin(c, ah, "hw-01", hw=_inv())
    assert not [t for t in _notes(c, h) if t.startswith(("하드웨어 변경", "디스크 경고"))]  # 첫 보고는 기준
    assert c.get("/api/hardware/changes", headers=h).json()["items"] == []
    # RAM 증설 + 디스크 교체 + BIOS 업데이트
    bad = [{"model": "Synthetic SSD 1T", "serial": "SYN-SSD-0002", "media": "SSD", "bus": "SATA", "bytes": 1e12,
            "health": "Healthy", "wear": 91, "temp": 41, "rerr": 0, "werr": 0}]
    _checkin(c, ah, "hw-01", hw=_inv(ram=(("DIMM0", 8), ("DIMM1", 8), ("DIMM2", 16)), disks=bad, bios="1.05"))
    ch = c.get("/api/hardware/changes", headers=h).json()["items"]
    kinds = {x["kind"]: x for x in ch}
    assert set(kinds) == {"ram", "disk", "bios"}
    assert kinds["ram"]["before"] == "16GB (8GB×2)" and kinds["ram"]["after"] == "32GB (8GB×2 + 16GB)"
    assert kinds["disk"]["after"] == "Synthetic SSD 1T 1TB"
    assert "Synthetic NVMe 512" in kinds["disk"]["before"] and "Synthetic SSD 1T" in kinds["disk"]["after"]
    assert not kinds["bios"]["alert"]                                   # BIOS 는 이력만
    notes = _notes(c, h)
    assert "하드웨어 변경: PC-hw-01" in notes and "디스크 경고: PC-hw-01" in notes
    s = c.get("/api/hardware/summary", headers=h).json()
    assert s["reported"] == 1 and s["disk_warn"] == 1 and s["changes_open"] == 2
    # 메인보드 교체
    _checkin(c, ah, "hw-01", hw=_inv(ram=(("DIMM0", 8), ("DIMM1", 8), ("DIMM2", 16)), disks=bad, bios="1.05",
                                     board="SYN-BOARD-0099"))
    ch = c.get("/api/hardware/changes?open_only=true", headers=h).json()["items"]
    assert any(x["kind"] == "board" and "SYN-BOARD-0099" in x["after"] for x in ch)
    # 운영자도 확인 처리 가능
    op = _operator(c)
    r = c.post("/api/hardware/changes/ack", json={"ids": [x["id"] for x in ch], "note": "증설 확인"}, headers=op)
    assert r.status_code == 200 and r.json()["acked"] == len(ch)
    assert c.get("/api/hardware/changes?open_only=true", headers=h).json()["items"] == []
    assert c.get("/api/hardware/summary", headers=op).json()["changes_open"] == 0
    assert c.post("/api/hardware/changes/ack", json={"ids": []}, headers=h).status_code == 400
    pc = c.get("/api/hardware/pc/hw-01", headers=op).json()
    assert pc["hw"] and pc["asset_key"] == "SYN-BOARD-0099" and pc["disk_status"] == "warning"
    assert pc["changes"][0]["acked_by"] == "qa.hwop"


def test_server_assets_disks_security_scan_and_xlsx(api):
    c, h, main = api
    a1 = _enroll(c, h, "hw-11")
    a2 = _enroll(c, h, "hw-12")
    _enroll(c, h, "hw-13", ver="1.7.0")
    _checkin(c, a1, "hw-11", hw=_inv())
    _checkin(c, a2, "hw-12", hw=_inv(board="Default string", bios="1.01", tpm_spec="1.2, 2, 3", bl=(0, 0)))
    r = c.get("/api/hardware/assets", headers=h).json()
    by = {x["machine_id"]: x for x in r["items"]}
    assert by["hw-11"]["asset_key"] == "SYN-BOARD-0001"
    assert by["hw-12"]["asset_key"] == "SYN-BIOS-SN-01"                 # 메인보드 S/N 이 자리표시면 BIOS S/N
    assert by["hw-11"]["dup_key"] is False and by["hw-12"]["dup_key"] is False
    assert r["models"][0]["count"] == 2 and {b["ver"] for b in r["models"][0]["bios"]} == {"1.02", "1.01"}
    assert [m["machine_id"] for m in r["missing"]] == ["hw-13"] and r["missing"][0]["legacy"]
    sec = {x["machine_id"]: x for x in c.get("/api/hardware/security", headers=h).json()["items"]}
    assert sec["hw-12"]["win11"] == "not_ready" and "TPM 2.0" in sec["hw-12"]["fails"]
    assert sec["hw-12"]["bitlocker"] == "off" and sec["hw-11"]["tpm"] == "2.0"
    dk = c.get("/api/hardware/disks", headers=h).json()["items"]
    assert len(dk) == 2 and all(d["status"] == "ok" for d in dk)
    # 재수집: 1.8 미만은 제외
    s = c.post("/api/hardware/scan", json={}, headers=_operator(c)).json()
    assert s["sent"] == 2 and s["skipped"] == 1
    ctl = _checkin(c, a1, "hw-11")
    assert "hw_scan" in json.dumps(ctl, ensure_ascii=False)
    # 엑셀
    x = c.get("/api/hardware/export.xlsx", headers=h)
    assert x.status_code == 200 and "spreadsheetml" in x.headers["content-type"]
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(x.content))
    assert wb.sheetnames == ["자산 대장", "모델·BIOS 집계", "디스크 건강", "변경 이력", "미수집 PC"]
    rows = list(wb["자산 대장"].iter_rows(values_only=True))
    assert rows[0][0] == "PC 이름" and len(rows) == 3
    assert {r[3] for r in rows[1:]} == {"SYN-BOARD-0001", "SYN-BIOS-SN-01"}
    assert list(wb["미수집 PC"].iter_rows(values_only=True))[1][0] == "PC-hw-13"
    assert c.get("/api/hardware/export.xlsx").status_code in (401, 403)
    # 잘못된 보고는 무시
    _checkin(c, a1, "hw-11", hw={"hash": "x"})
    assert c.get("/api/hardware/summary", headers=h).json()["reported"] == 2
