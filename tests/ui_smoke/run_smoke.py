"""콘솔 화면 스모크 테스트 실행기 (Windows / Linux 공용)

하는 일
 1) frontend 를 임시 폴더로 빌드 (backend/static 은 건드리지 않음)
 2) backend/app 을 임시 폴더에 복사해 테스트 서버를 127.0.0.1:15570 에 띄움 (실사용 DB와 분리)
 3) 합성 테스트 데이터(가상 PC 5대, KB 규칙, 배포 그룹)를 넣음 — 실제 PC·사용자 정보 아님
 4) smoke.js 로 모든 화면을 돌며 텍스트를 기록하고 baseline.json 과 비교

사용법 (프로젝트 루트에서)
  python tests/ui_smoke/run_smoke.py                    # 기준과 비교 (다르면 종료 코드 1)
  python tests/ui_smoke/run_smoke.py --update-baseline  # 화면을 의도적으로 바꾼 뒤 기준 갱신

준비물: Python 패키지(backend/requirements.txt), Node.js,
        tests/ui_smoke 에서 `npm install` 후 `npx playwright install chromium`
"""
import argparse
import difflib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
PORT = 15570
BASE = f"http://127.0.0.1:{PORT}"
ADMIN_PW = "SmokeTest!2026"
BASELINE = os.path.join(HERE, "baseline.json")
NPX = "npx.cmd" if os.name == "nt" else "npx"


def call(path, body=None, token="", headers=None, method=None):
    req = urllib.request.Request(
        BASE + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-Session-Token": token, **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")


def wait_ready(timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if call("/api/health").get("ready"):
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("테스트 서버가 준비되지 않았습니다.")


def seed(srv_dir):
    """합성 데이터 시드"""
    with open(os.path.join(srv_dir, "initial_admin_password.txt"), encoding="utf-8") as f:
        temp_pw = [l.split(": ", 1)[1].strip() for l in f if "임시" in l][0]
    t = call("/api/auth/login", {"username": "admin", "password": temp_pw})["token"]
    call("/api/auth/password", {"current_password": temp_pw, "new_password": ADMIN_PW}, t)
    for i in range(1, 6):
        call("/api/agents/register", {"machine_id": f"SYN-{i}", "hostname": f"PC-SAMPLE-{i:02d}",
                                      "os_name": "Windows 11 Pro", "os_build": "25H2 (26200.100)",
                                      "agent_token": f"tok{i}" * 8})
    for i in (1, 2, 3):
        call(f"/api/agents/SYN-{i}/decision", {"approve": True, "ring": "ring1" if i < 3 else "ring0"}, t)
    call("/api/agents/SYN-4/decision", {"approve": False}, t)
    for i in (1, 2, 3):
        call("/api/agents/checkin", {
            "hostname": f"PC-SAMPLE-{i:02d}", "hotfix": "KB5000001",
            "updates": [{"kb": "KB5099999", "title": "2026-11 누적 업데이트 (합성)", "size": 104857600, "hid": False}],
            "history": [{"id": "u1", "kb": "KB5000001", "title": "합성 이력", "date": "2026-11-10T10:00:00", "rc": 2, "op": 1}],
        }, headers={"X-Machine-ID": f"SYN-{i}", "X-Agent-Token": f"tok{i}" * 8})
    call("/api/rules", {"kb": "KB5011111", "ring": "*", "action": "block", "note": "합성 규칙"}, t)
    call("/api/rings", {"ring": "ring-test", "copy_from": "ring1"}, t)
    # 합성 설치 파일 1개 등록 (실제 프로그램 아님, 내용은 고정된 더미 바이트)
    # 업로드 형식 검사(PE 헤더)를 통과하는 최소 헤더 + 고정 더미 바이트 (실행 가능한 프로그램 아님)
    dummy = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + b"AURORA-SMOKE-DUMMY-INSTALLER" * 1000
    req = urllib.request.Request(BASE + "/api/packages/upload", data=dummy,
                                 headers={"X-Session-Token": t, "X-File-Name": "SampleTool-1.2.0-setup.exe",
                                          "Content-Type": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=15) as r:
        up = json.loads(r.read())
    pkg = call("/api/packages", {"upload_id": up["upload_id"], "name": "SampleTool", "version": "1.2.0",
                                 "install_args": "/S", "detect_name": "SampleTool", "description": "합성 설명",
                                 "self_service": True, "self_approval": True}, t)
    # 설치 센터 승인 대기 요청 1건 (합성 PC SYN-2)
    call(f"/api/agent/catalog/{pkg['id']}/request", {"user": "synthetic.user"},
         headers={"X-Machine-ID": "SYN-2", "X-Agent-Token": "tok2" * 8})
    # 장치 보안 합성 기록: SYN-3 읽기 전용, SYN-1 저장장치 연결·차단·파일 쓰기
    call("/api/agents/SYN-3/usb-storage", {"mode": "readonly"}, t, method="PUT")
    call("/api/agents/checkin", {
        "hostname": "PC-SAMPLE-01", "board_serial": "SYN-BOARD-0001",
        "endpoint_events": [
            {"uid": "syn-ev-1", "category": "removable_storage", "event": "connected", "ts": time.time() - 120,
             "details": {"kind": "usb_disk", "model": "합성 USB 메모리", "serial": "SYN-USB-1", "size_gb": 32, "drives": "E:"}},
            {"uid": "syn-ev-2", "category": "file_transfer", "event": "write", "ts": time.time() - 60,
             "details": {"path": "E:\\합성\\report.docx", "file_name": "report.docx", "drive": "E:",
                         "device": "합성 USB 메모리", "user": "SYN\\user01", "process": "explorer.exe", "count": 2}},
        ],
    }, headers={"X-Machine-ID": "SYN-1", "X-Agent-Token": "tok1" * 8})
    # v3.0 P1 합성 데이터 (SYN-1 = 에이전트 1.4.0): UpdateID 가 있는 대기 업데이트 + KB 없는 합성 드라이버,
    # 드라이버 설치 작업 1건과 그 실패 결과 보고 (실제 업데이트·드라이버 아님)
    syn1 = {"X-Machine-ID": "SYN-1", "X-Agent-Token": "tok1" * 8}
    upd = [
        {"id": "5f0c0000-0000-4000-8000-000000000001", "kb": "KB5099999", "title": "2026-11 누적 업데이트 (합성)",
         "size": 104857600, "hid": False, "rb": True, "cat": "Security Updates"},
        {"id": "5f0c0000-0000-4000-8000-000000000002", "kb": "", "title": "Synthetic Corp - Display - 31.0.0.1 (합성 드라이버)",
         "size": 20971520, "hid": False, "cat": "Drivers", "drv": True},
    ]
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-01", "agent_ver": "1.5.0", "ack_supported": True,
                                 "updates": upd}, headers=syn1)
    call("/api/wu/jobs", {"machine_ids": ["SYN-1"], "mode": "selected", "update_ids": [upd[1]["id"]]}, t)
    jid = call("/api/wu/jobs?machine_id=SYN-1", None, t)["jobs"][0]["id"]
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-01", "agent_ver": "1.5.0", "ack_supported": True,
                                 "wu_jobs": [{"job_id": jid, "rev": 5, "state": "failed", "progress": 100,
                                              "detail": "설치 성공 0건, 실패 1건 (합성)",
                                              "results": [{"uid": upd[1]["id"], "kb": "", "title": upd[1]["title"],
                                                           "drv": True, "phase": "install", "rc": 4,
                                                           "hr": "0x80070643"}]}]}, headers=syn1)
    # v3.0 P2 합성 데이터 (SYN-1 = 에이전트 1.5.0): 준수 현황 보고, PC에서 바뀐 값을 되돌린 기록,
    # PC 전용 정책 1건, 값 조회 1건과 응답 (합성 SID·계정, 실제 PC 값 아님)
    wu_path = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate"
    desk = "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop"
    sid = "S-1-5-21-1000-2000-3000-1001"
    call("/api/agents/checkin", {
        "hostname": "PC-SAMPLE-01", "agent_ver": "1.5.0", "ack_supported": True,
        "reg_compliance": {"hash": "syn", "sig": "syn-1", "items": [
            {"key": f"HKLM\\{wu_path}\\DeferQualityUpdates".upper(), "hive": "HKLM", "path": wu_path,
             "name": "DeferQualityUpdates", "state": "reapplied", "drifts": 2},
            {"key": f"HKLM\\{wu_path}\\ExcludeWUDriversInQualityUpdate".upper(), "hive": "HKLM", "path": wu_path,
             "name": "ExcludeWUDriversInQualityUpdate", "state": "compliant"},
            {"key": f"HKCU\\{desk}\\ScreenSaveTimeOut".upper(), "hive": "HKCU", "path": desk,
             "name": "ScreenSaveTimeOut", "state": "pending"}]},
        "reg_changes": [{"cid": "syn-drift-1", "ts": time.time() - 30, "source": "drift", "policy_hash": "syn",
                         "path": wu_path, "name": "DeferQualityUpdates", "op": "set", "old_exists": True,
                         "old_type": 4, "old_value": 0, "new_exists": True, "new_type": 4, "new_value": 1}],
    }, headers=syn1)
    call("/api/reg/pc/SYN-1", {"items": [{"hive": "HKCU", "path": desk, "name": "ScreenSaveTimeOut",
                                          "type": "SZ", "value": "300"}]}, t, method="PUT")
    q = call("/api/reg/queries", {"hive": "HKCU", "path": desk, "name": "ScreenSaveTimeOut", "ring": "ring1"}, t)
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-01", "agent_ver": "1.5.0", "ack_supported": True,
                                 "results": [{"type": "reg_query", "ok": True, "qid": q["id"], "out": "",
                                              "values": [{"sid": sid, "user": "SYN\\user01", "exists": True,
                                                          "type": "SZ", "value": "300"}]}]}, headers=syn1)
    # v3.0 P3 합성 데이터 (SYN-2 = 에이전트 1.6.0): ring1 그룹 정책 '차단', 승인 USB 1건, SYN-1 콘솔 임시 허용,
    # SYN-2 의 USB 사용 요청 1건·연결/승인 USB/변조/외부 차단 의심 기록·장치 판정 보고, 오프라인 코드 발급 1건
    # (합성 VID·PID·시리얼·계정, 실제 장치 아님)
    syn2 = {"X-Machine-ID": "SYN-2", "X-Agent-Token": "tok2" * 8}
    call("/api/usb/policies/ring1", {"mode": "block"}, t, method="PUT")
    call("/api/usb/allowlist", {"vid": "0781", "pid": "5581", "serial": "SYNUSB0001", "label": "합성 보안 USB 01",
                                "mode": "allow", "scope": "all", "note": "합성 데이터"}, t)
    call("/api/usb/grants", {"machine_ids": ["SYN-1"], "mode": "readonly", "minutes": 240, "reason": "합성 감사 자료 확인"}, t)
    dev_ok = {"kind": "usb_disk", "model": "합성 보안 USB 01", "size_gb": 32, "drives": "F:", "vid": "0781",
              "pid": "5581", "usb_serial": "SYNUSB0001"}
    dev_x = {"kind": "usb_disk", "model": "합성 개인 USB", "size_gb": 64, "drives": "", "vid": "1234", "pid": "ABCD",
             "usb_serial": "SYNPERSONAL9"}
    now = time.time()
    call("/api/agents/checkin", {
        "hostname": "PC-SAMPLE-02", "agent_ver": "1.6.0", "ack_supported": True,
        "usb_requests": [{"rid": "syn-req-1", "mode": "readonly", "minutes": 240, "reason": "합성 고객사 발표 자료 수령",
                          "user": "SYN\\user02", "ts": now - 300}],
        "usb_state": {"mode": "block", "devices": [dict(dev_ok, label=dev_ok["model"], decision="allowed", why="allowlist:a1"),
                                                   dict(dev_x, label=dev_x["model"], decision="blocked", why="policy")]},
        "endpoint_events": [
            {"uid": "syn-usb-1", "category": "removable_storage", "event": "allowlisted", "ts": now - 240,
             "details": dict(dev_ok, decision="allowed", why="allowlist:a1")},
            {"uid": "syn-usb-2", "category": "removable_storage", "event": "blocked", "ts": now - 200,
             "details": dict(dev_x, decision="blocked", why="policy")},
            {"uid": "syn-usb-3", "category": "removable_storage", "event": "tamper", "ts": now - 100,
             "details": {"what": "policy", "key": "SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices",
                         "name": "Deny_All"}},
            {"uid": "syn-usb-4", "category": "removable_storage", "event": "external", "ts": now - 60,
             "details": dict(dev_ok, what="device_error", code=43, label=dev_ok["model"])},
        ],
    }, headers=syn2)
    call("/api/usb/offline-codes", {"machine_id": "SYN-2", "mode": "allow", "minutes": 120, "reason": "합성 출장 현장 점검"}, t)
    # v3.0 P4 합성 데이터 (SYN-2 = 에이전트 1.7.0): 드라이버 인벤토리 2회(두 번째에 문제 장치 발생), 저장소 이전 버전,
    # 버전 고정 1건, 롤백 1건과 결과, 드라이버 zip 1개 등록 (합성 하드웨어 ID·버전, 실제 드라이버 아님)
    gpu, nic = "PCI\\VEN_1AF4&DEV_1050&SUBSYS_00011AF4&REV_01", "PCI\\VEN_8086&DEV_15F3&SUBSYS_00008086&REV_03"

    def dev(i, hwid, ver, inf, name, cls, provider, problem=0, inbox=False):
        return {"id": i, "name": name, "cls": cls, "hwid": hwid, "mfr": "Synthetic", "provider": provider, "ver": ver,
                "date": "2026-03-15", "inf": inf, "signed": True, "signer": "Synthetic Signer", "inbox": inbox,
                "problem": problem}
    store = [{"inf": "oem12.inf", "orig": "syn_disp.inf", "provider": "합성 그래픽스", "cls": "Display",
              "ver": "31.0.15.2000", "date": "2026-03-15"},
             {"inf": "oem7.inf", "orig": "syn_disp.inf", "provider": "합성 그래픽스", "cls": "Display",
              "ver": "31.0.15.1000", "date": "2025-11-01"}]
    devs = [dev("SYN-GPU-2", gpu, "31.0.15.2000", "oem12.inf", "합성 디스플레이 어댑터", "Display", "합성 그래픽스"),
            dev("SYN-NIC-2", nic, "1.2.0.0", "oem3.inf", "합성 이더넷 어댑터", "Net", "합성 네트웍스"),
            dev("SYN-ROOT-2", "ACPI\\PNP0A08", "10.0.26100.1", "machine.inf", "PCI Express 루트 컴플렉스", "System",
                "Microsoft", inbox=True)]
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.7.0", "ack_supported": True,
                                 "drivers": {"hash": "syn-d1", "devices": devs, "store": store}}, headers=syn2)
    devs[1]["problem"] = 43
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.7.0", "ack_supported": True,
                                 "drivers": {"hash": "syn-d2", "devices": devs, "store": store}}, headers=syn2)
    call("/api/drivers/pins", {"hwid": "PCI\\VEN_8086&DEV_15F3", "version": "1.1.0.0", "name": "합성 이더넷 어댑터",
                               "scope": "ring", "target": "ring1", "note": "합성 고정"}, t)
    rb = call("/api/drivers/rollback", {"machine_id": "SYN-2", "device_id": "SYN-GPU-2", "pin_after": True}, t)
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.7.0", "ack_supported": True,
                                 "results": [{"type": "drv_rollback", "ok": True, "ref": rb["action_id"],
                                              "out": "31.0.15.2000 → 31.0.15.1000 (oem7.inf)"}]}, headers=syn2)
    # 롤백 후 에이전트가 다시 수집해 보낸 인벤토리 (이전 버전으로 바뀌고 새 패키지는 저장소에서 빠짐)
    devs[0].update(ver="31.0.15.1000", inf="oem7.inf", date="2025-11-01")
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.7.0", "ack_supported": True,
                                 "drivers": {"hash": "syn-d3", "devices": devs, "store": store[1:]}}, headers=syn2)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as z:
        z.writestr("syn/syn_net.inf", "[Version]\nClass=Net\nProvider=%P%\nDriverVer=05/01/2026,1.3.0.0\n"
                                      "[Strings]\nP=\"합성 네트웍스\"\n")
        z.writestr("syn/syn_net.cat", b"AURORA-SMOKE-DUMMY-CATALOG")
        z.writestr("syn/syn_net.sys", b"AURORA-SMOKE-DUMMY-SYS")
    req = urllib.request.Request(BASE + "/api/packages/upload", data=zbuf.getvalue(),
                                 headers={"X-Session-Token": t, "X-File-Name": "syn_net_1.3.0.0.zip",
                                          "Content-Type": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=15) as r:
        dup = json.loads(r.read())
    call("/api/packages", {"upload_id": dup["upload_id"], "name": "합성 이더넷 드라이버", "version": "1.3.0.0",
                           "publisher": "합성 네트웍스"}, t)
    # v3.0 P5 합성 데이터 (SYN-1~3 = 에이전트 1.8.0): 하드웨어 자산 보고. SYN-2 는 두 번 보고해 RAM 증설·디스크 교체
    # (교체한 SSD 마모율 86% → 디스크 경고)·BIOS 업데이트를 감지, SYN-3 은 TPM 1.2·레거시 BIOS 로 Win11 요건 미충족
    # (합성 모델·시리얼, 실제 장비 아님)
    def hw(h, model, bios, board, ram, disks, tpm="2.0", sb="on", bl="on", build="26200", fails=()):
        checks = [{"key": k, "label": l, "ok": l not in fails} for k, l in
                  (("tpm", "TPM 2.0"), ("uefi", "UEFI · Secure Boot 지원"), ("ram", "메모리 4GB 이상"),
                   ("disk", "디스크 64GB 이상"), ("cpu", "지원 CPU (Windows 호환성 평가)"))]
        state = "using" if int(build) >= 22000 else ("not_ready" if fails else "ready")
        return {"hash": h,
                "system": {"mfr": "합성전자", "model": model, "serial": f"SYN-BIOS-{board[-4:]}", "bios_vendor": "SynBIOS",
                           "bios_version": bios, "bios_date": "2026-01-10", "board_mfr": "합성전자",
                           "board_product": f"{model}-MB", "board_serial": board,
                           "os": "Microsoft Windows 11 Pro" if int(build) >= 22000 else "Microsoft Windows 10 Pro",
                           "os_build": build, "firmware": "UEFI" if sb != "unsupported" else "Legacy"},
                "cpu": {"name": "Synthetic CPU 8C @ 3.0GHz", "count": 1, "cores": 8, "threads": 16},
                "ram": {"total_gb": float(sum(ram)), "slots": [{"slot": f"DIMM{i}", "gb": float(g), "mfr": "SynRAM",
                                                                "part": f"SR{g}G", "serial": f"SYN-RAM-{board[-4:]}-{i}{g}",
                                                                "speed": 3200} for i, g in enumerate(ram)]},
                "disks": disks,
                "security": {"tpm": {"present": True, "enabled": True, "activated": True, "version": tpm, "spec": tpm},
                             "secure_boot": sb, "bitlocker": bl},
                "win11": {"state": state, "checks": checks, "appraiser": []}}

    def disk(model, serial, media, gb, wear, temp, hours, status="ok", why=""):
        return {"model": model, "serial": serial, "media": media, "bus": "NVMe" if media == "SSD" else "SATA", "gb": gb,
                "health": "Healthy", "wear": wear, "temp": temp, "hours": hours, "rerr": 0, "werr": 0,
                "status": status, "why": why}
    syn3 = {"X-Machine-ID": "SYN-3", "X-Agent-Token": "tok3" * 8}
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-01", "agent_ver": "1.8.0", "ack_supported": True, "hotfix": "KB5000001",
                                 "hw": hw("syn-h1", "SynBook 14", "1.02", "SYN-MB-0001", [8, 8],
                                          [disk("합성 NVMe 512", "SYN-NV-0001", "SSD", 512, 4, 38, 1820)])}, headers=syn1)
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.8.0", "ack_supported": True,
                                 "hw": hw("syn-h2", "SynBook 14", "1.01", "SYN-MB-0002", [8],
                                          [disk("합성 NVMe 256", "SYN-NV-0002", "SSD", 256, 12, 41, 6210)],
                                          bl="off", build="19045")}, headers=syn2)
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-02", "agent_ver": "1.8.0", "ack_supported": True,
                                 "hw": hw("syn-h2b", "SynBook 14", "1.02", "SYN-MB-0002", [8, 8],
                                          [disk("합성 SSD 1TB (중고)", "SYN-SS-0102", "SSD", 1000, 86, 44, 21400, "warning",
                                                "마모율 86%")], bl="off", build="19045")}, headers=syn2)
    call("/api/agents/checkin", {"hostname": "PC-SAMPLE-03", "agent_ver": "1.8.0", "ack_supported": True, "hotfix": "KB5000001",
                                 "hw": hw("syn-h3", "SynDesk 7", "A07", "SYN-MB-0003", [4, 4],
                                          [disk("합성 HDD 1TB", "SYN-HD-0003", "HDD", 1000, None, 36, 30950)],
                                          tpm="1.2", sb="unsupported", bl="off", build="19045",
                                          fails=("TPM 2.0", "UEFI · Secure Boot 지원"))}, headers=syn3)
    # v3.0 P6 합성 데이터 (SYN-1~3 = 에이전트 1.9.0): 선행 프로그램 '합성 런타임' + SampleTool 1.3.0(MSI ProductCode 감지,
    # 선행 = 런타임) 등록 → SYN-1 은 1.2.0 이 있어 '업데이트 가능'. 단계 배포 ring1 → ring0 (실패율 기준 10%, 재시도 0):
    # SYN-1 성공 · SYN-2 실패 → 자동 중단. 점검 스크립트(ps1)를 SYN-1 에 실행해 출력 보관. 운영자 계정 관리 범위 ring0
    # (합성 프로그램·ProductCode·출력, 실제 프로그램 아님)
    import base64 as _b64

    def up(name, data):
        rq = urllib.request.Request(BASE + "/api/packages/upload", data=data,
                                    headers={"X-Session-Token": t, "X-File-Name": urllib.parse.quote(name),
                                             "Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(rq, timeout=15) as r:
            return json.loads(r.read())["upload_id"]

    def cmds(mid, tok, **extra):
        res = call("/api/agents/checkin", {"hostname": f"PC-SAMPLE-0{mid}", "agent_ver": "1.9.0", "ack_supported": True,
                                           "hotfix": "KB5000001", **extra},
                   headers={"X-Machine-ID": f"SYN-{mid}", "X-Agent-Token": tok})
        ctl = json.loads(_b64.b64decode(res["control"]["signed"]))
        return [json.loads(_b64.b64decode(c["payload"]["signed"])) for c in ctl.get("commands", [])
                if c.get("type") == "pkg_install"]
    code = "{5A3C1E2D-7B44-4F0A-9E61-0C2D8B7A1F35}"
    rt = call("/api/packages", {"upload_id": up("SynRuntime-1.0.exe", dummy[:2000] + b"RUNTIME"), "name": "합성 런타임",
                                "version": "1.0", "install_args": "/S", "publisher": "합성 소프트"}, t)
    st13 = call("/api/packages", {"upload_id": up("SampleTool-1.3.0-setup.exe", dummy + b"V130"), "name": "SampleTool",
                                  "version": "1.3.0", "install_args": "/S", "detect_type": "msi", "detect_value": code,
                                  "prereq_ids": [rt["id"]], "description": "합성 설명 (새 버전)", "self_service": True}, t)
    sw = [{"name": "SampleTool", "version": "1.2.0", "publisher": "합성", "product_code": code},
          {"name": "합성 런타임", "version": "1.0", "publisher": "합성 소프트", "product_code": ""}]
    for i in (1, 2):
        cmds(i, f"tok{i}" * 8, software=sw if i == 1 else sw[1:])
    call("/api/rollouts", {"package_id": st13["id"], "rings": ["ring1", "ring0"], "fail_pct": 10, "retry_max": 0,
                           "note": "합성 단계 배포"}, t)
    for i, ok in ((1, True), (2, False)):
        for b in cmds(i, f"tok{i}" * 8):
            call("/api/agent/progress", {"deployment_id": b["deployment_id"], "status": "success" if ok else "failed",
                                         "progress": 100, "exit_code": 0 if ok else 1603,
                                         "message": "감지 규칙으로 설치 확인 (1.3.0)" if ok else "설치 중 치명적 오류 (합성)"},
                 headers={"X-Machine-ID": f"SYN-{i}", "X-Agent-Token": f"tok{i}" * 8})
    sc = call("/api/packages", {"upload_id": up("합성점검.ps1", "Write-Output '합성 점검'\r\n".encode("utf-8")),
                                "name": "합성 디스크 정리 점검", "version": "1", "timeout_min": 10}, t)
    call(f"/api/packages/{sc['id']}/deploy", {"machine_ids": ["SYN-1"]}, t)
    for b in cmds(1, "tok1" * 8):
        call("/api/agent/progress", {"deployment_id": b["deployment_id"], "status": "success", "progress": 100,
                                     "exit_code": 0, "message": "스크립트 정상 종료",
                                     "output": "[합성] 임시 파일 1,204개 정리 (812 MB)\n[합성] 휴지통 비움\n완료"},
             headers={"X-Machine-ID": "SYN-1", "X-Agent-Token": "tok1" * 8})
    call("/api/accounts", {"username": "syn.operator", "role": "operator", "password": "Synthetic-Op!2026"}, t)
    call("/api/operators/syn.operator/scope", {"rings": ["ring0"]}, t, method="PUT")
    call("/api/auth/logout", {}, t)
    # 로그인 시 '콘솔 시작 검색'이 온라인 PC를 대상으로 하도록 마지막 통신 시각을 현재로
    c = sqlite3.connect(os.path.join(srv_dir, "aurora_enterprise.db"))
    c.execute("UPDATE agents SET last_seen=?", (time.time(),))
    c.commit()
    c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--update-baseline", action="store_true")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="aurora_smoke_")
    srv_dir = os.path.join(work, "server")
    os.makedirs(srv_dir)
    proc = None
    try:
        print("[1/4] 콘솔 화면 빌드...")
        subprocess.run([NPX, "vite", "build", "--outDir", os.path.join(srv_dir, "static"), "--emptyOutDir"],
                       cwd=os.path.join(ROOT, "frontend"), check=True, stdout=subprocess.DEVNULL)
        shutil.copytree(os.path.join(ROOT, "backend", "app"), os.path.join(srv_dir, "app"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        # 기존 설치(HTTP) 조건으로 고정: 설정 파일이 없으면 새 설치로 보고 HTTPS 로 시작하기 때문
        with open(os.path.join(srv_dir, "server_config.json"), "w", encoding="utf-8") as f:
            json.dump({"host": "127.0.0.1", "port": PORT, "admin_totp_required": False}, f)  # 2단계 인증은 tests/p6 에서 시험

        print("[2/4] 테스트 서버 시작...")
        log = open(os.path.join(work, "server.log"), "w", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                                 "--port", str(PORT)], cwd=srv_dir, stdout=log, stderr=subprocess.STDOUT)
        wait_ready()
        # 서버 시작 직후 첫 로그인 때 실행되는 '콘솔 시작 검색'을 시드 로그인에서 소진시키지 않도록,
        # 시드는 서버 재시작 전에 넣고 서버를 다시 띄운다.
        print("[3/4] 합성 테스트 데이터 입력...")
        seed(srv_dir)
        proc.terminate()
        proc.wait(timeout=15)
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                                 "--port", str(PORT)], cwd=srv_dir, stdout=log, stderr=subprocess.STDOUT)
        wait_ready()
        c = sqlite3.connect(os.path.join(srv_dir, "aurora_enterprise.db"))
        c.execute("UPDATE agents SET last_seen=?", (time.time(),))
        c.commit()
        c.close()

        print("[4/4] 화면 점검...")
        out = os.path.join(work, "result.json")
        subprocess.run(["node", os.path.join(HERE, "smoke.js"), out, BASE, ADMIN_PW], cwd=HERE, check=True)
        result = json.load(open(out, encoding="utf-8"))
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except Exception:
                proc.kill()

    if result["errs"]:
        print("런타임 오류:", *result["errs"], sep="\n  ")
    if args.update_baseline:
        json.dump(result["snap"], open(BASELINE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(f"기준 갱신 완료: {BASELINE}")
        shutil.rmtree(work, ignore_errors=True)
        return 0 if not result["errs"] else 1

    base = json.load(open(BASELINE, encoding="utf-8"))
    bad = 0
    for k, v in base.items():
        got = result["snap"].get(k)
        if got != v:
            bad += 1
            print(f"\n== 화면 다름: {k}")
            print("\n".join(list(difflib.unified_diff(v.splitlines(), (got or "").splitlines(), "기준", "현재",
                                                      lineterm="", n=0))[:30]))
    print(f"\n결과: 화면 {len(base) - bad}/{len(base)} 일치, 런타임 오류 {len(result['errs'])}건")
    if bad or result["errs"]:
        print(f"(서버 로그: {os.path.join(work, 'server.log')})")
        return 1
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
