"""v3.0 P6 — 배포·셀프 설치·콘솔 보안 시험

실행:  python -m pytest tests/p6 -q
- 에이전트: 감지 규칙(ProductCode·파일·레지스트리·이름)·업그레이드 판정·설치 건너뜀, 끊긴 다운로드 이어받기
            (로컬 시험 서버: 중간 끊김·503 대기·Range·전체 해시 재확인), 스크립트 실행·출력 4KB·실패, 작업자 흐름
- 서버: 감지 규칙 검증·판정·제어 데이터, Range 다운로드(이 경로만)·동시 다운로드 상한, 스크립트(관리자 전용·구버전 제외·
        출력 저장), 선행 프로그램(대기→진행·실패 전파·순환 거부), 단계 배포(그룹 순서·자동 중단·계속·재시도·일정·중지),
        버전 이력, 설치 센터 요청 이력
- 콘솔 보안: 관리자 2단계 인증(등록 강제·코드 로그인·재사용 거부·5회 오류·초기화·비상 초기화), QR 코드(참조 구현과 비교),
             운영자 관리 범위(목록 필터·404·전체 명령 범위 제한·그룹 거부·엑셀)
- 모든 PC·프로그램·계정·코드는 시험용 합성 데이터
"""
import base64
import hashlib
import http.server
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

PRODUCT = "{11111111-2222-3333-4444-555555555555}"
DUMMY_EXE = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0"


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


AGENT_MODS = ["worker", "reg_engine", "reg_rules", "wua_com", "wu_jobs", "config", "pkg_engine", "transport",
              "agent_log", "task_status", "identity", "endpoint_telemetry", "dlp_audit", "wua_engine", "usb_control",
              "usb_code", "user_pipe", "wmi_inv", "hw_inv"]


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    _purge(AGENT_MODS)
    monkeypatch.setitem(sys.modules, "winreg", make_fake_winreg())
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import pkg_engine

    yield pkg_engine
    _purge(AGENT_MODS)


# ====================================================================== 에이전트: 감지 규칙
def test_detect_rules_and_skip(agent, tmp_path, monkeypatch):
    P = agent
    sw = [{"name": "Synthetic Viewer", "version": "2.1.0", "publisher": "Syn", "product_code": PRODUCT,
           "scope": "machine", "uninstall": "", "quiet_uninstall": ""}]
    assert P.public_software(sw)[0]["product_code"] == PRODUCT
    assert P.eval_detect("msi", PRODUCT.lower(), software=sw) == (True, "2.1.0")
    assert P.eval_detect("msi", "{00000000-0000-0000-0000-000000000000}", software=sw) == (False, "")
    f = tmp_path / "app.exe"
    f.write_bytes(b"x")
    assert P.eval_detect("file", str(f)) == (True, "")          # 파일은 있음 (버전 정보는 Windows 에서만)
    assert P.eval_detect("file", str(tmp_path / "none.exe")) == (False, "")
    assert P.eval_detect("file", "%NO_SUCH_VAR_SYN%\\a.exe") == (False, "")
    fake = make_fake_winreg()
    fake.put("HKLM", r"SOFTWARE\Synthetic\Viewer", "Version", "2.0.5", 1)
    monkeypatch.setattr(P, "winreg", fake, raising=False)
    monkeypatch.setattr(P, "IS_WIN", True)
    assert P.eval_detect("reg", r"HKLM\SOFTWARE\Synthetic\Viewer|Version") == (True, "2.0.5")
    assert P.eval_detect("reg", r"HKLM\SOFTWARE\Synthetic\Viewer|Nope") == (False, "")
    assert P.eval_detect("reg", r"HKCU\x|v") == (False, "")
    monkeypatch.setattr(P, "collect_software", lambda include_system_profile=False: sw)
    pdet = [{"id": 7, "t": "reg", "v": r"HKLM\SOFTWARE\Synthetic\Viewer|Version"}, {"id": 8, "t": "file", "v": str(f)},
            {"id": "x", "t": "reg", "v": "bad"}]
    assert P.eval_control_detects(pdet, sw) == {"7": [True, "2.0.5"], "8": [True, ""]}
    # 업그레이드 판정: 같은 버전 이상이면 설치를 건너뜀, 낮으면 설치
    body = {"name": "Synthetic Viewer", "version": "2.1", "detect": {"t": "msi", "v": PRODUCT}}
    assert "건너뜀" in P.already_installed(body)
    assert P.already_installed(dict(body, version="2.2")) == ""
    assert P.already_installed(dict(body, detect={"t": "none"})) == ""
    assert "건너뜀" in P.already_installed({"name": "Synthetic Viewer", "version": "2.1.0", "detect_name": "Synthetic"})
    assert P.ver_tuple("2.1.0.0") == P.ver_tuple("2.1") < P.ver_tuple("2.10")


# ====================================================================== 에이전트: 이어받기
class _Srv(http.server.BaseHTTPRequestHandler):
    data = b""
    plan: list = []
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        rng = self.headers.get("Range", "")
        _Srv.seen.append(rng)
        step = _Srv.plan.pop(0) if _Srv.plan else "ok"
        if step == "busy":
            self.send_response(503)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        start = int(rng.split("=")[1].split("-")[0]) if rng else 0
        body = _Srv.data[start:]
        self.send_response(206 if rng else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if step == "cut":  # 절반만 보내고 끊김
            self.wfile.write(body[: len(body) // 2])
            self.wfile.flush()
            self.connection.close()
            return
        self.wfile.write(body)


def test_download_resume_busy_and_hash(agent, monkeypatch):
    P = agent
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    data = os.urandom(3 * 1024 * 1024 + 17)
    _Srv.data, _Srv.seen = data, []
    _Srv.plan = ["cut", "busy", "ok"]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        body = {"package_id": 3, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "filename": "syn.msi"}
        prog = []
        path = P.download(f"http://127.0.0.1:{srv.server_address[1]}", {"machine_id": "M", "agent_token": "T"}, body,
                          lambda pct, text: prog.append(text))
        assert open(path, "rb").read() == data
        assert _Srv.seen[0] == "" and _Srv.seen[1].startswith("bytes=") and _Srv.seen[2] == _Srv.seen[1]
        assert any("이어받기" in t for t in prog) and any("잠시 후 이어받음" in t for t in prog)
        # 서버 파일이 바뀌어(해시 불일치) 이어받은 결과가 틀리면 실행하지 않고 지운다 (PKG-1)
        shutil.rmtree(os.path.dirname(path))
        _Srv.plan, _Srv.seen = ["cut"], []
        bad = dict(body, sha256="0" * 64)
        with pytest.raises(P.PackageError, match="SHA-256"):
            P.download(f"http://127.0.0.1:{srv.server_address[1]}", {"machine_id": "M", "agent_token": "T"}, bad,
                       lambda *a: None)
        assert not os.path.exists(os.path.join(P.CACHE_DIR, "0" * 64, "syn.msi.part"))
    finally:
        srv.shutdown()


# ====================================================================== 에이전트: 스크립트
def test_script_run_output_and_failure(agent, tmp_path, monkeypatch):
    P = agent
    assert P.script_command("C:\\s\\a.ps1", "-Mode Fix")[:6] == ["powershell.exe", "-NoProfile", "-NonInteractive",
                                                                   "-ExecutionPolicy", "Bypass", "-File"]
    assert P.script_command("C:\\s\\a.cmd", "")[:3] == ["cmd.exe", "/d", "/c"]
    with pytest.raises(P.PackageError):
        P.script_command("a.vbs", "")
    monkeypatch.setattr(P, "script_command", lambda path, args: ["sh", path])
    ok = tmp_path / "ok.ps1"
    ok.write_text("i=0; while [ $i -lt 600 ]; do echo line-$i-synthetic; i=$((i+1)); done; echo 완료\n", encoding="utf-8")
    body = {"deployment_id": 9, "kind": "script", "sha256": hashlib.sha256(ok.read_bytes()).hexdigest(),
            "install_args": "", "timeout_min": 1}
    code, note = P.install(str(ok), body)
    assert code == 0 and "정상" in note
    out = body["_output"]
    assert len(out) <= 4096 and out.rstrip().endswith("완료") and "line-0-" not in out   # 끝 4KB 만
    bad = tmp_path / "bad.ps1"
    bad.write_text("echo 실패-원인-합성; exit 3\n", encoding="utf-8")
    with pytest.raises(P.ScriptError) as e:
        P.install(str(bad), dict(body, sha256=hashlib.sha256(bad.read_bytes()).hexdigest()))
    assert e.value.exit_code == 3 and "실패-원인-합성" in e.value.output
    with pytest.raises(P.PackageError, match="SHA-256"):
        P.install(str(ok), dict(body, sha256="0" * 64))
    with pytest.raises(P.PackageError, match="삭제할 수 없"):
        P.uninstall({"kind": "script"})


def test_worker_script_skip_and_detect_flow(agent, tmp_path, monkeypatch):
    P = agent
    import worker

    assert tuple(int(x) for x in worker.AGENT_VER.split(".")) >= (1, 9, 0)
    w = worker.AgentWorker(threading.Event())
    sent = []
    monkeypatch.setattr(w, "_post_progress", lambda item: sent.append(item) or True)
    monkeypatch.setattr(P, "download", lambda url, ident, body, cb: str(tmp_path / "f"))
    # 스크립트: 출력이 최종 보고에 실린다
    monkeypatch.setattr(P, "install", lambda path, body: (body.__setitem__("_output", "합성 출력") or (0, "정상")))
    w._run_pkg_job({"deployment_id": 1, "action": "install", "kind": "script", "name": "합성 점검", "version": "1"})
    assert sent[-1]["status"] == "success" and sent[-1]["output"] == "합성 출력"
    # 이미 같은 버전 이상 → 다운로드 없이 성공(건너뜀)
    sent.clear()
    monkeypatch.setattr(P, "already_installed", lambda body: "이미 같은 버전 이상 설치됨 (2.1) — 설치를 건너뜀")
    w._run_pkg_job({"deployment_id": 2, "action": "install", "kind": "msi", "name": "Syn", "version": "2.1"})
    assert [x["status"] for x in sent] == ["success"] and "건너뜀" in sent[0]["message"]
    # 감지 규칙으로 설치 확인 실패 → 실패 보고
    sent.clear()
    monkeypatch.setattr(P, "already_installed", lambda body: "")
    monkeypatch.setattr(P, "install", lambda path, body: (0, ""))
    monkeypatch.setattr(P, "eval_detect", lambda t, v, name="", software=None: (False, ""))
    w._run_pkg_job({"deployment_id": 3, "action": "install", "kind": "msi", "name": "Syn", "version": "2.1",
                    "detect": {"t": "msi", "v": PRODUCT}})
    assert sent[-1]["status"] == "failed" and "감지 규칙" in sent[-1]["message"]
    monkeypatch.setattr(P, "eval_detect", lambda t, v, name="", software=None: (True, "2.0"))
    w._run_pkg_job({"deployment_id": 4, "action": "install", "kind": "msi", "name": "Syn", "version": "2.1",
                    "detect": {"t": "msi", "v": PRODUCT}})
    assert sent[-1]["status"] == "failed" and "업그레이드되지 않음" in sent[-1]["message"]


# ====================================================================== 서버 공용
def _api(tmp_path, monkeypatch, totp_required: bool):
    shutil.copytree(os.path.join(ROOT, "backend", "app"), tmp_path / "app")
    (tmp_path / "server_config.json").write_text(json.dumps({"host": "127.0.0.1", "port": 1557,
                                                             "admin_totp_required": totp_required}), encoding="utf-8")
    _purge(["app"])
    monkeypatch.syspath_prepend(str(tmp_path))
    from fastapi.testclient import TestClient

    from app import main
    return TestClient(main.app), main


def _boot(c, tmp_path, pw="Qa-Synthetic!2026p6"):
    end = time.time() + 30
    while not c.get("/api/health").json().get("ready"):
        assert time.time() < end
        time.sleep(0.2)
    text = (tmp_path / "initial_admin_password.txt").read_text(encoding="utf-8")
    temp = [l.split(": ", 1)[1].strip() for l in text.splitlines() if "임시" in l][0]
    tok = c.post("/api/auth/login", json={"username": "admin", "password": temp}).json()["token"]
    c.post("/api/auth/password", json={"current_password": temp, "new_password": pw}, headers={"X-Session-Token": tok})
    return c.post("/api/auth/login", json={"username": "admin", "password": pw}).json()


@pytest.fixture()
def api(tmp_path, monkeypatch):
    c, main = _api(tmp_path, monkeypatch, False)
    with c:
        r = _boot(c, tmp_path)
        yield c, {"X-Session-Token": r["token"]}, main
    _purge(["app"])


def _enroll(c, h, mid, ver="1.9.0", ring="ring1"):
    token = (mid.replace("-", "") * 8)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 11 Pro",
                                         "os_build": "25H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": ring}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver="1.9.0", **extra):
    r = c.post("/api/agents/checkin", json={"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra},
               headers=ah)
    assert r.status_code == 200, r.text
    return json.loads(base64.b64decode(r.json()["control"]["signed"]))


def _upload(c, h, name, data, **meta):
    import urllib.parse
    up = c.post("/api/packages/upload", content=data, headers={**h, "X-File-Name": urllib.parse.quote(name),
                                                                 "Content-Type": "application/octet-stream"})
    assert up.status_code == 200, up.text
    r = c.post("/api/packages", json={"upload_id": up.json()["upload_id"], "name": meta.pop("pname", name),
                                      **meta}, headers=h)
    return r


def _exe(tag: str) -> bytes:
    return DUMMY_EXE + tag.encode() * 200


def _operator(c, name="qa.p6op"):
    from app import accounts

    accounts.create_account(name, "operator", "qa", "Qa-Operator!2026p6")
    t = c.post("/api/auth/login", json={"username": name, "password": "Qa-Operator!2026p6"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026p6", "new_password": "Qa-Operator!2026p6-b"},
           headers={"X-Session-Token": t})
    return {"X-Session-Token": c.post("/api/auth/login", json={"username": name,
                                                               "password": "Qa-Operator!2026p6-b"}).json()["token"]}


def _cmds(ctl, kind="pkg_install"):
    return [x for x in ctl.get("commands", []) if x.get("type") == kind]


def _progress(c, ah, did, status, **kw):
    r = c.post("/api/agent/progress", json={"deployment_id": did, "status": status, "progress": 100, **kw}, headers=ah)
    assert r.status_code == 200, r.text


# ====================================================================== 서버: 감지 규칙 · 이어받기 · 스크립트
def test_server_detect_rules_range_and_scripts(api, monkeypatch):
    c, h, main = api
    for t, v in (("msi", "not-a-guid"), ("file", "relative\\a.exe"), ("reg", "HKCU\\x|v"), ("none", "")):
        r = _upload(c, h, f"bad_{t}.exe", _exe(t), detect_type=t, detect_value=v)
        assert r.status_code == 400, (t, r.text)
    pid_msi = _upload(c, h, "viewer.exe", _exe("viewer"), pname="Synthetic Viewer", version="2.1",
                      detect_type="msi", detect_value=PRODUCT).json()["id"]
    pid_reg = _upload(c, h, "agentx.exe", _exe("agentx"), pname="Synthetic AgentX", version="5.0",
                      detect_type="reg", detect_value=r"HKLM\SOFTWARE\Synthetic\AgentX|Version",
                      self_service=True).json()["id"]
    a1 = _enroll(c, h, "p6-01")
    a0 = _enroll(c, h, "p6-00", ver="1.8.0")
    ctl = _checkin(c, a1, "p6-01", software=[{"name": "Viewer (다른 이름)", "version": "2.0", "product_code": PRODUCT}],
                   pkg_detect={str(pid_reg): [True, "5.0.1"]})
    assert ctl["pdet"] == [{"id": pid_reg, "t": "reg", "v": r"HKLM\SOFTWARE\Synthetic\AgentX|Version"}]
    _checkin(c, a0, "p6-00", ver="1.8.0", software=[{"name": "Synthetic Viewer", "version": "2.1"}])
    rows = {r["machine_id"]: r for r in c.get(f"/api/packages/{pid_msi}/status", headers=h).json()["rows"]}
    assert rows["p6-01"]["state"] == "update" and rows["p6-01"]["installed_version"] == "2.0"   # ProductCode 로 판정
    assert rows["p6-00"]["state"] == "installed"                                                # 구버전 → 표시 이름
    lst = {p["id"]: p for p in c.get("/api/packages", headers=h).json()["packages"]}
    assert lst[pid_msi]["update_count"] == 1 and lst[pid_msi]["detect_label"] == "MSI ProductCode"
    cat = {x["id"]: x for x in c.get("/api/agent/catalog", headers=a1).json()["items"]}
    assert cat[pid_reg]["state"] == "installed"
    # 배포 명령에 감지 규칙이 서명되어 들어간다
    assert c.post(f"/api/packages/{pid_msi}/deploy", json={"machine_ids": ["p6-01"]}, headers=h).json()["sent"] == 1
    cmd = _cmds(_checkin(c, a1, "p6-01"))[0]
    body = json.loads(base64.b64decode(cmd["payload"]["signed"]))
    assert body["detect"] == {"t": "msi", "v": PRODUCT}
    # 이어받기: 이 경로만 Range (PKG-1), 한 구간만
    url = f"/api/agent/packages/{pid_msi}/file"
    full = c.get(url, headers=a1)
    assert full.status_code == 200 and full.headers["accept-ranges"] == "bytes"
    part = c.get(url, headers={**a1, "Range": "bytes=100-"})
    assert part.status_code == 206 and part.content == full.content[100:]
    assert part.headers["content-range"] == f"bytes 100-{len(full.content) - 1}/{len(full.content)}"
    assert c.get(url, headers={**a1, "Range": "bytes=0-1,5-9"}).status_code == 200            # 여러 구간 → 무시
    assert c.get(url, headers={**a1, "Range": f"bytes={len(full.content)}-"}).status_code == 416
    assert c.get("/", headers={"Range": "bytes=0-10"}).status_code in (200, 404)               # 다른 경로는 제거
    # 동시 다운로드 상한: 1.9 PC는 기다리라는 503, 상한 계산에서 오래 멈춘 다운로드는 빠진다
    from app import packages
    monkeypatch.setattr(packages, "MAX_DL", 1)
    packages._dl_active["other:1"] = time.time()
    r = c.get(url, headers=a1)
    assert r.status_code == 503 and r.headers["retry-after"] == "30"
    packages._dl_active["other:1"] = time.time() - 999
    assert c.get(url, headers=a1).status_code == 200
    # 스크립트: 실행 파일을 .ps1 로 바꿔 올리면 거부, 관리자만 배포, 1.9 미만 제외, 출력 저장
    up = c.post("/api/packages/upload", content=DUMMY_EXE, headers={**h, "X-File-Name": "x.ps1"})
    assert up.status_code == 400
    sid = _upload(c, h, "합성점검.ps1", "Write-Output '합성 점검'\r\n".encode("utf-8"), pname="합성 점검 스크립트",
                  self_service=True).json()["id"]
    sp = {p["id"]: p for p in c.get("/api/packages", headers=h).json()["packages"]}[sid]
    assert sp["kind"] == "script" and sp["self_service"] is False and sp["detect_type"] == "none"
    assert sp["script_type"] == "ps1"
    op = _operator(c)
    assert c.post(f"/api/packages/{sid}/deploy", json={"machine_ids": ["p6-01"]}, headers=op).status_code == 403
    r = c.post(f"/api/packages/{sid}/deploy", json={"machine_ids": ["p6-01", "p6-00"]}, headers=h).json()
    assert r["sent"] == 1 and r["skipped"] == ["PC-p6-00(에이전트 1.9 미만)"]
    did = json.loads(base64.b64decode(_cmds(_checkin(c, a1, "p6-01"))[0]["payload"]["signed"]))["deployment_id"]
    _progress(c, a1, did, "failed", message="스크립트가 오류로 끝남 (0 이 아닌 종료 코드)", exit_code=3, output="x" * 5000 + "끝")
    row = {r["machine_id"]: r for r in c.get(f"/api/packages/{sid}/status", headers=h).json()["rows"]}["p6-01"]
    assert len(row["deployment"]["output"]) == 4096 and row["deployment"]["output"].endswith("끝")
    assert c.post(f"/api/packages/{sid}/deploy", json={"machine_ids": ["p6-01"], "action": "uninstall"},
                  headers=h).status_code == 400


# ====================================================================== 서버: 선행 프로그램 · 버전 이력 · 요청 이력
def test_server_prereqs_versions_and_history(api):
    c, h, main = api
    pa = _upload(c, h, "runtime.exe", _exe("rt"), pname="합성 런타임", version="1.0").json()["id"]
    pb = _upload(c, h, "app.exe", _exe("app"), pname="합성 업무앱", version="3.0", prereq_ids=[pa],
                 self_service=True).json()["id"]
    assert c.put(f"/api/packages/{pa}", json={"name": "합성 런타임", "prereq_ids": [pb]}, headers=h).status_code == 400
    assert c.put(f"/api/packages/{pa}", json={"name": "합성 런타임", "prereq_ids": [pa]}, headers=h).status_code == 400
    ah = _enroll(c, h, "p6-11")
    _checkin(c, ah, "p6-11", software=[])
    # 설치 센터 요청 → 런타임 먼저, 업무앱은 선행 대기
    r = c.post(f"/api/agent/catalog/{pb}/request", json={"user": "SYN\\user01"}, headers=ah).json()
    assert r["status"] == "waiting" and r["status_label"] == "선행 프로그램 대기"
    cmds = _cmds(_checkin(c, ah, "p6-11"))
    bodies = [json.loads(base64.b64decode(x["payload"]["signed"])) for x in cmds]
    assert [b["package_id"] for b in bodies] == [pa]
    _progress(c, ah, bodies[0]["deployment_id"], "success")
    nxt = [json.loads(base64.b64decode(x["payload"]["signed"])) for x in _cmds(_checkin(c, ah, "p6-11"))]
    assert [b["package_id"] for b in nxt] == [pb]
    _progress(c, ah, nxt[0]["deployment_id"], "success")
    hist = c.get("/api/agent/requests", headers=ah).json()["items"]
    assert {(x["name"], x["status"]) for x in hist} == {("합성 업무앱", "success"), ("합성 런타임", "success")}
    # 선행 프로그램 실패 → 기다리던 배포도 실패
    ah2 = _enroll(c, h, "p6-12")
    _checkin(c, ah2, "p6-12", software=[])
    c.post(f"/api/packages/{pb}/deploy", json={"machine_ids": ["p6-12"]}, headers=h)
    b = [json.loads(base64.b64decode(x["payload"]["signed"])) for x in _cmds(_checkin(c, ah2, "p6-12"))]
    _progress(c, ah2, b[0]["deployment_id"], "failed", message="합성 실패")
    row = {r["machine_id"]: r for r in c.get(f"/api/packages/{pb}/status", headers=h).json()["rows"]}["p6-12"]
    assert row["deployment"]["status"] == "failed" and "선행 프로그램" in row["deployment"]["message"]
    # 이미 런타임이 있는 PC는 바로 업무앱
    ah3 = _enroll(c, h, "p6-13")
    _checkin(c, ah3, "p6-13", software=[{"name": "합성 런타임", "version": "1.0"}])
    c.post(f"/api/packages/{pb}/deploy", json={"machine_ids": ["p6-13"]}, headers=h)
    assert [json.loads(base64.b64decode(x["payload"]["signed"]))["package_id"]
            for x in _cmds(_checkin(c, ah3, "p6-13"))] == [pb]
    # 버전 이력: 같은 이름의 새 버전 등록
    pb2 = _upload(c, h, "app40.exe", _exe("app40"), pname="합성 업무앱", version="4.0").json()["id"]
    v = c.get(f"/api/packages/{pb}/versions", headers=h).json()
    assert [x["version"] for x in v["versions"]] == ["4.0", "3.0"] and v["versions"][1]["current"]
    assert v["versions"][1]["success"] == 1 and v["versions"][0]["id"] == pb2


# ====================================================================== 서버: 단계 배포
def test_server_rollout_stages_halt_retry_schedule(api, monkeypatch):
    c, h, main = api
    from app import rollouts
    c.post("/api/rings", json={"ring": "ring2", "copy_from": "ring1"}, headers=h)
    pid = _upload(c, h, "tool.exe", _exe("tool"), pname="합성 도구", version="1.0").json()["id"]
    ag = {}
    for mid, ring in (("p6-21", "ring1"), ("p6-22", "ring1"), ("p6-23", "ring2"), ("p6-24", "ring2")):
        ag[mid] = _enroll(c, h, mid, ring=ring)
        _checkin(c, ag[mid], mid, software=[])
    ag["p6-25"] = _enroll(c, h, "p6-25", ring="ring2")
    _checkin(c, ag["p6-25"], "p6-25", software=[{"name": "합성 도구", "version": "1.0"}])   # 이미 설치 → 건너뜀
    assert c.post("/api/rollouts", json={"package_id": pid, "rings": ["ring9"]}, headers=h).status_code == 400
    r = c.post("/api/rollouts", json={"package_id": pid, "rings": ["ring1", "ring2"], "fail_pct": 10,
                                      "retry_max": 1}, headers=h).json()
    rid = r["id"]
    assert r["rollout"]["state"] == "running" and r["rollout"]["stages"][0]["total"] == 2
    assert c.post("/api/rollouts", json={"package_id": pid, "rings": ["ring2"]}, headers=h).status_code == 409

    def did(mid):
        return json.loads(base64.b64decode(_cmds(_checkin(c, ag[mid], mid))[0]["payload"]["signed"]))["deployment_id"]
    d21, d22 = did("p6-21"), did("p6-22")
    _progress(c, ag["p6-21"], d21, "success")
    _progress(c, ag["p6-22"], d22, "failed", message="합성 실패")
    s = c.get("/api/rollouts", headers=h).json()["items"][0]
    assert s["state"] == "running" and s["stage"] == 0                    # 재시도 남음 → 판정 보류
    monkeypatch.setattr(rollouts, "RETRY_DELAY", 0)
    rollouts.tick_safe(rid)
    d22b = did("p6-22")                                                    # 재시도 명령
    assert d22b != d22
    _progress(c, ag["p6-22"], d22b, "failed", message="합성 실패 2")
    s = c.get("/api/rollouts", headers=h).json()["items"][0]
    assert s["state"] == "halted" and "실패율 50%" in s["msg"] and s["stages"][0]["retries"] == 1
    notes = [n["title"] for n in c.get("/api/notifications", headers=h).json()]
    assert "단계 배포 자동 중단: 합성 도구 1.0" in notes
    assert not _cmds(_checkin(c, ag["p6-23"], "p6-23"))                   # 다음 그룹으로 넘어가지 않음 (PKG-3)
    # 관리자가 확인 후 계속 → ring2 (이미 설치된 PC는 건너뜀)
    s = c.post(f"/api/rollouts/{rid}/action", json={"action": "continue"}, headers=h).json()["rollout"]
    assert s["stage"] == 1 and s["stages"][1]["total"] == 2 and "건너뜀" in s["msg"]
    for mid in ("p6-23", "p6-24"):
        _progress(c, ag[mid], did(mid), "success")
    s = c.get("/api/rollouts", headers=h).json()["items"][0]
    assert s["state"] == "done" and s["stages"][1]["success"] == 2
    # 일정: 미래 시작 → 예약 상태, 시간이 되면 시작 / 중지하면 전달 전 설치 취소
    pid2 = _upload(c, h, "tool2.exe", _exe("tool2"), pname="합성 도구2", version="1.0").json()["id"]
    r2 = c.post("/api/rollouts", json={"package_id": pid2, "rings": ["ring1"], "start_at": time.time() + 3600},
                headers=h).json()
    assert r2["rollout"]["state"] == "scheduled" and r2["rollout"]["stages"][0]["total"] == 0
    with rollouts._tick_lock, main.SessionLocal() as db:
        rollouts.tick(db, time.time() + 7200, only=r2["id"])
        db.commit()
    s2 = [x for x in c.get("/api/rollouts", headers=h).json()["items"] if x["id"] == r2["id"]][0]
    assert s2["state"] == "running" and s2["stages"][0]["total"] == 2
    st = c.post(f"/api/rollouts/{r2['id']}/action", json={"action": "stop"}, headers=h).json()["rollout"]
    assert st["state"] == "stopped" and "취소" in st["msg"] and not _cmds(_checkin(c, ag["p6-21"], "p6-21"))


# ====================================================================== 콘솔 보안: 2단계 인증
def test_admin_totp_required_login_and_reset(tmp_path, monkeypatch):
    c, main = _api(tmp_path, monkeypatch, True)
    from app import auth_ext, qr
    with c:
        r = _boot(c, tmp_path)
        h = {"X-Session-Token": r["token"]}
        assert r["totp_setup"] is True
        resp = c.get("/api/state", headers=h)
        assert resp.status_code == 403 and resp.json()["detail"] == "TOTP_SETUP_REQUIRED"
        me = c.get("/api/auth/me", headers=h).json()
        assert me["totp_setup"] is True and me["totp"] is False
        s = c.post("/api/auth/totp/setup", json={}, headers=h).json()
        secret = s["secret"].replace(" ", "")
        assert s["uri"].startswith("otpauth://totp/AURORA%20Endpoint%3Aadmin?secret=" + secret)
        assert s["qr_svg"].startswith("<svg") and "<path" in s["qr_svg"]
        step = int(time.time() // 30)
        assert c.post("/api/auth/totp/enable", json={"code": "000000" if auth_ext.totp_code(secret, step) != "000000"
                                                     else "111111"}, headers=h).status_code == 400
        assert c.post("/api/auth/totp/enable", json={"code": auth_ext.totp_code(secret, step)}, headers=h).json()["ok"]
        assert c.get("/api/state", headers=h).status_code == 200
        assert c.post("/api/auth/totp/disable", json={"password": "Qa-Synthetic!2026p6", "code": "123456"},
                      headers=h).status_code == 400                       # 관리자는 끌 수 없음
        # 로그인: 비밀번호 → 대기 토큰 → 코드 (방금 쓴 구간 코드는 재사용 불가)
        lr = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026p6"}).json()
        assert lr["mfa_required"] and "token" not in lr
        same = c.post("/api/auth/login/totp", json={"mfa_token": lr["mfa_token"], "code": auth_ext.totp_code(secret, step)})
        assert same.status_code == 400
        nxt = c.post("/api/auth/login/totp", json={"mfa_token": lr["mfa_token"],
                                                   "code": auth_ext.totp_code(secret, step + 1)}).json()
        h2 = {"X-Session-Token": nxt["token"]}
        assert c.get("/api/state", headers=h2).status_code == 200
        # 5회 틀리면 대기 토큰 폐기
        lr = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026p6"}).json()
        for i in range(4):
            assert c.post("/api/auth/login/totp", json={"mfa_token": lr["mfa_token"], "code": "99999" + str(i)}).status_code == 400
        assert c.post("/api/auth/login/totp", json={"mfa_token": lr["mfa_token"], "code": "999995"}).status_code == 401
        assert c.post("/api/auth/login/totp", json={"mfa_token": lr["mfa_token"],
                                                    "code": auth_ext.totp_code(secret, step + 2)}).status_code == 401
        # 다른 관리자가 초기화 / 비상 초기화
        from app import accounts
        accounts.create_account("qa.admin2", "admin", "qa", "Qa-Admin2!2026p6x")
        t = c.post("/api/auth/login", json={"username": "qa.admin2", "password": "Qa-Admin2!2026p6x"}).json()["token"]
        c.post("/api/auth/password", json={"current_password": "Qa-Admin2!2026p6x", "new_password": "Qa-Admin2!2026p6y"},
               headers={"X-Session-Token": t})
        t2 = c.post("/api/auth/login", json={"username": "qa.admin2", "password": "Qa-Admin2!2026p6y"}).json()["token"]
        h3 = {"X-Session-Token": t2}
        assert c.get("/api/accounts", headers=h3).status_code == 403      # 이 관리자도 먼저 등록해야 함
        s3 = c.post("/api/auth/totp/setup", json={}, headers=h3).json()["secret"].replace(" ", "")
        c.post("/api/auth/totp/enable", json={"code": auth_ext.totp_code(s3, int(time.time() // 30))}, headers=h3)
        accs = {a["username"]: a for a in c.get("/api/accounts", headers=h3).json()}
        assert accs["admin"]["totp"] and accs["qa.admin2"]["totp"]
        assert c.post("/api/accounts/admin/totp/reset", headers=h3).json()["ok"]
        assert c.get("/api/state", headers=h2).status_code == 401           # 초기화하면 그 계정 세션 종료
        assert not auth_ext.totp_enabled("admin")
        assert auth_ext.reset_totp("qa.admin2") and not auth_ext.reset_totp("nobody")
        # 계정 삭제 후 같은 이름으로 만들면 2단계 인증이 남아 있지 않다
        auth_ext.set_scope("qa.admin2", ["ring1"], "qa")
        auth_ext.purge_user("qa.admin2")
        assert auth_ext.get_scope("qa.admin2") is None
    # QR: 크기·찾기 패턴 (참조 구현과의 비교는 test_qr_matches_reference)
    m = qr.matrix(s["uri"])
    assert len(m) in range(21, 58, 4) and m[0][:7] == [True] * 7 and m[6][:7] == [True] * 7


def test_qr_matches_reference(tmp_path, monkeypatch):
    """QR 생성기를 참조 구현(python-qrcode)과 모듈 단위로 비교 — 설치되어 있을 때만"""
    qrcode = pytest.importorskip("qrcode")
    monkeypatch.syspath_prepend(os.path.join(ROOT, "backend"))
    _purge(["app"])
    from app import qr
    import random
    import string
    rnd = random.Random(7)
    texts = ["A", "otpauth://totp/AURORA%20Endpoint%3Aadmin?secret=JBSWY3DPEHPK3PXP&issuer=AURORA%20Endpoint"]
    texts += ["".join(rnd.choice(string.ascii_letters + string.digits + "%:/?&=") for _ in range(n))
              for n in (17, 40, 77, 120, 160, 200, 213)]
    for t in texts:
        ver, words = qr._codewords(t.encode())
        for mask in range(8):
            g = qr._Grid(ver)
            g.functions()
            g.place(words)
            g.apply_mask(mask)
            g.format_bits(mask)
            ref = qrcode.QRCode(version=ver, error_correction=qrcode.constants.ERROR_CORRECT_M, border=0, mask_pattern=mask)
            ref.add_data(qrcode.util.QRData(t.encode(), mode=qrcode.util.MODE_8BIT_BYTE))
            ref.make(fit=False)
            assert [[bool(v) for v in row] for row in ref.modules] == g.m, (len(t), mask)
    _purge(["app"])


def test_operator_optional_totp(api):
    c, h, main = api
    from app import auth_ext
    op = _operator(c, "qa.p6op2")
    assert c.get("/api/auth/totp/status", headers=op).json() == {"enabled": False, "required": False,
                                                                 "setup_required": False}
    s = c.post("/api/auth/totp/setup", json={}, headers=op).json()["secret"].replace(" ", "")
    st = int(time.time() // 30)
    c.post("/api/auth/totp/enable", json={"code": auth_ext.totp_code(s, st)}, headers=op)
    assert c.post("/api/auth/totp/disable", json={"password": "Qa-Operator!2026p6-b",
                                                  "code": auth_ext.totp_code(s, st + 1)}, headers=op).json()["ok"]
    assert not auth_ext.totp_enabled("qa.p6op2")
    assert auth_ext.match_step(s, "12 34 5", 0) is None
    # RFC 6238 부록 B 시험 벡터 (SHA-1, 비밀키 "12345678901234567890") — 8자리 값의 끝 6자리
    rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert auth_ext.totp_code(rfc, 59 // 30) == "287082"
    assert auth_ext.totp_code(rfc, 1111111109 // 30) == "081804"
    assert auth_ext.totp_code(rfc, 1234567890 // 30) == "005924"
    assert auth_ext.match_step(rfc, "287082", 0, now=59) == 1 and auth_ext.match_step(rfc, "287082", 1, now=59) is None


# ====================================================================== 콘솔 보안: 운영자 관리 범위
def test_operator_scope_filters_and_404(api):
    c, h, main = api
    c.post("/api/rings", json={"ring": "ring2", "copy_from": "ring1"}, headers=h)
    a1 = _enroll(c, h, "p6-31", ring="ring1")
    a2 = _enroll(c, h, "p6-32", ring="ring2")
    hw = {"hash": "s", "system": {"mfr": "합성", "model": "SynBook", "board_serial": "SYN-MB-31"}, "disks": [],
          "security": {}, "win11": {}}
    _checkin(c, a1, "p6-31", hw=hw)
    _checkin(c, a2, "p6-32", hw=dict(hw, system=dict(hw["system"], board_serial="SYN-MB-32")))
    op = _operator(c, "qa.scope")
    assert c.put("/api/operators/qa.scope/scope", json={"rings": ["ring1"]}, headers=op).status_code == 403
    assert c.put("/api/operators/admin/scope", json={"rings": ["ring1"]}, headers=h).status_code == 400
    assert c.put("/api/operators/qa.scope/scope", json={"rings": ["ring9"]}, headers=h).status_code == 400
    assert c.put("/api/operators/qa.scope/scope", json={"rings": ["ring1"]}, headers=h).json()["rings"] == ["ring1"]
    assert c.get("/api/auth/me", headers=op).json()["scope"] == ["ring1"]
    st = c.get("/api/state", headers=op).json()
    assert [a["machine_id"] for a in st["agents"]] == ["p6-31"]
    assert len(c.get("/api/state", headers=h).json()["agents"]) == 2       # 관리자는 전체
    assert c.get("/api/agents/p6-32/detail", headers=op).status_code == 404
    assert c.get("/api/hardware/pc/p6-32", headers=op).status_code == 404
    assert c.get("/api/agents/p6-31/detail", headers=op).status_code == 200
    assert [x["machine_id"] for x in c.get("/api/hardware/assets", headers=op).json()["items"]] == ["p6-31"]
    pid = _upload(c, h, "scoped.exe", _exe("scoped"), pname="합성 범위", version="1").json()["id"]
    assert c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["p6-32"]}, headers=op).status_code == 404
    assert c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["p6-31"]}, headers=op).json()["sent"] == 1
    # '전체 다시 수집'은 범위 안 PC 에만
    assert c.post("/api/hardware/scan", json={}, headers=op).json()["sent"] == 1
    assert c.post("/api/drivers/scan", json={"ring": "ring2"}, headers=op).status_code == 403
    assert c.post("/api/rollouts", json={"package_id": pid, "rings": ["ring2"]}, headers=op).status_code == 403
    # 다른 PC 를 가리키는 배포 기록·엑셀
    dep = [r for r in c.get(f"/api/packages/{pid}/status", headers=h).json()["rows"] if r["machine_id"] == "p6-31"][0]
    assert c.post(f"/api/deployments/{dep['deployment']['id']}/cancel", headers=op).status_code in (200, 409)
    c.post(f"/api/packages/{pid}/deploy", json={"machine_ids": ["p6-32"]}, headers=h)
    d2 = [r for r in c.get(f"/api/packages/{pid}/status", headers=h).json()["rows"] if r["machine_id"] == "p6-32"][0]
    assert c.post(f"/api/deployments/{d2['deployment']['id']}/cancel", headers=op).status_code == 404
    import openpyxl
    x = c.get("/api/hardware/export.xlsx", headers=op)
    rows = list(openpyxl.load_workbook(io.BytesIO(x.content))["자산 대장"].iter_rows(values_only=True))
    assert [r[0] for r in rows[1:]] == ["PC-p6-31"]
    logs = c.get("/api/state", headers=op).json().get("logs", [])
    assert all(l.get("host") != "PC-p6-32" for l in logs)
    # 범위 해제 → 전체
    c.put("/api/operators/qa.scope/scope", json={"rings": []}, headers=h)
    assert len(c.get("/api/state", headers=op).json()["agents"]) == 2
