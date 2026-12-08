"""보안 회귀 시험 (2026-11 보안·운영 QA 조치 항목)

실행:  python -m pip install pytest httpx  →  python -m pytest tests/security -q
- 서버 코드는 임시 폴더에 복사해 실행한다 (실제 DB·키·설정 파일을 건드리지 않음)
- 모든 계정·PC·토큰 값은 시험용 합성 데이터
"""
import base64
import hashlib
import importlib
import json
import os
import shutil
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


@pytest.fixture()
def server(tmp_path, monkeypatch):
    """임시 폴더에 backend/app 를 복사해 import (BASE_DIR = 임시 폴더)"""
    shutil.copytree(os.path.join(ROOT, "backend", "app"), tmp_path / "app")
    (tmp_path / "server_config.json").write_text(json.dumps({"host": "127.0.0.1", "port": 1557, "admin_totp_required": False}), encoding="utf-8")
    _purge(["app"])
    monkeypatch.syspath_prepend(str(tmp_path))
    yield tmp_path
    _purge(["app"])


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    _purge(["config", "pkg_engine", "transport", "agent_log"])
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    yield home / ".aurora"
    _purge(["config", "pkg_engine", "transport", "agent_log"])


# ---------------------------------------------------------------- H-2 입력 검증
def test_register_schema_limits(server):
    from pydantic import ValidationError

    from app.schemas import RegisterRequest

    ok = RegisterRequest(machine_id="4c4c4544-0042-3010-8031-b4c04f4e3132", hostname="QA\x1b[31mPC\r\n",
                         os_name="Windows 11", os_build="24H2", agent_token="A" * 43)
    assert ok.hostname == "QA[31mPC"
    for bad in ({"machine_id": "M" * 100}, {"hostname": "H" * 200}, {"agent_token": "x"},
                {"machine_id": "../../etc"}, {"agent_token": "a b c" * 10}):
        data = dict(machine_id="4c4c4544-0042-3010-8031-b4c04f4e3132", hostname="QA-PC", os_name="W",
                    os_build="1", agent_token="A" * 43)
        data.update(bad)
        with pytest.raises(ValidationError):
            RegisterRequest(**data)


# ---------------------------------------------------------------- 본문 상한·Range·경로
def test_request_guard(server):
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient

    from app.guards import RequestGuardMiddleware, bad_static_path

    app = FastAPI()

    @app.post("/api/auth/login")
    async def login(request: Request):
        return {"n": len(await request.body())}

    @app.get("/assets/x.js")
    def asset(request: Request):
        return {"range": request.headers.get("range")}

    app.add_middleware(RequestGuardMiddleware)
    c = TestClient(app)
    assert c.post("/api/auth/login", content=b"x" * 1000).status_code == 200
    assert c.post("/api/auth/login", content=b"x" * (64 * 1024)).status_code == 413
    assert c.get("/assets/x.js", headers={"Range": "bytes=0-1,2-3"}).json()["range"] is None
    for p in ("/assets/..\\server_config.json", "/assets/\\\\host\\share\\a.js", "/assets/C:/x", "/assets//x"):
        assert bad_static_path(p), p
    assert not bad_static_path("/assets/index-BwRM63yR.js")


# ---------------------------------------------------------------- M-1 · L-1 · L-3 계정
def test_lockout_and_reset(server):
    from app import accounts

    accounts.init_accounts_db()
    temp = accounts.reset_password("admin")
    for i in range(21):
        accounts.authenticate("admin", f"wrong-{i}", f"198.51.100.{i + 1}")
    ok_remote, msg, _ = accounts.authenticate("admin", temp, "203.0.113.50")
    assert not ok_remote and "15분" in msg            # 외부 IP 는 계정 잠금 유지
    assert accounts.authenticate("admin", temp, "127.0.0.1")[0]  # 서버 PC 는 잠금 예외
    for i in range(21):
        accounts.authenticate("admin", f"wrong-{i}", f"198.51.100.{i + 1}")
    temp2 = accounts.reset_password("admin")        # 비상 초기화는 잠금도 해제
    assert accounts.authenticate("admin", temp2, "203.0.113.50")[0]


def test_password_policy(server):
    from app import accounts

    for pw in ("abcd1234", "Password1234", "auroraadmin1", "aaaaaaaaaaaa1", "qa.policy.user-2026"):
        assert accounts.password_problem(pw, "qa.policy.user"), pw
    assert accounts.password_problem("Qa-Synthetic!2026x", "qa.user") == ""


def test_unknown_user_costs_hash(server):
    from app import accounts

    accounts.init_accounts_db()
    accounts.create_account("qa.timing", "operator", "qa", "Qa-Timing!2026-synthetic")

    def med(u):
        xs = []
        for k in range(7):
            t0 = time.perf_counter()
            accounts.authenticate(u, "nope", f"192.0.2.{k + 10}")
            xs.append(time.perf_counter() - t0)
        return sorted(xs)[3]

    a, b = med("qa.timing"), med("qa.nobody")
    assert b > a * 0.5, (a, b)


# ---------------------------------------------------------------- M-3 일련번호
def test_control_seq_monotonic(server):
    from app import control_seq

    a = control_seq.next_seq()
    b = control_seq.next_seq()
    assert b > a
    # 재시작(메모리 초기화) 후에도 줄어들지 않음
    control_seq._state.update(next=0, limit=0, loaded=False)
    assert control_seq.next_seq() > b


# ---------------------------------------------------------------- M-6 백업 보관
def test_backup_retention(server):
    from app import migrations

    os.makedirs(migrations.BACKUP_DIR, exist_ok=True)
    old = time.time() - 120 * 86400
    for i in range(3):
        p = os.path.join(migrations.BACKUP_DIR, f"aurora_enterprise_2026070{i}_000000.db")
        open(p, "wb").write(b"x")
        os.utime(p, (old, old))
    fresh = os.path.join(migrations.BACKUP_DIR, "aurora_enterprise_20261130_000000.db")
    open(fresh, "wb").write(b"x")
    removed = migrations.prune_backups()
    assert len(removed) == 3 and os.path.exists(fresh)


# ---------------------------------------------------------------- 에이전트: H-1 · M-3 · L-5
def _keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def pub(k):
        return base64.b64encode(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def sign(k, body):
        blob = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        return {"signed": base64.b64encode(blob).decode(), "sig": base64.b64encode(k.sign(blob)).decode()}

    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), pub, sign


def test_agent_preset_signing_fingerprint(agent):
    real, evil, pub, sign = _keys()
    fp = hashlib.sha256(base64.b64decode(pub(real))).hexdigest()
    (agent / "agent_config.json").write_text(json.dumps({"server_ip": "127.0.0.1", "signing_fingerprint": fp}))
    pkg_engine = importlib.import_module("pkg_engine")
    pkg_engine.pin_pubkey(pub(evil))
    assert not os.path.exists(pkg_engine.PUBKEY_FILE)
    pkg_engine.pin_pubkey(pub(real))
    body = pkg_engine.verify_control({"control": sign(real, {"v": 1, "mid": "QA-1", "iat": time.time(), "seq": 1})}, "QA-1")
    assert body["seq"] == 1


def test_agent_seq_survives_clock_rollback(agent):
    real, _evil, pub, sign = _keys()
    pkg_engine = importlib.import_module("pkg_engine")
    pkg_engine.pin_pubkey(pub(real))
    now = time.time()
    v = pkg_engine.verify_control
    v({"control": sign(real, {"v": 1, "mid": "QA-1", "iat": now + 3600, "seq": 101})}, "QA-1")
    v({"control": sign(real, {"v": 1, "mid": "QA-1", "iat": now, "seq": 102})}, "QA-1")   # 시계 되돌림 후 정상
    with pytest.raises(pkg_engine.PackageError):
        v({"control": sign(real, {"v": 1, "mid": "QA-1", "iat": now + 3600, "seq": 101})}, "QA-1")  # 재전송
    with pytest.raises(pkg_engine.PackageError):
        v({"control": sign(real, {"v": 1, "mid": "QA-1", "iat": now + 9999})}, "QA-1")  # 번호 없는 옛 응답


def test_agent_uninstaller_location(agent):
    pkg_engine = importlib.import_module("pkg_engine")
    with pytest.raises(pkg_engine.PackageError):
        pkg_engine.check_uninstaller('"C:\\Users\\qa\\AppData\\Local\\Tool\\uninst.exe" /S')
    with pytest.raises(pkg_engine.PackageError):
        pkg_engine.check_uninstaller("C:\\Users\\Public\\x.exe /quiet")
    pkg_engine.check_uninstaller('"C:\\Program Files\\Tool\\unins000.exe" /SILENT')
    pkg_engine.check_uninstaller("MsiExec.exe /X{00000000-0000-0000-0000-000000000000}")
