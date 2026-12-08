"""사내 공용 프로그램 배포

흐름
 1) 관리자가 설치 파일(.msi/.exe)을 업로드 → 서버가 SHA-256 을 계산해 packages/ 에 보관
 2) 관리자·운영자가 대상 PC를 골라 설치/삭제 요청 → PC별 배포 기록(PackageDeployment) + 명령 대기열 적재
    (온라인 PC는 즉시, 꺼진 PC는 다음 부팅 시 전달 — 기존 명령 대기열과 동일)
 3) 에이전트가 명령의 '서버 서명'을 검증한 뒤 파일을 받아 해시를 확인하고 백그라운드로 무인 설치
 4) 진행 상황(다운로드 %, 설치 중, 성공/실패, 종료 코드)을 /api/agent/progress 로 즉시 보고

위변조 방지 (서버 서명 키 고정)
 - 서버는 처음 실행 시 Ed25519 서명 키(signing.key, Windows DPAPI 보호)를 만든다.
 - 에이전트는 처음 연결될 때 공개키를 받아 저장하고 이후 바꾸지 않는다(최초 신뢰).
 - 설치·삭제 명령의 내용(파일 해시·크기·실행 옵션·대상 PC)은 모두 서명되며,
   에이전트는 서명이 맞지 않거나 다른 PC 대상이면 실행하지 않는다.
 - 따라서 HTTP 평문이어도 중간에서 파일이나 명령을 바꿔치기할 수 없다.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import time
import urllib.parse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from . import filecheck
from .database import BASE_DIR, get_db
from .keystore import load_or_create
from .models import Agent, AgentCommand, PackageDeployment, SoftwarePackage
from .schemas import (DeployRequest, PackageCreateRequest, PackageUpdateRequest, ProgressReport, RejectRequest,
                      SelfInstallRequest)
from .security import require_admin_role, require_ready, verify_admin, verify_agent
from .settings import DEPLOY_KEEP_DAYS, PACKAGE_MAX_BYTES, SERVER_CONFIG

PACKAGE_DIR = os.path.join(BASE_DIR, "packages")
UPLOAD_DIR = os.path.join(PACKAGE_DIR, "_uploads")
SIGNING_KEY_FILE = os.path.join(BASE_DIR, "signing.key")
ALLOWED_EXT = {".msi": "msi", ".exe": "exe", ".zip": "driver",  # zip = INF 드라이버 묶음 (v3.0 P4)
               ".ps1": "script", ".cmd": "script", ".bat": "script"}  # 스크립트 (v3.0 P6, 관리자 전용)
SCRIPT_MAX_BYTES = 1024 * 1024
P6_MIN_AGENT = (1, 9, 0)  # 감지 규칙·이어받기·스크립트 (v3.0 P6)
DETECT_TYPES = ("name", "msi", "file", "reg", "none")
DETECT_LABEL = {"name": "표시 이름", "msi": "MSI ProductCode", "file": "파일 버전", "reg": "레지스트리 값", "none": "감지 안 함"}
GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
FILE_RE = re.compile(r"^(%(ProgramFiles|ProgramFiles\(x86\)|ProgramW6432|SystemRoot|windir|ProgramData|CommonProgramFiles)%|[A-Za-z]:)\\[^<>\"|?*\x00-\x1f]{1,250}$", re.I)
REG_RE = re.compile(r"^HKLM\\[^|\x00-\x1f]{1,250}\|[^|\x00-\x1f]{0,100}$", re.I)
MAX_DL = int(SERVER_CONFIG.get("max_concurrent_downloads", 20) or 20)  # 동시 다운로드 (S3)
DL_IDLE_SEC = 120  # 이 시간 동안 데이터를 보내지 않은 다운로드는 끝난 것으로 본다
ICON_DIR = os.path.join(PACKAGE_DIR, "icons")
ICON_MAX_BYTES = 128 * 1024
ICON_TYPES = {b"\x89PNG\r\n\x1a\n": ("png", "image/png"), b"\x00\x00\x01\x00": ("ico", "image/x-icon")}
ACTIVE_STATES = ("queued", "sent", "downloading", "installing", "uninstalling")  # 설치 파일 다운로드 허용 상태
BUSY_STATES = ACTIVE_STATES + ("requested", "waiting")  # 같은 PC·프로그램에 새 요청을 받지 않는 상태
TERMINAL_STATES = ("success", "failed", "cancelled", "rejected")
SELF_PREFIX = "셀프 설치"
SELF_RATE_PER_HOUR = 20  # PC 1대가 1시간에 보낼 수 있는 셀프 설치 요청 수
# 설치 센터(요청한 PC 자신)에 보여줄 이름: 요청한 PC는 켜져 있으므로 'PC 꺼짐' 대신 준비 중으로 표시
SELF_LABEL = {"queued": "설치 준비 중", "sent": "설치 준비 중"}
STATUS_LABEL = {
    "requested": "승인 대기", "rejected": "거절됨", "waiting": "선행 프로그램 대기",
    "queued": "대기 (PC 꺼짐)", "sent": "전달됨", "downloading": "다운로드 중", "installing": "설치 중",
    "uninstalling": "삭제 중", "success": "완료", "failed": "실패", "cancelled": "취소됨",
}

router = APIRouter()


def _main():
    """main.py 의 공용 도우미(로그·알림·실시간 푸시) 사용 (순환 import 방지를 위해 호출 시점에 가져옴)"""
    from . import main as m

    return m


def _agent_ver(v: str) -> tuple:
    out = []
    for part in str(v or "").split(".")[:3]:
        out.append(int(re.sub(r"\D.*$", "", part) or 0) if part else 0)
    return tuple(out + [0] * (3 - len(out)))


def supports_p6(a: Agent) -> bool:
    return _agent_ver(a.agent_ver) >= P6_MIN_AGENT


def prereq_ids(p: SoftwarePackage) -> list[int]:
    try:
        return [int(x) for x in json.loads(p.prereq_json or "[]")][:5]
    except (ValueError, TypeError):
        return []


# ==========================================================
# 서명 키
# ==========================================================
_signing_key: Ed25519PrivateKey | None = None
_sign_lock = threading.Lock()


def _private_key() -> Ed25519PrivateKey:
    global _signing_key
    with _sign_lock:
        if _signing_key is None:
            raw = load_or_create(SIGNING_KEY_FILE, lambda: secrets.token_bytes(32))
            _signing_key = Ed25519PrivateKey.from_private_bytes(raw)
    return _signing_key


def public_key_b64() -> str:
    pub = _private_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(pub).decode("ascii")


def signing_fingerprint() -> str:
    """서명 공개키 SHA-256 (콘솔·에이전트에서 같은 값으로 대조)"""
    return hashlib.sha256(base64.b64decode(public_key_b64())).hexdigest()


def sign_payload(data: dict) -> dict:
    """서명 대상 JSON 바이트 자체를 함께 보내므로 에이전트는 재직렬화 없이 그대로 검증한다"""
    blob = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = _private_key().sign(blob)
    return {"signed": base64.b64encode(blob).decode("ascii"), "sig": base64.b64encode(sig).decode("ascii")}


# ==========================================================
# 업로드 (python-multipart 없이 파일 본문을 그대로 스트리밍 수신)
# ==========================================================
_uploads: dict[str, dict] = {}
_upload_lock = threading.Lock()


def _cleanup_uploads(max_age: float = 3600):
    now = time.time()
    with _upload_lock:
        for uid, u in list(_uploads.items()):
            if now - u["created"] > max_age:
                try:
                    os.remove(u["path"])
                except OSError:
                    pass
                _uploads.pop(uid, None)


def _safe_filename(name: str) -> str:
    name = os.path.basename(urllib.parse.unquote(name or "")).strip()
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name)
    return name[:200]


@router.post("/api/packages/upload", dependencies=[Depends(require_ready)])
async def upload_package_file(
    request: Request,
    x_file_name: str = Header(default=""),
    _: dict = Depends(require_admin_role),
):
    """1단계: 설치 파일 업로드 → upload_id 발급 (메타 정보 등록은 POST /api/packages)"""
    filename = _safe_filename(x_file_name)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXT:
        raise HTTPException(status_code=400, detail="설치 파일은 .msi · .exe, 드라이버는 .zip(INF 묶음)만 올릴 수 있습니다.")
    length = int(request.headers.get("content-length") or 0)
    if length > PACKAGE_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"파일이 너무 큽니다 (최대 {PACKAGE_MAX_BYTES // 1024**3}GB).")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    if length and shutil.disk_usage(UPLOAD_DIR).free < length + 1024**3:
        raise HTTPException(status_code=507, detail="서버 디스크 여유 공간이 부족합니다.")
    _cleanup_uploads()

    uid = secrets.token_hex(12)
    path = os.path.join(UPLOAD_DIR, uid + ".part")
    h = hashlib.sha256()
    size = 0
    try:
        with open(path, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > PACKAGE_MAX_BYTES:
                    raise HTTPException(status_code=413, detail="파일이 너무 큽니다.")
                h.update(chunk)
                f.write(chunk)
    except BaseException:
        try:
            os.remove(path)
        except OSError:
            pass
        raise
    if size == 0:
        os.remove(path)
        raise HTTPException(status_code=400, detail="빈 파일입니다.")
    kind = ALLOWED_EXT[ext]
    if kind == "script" and size > SCRIPT_MAX_BYTES:
        os.remove(path)
        raise HTTPException(status_code=413, detail=f"스크립트는 {SCRIPT_MAX_BYTES // 1024}KB 이하만 올릴 수 있습니다.")
    problem = filecheck.check_format(path, kind)
    sig_status, signer, av = "", "", ""
    drv = None
    if not problem and kind == "script":
        sig_status, signer = "", ""  # 스크립트는 관리자 전용·서명 명령으로만 실행 (PKG-2). 코드 서명 검사 대상 아님
    elif not problem and kind == "driver":
        # 드라이버: INF 정보 + 모든 카탈로그(.cat) 서명. 서명이 없거나 손상된 묶음은 설정과 관계없이 거부 (DRV-1)
        drv = await run_in_threadpool(filecheck.driver_meta, path)
        sig_status, signer = drv["sig_status"], drv["sig_signer"]
        if sig_status in ("unsigned", "invalid"):
            problem = (f"카탈로그(.cat) 서명이 {filecheck.SIG_LABEL.get(sig_status)} 상태라 등록하지 않습니다 — "
                       "서명된 드라이버만 배포할 수 있습니다.")
    elif not problem:
        sig_status, signer = await run_in_threadpool(filecheck.check_signature, path)
        if SERVER_CONFIG.get("require_signed_packages") and sig_status != "valid":
            problem = (f"코드 서명이 유효한 설치 파일만 등록할 수 있습니다 (현재: {filecheck.SIG_LABEL.get(sig_status)}). "
                       "설정 › 보안 설정에서 변경할 수 있습니다.")
    if not problem:
        av = await run_in_threadpool(filecheck.scan_malware, path)
        if av == "detected":
            problem = "Microsoft Defender 가 악성 코드를 탐지해 등록하지 않았습니다."
        elif av == "skipped":
            if SERVER_CONFIG.get("require_malware_scan"):
                problem = ("백신 검사(Microsoft Defender)를 하지 못해 등록하지 않았습니다. 서버 PC의 Defender 상태를 확인하세요 "
                           "(설정 › 보안 설정의 '백신 검사 필수'를 끄면 경고만 남기고 등록합니다).")
            else:
                _main().log_event_safe("console", f"설치 파일 백신 검사 생략: {filename} — Defender 를 실행하지 못함")
                _main().notify_console_safe(
                    "warn", "security", f"백신 검사 없이 등록: {filename}",
                    "서버 PC에서 Microsoft Defender 검사를 실행하지 못해 검사 없이 등록했습니다. "
                    "배포 전에 직접 검사하거나, 설정 › 보안 설정에서 '백신 검사 필수'를 켜세요.")
    if problem:
        try:
            os.remove(path)
        except OSError:
            pass
        _main().log_event_safe("console", f"설치 파일 업로드 거부: {filename} — {problem}")
        raise HTTPException(status_code=400, detail=problem)
    info = {"path": path, "filename": filename, "size": size, "sha256": h.hexdigest(), "kind": kind,
            "created": time.time(), "sig_status": sig_status, "sig_signer": signer, "av_status": av, "drv": drv}
    with _upload_lock:
        _uploads[uid] = info
    return {"upload_id": uid, "filename": filename, "size": size, "sha256": info["sha256"], "kind": info["kind"],
            "sig_status": sig_status, "sig_label": filecheck.SIG_LABEL.get(sig_status, ""), "sig_signer": signer,
            "av_status": av, "drv": drv}


# ==========================================================
# 설치 여부 확인 (에이전트가 보고한 '프로그램 추가/제거' 목록과 비교)
# ==========================================================
def detect(pkg: SoftwarePackage, software: list[dict]) -> tuple[bool, str]:
    """표시 이름(부분 일치) 기준 — 감지 규칙이 없거나 PC가 규칙 결과를 보고하지 않은 경우의 기본값"""
    key = (pkg.detect_name or pkg.name or "").strip().lower()
    if not key:
        return False, ""
    for s in software:
        if key in str(s.get("name", "")).lower():
            return True, str(s.get("version", ""))
    return False, ""


def _pkg_detect(agent: Agent) -> dict:
    try:
        d = json.loads(agent.pkg_detect_json or "{}")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def detect_on(p: SoftwarePackage, agent: Agent, software: list[dict] | None = None) -> tuple[bool, str, str]:
    """감지 규칙(S2)으로 설치 여부 (설치됨, 버전, 근거). 규칙 결과가 없는 PC(구버전 등)는 표시 이름으로"""
    software = _software(agent) if software is None else software
    t = p.detect_type or "name"
    if t == "msi" and p.detect_value:
        if any("product_code" in s for s in software):  # 에이전트 1.9+ 만 ProductCode 를 보고
            code = p.detect_value.upper()
            for s in software:
                if str(s.get("product_code") or "").upper() == code:
                    return True, str(s.get("version", "")), "msi"
            return False, "", "msi"
    elif t in ("file", "reg"):
        r = _pkg_detect(agent).get(str(p.id))
        if isinstance(r, list) and len(r) == 2:
            return bool(r[0]), str(r[1] or ""), t
    elif t == "none":
        return False, "", "none"
    ok, ver = detect(p, software)
    return ok, ver, "name"


def install_state(p: SoftwarePackage, agent: Agent, software: list[dict] | None = None) -> tuple[str, str]:
    """(none | installed | update, 설치 버전) — 설치된 버전이 등록 버전보다 낮으면 update (업그레이드 판정)"""
    ok, ver, _ = detect_on(p, agent, software)
    if not ok:
        return "none", ver
    if ver and p.version and _ver_tuple(ver) < _ver_tuple(p.version):
        return "update", ver
    return "installed", ver


def control_detects(db: Session) -> list[dict]:
    """에이전트가 직접 평가해야 하는 감지 규칙(파일·레지스트리) — 서명 제어 데이터 pdet"""
    rows = (db.query(SoftwarePackage).filter(SoftwarePackage.detect_type.in_(("file", "reg")),
                                             SoftwarePackage.kind != "driver")
            .order_by(SoftwarePackage.id).limit(200).all())
    return [{"id": p.id, "t": p.detect_type, "v": p.detect_value} for p in rows if p.detect_value]


def ingest_detect(agent: Agent, data: dict | None) -> None:
    if not isinstance(data, dict):
        return
    out = {}
    for k, v in list(data.items())[:300]:
        if str(k).isdigit() and isinstance(v, (list, tuple)) and len(v) == 2:
            out[str(k)] = [bool(v[0]), str(v[1] or "")[:64]]
    agent.pkg_detect_json = json.dumps(out)


def _software(agent: Agent) -> list[dict]:
    try:
        return json.loads(agent.software_json or "[]")
    except ValueError:
        return []


def _serialize_pkg(p: SoftwarePackage, agents: list[Agent] | None = None) -> dict:
    d = {
        "id": p.id, "name": p.name, "version": p.version, "publisher": p.publisher, "filename": p.filename,
        "size": p.size, "sha256": p.sha256, "kind": p.kind, "install_args": p.install_args,
        "uninstall_cmd": p.uninstall_cmd, "detect_name": p.detect_name, "timeout_min": p.timeout_min,
        "notes": p.notes, "created_by": p.created_by, "created_at": p.created_at, "updated_at": p.updated_at,
        "description": p.description or "", "self_service": bool(p.self_service), "self_approval": bool(p.self_approval),
        "has_icon": bool(p.icon_type), "icon_rev": p.icon_rev or 0,
        "sig_status": p.sig_status or "", "sig_label": filecheck.SIG_LABEL.get(p.sig_status or "", ""),
        "sig_signer": p.sig_signer or "", "av_status": p.av_status or "",
        "detect_type": p.detect_type or "name", "detect_value": p.detect_value or "",
        "detect_label": DETECT_LABEL.get(p.detect_type or "name", ""), "prereq_ids": prereq_ids(p),
        "script_type": os.path.splitext(p.filename or "")[1].lower().lstrip(".") if p.kind == "script" else "",
    }
    if agents is not None:
        latest = _latest_deployments(p)
        states = [install_state(p, a)[0] for a in agents] if p.kind != "script" else []
        d["installed_count"] = sum(1 for x in states if x != "none")
        d["update_count"] = sum(1 for x in states if x == "update")
        d["active_count"] = sum(1 for dep in latest.values() if dep.status in ACTIVE_STATES)
        d["failed_count"] = sum(1 for dep in latest.values() if dep.status == "failed")
        d["requested_count"] = sum(1 for dep in latest.values() if dep.status == "requested")
    return d


def _latest_deployments(p: SoftwarePackage) -> dict[str, PackageDeployment]:
    latest: dict[str, PackageDeployment] = {}
    for dep in sorted(p.deployments, key=lambda x: x.id):
        latest[dep.machine_id] = dep
    return latest


def _serialize_dep(d: PackageDeployment) -> dict:
    return {
        "id": d.id, "package_id": d.package_id, "machine_id": d.machine_id, "action": d.action,
        "status": d.status, "status_label": STATUS_LABEL.get(d.status, d.status), "progress": d.progress,
        "exit_code": d.exit_code, "message": d.message, "requested_by": d.requested_by,
        "created_at": d.created_at, "updated_at": d.updated_at, "output": d.output or "",
        "rollout_id": d.rollout_id, "attempt": d.attempt or 1, "after_id": d.after_id,
        "package_name": d.package.name if d.package else "", "package_version": d.package.version if d.package else "",
        "hostname": d.agent.hostname if d.agent else "",
    }


def _get_pkg(db: Session, pid: int) -> SoftwarePackage:
    p = db.query(SoftwarePackage).filter(SoftwarePackage.id == pid).first()
    if not p:
        raise HTTPException(status_code=404, detail="프로그램을 찾을 수 없습니다.")
    return p


# ==========================================================
# 콘솔 API
# ==========================================================
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]


@router.get("/api/packages", dependencies=ADMIN_DEPS)
def list_packages(kind: str = "", db: Session = Depends(get_db)):
    """프로그램 목록. 드라이버(INF) 묶음은 kind=driver 일 때만 (드라이버 관리 화면)"""
    agents = db.query(Agent).filter(Agent.status == "active").all()
    q = db.query(SoftwarePackage)
    q = q.filter(SoftwarePackage.kind == "driver") if kind == "driver" else q.filter(SoftwarePackage.kind != "driver")
    pkgs = q.order_by(SoftwarePackage.name, SoftwarePackage.id.desc()).all()
    out = []
    for p in pkgs:
        d = _serialize_pkg(p, agents)
        if p.kind == "driver":
            d["installed_count"] = len(_drivers().installed_versions(db, p))
        out.append(d)
    return {"packages": out, "signing_key": public_key_b64()[:12]}


def _drivers():
    from . import drivers
    return drivers


def _validate_detect(t: str, v: str, kind: str) -> tuple[str, str]:
    t, v = (t or "name").strip(), (v or "").strip()
    if t not in DETECT_TYPES:
        raise HTTPException(status_code=400, detail="감지 규칙 종류가 올바르지 않습니다.")
    if t == "none" and kind != "script":
        raise HTTPException(status_code=400, detail="'감지 안 함'은 스크립트에만 쓸 수 있습니다.")
    if t == "msi" and not GUID_RE.match(v):
        raise HTTPException(status_code=400, detail="MSI ProductCode 는 {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} 형식입니다.")
    if t == "file" and not FILE_RE.match(v):
        raise HTTPException(status_code=400, detail="파일 경로는 %ProgramFiles%\\... 또는 C:\\... 같은 절대 경로로 입력하세요.")
    if t == "reg" and not REG_RE.match(v):
        raise HTTPException(status_code=400, detail="레지스트리 값은 HKLM\\경로|값이름 형식입니다 (HKLM 만 지원).")
    if t in ("name", "none"):
        v = ""
    return t, v[:512]


def _validate_prereqs(db: Session, ids: list[int], self_id: int | None) -> list[int]:
    out = []
    for pid in dict.fromkeys(int(x) for x in ids or []):
        if pid == self_id:
            raise HTTPException(status_code=400, detail="자기 자신을 선행 프로그램으로 지정할 수 없습니다.")
        q = db.query(SoftwarePackage).filter(SoftwarePackage.id == pid).first()
        if not q or q.kind not in ("msi", "exe"):
            raise HTTPException(status_code=400, detail="선행 프로그램은 등록된 MSI·EXE 프로그램만 지정할 수 있습니다.")
        out.append(pid)
    if self_id is not None:  # 순환 확인: 선행 프로그램을 따라가다 자기 자신이 나오면 거부
        seen, stack = set(), list(out)
        while stack:
            cur = stack.pop()
            if cur == self_id:
                raise HTTPException(status_code=400, detail="선행 프로그램이 서로를 가리킵니다 (순환).")
            if cur in seen:
                continue
            seen.add(cur)
            q = db.query(SoftwarePackage).filter(SoftwarePackage.id == cur).first()
            stack.extend(prereq_ids(q) if q else [])
    return out[:5]


def _validate_meta(req) -> None:
    if not (req.name or "").strip():
        raise HTTPException(status_code=400, detail="프로그램 이름을 입력하세요.")
    if not 1 <= int(req.timeout_min) <= 240:
        raise HTTPException(status_code=400, detail="설치 제한 시간은 1~240분 사이로 입력하세요.")
    for label, v in (("설치 옵션", req.install_args), ("삭제 명령", req.uninstall_cmd)):
        if any(ord(ch) < 32 for ch in (v or "")):
            raise HTTPException(status_code=400, detail=f"{label}에 줄바꿈·제어 문자를 넣을 수 없습니다.")
        if (v or "").count('"') % 2:
            raise HTTPException(status_code=400, detail=f"{label}의 따옴표(\")가 짝이 맞지 않습니다.")


@router.post("/api/packages", dependencies=[Depends(require_ready)])
def create_package(req: PackageCreateRequest, db: Session = Depends(get_db),
                   actor: dict = Depends(require_admin_role)):
    """2단계: 업로드한 파일에 이름·버전·무인 설치 옵션을 붙여 프로그램으로 등록"""
    _validate_meta(req)
    with _upload_lock:
        up = _uploads.pop(req.upload_id, None)
    if not up or not os.path.exists(up["path"]):
        raise HTTPException(status_code=400, detail="업로드한 파일을 찾을 수 없습니다. 다시 올려 주세요.")
    dup = db.query(SoftwarePackage).filter(SoftwarePackage.sha256 == up["sha256"]).first()
    if dup:
        os.remove(up["path"])
        raise HTTPException(status_code=400, detail=f"같은 파일이 이미 '{dup.name} {dup.version}'(으)로 등록되어 있습니다.")
    if up["kind"] == "script" and actor.get("role") != "admin":
        raise HTTPException(status_code=403, detail="스크립트는 관리자만 등록할 수 있습니다.")
    dt, dv = _validate_detect(req.detect_type if up["kind"] != "script" or req.detect_type != "name" else "none",
                              req.detect_value, up["kind"])
    pre = _validate_prereqs(db, req.prereq_ids, None) if up["kind"] in ("msi", "exe") else []
    ext = os.path.splitext(up["filename"])[1].lower().lstrip(".") if up["kind"] == "script" else up["kind"]
    stored = f"{up['sha256'][:16]}_{secrets.token_hex(4)}.{ext}"
    os.makedirs(PACKAGE_DIR, exist_ok=True)
    os.replace(up["path"], os.path.join(PACKAGE_DIR, stored))
    now = time.time()
    p = SoftwarePackage(
        name=req.name.strip()[:128], version=req.version.strip()[:64], publisher=req.publisher.strip()[:128],
        filename=up["filename"], stored_name=stored, size=up["size"], sha256=up["sha256"], kind=up["kind"],
        install_args=req.install_args.strip()[:512], uninstall_cmd=req.uninstall_cmd.strip()[:1024],
        detect_name=(req.detect_name.strip() or req.name.strip())[:256], timeout_min=int(req.timeout_min),
        notes=req.notes[:2000], description=req.description.strip()[:500], self_service=bool(req.self_service) and up["kind"] != "driver",
        self_approval=bool(req.self_approval), created_by=actor["username"], created_at=now, updated_at=now,
        sig_status=up.get("sig_status", ""), sig_signer=up.get("sig_signer", ""), av_status=up.get("av_status", ""),
        detect_type=dt, detect_value=dv, prereq_json=json.dumps(pre),
    )
    if p.kind == "script":
        p.self_service = False  # 스크립트는 설치 센터에 공개하지 않음 (관리자 전용, PKG-2)
    db.add(p)
    what = {"driver": "드라이버 등록", "script": "스크립트 등록"}.get(p.kind, "프로그램 등록")
    _main().log_event(db, "console", f"{what}: {p.name} {p.version} ({p.filename}, {p.size:,} bytes) by {actor['username']}")
    db.commit()
    return {"ok": True, "id": p.id}


@router.put("/api/packages/{pid}", dependencies=[Depends(require_ready)])
def update_package(pid: int, req: PackageUpdateRequest, db: Session = Depends(get_db),
                   actor: dict = Depends(require_admin_role)):
    _validate_meta(req)
    p = _get_pkg(db, pid)
    p.name = req.name.strip()[:128]
    p.version = req.version.strip()[:64]
    p.publisher = req.publisher.strip()[:128]
    p.install_args = req.install_args.strip()[:512]
    p.uninstall_cmd = req.uninstall_cmd.strip()[:1024]
    p.detect_name = (req.detect_name.strip() or p.name)[:256]
    p.timeout_min = int(req.timeout_min)
    p.notes = req.notes[:2000]
    p.description = req.description.strip()[:500]
    p.self_service = bool(req.self_service) and p.kind not in ("driver", "script")  # 드라이버·스크립트는 비공개
    p.self_approval = bool(req.self_approval)
    if p.kind != "driver":
        p.detect_type, p.detect_value = _validate_detect(req.detect_type, req.detect_value, p.kind)
    if p.kind in ("msi", "exe"):
        p.prereq_json = json.dumps(_validate_prereqs(db, req.prereq_ids, p.id))
    p.updated_at = time.time()
    _main().log_event(db, "console", f"프로그램 정보 수정: {p.name} {p.version} by {actor['username']}")
    db.commit()
    return {"ok": True}


@router.delete("/api/packages/{pid}", dependencies=[Depends(require_ready)])
def delete_package(pid: int, db: Session = Depends(get_db), actor: dict = Depends(require_admin_role)):
    p = _get_pkg(db, pid)
    # 아직 전달되지 않은 설치·삭제 명령은 대기열에서 제거
    for d in p.deployments:
        if d.command_id:
            db.query(AgentCommand).filter(AgentCommand.id == d.command_id).delete()
    name = f"{p.name} {p.version}"
    path = os.path.join(PACKAGE_DIR, p.stored_name)
    db.delete(p)
    _main().log_event(db, "console", f"프로그램 삭제: {name} by {actor['username']}")
    icon = _icon_path(p)
    db.commit()
    for f in (path, icon):
        try:
            if f:
                os.remove(f)
        except OSError:
            pass
    return {"ok": True}


@router.get("/api/packages/{pid}/status", dependencies=ADMIN_DEPS)
def package_status(pid: int, db: Session = Depends(get_db)):
    """프로그램별 PC 현황: 설치 여부(프로그램 목록 기준) + 마지막 배포 요청 상태"""
    m = _main()
    p = _get_pkg(db, pid)
    latest = _latest_deployments(p)
    rows = []
    drv_map = _drivers().installed_versions(db, p) if p.kind == "driver" else None
    for a in db.query(Agent).filter(Agent.status == "active").order_by(Agent.hostname).all():
        state = ""
        if drv_map is not None:  # 드라이버: 이 버전을 쓰는 장치가 인벤토리에 있는지
            installed, ver = a.machine_id in drv_map, drv_map.get(a.machine_id, "")
        elif p.kind == "script":
            installed, ver = False, ""
        else:
            state, ver = install_state(p, a)
            installed = state != "none"
        dep = latest.get(a.machine_id)
        rows.append({
            "machine_id": a.machine_id, "hostname": a.hostname, "ip": a.ip, "ring": a.ring,
            "online": m.is_online(a), "installed": installed, "installed_version": ver, "state": state,
            "agent_ver": a.agent_ver or "", "p6": supports_p6(a),
            "software_ts": a.software_ts, "deployment": _serialize_dep(dep) if dep else None,
        })
    return {"package": _serialize_pkg(p), "rows": rows}


def _issue(db: Session, p: SoftwarePackage, dep: PackageDeployment, now: float) -> None:
    """배포 기록에 서명된 설치/삭제 명령을 붙여 대기열에 넣는다 (관리자 배포·셀프 설치·승인 공용)"""
    body = {
        "v": 1, "deployment_id": dep.id, "package_id": p.id, "machine_id": dep.machine_id, "action": dep.action,
        "name": p.name, "version": p.version, "kind": p.kind, "filename": p.filename, "sha256": p.sha256,
        "size": p.size, "install_args": p.install_args, "uninstall_cmd": p.uninstall_cmd,
        "detect_name": p.detect_name, "timeout_min": p.timeout_min, "issued_at": now,
    }
    if (p.detect_type or "name") != "name":  # v3.0 P6 감지 규칙 (1.8 이하 에이전트는 무시하고 표시 이름 사용)
        body["detect"] = {"t": p.detect_type, "v": p.detect_value or ""}
    payload = {"deployment_id": dep.id, **sign_payload(body)}
    cmd = AgentCommand(machine_id=dep.machine_id, cmd_type=f"pkg_{dep.action}",
                       payload_json=json.dumps(payload, ensure_ascii=False), created_at=now)
    db.add(cmd)
    db.flush()
    dep.status, dep.command_id, dep.updated_at = "queued", cmd.id, now


def _file_ok(p: SoftwarePackage) -> bool:
    return os.path.exists(os.path.join(PACKAGE_DIR, p.stored_name))


def _busy_dep(db: Session, pid: int, mid: str) -> PackageDeployment | None:
    return (db.query(PackageDeployment)
            .filter(PackageDeployment.package_id == pid, PackageDeployment.machine_id == mid,
                    PackageDeployment.status.in_(BUSY_STATES))
            .order_by(PackageDeployment.id.desc()).first())


def _pending_prereq(db: Session, p: SoftwarePackage, a: Agent, who: str, now: float, depth: int = 0,
                    create: bool = True) -> PackageDeployment | None:
    """설치되지 않은 선행 프로그램이 있으면 그 배포(없으면 새로 만듦)를 돌려준다 (S6). 여러 개면 마지막 것"""
    last = None
    for qid in prereq_ids(p):
        q = db.query(SoftwarePackage).filter(SoftwarePackage.id == qid).first()
        if not q or install_state(q, a)[0] == "installed":
            continue
        dep = _busy_dep(db, q.id, a.machine_id)
        if dep is None and create and depth < 3 and _file_ok(q):
            dep = start_install(db, q, a, who, now, depth=depth + 1)
        if dep is not None and dep.status in BUSY_STATES:
            last = dep
    return last


def start_install(db: Session, p: SoftwarePackage, a: Agent, who: str, now: float, dep: PackageDeployment | None = None,
                  rollout_id: int | None = None, depth: int = 0, attempt: int = 1) -> PackageDeployment:
    """설치 배포 시작: 선행 프로그램이 없으면 바로 명령, 있으면 선행 배포를 먼저 만들고 이 배포는 '선행 대기'"""
    if dep is None:
        dep = PackageDeployment(package_id=p.id, machine_id=a.machine_id, action="install", status="queued",
                                requested_by=who[:64], created_at=now, updated_at=now, rollout_id=rollout_id,
                                attempt=attempt)
        db.add(dep)
        db.flush()
    pre = _pending_prereq(db, p, a, who, now, depth) if p.kind in ("msi", "exe") else None
    if pre is not None:
        dep.status, dep.after_id, dep.command_id, dep.updated_at = "waiting", pre.id, None, now
        dep.message = f"선행 프로그램 '{pre.package.name if pre.package else pre.package_id}' 설치 후 진행"
    else:
        _issue(db, p, dep, now)
    return dep


def _release_waiting(db: Session, done: PackageDeployment, now: float) -> list[str]:
    """선행 배포가 끝나면 기다리던 배포를 진행(성공) 또는 실패 처리. 깨울 PC 목록 반환"""
    woke = []
    for w in db.query(PackageDeployment).filter(PackageDeployment.status == "waiting",
                                                 PackageDeployment.after_id == done.id).all():
        name = done.package.name if done.package else f"#{done.package_id}"
        if done.status != "success":
            w.status, w.updated_at, w.after_id = "failed", now, None
            w.message = f"선행 프로그램 '{name}' 설치가 끝나지 않아 진행하지 않음 ({STATUS_LABEL.get(done.status, done.status)})"
            _release_waiting(db, w, now)
            continue
        if not w.package or not w.agent or not _file_ok(w.package):
            w.status, w.updated_at, w.message = "failed", now, "서버에 설치 파일이 없음"
            continue
        start_install(db, w.package, w.agent, w.requested_by or "", now, dep=w)
        woke.append(w.machine_id)
    return woke


@router.post("/api/packages/{pid}/deploy", dependencies=ADMIN_DEPS)
def deploy_package(pid: int, req: DeployRequest, db: Session = Depends(get_db),
                   actor: dict = Depends(verify_admin)):
    """선택 PC에 설치/삭제 요청 (운영자도 가능). 온라인 PC는 즉시, 꺼진 PC는 다음 부팅 시 적용"""
    m = _main()
    if req.action not in ("install", "uninstall"):
        raise HTTPException(status_code=400, detail="지원하지 않는 작업입니다.")
    p = _get_pkg(db, pid)
    if p.kind == "driver":
        # 드라이버 배포는 관리자만 (계획서 10장), 삭제 대신 롤백
        m._need_admin(actor, "드라이버 배포")
        if req.action != "install":
            raise HTTPException(status_code=400, detail="드라이버는 삭제 대신 [드라이버 관리 › 롤백]을 사용합니다.")
    if p.kind == "script":
        m._need_admin(actor, "스크립트 배포")  # PKG-2
        if req.action != "install":
            raise HTTPException(status_code=400, detail="스크립트는 실행만 할 수 있습니다.")
    if not _file_ok(p):
        raise HTTPException(status_code=410, detail="서버에 설치 파일이 없습니다. 다시 업로드하세요.")
    sent, queued, skipped, notify_ids = [], [], [], []
    now = time.time()
    for mid in req.machine_ids:
        a = db.query(Agent).filter(Agent.machine_id == mid, Agent.status == "active").first()
        if not a:
            continue
        if p.kind == "driver" and not _drivers().supports_drv(a):
            skipped.append(f"{a.hostname}(에이전트 1.7 미만)")  # 구버전은 드라이버 묶음을 설치하지 못함
            continue
        if p.kind == "script" and not supports_p6(a):
            skipped.append(f"{a.hostname}(에이전트 1.9 미만)")  # 구버전은 스크립트를 실행하지 못함
            continue
        busy = _busy_dep(db, p.id, mid)
        if busy and busy.status == "requested" and req.action == "install":
            # 승인 대기 중인 셀프 설치 요청이 있으면 그 요청을 승인한 것으로 처리
            dep = busy
            dep.message = f"{actor['username']} 님이 배포하며 승인"
        elif busy:
            skipped.append(a.hostname)
            continue
        else:
            dep = None
        if req.action == "install":
            dep = start_install(db, p, a, actor["username"], now, dep=dep)
        else:
            dep = PackageDeployment(package_id=p.id, machine_id=mid, action=req.action, status="queued",
                                    requested_by=actor["username"], created_at=now, updated_at=now)
            db.add(dep)
            db.flush()
            _issue(db, p, dep, now)
        if m.is_online(a):
            sent.append(a.hostname)
            notify_ids.append(mid)
        else:
            queued.append(a.hostname)
    verb = "설치" if req.action == "install" else "삭제"
    what = "스크립트" if p.kind == "script" else "프로그램"
    if p.kind == "script":
        verb = "실행"
    msg = f"{what} {verb} 요청 [{p.name} {p.version}] → 즉시 {len(sent)}대"
    if queued:
        msg += f" / 다음 부팅 시 {len(queued)}대"
    if skipped:
        msg += f" / 이미 진행 중 {len(skipped)}대"
    m.log_event(db, "console", f"{msg} (by {actor['username']})")
    db.commit()
    for mid in notify_ids:
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "sent": len(sent), "queued": queued, "skipped": skipped}


@router.get("/api/packages/{pid}/versions", dependencies=ADMIN_DEPS)
def package_versions(pid: int, db: Session = Depends(get_db)):
    """버전별 패키지 이력 (S6): 이름이 같은 등록 프로그램을 버전 순으로 + 버전별 배포 결과"""
    p = _get_pkg(db, pid)
    same = [x for x in db.query(SoftwarePackage).filter(SoftwarePackage.kind == p.kind).all()
            if x.name.strip().lower() == p.name.strip().lower()]
    agents = db.query(Agent).filter(Agent.status == "active").all()
    out = []
    for x in sorted(same, key=lambda q: (_ver_tuple(q.version), q.id), reverse=True):
        latest = _latest_deployments(x)
        out.append({"id": x.id, "version": x.version, "filename": x.filename, "size": x.size, "sha256": x.sha256,
                    "created_by": x.created_by, "created_at": x.created_at, "current": x.id == p.id,
                    "installed_count": sum(1 for a in agents if install_state(x, a)[0] != "none") if x.kind != "script" else 0,
                    "success": sum(1 for d in latest.values() if d.status == "success"),
                    "failed": sum(1 for d in latest.values() if d.status == "failed"),
                    "file_ok": _file_ok(x)})
    return {"name": p.name, "versions": out}


@router.post("/api/deployments/{did}/cancel", dependencies=ADMIN_DEPS)
def cancel_deployment(did: int, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    d = db.query(PackageDeployment).filter(PackageDeployment.id == did).first()
    if not d:
        raise HTTPException(status_code=404, detail="배포 기록을 찾을 수 없습니다.")
    if d.status == "waiting":
        d.command_id = None
    elif d.status != "queued" or not d.command_id:
        raise HTTPException(status_code=409, detail="이미 PC에 전달된 작업은 취소할 수 없습니다.")
    else:
        db.query(AgentCommand).filter(AgentCommand.id == d.command_id).delete()
    d.status, d.command_id, d.updated_at = "cancelled", None, time.time()
    d.message = f"{actor['username']} 님이 취소"
    _release_waiting(db, d, d.updated_at)
    db.commit()
    return {"ok": True}


# ==========================================================
# 아이콘 (PNG/ICO, 128KB 이하)
# ==========================================================
def _icon_path(p: SoftwarePackage) -> str:
    return os.path.join(ICON_DIR, f"{p.id}.{p.icon_type}") if p.icon_type else ""


def _icon_response(p: SoftwarePackage) -> FileResponse:
    path = _icon_path(p)
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="아이콘이 없습니다.")
    media = "image/png" if p.icon_type == "png" else "image/x-icon"
    return FileResponse(path, media_type=media, headers={
        "X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=86400",
        "Content-Security-Policy": "default-src 'none'",
    })


@router.post("/api/packages/{pid}/icon", dependencies=[Depends(require_ready)])
async def upload_icon(pid: int, request: Request, db: Session = Depends(get_db),
                      actor: dict = Depends(require_admin_role)):
    p = _get_pkg(db, pid)
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > ICON_MAX_BYTES:
            raise HTTPException(status_code=413, detail=f"아이콘은 {ICON_MAX_BYTES // 1024}KB 이하만 올릴 수 있습니다.")
    kind = next((v[0] for magic, v in ICON_TYPES.items() if data.startswith(magic)), None)
    if not kind:
        raise HTTPException(status_code=400, detail="아이콘은 PNG 또는 ICO 파일만 올릴 수 있습니다.")
    os.makedirs(ICON_DIR, exist_ok=True)
    old = _icon_path(p)
    p.icon_type = kind
    p.icon_rev = (p.icon_rev or 0) + 1
    new = _icon_path(p)
    with open(new + ".tmp", "wb") as f:
        f.write(data)
    os.replace(new + ".tmp", new)
    if old and old != new:
        try:
            os.remove(old)
        except OSError:
            pass
    p.updated_at = time.time()
    db.commit()
    return {"ok": True, "icon_rev": p.icon_rev}


@router.delete("/api/packages/{pid}/icon", dependencies=[Depends(require_ready)])
def delete_icon(pid: int, db: Session = Depends(get_db), actor: dict = Depends(require_admin_role)):
    p = _get_pkg(db, pid)
    old = _icon_path(p)
    p.icon_type, p.icon_rev = "", (p.icon_rev or 0) + 1
    db.commit()
    try:
        if old:
            os.remove(old)
    except OSError:
        pass
    return {"ok": True}


@router.get("/api/packages/{pid}/icon", dependencies=ADMIN_DEPS)
def get_icon(pid: int, db: Session = Depends(get_db)):
    return _icon_response(_get_pkg(db, pid))


# ==========================================================
# 셀프 설치 요청 승인/거절 (콘솔)
# ==========================================================
@router.get("/api/package-requests", dependencies=ADMIN_DEPS)
def list_requests(db: Session = Depends(get_db)):
    rows = (
        db.query(PackageDeployment)
        .filter(PackageDeployment.status == "requested")
        .order_by(PackageDeployment.id)
        .all()
    )
    return {"requests": [_serialize_dep(d) for d in rows]}


def _get_request(db: Session, did: int) -> PackageDeployment:
    d = db.query(PackageDeployment).filter(PackageDeployment.id == did).first()
    if not d:
        raise HTTPException(status_code=404, detail="요청을 찾을 수 없습니다.")
    if d.status != "requested":
        raise HTTPException(status_code=409, detail="이미 처리된 요청입니다.")
    return d


@router.post("/api/deployments/{did}/approve", dependencies=ADMIN_DEPS)
def approve_request(did: int, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    d = _get_request(db, did)
    if not d.package or not _file_ok(d.package):
        raise HTTPException(status_code=410, detail="서버에 설치 파일이 없습니다.")
    now = time.time()
    if not d.agent:
        raise HTTPException(status_code=404, detail="PC를 찾을 수 없습니다.")
    start_install(db, d.package, d.agent, d.requested_by or actor["username"], now, dep=d)
    if d.status != "waiting":
        d.message = f"{actor['username']} 님이 승인"
    host = d.agent.hostname if d.agent else d.machine_id
    m.log_event(db, "console", f"셀프 설치 승인: {d.package.name} {d.package.version} → {host} (by {actor['username']})")
    online = bool(d.agent and m.is_online(d.agent))
    db.commit()
    if online:
        m.notify_agent_realtime(d.machine_id, "command")
    return {"ok": True, "online": online}


@router.post("/api/deployments/{did}/reject", dependencies=ADMIN_DEPS)
def reject_request(did: int, req: RejectRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    d = _get_request(db, did)
    reason = (req.reason or "").strip()[:200]
    d.status, d.updated_at = "rejected", time.time()
    d.message = f"{actor['username']} 님이 거절" + (f": {reason}" if reason else "")
    host = d.agent.hostname if d.agent else d.machine_id
    name = f"{d.package.name} {d.package.version}" if d.package else f"#{d.package_id}"
    m.log_event(db, "console", f"셀프 설치 거절: {name} → {host} (by {actor['username']}) {reason}")
    db.commit()
    return {"ok": True}


# ==========================================================
# 에이전트 API
# ==========================================================
_dl_lock = threading.Lock()
_dl_active: dict[str, float] = {}  # 다운로드 키 → 마지막으로 데이터를 보낸 시각


def active_downloads(now: float | None = None) -> int:
    now = now or time.time()
    with _dl_lock:
        for k, ts in list(_dl_active.items()):
            if now - ts > DL_IDLE_SEC:
                _dl_active.pop(k, None)
        return len(_dl_active)


def parse_range(value: str, size: int) -> tuple[int, int] | None:
    """'bytes=N-' 또는 'bytes=N-M' 한 구간만 (여러 구간은 받지 않음). 범위 밖이면 ValueError"""
    if not value:
        return None
    m = re.fullmatch(r"\s*bytes=(\d{1,15})-(\d{0,15})\s*", value)
    if not m:
        raise ValueError("bad range")
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else size - 1
    if start >= size or end < start:
        raise ValueError("unsatisfiable")
    return start, min(end, size - 1)


@router.get("/api/agent/packages/{pid}/file", dependencies=[Depends(require_ready)])
def download_package(pid: int, request: Request, agent: Agent = Depends(verify_agent), db: Session = Depends(get_db)):
    """이 PC에 진행 중인 설치 요청이 있는 프로그램만 내려받을 수 있다.
    v3.0 P6: 이어받기(Range, 이 경로만 — PKG-1) · 동시 다운로드 상한(기본 20대, 1.9 이상 에이전트에 적용)"""
    p = _get_pkg(db, pid)
    ok = (
        db.query(PackageDeployment.id)
        .filter(PackageDeployment.package_id == pid, PackageDeployment.machine_id == agent.machine_id,
                PackageDeployment.status.in_(ACTIVE_STATES))
        .first()
    )
    if not ok:
        raise HTTPException(status_code=403, detail="이 PC에 요청된 설치 작업이 없습니다.")
    path = os.path.join(PACKAGE_DIR, p.stored_name)
    if not os.path.exists(path):
        raise HTTPException(status_code=410, detail="서버에 설치 파일이 없습니다.")
    size = os.path.getsize(path)
    try:
        rng = parse_range(request.headers.get("range", ""), size)
    except ValueError:
        raise HTTPException(status_code=416, detail="요청한 범위가 올바르지 않습니다.",
                            headers={"Content-Range": f"bytes */{size}"})
    key = f"{agent.machine_id}:{pid}"
    now = time.time()
    if supports_p6(agent):  # 이전 에이전트는 기다렸다 다시 받는 기능이 없어 상한을 적용하지 않음 (숫자에는 포함)
        busy = active_downloads(now)
        with _dl_lock:
            mine = key in _dl_active
        if busy >= MAX_DL and not mine:
            raise HTTPException(status_code=503, detail=f"동시 다운로드가 많아 잠시 후 이어받습니다 (현재 {busy}대).",
                                headers={"Retry-After": "30"})
    start, end = rng if rng else (0, size - 1)
    with _dl_lock:
        _dl_active[key] = now

    def body():
        try:
            with open(path, "rb") as f:
                f.seek(start)
                left = end - start + 1
                while left > 0:
                    chunk = f.read(min(1024 * 256, left))
                    if not chunk:
                        break
                    left -= len(chunk)
                    with _dl_lock:
                        _dl_active[key] = time.time()
                    yield chunk
        finally:
            with _dl_lock:
                _dl_active.pop(key, None)

    quoted = urllib.parse.quote(p.filename or "package")
    headers = {"Accept-Ranges": "bytes", "Content-Length": str(end - start + 1),
               "Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"}
    if rng:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    return StreamingResponse(body(), status_code=206 if rng else 200, media_type="application/octet-stream",
                             headers=headers)


def _ver_tuple(v: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", v or "")][:4]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def _self_pkg(db: Session, pid: int) -> SoftwarePackage:
    p = db.query(SoftwarePackage).filter(SoftwarePackage.id == pid, SoftwarePackage.self_service.is_(True),
                                         SoftwarePackage.kind != "driver").first()
    if not p:
        raise HTTPException(status_code=404, detail="설치 센터에 공개되지 않은 프로그램입니다.")
    return p


@router.get("/api/agent/catalog", dependencies=[Depends(require_ready)])
def agent_catalog(agent: Agent = Depends(verify_agent), db: Session = Depends(get_db)):
    """에이전트 '프로그램 설치 센터' 목록: 공개된 프로그램 + 이 PC 설치 여부 + 진행 상태"""
    if agent.status != "active":
        raise HTTPException(status_code=403, detail="콘솔에서 승인된 PC만 사용할 수 있습니다.")
    software = _software(agent)
    items = []
    pkgs = (
        db.query(SoftwarePackage)
        .filter(SoftwarePackage.self_service.is_(True), SoftwarePackage.kind != "driver")
        .order_by(SoftwarePackage.name, SoftwarePackage.id.desc())
        .all()
    )
    names = {x.id: x.name for x in db.query(SoftwarePackage).all()}
    for p in pkgs:
        state, ver = install_state(p, agent, software)
        dep = (
            db.query(PackageDeployment)
            .filter(PackageDeployment.package_id == p.id, PackageDeployment.machine_id == agent.machine_id)
            .order_by(PackageDeployment.id.desc())
            .first()
        )
        items.append({
            "id": p.id, "name": p.name, "version": p.version, "publisher": p.publisher,
            "description": p.description or "", "size": p.size, "kind": p.kind,
            "approval": bool(p.self_approval), "has_icon": bool(p.icon_type), "icon_rev": p.icon_rev or 0,
            "state": state, "installed_version": ver,
            "prereqs": [names[i] for i in prereq_ids(p) if i in names],
            "request": {
                "id": dep.id, "action": dep.action, "status": dep.status,
                "status_label": SELF_LABEL.get(dep.status) or STATUS_LABEL.get(dep.status, dep.status),
                "progress": dep.progress, "message": dep.message, "updated_at": dep.updated_at,
            } if dep else None,
        })
    return {"items": items, "software_ts": agent.software_ts}


@router.get("/api/agent/requests", dependencies=[Depends(require_ready)])
def agent_request_history(agent: Agent = Depends(verify_agent), db: Session = Depends(get_db)):
    """설치 센터 [요청 이력] (S1): 이 PC의 셀프 설치 요청과 결과 (최근 30건)"""
    rows = (db.query(PackageDeployment)
            .filter(PackageDeployment.machine_id == agent.machine_id,
                    PackageDeployment.requested_by.like(f"{SELF_PREFIX}%"))
            .order_by(PackageDeployment.id.desc()).limit(30).all())
    return {"items": [{
        "id": d.id, "name": d.package.name if d.package else "(삭제된 프로그램)",
        "version": d.package.version if d.package else "", "status": d.status,
        "status_label": SELF_LABEL.get(d.status) or STATUS_LABEL.get(d.status, d.status),
        "message": d.message or "", "created_at": d.created_at, "updated_at": d.updated_at,
    } for d in rows]}


@router.get("/api/agent/catalog/{pid}/icon", dependencies=[Depends(require_ready)])
def agent_catalog_icon(pid: int, agent: Agent = Depends(verify_agent), db: Session = Depends(get_db)):
    return _icon_response(_self_pkg(db, pid))


@router.post("/api/agent/catalog/{pid}/request", dependencies=[Depends(require_ready)])
def agent_self_request(pid: int, req: SelfInstallRequest, agent: Agent = Depends(verify_agent),
                       db: Session = Depends(get_db)):
    """설치 센터의 [설치] 버튼. 명령은 항상 서버가 서명해서 만든다 (에이전트가 직접 설치를 결정하지 않음)"""
    m = _main()
    if agent.status != "active":
        raise HTTPException(status_code=403, detail="콘솔에서 승인된 PC만 사용할 수 있습니다.")
    p = _self_pkg(db, pid)
    if not _file_ok(p):
        raise HTTPException(status_code=410, detail="서버에 설치 파일이 없습니다. 관리자에게 문의하세요.")
    busy = (
        db.query(PackageDeployment)
        .filter(PackageDeployment.package_id == p.id, PackageDeployment.machine_id == agent.machine_id,
                PackageDeployment.status.in_(BUSY_STATES))
        .first()
    )
    if busy:
        return {"ok": True, "already": True, "status": busy.status, "status_label": STATUS_LABEL.get(busy.status, busy.status)}
    now = time.time()
    recent = (
        db.query(PackageDeployment.id)
        .filter(PackageDeployment.machine_id == agent.machine_id, PackageDeployment.created_at > now - 3600,
                PackageDeployment.requested_by.like(f"{SELF_PREFIX}%"))
        .count()
    )
    if recent >= SELF_RATE_PER_HOUR:
        raise HTTPException(status_code=429, detail="요청이 너무 많습니다. 잠시 후 다시 시도하세요.")
    user = re.sub(r"[^\w.\-\\@ ]", "", req.user or "")[:40]
    who = f"{SELF_PREFIX}" + (f" ({user})" if user else "")
    dep = PackageDeployment(package_id=p.id, machine_id=agent.machine_id, action="install", status="requested",
                            requested_by=who[:64], created_at=now, updated_at=now)
    db.add(dep)
    db.flush()
    name = f"{p.name} {p.version}".strip()
    if p.self_approval:
        dep.message = "관리자 승인을 기다리는 중"
        m.notify_console_merge(db, "warn", "deploy", f"셀프 설치 승인 요청: {agent.hostname}",
                         f"{name} — {user or '사용자'} 님이 설치를 요청했습니다. [프로그램 관리]에서 승인하거나 거절하세요.",
                         agent.machine_id)
        m.log_event(db, agent.hostname, f"셀프 설치 요청 (승인 대기): {name} by {user or '-'}")
        db.commit()
        return {"ok": True, "status": "requested", "status_label": STATUS_LABEL["requested"]}
    start_install(db, p, agent, who, now, dep=dep)
    m.log_event(db, agent.hostname, f"셀프 설치 시작: {name} by {user or '-'}")
    db.commit()
    m.notify_agent_realtime(agent.machine_id, "command")
    st = dep.status
    return {"ok": True, "status": st, "status_label": SELF_LABEL.get(st) or STATUS_LABEL.get(st, st)}


@router.post("/api/agent/progress", dependencies=[Depends(require_ready)])
def report_progress(req: ProgressReport, agent: Agent = Depends(verify_agent), db: Session = Depends(get_db)):
    m = _main()
    d = db.query(PackageDeployment).filter(
        PackageDeployment.id == req.deployment_id, PackageDeployment.machine_id == agent.machine_id
    ).first()
    if not d:
        return {"ok": False}  # 콘솔에서 프로그램을 삭제한 경우 등
    if d.status in TERMINAL_STATES:
        return {"ok": True}
    if req.status not in ("downloading", "installing", "uninstalling", "success", "failed"):
        raise HTTPException(status_code=400, detail="알 수 없는 상태값")
    d.status = req.status
    d.progress = max(0, min(100, int(req.progress)))
    d.message = (req.message or "")[:512]
    d.exit_code = req.exit_code
    d.command_id = None
    d.updated_at = time.time()
    if req.output:
        d.output = req.output[-4096:]  # 스크립트 출력 끝 4KB (PKG-2)
    if req.status in ("success", "failed"):
        name = f"{d.package.name} {d.package.version}" if d.package else f"#{d.package_id}"
        verb = "설치" if d.action == "install" else "삭제"
        what = "프로그램"
        if d.package and d.package.kind == "script":
            what, verb = "스크립트", "실행"
        result = "완료" if req.status == "success" else "실패"
        m.log_event(db, agent.hostname, f"{what} {verb} {result}: {name} (종료 코드 {req.exit_code}) {d.message}")
        if req.status == "failed":
            m.notify_console(db, "error", "deploy", f"{what} {verb} 실패: {agent.hostname}",
                             f"{name} — {d.message} (종료 코드 {req.exit_code})", agent.machine_id)
    woke = _release_waiting(db, d, d.updated_at) if req.status in ("success", "failed") else []
    rid = d.rollout_id if req.status in ("success", "failed") else None
    db.commit()
    for mid in woke:
        m.notify_agent_realtime(mid, "command")
    if rid:
        _rollouts().tick_safe(rid)  # 단계 배포: 이 단계가 끝났는지 바로 판정
    return {"ok": True}


def _rollouts():
    from . import rollouts
    return rollouts


# ==========================================================
# 체크인·정리 연동 (main.py 에서 호출)
# ==========================================================
def on_command_delivered(db: Session, cmd: AgentCommand) -> None:
    """대기열 명령이 에이전트에 전달되면 배포 상태를 '전달됨'으로"""
    if cmd.cmd_type not in ("pkg_install", "pkg_uninstall"):
        return
    try:
        did = json.loads(cmd.payload_json or "{}").get("deployment_id")
    except ValueError:
        return
    d = db.query(PackageDeployment).filter(PackageDeployment.id == did).first() if did else None
    if d and d.status == "queued":
        d.status, d.command_id, d.updated_at = "sent", None, time.time()


def on_command_cancelled(db: Session, cmd: AgentCommand, actor: str = "") -> None:
    """PC 상세의 '대기 중인 명령'에서 설치 명령을 취소한 경우"""
    if cmd.cmd_type not in ("pkg_install", "pkg_uninstall"):
        return
    try:
        did = json.loads(cmd.payload_json or "{}").get("deployment_id")
    except ValueError:
        return
    d = db.query(PackageDeployment).filter(PackageDeployment.id == did).first() if did else None
    if d and d.status == "queued":
        d.status, d.command_id, d.updated_at = "cancelled", None, time.time()
        d.message = "대기 중 취소"
        _release_waiting(db, d, d.updated_at)


def on_command_expired(db: Session, cmd: AgentCommand) -> None:
    """대기 기간이 지나 만료된 설치 명령은 배포 기록도 실패 처리"""
    if cmd.cmd_type not in ("pkg_install", "pkg_uninstall"):
        return
    try:
        did = json.loads(cmd.payload_json or "{}").get("deployment_id")
    except ValueError:
        return
    d = db.query(PackageDeployment).filter(PackageDeployment.id == did).first() if did else None
    if d and d.status == "queued":
        d.status, d.command_id, d.updated_at = "failed", None, time.time()
        d.message = "PC가 대기 기간 동안 켜지지 않아 만료됨"
        _release_waiting(db, d, d.updated_at)


def cleanup(db: Session) -> None:
    now = time.time()
    # PC에 전달된 뒤 응답이 끊긴 작업 (에이전트 재시작·PC 종료 등)은 설치 제한 시간 + 30분이 지나면 실패 처리
    stuck = db.query(PackageDeployment).filter(
        PackageDeployment.status.in_(("sent", "downloading", "installing", "uninstalling"))).all()
    for d in stuck:
        limit = ((d.package.timeout_min if d.package else 30) or 30) * 60 + 1800
        if (d.updated_at or 0) < now - limit:
            d.status, d.updated_at, d.command_id = "failed", now, None
            d.message = "에이전트 응답이 없어 실패로 처리 (PC 종료·서비스 재시작 등). 다시 배포하세요."
    # 선행 배포가 사라졌거나 이미 끝났는데 남은 '선행 대기'는 다시 판단
    for w in db.query(PackageDeployment).filter(PackageDeployment.status == "waiting").all():
        pre = db.query(PackageDeployment).filter(PackageDeployment.id == w.after_id).first() if w.after_id else None
        if pre is None:
            w.status, w.updated_at, w.after_id, w.message = "failed", now, None, "선행 프로그램 배포 기록이 없어 진행하지 않음"
        elif pre.status in TERMINAL_STATES:
            _release_waiting(db, pre, now)
    cutoff = now - DEPLOY_KEEP_DAYS * 86400
    # 보관 기간 동안 처리되지 않은 셀프 설치 요청은 자동 거절
    for d in db.query(PackageDeployment).filter(PackageDeployment.status == "requested",
                                                  PackageDeployment.created_at < cutoff).all():
        d.status, d.updated_at, d.message = "rejected", time.time(), "승인 대기 기간이 지나 자동으로 닫힘"
    db.query(PackageDeployment).filter(
        PackageDeployment.updated_at < cutoff, PackageDeployment.status.in_(TERMINAL_STATES)
    ).delete(synchronize_session=False)
    _cleanup_uploads()


def agent_deployments(db: Session, machine_id: str, limit: int = 20) -> list[dict]:
    rows = (
        db.query(PackageDeployment)
        .filter(PackageDeployment.machine_id == machine_id)
        .order_by(PackageDeployment.id.desc())
        .limit(limit)
        .all()
    )
    return [_serialize_dep(d) for d in rows]
