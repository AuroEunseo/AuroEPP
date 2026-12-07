"""v3.0 P2 — 범용 레지스트리 정책 엔진 (서버)

- R1 정책 항목 확장: HKLM·HKCU, DWORD·QWORD·SZ·EXPAND_SZ·MULTI_SZ·BINARY, 값 설정·삭제, 그룹 정책 + PC 전용 정책
- R2 보호 경로: reg_rules.py (에이전트와 같은 파일)로 금지·재확인
- R3 준수 현황: 에이전트 보고를 PC·항목별로 저장하고 그룹 단위로 집계
- R5 값 수집 조회: 'reg_query' 명령 → 결과 저장 → 콘솔 표
- R6 정책 블록·템플릿: 기본 정의를 서버가 내려주고(콘솔 코드에서 이전), 관리자가 템플릿을 저장
- 호환: 에이전트 1.4 이하에는 처리할 수 있는 항목(HKLM\\SOFTWARE\\Policies · DWORD/SZ)만 보낸다
"""
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import reg_rules
from .database import get_db
from .models import Agent, PcPolicy, Policy, RegCompliance, RegQuery, RegQueryResult, RegTemplate
from .security import require_admin_role, require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
ADMIN_ONLY_DEPS = [Depends(require_admin_role), Depends(require_ready)]
REG2_MIN_AGENT = (1, 5, 0)
MAX_ITEMS = 1000
STATES = ("compliant", "reapplied", "failed", "pending", "suspended")

WU = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate"

# 정책 블록 (켜기/끄기 카드) — 이전에는 콘솔 코드(registryBlocks.ts)에 고정돼 있었음
BUILTIN_BLOCKS = [
    {"id": "defer_quality", "title": "품질(보안) 업데이트 설치 지연",
     "desc": "정기 보안 패치 배포 시 지정한 일수만큼 설치를 유예하여 초기 패치 오류로부터 사내 PC를 보호합니다.",
     "hive": "HKLM", "path": WU, "name": "DeferQualityUpdates", "type": "DWORD", "enabledValue": 1, "disabledValue": 0,
     "hasParam": "days", "paramName": "DeferQualityUpdatesPeriodInDays"},
    {"id": "target_version", "title": "Windows 기능 업데이트 버전 고정",
     "desc": "상위 메이저 OS 버전으로 자동 업그레이드되는 것을 차단하고 지정된 빌드(예: 25H2)로 고정합니다. "
             "지원 종료된 버전에 고정하면 보안 업데이트를 받지 못합니다.",
     "hive": "HKLM", "path": WU, "name": "TargetReleaseVersion", "type": "DWORD", "enabledValue": 1,
     "disabledValue": 0, "hasParam": "version", "paramName": "TargetReleaseVersionInfo"},
    {"id": "exclude_drivers", "title": "Windows 업데이트를 통한 드라이버 자동 설치 차단",
     "desc": "그래픽·네트워크 등 하드웨어 드라이버가 임의로 덮어씌워져 장비 호환성 문제가 생기는 것을 방지합니다.",
     "hive": "HKLM", "path": WU, "name": "ExcludeWUDriversInQualityUpdate", "type": "DWORD", "enabledValue": 1,
     "disabledValue": 0},
    {"id": "no_auto_reboot", "title": "사용자 로그인 중 강제 자동 재부팅 방지",
     "desc": "업데이트 설치가 완료되더라도 사용자가 작업 중일 때는 PC가 임의로 재부팅되지 않도록 보호합니다.",
     "hive": "HKLM", "path": WU + "\\AU", "name": "NoAutoRebootWithLoggedOnUsers", "type": "DWORD",
     "enabledValue": 1, "disabledValue": 0},
    {"id": "disable_os_upgrade", "title": "Windows 11 업그레이드 제안 및 자동 전환 차단",
     "desc": "Windows 10 환경에서 상위 OS 업그레이드 안내 및 자동 전환 프로세스를 차단합니다.",
     "hive": "HKLM", "path": WU, "name": "DisableOSUpgrade", "type": "DWORD", "enabledValue": 1, "disabledValue": 0},
    {"id": "no_auto_update", "title": "Windows 기본 자동 업데이트 스케줄러 비활성화",
     "desc": "OS 자체 스케줄러 대신 중앙 관제 콘솔의 명령과 배포 그룹 일정에 의해서만 업데이트가 수행되도록 통제합니다.",
     "hive": "HKLM", "path": WU + "\\AU", "name": "NoAutoUpdate", "type": "DWORD", "enabledValue": 1,
     "disabledValue": 0},
]

_EXP = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"
BUILTIN_TEMPLATES = [
    {"id": "builtin:do_lan", "name": "전달 최적화 — 사내 LAN 공유",
     "description": "같은 사내망 PC끼리 업데이트 파일을 나눠 받아 인터넷 대역폭을 줄입니다 (DODownloadMode=1).",
     "items": [{"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization",
                "name": "DODownloadMode", "type": "DWORD", "value": 1}]},
    {"id": "builtin:no_autorun", "name": "이동식 미디어 자동 실행 끄기",
     "description": "USB·CD 를 꽂았을 때 프로그램이 자동 실행되지 않게 합니다.",
     "items": [{"hive": "HKLM", "path": _EXP, "name": "NoDriveTypeAutoRun", "type": "DWORD", "value": 255},
               {"hive": "HKLM", "path": _EXP, "name": "NoAutorun", "type": "DWORD", "value": 1},
               {"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer",
                "name": "NoAutoplayfornonVolume", "type": "DWORD", "value": 1}]},
    {"id": "builtin:screensaver_lock", "name": "화면 보호기 잠금 10분 (사용자별)",
     "description": "10분 동안 사용하지 않으면 화면 보호기가 켜지고 돌아올 때 암호를 묻습니다 (HKCU 정책).",
     "items": [{"hive": "HKCU", "path": "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop",
                "name": n, "type": "SZ", "value": v}
               for n, v in (("ScreenSaveActive", "1"), ("ScreenSaverIsSecure", "1"), ("ScreenSaveTimeOut", "600"))]},
    {"id": "builtin:inactivity_lock", "name": "컴퓨터 비활성 10분 후 잠금",
     "description": "사용자 입력이 10분 없으면 PC를 잠급니다 (InactivityTimeoutSecs=600). 보안 경로라 저장 시 한 번 더 확인합니다.",
     "items": [{"hive": "HKLM", "path": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                "name": "InactivityTimeoutSecs", "type": "DWORD", "value": 600}]},
    {"id": "builtin:no_llmnr", "name": "LLMNR 이름 확인 끄기",
     "description": "사내망 자격 증명 탈취에 악용되는 멀티캐스트 이름 확인(LLMNR)을 끕니다.",
     "items": [{"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
                "name": "EnableMulticast", "type": "DWORD", "value": 0}]},
    {"id": "builtin:no_consumer", "name": "Windows 추천 앱 자동 설치 끄기",
     "description": "시작 메뉴 추천 앱·소비자 기능이 자동으로 설치되지 않게 합니다.",
     "items": [{"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent",
                "name": "DisableWindowsConsumerFeatures", "type": "DWORD", "value": 1}]},
    {"id": "builtin:no_remote_help", "name": "원격 지원 요청 끄기",
     "description": "사용자가 외부에 원격 지원을 요청하지 못하게 합니다. 보안 경로라 저장 시 한 번 더 확인합니다.",
     "items": [{"hive": "HKLM", "path": "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services",
                "name": "fAllowToGetHelp", "type": "DWORD", "value": 0}]},
]


def _main():
    from . import main as m  # 순환 import 방지

    return m


def ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        out.append(int(re.sub(r"\D.*$", "", p) or 0) if p else 0)
    return tuple(out + [0] * (3 - len(out)))


def supports_reg2(agent: Agent) -> bool:
    return ver_tuple(agent.agent_ver) >= REG2_MIN_AGENT


def policy_hash(items: list) -> str:
    """main.policy_hash 와 같은 계산 (정책이 같으면 업그레이드 후에도 해시가 같아 재적용이 일어나지 않음)"""
    return _main().policy_hash(items)


# ==========================================================
# 검증
# ==========================================================
def validate_items(items: list, confirm_risky: bool) -> list[dict]:
    """저장 전 검사. 금지 → 400, 재확인 필요 → 409(RISKY_POLICY). 반환: 정규화한 항목"""
    if len(items) > MAX_ITEMS:
        raise HTTPException(status_code=400, detail=f"정책 항목은 {MAX_ITEMS}개까지 등록할 수 있습니다.")
    out, risky, seen = [], [], set()
    for raw in items:
        try:
            it = reg_rules.validate_item(raw)
        except reg_rules.RuleError as e:
            where = f"{(raw or {}).get('path', '')}\\{(raw or {}).get('name', '')}" if isinstance(raw, dict) else ""
            raise HTTPException(status_code=400, detail=f"{where}: {e}" if where.strip("\\") else str(e))
        key = reg_rules.item_key(it)
        if key in seen:
            raise HTTPException(status_code=400, detail=f"같은 값이 두 번 들어 있습니다: {it['hive']}\\{it['path']}\\{it['name']}")
        seen.add(key)
        if reg_rules.classify(it["hive"], it["path"])[0] == "confirm":
            risky.append(f"{it['hive']}\\{it['path']}\\{it['name']}")
        out.append(it)
    if risky and not confirm_risky:
        raise HTTPException(status_code=409, detail={
            "code": "RISKY_POLICY", "items": sorted(risky)[:20],
            "message": "보안 기능(백신·방화벽·저장장치 통제·이벤트 로그·시스템 설정 등)에 영향을 주는 정책이 포함되어 있습니다. "
                       "확인 후 다시 저장하세요."})
    return out


# ==========================================================
# 에이전트로 보낼 정책 (그룹 + PC 전용, 버전 호환)
# ==========================================================
def effective_items(ring_items: list, pc_items: list, reg2: bool) -> tuple[list, int]:
    """(보낼 항목, 구버전이라 뺀 항목 수). PC 항목이 같은 키의 그룹 항목을 덮어쓴다.

    PC 전용 항목이 없고 모든 항목이 이전 형식이면 저장된 목록을 그대로 돌려줘 정책 해시가 이전과 같게 유지된다.
    """
    items = list(ring_items or [])
    if any(reg_rules.usb_owned(i) for i in items):
        # v3.0 P3: 저장장치 정책 키는 USB 기능이 관리 → 예전에 저장된 항목은 보내지 않음 (서로 덮어쓰기 방지)
        items = [i for i in items if not reg_rules.usb_owned(i)]
    if pc_items:
        pc_keys = {reg_rules.item_key(i) for i in pc_items}
        items = [i for i in items if reg_rules.item_key(i) not in pc_keys] + list(pc_items)
    if reg2:
        return items, 0
    keep = [i for i in items if reg_rules.legacy_ok(i)]
    return keep, len(items) - len(keep)


def pc_items_map(db: Session) -> dict:
    return {p.machine_id: json.loads(p.items_json or "[]") for p in db.query(PcPolicy).all()}


def effective_policy(db: Session, agent: Agent, ring_items: list | None = None, pc_items: list | None = None) -> dict:
    if ring_items is None:
        row = db.query(Policy).filter(Policy.ring == agent.ring).first()
        ring_items = json.loads(row.items_json) if row else []
    if pc_items is None:
        row = db.query(PcPolicy).filter(PcPolicy.machine_id == agent.machine_id).first()
        pc_items = json.loads(row.items_json) if row else []
    items, skipped = effective_items(ring_items, pc_items, supports_reg2(agent))
    return {"items": items, "hash": policy_hash(items), "skipped": skipped}


# ==========================================================
# 체크인 처리
# ==========================================================
def ingest_compliance(db: Session, agent: Agent, report: dict, now: float) -> None:
    if not isinstance(report, dict):
        return
    rows = [r for r in (report.get("items") or []) if isinstance(r, dict)][:MAX_ITEMS]
    db.query(RegCompliance).filter(RegCompliance.machine_id == agent.machine_id).delete(synchronize_session=False)
    seen = set()
    for r in rows:
        key = str(r.get("key") or "")[:800].upper()
        state = str(r.get("state") or "")
        if not key or key in seen or state not in STATES:
            continue
        seen.add(key)
        db.add(RegCompliance(
            machine_id=agent.machine_id, item_key=key, hive=str(r.get("hive") or "HKLM")[:8],
            path=str(r.get("path") or "")[:512], name=str(r.get("name") or "")[:256], state=state,
            msg=str(r.get("msg") or "")[:256], drifts=max(0, min(int(r.get("drifts") or 0), 10000)),
            users=max(0, min(int(r.get("users") or 0), 1000)), policy_hash=str(report.get("hash") or "")[:32],
            checked_at=now))


def ingest_query_result(db: Session, agent: Agent, r: dict, now: float) -> None:
    try:
        qid = int(r.get("qid"))
    except (TypeError, ValueError):
        return
    if not db.query(RegQuery.id).filter(RegQuery.id == qid).first():
        return
    m = _main()
    vals = []
    for v in (r.get("values") or [])[:100]:
        if not isinstance(v, dict):
            continue
        val = v.get("value")
        text = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        vals.append({"sid": str(v.get("sid") or "")[:80], "user": m._mask_user(str(v.get("user") or ""))[:120],
                     "exists": bool(v.get("exists")), "type": str(v.get("type") or "")[:16],
                     "value": text[:4100] if v.get("exists") else ""})
    row = db.query(RegQueryResult).filter(RegQueryResult.query_id == qid,
                                          RegQueryResult.machine_id == agent.machine_id).first()
    if not row:
        row = RegQueryResult(query_id=qid, machine_id=agent.machine_id)
        db.add(row)
    row.ok, row.msg, row.values_json, row.received_at = bool(r.get("ok")), str(r.get("out") or "")[:256], \
        json.dumps(vals, ensure_ascii=False), now


def compliance_summary(db: Session) -> dict:
    """PC별 준수 현황 집계 {machine_id: {state: n, total: n}}"""
    out: dict[str, dict] = {}
    for mid, state, n in db.query(RegCompliance.machine_id, RegCompliance.state, func.count()) \
            .group_by(RegCompliance.machine_id, RegCompliance.state).all():
        d = out.setdefault(mid, {s: 0 for s in STATES} | {"total": 0})
        d[state] = n
        d["total"] += n
    return out


def agent_compliance(db: Session, machine_id: str) -> list[dict]:
    rows = db.query(RegCompliance).filter(RegCompliance.machine_id == machine_id) \
        .order_by(RegCompliance.state, RegCompliance.item_key).all()
    return [{"key": r.item_key, "hive": r.hive, "path": r.path, "name": r.name, "state": r.state, "msg": r.msg,
             "drifts": r.drifts, "users": r.users, "checked_at": r.checked_at} for r in rows]


def agent_pc_items(db: Session, machine_id: str) -> list:
    row = db.query(PcPolicy).filter(PcPolicy.machine_id == machine_id).first()
    return json.loads(row.items_json) if row else []


# ==========================================================
# 콘솔 API
# ==========================================================
class TemplateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    items: list[dict] = Field(max_length=200)


class PcPolicyRequest(BaseModel):
    items: list[dict] = Field(max_length=MAX_ITEMS)
    confirm_risky: bool = False


class QueryRequest(BaseModel):
    hive: str = "HKLM"
    path: str = Field(max_length=512)
    name: str = Field(min_length=1, max_length=256)
    ring: str = Field(default="*", max_length=32)  # '*' = 전체 그룹
    machine_ids: list[str] = Field(default_factory=list, max_length=1000)  # 지정하면 ring 대신 이 PC들


@router.get("/api/reg/blocks", dependencies=ADMIN_DEPS)
def list_blocks():
    return {"blocks": BUILTIN_BLOCKS}


@router.get("/api/reg/templates", dependencies=ADMIN_DEPS)
def list_templates(db: Session = Depends(get_db)):
    custom = [{"id": str(t.id), "name": t.name, "description": t.description, "builtin": False,
               "items": json.loads(t.items_json or "[]"), "created_by": t.created_by, "created_at": t.created_at}
              for t in db.query(RegTemplate).order_by(RegTemplate.id.desc()).all()]
    builtin = [dict(t, builtin=True) for t in BUILTIN_TEMPLATES]
    return {"templates": builtin + custom}


@router.post("/api/reg/templates", dependencies=ADMIN_ONLY_DEPS)
def create_template(req: TemplateRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    items = validate_items(req.items, confirm_risky=True)  # 템플릿 저장 자체는 배포가 아니므로 재확인은 적용 시점에
    if not items:
        raise HTTPException(status_code=400, detail="템플릿에 넣을 항목이 없습니다.")
    t = RegTemplate(name=req.name.strip(), description=req.description.strip(),
                    items_json=json.dumps(items, ensure_ascii=False), created_by=actor["username"])
    db.add(t)
    _main().log_event(db, "console", f"레지스트리 템플릿 저장: {t.name} ({len(items)}개 항목) (by {actor['username']})")
    db.commit()
    return {"ok": True, "id": t.id}


@router.delete("/api/reg/templates/{tid}", dependencies=ADMIN_ONLY_DEPS)
def delete_template(tid: str, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    if not tid.isdigit():
        raise HTTPException(status_code=400, detail="기본 템플릿은 삭제할 수 없습니다.")
    t = db.query(RegTemplate).filter(RegTemplate.id == int(tid)).first()
    if not t:
        raise HTTPException(status_code=404, detail="템플릿을 찾을 수 없습니다.")
    db.delete(t)
    _main().log_event(db, "console", f"레지스트리 템플릿 삭제: {t.name} (by {actor['username']})")
    db.commit()
    return {"ok": True}


@router.get("/api/reg/pc/{machine_id}", dependencies=ADMIN_DEPS)
def get_pc_policy(machine_id: str, db: Session = Depends(get_db)):
    a = db.query(Agent).filter(Agent.machine_id == machine_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="대상 PC를 찾을 수 없습니다.")
    eff = effective_policy(db, a)
    return {"items": agent_pc_items(db, machine_id), "effective_count": len(eff["items"]),
            "skipped": eff["skipped"], "reg2": supports_reg2(a)}


@router.put("/api/reg/pc/{machine_id}", dependencies=ADMIN_ONLY_DEPS)
def save_pc_policy(machine_id: str, req: PcPolicyRequest, db: Session = Depends(get_db),
                   actor: dict = Depends(verify_admin)):
    m = _main()
    a = db.query(Agent).filter(Agent.machine_id == machine_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="대상 PC를 찾을 수 없습니다.")
    items = validate_items(req.items, req.confirm_risky)
    row = db.query(PcPolicy).filter(PcPolicy.machine_id == machine_id).first()
    if not items:
        if row:
            db.delete(row)
    else:
        row = row or PcPolicy(machine_id=machine_id)
        row.items_json, row.updated_by, row.updated_at = json.dumps(items, ensure_ascii=False), actor["username"], time.time()
        db.add(row)
    m.log_event(db, "console", f"PC 전용 레지스트리 정책 저장: {a.hostname} ({len(items)}개 항목) (by {actor['username']})")
    db.commit()
    m.notify_agent_realtime(machine_id, "policy")
    return {"ok": True, "skipped_on_agent": effective_policy(db, a)["skipped"]}


@router.get("/api/reg/compliance", dependencies=ADMIN_DEPS)
def ring_compliance(ring: str = "", db: Session = Depends(get_db)):
    """정책 항목별 준수 집계 + 문제 PC 목록 (그룹 지정 시 그 그룹 PC만)"""
    q = db.query(RegCompliance, Agent).join(Agent, Agent.machine_id == RegCompliance.machine_id) \
        .filter(Agent.status == "active")
    if ring:
        q = q.filter(Agent.ring == ring)
    items: dict[str, dict] = {}
    for c, a in q.all():
        d = items.setdefault(c.item_key, {"key": c.item_key, "hive": c.hive, "path": c.path, "name": c.name,
                                          **{s: 0 for s in STATES}, "agents": []})
        d[c.state] += 1
        if c.state != "compliant":
            d["agents"].append({"machine_id": a.machine_id, "hostname": a.hostname, "state": c.state,
                                "msg": c.msg, "drifts": c.drifts, "users": c.users, "checked_at": c.checked_at})
    rows = sorted(items.values(), key=lambda x: (-(x["failed"] + x["reapplied"]), x["key"]))
    agents = db.query(Agent).filter(Agent.status == "active")
    if ring:
        agents = agents.filter(Agent.ring == ring)
    agents = agents.all()
    reporting = {r[0] for r in db.query(RegCompliance.machine_id).distinct().all()}
    legacy = sum(1 for a in agents if not supports_reg2(a))
    return {"items": rows, "agents_total": len(agents),
            "agents_reporting": sum(1 for a in agents if a.machine_id in reporting), "agents_legacy": legacy}


@router.post("/api/reg/queries", dependencies=ADMIN_DEPS)
def create_query(req: QueryRequest, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    hive = req.hive.upper()
    verdict, why = reg_rules.classify(hive, req.path)
    if verdict == "deny":
        raise HTTPException(status_code=400, detail=why)
    name = req.name.strip()
    if any(ord(ch) < 32 for ch in name):
        raise HTTPException(status_code=400, detail="값 이름 형식이 올바르지 않습니다.")
    q = db.query(Agent).filter(Agent.status == "active")
    if req.machine_ids:
        q = q.filter(Agent.machine_id.in_(req.machine_ids[:1000]))
        target = "pcs"
    elif req.ring and req.ring != "*":
        q = q.filter(Agent.ring == req.ring)
        target = req.ring
    else:
        target = "*"
    agents = q.all()
    qry = RegQuery(hive=hive, path=reg_rules.normalize_path(req.path), name=name, target=target,
                   created_by=actor["username"])
    db.add(qry)
    db.flush()
    sent, queued, skipped, notify = 0, 0, 0, []
    for a in agents:
        if not supports_reg2(a):
            skipped += 1
            continue
        r = m._queue_command(db, a, "reg_query", {"qid": qry.id, "hive": hive, "path": qry.path, "name": name})
        if r == "sent":
            sent += 1
            notify.append(a.machine_id)
        elif r == "queued":
            queued += 1
    qry.target_count, qry.skipped = sent + queued, skipped
    m.log_event(db, "console", f"레지스트리 값 조회 #{qry.id}: {hive}\\{qry.path}\\{name} → {sent + queued}대"
                               f"{f' (구버전 제외 {skipped}대)' if skipped else ''} (by {actor['username']})")
    db.commit()
    for mid in notify:
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "id": qry.id, "sent": sent, "queued": queued, "skipped": skipped}


def _query_dict(q: RegQuery, received: int) -> dict:
    return {"id": q.id, "hive": q.hive, "path": q.path, "name": q.name, "target": q.target,
            "target_count": q.target_count, "skipped": q.skipped, "received": received,
            "created_by": q.created_by, "created_at": q.created_at}


@router.get("/api/reg/queries", dependencies=ADMIN_DEPS)
def list_queries(db: Session = Depends(get_db)):
    rows = db.query(RegQuery).order_by(RegQuery.id.desc()).limit(20).all()
    counts = dict(db.query(RegQueryResult.query_id, func.count()).group_by(RegQueryResult.query_id).all())
    return {"queries": [_query_dict(q, counts.get(q.id, 0)) for q in rows]}


@router.get("/api/reg/queries/{qid}", dependencies=ADMIN_DEPS)
def query_results(qid: int, db: Session = Depends(get_db)):
    m = _main()
    q = db.query(RegQuery).filter(RegQuery.id == qid).first()
    if not q:
        raise HTTPException(status_code=404, detail="조회 요청을 찾을 수 없습니다.")
    rows = (db.query(RegQueryResult, Agent).join(Agent, Agent.machine_id == RegQueryResult.machine_id)
            .filter(RegQueryResult.query_id == qid).order_by(Agent.hostname).all())
    results = []
    for r, a in rows:
        results.append({"machine_id": a.machine_id, "hostname": a.hostname, "ring": a.ring, "online": m.is_online(a),
                        "ok": r.ok, "msg": r.msg, "values": json.loads(r.values_json or "[]"),
                        "received_at": r.received_at})
    return dict(_query_dict(q, len(results)), results=results)


def cleanup(db: Session, now: float) -> None:
    old = [q.id for q in db.query(RegQuery.id).filter(RegQuery.created_at < now - 30 * 86400).all()]
    if old:
        db.query(RegQueryResult).filter(RegQueryResult.query_id.in_(old)).delete(synchronize_session=False)
        db.query(RegQuery).filter(RegQuery.id.in_(old)).delete(synchronize_session=False)
