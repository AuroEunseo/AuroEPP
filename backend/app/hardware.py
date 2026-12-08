"""v3.0 P5 — 하드웨어 자산 (서버)

- H1 디스크 건강: 에이전트가 판정한 상태(정상·경고·위험)를 PC 단위로 저장, 나빠지면 '디스크 경고' 알림
- H2 보안 상태: TPM · Secure Boot · BitLocker(조회만) · Win11 준비도 집계
- H3 부품 변경: 이전 보고와 비교해 RAM · 디스크 · 메인보드 · CPU 변경을 이력으로 남기고 '하드웨어 변경' 알림,
     관리자·운영자가 확인 처리. BIOS 버전 변경은 이력만 남기고 알리지 않는다(정상 업데이트가 대부분)
- H4 자산 대장: 메인보드 S/N(없으면 BIOS S/N) 기준, 모델·BIOS 별 집계, 엑셀(xlsx) 내보내기
- 첫 보고는 기준으로 저장만 하고 알리지 않는다
권한: 조회·재수집·내보내기·변경 확인 모두 관리자와 운영자 (계획서 10장)
"""
import json
import re
import time
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import xlsx_lite
from .database import get_db
from .models import Agent, AgentCommand, HwChange, HwInv
from .security import require_ready, verify_admin

router = APIRouter()
ADMIN_DEPS = [Depends(verify_admin), Depends(require_ready)]
HW_MIN_AGENT = (1, 8, 0)
DISK_RANK = {"ok": 0, "unknown": 0, "warning": 1, "unhealthy": 2}
KIND_LABEL = {"ram": "메모리", "disk": "디스크", "board": "메인보드", "cpu": "CPU", "bios": "BIOS"}
ALERT_KINDS = {"ram", "disk", "board", "cpu"}
STATUS_LABEL = {"ok": "정상", "warning": "경고", "unhealthy": "위험", "unknown": "알 수 없음"}
WIN11_LABEL = {"using": "Windows 11 사용 중", "ready": "업그레이드 가능", "not_ready": "요건 미충족", "unknown": "확인 불가"}
BL_LABEL = {"on": "켜짐", "off": "꺼짐", "suspended": "일시 중지", "encrypting": "암호화 중", "decrypting": "해제 중",
            "unknown": "알 수 없음"}
SB_LABEL = {"on": "켜짐", "off": "꺼짐", "unsupported": "미지원(레거시 BIOS)", "unknown": "알 수 없음"}
SERIAL_PLACEHOLDERS = {"", "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "NONE", "N/A", "NOT APPLICABLE", "0",
                       "BASE BOARD SERIAL NUMBER", "SYSTEM SERIAL NUMBER", "00000000", "123456789", "NOT SPECIFIED"}


def _main():
    from . import main as m
    return m


def _s(v, n: int = 128) -> str:
    return "".join(ch for ch in str(v or "")[:n] if ord(ch) >= 32).strip()


def agent_ver(v: str) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        out.append(int(re.sub(r"\D.*$", "", p) or 0) if p else 0)
    return tuple(out + [0] * (3 - len(out)))


def supports_hw(a: Agent) -> bool:
    return agent_ver(a.agent_ver) >= HW_MIN_AGENT


def real_serial(v) -> str:
    s = _s(v)
    return "" if s.upper() in SERIAL_PLACEHOLDERS else s


# ------------------------------------------------------------------ 부품 비교 (H3)
def _gb(v) -> str:
    """16.0 → 16GB, 1000 → 1TB (디스크는 10진 GB)"""
    try:
        f = float(v or 0)
    except (TypeError, ValueError):
        return "-"
    if f >= 1000:
        t = f / 1000
        return f"{t:g}TB" if t == int(t) else f"{t:.1f}TB"
    return f"{f:g}GB"


def _ram_text(inv: dict) -> str:
    ram = inv.get("ram") or {}
    slots = [x for x in ram.get("slots") or [] if isinstance(x, dict)]
    if not slots:
        return _gb(ram.get("total_gb"))
    sizes = Counter(_gb(x.get("gb")) for x in slots)
    return f"{_gb(ram.get('total_gb'))} (" + " + ".join(f"{k}×{v}" if v > 1 else k for k, v in sizes.items()) + ")"


def _ram_key(inv: dict) -> list:
    return sorted(f"{x.get('slot')}|{x.get('gb')}|{x.get('serial') or x.get('part')}"
                  for x in (inv.get("ram") or {}).get("slots") or [] if isinstance(x, dict))


def _disk_ids(inv: dict) -> dict:
    out = {}
    for d in inv.get("disks") or []:
        if isinstance(d, dict):
            out[(d.get("serial") or d.get("model") or "?") + f"|{d.get('gb')}"] = f"{d.get('model')} {_gb(d.get('gb'))}"
    return out


def _board(inv: dict) -> str:
    s = inv.get("system") or {}
    serial = real_serial(s.get("board_serial"))
    return " ".join(x for x in (_s(s.get("board_mfr")), _s(s.get("board_product")),
                                f"S/N {serial}" if serial else "") if x)


def diff(old: dict, new: dict) -> list[tuple[str, str, str]]:
    """(kind, before, after) 목록"""
    out = []
    if _ram_key(old) != _ram_key(new):
        out.append(("ram", _ram_text(old), _ram_text(new)))
    od, nd = _disk_ids(old), _disk_ids(new)
    if set(od) != set(nd):
        gone = [od[k] for k in od if k not in nd]
        came = [nd[k] for k in nd if k not in od]
        out.append(("disk", ", ".join(gone) or "-", ", ".join(came) or "-"))
    ob, nb = _board(old), _board(new)
    if ob != nb and (ob or nb):
        out.append(("board", ob or "-", nb or "-"))
    oc, nc = (old.get("cpu") or {}).get("name"), (new.get("cpu") or {}).get("name")
    if oc != nc and (oc or nc):
        out.append(("cpu", oc or "-", nc or "-"))
    osys, nsys = old.get("system") or {}, new.get("system") or {}
    ob_, nb_ = osys.get("bios_version"), nsys.get("bios_version")
    if ob_ != nb_ and (ob_ or nb_):
        out.append(("bios", f"{ob_ or '-'} ({osys.get('bios_date') or '-'})", f"{nb_ or '-'} ({nsys.get('bios_date') or '-'})"))
    return out


def worst_disk(inv: dict) -> str:
    disks = [d for d in inv.get("disks") or [] if isinstance(d, dict)]
    if not disks:
        return "unknown"
    st = [d.get("status") if d.get("status") in DISK_RANK else "unknown" for d in disks]
    w = max(st, key=lambda x: DISK_RANK[x])
    return "ok" if w == "unknown" and "ok" in st else w


def tpm_text(sec: dict) -> str:
    t = sec.get("tpm") or {}
    if not t.get("present"):
        return "none"
    if not t.get("enabled"):
        return "off"
    return t.get("version") or "on"


# ------------------------------------------------------------------ 보고 수신
def ingest(db: Session, a: Agent, inv: dict | None, now: float) -> int:
    """하드웨어 보고 저장. 새로 기록한 변경 수 반환"""
    if not isinstance(inv, dict) or not isinstance(inv.get("system"), dict):
        return 0
    m = _main()
    row = db.get(HwInv, a.machine_id)
    first = row is None or not row.data_json
    old = {}
    if not first:
        try:
            old = json.loads(row.data_json)
        except ValueError:
            first = True
    if row is None:
        row = HwInv(machine_id=a.machine_id)
        db.add(row)
    clean = json.loads(json.dumps(inv, ensure_ascii=False))  # 깊은 복사
    s = clean["system"]
    sec = clean.get("security") or {}
    prev_disk = row.disk_status or "unknown"
    row.data_json = json.dumps(clean, ensure_ascii=False)[:200000]
    row.hash, row.collected_at = _s(inv.get("hash"), 32), now
    row.asset_key = real_serial(s.get("board_serial")) or real_serial(s.get("serial"))
    row.mfr, row.model, row.bios_version = _s(s.get("mfr")), _s(s.get("model")), _s(s.get("bios_version"))
    try:
        row.ram_gb = float((clean.get("ram") or {}).get("total_gb") or 0)
    except (TypeError, ValueError):
        row.ram_gb = 0
    row.disk_status = worst_disk(clean)
    row.tpm, row.secure_boot = tpm_text(sec), _s(sec.get("secure_boot"), 16) or "unknown"
    row.bitlocker = _s(sec.get("bitlocker"), 16) or "unknown"
    row.win11 = _s((clean.get("win11") or {}).get("state"), 16) or "unknown"
    if first:
        return 0
    changes = diff(old, clean)
    for kind, before, after in changes:
        db.add(HwChange(machine_id=a.machine_id, hostname=a.hostname, kind=kind, before=before[:500],
                        after=after[:500], detected_at=now))
    alert = [c for c in changes if c[0] in ALERT_KINDS]
    if alert:
        txt = " · ".join(f"{KIND_LABEL[k]} {b} → {af}" for k, b, af in alert)
        m.notify_console_merge(db, "warn", "hardware", f"하드웨어 변경: {a.hostname}",
                               f"{txt[:300]} — [하드웨어 자산 › 변경 이력]에서 확인 처리하세요.", a.machine_id)
    if changes:
        m.log_event(db, a.hostname, "하드웨어 변경 감지: " + ", ".join(KIND_LABEL[k] for k, _, _ in changes))
    if DISK_RANK.get(row.disk_status, 0) > DISK_RANK.get(prev_disk, 0) and DISK_RANK.get(row.disk_status, 0) >= 1:
        bad = [d for d in clean.get("disks") or [] if d.get("status") in ("warning", "unhealthy")]
        why = "; ".join(f"{d.get('model')}: {d.get('why')}" for d in bad[:2])
        m.notify_console_merge(db, "warn", "hardware", f"디스크 경고: {a.hostname}",
                               f"{STATUS_LABEL[row.disk_status]} — {why[:300]}. 백업·교체를 검토하세요.", a.machine_id)
        m.log_event(db, a.hostname, f"디스크 상태 {STATUS_LABEL[row.disk_status]}")
    return len(changes)


def cleanup(db: Session, now: float) -> None:
    db.query(HwChange).filter(HwChange.acked_at.isnot(None), HwChange.detected_at < now - 730 * 86400) \
        .delete(synchronize_session=False)


# ------------------------------------------------------------------ 조회
def _agents(db: Session) -> dict[str, Agent]:
    return {a.machine_id: a for a in db.query(Agent).filter(Agent.status == "active").all()}


def _rows(db: Session, agents: dict) -> list[HwInv]:
    return db.query(HwInv).filter(HwInv.machine_id.in_(list(agents)), HwInv.collected_at.isnot(None)).all()


def _data(r: HwInv) -> dict:
    try:
        return json.loads(r.data_json or "{}")
    except ValueError:
        return {}


@router.get("/api/hardware/summary", dependencies=ADMIN_DEPS)
def summary(db: Session = Depends(get_db)):
    agents = _agents(db)
    rows = _rows(db, agents)
    disk = Counter(r.disk_status for r in rows)
    w11 = Counter(r.win11 for r in rows)
    return {"pcs": len(agents), "reported": len(rows), "legacy": sum(1 for a in agents.values() if not supports_hw(a)),
            "disk_warn": disk.get("warning", 0), "disk_bad": disk.get("unhealthy", 0),
            "unhealthy_pcs": disk.get("warning", 0) + disk.get("unhealthy", 0),
            "tpm2": sum(1 for r in rows if r.tpm.startswith("2")), "sb_on": sum(1 for r in rows if r.secure_boot == "on"),
            "bl_on": sum(1 for r in rows if r.bitlocker == "on"),
            "win11": {k: w11.get(k, 0) for k in WIN11_LABEL},
            "changes_open": db.query(HwChange).filter(HwChange.acked_at.is_(None),
                                                       HwChange.kind.in_(list(ALERT_KINDS))).count(),
            "models": len({(r.mfr, r.model) for r in rows}),
            "last_ts": max((r.collected_at or 0) for r in rows) if rows else None}


def _asset_item(a: Agent, r: HwInv) -> dict:
    d = _data(r)
    s, cpu, ram = d.get("system") or {}, d.get("cpu") or {}, d.get("ram") or {}
    disks = [x for x in d.get("disks") or [] if isinstance(x, dict)]
    return {"machine_id": a.machine_id, "hostname": a.hostname, "ring": a.ring or "", "ip": a.ip or "", "asset_key": r.asset_key, "mfr": r.mfr, "model": r.model,
            "bios": f"{r.bios_version} ({s.get('bios_date') or '-'})" if r.bios_version else "",
            "bios_version": r.bios_version, "bios_date": s.get("bios_date") or "",
            "board": " ".join(x for x in (s.get("board_mfr"), s.get("board_product")) if x),
            "board_serial": real_serial(s.get("board_serial")), "bios_serial": real_serial(s.get("serial")),
            "cpu": cpu.get("name") or "", "cores": cpu.get("cores") or 0, "ram_gb": r.ram_gb,
            "ram_slots": len(ram.get("slots") or []), "disk_count": len(disks),
            "disk_gb": sum(int(x.get("gb") or 0) for x in disks),
            "disk_text": ", ".join(f"{x.get('media') or ''} {_gb(x.get('gb'))}".strip() for x in disks),
            "disk_status": r.disk_status, "tpm": r.tpm, "secure_boot": r.secure_boot, "bitlocker": r.bitlocker,
            "win11": r.win11, "os": s.get("os") or "", "os_build": s.get("os_build") or "", "collected_at": r.collected_at}


def _assets(db: Session) -> tuple[list[dict], list[Agent]]:
    agents = _agents(db)
    rows = {r.machine_id: r for r in _rows(db, agents)}
    items = [_asset_item(agents[mid], r) for mid, r in rows.items()]
    items.sort(key=lambda x: (x["mfr"], x["model"], x["hostname"].lower()))
    missing = [a for mid, a in agents.items() if mid not in rows]
    return items, missing


def _group(items: list[dict]) -> list[dict]:
    g: dict = {}
    for x in items:
        k = (x["mfr"], x["model"])
        e = g.setdefault(k, {"mfr": x["mfr"], "model": x["model"], "count": 0, "bios": Counter(), "warn": 0, "w11_ready": 0})
        e["count"] += 1
        e["bios"][x["bios_version"] or "-"] += 1
        e["warn"] += int(x["disk_status"] in ("warning", "unhealthy"))
        e["w11_ready"] += int(x["win11"] in ("using", "ready"))
    out = []
    for e in g.values():
        out.append({**e, "bios": [{"ver": v, "count": c} for v, c in e["bios"].most_common()]})
    return sorted(out, key=lambda e: (-e["count"], e["mfr"], e["model"]))


@router.get("/api/hardware/assets", dependencies=ADMIN_DEPS)
def assets(db: Session = Depends(get_db)):
    items, missing = _assets(db)
    dup = Counter(x["asset_key"] for x in items if x["asset_key"])
    for x in items:
        x["dup_key"] = bool(x["asset_key"]) and dup[x["asset_key"]] > 1
    return {"items": items, "models": _group(items),
            "missing": [{"machine_id": a.machine_id, "hostname": a.hostname, "agent_ver": a.agent_ver or "",
                         "legacy": not supports_hw(a)} for a in missing]}


@router.get("/api/hardware/disks", dependencies=ADMIN_DEPS)
def disks(db: Session = Depends(get_db)):
    agents = _agents(db)
    out = []
    for r in _rows(db, agents):
        a = agents[r.machine_id]
        for x in _data(r).get("disks") or []:
            if isinstance(x, dict):
                out.append({"machine_id": a.machine_id, "hostname": a.hostname, "model": x.get("model") or "",
                            "serial": x.get("serial") or "", "media": x.get("media") or "", "bus": x.get("bus") or "",
                            "gb": x.get("gb") or 0, "health": x.get("health") or "", "status": x.get("status") or "unknown",
                            "why": x.get("why") or "", "wear": x.get("wear"), "temp": x.get("temp"),
                            "hours": x.get("hours"), "errors": int(x.get("rerr") or 0) + int(x.get("werr") or 0),
                            "collected_at": r.collected_at})
    out.sort(key=lambda d: (-DISK_RANK.get(d["status"], 0), -(d["wear"] or 0), d["hostname"].lower()))
    return {"items": out}


@router.get("/api/hardware/security", dependencies=ADMIN_DEPS)
def security(db: Session = Depends(get_db)):
    agents = _agents(db)
    out = []
    for r in _rows(db, agents):
        a, d = agents[r.machine_id], _data(r)
        w = d.get("win11") or {}
        out.append({"machine_id": a.machine_id, "hostname": a.hostname, "model": r.model, "tpm": r.tpm,
                    "secure_boot": r.secure_boot, "bitlocker": r.bitlocker, "win11": r.win11,
                    "fails": [c.get("label") for c in w.get("checks") or [] if c.get("ok") is False],
                    "os": (d.get("system") or {}).get("os") or ""})
    order = {"not_ready": 0, "unknown": 1, "ready": 2, "using": 3}
    out.sort(key=lambda x: (order.get(x["win11"], 1), x["hostname"].lower()))
    return {"items": out}


@router.get("/api/hardware/changes", dependencies=ADMIN_DEPS)
def changes(open_only: bool = False, db: Session = Depends(get_db)):
    q = db.query(HwChange)
    if open_only:
        q = q.filter(HwChange.acked_at.is_(None))
    rows = q.order_by(HwChange.id.desc()).limit(500).all()
    return {"items": [{"id": c.id, "machine_id": c.machine_id, "hostname": c.hostname, "kind": c.kind,
                       "kind_label": KIND_LABEL.get(c.kind, c.kind), "alert": c.kind in ALERT_KINDS,
                       "before": c.before, "after": c.after, "detected_at": c.detected_at, "acked_by": c.acked_by,
                       "acked_at": c.acked_at, "note": c.note} for c in rows]}


class AckReq(BaseModel):
    ids: list[int] = Field(default_factory=list, max_length=500)
    note: str = Field("", max_length=200)


@router.post("/api/hardware/changes/ack", dependencies=ADMIN_DEPS)
def ack(req: AckReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    if not req.ids:
        raise HTTPException(400, "확인할 변경을 고르세요.")
    now = time.time()
    rows = db.query(HwChange).filter(HwChange.id.in_(req.ids), HwChange.acked_at.is_(None)).all()
    for c in rows:
        c.acked_by, c.acked_at, c.note = actor["username"], now, _s(req.note, 200)
    if rows:
        _main().log_event(db, "console", f"하드웨어 변경 {len(rows)}건 확인 처리 (by {actor['username']})")
    db.commit()
    return {"ok": True, "acked": len(rows)}


@router.get("/api/hardware/pc/{machine_id}", dependencies=ADMIN_DEPS)
def pc(machine_id: str, db: Session = Depends(get_db)):
    a = db.get(Agent, machine_id)
    if not a:
        raise HTTPException(404, "PC를 찾을 수 없습니다.")
    r = db.get(HwInv, machine_id)
    ch = (db.query(HwChange).filter(HwChange.machine_id == machine_id).order_by(HwChange.id.desc()).limit(10).all())
    return {"hw": supports_hw(a), "ts": r.collected_at if r else None, "data": _data(r) if r else None,
            "disk_status": r.disk_status if r else "unknown", "asset_key": r.asset_key if r else "",
            "changes": [{"id": c.id, "kind": c.kind, "kind_label": KIND_LABEL.get(c.kind, c.kind), "before": c.before,
                         "after": c.after, "detected_at": c.detected_at, "acked_by": c.acked_by, "acked_at": c.acked_at}
                        for c in ch]}


class ScanReq(BaseModel):
    machine_ids: list[str] = Field(default_factory=list, max_length=500)


@router.post("/api/hardware/scan", dependencies=ADMIN_DEPS)
def scan(req: ScanReq, db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    m = _main()
    q = db.query(Agent).filter(Agent.status == "active")
    if req.machine_ids:
        q = q.filter(Agent.machine_id.in_(req.machine_ids))
    now = time.time()
    sent, skipped = [], 0
    for a in q.all():
        if not supports_hw(a):
            skipped += 1
            continue
        db.add(AgentCommand(machine_id=a.machine_id, cmd_type="hw_scan", payload_json="{}", created_at=now))
        sent.append(a.machine_id)
    m.log_event(db, "console", f"하드웨어 자산 재수집 요청 {len(sent)}대 (by {actor['username']})")
    db.commit()
    for mid in sent:
        m.notify_agent_realtime(mid, "command")
    return {"ok": True, "sent": len(sent), "skipped": skipped}


# ------------------------------------------------------------------ 엑셀 (H4)
def _dt(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


@router.get("/api/hardware/export.xlsx", dependencies=ADMIN_DEPS)
def export(db: Session = Depends(get_db), actor: dict = Depends(verify_admin)):
    items, missing = _assets(db)
    from . import auth_ext
    allow = auth_ext.allowed_mids(db, actor)  # v3.0 P6 운영자 관리 범위 (파일 응답은 미들웨어가 거르지 않음)
    if allow is not None:
        items = [x for x in items if x["machine_id"] in allow]
        missing = [a for a in missing if a.machine_id in allow]
    sheet1 = {"name": "자산 대장", "widths": [16, 12, 14, 22, 16, 26, 22, 20, 34, 8, 9, 26, 10, 8, 12, 12, 16, 14, 30, 17],
              "header": ["PC 이름", "그룹(링)", "IP", "자산 키(메인보드 S/N)", "제조사", "모델", "BIOS", "메인보드",
                         "CPU", "코어", "RAM(GB)", "디스크", "디스크 상태", "TPM", "Secure Boot", "BitLocker",
                         "Win11", "OS 빌드", "OS", "수집 시각"],
              "rows": [[x["hostname"], x["ring"], x["ip"], x["asset_key"], x["mfr"], x["model"], x["bios"], x["board"],
                        x["cpu"], x["cores"], x["ram_gb"], x["disk_text"], STATUS_LABEL.get(x["disk_status"], ""),
                        x["tpm"], SB_LABEL.get(x["secure_boot"], x["secure_boot"]),
                        BL_LABEL.get(x["bitlocker"], x["bitlocker"]), WIN11_LABEL.get(x["win11"], x["win11"]),
                        x["os_build"], x["os"], _dt(x["collected_at"])] for x in items]}
    models = _group(items)
    sheet2 = {"name": "모델·BIOS 집계", "widths": [18, 30, 8, 40, 10, 14],
              "header": ["제조사", "모델", "대수", "BIOS 버전 분포", "디스크 경고", "Win11 가능·사용"],
              "rows": [[e["mfr"], e["model"], e["count"], ", ".join(f"{b['ver']} ×{b['count']}" for b in e["bios"]),
                        e["warn"], e["w11_ready"]] for e in models]}
    dk = [d for d in disks(db)["items"] if allow is None or d["machine_id"] in allow]
    sheet3 = {"name": "디스크 건강", "widths": [16, 30, 22, 8, 8, 8, 10, 9, 9, 10, 8, 40],
              "header": ["PC 이름", "모델", "시리얼", "종류", "버스", "GB", "상태", "마모율(%)", "온도(℃)",
                         "사용 시간(h)", "오류", "사유"],
              "rows": [[d["hostname"], d["model"], d["serial"], d["media"], d["bus"], d["gb"],
                        STATUS_LABEL.get(d["status"], ""), d["wear"], d["temp"], d["hours"], d["errors"], d["why"]]
                       for d in dk]}
    ch = [c for c in db.query(HwChange).order_by(HwChange.id.desc()).limit(2000).all()
          if allow is None or c.machine_id in allow]
    sheet4 = {"name": "변경 이력", "widths": [17, 16, 10, 40, 40, 12, 17, 24],
              "header": ["감지 시각", "PC 이름", "구분", "이전", "이후", "확인자", "확인 시각", "메모"],
              "rows": [[_dt(c.detected_at), c.hostname, KIND_LABEL.get(c.kind, c.kind), c.before, c.after,
                        c.acked_by, _dt(c.acked_at), c.note] for c in ch]}
    sheets = [sheet1, sheet2, sheet3, sheet4]
    if missing:
        sheets.append({"name": "미수집 PC", "widths": [18, 12, 40], "header": ["PC 이름", "에이전트", "사유"],
                       "rows": [[a.hostname, a.agent_ver or "", "에이전트 1.8 미만 — 업데이트 필요" if not supports_hw(a)
                                 else "아직 수집 전 (설치 후 약 4분, 이후 하루 1회)"] for a in missing]})
    data = xlsx_lite.build(sheets)
    _main().log_event(db, "console", f"하드웨어 자산 대장 내보내기 {len(items)}대 (by {actor['username']})")
    db.commit()
    fn = time.strftime("hardware_assets_%Y%m%d.xlsx")
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{fn}"'})
