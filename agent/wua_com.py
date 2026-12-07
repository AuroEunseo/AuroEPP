"""Windows Update Agent(WUA) COM 직접 호출 (v3.0 P1)

PowerShell 하위 프로세스(wua_engine.PS_SCAN / PS_ENFORCE) 대신 pywin32 로 WUA COM 을 직접 호출한다.
- 업데이트마다 다운로드·설치 결과 코드(ResultCode)와 HResult 를 받는다 (이전: 일괄 결과 코드 1개)
- 규칙은 UpdateID 로 먼저 매칭하고, 없으면 KB 번호로 매칭한다 (KB 번호가 없는 드라이버도 통제 가능)
- 다운로드는 업데이트 1건씩 받아 진행률을 알리고, 설치는 한 번에 실행한 뒤 업데이트별 결과를 읽는다

호출 스레드는 COM 초기화가 필요하므로 com_thread() 컨텍스트 안에서 호출한다.
테스트에서는 set_factories() 로 가짜 COM 객체를 넣어 Windows 없이도 로직을 검증한다.
"""
import contextlib
import re
import sys

IS_WIN = sys.platform == "win32"

# IUpdateResult.ResultCode
RC_NOT_STARTED, RC_IN_PROGRESS, RC_SUCCEEDED, RC_SUCCEEDED_ERRORS, RC_FAILED, RC_ABORTED = 0, 1, 2, 3, 4, 5
OK_CODES = (RC_SUCCEEDED, RC_SUCCEEDED_ERRORS)
UPDATE_TYPE_DRIVER = 2
CLIENT_ID = "AURORA Endpoint Control"


class Cancelled(Exception):
    """관리자 취소 (다운로드 사이 시점에서만 확인)"""


def _default_session():
    import win32com.client  # noqa: WPS433 (Windows 전용)

    s = win32com.client.Dispatch("Microsoft.Update.Session")
    try:
        s.ClientApplicationID = CLIENT_ID
    except Exception:  # noqa: BLE001
        pass
    return s


def _default_coll():
    import win32com.client

    return win32com.client.Dispatch("Microsoft.Update.UpdateColl")


_factories = {"session": _default_session, "coll": _default_coll}


def set_factories(session=None, coll=None):
    """테스트용: 가짜 COM 객체 생성 함수 주입. 인수 없이 부르면 기본값으로 복원"""
    _factories["session"] = session or _default_session
    _factories["coll"] = coll or _default_coll


def available() -> bool:
    if _factories["session"] is not _default_session:
        return True
    if not IS_WIN:
        return False
    try:
        import win32com.client  # noqa: F401
        import pythoncom  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False


@contextlib.contextmanager
def com_thread():
    """작업 스레드에서 COM 사용 (멀티스레드 아파트먼트). Windows 가 아니면 아무것도 하지 않음"""
    inited = False
    if IS_WIN and _factories["session"] is _default_session:
        import pythoncom

        pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
        inited = True
    try:
        yield
    finally:
        if inited:
            import pythoncom

            pythoncom.CoUninitialize()


# ------------------------------------------------------------------ 변환 도우미
def hr_hex(v) -> str:
    """HResult(부호 있는 32비트 정수) → '0x80240022' 형식. 0 이면 빈 문자열"""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return ""
    return "" if n == 0 else f"0x{n & 0xFFFFFFFF:08X}"


def _items(coll):
    try:
        return [coll.Item(i) for i in range(int(coll.Count))]
    except Exception:  # noqa: BLE001
        return []


def extract_kb(kb_ids, title: str) -> str:
    ids = [str(x).strip() for x in (kb_ids or []) if str(x).strip()]
    if ids:
        return "KB" + ids[0]
    m = re.search(r"KB\d+", title or "", re.IGNORECASE)
    return m.group(0).upper() if m else ""


def _iso(dt) -> str:
    try:
        return dt.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception:  # noqa: BLE001
        return str(dt or "")[:19]


def describe(u) -> dict:
    """IUpdate → 서버 보고 형식 (이전 PowerShell 보고 필드 + uid·drv)"""
    kb_ids = [str(x) for x in _items(u.KBArticleIDs)]
    cats = ",".join(str(c.Name) for c in _items(u.Categories))
    try:
        reboot = int(u.InstallationBehavior.RebootBehavior) > 0
    except Exception:  # noqa: BLE001
        reboot = False
    try:
        drv = int(u.Type) == UPDATE_TYPE_DRIVER
    except Exception:  # noqa: BLE001
        drv = False
    uid = str(u.Identity.UpdateID)
    dhwid = ""
    if drv:
        try:
            dhwid = str(u.DriverHardwareID or "")  # IWindowsDriverUpdate (드라이버 버전 고정 판단, v3.0 P4)
        except Exception:  # noqa: BLE001
            dhwid = ""
    return {
        "id": uid,
        "kbs": ",".join(kb_ids),
        "kb": extract_kb(kb_ids, str(u.Title)),
        "title": str(u.Title),
        "size": int(u.MaxDownloadSize or 0),
        "dl": bool(u.IsDownloaded),
        "hid": bool(u.IsHidden),
        "rb": reboot,
        "sev": str(u.MsrcSeverity or ""),
        "cat": cats,
        "drv": drv,
        "dhwid": dhwid[:300],
    }


# ------------------------------------------------------------------ 규칙
# 드라이버 버전 고정 (v3.0 P4): 고정한 하드웨어 ID 의 드라이버 업데이트는 다른 규칙과 관계없이 차단(숨김)
_driver_pins: list[str] = []
_unpinned: set[str] = set()  # 고정 해제된 하드웨어 ID → 다음 규칙 적용 때 숨김을 풀어 다시 설치할 수 있게


def set_driver_pins(hwids: list[str]) -> None:
    global _driver_pins
    new = sorted({str(h).upper() for h in hwids or [] if h})
    _unpinned.update(set(_driver_pins) - set(new))
    _unpinned.difference_update(new)
    _driver_pins = new


def has_unpinned() -> bool:
    return bool(_unpinned)


def _was_unpinned(info: dict) -> bool:
    if not info.get("drv") or not info.get("dhwid") or not _unpinned:
        return False
    import wmi_inv
    return any(wmi_inv.hwid_match(p, info["dhwid"]) for p in _unpinned)


def driver_pins() -> list[str]:
    return list(_driver_pins)


def pinned(info: dict) -> bool:
    if not info.get("drv") or not info.get("dhwid") or not _driver_pins:
        return False
    import wmi_inv
    return any(wmi_inv.hwid_match(p, info["dhwid"]) for p in _driver_pins)


def rule_for(info: dict, uid_rules: dict, kb_rules: dict) -> str:
    """드라이버 고정 → UpdateID 규칙 → KB 규칙 순서로 동작(block/allow/install)을 찾는다"""
    if pinned(info):
        return "block"
    act = uid_rules.get(info["id"].lower())
    if act:
        return act
    return kb_rules.get(info["kb"].upper(), "") if info["kb"] else ""


def rule_maps(rules: list[dict], urules: list[dict]) -> tuple[dict, dict]:
    kb = {str(r.get("kb", "")).upper(): r.get("action", "") for r in rules or [] if r.get("kb")}
    uid = {str(r.get("uid", "")).lower(): r.get("action", "") for r in urules or [] if r.get("uid")}
    return uid, kb


def _search(session, criteria: str = "IsInstalled=0"):
    searcher = session.CreateUpdateSearcher()
    return searcher, _items(searcher.Search(criteria).Updates)


# ------------------------------------------------------------------ 검색
def scan(history_max: int = 2000) -> dict:
    """대기 업데이트 + 설치 이력. 반환 형식은 wua_engine.scan_updates() 와 같고 drv·hr 필드가 추가된다"""
    session = _factories["session"]()
    searcher, ups = _search(session)
    pend = [describe(u) for u in ups]
    hist = []
    try:
        total = int(searcher.GetTotalHistoryCount())
        for h in _items(searcher.QueryHistory(0, min(total, history_max))):
            title = str(h.Title)
            hist.append({
                "id": str(h.UpdateIdentity.UpdateID),
                "title": title,
                "kb": extract_kb([], title),
                "date": _iso(h.Date),
                "rc": int(h.ResultCode),
                "op": int(h.Operation),
                "hr": hr_hex(getattr(h, "HResult", 0)),
            })
    except Exception:  # noqa: BLE001 — 이력 조회 실패는 검색 결과를 막지 않음
        pass
    return {"pend": pend, "hist": hist}


def apply_rules(rules: list[dict], urules: list[dict] | None = None) -> list[str]:
    """차단(숨김)·허용(숨김 해제)만 적용. 설치는 install() 로 따로 실행"""
    uid_rules, kb_rules = rule_maps(rules, urules or [])
    if not uid_rules and not kb_rules and not _driver_pins and not _unpinned:
        return []
    session = _factories["session"]()
    _, ups = _search(session)
    out = []
    for u in ups:
        info = describe(u)
        act = rule_for(info, uid_rules, kb_rules)
        label = info["kb"] or info["title"][:60]
        if act == "block" and not info["hid"]:
            u.IsHidden = True
            out.append(f"숨김(차단) 완료: {label}" + (" — 드라이버 버전 고정" if pinned(info) else ""))
        elif act == "allow" and info["hid"]:
            u.IsHidden = False
            out.append(f"숨김 해제 완료: {label}")
        elif info["hid"] and act != "block" and _was_unpinned(info):
            u.IsHidden = False
            out.append(f"숨김 해제 완료: {label} — 드라이버 버전 고정 해제")
    _unpinned.clear()
    return out


# ------------------------------------------------------------------ 설치
def select_targets(infos: list[dict], uid_rules: dict, kb_rules: dict, *, install_all: bool,
                   uids: list[str] | None, rule_installs: bool) -> tuple[list[int], list[dict]]:
    """설치 대상 인덱스와 제외 결과를 고른다.

    - install_all: 차단 규칙이 없는 대기 업데이트 전체 (숨김 해제가 필요한 것은 허용 규칙이 있을 때만)
    - uids: 지정한 업데이트만. 차단 규칙이 걸린 것은 제외하고 '차단 규칙' 결과로 남긴다
    - rule_installs: 'install' 규칙이 걸린 업데이트
    """
    want = {u.lower() for u in (uids or [])}
    picked, skipped = [], []
    for i, info in enumerate(infos):
        act = rule_for(info, uid_rules, kb_rules)
        hit = (install_all and (not info["hid"] or act == "allow")) or info["id"].lower() in want \
            or (rule_installs and act == "install")
        if not hit:
            continue
        if act == "block":
            skipped.append(_result(info, "skip", None, "", note="드라이버 버전 고정으로 제외" if pinned(info)
                                   else "차단 규칙으로 제외"))
            continue
        picked.append(i)
    found = {infos[i]["id"].lower() for i in picked} | {s["uid"].lower() for s in skipped}
    for uid in want - found:
        skipped.append({"uid": uid, "kb": "", "title": "", "phase": "skip", "rc": None, "hr": "",
                        "reboot": False, "note": "대기 목록에 없음 (이미 설치되었거나 해당 없음)"})
    return picked, skipped


def _result(info: dict, phase: str, rc, hr: str, reboot: bool = False, note: str = "") -> dict:
    return {"uid": info["id"], "kb": info["kb"], "title": info["title"][:200], "drv": info.get("drv", False),
            "phase": phase, "rc": rc, "hr": hr, "reboot": reboot, "note": note}


def install(*, rules: list[dict], urules: list[dict] | None = None, install_all: bool = False,
            uids: list[str] | None = None, rule_installs: bool = False,
            on_progress=None, should_cancel=None) -> dict:
    """업데이트 설치. 반환: {"results": [...업데이트별...], "reboot": bool, "summary": str}

    진행률: 다운로드 0~60% (1건씩), 설치 60~95%, 완료 100%.
    취소는 다운로드 사이에서만 확인한다 (설치가 시작되면 중간에 멈추지 않음).
    """
    progress = on_progress or (lambda pct, text: None)
    cancelled = should_cancel or (lambda: False)
    uid_rules, kb_rules = rule_maps(rules, urules or [])
    session = _factories["session"]()
    _, ups = _search(session)
    infos = [describe(u) for u in ups]
    picked, results = select_targets(infos, uid_rules, kb_rules, install_all=install_all, uids=uids,
                                     rule_installs=rule_installs)
    if not picked:
        progress(100, "설치할 업데이트 없음")
        return {"results": results, "reboot": False, "summary": "설치할 업데이트가 없습니다."}

    # 1) 다운로드 (1건씩 → 진행률·업데이트별 결과)
    ready = []
    n = len(picked)
    for k, i in enumerate(picked):
        if cancelled():
            raise Cancelled("관리자 요청으로 취소됨 (다운로드 단계)")
        u, info = ups[i], infos[i]
        label = info["kb"] or info["title"][:40]
        progress(int(60 * k / n), f"다운로드 {k + 1}/{n}: {label}")
        if u.IsHidden:
            u.IsHidden = False
        try:
            if not bool(u.EulaAccepted):
                u.AcceptEula()
        except Exception:  # noqa: BLE001
            pass
        if bool(u.IsDownloaded):
            ready.append(i)
            continue
        one = _factories["coll"]()
        one.Add(u)
        dl = session.CreateUpdateDownloader()
        dl.Updates = one
        try:
            r = dl.Download()
            ur = r.GetUpdateResult(0)
            rc, hr = int(ur.ResultCode), hr_hex(ur.HResult)
        except Exception as e:  # noqa: BLE001 — COM 예외도 업데이트 단위 실패로 기록
            rc, hr = RC_FAILED, hr_hex(getattr(e, "hresult", 0)) or "COM"
        if rc in OK_CODES:
            ready.append(i)
        else:
            results.append(_result(info, "download", rc, hr))

    if not ready:
        progress(100, "다운로드 실패")
        return {"results": results, "reboot": False, "summary": f"다운로드 실패 {n}건"}

    # 2) 설치 (한 번에 실행 → 업데이트별 결과)
    if cancelled():
        raise Cancelled("관리자 요청으로 취소됨 (설치 전)")
    progress(60, f"설치 중 ({len(ready)}건)")
    coll = _factories["coll"]()
    for i in ready:
        coll.Add(ups[i])
    inst = session.CreateUpdateInstaller()
    try:
        inst.AllowSourcePrompts = False
    except Exception:  # noqa: BLE001
        pass
    inst.Updates = coll
    try:
        r = inst.Install()
        reboot_all = bool(r.RebootRequired)
        for k, i in enumerate(ready):
            ur = r.GetUpdateResult(k)
            results.append(_result(infos[i], "install", int(ur.ResultCode), hr_hex(ur.HResult),
                                   bool(getattr(ur, "RebootRequired", False))))
    except Exception as e:  # noqa: BLE001
        hr = hr_hex(getattr(e, "hresult", 0)) or "COM"
        reboot_all = False
        for i in ready:
            results.append(_result(infos[i], "install", RC_FAILED, hr, note=str(e)[:120]))
    progress(95, "결과 정리")

    ok = sum(1 for x in results if x["phase"] == "install" and x["rc"] in OK_CODES)
    fail = sum(1 for x in results if x["phase"] in ("download", "install") and x["rc"] not in OK_CODES)
    reboot = reboot_all or any(x.get("reboot") for x in results)
    summary = f"설치 성공 {ok}건" + (f", 실패 {fail}건" if fail else "") + (" · 재부팅 필요" if reboot else "")
    progress(100, summary)
    return {"results": results, "reboot": reboot, "summary": summary}
