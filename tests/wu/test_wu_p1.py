"""v3.0 P1 — Windows 업데이트 수집·설치 시험

실행:  python -m pytest tests/wu -q
- 에이전트: WUA COM 을 흉내 낸 가짜 객체로 검색·규칙·설치·업데이트별 결과·취소를 검증 (Windows 불필요)
- 에이전트: 유지보수 시간대 계산, 설치 작업 대기열(재부팅 후 마무리·중단 작업 재시도·보고 순번)
- 서버: 임시 폴더에 backend/app 를 복사해 실제 API 로 UpdateID 규칙·시간대·설치 작업·결과 보고를 검증
- 모든 PC·계정·업데이트 값은 시험용 합성 데이터
"""
import json
import os
import shutil
import sys
import time
from datetime import datetime

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
UID_CU = "11111111-aaaa-4bbb-8ccc-000000000001"    # 누적 업데이트 (KB 있음)
UID_DRV = "22222222-aaaa-4bbb-8ccc-000000000002"   # 드라이버 (KB 없음)
UID_DEF = "33333333-aaaa-4bbb-8ccc-000000000003"   # 정의 업데이트 (KB 있음)


def _purge(prefixes):
    for name in list(sys.modules):
        if any(name == p or name.startswith(p + ".") for p in prefixes):
            del sys.modules[name]


# ====================================================================== 가짜 WUA COM
class Coll:
    def __init__(self, items=None):
        self.items = list(items or [])

    @property
    def Count(self):
        return len(self.items)

    def Item(self, i):
        return self.items[i]

    def Add(self, x):
        self.items.append(x)
        return len(self.items) - 1


class Obj:
    def __init__(self, **kv):
        self.__dict__.update(kv)


class FakeUpdate:
    def __init__(self, uid, title, kb=None, driver=False, hidden=False, dl_rc=2, inst_rc=2, inst_hr=0, reboot=False):
        self.Identity = Obj(UpdateID=uid)
        self.KBArticleIDs = Coll([kb] if kb else [])
        self.Title = title
        self.MaxDownloadSize = 50 * 1048576
        self.IsDownloaded = False
        self.IsHidden = hidden
        self.InstallationBehavior = Obj(RebootBehavior=1 if reboot else 0)
        self.MsrcSeverity = "Important" if kb else ""
        self.Categories = Coll([Obj(Name="Drivers" if driver else "Security Updates")])
        self.Type = 2 if driver else 1
        self.EulaAccepted = False
        self.dl_rc, self.inst_rc, self.inst_hr, self.reboot = dl_rc, inst_rc, inst_hr, reboot
        self.installed = False

    def AcceptEula(self):
        self.EulaAccepted = True


class FakeSession:
    def __init__(self, updates):
        self.updates = updates
        self.installs = []

    def CreateUpdateSearcher(self):
        s = self

        class Searcher:
            def Search(self, criteria):
                return Obj(Updates=Coll([u for u in s.updates if not u.installed]))

            def GetTotalHistoryCount(self):
                return 1

            def QueryHistory(self, start, count):
                return Coll([Obj(UpdateIdentity=Obj(UpdateID=UID_DEF), Title="정의 업데이트 KB2267602 (합성)",
                                 Date=datetime(2026, 12, 1, 9, 0, 0), ResultCode=2, Operation=1, HResult=0)])

        return Searcher()

    def CreateUpdateDownloader(self):
        class Dl:
            Updates = None

            def Download(self):
                u = self.Updates.Item(0)
                if u.dl_rc == 2:
                    u.IsDownloaded = True
                return Obj(GetUpdateResult=lambda i: Obj(ResultCode=u.dl_rc,
                                                         HResult=0 if u.dl_rc == 2 else -2145124300))  # 0x80240034

        return Dl()

    def CreateUpdateInstaller(self):
        s = self

        class Inst:
            Updates = None
            AllowSourcePrompts = True

            def Install(self):
                ups = self.Updates.items
                s.installs.append([u.Identity.UpdateID for u in ups])
                for u in ups:
                    u.installed = u.inst_rc in (2, 3)
                return Obj(RebootRequired=any(u.reboot for u in ups),
                           GetUpdateResult=lambda i: Obj(ResultCode=ups[i].inst_rc, HResult=ups[i].inst_hr,
                                                         RebootRequired=ups[i].reboot))

        return Inst()


@pytest.fixture()
def agent_mods(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["wua_com", "wu_jobs", "config"]
    _purge(mods)
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import wua_com
    import wu_jobs

    yield wua_com, wu_jobs, tmp_path
    wua_com.set_factories()
    _purge(mods)


def _fleet(**over):
    ups = [
        FakeUpdate(UID_CU, "2026-12 누적 업데이트 KB5099001 (합성)", kb="5099001", reboot=True, **over.get("cu", {})),
        FakeUpdate(UID_DRV, "Synthetic Corp - Display - 31.0.101.5000", driver=True, **over.get("drv", {})),
        FakeUpdate(UID_DEF, "정의 업데이트 KB2267602 (합성)", kb="2267602", **over.get("def", {})),
    ]
    return ups, FakeSession(ups)


# ====================================================================== 에이전트: WUA COM
def test_scan_reports_uid_driver_and_history(agent_mods):
    wua_com, _, _ = agent_mods
    ups, sess = _fleet()
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    data = wua_com.scan()
    by = {p["id"]: p for p in data["pend"]}
    assert by[UID_CU]["kb"] == "KB5099001" and by[UID_CU]["rb"] and not by[UID_CU]["drv"]
    assert by[UID_DRV]["kb"] == "" and by[UID_DRV]["drv"]           # KB 없는 드라이버도 UpdateID 로 식별
    assert data["hist"][0]["kb"] == "KB2267602" and data["hist"][0]["date"] == "2026-12-01T09:00:00"


def test_uid_rule_hides_driver_without_kb(agent_mods):
    wua_com, _, _ = agent_mods
    ups, sess = _fleet()
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    msgs = wua_com.apply_rules([{"kb": "KB2267602", "action": "allow"}], [{"uid": UID_DRV.upper(), "action": "block"}])
    assert ups[1].IsHidden and not ups[0].IsHidden
    assert any("숨김(차단)" in m for m in msgs)


def test_install_per_update_results_progress_and_block(agent_mods):
    wua_com, _, _ = agent_mods
    # 누적: 설치 실패(0x80073712), 드라이버: 차단 규칙, 정의: 성공
    ups, sess = _fleet(cu={"inst_rc": 4, "inst_hr": -2147010798})
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    seen = []
    res = wua_com.install(rules=[], urules=[{"uid": UID_DRV, "action": "block"}], install_all=True,
                          on_progress=lambda p, t: seen.append(p))
    by = {r["uid"]: r for r in res["results"]}
    assert by[UID_DRV]["phase"] == "skip" and "차단" in by[UID_DRV]["note"]
    assert by[UID_CU]["rc"] == 4 and by[UID_CU]["hr"] == "0x80073712"
    assert by[UID_DEF]["rc"] == 2 and by[UID_DEF]["hr"] == ""
    assert sess.installs == [[UID_CU, UID_DEF]]                    # 설치는 한 번에 실행
    assert seen == sorted(seen) and seen[-1] == 100                # 진행률은 줄지 않고 100 으로 끝남
    assert "실패 1건" in res["summary"]


def test_install_selected_download_failure_and_missing(agent_mods):
    wua_com, _, _ = agent_mods
    ups, sess = _fleet(drv={"dl_rc": 4})
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    res = wua_com.install(rules=[], uids=[UID_DRV, "99999999-0000-0000-0000-000000000000"])
    by = {r["uid"]: r for r in res["results"]}
    assert by[UID_DRV]["phase"] == "download" and by[UID_DRV]["hr"] == "0x80240034"
    assert by["99999999-0000-0000-0000-000000000000"]["phase"] == "skip"
    assert sess.installs == []                                       # 받은 것이 없으면 설치하지 않음


def test_install_all_skips_manually_hidden(agent_mods):
    wua_com, _, _ = agent_mods
    ups, sess = _fleet(drv={"hidden": True})
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    wua_com.install(rules=[], install_all=True)
    assert UID_DRV not in sess.installs[0]                           # 숨김 업데이트는 허용 규칙이 있을 때만
    ups2, sess2 = _fleet(drv={"hidden": True})
    wua_com.set_factories(session=lambda: sess2, coll=Coll)
    wua_com.install(rules=[], urules=[{"uid": UID_DRV, "action": "allow"}], install_all=True)
    assert UID_DRV in sess2.installs[0]


def test_install_cancel_between_downloads(agent_mods):
    wua_com, _, _ = agent_mods
    ups, sess = _fleet()
    wua_com.set_factories(session=lambda: sess, coll=Coll)
    calls = {"n": 0}

    def cancel():
        calls["n"] += 1
        return calls["n"] > 1

    with pytest.raises(wua_com.Cancelled):
        wua_com.install(rules=[], install_all=True, should_cancel=cancel)
    assert sess.installs == []


# ====================================================================== 에이전트: 시간대·작업 대기열
def test_maintenance_window(agent_mods):
    _, wu_jobs, _ = agent_mods
    w = {"enabled": True, "days": [0, 1, 2, 3, 4], "start": "22:00", "end": "06:00"}   # 평일 밤
    mon = datetime(2026, 12, 7)   # 월요일
    assert not wu_jobs.in_window(w, mon.replace(hour=21, minute=59))
    assert wu_jobs.in_window(w, mon.replace(hour=22))
    assert wu_jobs.in_window(w, datetime(2026, 12, 8, 5, 59))      # 월요일 밤 → 화요일 새벽
    assert not wu_jobs.in_window(w, datetime(2026, 12, 8, 6, 0))
    assert wu_jobs.in_window(w, datetime(2026, 12, 12, 3, 0))      # 금요일 밤 → 토요일 새벽 (시작일 기준)
    assert not wu_jobs.in_window(w, datetime(2026, 12, 12, 23, 0))  # 토요일 밤은 제외
    assert wu_jobs.in_window({"enabled": False}, mon)              # 사용 안 함 = 항상 허용
    assert wu_jobs.next_start(w, datetime(2026, 12, 12, 10, 0)) == datetime(2026, 12, 14, 22, 0)
    assert wu_jobs.in_window({"enabled": True, "start": "9:xx", "end": "zz"}, mon.replace(hour=12))  # 형식 오류 → 하루 전체


def test_job_store_lifecycle(agent_mods):
    _, wu_jobs, tmp = agent_mods
    path = str(tmp / "wu_jobs.json")
    st = wu_jobs.WuJobStore(path)
    assert st.add(7, [UID_CU], False) and not st.add(7, [UID_CU], False)   # 재전달은 무시
    assert st.next_runnable(window_open=False) is None and st.get(7)["state"] == "window"
    assert st.next_runnable(window_open=True)["id"] == 7
    rep = st.unsent()
    assert rep and rep[0]["state"] == "window"
    st.update(7, state="installing", progress=70)                  # 보고 직후 또 바뀜
    st.mark_sent(rep)
    assert st.unsent()[0]["progress"] == 70                        # 바뀐 것은 다시 보냄
    st.mark_sent(st.unsent())
    assert st.unsent() == []
    # 설치 도중 꺼짐 → 재시작 시 한 번 더 시도, 두 번째도 끊기면 실패
    st.update(7, attempts=1)
    st2 = wu_jobs.WuJobStore(path)
    st2.resume_after_start(time.time())
    assert st2.get(7)["state"] == "queued"
    st2.update(7, state="installing", attempts=2)
    st2.resume_after_start(time.time())
    assert st2.get(7)["state"] == "failed"


def test_job_reboot_finalized_after_boot(agent_mods):
    _, wu_jobs, tmp = agent_mods
    st = wu_jobs.WuJobStore(str(tmp / "j.json"))
    st.add(9, [], True)
    mark = time.time()
    st.update(9, state="reboot", detail="설치 성공 2건 · 재부팅 필요", reboot_mark=mark,
              results=[{"uid": UID_CU, "phase": "install", "rc": 2}, {"uid": UID_DEF, "phase": "install", "rc": 4}])
    assert st.resume_after_start(mark - 100) == []                 # 재부팅 전 서비스 재시작 → 그대로
    assert st.resume_after_start(mark + 100) == [9]
    j = st.get(9)
    assert j["state"] == "partial" and "재부팅 후 완료" in j["detail"]
    assert st.cancel(9) == "none"


# ====================================================================== 서버 API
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
            assert time.time() < end, "server not ready"
            time.sleep(0.2)
        text = (tmp_path / "initial_admin_password.txt").read_text(encoding="utf-8")
        temp = [l.split(": ", 1)[1].strip() for l in text.splitlines() if "임시" in l][0]
        tok = c.post("/api/auth/login", json={"username": "admin", "password": temp}).json()["token"]
        c.post("/api/auth/password", json={"current_password": temp, "new_password": "Qa-Synthetic!2026wu"},
               headers={"X-Session-Token": tok})
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "Qa-Synthetic!2026wu"}).json()["token"]
        yield c, {"X-Session-Token": tok}, main
    _purge(["app"])


def _enroll(c, h, mid, ver):
    token = (mid.replace("-", "") * 6)[:43]
    c.post("/api/agents/register", json={"machine_id": mid, "hostname": f"PC-{mid}", "os_name": "Windows 11 Pro",
                                         "os_build": "25H2", "agent_token": token, "agent_ver": ver})
    assert c.post(f"/api/agents/{mid}/decision", json={"approve": True, "ring": "ring1"}, headers=h).status_code == 200
    return {"X-Machine-ID": mid, "X-Agent-Token": token}


def _checkin(c, ah, mid, ver, **extra):
    body = {"hostname": f"PC-{mid}", "agent_ver": ver, "ack_supported": True, **extra}
    r = c.post("/api/agents/checkin", json=body, headers=ah)
    assert r.status_code == 200, r.text
    res = r.json()
    import base64
    res["_ctl"] = json.loads(base64.b64decode(res["control"]["signed"]))
    return res


PEND = [
    {"id": UID_CU, "kb": "KB5099001", "title": "2026-12 누적 업데이트 (합성)", "size": 1e8, "hid": False, "rb": True,
     "cat": "Security Updates"},
    {"id": UID_DRV.upper(), "kb": "", "title": "Synthetic Corp - Display (합성)", "size": 2e7, "hid": False,
     "cat": "Drivers", "drv": True},
]


def test_server_scan_rules_window_and_job_flow(api):
    c, h, main = api
    ah = _enroll(c, h, "QA-WU-1", "1.4.0")
    _checkin(c, ah, "QA-WU-1", "1.4.0", updates=PEND)

    ups = {u["update_id"]: u for u in c.get("/api/wu/updates", headers=h).json()["updates"]}
    assert ups[UID_DRV]["kind"] == "driver" and ups[UID_DRV]["kb"] == "" and ups[UID_DRV]["pending"] == 1
    assert [u["update_id"] for u in c.get("/api/wu/updates?kind=driver", headers=h).json()["updates"]] == [UID_DRV]

    # UpdateID 규칙 → 서명된 제어 묶음(urules)과 규칙 해시에 반영
    before = _checkin(c, ah, "QA-WU-1", "1.4.0")["_ctl"]["rules_hash"]
    assert c.post("/api/wu/rules", json={"update_id": UID_DRV, "action": "block"}, headers=h).status_code == 200
    assert c.post("/api/wu/rules", json={"update_id": "not-a-guid", "action": "block"}, headers=h).status_code == 400
    ctl = _checkin(c, ah, "QA-WU-1", "1.4.0")["_ctl"]
    assert ctl["urules"] == [{"uid": UID_DRV, "action": "block"}] and ctl["rules_hash"] != before

    # 유지보수 시간대 → 제어 묶음(mwin)
    bad = c.put("/api/wu/windows/ring1", json={"enabled": True, "days": [], "start": "22:00", "end": "06:00"}, headers=h)
    assert bad.status_code == 400
    ok = c.put("/api/wu/windows/ring1", json={"enabled": True, "days": [0, 1, 2, 3, 4], "start": "22:00",
                                              "end": "06:00", "grace_min": 30, "auto_reboot": True}, headers=h)
    assert ok.status_code == 200
    assert _checkin(c, ah, "QA-WU-1", "1.4.0")["_ctl"]["mwin"]["grace_min"] == 30

    # 설치 작업 → wu_install 명령 전달, 진행 중 작업이 있으면 중복 생성 안 함
    r = c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-1"], "mode": "selected", "update_ids": [UID_CU, UID_DRV]},
               headers=h).json()
    assert r["sent"] == 1
    assert c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-1"], "mode": "all"}, headers=h).json()["busy"]
    cmds = _checkin(c, ah, "QA-WU-1", "1.4.0")["_ctl"]["commands"]
    wu_cmd = [x for x in cmds if x["type"] == "wu_install"][0]
    jid = wu_cmd["payload"]["job_id"]
    assert sorted(wu_cmd["payload"]["uids"]) == sorted([UID_CU, UID_DRV]) and not wu_cmd["payload"]["all"]
    job = c.get("/api/wu/jobs?machine_id=QA-WU-1", headers=h).json()["jobs"][0]
    assert job["state"] == "sent"

    # 진행률 보고 → 최종(일부 실패) 보고, 늦게 도착한 옛 보고는 무시
    _checkin(c, ah, "QA-WU-1", "1.4.0", acks=[wu_cmd["key"]],
             wu_jobs=[{"job_id": jid, "rev": 3, "state": "downloading", "progress": 30, "detail": "다운로드 1/2"}])
    results = [{"uid": UID_CU, "kb": "KB5099001", "title": "누적", "phase": "install", "rc": 4, "hr": "0x80073712"},
               {"uid": UID_DRV, "kb": "", "title": "드라이버", "phase": "install", "rc": 2, "hr": ""}]
    _checkin(c, ah, "QA-WU-1", "1.4.0",
             wu_jobs=[{"job_id": jid, "rev": 6, "state": "partial", "progress": 100, "detail": "설치 성공 1건, 실패 1건",
                       "results": results}])
    _checkin(c, ah, "QA-WU-1", "1.4.0",
             wu_jobs=[{"job_id": jid, "rev": 4, "state": "installing", "progress": 70, "detail": "늦은 보고"}])
    job = c.get("/api/wu/jobs?machine_id=QA-WU-1", headers=h).json()["jobs"][0]
    assert job["state"] == "partial" and job["finished_at"]
    failed = [x for x in job["results"] if x["rc"] == 4][0]
    assert failed["hr_text"] and "DISM" in failed["hr_text"]
    pcs = {a["state"] for a in c.get(f"/api/wu/updates/{UID_CU}/agents", headers=h).json()["agents"]}
    assert pcs == {"failed"}
    detail = c.get("/api/agents/QA-WU-1/detail", headers=h).json()
    assert detail["wu_failed"][UID_CU]["hr"] == "0x80073712" and detail["wu_supports_jobs"]
    notes = c.get("/api/notifications", headers=h).json()
    notes = notes.get("items", notes) if isinstance(notes, dict) else notes
    assert any("업데이트 설치 일부 실패" in n["title"] for n in notes)
    state = c.get("/api/state", headers=h).json()
    assert state["agents"][0]["wu_job"]["state"] == "partial"

    # 다음 검색에서 누적 업데이트가 여전히 대기 → 실패 기록 유지, 드라이버는 사라짐 → 상태 정리
    _checkin(c, ah, "QA-WU-1", "1.4.0", updates=[PEND[0]])
    assert c.get(f"/api/wu/updates/{UID_DRV}/agents", headers=h).json()["agents"][0]["state"] == "installed"
    assert c.get(f"/api/wu/updates/{UID_CU}/agents", headers=h).json()["agents"][0]["state"] == "failed"


def test_server_legacy_agent_and_cancel(api):
    c, h, main = api
    ah_old = _enroll(c, h, "QA-WU-OLD", "1.3.0")
    ah_new = _enroll(c, h, "QA-WU-NEW", "1.4.0")
    _checkin(c, ah_old, "QA-WU-OLD", "1.3.0", updates=PEND)
    _checkin(c, ah_new, "QA-WU-NEW", "1.4.0")
    # 구버전: 기존 명령으로 대체 (KB 있는 것만 install_kb)
    r = c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-OLD"], "mode": "selected", "update_ids": [UID_CU, UID_DRV]},
               headers=h).json()
    assert r["legacy"] == ["PC-QA-WU-OLD"]
    cmds = _checkin(c, ah_old, "QA-WU-OLD", "1.3.0")["_ctl"]["commands"]
    assert [(x["type"], x["payload"]) for x in cmds] == [("install_kb", {"kb": "KB5099001"})]

    # 전달 전 취소 → 명령 삭제 + 작업 취소
    main_mod = main
    a = None
    from app.database import SessionLocal
    from app.models import Agent

    with SessionLocal() as db:
        a = db.query(Agent).filter(Agent.machine_id == "QA-WU-NEW").first()
        a.last_seen = time.time() - 3600   # 오프라인으로 만들어 전달 전 상태 유지
        db.commit()
    r = c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-NEW"], "mode": "all"}, headers=h).json()
    assert r["queued"] == ["PC-QA-WU-NEW"]
    jid = c.get("/api/wu/jobs?machine_id=QA-WU-NEW", headers=h).json()["jobs"][0]["id"]
    assert c.post(f"/api/wu/jobs/{jid}/cancel", headers=h).json()["result"] == "cancelled"
    cmds = _checkin(c, ah_new, "QA-WU-NEW", "1.4.0")["_ctl"]["commands"]
    assert not [x for x in cmds if x["type"] == "wu_install"]
    assert c.post(f"/api/wu/jobs/{jid}/cancel", headers=h).status_code == 409

    # 진행 중 취소 → wu_cancel 명령
    c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-NEW"], "mode": "all"}, headers=h)
    cmds = _checkin(c, ah_new, "QA-WU-NEW", "1.4.0")["_ctl"]["commands"]
    jid2 = [x for x in cmds if x["type"] == "wu_install"][0]["payload"]["job_id"]
    _checkin(c, ah_new, "QA-WU-NEW", "1.4.0",
             wu_jobs=[{"job_id": jid2, "rev": 2, "state": "downloading", "progress": 10, "detail": "다운로드"}])
    assert c.post(f"/api/wu/jobs/{jid2}/cancel", headers=h).json()["result"] == "requested"
    cmds = _checkin(c, ah_new, "QA-WU-NEW", "1.4.0")["_ctl"]["commands"]
    assert any(x["type"] == "wu_cancel" and x["payload"]["job_id"] == jid2 for x in cmds)
    assert main_mod is not None


def test_server_operator_cannot_change_rules(api):
    c, h, main = api
    from app import accounts

    accounts.create_account("qa.operator", "operator", "qa", "Qa-Operator!2026wu")
    t = c.post("/api/auth/login", json={"username": "qa.operator", "password": "Qa-Operator!2026wu"}).json()["token"]
    c.post("/api/auth/password", json={"current_password": "Qa-Operator!2026wu", "new_password": "Qa-Operator!2026wu-b"},
           headers={"X-Session-Token": t})   # 첫 로그인 비밀번호 변경 (그래야 아래 403 이 권한 때문임을 확인할 수 있음)
    t = c.post("/api/auth/login", json={"username": "qa.operator", "password": "Qa-Operator!2026wu-b"}).json()["token"]
    oh = {"X-Session-Token": t}
    assert c.get("/api/wu/updates", headers=oh).status_code == 200
    assert c.post("/api/wu/jobs", json={"machine_ids": [], "mode": "all"}, headers=oh).status_code == 200  # 설치는 운영자도
    assert c.post("/api/wu/rules", json={"update_id": UID_DRV, "action": "block"}, headers=oh).status_code == 403
    assert c.put("/api/wu/windows/ring1", json={"enabled": False}, headers=oh).status_code == 403
    assert c.get("/api/wu/updates", headers=oh).status_code == 200


def test_rules_hash_unchanged_without_uid_rules(api):
    """UpdateID 규칙이 없으면 이전 서버와 같은 규칙 해시 → 기존 에이전트가 불필요하게 재검색하지 않음"""
    c, h, main = api
    ah = _enroll(c, h, "QA-WU-H", "1.3.0")
    c.post("/api/rules", json={"kb": "KB5099001", "ring": "*", "action": "block"}, headers=h)
    res = _checkin(c, ah, "QA-WU-H", "1.3.0")
    assert res["_ctl"]["rules_hash"] == main.policy_hash(res["rules"]) == res["rules_hash"]


# ====================================================================== 에이전트 작업 흐름 (worker.py)
@pytest.fixture()
def worker_env(tmp_path, monkeypatch):
    """worker.py 를 Windows 없이 불러오기 위해 winreg 만 빈 모듈로 대체"""
    import threading
    import types

    home = tmp_path / "home"
    (home / ".aurora").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    mods = ["worker", "wua_com", "wu_jobs", "config", "pkg_engine", "transport", "agent_log", "task_status",
            "identity", "endpoint_telemetry", "dlp_audit", "wua_engine"]
    _purge(mods)
    monkeypatch.setitem(sys.modules, "winreg", types.ModuleType("winreg"))
    monkeypatch.syspath_prepend(os.path.join(ROOT, "agent"))
    import worker

    stop = threading.Event()
    w = worker.AgentWorker(stop)
    yield worker, w, stop
    stop.set()
    worker.wua_com.set_factories()
    _purge(mods)


def _drain(w, stop, until, timeout=10):
    import threading

    t = threading.Thread(target=w._bg_worker, daemon=True)
    t.start()
    end = time.time() + timeout
    while time.time() < end and not until():
        time.sleep(0.05)
    assert until(), "작업이 끝나지 않음"


def test_worker_runs_signed_job_and_reports(worker_env):
    worker, w, stop = worker_env
    ups, sess = _fleet(drv={"inst_rc": 4, "inst_hr": -2145124320})   # 0x80240020
    worker.wua_com.set_factories(session=lambda: sess, coll=Coll)
    w.global_urules = [{"uid": UID_DEF, "action": "block"}]          # 정의 업데이트는 UpdateID 규칙으로 차단
    w._run_command({"type": "wu_install", "payload": {"job_id": 41, "uids": [], "all": True}})
    w._run_command({"type": "wu_install", "payload": {"job_id": 41, "uids": [], "all": True}})   # 재전달 무시
    assert len(w.wu_store.jobs) == 1
    w._wu_tick()                                                      # 시간대 미사용 → 바로 실행 대기열로
    _drain(w, stop, lambda: w.wu_store.get(41)["state"] in ("reboot", "partial", "failed", "done")
           and w.pending_report is not None)
    job = w.wu_store.get(41)
    assert job["state"] == "reboot" and job["reboot"]                # 누적 업데이트가 재부팅 필요
    by = {r["uid"]: r for r in job["results"]}
    assert by[UID_CU]["rc"] == 2 and by[UID_DRV]["hr"] == "0x80240020" and by[UID_DEF]["phase"] == "skip"
    rep = w.wu_store.unsent()[0]
    assert rep["job_id"] == 41 and rep["state"] == "reboot" and rep["progress"] == 100
    # 설치 후 검색 결과도 다음 체크인 보고에 실림 (설치된 누적 업데이트는 대기 목록에서 빠짐)
    assert UID_CU not in {u["id"] for u in w.pending_report["updates"]}
    import task_status

    tasks = json.load(open(task_status.TASKS_FILE, encoding="utf-8"))["tasks"]
    assert any(t["title"] == "Windows 업데이트 설치" and t["progress"] == 100 for t in tasks)   # 트레이 진행률


def test_worker_waits_for_window_and_cancels(worker_env):
    worker, w, stop = worker_env
    ups, sess = _fleet()
    worker.wua_com.set_factories(session=lambda: sess, coll=Coll)
    today = datetime.now().weekday()
    w.mwin = {"enabled": True, "days": [(today + 3) % 7], "start": "01:00", "end": "02:00"}  # 오늘은 시간대 아님
    w._run_command({"type": "wu_install", "payload": {"job_id": 5, "uids": [UID_CU], "all": False}})
    w._wu_tick()
    j = w.wu_store.get(5)
    assert j["state"] == "window" and "다음 시작" in j["detail"] and w.job_queue.empty()
    w._run_command({"type": "wu_cancel", "payload": {"job_id": 5}})
    assert w.wu_store.get(5)["state"] == "cancelled" and sess.installs == []


def test_server_stale_expired_forced_and_cascade(api):
    """작업이 영원히 '진행 중'으로 남아 새 작업을 막지 않는지 (만료·장기 무응답·강제 종료) + PC 삭제 시 정리"""
    c, h, main = api
    from app.database import SessionLocal
    from app.models import AgentCommand, AgentUpdateState, WuJob

    ah = _enroll(c, h, "QA-WU-S", "1.4.0")
    _checkin(c, ah, "QA-WU-S", "1.4.0", updates=PEND)

    def jobs():
        return c.get("/api/wu/jobs?machine_id=QA-WU-S", headers=h).json()["jobs"]

    # ① 명령 만료 → 작업 실패
    c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-S"], "mode": "all"}, headers=h)
    with SessionLocal() as db:
        for cmd in db.query(AgentCommand).filter(AgentCommand.machine_id == "QA-WU-S").all():
            cmd.created_at = time.time() - 400 * 86400
        db.commit()
    main.cleanup_old_records()
    assert jobs()[0]["state"] == "failed" and "만료" in jobs()[0]["detail"]

    # ② 14일 넘게 보고 없는 작업 → 새 작업 요청 시 정리하고 진행
    c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-S"], "mode": "all"}, headers=h)
    with SessionLocal() as db:
        j = db.query(WuJob).order_by(WuJob.id.desc()).first()
        j.state, j.updated_at = "window", time.time() - 15 * 86400
        db.commit()
    r = c.post("/api/wu/jobs", json={"machine_ids": ["QA-WU-S"], "mode": "all"}, headers=h).json()
    assert not r["busy"] and jobs()[1]["state"] == "failed"

    # ③ 취소 요청 후 무응답 → 다시 누르면 강제 종료, 늦게 온 보고로 되살아나지 않음
    jid = jobs()[0]["id"]
    _checkin(c, ah, "QA-WU-S", "1.4.0",
             wu_jobs=[{"job_id": jid, "rev": 2, "state": "downloading", "progress": 5, "detail": "다운로드"}])
    assert c.post(f"/api/wu/jobs/{jid}/cancel", headers=h).json()["result"] == "requested"
    with SessionLocal() as db:
        db.query(WuJob).filter(WuJob.id == jid).first().updated_at = time.time() - 3600
        db.commit()
    assert c.post(f"/api/wu/jobs/{jid}/cancel", headers=h).json()["result"] == "forced"
    _checkin(c, ah, "QA-WU-S", "1.4.0",
             wu_jobs=[{"job_id": jid, "rev": 9, "state": "installing", "progress": 70, "detail": "늦은 보고"}])
    assert jobs()[0]["state"] == "cancelled"

    # ④ PC 삭제 → 작업·업데이트 상태도 함께 삭제
    assert c.delete("/api/agents/QA-WU-S", headers=h).status_code == 200
    with SessionLocal() as db:
        assert db.query(WuJob).filter(WuJob.machine_id == "QA-WU-S").count() == 0
        assert db.query(AgentUpdateState).filter(AgentUpdateState.machine_id == "QA-WU-S").count() == 0
