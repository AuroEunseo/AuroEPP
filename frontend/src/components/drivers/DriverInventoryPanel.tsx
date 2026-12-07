import React, { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Cpu, Lock, Search, Undo2 } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { DrvDeviceRow, DrvGroup } from './drvUtil';

interface Props {
  isAdmin: boolean;
  refreshKey: number;
  onChanged: () => void;
  showToast: (m: string) => void;
}

/** D1 인벤토리: 하드웨어 ID 별 버전 분포 → PC별 버전 · 롤백 · 이 버전으로 고정 */
export const DriverInventoryPanel: React.FC<Props> = ({ isAdmin, refreshKey, onChanged, showToast }) => {
  const [rows, setRows] = useState<DrvGroup[]>([]);
  const [q, setQ] = useState('');
  const [inbox, setInbox] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [devs, setDevs] = useState<DrvDeviceRow[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const qs = new URLSearchParams({ q, inbox: String(inbox) });
      setRows((await apiFetch<{ rows: DrvGroup[] }>(`/drivers/inventory?${qs}`)).rows);
    } catch (e) {
      alert(errorMessage(e));
    }
  }, [q, inbox]);
  useEffect(() => {
    const t = setTimeout(load, 250);
    return () => clearTimeout(t);
  }, [load, refreshKey]);

  const loadDevs = async (hwid: string) => {
    setDevs((await apiFetch<{ rows: DrvDeviceRow[] }>(`/drivers/devices?hwid=${encodeURIComponent(hwid)}`)).rows);
  };
  const toggle = async (g: DrvGroup) => {
    if (open === g.hwid) return setOpen(null);
    setOpen(g.hwid);
    setDevs([]);
    try {
      await loadDevs(g.hwid);
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const pin = async (g: DrvGroup, ver: string) => {
    if (!confirm(`${g.name}\n${g.hwid}\n\n전체 PC에서 버전 ${ver} 으로 고정할까요?\nWindows 업데이트가 이 장치 드라이버를 덮어쓰지 못하게 숨깁니다 (장치 사용은 막지 않음).`)) return;
    setBusy(true);
    try {
      await apiFetch('/drivers/pins', { hwid: g.hwid, version: ver, name: g.name, scope: 'all' });
      showToast(`✓ ${g.name} ${ver} 고정`);
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const rollback = async (d: DrvDeviceRow) => {
    if (!d.rollback) return;
    if (!confirm(`${d.hostname} · ${d.name}\n${d.ver} → ${d.rollback.to_ver} 로 롤백합니다.\n\n현재 드라이버 패키지(${d.rollback.from_inf})를 드라이버 저장소에서 지우면 Windows 가 이전 버전으로 다시 설치합니다. 화면이 잠시 깜빡이거나 연결이 끊길 수 있습니다.\n롤백한 버전을 이 PC에 고정합니다. 계속할까요?`)) return;
    setBusy(true);
    try {
      await apiFetch('/drivers/rollback', { machine_id: d.machine_id, device_id: d.device_id, pin_after: true });
      showToast(`✓ ${d.hostname} 롤백 요청 — 결과는 [고정·롤백] 이력과 알림에 남습니다`);
      if (open) loadDevs(open);
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="glass-card panel">
      <div className="toolbar">
        <div className="search-box">
          <Search size={14} />
          <input className="input-dark" placeholder="장치명 · 하드웨어 ID · 제공자 · 분류" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <label className="cell-sub" style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <input type="checkbox" checked={inbox} onChange={(e) => setInbox(e.target.checked)} /> Windows 기본 드라이버 포함
        </label>
        <span className="page-desc" style={{ marginLeft: 'auto' }}>{rows.length}종</span>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th style={{ width: 28 }} /><th>장치 · 하드웨어 ID</th><th>분류</th><th>PC</th><th>버전 분포</th><th>상태</th></tr></thead>
          <tbody>
            {rows.map((g) => (
              <React.Fragment key={g.hwid}>
                <tr className="drv-row" onClick={() => toggle(g)} style={{ cursor: 'pointer' }}>
                  <td>{open === g.hwid ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                  <td><strong>{g.name || '(이름 없음)'}</strong><div className="cell-sub mono">{g.hwid}</div></td>
                  <td>{g.cls}</td>
                  <td className="mono">{g.pcs}</td>
                  <td>
                    <div className="drv-vers">
                      {g.versions.map((v, i) => (
                        <span key={v.ver} className={`drv-ver ${i === 0 ? 'top' : ''}`} title={`${v.provider} · ${v.date}`}>
                          {v.ver || '?'} <b>×{v.count}</b>
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    {g.problems > 0 && <span className="badge badge-danger">문제 {g.problems}</span>}{' '}
                    {g.pins.map((p) => <span key={p.id} className="badge badge-warn"><Lock size={10} /> {p.ver || '고정'}</span>)}{' '}
                    {g.drift > 0 && <span className="badge badge-danger">고정과 다름 {g.drift}</span>}{' '}
                    {g.unsigned > 0 && <span className="badge badge-danger">서명 없음 {g.unsigned}</span>}
                  </td>
                </tr>
                {open === g.hwid && (
                  <tr>
                    <td />
                    <td colSpan={5}>
                      <div className="drv-sub">
                        {isAdmin && (
                          <div className="drv-sub-bar">
                            버전 고정:
                            {g.versions.map((v) => (
                              <button key={v.ver} className="btn btn-ghost" disabled={busy || !v.ver} onClick={() => pin(g, v.ver)}>
                                <Lock size={12} /> {v.ver}
                              </button>
                            ))}
                          </div>
                        )}
                        <table className="data-table" style={{ fontSize: 12 }}>
                          <thead><tr><th>PC</th><th>버전 · 날짜</th><th>INF</th><th>상태</th><th style={{ textAlign: 'right' }}>롤백</th></tr></thead>
                          <tbody>
                            {devs.map((d) => (
                              <tr key={`${d.machine_id}|${d.device_id}`}>
                                <td><strong>{d.hostname}</strong><div className="cell-sub">{d.ring}</div></td>
                                <td className="mono">{d.ver}<div className="cell-sub">{d.date} · {d.provider}</div></td>
                                <td className="mono">{d.inf}</td>
                                <td>
                                  {d.problem ? <span className="badge badge-danger">{d.problem_label}</span> : <span className="cell-sub">정상</span>}
                                  {d.pin && <div className="cell-sub"><Lock size={10} /> {d.pin.ver} 고정{d.pin.ver && d.pin.ver !== d.ver ? ' · 다름' : ''}</div>}
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  {!d.drv ? <span className="cell-sub">에이전트 1.7 필요</span>
                                    : d.rollback ? (
                                      <button className="btn btn-ghost" disabled={busy || !isAdmin} title={isAdmin ? '' : '관리자 전용'} onClick={() => rollback(d)}>
                                        <Undo2 size={12} /> {d.rollback.to_ver}
                                      </button>
                                    ) : <span className="cell-sub">이전 버전 없음</span>}
                                </td>
                              </tr>
                            ))}
                            {devs.length === 0 && <tr><td colSpan={5} className="empty-cell">불러오는 중…</td></tr>}
                          </tbody>
                        </table>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={6} className="empty-cell"><Cpu size={22} /><div>보고된 드라이버가 없습니다. 에이전트 1.7 이상 PC가 하루 한 번(또는 [다시 수집] 시) 보고합니다.</div></td></tr>
            )}
          </tbody>
        </table>
      </div>
      <p className="page-desc" style={{ marginTop: 10 }}>
        롤백은 그 PC의 드라이버 저장소에 같은 드라이버의 이전 버전이 남아 있을 때만 할 수 있습니다. 없으면 [드라이버 배포]로 이전 버전 INF 를 설치하세요.
      </p>
    </section>
  );
};
