import React, { useCallback, useEffect, useState } from 'react';
import { Clock, Save } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { useConsole } from '../../context/ConsoleContext';
import { MaintWindowCfg } from '../../types';

const DAYS = ['월', '화', '수', '목', '금', '토', '일'];

/** 배포 그룹별 업데이트 설치 유지보수 시간대 (v3.0 P1) */
export const MaintWindowsPanel: React.FC = () => {
  const { role, showToast } = useConsole();
  const isAdmin = role === 'admin';
  const [wins, setWins] = useState<Record<string, MaintWindowCfg>>({});
  const [dirty, setDirty] = useState<Record<string, boolean>>({});
  const [err, setErr] = useState('');

  const load = useCallback(async () => {
    try {
      const r = await apiFetch<{ windows: Record<string, MaintWindowCfg> }>('/wu/windows');
      setWins(r.windows);
      setDirty({});
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const edit = (ring: string, patch: Partial<MaintWindowCfg>) => {
    setWins((w) => ({ ...w, [ring]: { ...w[ring], ...patch } }));
    setDirty((d) => ({ ...d, [ring]: true }));
  };

  const save = async (ring: string) => {
    try {
      await apiFetch(`/wu/windows/${encodeURIComponent(ring)}`, wins[ring], 'PUT');
      setDirty((d) => ({ ...d, [ring]: false }));
      showToast(`[${ring}] 유지보수 시간대를 저장했습니다. 해당 그룹 PC에 곧 적용됩니다.`);
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const rings = Object.keys(wins);

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">
            <Clock size={15} style={{ verticalAlign: '-2px' }} /> 업데이트 설치 유지보수 시간대 (그룹별)
          </h3>
          <p className="page-desc">
            설치 작업은 그룹의 시간대 안에서만 시작합니다 (검색·차단은 언제든). 자정을 넘기는 시간대는 시작한 요일 기준입니다.
            자동 재부팅을 켜지 않으면 PC를 강제로 다시 시작하지 않습니다.
          </p>
        </div>
      </div>
      {err && <div style={{ fontSize: 12, color: '#f43f5e', marginBottom: 8 }}>{err}</div>}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 90 }}>그룹</th>
              <th style={{ width: 110 }}>사용</th>
              <th>요일</th>
              <th style={{ width: 270 }}>시간</th>
              <th style={{ width: 300 }}>재부팅</th>
              <th style={{ width: 80, textAlign: 'right' }}>저장</th>
            </tr>
          </thead>
          <tbody>
            {rings.map((ring) => {
              const w = wins[ring];
              const off = !isAdmin;
              return (
                <tr key={ring} style={{ cursor: 'default' }}>
                  <td className="mono" style={{ fontWeight: 700 }}>{ring}</td>
                  <td>
                    <label style={{ display: 'inline-flex', gap: 6, alignItems: 'center', fontSize: 12, whiteSpace: 'nowrap' }}>
                      <input type="checkbox" checked={w.enabled} disabled={off}
                             onChange={(e) => edit(ring, { enabled: e.target.checked })} />
                      {w.enabled ? '사용' : '항상 설치'}
                    </label>
                  </td>
                  <td>
                    <div className="chip-group" style={{ flexWrap: 'nowrap', opacity: w.enabled ? 1 : 0.5 }}>
                      {DAYS.map((d, i) => (
                        <button
                          key={d}
                          className={`chip ${w.days.includes(i) ? 'on' : ''}`}
                          disabled={off || !w.enabled}
                          style={{ padding: '2px 8px' }}
                          onClick={() =>
                            edit(ring, {
                              days: w.days.includes(i) ? w.days.filter((x) => x !== i) : [...w.days, i].sort(),
                            })
                          }
                        >
                          {d}
                        </button>
                      ))}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4, opacity: w.enabled ? 1 : 0.5 }}>
                      <input type="time" className="input-dark mono" value={w.start} disabled={off || !w.enabled}
                             onChange={(e) => edit(ring, { start: e.target.value })} style={{ width: 118 }} />
                      ~
                      <input type="time" className="input-dark mono" value={w.end} disabled={off || !w.enabled}
                             onChange={(e) => edit(ring, { end: e.target.value })} style={{ width: 118 }} />
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, whiteSpace: 'nowrap', opacity: w.enabled ? 1 : 0.5 }}>
                      <label style={{ display: 'inline-flex', gap: 5, alignItems: 'center' }}>
                        <input type="checkbox" checked={w.auto_reboot} disabled={off || !w.enabled}
                               onChange={(e) => edit(ring, { auto_reboot: e.target.checked })} />
                        시간대 안 자동 재부팅
                      </label>
                      {w.auto_reboot && (
                        <span title="로그인한 사용자가 있으면 이만큼 기다린 뒤 재부팅합니다 (없으면 1분)">
                          유예
                          <input type="number" min={0} max={1440} className="input-dark mono" value={w.grace_min}
                                 disabled={off || !w.enabled}
                                 onChange={(e) => edit(ring, { grace_min: Math.max(0, Number(e.target.value) || 0) })}
                                 style={{ width: 56, margin: '0 3px' }} />
                          분
                        </span>
                      )}
                    </div>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    {isAdmin ? (
                      <button className="btn btn-primary" style={{ padding: '4px 10px', fontSize: 11.5 }}
                              disabled={!dirty[ring]} onClick={() => save(ring)}>
                        <Save size={12} /> 저장
                      </button>
                    ) : (
                      <span className="admin-only-note">관리자 전용</span>
                    )}
                  </td>
                </tr>
              );
            })}
            {rings.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)' }}>
                  배포 그룹이 없습니다.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
