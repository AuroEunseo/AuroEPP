import React, { useMemo, useState } from 'react';
import { CheckCircle2, RefreshCw, Search, ShieldCheck, Trash2, XCircle } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { useAgentDecision } from '../hooks/useAgentDecision';
import { useUnregisteredDelete } from '../hooks/useUnregisteredDelete';

const PAGE = 24;

/** 2-2. 승인 대기 PC (에이전트 통신 확인 후 배포 그룹을 지정해 승인)
 *  - 많이 쌓여도 검색 · 선택 · 일괄 거부로 정리할 수 있다 (등록 폭주 대응)
 *  - 승인은 관리자 전용, 거부는 운영자도 가능 */
export const PendingPcsPage: React.FC = () => {
  const { state, fetchState, navigate, role, showToast } = useConsole();
  const isAdmin = role === 'admin';
  const handleDecision = useAgentDecision();
  const deleteUnregistered = useUnregisteredDelete();
  const agents = state.agents;
  const pending = state.pending_agents || [];
  const pendingAliveSec = state.limits?.pending_alive_sec ?? 45;
  const [q, setQ] = useState('');
  const [onlyAlive, setOnlyAlive] = useState(false);
  const [onlyDead, setOnlyDead] = useState(false);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [shown, setShown] = useState(PAGE);

  const list = useMemo(() => {
    const k = q.trim().toLowerCase();
    return pending.filter((p) => (!onlyAlive || p.alive) && (!onlyDead || !p.alive) &&
      (!k || `${p.hostname} ${p.ip} ${p.machine_id} ${p.os_name}`.toLowerCase().includes(k)));
  }, [pending, q, onlyAlive, onlyDead]);
  const bulkDelete = async () => {
    const targets = list.filter((p) => sel.has(p.machine_id));
    if (await deleteUnregistered(targets)) setSel(new Set());
  };

  const toggle = (id: string) => setSel((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const bulkReject = async () => {
    const ids = [...sel].filter((id) => list.some((p) => p.machine_id === id));
    if (!ids.length) return;
    if (!window.confirm(`선택한 승인 대기 PC ${ids.length}대를 거부합니다. (거부 PC 메뉴에서 되돌릴 수 있음)\n계속할까요?`)) return;
    try {
      const r = await apiFetch<{ rejected: number }>('/agents/bulk-reject', { machine_ids: ids });
      showToast(`승인 대기 PC ${r.rejected}대를 거부했습니다.`);
      setSel(new Set());
    } catch (e) {
      alert(errorMessage(e));
    }
    fetchState();
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">승인 대기 PC ({pending.length}대)</h2>
          <p className="page-desc">
            에이전트가 설치되어 등록을 요청한 신규 PC 목록입니다. 승인 시 해당 PC 에이전트와의 통신을 먼저 확인하며, 응답이
            확인된 PC만 등록됩니다. 화면의 토큰 지문은 PC의 에이전트 앱 [서버 연결 관리]에 표시되는 값과 같아야 합니다.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button onClick={() => navigate('pcs-managed')} className="btn btn-ghost">
            관리중 PC ({agents.length}대) 보기 →
          </button>
          <button onClick={fetchState} className="btn btn-ghost">
            <RefreshCw size={13} style={{ color: 'var(--accent-text)' }} /> 새로고침
          </button>
        </div>
      </div>

      {pending.length > 0 ? (
        <section className="glass-card panel">
          <div className="toolbar">
            <div className="search-box">
              <Search size={14} />
              <input className="input-dark" placeholder="PC 이름 · IP · Machine ID" value={q}
                onChange={(e) => { setQ(e.target.value); setShown(PAGE); }} />
            </div>
            <label className="chip" style={{ cursor: 'pointer' }}>
              <input type="checkbox" checked={onlyAlive} onChange={(e) => { setOnlyAlive(e.target.checked); if (e.target.checked) setOnlyDead(false); }} /> 응답 확인된 PC만
            </label>
            <label className="chip" style={{ cursor: 'pointer' }}>
              <input type="checkbox" checked={onlyDead} onChange={(e) => { setOnlyDead(e.target.checked); if (e.target.checked) setOnlyAlive(false); }} /> 응답 없는 PC만
            </label>
            <button className="btn btn-ghost" onClick={() => setSel(new Set(list.map((p) => p.machine_id)))}>
              검색 결과 전체 선택 ({list.length})
            </button>
            {sel.size > 0 && <button className="btn btn-ghost" onClick={() => setSel(new Set())}>선택 해제</button>}
            <button className="btn btn-rose" disabled={!sel.size} onClick={bulkReject}>
              <XCircle size={14} /> 선택 {sel.size}대 일괄 거부
            </button>
            {isAdmin && (
              <button className="btn btn-rose" disabled={!sel.size} onClick={bulkDelete} title="목록에서 영구 삭제 (응답 중인 PC는 다시 등록될 수 있음)">
                <Trash2 size={14} /> 선택 {sel.size}대 영구 삭제
              </button>
            )}
            {!isAdmin && <span className="admin-only-note">승인·영구 삭제는 관리자 계정만 할 수 있습니다.</span>}
          </div>
          <div className="pending-grid">
            {list.slice(0, shown).map((p) => (
              <div key={p.machine_id} className={`pending-card ${sel.has(p.machine_id) ? 'selected' : ''}`}>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                      <input type="checkbox" checked={sel.has(p.machine_id)} onChange={() => toggle(p.machine_id)} />
                      <strong style={{ fontSize: 15 }}>{p.hostname}</strong>
                    </label>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{p.ip}</span>
                      {isAdmin && (
                        <button onClick={() => deleteUnregistered([p])} className="icon-btn" title="목록에서 영구 삭제" aria-label="영구 삭제">
                          <Trash2 size={13} />
                        </button>
                      )}
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 6 }}>
                    {p.os_name} ({p.os_build})
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                    Machine ID: {p.machine_id}
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--accent-text)', marginTop: 4 }}>
                    토큰 지문: {p.token_preview}
                  </div>
                  <div style={{ marginTop: 6 }}>
                    <span className={`badge ${p.alive ? 'badge-ok' : 'badge-warn'}`}>
                      {p.alive
                        ? `에이전트 응답 확인됨 (${Math.max(0, Math.round(state.now - p.last_seen))}초 전)`
                        : `에이전트 응답 대기 중 (최근 ${pendingAliveSec}초 내 통신 없음)`}
                    </span>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                  {isAdmin && (
                    <>
                      <select id={`pending-ring-${p.machine_id}`} defaultValue="ring1" className="select-dark mono">
                        {Object.keys(state.policies).map((r) => (
                          <option key={r} value={r}>{r}</option>
                        ))}
                      </select>
                      <button
                        onClick={() => {
                          const s = document.getElementById(`pending-ring-${p.machine_id}`) as HTMLSelectElement;
                          handleDecision(p.machine_id, true, s.value);
                        }}
                        className="btn btn-approve"
                      >
                        <CheckCircle2 size={14} /> 승인 등록
                      </button>
                    </>
                  )}
                  <button onClick={() => handleDecision(p.machine_id, false)} className="btn btn-rose">
                    <XCircle size={14} /> 거부
                  </button>
                </div>
              </div>
            ))}
          </div>
          {list.length > shown && (
            <div style={{ textAlign: 'center', marginTop: 12 }}>
              <button className="btn btn-ghost" onClick={() => setShown((n) => n + PAGE)}>
                더 보기 ({shown} / {list.length})
              </button>
            </div>
          )}
          {list.length === 0 && <div className="empty-cell">검색 조건에 맞는 PC가 없습니다.</div>}
        </section>
      ) : (
        <section className="glass-card panel" style={{ padding: 56, textAlign: 'center' }}>
          <ShieldCheck size={32} style={{ color: 'var(--text-muted)', marginBottom: 10 }} />
          <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>
            현재 승인 대기 중인 PC가 없습니다.
          </div>
          <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
            대상 PC에서 AURORA Endpoint Agent 서비스를 시작하고 관제 서버 주소를 저장하면 이곳에 자동으로 표시됩니다.
          </div>
        </section>
      )}
    </>
  );
};
