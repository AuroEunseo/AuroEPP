import React, { useMemo, useState } from 'react';
import { RefreshCw, Search, ShieldX, Trash2, Undo2 } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { Agent } from '../types';
import { useConsole } from '../context/ConsoleContext';
import { useUnregisteredDelete } from '../hooks/useUnregisteredDelete';

/** 승인 거부된 PC 목록.
 *  - 거부 해제: 승인 대기 목록으로 이동 (에이전트 응답이 확인되면 승인 가능)
 *  - 영구 삭제(관리자): 폐기·재설치한 PC 등 더 이상 필요 없는 기록을 목록에서 지운다 */
export const RejectedPcsPage: React.FC = () => {
  const { state, fetchState: onRefresh, showToast: onToast, role } = useConsole();
  const isAdmin = role === 'admin';
  const deleteUnregistered = useUnregisteredDelete();
  const rejected = state.rejected_agents || [];
  const [q, setQ] = useState('');
  const [sel, setSel] = useState<Set<string>>(new Set());

  const list = useMemo(() => {
    const k = q.trim().toLowerCase();
    return rejected.filter((a) => !k || `${a.hostname} ${a.ip} ${a.machine_id} ${a.os_name}`.toLowerCase().includes(k));
  }, [rejected, q]);
  const allChecked = list.length > 0 && list.every((a) => sel.has(a.machine_id));
  const toggle = (id: string) => setSel((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  const unreject = async (a: Agent) => {
    if (!confirm(`[${a.hostname}] PC를 거부 목록에서 제거하고 승인 대기로 되돌릴까요?`)) return;
    try {
      await apiFetch(`/agents/${encodeURIComponent(a.machine_id)}/unreject`, {});
      onToast(`✓ ${a.hostname}: 승인 대기로 이동했습니다. 에이전트 응답이 확인되면 승인할 수 있습니다.`);
      onRefresh();
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const remove = async (targets: Agent[]) => {
    if (await deleteUnregistered(targets)) setSel(new Set());
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">거부 PC ({rejected.length}대)</h2>
          <p className="page-desc">
            등록이 거부된 PC 목록입니다. 거부된 PC의 에이전트는 30초마다 등록을 재시도하며, '거부 해제'하면 승인 대기로
            돌아갑니다. 폐기·재설치 등으로 필요 없는 기록은 영구 삭제할 수 있습니다 (응답 중인 PC는 삭제 후 다시 승인 대기에 나타남).
          </p>
        </div>
        <button onClick={onRefresh} className="btn btn-ghost">
          <RefreshCw size={13} /> 새로고침
        </button>
      </div>
      <section className="glass-card panel">
        {rejected.length === 0 ? (
          <div style={{ padding: 48, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
            <ShieldX size={28} style={{ marginBottom: 8 }} />
            <div>거부된 PC가 없습니다.</div>
          </div>
        ) : (
          <>
            <div className="toolbar">
              <div className="search-box">
                <Search size={14} />
                <input className="input-dark" placeholder="PC 이름 · IP · Machine ID" value={q} onChange={(e) => setQ(e.target.value)} />
              </div>
              {isAdmin ? (
                <>
                  <button className="btn btn-ghost" onClick={() => setSel(new Set(list.filter((a) => !a.alive).map((a) => a.machine_id)))}>
                    응답 없는 PC 선택 ({list.filter((a) => !a.alive).length})
                  </button>
                  {sel.size > 0 && <button className="btn btn-ghost" onClick={() => setSel(new Set())}>선택 해제</button>}
                  <button className="btn btn-rose" disabled={!sel.size} onClick={() => remove(list.filter((a) => sel.has(a.machine_id)))}>
                    <Trash2 size={14} /> 선택 {sel.size}대 영구 삭제
                  </button>
                </>
              ) : (
                <span className="admin-only-note">영구 삭제는 관리자 계정만 할 수 있습니다.</span>
              )}
              <span className="page-desc" style={{ marginLeft: 'auto' }}>{list.length}대</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    {isAdmin && (
                      <th style={{ width: 32 }}>
                        <input type="checkbox" checked={allChecked}
                          onChange={(e) => setSel(e.target.checked ? new Set(list.map((a) => a.machine_id)) : new Set())} />
                      </th>
                    )}
                    <th>PC 이름</th>
                    <th>IP</th>
                    <th>OS</th>
                    <th>에이전트 응답</th>
                    <th style={{ textAlign: 'right' }}>관리</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((a) => (
                    <tr key={a.machine_id}>
                      {isAdmin && (
                        <td><input type="checkbox" checked={sel.has(a.machine_id)} onChange={() => toggle(a.machine_id)} /></td>
                      )}
                      <td>
                        <strong>{a.hostname}</strong>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{a.machine_id}</div>
                      </td>
                      <td className="mono">{a.ip}</td>
                      <td>{a.os_name}</td>
                      <td>
                        <span className={`badge ${a.alive ? 'badge-ok' : 'badge-warn'}`}>
                          {a.alive ? '재등록 시도 중' : '응답 없음'}
                        </span>
                      </td>
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button className="btn btn-ghost" onClick={() => unreject(a)}>
                          <Undo2 size={13} /> 거부 해제 (승인 대기로)
                        </button>
                        {isAdmin && (
                          <button className="btn btn-rose" style={{ marginLeft: 6 }} onClick={() => remove([a])}>
                            <Trash2 size={13} /> 영구 삭제
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {list.length === 0 && (
                    <tr><td colSpan={isAdmin ? 6 : 5} className="empty-cell">검색 조건에 맞는 PC가 없습니다.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </>
  );
};
