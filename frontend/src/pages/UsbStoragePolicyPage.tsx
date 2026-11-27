import React, { useMemo, useState } from 'react';
import { RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react';
import { apiFetch } from '../api';
import { useConsole } from '../context/ConsoleContext';

export const UsbStoragePolicyPage: React.FC = () => {
  const { state, fetchState, showToast } = useConsole();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const agents = useMemo(() => [...state.agents].sort((a, b) => a.hostname.localeCompare(b.hostname)), [state.agents]);

  const apply = async (blocked: boolean, ids = [...selected]) => {
    if (!ids.length) return alert('적용할 PC를 선택하세요.');
    const prompt = blocked
      ? `선택한 ${ids.length}대 PC의 USB 대용량 저장장치를 차단합니다. 연결 중인 드라이브는 즉시 비활성화되며, 열려 있는 파일 작업은 중단될 수 있습니다. 계속할까요?`
      : `선택한 ${ids.length}대 PC에서 USB 대용량 저장장치 차단을 해제할까요?`;
    if (!confirm(prompt)) return;
    setBusy(true);
    const results = await Promise.allSettled(ids.map((id) =>
      apiFetch(`/agents/${encodeURIComponent(id)}/usb-storage`, { blocked }, 'PUT')
    ));
    setBusy(false);
    const failed = results.filter((r) => r.status === 'rejected').length;
    await fetchState();
    if (failed) alert(`${ids.length - failed}대에 요청했고 ${failed}대는 서버 요청에 실패했습니다.`);
    else showToast(`${ids.length}대 PC에 USB ${blocked ? '차단' : '허용'} 정책을 전달했습니다. 온라인 PC에는 즉시 적용을 요청했습니다.`);
  };

  const toggleOne = (id: string) => setSelected((prev) => {
    const next = new Set(prev);
    next.has(id) ? next.delete(id) : next.add(id);
    return next;
  });

  return <>
    <div className="page-header">
      <div>
        <h2 className="page-title">USB 차단 정책</h2>
        <p className="page-desc">PC를 선택해 USB 대용량 저장장치를 차단하거나 다시 허용합니다. 키보드·마우스 등 일반 USB 주변기기는 대상이 아닙니다.</p>
      </div>
      <button onClick={fetchState} className="btn btn-ghost"><RefreshCw size={13} /> 새로고침</button>
    </div>

    <section className="glass-card panel">
      <div style={{ display: 'flex', gap: 8, marginBottom: 14, flexWrap: 'wrap' }}>
        <button className="btn btn-rose" disabled={busy || selected.size === 0} onClick={() => apply(true)}>
          <ShieldOff size={14} /> 선택 PC USB 차단 ({selected.size})
        </button>
        <button className="btn btn-emerald" disabled={busy || selected.size === 0} onClick={() => apply(false)}>
          <ShieldCheck size={14} /> 선택 PC USB 허용 ({selected.size})
        </button>
        <button className="btn btn-ghost" disabled={busy} onClick={() => setSelected(new Set(agents.map((a) => a.machine_id)))}>전체 선택</button>
        <button className="btn btn-ghost" disabled={busy} onClick={() => setSelected(new Set())}>선택 해제</button>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th></th><th>PC 이름</th><th>상태</th><th>USB 정책</th><th>마지막 연결</th><th></th></tr></thead>
          <tbody>{agents.map((agent) => <tr key={agent.machine_id}>
            <td><input aria-label={`${agent.hostname} 선택`} type="checkbox" checked={selected.has(agent.machine_id)} onChange={() => toggleOne(agent.machine_id)} /></td>
            <td><strong>{agent.hostname}</strong><div className="mono" style={{ color: 'var(--text-muted)', fontSize: 11 }}>{agent.machine_id}</div></td>
            <td><span className={`badge ${agent.online ? 'badge-ok' : 'badge-warn'}`}>{agent.online ? '온라인' : '오프라인'}</span></td>
            <td>
              {agent.usb_storage_applied === null || agent.usb_storage_applied === undefined ?
                <span className="badge badge-warn">결과 미확인</span> :
                <span className={`badge ${agent.usb_storage_applied ? 'badge-danger' : 'badge-ok'}`}>{agent.usb_storage_applied ? '차단 적용됨' : '허용 적용됨'}</span>}
              {agent.usb_storage_applied !== agent.usb_storage_blocked && <div style={{ color: 'var(--text-muted)', fontSize: 11, marginTop: 4 }}>{agent.online ? '적용 대기 중' : '다음 연결 시 적용'}</div>}
            </td>
            <td>{agent.last_seen ? new Date(agent.last_seen * 1000).toLocaleString('ko-KR') : '-'}</td>
            <td><button className={`btn ${agent.usb_storage_blocked ? 'btn-emerald' : 'btn-rose'}`} disabled={busy} onClick={() => apply(!agent.usb_storage_blocked, [agent.machine_id])}>{agent.usb_storage_blocked ? '허용' : '차단'}</button></td>
          </tr>)}
          {agents.length === 0 && <tr><td colSpan={6} style={{ textAlign: 'center', padding: 30 }}>관리 중인 PC가 없습니다.</td></tr>}</tbody>
        </table>
      </div>
      <p className="page-desc" style={{ marginTop: 12 }}>오프라인 PC에는 다음 에이전트 연결 때 적용됩니다. 차단 중 장치 비활성화가 거부되거나 파일 사용 중이면 해당 PC의 로그에 실패 사유가 기록됩니다.</p>
    </section>
  </>;
};
