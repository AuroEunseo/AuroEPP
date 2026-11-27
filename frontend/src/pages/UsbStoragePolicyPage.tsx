import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Clock, HardDrive, Lock, RefreshCw, Search, ShieldCheck, ShieldOff } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { Agent } from '../types';
import { STORAGE_MODES, StorageMode, fmtTs, modeClass, modeLabel } from '../utils/deviceSecurity';

interface Summary {
  modes: Record<StorageMode, number>;
  pending: number;
  temporary: number;
  day: { connected: number; blocked: number; file_writes: number; file_deletes: number };
  week: { connected: number; blocked: number; file_writes: number; file_deletes: number };
}

const TEMP_OPTIONS = [
  { minutes: 60, label: '1시간' },
  { minutes: 240, label: '4시간' },
  { minutes: 1440, label: '1일' },
  { minutes: 10080, label: '7일' },
];

type Filter = 'all' | StorageMode | 'pending';

const modeIcon = (m: StorageMode, size = 13) =>
  m === 'block' ? <ShieldOff size={size} /> : m === 'readonly' ? <Lock size={size} /> : <ShieldCheck size={size} />;

/** 장치 보안 › 저장장치 정책: PC별 허용 · 읽기 전용 · 차단 · 임시 허용 */
export const UsbStoragePolicyPage: React.FC = () => {
  const { state, fetchState, showToast, navigate, lastRefreshed, role } = useConsole();
  const isAdmin = role === 'admin';
  // 운영자는 '차단'(통제 강화)만 할 수 있고, 허용·읽기 전용·임시 허용은 관리자 전용
  const canSet = (m: StorageMode) => isAdmin || m === 'block';
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState('');
  const [ring, setRing] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [summary, setSummary] = useState<Summary | null>(null);

  const loadSummary = useCallback(async () => {
    try {
      setSummary(await apiFetch<Summary>('/device-security/summary'));
    } catch {
      /* 요약은 보조 정보 */
    }
  }, []);
  useEffect(() => {
    loadSummary();
  }, [loadSummary, lastRefreshed]);

  const modeOf = (a: Agent): StorageMode => (a.usb_mode as StorageMode) || (a.usb_storage_blocked ? 'block' : 'allow');
  const isPending = (a: Agent) => a.usb_mode_applied !== modeOf(a);

  const agents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...state.agents]
      .filter((a) => !ring || a.ring === ring)
      .filter((a) => filter === 'all' || (filter === 'pending' ? isPending(a) : modeOf(a) === filter))
      .filter((a) => !q || `${a.hostname} ${a.ip} ${a.board_serial || ''} ${a.machine_id}`.toLowerCase().includes(q))
      .sort((a, b) => a.hostname.localeCompare(b.hostname));
  }, [state.agents, query, ring, filter]);

  const apply = async (mode: StorageMode, ids: string[], minutes?: number) => {
    if (!ids.length) return alert('적용할 PC를 선택하세요.');
    const picked = state.agents.filter((a) => ids.includes(a.machine_id));
    const offline = picked.filter((a) => !a.online).length;
    const names = picked.slice(0, 10).map((a) => a.hostname).join(', ') + (picked.length > 10 ? ` 외 ${picked.length - 10}대` : '');
    const target = ids.length === 1
      ? picked[0]?.hostname
      : `선택한 ${ids.length}대 PC (켜짐 ${ids.length - offline}대 · 꺼짐 ${offline}대)\n대상: ${names}`;
    const what = minutes
      ? `${TEMP_OPTIONS.find((o) => o.minutes === minutes)?.label} 동안 임시 허용합니다. 기간이 끝나면 원래 정책으로 자동 복귀합니다.`
      : mode === 'block'
        ? '저장장치를 차단합니다. 연결 중인 USB·SD 디스크는 즉시 비활성화되며, 복사 중인 파일 작업은 중단될 수 있습니다.'
        : mode === 'readonly'
          ? '저장장치를 읽기 전용으로 바꿉니다. 파일 열기는 되지만 복사·저장·삭제는 막힙니다.'
          : '저장장치 제한을 해제하고 원래 설정으로 되돌립니다.';
    if (!confirm(`${target}: ${what}\n계속할까요?`)) return;
    setBusy(true);
    const results = await Promise.allSettled(
      ids.map((id) => apiFetch(`/agents/${encodeURIComponent(id)}/usb-storage`, { mode, minutes: minutes || undefined }, 'PUT'))
    );
    setBusy(false);
    const failed = results.filter((r) => r.status === 'rejected') as PromiseRejectedResult[];
    await fetchState();
    loadSummary();
    // 결과는 '요청 실패 / 켜진 PC(적용 확인 대기) / 꺼진 PC(다음 연결 시)' 로 나눠 보여 준다
    const okIds = ids.filter((_, i) => results[i].status === 'fulfilled');
    const offOk = state.agents.filter((a) => okIds.includes(a.machine_id) && !a.online).length;
    const summary = `요청 성공 ${okIds.length}대 (켜진 PC ${okIds.length - offOk}대는 적용 확인 중 · 꺼진 PC ${offOk}대는 다음 연결 시 적용)`;
    if (failed.length) alert(`${summary}\n요청 실패 ${failed.length}대: ${errorMessage(failed[0].reason)}`);
    else showToast(`✓ '${minutes ? '임시 허용' : modeLabel(mode)}' ${summary}`);
    setSelected(new Set());
  };

  const toggleOne = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  const allChecked = agents.length > 0 && agents.every((a) => selected.has(a.machine_id));
  const rings = Object.keys(state.policies);
  const ids = [...selected];

  const stat = (label: string, value: React.ReactNode, sub: string, color: string, onClick?: () => void) => (
    <div className="glass-card kpi-card" onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value mono" style={{ color }}>{value}</span>
      <span className="kpi-sub">{sub}</span>
    </div>
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">저장장치 정책</h2>
          <p className="page-desc">
            USB 디스크·외장 SSD·SD 카드·휴대폰(MTP)·CD/DVD 같은 이동식 저장장치를 PC별로 허용 · 읽기 전용 · 차단합니다.
            키보드·마우스 등 일반 USB 기기는 영향을 받지 않습니다.
          </p>
        </div>
        <button onClick={() => { fetchState(); loadSummary(); }} className="btn btn-ghost">
          <RefreshCw size={13} /> 새로고침
        </button>
      </div>

      <div className="kpi-grid">
        {stat('차단', `${summary?.modes.block ?? '–'}대`, '연결 즉시 비활성화', '#f43f5e', () => setFilter('block'))}
        {stat('읽기 전용', `${summary?.modes.readonly ?? '–'}대`, '복사·저장 불가', '#d97706', () => setFilter('readonly'))}
        {stat('허용', `${summary?.modes.allow ?? '–'}대`, summary?.temporary ? `임시 허용 ${summary.temporary}대 포함` : '제한 없음', '#10b981', () => setFilter('allow'))}
        {stat('최근 24시간', <>{summary?.day.blocked ?? '–'}<span className="kpi-unit"> 차단 · </span>{summary?.day.file_writes ?? '–'}<span className="kpi-unit"> 반출</span></>,
          '차단된 연결 · 파일 쓰기 기록 →', 'var(--accent-text)', () => navigate('device-file-logs'))}
      </div>

      <section className="glass-card panel">
        <div className="toolbar">
          <div className="search-box">
            <Search size={14} />
            <input className="input-dark" placeholder="PC 이름 · IP · 메인보드 S/N" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <select className="select-dark" value={ring} onChange={(e) => setRing(e.target.value)}>
            <option value="">전체 배포 그룹</option>
            {rings.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <div className="chip-group">
            {([['all', '전체'], ['block', '차단'], ['readonly', '읽기 전용'], ['allow', '허용'], ['pending', '적용 대기']] as [Filter, string][]).map(([k, l]) => (
              <button key={k} className={`chip ${filter === k ? 'on' : ''}`} onClick={() => setFilter(k)}>{l}</button>
            ))}
          </div>
        </div>

        {selected.size > 0 && (
          <div className="bulk-bar">
            <span><b>{selected.size}대</b> 선택됨</span>
            {STORAGE_MODES.map((m) => (
              <button key={m.key} disabled={busy || !canSet(m.key)} title={canSet(m.key) ? '' : '관리자 전용'}
                className={`btn ${m.key === 'block' ? 'btn-rose' : m.key === 'readonly' ? 'btn-amber' : 'btn-emerald'}`}
                onClick={() => apply(m.key, ids)}>
                {modeIcon(m.key)} {m.label}
              </button>
            ))}
            <select className="select-dark" disabled={busy || !isAdmin} title={isAdmin ? '' : '관리자 전용'} value="" onChange={(e) => e.target.value && apply('allow', ids, Number(e.target.value))}>
              <option value="">임시 허용…</option>
              {TEMP_OPTIONS.map((o) => <option key={o.minutes} value={o.minutes}>{o.label}</option>)}
            </select>
            <button className="btn btn-ghost" onClick={() => setSelected(new Set())}>선택 해제</button>
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 32 }}>
                  <input type="checkbox" checked={allChecked}
                    onChange={(e) => setSelected(e.target.checked ? new Set(agents.map((a) => a.machine_id)) : new Set())} />
                </th>
                <th>PC</th>
                <th>배포 그룹</th>
                <th>저장장치 정책</th>
                <th>적용 상태</th>
                <th style={{ textAlign: 'right' }}>변경</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => {
                const mode = modeOf(a);
                const pending = isPending(a);
                return (
                  <tr key={a.machine_id}>
                    <td><input type="checkbox" checked={selected.has(a.machine_id)} onChange={() => toggleOne(a.machine_id)} /></td>
                    <td>
                      <span className={`dot ${a.online ? 'dot-online' : 'dot-offline'}`} />
                      <strong>{a.hostname}</strong>
                      <div className="cell-sub">{a.ip} · MB S/N {a.board_serial || '수집 전'}</div>
                    </td>
                    <td className="mono">{a.ring}</td>
                    <td>
                      <span className={`badge ${modeClass(mode)}`} style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                        {modeIcon(mode, 11)} {modeLabel(mode)}
                      </span>
                      {a.usb_temp_until && (
                        <div className="cell-sub" style={{ color: '#d97706' }}>
                          <Clock size={10} /> 임시 허용 ~ {fmtTs(a.usb_temp_until)}
                        </div>
                      )}
                    </td>
                    <td>
                      {a.usb_apply_msg ? (
                        <span className="cell-sub" style={{ color: '#ef4444' }} title={a.usb_apply_msg}>
                          ✕ 적용 실패 (10분 뒤 자동 재시도): {a.usb_apply_msg.slice(0, 60)}
                        </span>
                      ) : pending ? (
                        <span className="cell-sub" style={{ color: 'var(--text-secondary)' }}>
                          {a.online ? '적용 확인 중…' : '다음 연결 시 적용'}
                        </span>
                      ) : (
                        <span className="cell-sub" style={{ color: '#10b981' }}>✓ PC 적용 확인</span>
                      )}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="seg">
                        {STORAGE_MODES.map((m) => (
                          <button key={m.key} disabled={busy || (mode === m.key && !a.usb_temp_until) || !canSet(m.key)}
                            title={canSet(m.key) ? m.desc : `${m.desc} (관리자 전용)`}
                            className={`seg-btn ${mode === m.key ? `on ${m.key}` : ''}`}
                            onClick={() => apply(m.key, [a.machine_id])}>
                            {m.label}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {agents.length === 0 && (
                <tr><td colSpan={6} className="empty-cell"><HardDrive size={22} /><div>조건에 맞는 PC가 없습니다.</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
        <p className="page-desc" style={{ marginTop: 12 }}>
          꺼져 있는 PC는 다음 연결 때 적용됩니다. 정책과 관계없이 이동식 저장장치의 연결·분리와 파일 쓰기·삭제는 모두
          <a className="link" onClick={() => navigate('device-file-logs')}> 파일 반출 기록</a>에 남습니다.
        </p>
      </section>
    </>
  );
};
