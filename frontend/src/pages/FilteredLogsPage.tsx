import React, { useEffect, useMemo, useState } from 'react';
import { Download, RefreshCw, Search, Terminal } from 'lucide-react';
import { apiFetch } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { CATEGORY_LABEL, EndpointRow, describeEndpoint, downloadCsv, eventLabel, fmtTs } from '../utils/deviceSecurity';

type UpdateRow = { machine_id: string; hostname: string; kb: string; title: string; category: string; state: string; ts: number };
const UPDATE_STATE: Record<string, string> = { available: '설치 대기 발견', installed: '설치됨', uninstalled: '제거됨', failed: '실패' };
const CAT_TONE: Record<string, string> = { file_transfer: 'badge-warn', removable_storage: 'badge-danger', network: '', updates: 'badge-ok', console: '' };

/** 로그 관리 › 필터 로그: 종류·기간·키워드로 여러 기록을 한 표에서 검색 */
export const FilteredLogsPage: React.FC = () => {
  const { role, state, lastRefreshed } = useConsole();
  const [endpoints, setEndpoints] = useState<EndpointRow[]>([]);
  const [updates, setUpdates] = useState<UpdateRow[]>([]);
  const [category, setCategory] = useState('all');
  const [query, setQuery] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [busy, setBusy] = useState(false);
  const load = async () => {
    setBusy(true);
    try {
      const [e, u] = await Promise.all([
        apiFetch<{ rows: EndpointRow[] }>('/endpoint-logs?limit=2000'),
        apiFetch<{ rows: UpdateRow[] }>('/update-history?limit=5000'),
      ]);
      setEndpoints(e.rows || []);
      setUpdates(u.rows || []);
    } catch (e: any) {
      alert(e?.message || '로그를 불러오지 못했습니다.');
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    load();
  }, [lastRefreshed]);

  const filtered = useMemo(() => {
    const fromTs = from ? new Date(`${from}T00:00:00`).getTime() / 1000 : 0;
    const toTs = to ? new Date(`${to}T23:59:59`).getTime() / 1000 : Number.MAX_SAFE_INTEGER;
    const q = query.trim().toLowerCase();
    const rows: { id: string; ts: number; hostname: string; category: string; action: string; text: string }[] = [];
    for (const row of endpoints) {
      if (category !== 'all' && row.category !== category) continue;
      rows.push({ id: `e-${row.id}`, ts: row.ts, hostname: row.hostname, category: row.category,
        action: eventLabel(row.category, row.event), text: describeEndpoint(row) });
    }
    if (category === 'all' || category === 'updates') {
      for (const row of updates) rows.push({ id: `u-${row.machine_id}-${row.ts}-${row.kb}`, ts: row.ts, hostname: row.hostname,
        category: 'updates', action: UPDATE_STATE[row.state] || row.state, text: [row.kb, row.title].filter(Boolean).join(' · ') });
    }
    if (category === 'all' || category === 'console') {
      for (const row of state.events) rows.push({ id: `c-${row.id}`, ts: row.ts, hostname: row.host, category: 'console', action: '', text: row.msg });
    }
    return rows
      .filter((row) => row.ts >= fromTs && row.ts <= toTs && (!q || `${row.hostname} ${row.action} ${row.text}`.toLowerCase().includes(q)))
      .sort((a, b) => b.ts - a.ts);
  }, [category, endpoints, updates, state.events, query, from, to]);

  const exportCsv = () =>
    downloadCsv(`AURORA_로그_${new Date().toISOString().slice(0, 10)}.csv`, ['시각', 'PC', '종류', '동작', '내용'],
      filtered.map((r) => [fmtTs(r.ts), r.hostname, CATEGORY_LABEL[r.category] || r.category, r.action, r.text]));

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">필터 로그</h2>
          <p className="page-desc">종류 · PC · 기간 · 키워드로 콘솔·장치·업데이트 기록을 한 번에 찾아봅니다.</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {role === 'admin' && (
            <button onClick={exportCsv} disabled={!filtered.length} className="btn btn-ghost"><Download size={13} /> CSV 내보내기</button>
          )}
          <button onClick={load} disabled={busy} className="btn btn-ghost"><RefreshCw size={13} /> 새로고침</button>
        </div>
      </div>
      <section className="glass-card panel">
        <div className="toolbar">
          <select className="select-dark" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="all">모든 로그</option>
            <option value="console">종합 콘솔 로그</option>
            <option value="file_transfer">파일 반출</option>
            <option value="removable_storage">저장장치 연결·차단</option>
            <option value="network">네트워크 연결</option>
            <option value="updates">Windows 업데이트</option>
          </select>
          <div className="search-box">
            <Search size={14} />
            <input className="input-dark" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="PC 이름, 파일명, SSID, KB, 로그 내용" />
          </div>
          <input aria-label="시작일" className="input-dark" type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
          <input aria-label="종료일" className="input-dark" type="date" value={to} onChange={(e) => setTo(e.target.value)} />
          <span className="page-desc" style={{ marginLeft: 'auto' }}>조회 결과 {filtered.length}건</span>
        </div>
        <div className="table-wrap" style={{ maxHeight: 620, overflowY: 'auto' }}>
          <table className="data-table log-table">
            <thead><tr><th>시각</th><th>PC</th><th>종류</th><th>내용</th></tr></thead>
            <tbody>
              {filtered.slice(0, 3000).map((row) => (
                <tr key={row.id}>
                  <td className="ts">{fmtTs(row.ts)}</td>
                  <td><strong>{row.hostname}</strong></td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <span className={`badge ${CAT_TONE[row.category] || ''}`}>{CATEGORY_LABEL[row.category] || row.category}</span>
                    {row.action && <div className="cell-sub">{row.action}</div>}
                  </td>
                  <td className="path">{row.text}</td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td colSpan={4} className="empty-cell"><Terminal size={22} /><div>조건에 맞는 로그가 없습니다.</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
