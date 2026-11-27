import React, { useEffect, useMemo, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { apiFetch } from '../api';
import { useConsole } from '../context/ConsoleContext';

type EndpointRow = { id: number; machine_id: string; hostname: string; category: string; event: string; details: Record<string, string>; ts: number };
type UpdateRow = { machine_id: string; hostname: string; kb: string; title: string; category: string; state: string; ts: number };

export const FilteredLogsPage: React.FC = () => {
  const { state, lastRefreshed } = useConsole();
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
    } catch (e: any) { alert(e?.message || '로그를 불러오지 못했습니다.'); }
    finally { setBusy(false); }
  };
  useEffect(() => { load(); }, [lastRefreshed]);

  const filtered = useMemo(() => {
    const fromTs = from ? new Date(`${from}T00:00:00`).getTime() / 1000 : 0;
    const toTs = to ? new Date(`${to}T23:59:59`).getTime() / 1000 : Number.MAX_SAFE_INTEGER;
    const q = query.trim().toLowerCase();
    const rows: { id: string; ts: number; hostname: string; category: string; text: string }[] = [];
    if (category === 'all' || category === 'network' || category === 'removable_storage') {
      for (const row of endpoints) {
        if (category !== 'all' && row.category !== category) continue;
        const details = Object.values(row.details || {}).join(' ');
        rows.push({ id: `e-${row.id}`, ts: row.ts, hostname: row.hostname, category: row.category,
          text: `${row.event} ${details}` });
      }
    }
    if (category === 'all' || category === 'updates') {
      for (const row of updates) rows.push({ id: `u-${row.machine_id}-${row.ts}-${row.kb}`, ts: row.ts,
        hostname: row.hostname, category: 'updates', text: `${row.state} ${row.kb} ${row.title} ${row.category}` });
    }
    if (category === 'all' || category === 'console') {
      for (const row of state.events) rows.push({ id: `c-${row.id}`, ts: row.ts,
        hostname: row.host, category: 'console', text: row.msg });
    }
    return rows.filter((row) => row.ts >= fromTs && row.ts <= toTs &&
      (!q || `${row.hostname} ${row.category} ${row.text}`.toLowerCase().includes(q)))
      .sort((a, b) => b.ts - a.ts);
  }, [category, endpoints, updates, state.events, query, from, to]);

  const label: Record<string, string> = { network: '네트워크', removable_storage: '저장장치', updates: 'Windows 업데이트', console: '콘솔' };
  return <>
    <div className="page-header">
      <div><h2 className="page-title">필터 로그</h2><p className="page-desc">종류, PC, 기간, 키워드로 로그를 추려봅니다.</p></div>
      <button onClick={load} disabled={busy} className="btn btn-ghost"><RefreshCw size={13} /> 새로고침</button>
    </div>
    <section className="glass-card panel">
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(150px, 1fr) minmax(220px, 2fr) repeat(2, minmax(140px, 1fr))', gap: 8, marginBottom: 14 }}>
        <select className="select-dark" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="all">모든 로그</option><option value="console">종합 콘솔 로그</option>
          <option value="network">네트워크 연결</option><option value="removable_storage">외부 저장장치</option>
          <option value="updates">Windows 업데이트</option>
        </select>
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
          <input className="input-dark" style={{ width: '100%', paddingLeft: 32 }} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="PC 이름, SSID, KB, 로그 내용" />
        </div>
        <input aria-label="시작일" className="input-dark" type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
        <input aria-label="종료일" className="input-dark" type="date" value={to} onChange={(e) => setTo(e.target.value)} />
      </div>
      <div className="page-desc" style={{ marginBottom: 10 }}>조회 결과 {filtered.length}건</div>
      <div className="log-box mono" style={{ height: 560 }}>
        {filtered.map((row) => <div key={row.id} className="log-line">
          <span style={{ color: 'var(--text-muted)' }}>{new Date(row.ts * 1000).toLocaleString('ko-KR')}</span>{' '}
          <span style={{ color: 'var(--accent-text)', fontWeight: 700 }}>[{row.hostname}]</span>{' '}
          <span className="badge badge-ok">{label[row.category] || row.category}</span>{' '}{row.text}
        </div>)}
        {filtered.length === 0 && <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>조건에 맞는 로그가 없습니다.</div>}
      </div>
    </section>
  </>;
};
