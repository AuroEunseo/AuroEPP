import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, FileOutput, RefreshCw, Search } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { CATEGORY_LABEL, EndpointRow, describeEndpoint, downloadCsv, eventLabel, eventTone, fmtTs } from '../utils/deviceSecurity';

type Cat = 'file_transfer' | 'removable_storage' | 'network' | 'all';

/** 장치 보안 › 파일 반출 기록: 이동식 저장장치 파일 쓰기·삭제, 저장장치 연결/차단, 네트워크 연결 기록 */
export const DeviceLogsPage: React.FC = () => {
  const { state } = useConsole();
  const [rows, setRows] = useState<EndpointRow[]>([]);
  const [cat, setCat] = useState<Cat>('file_transfer');
  const [pc, setPc] = useState('');
  const [query, setQuery] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const qs = new URLSearchParams({ limit: '2000' });
      if (cat !== 'all') qs.set('category', cat);
      if (pc) qs.set('machine_id', pc);
      const r = await apiFetch<{ rows: EndpointRow[] }>(`/endpoint-logs?${qs.toString()}`);
      setRows(r.rows || []);
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }, [cat, pc]);
  useEffect(() => {
    load();
  }, [load]);

  const filtered = useMemo(() => {
    const fromTs = from ? new Date(`${from}T00:00:00`).getTime() / 1000 : 0;
    const toTs = to ? new Date(`${to}T23:59:59`).getTime() / 1000 : Number.MAX_SAFE_INTEGER;
    const q = query.trim().toLowerCase();
    return rows.filter((r) => r.ts >= fromTs && r.ts <= toTs &&
      (!q || `${r.hostname} ${describeEndpoint(r)} ${r.details.user || ''} ${r.details.process || ''}`.toLowerCase().includes(q)));
  }, [rows, query, from, to]);

  const exportCsv = () => {
    downloadCsv(`AURORA_장치기록_${new Date().toISOString().slice(0, 10)}.csv`,
      ['시각', 'PC', '구분', '동작', '내용', '사용자', '프로세스'],
      filtered.map((r) => [fmtTs(r.ts), r.hostname, CATEGORY_LABEL[r.category] || r.category, eventLabel(r.category, r.event),
        describeEndpoint(r), r.details.user || '', r.details.process || '']));
  };

  const pcs = [...state.agents].sort((a, b) => a.hostname.localeCompare(b.hostname));
  const tabs: [Cat, string][] = [['file_transfer', '파일 반출'], ['removable_storage', '저장장치 연결·차단'], ['network', '네트워크 연결'], ['all', '전체']];

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">파일 반출 기록</h2>
          <p className="page-desc">
            이동식 저장장치에 파일을 쓰거나 지운 기록(1분 단위로 묶음), 저장장치 연결·차단, 네트워크 연결 변경을 30일간 보관합니다.
            파일 내용은 수집하지 않습니다.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button onClick={exportCsv} disabled={!filtered.length} className="btn btn-ghost"><Download size={13} /> CSV 내보내기</button>
          <button onClick={load} disabled={busy} className="btn btn-ghost"><RefreshCw size={13} /> 새로고침</button>
        </div>
      </div>

      <section className="glass-card panel">
        <div className="toolbar">
          <div className="chip-group">
            {tabs.map(([k, l]) => <button key={k} className={`chip ${cat === k ? 'on' : ''}`} onClick={() => setCat(k)}>{l}</button>)}
          </div>
          <select className="select-dark" value={pc} onChange={(e) => setPc(e.target.value)}>
            <option value="">전체 PC</option>
            {pcs.map((a) => <option key={a.machine_id} value={a.machine_id}>{a.hostname}</option>)}
          </select>
          <div className="search-box">
            <Search size={14} />
            <input className="input-dark" placeholder="파일명 · 장치 · 사용자 · SSID" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <input aria-label="시작일" className="input-dark" type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
          <input aria-label="종료일" className="input-dark" type="date" value={to} onChange={(e) => setTo(e.target.value)} />
          <span className="page-desc" style={{ marginLeft: 'auto' }}>{filtered.length}건</span>
        </div>

        <div className="table-wrap" style={{ maxHeight: 620, overflowY: 'auto' }}>
          <table className="data-table log-table">
            <thead>
              <tr><th>시각</th><th>PC</th><th>구분</th><th>내용</th><th>사용자 · 프로세스</th></tr>
            </thead>
            <tbody>
              {filtered.map((r) => (
                <tr key={r.id}>
                  <td className="ts">{fmtTs(r.ts)}</td>
                  <td><strong>{r.hostname}</strong></td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <span className={`badge ${eventTone(r.category, r.event)}`}>{eventLabel(r.category, r.event)}</span>
                    {cat === 'all' && <div className="cell-sub">{CATEGORY_LABEL[r.category]}</div>}
                  </td>
                  <td className="path">{describeEndpoint(r)}</td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>
                    {r.details.user || '-'}
                    {r.details.process && <div>{r.details.process}</div>}
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td colSpan={5} className="empty-cell"><FileOutput size={22} /><div>{busy ? '불러오는 중…' : '조건에 맞는 기록이 없습니다.'}</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
