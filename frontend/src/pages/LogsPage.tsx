import { RefreshCw, Search } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { useConsole } from '../context/ConsoleContext';
import { AccessLogPanel } from '../components/AccessLogPanel';
import { apiFetch } from '../api';

type EndpointRow = { id: number; machine_id: string; hostname: string; category: string; event: string; details: Record<string, string>; ts: number };
type UpdateRow = { machine_id: string; hostname: string; kb: string; title: string; category: string; state: string; ts: number };

/** 4. 로그 관리 (이벤트 로그 검색 + 콘솔 접속 로그) */
export const LogsPage: React.FC = () => {
  const { state, fetchState, lastRefreshed } = useConsole();
  const [logSearch, setLogSearch] = useState('');
  const [endpointRows, setEndpointRows] = useState<EndpointRow[]>([]);
  const [updateRows, setUpdateRows] = useState<UpdateRow[]>([]);
  const [logTab, setLogTab] = useState<'network' | 'removable_storage' | 'updates'>('network');
  const loadSpecialLogs = async () => {
    try {
      const [endpoint, updates] = await Promise.all([
        apiFetch<{ rows: EndpointRow[] }>('/endpoint-logs?limit=1000'),
        apiFetch<{ rows: UpdateRow[] }>('/update-history?limit=2000'),
      ]);
      setEndpointRows(endpoint.rows || []);
      setUpdateRows(updates.rows || []);
    } catch { /* 기존 이벤트 로그는 계속 표시 */ }
  };
  useEffect(() => { loadSpecialLogs(); }, [lastRefreshed]);
  const filteredEvents = state.events.filter((ev) => {
    if (!logSearch.trim()) return true;
    const q = logSearch.toLowerCase();
    return ev.host.toLowerCase().includes(q) || ev.msg.toLowerCase().includes(q);
  });

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">종합 콘솔 로그</h2>
          <p className="page-desc">
            콘솔 정책 배포 이력, 에이전트 승인·종료 보고, 패치 설치 결과를 검색하고 추적합니다.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <div style={{ position: 'relative' }}>
            <input
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              placeholder="PC 이름 또는 로그 내용 검색..."
              className="input-dark"
              style={{ width: 260, paddingLeft: 32 }}
            />
            <Search
              size={14}
              style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }}
            />
          </div>
          <button onClick={() => { fetchState(); loadSpecialLogs(); }} className="btn btn-ghost">
            <RefreshCw size={13} style={{ color: 'var(--accent-text)' }} /> 새로고침
          </button>
        </div>
      </div>

      <section className="glass-card panel">
        <div className="log-box mono" style={{ height: 560 }}>
          {filteredEvents.map((ev) => (
            <div key={ev.id} className="log-line">
              <span style={{ color: 'var(--text-muted)' }}>
                {new Date(ev.ts * 1000).toLocaleString('ko-KR')}
              </span>{' '}
              <span style={{ color: 'var(--accent-text)', fontWeight: 700 }}>[{ev.host}]</span>{' '}
              <span>{ev.msg}</span>
            </div>
          ))}
          {filteredEvents.length === 0 && (
            <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
              일치하는 로그 기록이 없습니다.
            </div>
          )}
        </div>
      </section>

      <section className="glass-card panel" style={{ marginTop: 16 }}>
        <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
          <button className={`btn ${logTab === 'network' ? 'btn-emerald' : 'btn-ghost'}`} onClick={() => setLogTab('network')}>네트워크 연결 · 30일</button>
          <button className={`btn ${logTab === 'removable_storage' ? 'btn-emerald' : 'btn-ghost'}`} onClick={() => setLogTab('removable_storage')}>외부 저장장치 · 30일</button>
          <button className={`btn ${logTab === 'updates' ? 'btn-emerald' : 'btn-ghost'}`} onClick={() => setLogTab('updates')}>Windows 업데이트 · 90일</button>
        </div>
        <div className="log-box mono" style={{ height: 360 }}>
          {logTab === 'updates' ? updateRows.map((row, i) => (
            <div key={`${row.machine_id}-${row.kb}-${row.ts}-${i}`} className="log-line">
              <span style={{ color: 'var(--text-muted)' }}>{new Date(row.ts * 1000).toLocaleString('ko-KR')}</span>{' '}
              <span style={{ color: 'var(--accent-text)', fontWeight: 700 }}>[{row.hostname}]</span>{' '}
              <span>{row.state} · {row.kb || 'KB 미표시'} · {row.title}</span>
            </div>
          )) : endpointRows.filter((row) => row.category === logTab).map((row) => (
            <div key={row.id} className="log-line">
              <span style={{ color: 'var(--text-muted)' }}>{new Date(row.ts * 1000).toLocaleString('ko-KR')}</span>{' '}
              <span style={{ color: 'var(--accent-text)', fontWeight: 700 }}>[{row.hostname}]</span>{' '}
              <span>{row.event} · {row.details.connection_type || row.details.model || ''} · {row.details.ssid || row.details.interface || row.details.device_id || row.details.profile || ''}</span>
            </div>
          ))}
          {((logTab === 'updates' && updateRows.length === 0) || (logTab !== 'updates' && !endpointRows.some((r) => r.category === logTab))) &&
            <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>수집된 기록이 없습니다.</div>}
        </div>
      </section>

      <AccessLogPanel />
    </>
  );
};
