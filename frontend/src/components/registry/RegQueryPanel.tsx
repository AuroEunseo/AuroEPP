import React, { useCallback, useEffect, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { useConsole } from '../../context/ConsoleContext';
import { RegQueryInfo, RegQueryResultRow } from '../../types';
import { downloadCsv } from './regUtil';

const LBL: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 };
const FULL: React.CSSProperties = { width: '100%' };

/** 레지스트리 값 수집 조회 (전체 PC의 값을 한 표로, v3.0 P2) */
export const RegQueryPanel: React.FC = () => {
  const { state } = useConsole();
  const [hive, setHive] = useState<'HKLM' | 'HKCU'>('HKLM');
  const [path, setPath] = useState('SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate');
  const [name, setName] = useState('TargetReleaseVersionInfo');
  const [target, setTarget] = useState('*');
  const [list, setList] = useState<RegQueryInfo[]>([]);
  const [cur, setCur] = useState<(RegQueryInfo & { results: RegQueryResultRow[] }) | null>(null);
  const [err, setErr] = useState('');

  const loadList = useCallback(async () => {
    try {
      setList((await apiFetch<{ queries: RegQueryInfo[] }>('/reg/queries')).queries);
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, []);

  const loadOne = useCallback(async (id: number) => {
    try {
      setCur(await apiFetch(`/reg/queries/${id}`));
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    loadList();
  }, [loadList]);

  // 결과는 PC가 응답하는 대로 들어오므로 열려 있는 조회는 5초마다 갱신
  useEffect(() => {
    if (!cur) return;
    const id = window.setInterval(() => loadOne(cur.id), 5000);
    return () => window.clearInterval(id);
  }, [cur, loadOne]);

  const run = async () => {
    if (!path.trim() || !name.trim()) return alert('키 경로와 값 이름을 입력하세요.');
    try {
      const r = await apiFetch<{ id: number; sent: number; queued: number; skipped: number }>('/reg/queries', {
        hive, path: path.trim(), name: name.trim(), ring: target,
      });
      if (r.skipped) alert(`구버전 에이전트(1.4 이하) ${r.skipped}대는 값 조회를 지원하지 않아 제외했습니다.`);
      await loadList();
      loadOne(r.id);
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const exportCsv = () => {
    if (!cur) return;
    const rows: (string | number)[][] = [['PC', '그룹', '사용자 SID', '사용자', '존재', '형식', '값', '수신 시각', '메시지']];
    for (const r of cur.results) {
      const vals = r.values.length ? r.values : [{ sid: '', user: '', exists: false, type: '', value: '' }];
      for (const v of vals) {
        rows.push([r.hostname, r.ring, v.sid, v.user, v.exists ? 'Y' : 'N', v.type, v.value,
                   new Date(r.received_at * 1000).toLocaleString('ko-KR'), r.msg]);
      }
    }
    downloadCsv(`registry_query_${cur.id}.csv`, rows);
  };

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">레지스트리 값 수집 조회</h3>
          <p className="page-desc">지정한 값을 PC마다 읽어 한 표로 모읍니다 (HKCU 는 로그인한 사용자별). 보호 경로는 조회할 수 없습니다.</p>
        </div>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '92px minmax(260px, 2fr) minmax(150px, 1fr) 150px auto', gap: 8, alignItems: 'end' }}>
        <label style={LBL}><span className="page-desc">하이브</span>
          <select className="select-dark" style={FULL} value={hive} onChange={(e) => setHive(e.target.value as 'HKLM' | 'HKCU')}>
            <option value="HKLM">HKLM</option><option value="HKCU">HKCU</option>
          </select>
        </label>
        <label style={LBL}><span className="page-desc">키 경로</span><input className="input-dark mono" style={FULL} value={path} onChange={(e) => setPath(e.target.value)} /></label>
        <label style={LBL}><span className="page-desc">값 이름</span><input className="input-dark mono" style={FULL} value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label style={LBL}><span className="page-desc">대상</span>
          <select className="select-dark mono" style={FULL} value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="*">전체 PC</option>
            {Object.keys(state.policies).map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <button className="btn btn-primary" onClick={run}><Search size={13} /> 조회</button>
      </div>
      {err && <div style={{ fontSize: 12, color: '#f43f5e', marginTop: 8 }}>{err}</div>}

      <div style={{ display: 'grid', gridTemplateColumns: '300px 1fr', gap: 14, marginTop: 16 }}>
        <div className="table-wrap" style={{ maxHeight: 380, overflowY: 'auto' }}>
          <table className="data-table" style={{ fontSize: 12 }}>
            <thead><tr><th>최근 조회</th><th style={{ width: 70 }}>응답</th></tr></thead>
            <tbody>
              {list.map((q) => (
                <tr key={q.id} onClick={() => loadOne(q.id)} style={{ cursor: 'pointer', background: cur?.id === q.id ? 'var(--bg-hover)' : undefined }}>
                  <td className="mono" style={{ wordBreak: 'break-all' }}>#{q.id} {q.hive}\…\{q.name}</td>
                  <td className="mono">{q.received}/{q.target_count}</td>
                </tr>
              ))}
              {!list.length && <tr><td colSpan={2} style={{ color: 'var(--text-muted)' }}>조회 기록이 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        <div>
          {cur ? (
            <>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
                <span className="mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>{cur.hive}\{cur.path}\{cur.name}</span>
                <span className="badge">응답 {cur.results.length}/{cur.target_count}대{cur.skipped ? ` · 구버전 제외 ${cur.skipped}` : ''}</span>
                <button className="btn btn-ghost" style={{ marginLeft: 'auto' }} onClick={exportCsv} disabled={!cur.results.length}>
                  <Download size={13} /> CSV
                </button>
              </div>
              <div className="table-wrap" style={{ maxHeight: 340, overflowY: 'auto' }}>
                <table className="data-table" style={{ fontSize: 12 }}>
                  <thead><tr><th>PC</th><th>사용자</th><th>값</th><th>형식</th></tr></thead>
                  <tbody>
                    {cur.results.flatMap((r) =>
                      (r.values.length ? r.values : [null]).map((v, i) => (
                        <tr key={`${r.machine_id}-${i}`}>
                          <td>{i === 0 ? r.hostname : ''}</td>
                          <td className="mono">{v ? (v.user || v.sid || (cur.hive === 'HKLM' ? '-' : '')) : ''}</td>
                          <td className="mono" style={{ wordBreak: 'break-all' }}>
                            {!r.ok ? <span style={{ color: '#f43f5e' }}>{r.msg}</span> : !v ? (r.msg || '-') : v.exists ? v.value : <span style={{ color: 'var(--text-muted)' }}>설정 없음</span>}
                          </td>
                          <td>{v?.exists ? v.type : ''}</td>
                        </tr>
                      ))
                    )}
                    {!cur.results.length && <tr><td colSpan={4} style={{ color: 'var(--text-muted)' }}>PC 응답을 기다리는 중입니다…</td></tr>}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="page-desc">조회를 실행하거나 왼쪽 목록에서 고르세요.</div>
          )}
        </div>
      </div>
    </section>
  );
};
