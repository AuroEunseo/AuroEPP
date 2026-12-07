import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { RegCompItem } from '../../types';
import { COMP_LABEL } from './regUtil';

interface Resp {
  items: RegCompItem[];
  agents_total: number;
  agents_reporting: number;
  agents_legacy: number;
}

const COLS: (keyof typeof COMP_LABEL)[] = ['compliant', 'reapplied', 'failed', 'pending', 'suspended'];

/** 그룹 정책 준수 현황 (에이전트 1.5+ 가 1분마다 점검해 보고, v3.0 P2) */
export const RegCompliancePanel: React.FC<{ ring: string }> = ({ ring }) => {
  const [data, setData] = useState<Resp | null>(null);
  const [err, setErr] = useState('');
  const [open, setOpen] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await apiFetch<Resp>(`/reg/compliance?ring=${encodeURIComponent(ring)}`));
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, [ring]);

  useEffect(() => {
    load();
    const id = window.setInterval(load, 15000);
    return () => window.clearInterval(id);
  }, [load]);

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">정책 준수 현황 — {ring}</h3>
          <p className="page-desc">
            에이전트가 1분마다 실제 값을 정책과 비교해 바뀐 값은 되돌리고 보고합니다. 보고 PC {data?.agents_reporting ?? 0} / {data?.agents_total ?? 0}대
            {data?.agents_legacy ? ` · 구버전 에이전트 ${data.agents_legacy}대는 준수 현황을 보고하지 않습니다` : ''}
          </p>
        </div>
        <button className="btn btn-ghost" onClick={load}><RefreshCw size={13} /> 새로고침</button>
      </div>
      {err && <div style={{ fontSize: 12, color: '#f43f5e' }}>{err}</div>}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>정책 값</th>
              {COLS.map((c) => <th key={c} style={{ width: 92, textAlign: 'center' }}>{COMP_LABEL[c].text}</th>)}
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((it) => (
              <React.Fragment key={it.key}>
                <tr style={{ cursor: it.agents.length ? 'pointer' : 'default' }} onClick={() => setOpen(open === it.key ? null : it.key)}>
                  <td className="mono" style={{ wordBreak: 'break-all', fontSize: 12 }}>{it.hive}\{it.path}\{it.name}</td>
                  {COLS.map((c) => (
                    <td key={c} style={{ textAlign: 'center' }}>
                      {it[c] ? <span className={`badge ${COMP_LABEL[c].cls}`}>{it[c]}</span> : <span style={{ color: 'var(--text-muted)' }}>0</span>}
                    </td>
                  ))}
                </tr>
                {open === it.key && it.agents.length > 0 && (
                  <tr>
                    <td colSpan={6} style={{ background: 'var(--bg-subcard)' }}>
                      <table className="data-table" style={{ fontSize: 12 }}>
                        <thead><tr><th>PC</th><th>상태</th><th>24시간 재적용</th><th>내용</th></tr></thead>
                        <tbody>
                          {it.agents.map((a) => (
                            <tr key={a.machine_id}>
                              <td>{a.hostname}</td>
                              <td><span className={`badge ${COMP_LABEL[a.state].cls}`}>{COMP_LABEL[a.state].text}</span></td>
                              <td className="mono">{a.drifts}회</td>
                              <td style={{ color: 'var(--text-secondary)' }}>{a.msg || (a.state === 'pending' ? '로그인한 사용자가 없어 다음 로그온 때 적용' : '-')}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
            {data && data.items.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)' }}>
                  아직 보고된 준수 현황이 없습니다 (에이전트 1.5 이상이 정책을 적용하면 표시됩니다).
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
