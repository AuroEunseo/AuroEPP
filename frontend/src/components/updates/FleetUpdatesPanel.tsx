import React, { useCallback, useEffect, useState } from 'react';
import { Download, Eye, EyeOff, Users } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { useConsole } from '../../context/ConsoleContext';
import { WuRuleRef, WuUpdateAgent, WuUpdateRow } from '../../types';

type Kind = '' | 'software' | 'driver';

const STATE_BADGE: Record<string, { text: string; cls: string }> = {
  pending: { text: '대기', cls: 'badge-warn' },
  hidden: { text: '숨김', cls: '' },
  failed: { text: '설치 실패', cls: 'badge-danger' },
  installed: { text: '설치됨', cls: 'badge-ok' },
};
const ACTION_TEXT: Record<string, string> = { block: '차단', allow: '허용', install: '자동 설치' };

function ruleBadges(rules: WuRuleRef[], prefix: string) {
  return rules.map((r) => (
    <span
      key={`${prefix}-${r.ring}-${r.action}`}
      className={`badge ${r.action === 'block' ? 'badge-danger' : 'badge-ok'}`}
      style={{ fontSize: 10.5 }}
    >
      {prefix} {ACTION_TEXT[r.action] || r.action} ({r.ring === '*' ? '전체' : r.ring})
    </span>
  ));
}

/** 사내 PC가 보고한 업데이트를 UpdateID 기준으로 보여 주고, KB 번호가 없는 드라이버도 차단·설치한다 (v3.0 P1) */
export const FleetUpdatesPanel: React.FC<{ ruleScope: string }> = ({ ruleScope }) => {
  const { role, fetchState } = useConsole();
  const isAdmin = role === 'admin';
  const [kind, setKind] = useState<Kind>('');
  const [rows, setRows] = useState<WuUpdateRow[] | null>(null);
  const [err, setErr] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [agents, setAgents] = useState<WuUpdateAgent[]>([]);

  const load = useCallback(async () => {
    try {
      const r = await apiFetch<{ updates: WuUpdateRow[] }>(`/wu/updates${kind ? `?kind=${kind}` : ''}`);
      setRows(r.updates);
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, [kind]);

  const loadAgents = useCallback(async (uid: string) => {
    try {
      const r = await apiFetch<{ agents: WuUpdateAgent[] }>(`/wu/updates/${encodeURIComponent(uid)}/agents`);
      setAgents(r.agents);
    } catch (e) {
      setAgents([]);
      setErr(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
    const id = window.setInterval(load, 15000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (open) loadAgents(open);
  }, [open, loadAgents]);

  const label = (u: WuUpdateRow) => u.kb || u.title.slice(0, 50);

  const setRule = async (u: WuUpdateRow, action: 'block' | 'allow' | 'none') => {
    if (!isAdmin) return alert('업데이트 규칙 변경은 관리자 전용입니다.');
    const scope = ruleScope === '*' ? '전체 그룹' : ruleScope;
    const verb = action === 'block' ? '차단(숨김)' : action === 'allow' ? '허용(숨김 해제)' : '규칙 해제';
    if (!confirm(`[${label(u)}] 을(를) ${scope}에 ${verb}할까요?\n※ UpdateID 기준이라 KB 번호가 없는 업데이트에도 적용됩니다.`)) return;
    try {
      await apiFetch('/wu/rules', { update_id: u.update_id, ring: ruleScope, action });
      await load();
      fetchState();
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const installOnPending = async (u: WuUpdateRow) => {
    try {
      const r = await apiFetch<{ agents: WuUpdateAgent[] }>(`/wu/updates/${encodeURIComponent(u.update_id)}/agents`);
      const targets = r.agents.filter((a) => a.state === 'pending' || a.state === 'failed');
      if (!targets.length) return alert('이 업데이트가 대기 중이거나 실패한 PC가 없습니다.');
      if (!confirm(`[${label(u)}] 을(를) ${targets.length}대에 설치할까요?\n각 PC 그룹의 유지보수 시간대가 설정돼 있으면 그 시간에 설치됩니다.`)) return;
      const res = await apiFetch<{ sent: number; queued: string[]; busy: string[]; legacy: string[] }>('/wu/jobs', {
        machine_ids: targets.map((a) => a.machine_id),
        mode: 'selected',
        update_ids: [u.update_id],
      });
      const notes = [
        `즉시 전달 ${res.sent}대`,
        res.queued.length ? `다음 부팅 시 ${res.queued.length}대` : '',
        res.busy.length ? `이미 작업 중이라 제외 ${res.busy.length}대` : '',
        res.legacy.length ? `구버전 에이전트(기존 방식) ${res.legacy.length}대` : '',
      ].filter(Boolean);
      alert(`설치 작업을 만들었습니다.\n${notes.join(' · ')}`);
      fetchState();
      if (open === u.update_id) loadAgents(u.update_id);
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const scopedBlock = (u: WuUpdateRow) =>
    u.uid_rules.some((r) => r.action === 'block' && (r.ring === '*' || r.ring === ruleScope));

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">사내 PC 업데이트 현황 (UpdateID 기준 · {rows?.length ?? 0}건)</h3>
          <p className="page-desc">
            PC가 보고한 대기 업데이트입니다. KB 번호가 없는 드라이버 업데이트도 UpdateID 로 차단하거나 설치할 수 있고, 설치 실패 원인을 PC별로 확인할 수 있습니다.
          </p>
        </div>
        <div className="chip-group">
          {([
            ['', '전체'],
            ['software', '소프트웨어'],
            ['driver', '드라이버'],
          ] as [Kind, string][]).map(([k, t]) => (
            <button key={k || 'all'} className={`chip ${kind === k ? 'on' : ''}`} onClick={() => setKind(k)}>
              {t}
            </button>
          ))}
        </div>
      </div>
      {err && <div style={{ fontSize: 12, color: '#f43f5e', marginBottom: 8 }}>{err}</div>}
      <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 82 }}>구분</th>
              <th style={{ width: 130 }}>KB / UpdateID</th>
              <th>업데이트</th>
              <th style={{ width: 150 }}>사내 현황</th>
              <th style={{ width: 150 }}>적용 규칙</th>
              <th style={{ width: 210, textAlign: 'right' }}>조치</th>
            </tr>
          </thead>
          <tbody>
            {(rows || []).map((u) => (
              <React.Fragment key={u.update_id}>
                <tr style={{ cursor: 'default' }}>
                  <td>
                    <span className={`badge ${u.kind === 'driver' ? 'badge-warn' : ''}`}>
                      {u.kind === 'driver' ? '드라이버' : '소프트웨어'}
                    </span>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5 }}>
                    {u.kb ? (
                      <span style={{ fontWeight: 700, color: 'var(--accent-text)' }}>{u.kb}</span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)' }} title={u.update_id}>
                        KB 없음 · {u.update_id.slice(0, 8)}
                      </span>
                    )}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: 12.5, lineHeight: 1.45 }}>{u.title}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {u.category}
                      {u.reboot ? ' · 재부팅 필요' : ''}
                      {u.size ? ` · ${Math.round(u.size / 1048576)} MB` : ''}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 3 }}>
                      {u.pending > 0 && <span className="badge badge-warn">대기 {u.pending}</span>}
                      {u.failed > 0 && <span className="badge badge-danger">실패 {u.failed}</span>}
                      {u.hidden > 0 && <span className="badge">숨김 {u.hidden}</span>}
                      {u.installed > 0 && <span className="badge badge-ok">설치 {u.installed}</span>}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 3 }}>
                      {ruleBadges(u.uid_rules, 'ID')}
                      {ruleBadges(u.kb_rules, 'KB')}
                      {!u.uid_rules.length && !u.kb_rules.length && (
                        <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>-</span>
                      )}
                    </div>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <div style={{ display: 'inline-flex', gap: 5, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                      <button
                        className="btn btn-ghost"
                        style={{ padding: '4px 9px', fontSize: 11.5 }}
                        onClick={() => setOpen(open === u.update_id ? null : u.update_id)}
                      >
                        <Users size={12} /> PC
                      </button>
                      <button
                        className="btn btn-primary"
                        style={{ padding: '4px 9px', fontSize: 11.5 }}
                        disabled={!(u.pending + u.failed) || scopedBlock(u)}
                        onClick={() => installOnPending(u)}
                        title="이 업데이트가 대기 중이거나 실패한 PC에 설치 작업을 만듭니다"
                      >
                        <Download size={12} /> 설치
                      </button>
                      {isAdmin &&
                        (scopedBlock(u) ? (
                          <button className="btn btn-ghost" style={{ padding: '4px 9px', fontSize: 11.5 }}
                                  onClick={() => setRule(u, 'none')}>
                            <Eye size={12} /> 차단 해제
                          </button>
                        ) : (
                          <button className="btn btn-rose" style={{ padding: '4px 9px', fontSize: 11.5 }}
                                  onClick={() => setRule(u, 'block')}>
                            <EyeOff size={12} /> 차단
                          </button>
                        ))}
                    </div>
                  </td>
                </tr>
                {open === u.update_id && (
                  <tr>
                    <td colSpan={6} style={{ background: 'var(--bg-subcard)', padding: 12 }}>
                      {agents.length === 0 ? (
                        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>해당 PC가 없습니다.</div>
                      ) : (
                        <table className="data-table" style={{ fontSize: 12 }}>
                          <thead>
                            <tr>
                              <th>PC</th>
                              <th>그룹</th>
                              <th>상태</th>
                              <th>마지막 결과</th>
                              <th>원인</th>
                            </tr>
                          </thead>
                          <tbody>
                            {agents.map((a) => {
                              const b = STATE_BADGE[a.state] || { text: a.state, cls: '' };
                              return (
                                <tr key={a.machine_id}>
                                  <td>
                                    {a.hostname}{' '}
                                    {!a.online && <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>(오프라인)</span>}
                                  </td>
                                  <td className="mono">{a.ring}</td>
                                  <td><span className={`badge ${b.cls}`}>{b.text}</span></td>
                                  <td className="mono">
                                    {a.rc != null ? `${a.rc_text}${a.phase === 'download' ? ' (다운로드)' : ''}` : '-'}
                                  </td>
                                  <td>
                                    {a.hr ? (
                                      <>
                                        <span className="mono">{a.hr}</span>{' '}
                                        <span style={{ color: 'var(--text-secondary)' }}>{a.hr_text}</span>
                                      </>
                                    ) : (
                                      '-'
                                    )}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      )}
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
            {rows && rows.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: 28, textAlign: 'center', color: 'var(--text-muted)' }}>
                  PC가 보고한 대기 업데이트가 없습니다. (에이전트가 검색 결과를 보고하면 표시됩니다)
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
