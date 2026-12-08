import React, { useCallback, useEffect, useState } from 'react';
import { Layers, Pause, Play, SkipForward, Square } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { SoftwarePackage } from '../../types';

export interface RolloutStage {
  ring: string;
  index: number;
  total: number;
  success: number;
  failed: number;
  pending: number;
  offline: number;
  retries: number;
  fail_rate: number | null;
  phase: 'done' | 'current' | 'next';
}

export interface Rollout {
  id: number;
  package_id: number;
  package_name: string;
  package_version: string;
  kind: string;
  rings: string[];
  stage: number;
  state: 'scheduled' | 'running' | 'paused' | 'halted' | 'stopped' | 'done';
  state_label: string;
  start_at: number | null;
  fail_pct: number;
  retry_max: number;
  stage_wait_h: number;
  note: string;
  msg: string;
  created_by: string;
  created_at: number;
  stages: RolloutStage[];
}

const STATE_TONE: Record<string, string> = {
  scheduled: '', running: 'badge-warn', paused: '', halted: 'badge-danger', stopped: '', done: 'badge-ok',
};
const fmtTs = (ts?: number | null) => (ts ? new Date(ts * 1000).toLocaleString('ko-KR') : '-');

/** 단계 배포 새로 만들기 (S5) — 그룹 순서·일정·실패율 기준·재시도 */
export const RolloutDialog: React.FC<{
  pkg: SoftwarePackage;
  rings: string[];
  onDone: () => void;
  onCancel: () => void;
}> = ({ pkg, rings, onDone, onCancel }) => {
  const [order, setOrder] = useState<string[]>(rings.slice(0, 3));
  const [when, setWhen] = useState('');
  const [failPct, setFailPct] = useState(10);
  const [retry, setRetry] = useState(1);
  const [waitH, setWaitH] = useState(24);
  const [busy, setBusy] = useState(false);
  const toggle = (r: string) => setOrder((o) => (o.includes(r) ? o.filter((x) => x !== r) : [...o, r]));
  const move = (i: number, d: number) =>
    setOrder((o) => {
      const n = [...o];
      const j = i + d;
      if (j < 0 || j >= n.length) return n;
      [n[i], n[j]] = [n[j], n[i]];
      return n;
    });
  const submit = async () => {
    if (!order.length) return alert('배포할 그룹을 하나 이상 고르세요.');
    setBusy(true);
    try {
      await apiFetch('/rollouts', {
        package_id: pkg.id, rings: order, fail_pct: failPct, retry_max: retry, stage_wait_h: waitH,
        start_at: when ? new Date(when).getTime() / 1000 : null,
      });
      onDone();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="glass-card" style={{ padding: 14, marginBottom: 12, border: '1px solid var(--border-focus)' }}>
      <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 8 }}>
        <Layers size={14} /> 단계 배포 — {pkg.name} {pkg.version}
      </div>
      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 10 }}>
        그룹 순서대로 설치합니다. 한 그룹이 끝나면 실패율을 확인해 기준 이하일 때만 다음 그룹으로 넘어가고, 넘으면 자동으로 멈추고 알립니다.
        이미 같은 버전 이상 설치된 PC는 건너뜁니다.
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 8 }}>
        {rings.map((r) => (
          <button key={r} type="button" className={`chip ${order.includes(r) ? 'on' : ''}`} onClick={() => toggle(r)}>{r}</button>
        ))}
      </div>
      <div className="rollout-order">
        {order.map((r, i) => (
          <span key={r} className="rollout-step">
            <b>{i + 1}</b> {r}
            <button type="button" onClick={() => move(i, -1)} disabled={i === 0}>◀</button>
            <button type="button" onClick={() => move(i, 1)} disabled={i === order.length - 1}>▶</button>
          </span>
        ))}
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14, alignItems: 'flex-end', marginTop: 10, fontSize: 12 }}>
        <label>시작 시각 (비우면 지금)<br /><input type="datetime-local" className="input-dark" value={when} onChange={(e) => setWhen(e.target.value)} /></label>
        <label>실패율 기준 %<br /><input type="number" min={0} max={100} className="input-dark" style={{ width: 80 }} value={failPct} onChange={(e) => setFailPct(parseInt(e.target.value, 10) || 0)} /></label>
        <label>실패 PC 재시도<br />
          <select className="input-dark" value={retry} onChange={(e) => setRetry(parseInt(e.target.value, 10))}>
            {[0, 1, 2, 3].map((n) => <option key={n} value={n}>{n}회</option>)}
          </select>
        </label>
        <label>꺼진 PC 대기<br />
          <select className="input-dark" value={waitH} onChange={(e) => setWaitH(parseInt(e.target.value, 10))}>
            {[4, 12, 24, 48, 72].map((n) => <option key={n} value={n}>{n}시간</option>)}
          </select>
        </label>
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
          <button className="btn btn-primary" disabled={busy} onClick={submit}>단계 배포 시작</button>
          <button className="btn btn-ghost" onClick={onCancel}>취소</button>
        </div>
      </div>
    </div>
  );
};

/** 단계 배포 목록 — 그룹별 진행·실패율, 일시 중지·다시 시작·계속·중지 */
export const RolloutsPanel: React.FC<{ refreshKey: unknown; packageId?: number; showToast: (m: string) => void }> = ({ refreshKey, packageId, showToast }) => {
  const [items, setItems] = useState<Rollout[]>([]);
  const load = useCallback(async () => {
    try {
      const r = await apiFetch<{ items: Rollout[] }>(`/rollouts${packageId ? `?package_id=${packageId}` : ''}`);
      setItems(r.items);
    } catch {
      setItems([]);
    }
  }, [packageId]);
  useEffect(() => {
    load();
    const id = window.setInterval(load, 10000);
    return () => window.clearInterval(id);
  }, [load, refreshKey]);
  const act = async (r: Rollout, action: string, ask?: string) => {
    if (ask && !confirm(ask)) return;
    try {
      await apiFetch(`/rollouts/${r.id}/action`, { action });
      showToast('✓ 처리했습니다.');
      load();
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  if (!items.length) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {items.map((r) => (
        <div key={r.id} className="rollout-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <b>#{r.id} {r.package_name} {r.package_version}</b>
            <span className={`badge ${STATE_TONE[r.state] || ''}`}>{r.state_label}</span>
            <span className="cell-sub">기준 {r.fail_pct}% · 재시도 {r.retry_max}회 · 시작 {fmtTs(r.start_at)} · {r.created_by}</span>
            <span style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
              {(r.state === 'running' || r.state === 'scheduled') && (
                <button className="btn btn-ghost" style={{ fontSize: 11.5 }} onClick={() => act(r, 'pause')}><Pause size={11} /> 일시 중지</button>
              )}
              {r.state === 'paused' && <button className="btn btn-ghost" style={{ fontSize: 11.5 }} onClick={() => act(r, 'resume')}><Play size={11} /> 다시 시작</button>}
              {r.state === 'halted' && (
                <button className="btn btn-primary" style={{ fontSize: 11.5 }}
                  onClick={() => act(r, 'continue', '실패 원인을 확인했나요? 다음 그룹으로 계속 진행합니다.')}><SkipForward size={11} /> 확인 후 계속</button>
              )}
              {!['done', 'stopped'].includes(r.state) && (
                <button className="btn btn-rose" style={{ fontSize: 11.5 }}
                  onClick={() => act(r, 'stop', '단계 배포를 중지할까요? 아직 PC에 전달되지 않은 설치는 취소됩니다.')}><Square size={11} /> 중지</button>
              )}
            </span>
          </div>
          <div className="rollout-stages">
            {r.stages.map((s) => (
              <div key={s.index} className={`rollout-stage ${s.phase} ${r.state === 'halted' && s.index === r.stage ? 'halted' : ''}`}>
                <div className="rs-head"><b>{s.index + 1}</b> {s.ring}</div>
                <div className="rs-bar">
                  <i style={{ width: `${s.total ? (s.success * 100) / s.total : 0}%`, background: '#10b981' }} />
                  <i style={{ width: `${s.total ? (s.failed * 100) / s.total : 0}%`, background: '#f43f5e' }} />
                </div>
                <div className="cell-sub">
                  {s.phase === 'next' && !s.total ? '대기' : `성공 ${s.success} · 실패 ${s.failed} · 진행 ${s.pending} · 꺼짐 ${s.offline}`}
                  {s.fail_rate != null && ` · 실패율 ${s.fail_rate}%`}{s.retries ? ` · 재시도 ${s.retries}` : ''}
                </div>
              </div>
            ))}
          </div>
          {r.msg && <div className="cell-sub" style={{ marginTop: 4 }}>{r.msg}</div>}
        </div>
      ))}
    </div>
  );
};
