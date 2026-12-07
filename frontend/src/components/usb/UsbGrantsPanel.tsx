import React, { useCallback, useEffect, useState } from 'react';
import { Check, Clock, KeyRound, Plus, X } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { Agent } from '../../types';
import { fmtTs } from '../../utils/deviceSecurity';
import {
  CODE_DURATIONS, GRANT_DURATIONS, GRANT_LABEL, GrantMode, SOURCE_LABEL, STATE_LABEL, UsbCodeRow, UsbGrantRow,
  durLabel, remainLabel,
} from './usbUtil';

interface Props {
  agents: Agent[];
  onChanged: () => void;
  showToast: (msg: string) => void;
}

/** 임시 허용·사용 요청 (U3·U4) + 오프라인 코드 (U6) */
export const UsbGrantsPanel: React.FC<Props> = ({ agents, onChanged, showToast }) => {
  const [requested, setRequested] = useState<UsbGrantRow[]>([]);
  const [active, setActive] = useState<UsbGrantRow[]>([]);
  const [history, setHistory] = useState<UsbGrantRow[]>([]);
  const [codes, setCodes] = useState<UsbCodeRow[]>([]);
  const [masked, setMasked] = useState(false);
  const [decide, setDecide] = useState<Record<number, { minutes: number; mode: GrantMode }>>({});
  const [grant, setGrant] = useState({ machine_id: '', mode: 'allow' as GrantMode, minutes: 60, reason: '' });
  const [code, setCode] = useState({ machine_id: '', mode: 'allow' as GrantMode, minutes: 60, reason: '' });
  const [issued, setIssued] = useState<{ code: string; hostname: string; valid_until: number; mode: GrantMode; minutes: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [, setTick] = useState(0);

  const load = useCallback(async () => {
    try {
      const [rq, ac, hi, cd] = await Promise.all([
        apiFetch<{ rows: UsbGrantRow[]; masked: boolean }>('/usb/grants?state=requested'),
        apiFetch<{ rows: UsbGrantRow[] }>('/usb/grants?state=active'),
        apiFetch<{ rows: UsbGrantRow[] }>('/usb/grants?state=history&limit=50'),
        apiFetch<{ rows: UsbCodeRow[] }>('/usb/offline-codes'),
      ]);
      setRequested(rq.rows);
      setMasked(rq.masked);
      setActive(ac.rows.map((g) => ({ ...g, end: g.end || 0 })));
      setHistory(hi.rows);
      setCodes(cd.rows);
    } catch (e) {
      alert(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    load();
    const t = setInterval(() => setTick((x) => x + 1), 30000); // 남은 시간 표시 갱신
    return () => clearInterval(t);
  }, [load]);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try {
      await fn();
      showToast(ok);
      await load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const approve = (g: UsbGrantRow) => {
    const d = decide[g.id] || { minutes: g.minutes, mode: g.mode };
    run(() => apiFetch(`/usb/requests/${g.id}/approve`, d), `✓ ${g.hostname} 요청 승인 — ${GRANT_LABEL[d.mode]} ${durLabel(d.minutes)}`);
  };
  const reject = (g: UsbGrantRow) => {
    const note = prompt(`${g.hostname} 요청을 거부합니다. 임직원에게 보여 줄 사유를 입력하세요.`, '');
    if (note === null) return;
    run(() => apiFetch(`/usb/requests/${g.id}/reject`, { note }), `${g.hostname} 요청 거부`);
  };
  const revoke = (g: UsbGrantRow) => {
    if (!confirm(`${g.hostname} 의 임시 허용을 지금 회수할까요?\n켜진 PC는 10초 안에 원래 정책으로 돌아갑니다.`)) return;
    run(() => apiFetch(`/usb/grants/${g.id}/revoke`, { note: '' }), `✓ ${g.hostname} 임시 허용 회수`);
  };
  const addGrant = () =>
    run(() => apiFetch('/usb/grants', { ...grant, machine_ids: [grant.machine_id] }),
      `✓ 임시 ${GRANT_LABEL[grant.mode]} ${durLabel(grant.minutes)} 적용`).then(() => setGrant((g) => ({ ...g, reason: '' })));
  const issueCode = async () => {
    setBusy(true);
    try {
      const r = await apiFetch<{ code: string; hostname: string; valid_until: number; mode: GrantMode; minutes: number }>(
        '/usb/offline-codes', code);
      setIssued(r);
      setCode((c) => ({ ...c, reason: '' }));
      load();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const pcs = [...agents].sort((a, b) => a.hostname.localeCompare(b.hostname));
  const pcSelect = (value: string, onChange: (v: string) => void, only2 = false) => (
    <select className="select-dark" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">PC 선택…</option>
      {pcs.map((a) => (
        <option key={a.machine_id} value={a.machine_id} disabled={only2 && a.usb2 === false}>
          {a.hostname}{only2 && a.usb2 === false ? ' (에이전트 1.6 필요)' : ''}
        </option>
      ))}
    </select>
  );
  const now = Date.now() / 1000;

  return (
    <>
      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><Clock size={15} style={{ color: '#d97706' }} /><span>승인 대기 요청 ({requested.length})</span></h3>
          <span className="page-desc">임직원이 에이전트 앱에서 보낸 요청 · 승인 시 기간·모드를 바꿀 수 있습니다 · 7일 동안 처리하지 않으면 자동 종료</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>PC · 요청자</th><th>요청</th><th>사유</th><th>요청 시각</th><th style={{ textAlign: 'right' }}>처리</th></tr></thead>
            <tbody>
              {requested.map((g) => {
                const d = decide[g.id] || { minutes: g.minutes, mode: g.mode };
                return (
                  <tr key={g.id}>
                    <td><strong>{g.hostname}</strong><div className="cell-sub">{g.user || '-'}</div></td>
                    <td>{GRANT_LABEL[g.mode]} · {durLabel(g.minutes)}</td>
                    <td style={{ maxWidth: 260 }}>{g.reason}</td>
                    <td className="ts">{fmtTs(g.created_at)}</td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <select className="select-dark" value={d.mode} onChange={(e) => setDecide({ ...decide, [g.id]: { ...d, mode: e.target.value as GrantMode } })}>
                        <option value="allow">허용</option><option value="readonly">읽기 전용</option>
                      </select>{' '}
                      <select className="select-dark" value={d.minutes} onChange={(e) => setDecide({ ...decide, [g.id]: { ...d, minutes: Number(e.target.value) } })}>
                        {[...new Set([g.minutes, ...GRANT_DURATIONS.map((x) => x.minutes)])].sort((a, b) => a - b)
                          .map((m) => <option key={m} value={m}>{durLabel(m)}</option>)}
                      </select>{' '}
                      <button className="btn btn-emerald" disabled={busy} onClick={() => approve(g)}><Check size={13} /> 승인</button>{' '}
                      <button className="btn btn-ghost" disabled={busy} onClick={() => reject(g)}><X size={13} /> 거부</button>
                    </td>
                  </tr>
                );
              })}
              {requested.length === 0 && <tr><td colSpan={5} className="empty-cell">대기 중인 요청이 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        {masked && <p className="page-desc" style={{ marginTop: 8 }}>운영자 계정에는 요청자 계정명이 일부 가려져 표시됩니다.</p>}
      </section>

      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><Clock size={15} style={{ color: '#10b981' }} /><span>사용 중인 임시 허용 ({active.length})</span></h3>
          <span className="page-desc">기간이 끝나면 PC가 서버 연결과 관계없이 스스로 원래 정책으로 돌아갑니다</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>PC</th><th>모드</th><th>경로</th><th>남은 시간</th><th>사유 · 승인</th><th /></tr></thead>
            <tbody>
              {active.map((g) => (
                <tr key={g.id}>
                  <td><strong>{g.hostname}</strong></td>
                  <td><span className={`badge ${g.mode === 'allow' ? 'badge-ok' : 'badge-warn'}`}>{GRANT_LABEL[g.mode]}</span></td>
                  <td>{SOURCE_LABEL[g.source]}</td>
                  <td>
                    <strong style={{ color: '#d97706' }}>{remainLabel((g.end || 0) - now)}</strong>
                    <div className="cell-sub">~ {fmtTs(g.end)}</div>
                  </td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>{g.reason || '-'}<div>{g.decided_by}</div></td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="btn btn-rose" disabled={busy} onClick={() => revoke(g)}>즉시 회수</button>
                  </td>
                </tr>
              ))}
              {active.length === 0 && <tr><td colSpan={6} className="empty-cell">사용 중인 임시 허용이 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <div className="usb-two-col">
        <section className="glass-card panel">
          <div className="panel-header">
            <h3 className="panel-title"><Plus size={15} style={{ color: 'var(--accent-text)' }} /><span>임시 허용 주기</span></h3>
          </div>
          <div className="usb-inline-form">
            {pcSelect(grant.machine_id, (v) => setGrant({ ...grant, machine_id: v }))}
            <select className="select-dark" value={grant.mode} onChange={(e) => setGrant({ ...grant, mode: e.target.value as GrantMode })}>
              <option value="allow">허용</option><option value="readonly">읽기 전용</option>
            </select>
            <select className="select-dark" value={grant.minutes} onChange={(e) => setGrant({ ...grant, minutes: Number(e.target.value) })}>
              {GRANT_DURATIONS.map((d) => <option key={d.minutes} value={d.minutes}>{d.label}</option>)}
            </select>
            <input className="input-dark" placeholder="사유 (기록용)" maxLength={200} value={grant.reason} onChange={(e) => setGrant({ ...grant, reason: e.target.value })} />
            <button className="btn btn-primary" disabled={busy || !grant.machine_id} onClick={addGrant}>적용</button>
          </div>
          <p className="page-desc" style={{ marginTop: 8 }}>여러 PC를 한 번에 주려면 [그룹 정책·PC 예외] 탭에서 PC를 고른 뒤 [임시 허용…]을 쓰세요.</p>
        </section>

        <section className="glass-card panel">
          <div className="panel-header">
            <h3 className="panel-title"><KeyRound size={15} style={{ color: 'var(--accent-text)' }} /><span>오프라인 코드 발급</span></h3>
          </div>
          <div className="usb-inline-form">
            {pcSelect(code.machine_id, (v) => setCode({ ...code, machine_id: v }), true)}
            <select className="select-dark" value={code.mode} onChange={(e) => setCode({ ...code, mode: e.target.value as GrantMode })}>
              <option value="allow">허용</option><option value="readonly">읽기 전용</option>
            </select>
            <select className="select-dark" value={code.minutes} onChange={(e) => setCode({ ...code, minutes: Number(e.target.value) })}>
              {CODE_DURATIONS.map((d) => <option key={d.minutes} value={d.minutes}>{d.label}</option>)}
            </select>
            <input className="input-dark" placeholder="발급 사유 (필수)" maxLength={200} value={code.reason} onChange={(e) => setCode({ ...code, reason: e.target.value })} />
            <button className="btn btn-primary" disabled={busy || !code.machine_id || code.reason.trim().length < 2} onClick={issueCode}>발급</button>
          </div>
          {issued && (
            <div className="usb-code-box">
              <div className="cell-sub">{issued.hostname} 전용 · {GRANT_LABEL[issued.mode]} {durLabel(issued.minutes)} · {fmtTs(issued.valid_until)} 까지 입력 가능 · 1회용</div>
              <div className="usb-code mono">{issued.code}</div>
              <div className="cell-sub">이 화면을 닫으면 코드를 다시 볼 수 없습니다. 임직원은 에이전트 앱 [USB 사용] › [오프라인 코드]에 입력합니다.</div>
              <button className="btn btn-ghost" onClick={() => { navigator.clipboard?.writeText(issued.code); }}>복사</button>{' '}
              <button className="btn btn-ghost" onClick={() => setIssued(null)}>닫기</button>
            </div>
          )}
          <p className="page-desc" style={{ marginTop: 8 }}>
            서버에 연결할 수 없는 PC(출장·현장)용. 코드는 그 PC에서만, 한 번만, 발급 후 24시간 안에 쓸 수 있고 사용 기록은 PC가 다시 연결될 때 올라옵니다.
          </p>
        </section>
      </div>

      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><span>최근 이력</span></h3>
        </div>
        <div className="table-wrap" style={{ maxHeight: 360, overflowY: 'auto' }}>
          <table className="data-table">
            <thead><tr><th>시각</th><th>PC</th><th>구분</th><th>내용</th><th>상태</th><th>처리 · 사유</th></tr></thead>
            <tbody>
              {history.map((g) => (
                <tr key={`g${g.id}`}>
                  <td className="ts">{fmtTs(g.created_at)}</td>
                  <td><strong>{g.hostname}</strong>{g.user && <div className="cell-sub">{g.user}</div>}</td>
                  <td>{SOURCE_LABEL[g.source]}</td>
                  <td>{GRANT_LABEL[g.mode]} · {durLabel(g.minutes)}{g.reason && <div className="cell-sub">{g.reason}</div>}</td>
                  <td><span className={`badge ${STATE_LABEL[g.state].cls}`}>{STATE_LABEL[g.state].text}</span></td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>{g.decided_by || '-'}{g.note && <div>{g.note}</div>}</td>
                </tr>
              ))}
              {codes.map((c) => (
                <tr key={`c${c.id}`}>
                  <td className="ts">{fmtTs(c.issued_at)}</td>
                  <td><strong>{c.hostname}</strong></td>
                  <td>오프라인 코드 발급</td>
                  <td>{GRANT_LABEL[c.mode]} · {durLabel(c.minutes)}<div className="cell-sub">{c.reason}</div></td>
                  <td><span className={`badge ${c.state === 'used' ? 'badge-ok' : c.state === 'expired' ? '' : 'badge-warn'}`}>
                    {c.state === 'used' ? `사용 ${fmtTs(c.used_at)}` : c.state === 'expired' ? '미사용 만료' : '미사용'}</span></td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>{c.issued_by}</td>
                </tr>
              ))}
              {history.length + codes.length === 0 && <tr><td colSpan={6} className="empty-cell">이력이 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
