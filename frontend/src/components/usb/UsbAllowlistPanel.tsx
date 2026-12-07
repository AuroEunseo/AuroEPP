import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Trash2, Usb } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { Agent } from '../../types';
import { fmtTs } from '../../utils/deviceSecurity';
import { GRANT_LABEL, GrantMode, SCOPE_LABEL, UsbAllowRow, takePrefill } from './usbUtil';

interface Props {
  agents: Agent[];
  rings: string[];
  isAdmin: boolean;
  onChanged: () => void;
  showToast: (msg: string) => void;
}

const EMPTY = { vid: '', pid: '', serial: '', label: '', mode: 'allow' as GrantMode, scope: 'all', target: '', note: '' };

/** 승인 USB 목록 (U2): VID·PID·시리얼, 범위(전체·그룹·PC), 모드(허용·읽기 전용) */
export const UsbAllowlistPanel: React.FC<Props> = ({ agents, rings, isAdmin, onChanged, showToast }) => {
  const [rows, setRows] = useState<UsbAllowRow[]>([]);
  const [form, setForm] = useState({ ...EMPTY });
  const [busy, setBusy] = useState(false);
  const [from, setFrom] = useState('');

  const load = useCallback(async () => {
    try {
      setRows((await apiFetch<{ rows: UsbAllowRow[] }>('/usb/allowlist')).rows);
    } catch (e) {
      alert(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    load();
    const p = takePrefill(); // 파일 반출 기록의 [승인 목록에 추가]
    if (p) {
      setForm({ ...EMPTY, vid: p.vid, pid: p.pid, serial: p.serial, label: p.label.slice(0, 64) });
      const host = agents.find((a) => a.machine_id === p.machine_id)?.hostname;
      setFrom(host ? `${host} 연결 기록에서 가져옴` : '연결 기록에서 가져옴');
    }
  }, [load]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = (k: keyof typeof EMPTY, v: string) => setForm((f) => ({ ...f, [k]: v }));
  const add = async () => {
    if (!form.serial && !confirm('시리얼 없이 등록하면 같은 제조사·모델(VID·PID)의 모든 장치가 허용됩니다. 계속할까요?')) return;
    setBusy(true);
    try {
      const r = await apiFetch<{ targets: number }>('/usb/allowlist', form);
      showToast(`✓ 승인 USB 추가 — 대상 PC ${r.targets}대에 바로 반영 (이미 연결된 장치도 다시 판정)`);
      setForm({ ...EMPTY });
      setFrom('');
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const remove = async (r: UsbAllowRow) => {
    if (!confirm(`${r.label || `${r.vid}:${r.pid}`} 을(를) 승인 목록에서 지울까요?\n연결 중인 장치는 정책에 따라 바로 차단·읽기 전용으로 바뀝니다.`)) return;
    try {
      await apiFetch(`/usb/allowlist/${r.id}`, undefined, 'DELETE');
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <h3 className="panel-title"><Usb size={15} style={{ color: 'var(--accent-text)' }} /><span>승인 USB 목록</span></h3>
        <span className="page-desc">등록한 장치는 그룹·PC 정책이 차단이어도 지정한 모드로 쓸 수 있습니다 (USB·SD 디스크 대상)</span>
      </div>
      {isAdmin && (
        <div className="usb-allow-form">
          <label>VID<input className="input-dark mono" maxLength={4} placeholder="0781" value={form.vid} onChange={(e) => set('vid', e.target.value.trim())} /></label>
          <label>PID<input className="input-dark mono" maxLength={4} placeholder="5581" value={form.pid} onChange={(e) => set('pid', e.target.value.trim())} /></label>
          <label className="wide">시리얼 (비우면 같은 모델 전체)<input className="input-dark mono" maxLength={128} placeholder="4C530001230405" value={form.serial} onChange={(e) => set('serial', e.target.value.trim())} /></label>
          <label className="wide">이름<input className="input-dark" maxLength={64} placeholder="보안 USB 01" value={form.label} onChange={(e) => set('label', e.target.value)} /></label>
          <label>모드
            <select className="select-dark" value={form.mode} onChange={(e) => set('mode', e.target.value)}>
              <option value="allow">허용</option><option value="readonly">읽기 전용</option>
            </select>
          </label>
          <label>범위
            <select className="select-dark" value={form.scope} onChange={(e) => setForm((f) => ({ ...f, scope: e.target.value, target: '' }))}>
              <option value="all">전체 PC</option><option value="ring">그룹</option><option value="pc">PC</option>
            </select>
          </label>
          {form.scope !== 'all' && (
            <label className="wide">{form.scope === 'ring' ? '그룹' : 'PC'}
              <select className="select-dark" value={form.target} onChange={(e) => set('target', e.target.value)}>
                <option value="">선택…</option>
                {form.scope === 'ring'
                  ? rings.map((r) => <option key={r} value={r}>{r}</option>)
                  : [...agents].sort((a, b) => a.hostname.localeCompare(b.hostname)).map((a) => <option key={a.machine_id} value={a.machine_id}>{a.hostname}</option>)}
              </select>
            </label>
          )}
          <button className="btn btn-primary" disabled={busy || !form.vid || !form.pid || (form.scope !== 'all' && !form.target)} onClick={add}>
            <Plus size={13} /> 추가
          </button>
          {from && <span className="cell-sub" style={{ alignSelf: 'center' }}>{from}</span>}
        </div>
      )}
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th>장치</th><th>VID:PID</th><th>시리얼</th><th>모드</th><th>범위</th><th>등록</th><th /></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td><strong>{r.label || '이름 없음'}</strong>{r.note && <div className="cell-sub">{r.note}</div>}</td>
                <td className="mono">{r.vid}:{r.pid}</td>
                <td className="mono">{r.serial || <span style={{ color: '#d97706' }}>같은 모델 전체</span>}</td>
                <td><span className={`badge ${r.mode === 'allow' ? 'badge-ok' : 'badge-warn'}`}>{GRANT_LABEL[r.mode]}</span></td>
                <td>{SCOPE_LABEL[r.scope]}{r.scope !== 'all' && <div className="cell-sub">{r.target_label}</div>}</td>
                <td className="cell-sub" style={{ display: 'table-cell' }}>{r.created_by}<div>{fmtTs(r.created_at)}</div></td>
                <td style={{ textAlign: 'right' }}>
                  {isAdmin && <button className="btn btn-ghost" title="삭제" onClick={() => remove(r)}><Trash2 size={13} /></button>}
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={7} className="empty-cell"><Usb size={22} /><div>등록된 승인 USB 가 없습니다. [파일 반출 기록 › 저장장치 연결·차단]에서 장치를 골라 추가할 수 있습니다.</div></td></tr>
            )}
          </tbody>
        </table>
      </div>
      <p className="page-desc" style={{ marginTop: 10 }}>
        VID·PID·시리얼은 에이전트 1.6 이상이 연결 기록에 함께 남깁니다. 승인 목록이 있는 PC는 이동식 디스크를 장치 단위로 막고
        (클래스 전체 차단 대신), 휴대폰(MTP)·CD/DVD 는 그룹 정책을 그대로 따릅니다.
      </p>
    </section>
  );
};
