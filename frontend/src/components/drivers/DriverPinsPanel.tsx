import React, { useCallback, useEffect, useState } from 'react';
import { History, Lock, Trash2 } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { Agent } from '../../types';
import { ACTION_STATE, DrvAction, DrvPin, SCOPE_LABEL, fmtTs } from './drvUtil';

interface Props {
  agents: Agent[];
  rings: string[];
  isAdmin: boolean;
  refreshKey: number;
  onChanged: () => void;
  showToast: (m: string) => void;
}

const EMPTY = { hwid: '', version: '', name: '', scope: 'all', target: '', note: '' };

/** D4 버전 고정 목록 · 롤백 이력 */
export const DriverPinsPanel: React.FC<Props> = ({ agents, rings, isAdmin, refreshKey, onChanged, showToast }) => {
  const [pins, setPins] = useState<DrvPin[]>([]);
  const [acts, setActs] = useState<DrvAction[]>([]);
  const [form, setForm] = useState({ ...EMPTY });

  const load = useCallback(async () => {
    try {
      const [p, a] = await Promise.all([apiFetch<{ rows: DrvPin[] }>('/drivers/pins'), apiFetch<{ rows: DrvAction[] }>('/drivers/actions')]);
      setPins(p.rows);
      setActs(a.rows);
    } catch (e) {
      alert(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const add = async () => {
    try {
      await apiFetch('/drivers/pins', form);
      showToast('✓ 버전 고정 추가 — 대상 PC가 Windows 업데이트의 이 드라이버를 숨깁니다');
      setForm({ ...EMPTY });
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const remove = async (p: DrvPin) => {
    if (!confirm(`${p.name || p.hwid} 고정을 해제할까요?\nWindows 업데이트가 다시 새 드라이버를 설치할 수 있습니다.`)) return;
    try {
      await apiFetch(`/drivers/pins/${p.id}`, undefined, 'DELETE');
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  return (
    <>
      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><Lock size={15} style={{ color: 'var(--accent-text)' }} /><span>버전 고정 ({pins.length})</span></h3>
          <span className="page-desc">고정은 Windows 업데이트의 드라이버 업데이트만 막고 장치 사용은 막지 않습니다 (DRV-2)</span>
        </div>
        {isAdmin && (
          <div className="usb-inline-form" style={{ marginBottom: 12 }}>
            <input className="input-dark mono" placeholder="하드웨어 ID (예: PCI\VEN_10DE&DEV_2504)" value={form.hwid} onChange={(e) => setForm({ ...form, hwid: e.target.value })} />
            <input className="input-dark mono" style={{ maxWidth: 150 }} placeholder="고정 버전" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} />
            <input className="input-dark" style={{ maxWidth: 180 }} placeholder="이름" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            <select className="select-dark" value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value, target: '' })}>
              <option value="all">전체 PC</option><option value="ring">그룹</option><option value="pc">PC</option>
            </select>
            {form.scope !== 'all' && (
              <select className="select-dark" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })}>
                <option value="">선택…</option>
                {form.scope === 'ring' ? rings.map((r) => <option key={r} value={r}>{r}</option>)
                  : [...agents].sort((a, b) => a.hostname.localeCompare(b.hostname)).map((a) => <option key={a.machine_id} value={a.machine_id}>{a.hostname}</option>)}
              </select>
            )}
            <button className="btn btn-primary" disabled={!form.hwid.trim() || (form.scope !== 'all' && !form.target)} onClick={add}>고정</button>
          </div>
        )}
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>장치 · 하드웨어 ID</th><th>고정 버전</th><th>범위</th><th>대상 장치</th><th>등록</th><th /></tr></thead>
            <tbody>
              {pins.map((p) => (
                <tr key={p.id}>
                  <td><strong>{p.name || '(이름 없음)'}</strong><div className="cell-sub mono">{p.hwid}</div>{p.note && <div className="cell-sub">{p.note}</div>}</td>
                  <td className="mono">{p.version || '현재 버전 유지'}</td>
                  <td>{SCOPE_LABEL[p.scope]}{p.scope !== 'all' && <div className="cell-sub">{p.target_label}</div>}</td>
                  <td>{p.devices}대{p.drift > 0 && <span className="badge badge-danger" style={{ marginLeft: 6 }}>고정과 다름 {p.drift}</span>}</td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>{p.created_by}<div>{fmtTs(p.created_at)}</div></td>
                  <td style={{ textAlign: 'right' }}>{isAdmin && <button className="btn btn-ghost" title="고정 해제" onClick={() => remove(p)}><Trash2 size={13} /></button>}</td>
                </tr>
              ))}
              {pins.length === 0 && <tr><td colSpan={6} className="empty-cell">고정한 드라이버가 없습니다. [인벤토리]에서 장치를 펼쳐 버전을 고를 수 있습니다.</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="page-desc" style={{ marginTop: 10 }}>'고정과 다름'은 고정 버전과 다른 드라이버가 설치된 장치입니다 (고정 전부터 다른 버전이었거나 수동 설치). 해당 PC에서 롤백하거나 [드라이버 배포]로 맞추세요.</p>
      </section>

      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><History size={15} style={{ color: 'var(--accent-text)' }} /><span>롤백 이력</span></h3>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>요청</th><th>PC</th><th>장치</th><th>버전</th><th>결과</th></tr></thead>
            <tbody>
              {acts.map((a) => (
                <tr key={a.id}>
                  <td className="ts">{fmtTs(a.created_at)}<div className="cell-sub">{a.created_by}</div></td>
                  <td><strong>{a.hostname}</strong></td>
                  <td>{a.device_name}</td>
                  <td className="mono">{a.from_ver} → {a.to_ver}</td>
                  <td><span className={`badge ${ACTION_STATE[a.state].cls}`}>{ACTION_STATE[a.state].text}</span>{a.msg && <div className="cell-sub">{a.msg}</div>}</td>
                </tr>
              ))}
              {acts.length === 0 && <tr><td colSpan={5} className="empty-cell">롤백 이력이 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
