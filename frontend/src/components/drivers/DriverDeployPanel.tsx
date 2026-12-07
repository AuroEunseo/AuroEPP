import React, { useCallback, useEffect, useState } from 'react';
import { Package, Upload } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { Agent, SoftwarePackage } from '../../types';
import { DrvUpload, fmtTs, uploadDriverZip } from './drvUtil';

interface Props {
  agents: Agent[];
  rings: string[];
  isAdmin: boolean;
  refreshKey: number;
  onChanged: () => void;
  showToast: (m: string) => void;
}

interface StatusRow {
  machine_id: string;
  hostname: string;
  ring: string;
  online: boolean;
  installed: boolean;
  installed_version: string;
  deployment: { status: string; status_label: string; message: string; updated_at: number } | null;
}

const fmtSize = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`);

/** D3 INF 배포: 드라이버 zip 업로드(카탈로그 서명 필수) → 등록 → 그룹·PC 배포 → 인벤토리로 설치 확인 */
export const DriverDeployPanel: React.FC<Props> = ({ agents, rings, isAdmin, refreshKey, onChanged, showToast }) => {
  const [pkgs, setPkgs] = useState<(SoftwarePackage & { installed_count?: number; active_count?: number; failed_count?: number })[]>([]);
  const [pct, setPct] = useState<number | null>(null);
  const [up, setUp] = useState<DrvUpload | null>(null);
  const [meta, setMeta] = useState({ name: '', version: '', publisher: '', notes: '' });
  const [sel, setSel] = useState<number | null>(null);
  const [status, setStatus] = useState<StatusRow[]>([]);
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setPkgs((await apiFetch<{ packages: SoftwarePackage[] }>('/packages?kind=driver')).packages as any);
    } catch (e) {
      alert(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load, refreshKey]);
  const loadStatus = async (pid: number) => {
    setStatus((await apiFetch<{ rows: StatusRow[] }>(`/packages/${pid}/status`)).rows);
  };

  const pick = async (file?: File) => {
    if (!file) return;
    if (!/\.zip$/i.test(file.name)) return alert('INF·SYS·CAT 파일을 묶은 .zip 만 올릴 수 있습니다.');
    setPct(0);
    try {
      const r = await uploadDriverZip(file, setPct);
      setUp(r);
      setMeta({
        name: [r.drv?.provider, r.drv?.cls, '드라이버'].filter(Boolean).join(' ') || file.name.replace(/\.zip$/i, ''),
        version: r.drv?.version || '', publisher: r.drv?.provider || '', notes: '',
      });
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setPct(null);
    }
  };
  const register = async () => {
    if (!up) return;
    setBusy(true);
    try {
      await apiFetch('/packages', { upload_id: up.upload_id, ...meta, install_args: '', uninstall_cmd: '', detect_name: '',
        timeout_min: 30, description: '', self_service: false, self_approval: false });
      showToast(`✓ 드라이버 등록: ${meta.name} ${meta.version}`);
      setUp(null);
      load();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const deploy = async (p: SoftwarePackage) => {
    const ids = target.startsWith('ring:')
      ? agents.filter((a) => a.ring === target.slice(5)).map((a) => a.machine_id)
      : target ? [target] : [];
    if (!ids.length) return alert('배포할 그룹 또는 PC를 고르세요.');
    if (!confirm(`${p.name} ${p.version} 을(를) ${ids.length}대에 설치합니다.\n카탈로그 서명을 PC에서 다시 확인한 뒤 pnputil 로 설치하며, 장치가 잠시 다시 시작될 수 있습니다. 계속할까요?`)) return;
    setBusy(true);
    try {
      const r = await apiFetch<{ sent: number; queued: string[]; skipped: string[] }>(`/packages/${p.id}/deploy`, { machine_ids: ids, action: 'install' });
      showToast(`✓ 배포 요청 — 즉시 ${r.sent}대 · 다음 연결 시 ${r.queued.length}대${r.skipped.length ? ` · 진행 중 ${r.skipped.length}대` : ''}`);
      loadStatus(p.id);
      load();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {isAdmin && (
        <section className="glass-card panel">
          <div className="panel-header">
            <h3 className="panel-title"><Upload size={15} style={{ color: 'var(--accent-text)' }} /><span>드라이버 등록</span></h3>
            <span className="page-desc">INF · SYS · CAT 을 묶은 zip. 카탈로그 서명이 없거나 손상된 묶음은 등록하지 않습니다</span>
          </div>
          {!up && (
            <label className="btn btn-primary" style={{ display: 'inline-flex', gap: 6 }}>
              <Upload size={13} /> {pct === null ? '드라이버 zip 선택' : `업로드 중 ${pct}%`}
              <input type="file" accept=".zip" style={{ display: 'none' }} onChange={(e) => pick(e.target.files?.[0])} />
            </label>
          )}
          {up && (
            <div className="drv-upload">
              <div className="cell-sub">
                {up.filename} · {fmtSize(up.size)} · INF {up.drv?.infs.join(', ')} · 카탈로그 {up.drv?.cats}개 · 서명 {up.sig_label || '확인 불가'}
                {up.sig_signer && ` (${up.sig_signer.slice(0, 60)})`}
              </div>
              <div className="usb-inline-form" style={{ marginTop: 8 }}>
                <input className="input-dark" placeholder="이름" value={meta.name} onChange={(e) => setMeta({ ...meta, name: e.target.value })} />
                <input className="input-dark mono" placeholder="버전 (INF DriverVer)" value={meta.version} onChange={(e) => setMeta({ ...meta, version: e.target.value })} />
                <input className="input-dark" placeholder="제공자 (설치 확인에 사용)" value={meta.publisher} onChange={(e) => setMeta({ ...meta, publisher: e.target.value })} />
                <button className="btn btn-primary" disabled={busy || !meta.name.trim()} onClick={register}>등록</button>
                <button className="btn btn-ghost" onClick={() => setUp(null)}>취소</button>
              </div>
              {up.sig_status !== 'valid' && (
                <p className="page-desc" style={{ color: '#d97706', marginTop: 6 }}>
                  서버에서 서명을 확인하지 못했습니다 (Windows 서버가 아님 등). 각 PC가 설치 직전에 카탈로그 서명을 다시 확인하고, 유효하지 않으면 설치하지 않습니다.
                </p>
              )}
            </div>
          )}
        </section>
      )}

      <section className="glass-card panel">
        <div className="panel-header">
          <h3 className="panel-title"><Package size={15} style={{ color: 'var(--accent-text)' }} /><span>등록된 드라이버 ({pkgs.length})</span></h3>
          <span className="page-desc">설치 확인은 PC 인벤토리에서 같은 제공자·버전을 쓰는 장치가 있는지로 판단합니다</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>드라이버</th><th>버전</th><th>서명</th><th>설치 PC</th><th>등록</th><th style={{ textAlign: 'right' }}>배포</th></tr></thead>
            <tbody>
              {pkgs.map((p) => (
                <React.Fragment key={p.id}>
                  <tr onClick={() => { setSel(sel === p.id ? null : p.id); if (sel !== p.id) loadStatus(p.id); }} style={{ cursor: 'pointer' }}>
                    <td><strong>{p.name}</strong><div className="cell-sub">{p.publisher} · {p.filename}</div></td>
                    <td className="mono">{p.version}</td>
                    <td><span className={`badge ${p.sig_status === 'valid' ? 'badge-ok' : 'badge-warn'}`}>{p.sig_label || '확인 불가'}</span></td>
                    <td className="mono">{p.installed_count ?? 0}{p.active_count ? <span className="cell-sub"> · 진행 {p.active_count}</span> : null}{p.failed_count ? <span className="cell-sub" style={{ color: '#ef4444' }}> · 실패 {p.failed_count}</span> : null}</td>
                    <td className="cell-sub" style={{ display: 'table-cell' }}>{p.created_by}<div>{fmtTs(p.created_at)}</div></td>
                    <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                      {isAdmin ? (
                        <span style={{ display: 'inline-flex', gap: 6 }}>
                          <select className="select-dark" value={sel === p.id ? target : ''} onChange={(e) => { setSel(p.id); setTarget(e.target.value); loadStatus(p.id); }}>
                            <option value="">대상 선택…</option>
                            {rings.map((r) => <option key={r} value={`ring:${r}`}>그룹 {r}</option>)}
                            {[...agents].sort((a, b) => a.hostname.localeCompare(b.hostname)).map((a) => <option key={a.machine_id} value={a.machine_id}>{a.hostname}</option>)}
                          </select>
                          <button className="btn btn-primary" disabled={busy || sel !== p.id || !target} onClick={() => deploy(p)}>설치</button>
                        </span>
                      ) : <span className="cell-sub">관리자 전용</span>}
                    </td>
                  </tr>
                  {sel === p.id && status.length > 0 && (
                    <tr>
                      <td colSpan={6}>
                        <div className="drv-sub">
                          <table className="data-table" style={{ fontSize: 12 }}>
                            <thead><tr><th>PC</th><th>설치 여부</th><th>마지막 배포</th></tr></thead>
                            <tbody>
                              {status.map((s) => (
                                <tr key={s.machine_id}>
                                  <td><span className={`dot ${s.online ? 'dot-online' : 'dot-offline'}`} /><strong>{s.hostname}</strong> <span className="cell-sub">{s.ring}</span></td>
                                  <td>{s.installed ? <span className="badge badge-ok">설치됨 {s.installed_version}</span> : <span className="cell-sub">없음</span>}</td>
                                  <td className="cell-sub" style={{ display: 'table-cell' }}>
                                    {s.deployment ? `${s.deployment.status_label} · ${fmtTs(s.deployment.updated_at)}${s.deployment.message ? ` · ${s.deployment.message.slice(0, 80)}` : ''}` : '-'}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
              {pkgs.length === 0 && <tr><td colSpan={6} className="empty-cell">등록된 드라이버가 없습니다.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
};
