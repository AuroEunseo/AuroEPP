import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2 } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import {
  BITLOCKER, DISK_STATUS, HwAsset, HwChange, HwDisk, HwModel, HwSec, SECURE_BOOT, WIN11, fmtGb, fmtTs, tpmBadge,
} from './hwUtil';

const Badge: React.FC<{ b: { text: string; cls: string } }> = ({ b }) => <span className={`badge ${b.cls}`}>{b.text}</span>;

function useLoad<T>(path: string, refreshKey: unknown): [T | null, string, () => void] {
  const [d, setD] = useState<T | null>(null);
  const [err, setErr] = useState('');
  const load = useCallback(async () => {
    try {
      setD(await apiFetch<T>(path));
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, [path]);
  useEffect(() => {
    load();
  }, [load, refreshKey]);
  return [d, err, load];
}

/* ------------------------------------------------------------------ 자산 대장 (H4) */
export const HwAssetsPanel: React.FC<{ refreshKey: unknown; onOpenPc: (mid: string) => void }> = ({ refreshKey, onOpenPc }) => {
  const [d, err] = useLoad<{ items: HwAsset[]; models: HwModel[]; missing: { machine_id: string; hostname: string; agent_ver: string; legacy: boolean }[] }>('/hardware/assets', refreshKey);
  const [q, setQ] = useState('');
  const [model, setModel] = useState('');
  const items = useMemo(() => {
    const k = q.trim().toLowerCase();
    return (d?.items || []).filter((x) => (!model || `${x.mfr}|${x.model}` === model)
      && (!k || [x.hostname, x.asset_key, x.model, x.cpu, x.bios_version, x.ip].some((v) => (v || '').toLowerCase().includes(k))));
  }, [d, q, model]);
  if (err) return <div className="empty-state">{err}</div>;
  if (!d) return <div className="empty-state">불러오는 중…</div>;
  return (
    <>
      <div className="glass-card" style={{ padding: 14, marginBottom: 14 }}>
        <div style={{ fontSize: 13, fontWeight: 700, marginBottom: 8 }}>모델 · BIOS 집계 <span className="cell-sub">모델을 누르면 대장이 걸러집니다</span></div>
        {d.models.length === 0 ? <div className="cell-sub">보고된 PC가 없습니다.</div> : (
          <div className="table-wrap">
            <table className="data-table" style={{ fontSize: 12.5 }}>
              <thead><tr><th>제조사 · 모델</th><th>대수</th><th>BIOS 버전 분포</th><th>디스크 경고</th><th>Win11 가능·사용</th></tr></thead>
              <tbody>
                {d.models.map((m) => {
                  const key = `${m.mfr}|${m.model}`;
                  return (
                    <tr key={key} className={model === key ? 'hw-row-on' : ''} style={{ cursor: 'pointer' }} onClick={() => setModel(model === key ? '' : key)}>
                      <td><b>{m.model || '(모델 미기록)'}</b><div className="cell-sub">{m.mfr}</div></td>
                      <td className="mono">{m.count}</td>
                      <td>{m.bios.map((b, i) => <span key={b.ver} className={`drv-ver ${i === 0 ? 'top' : ''}`} style={{ marginRight: 4 }}>{b.ver} <b>×{b.count}</b></span>)}</td>
                      <td>{m.warn ? <span className="badge badge-warn">{m.warn}대</span> : <span className="cell-sub">-</span>}</td>
                      <td className="mono">{m.w11_ready} / {m.count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="drv-sub-bar">
        <input className="input-dark" placeholder="PC 이름 · 자산 키 · 모델 · CPU · BIOS · IP 검색" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 320 }} />
        {model && <button className="chip on" onClick={() => setModel('')}>{model.split('|')[1]} ✕</button>}
        <span style={{ marginLeft: 'auto' }}>{items.length}대</span>
      </div>
      <div className="table-wrap">
        <table className="data-table" style={{ fontSize: 12.5 }}>
          <thead><tr><th>PC</th><th>자산 키 (메인보드 S/N)</th><th>모델 · BIOS</th><th>CPU · RAM</th><th>디스크</th><th>수집</th></tr></thead>
          <tbody>
            {items.map((x) => (
              <tr key={x.machine_id} style={{ cursor: 'pointer' }} onClick={() => onOpenPc(x.machine_id)}>
                <td><b>{x.hostname}</b><div className="cell-sub">{x.ring} · {x.ip || '-'}</div></td>
                <td className="mono">{x.asset_key || <span className="cell-sub">미기록</span>}
                  {x.dup_key && <span className="badge badge-warn" style={{ marginLeft: 4 }} title="다른 PC와 자산 키가 같습니다 (보드 교체·복제 확인)">중복</span>}
                  {x.asset_key && x.asset_key !== x.board_serial && <div className="cell-sub">BIOS S/N 사용</div>}</td>
                <td>{x.model}<div className="cell-sub">{x.mfr} · BIOS {x.bios || '-'}</div></td>
                <td>{x.cpu || '-'}<div className="cell-sub">{x.cores}코어 · RAM {x.ram_gb}GB ({x.ram_slots}슬롯)</div></td>
                <td><Badge b={DISK_STATUS[x.disk_status] || DISK_STATUS.unknown} /><div className="cell-sub">{x.disk_text || '-'}</div></td>
                <td style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{fmtTs(x.collected_at)}</td>
              </tr>
            ))}
            {items.length === 0 && <tr><td colSpan={6} className="empty-state">조건에 맞는 PC가 없습니다.</td></tr>}
          </tbody>
        </table>
      </div>
      {d.missing.length > 0 && (
        <div className="cell-sub" style={{ marginTop: 10 }}>
          미수집 {d.missing.length}대: {d.missing.slice(0, 8).map((m) => `${m.hostname}${m.legacy ? ` (에이전트 ${m.agent_ver || '?'} → 1.8 필요)` : ''}`).join(', ')}{d.missing.length > 8 ? ' …' : ''}
        </div>
      )}
    </>
  );
};

/* ------------------------------------------------------------------ 디스크 건강 (H1) */
export const HwDisksPanel: React.FC<{ refreshKey: unknown; onOpenPc: (mid: string) => void }> = ({ refreshKey, onOpenPc }) => {
  const [d, err] = useLoad<{ items: HwDisk[] }>('/hardware/disks', refreshKey);
  const [only, setOnly] = useState(false);
  if (err) return <div className="empty-state">{err}</div>;
  if (!d) return <div className="empty-state">불러오는 중…</div>;
  const rows = only ? d.items.filter((x) => x.status === 'warning' || x.status === 'unhealthy') : d.items;
  const bad = d.items.filter((x) => x.status === 'warning' || x.status === 'unhealthy').length;
  return (
    <>
      <div className="drv-sub-bar">
        <button className={`chip ${!only ? 'on' : ''}`} onClick={() => setOnly(false)}>전체 {d.items.length}</button>
        <button className={`chip ${only ? 'on' : ''} ${bad ? 'attn' : ''}`} onClick={() => setOnly(true)}>경고·위험 {bad}</button>
        <span style={{ marginLeft: 'auto' }}>판정: 마모율 80% 이상 · 온도 70℃ 이상 · Windows 상태 경고 → 경고 / 복구 안 된 오류·Windows 비정상 → 위험</span>
      </div>
      <div className="table-wrap">
        <table className="data-table" style={{ fontSize: 12.5 }}>
          <thead><tr><th>PC</th><th>디스크</th><th>상태</th><th>마모율</th><th>온도</th><th>사용 시간</th><th>오류</th></tr></thead>
          <tbody>
            {rows.map((x, i) => (
              <tr key={`${x.machine_id}-${x.serial}-${i}`} style={{ cursor: 'pointer' }} onClick={() => onOpenPc(x.machine_id)}>
                <td><b>{x.hostname}</b></td>
                <td>{x.model}<div className="cell-sub">{x.media || '-'} · {x.bus} · {fmtGb(x.gb)} · S/N {x.serial || '-'}</div></td>
                <td><Badge b={DISK_STATUS[x.status] || DISK_STATUS.unknown} />{x.why && <div className="cell-sub">{x.why}</div>}</td>
                <td>{x.wear == null ? <span className="cell-sub">-</span> : (
                  <div style={{ minWidth: 90 }}>
                    <div className="mono" style={{ fontSize: 12 }}>{x.wear}%</div>
                    <div style={{ height: 5, borderRadius: 3, background: 'var(--border-subtle)', overflow: 'hidden' }}>
                      <div style={{ width: `${Math.min(100, x.wear)}%`, height: '100%', background: x.wear >= 80 ? '#f43f5e' : x.wear >= 50 ? '#d97706' : '#10b981' }} />
                    </div>
                  </div>)}</td>
                <td className="mono" style={{ color: (x.temp ?? 0) >= 70 ? '#f43f5e' : undefined }}>{x.temp == null ? '-' : `${x.temp}℃`}</td>
                <td className="mono">{x.hours == null ? '-' : `${x.hours.toLocaleString()}h`}</td>
                <td className="mono" style={{ color: x.errors ? '#f43f5e' : undefined }}>{x.errors}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={7} className="empty-state">{only ? '경고·위험 디스크가 없습니다.' : '보고된 디스크가 없습니다.'}</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="cell-sub" style={{ marginTop: 8 }}>USB·SD 등 이동식 디스크는 제외합니다 (저장장치 정책에서 관리). 온도·사용 시간은 정기 수집 때만 갱신됩니다.</div>
    </>
  );
};

/* ------------------------------------------------------------------ 보안 상태 · Win11 (H2) */
export const HwSecurityPanel: React.FC<{ refreshKey: unknown; onOpenPc: (mid: string) => void }> = ({ refreshKey, onOpenPc }) => {
  const [d, err] = useLoad<{ items: HwSec[] }>('/hardware/security', refreshKey);
  const [f, setF] = useState<'' | 'not_ready' | 'bl_off' | 'no_tpm2'>('');
  if (err) return <div className="empty-state">{err}</div>;
  if (!d) return <div className="empty-state">불러오는 중…</div>;
  const test = {
    '': () => true,
    not_ready: (x: HwSec) => x.win11 === 'not_ready',
    bl_off: (x: HwSec) => x.bitlocker !== 'on',
    no_tpm2: (x: HwSec) => !x.tpm.startsWith('2'),
  } as const;
  const rows = d.items.filter(test[f]);
  return (
    <>
      <div className="drv-sub-bar">
        {([['', '전체'], ['not_ready', 'Win11 요건 미충족'], ['bl_off', 'BitLocker 꺼짐'], ['no_tpm2', 'TPM 2.0 아님']] as [typeof f, string][]).map(([k, l]) => (
          <button key={k} className={`chip ${f === k ? 'on' : ''}`} onClick={() => setF(k)}>{l} {d.items.filter(test[k]).length}</button>
        ))}
        <span style={{ marginLeft: 'auto' }}>조회 전용 — 이 화면에서 설정을 바꾸지 않습니다.</span>
      </div>
      <div className="table-wrap">
        <table className="data-table" style={{ fontSize: 12.5 }}>
          <thead><tr><th>PC</th><th>TPM</th><th>Secure Boot</th><th>BitLocker (시스템 드라이브)</th><th>Windows 11</th></tr></thead>
          <tbody>
            {rows.map((x) => (
              <tr key={x.machine_id} style={{ cursor: 'pointer' }} onClick={() => onOpenPc(x.machine_id)}>
                <td><b>{x.hostname}</b><div className="cell-sub">{x.model} · {x.os}</div></td>
                <td><Badge b={tpmBadge(x.tpm)} /></td>
                <td><Badge b={SECURE_BOOT[x.secure_boot] || SECURE_BOOT.unknown} /></td>
                <td><Badge b={BITLOCKER[x.bitlocker] || BITLOCKER.unknown} /></td>
                <td><Badge b={WIN11[x.win11] || WIN11.unknown} />{x.fails.length > 0 && <div className="cell-sub">미충족: {x.fails.join(', ')}</div>}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={5} className="empty-state">해당하는 PC가 없습니다.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
};

/* ------------------------------------------------------------------ 변경 이력 (H3) */
export const HwChangesPanel: React.FC<{ refreshKey: unknown; onChanged: () => void; showToast: (m: string) => void; onOpenPc: (mid: string) => void }> = ({ refreshKey, onChanged, showToast, onOpenPc }) => {
  const [openOnly, setOpenOnly] = useState(true);
  const [d, err, reload] = useLoad<{ items: HwChange[] }>(`/hardware/changes${openOnly ? '?open_only=true' : ''}`, refreshKey);
  const [sel, setSel] = useState<number[]>([]);
  useEffect(() => setSel([]), [d]);
  if (err) return <div className="empty-state">{err}</div>;
  if (!d) return <div className="empty-state">불러오는 중…</div>;
  const open = d.items.filter((x) => !x.acked_at);
  const ack = async (ids: number[]) => {
    const note = prompt(`${ids.length}건을 확인 처리합니다. 메모(선택, 예: 증설 승인 #123)`, '');
    if (note === null) return;
    try {
      const r = await apiFetch<{ acked: number }>('/hardware/changes/ack', { ids, note });
      showToast(`✓ ${r.acked}건 확인 처리`);
      reload();
      onChanged();
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const toggle = (id: number) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  return (
    <>
      <div className="drv-sub-bar">
        <button className={`chip ${openOnly ? 'on' : ''}`} onClick={() => setOpenOnly(true)}>미확인</button>
        <button className={`chip ${!openOnly ? 'on' : ''}`} onClick={() => setOpenOnly(false)}>전체 이력</button>
        {open.length > 0 && (
          <button className="btn btn-primary" style={{ marginLeft: 'auto', fontSize: 12 }} disabled={!sel.length} onClick={() => ack(sel)}>
            <CheckCircle2 size={12} /> 선택 {sel.length}건 확인 처리
          </button>
        )}
      </div>
      <div className="table-wrap">
        <table className="data-table" style={{ fontSize: 12.5 }}>
          <thead><tr>
            <th style={{ width: 28 }}>{open.length > 0 && <input type="checkbox" checked={sel.length === open.length} onChange={(e) => setSel(e.target.checked ? open.map((x) => x.id) : [])} />}</th>
            <th>감지</th><th>PC</th><th>구분</th><th>이전 → 이후</th><th>확인</th>
          </tr></thead>
          <tbody>
            {d.items.map((x) => (
              <tr key={x.id}>
                <td>{!x.acked_at && <input type="checkbox" checked={sel.includes(x.id)} onChange={() => toggle(x.id)} />}</td>
                <td style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{fmtTs(x.detected_at)}</td>
                <td><a className="link" onClick={() => onOpenPc(x.machine_id)}>{x.hostname}</a></td>
                <td><span className={`badge ${x.alert ? 'badge-warn' : ''}`}>{x.kind_label}</span>{!x.alert && <div className="cell-sub">이력만</div>}</td>
                <td><span className="cell-sub">{x.before}</span><div>→ <b>{x.after}</b></div></td>
                <td>{x.acked_at ? <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{x.acked_by} · {fmtTs(x.acked_at)}{x.note && <div>{x.note}</div>}</div>
                  : <button className="btn btn-ghost" style={{ fontSize: 11.5 }} onClick={() => ack([x.id])}>확인</button>}</td>
              </tr>
            ))}
            {d.items.length === 0 && <tr><td colSpan={6} className="empty-state">{openOnly ? '확인할 변경이 없습니다.' : '기록된 변경이 없습니다.'}</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="cell-sub" style={{ marginTop: 8 }}>메모리·디스크·메인보드·CPU 변경은 알림을 보내고, BIOS 버전 변경은 이력만 남깁니다. 설치 후 첫 보고는 기준값으로 저장합니다.</div>
    </>
  );
};
