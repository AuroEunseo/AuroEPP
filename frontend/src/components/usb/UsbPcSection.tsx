import React, { useCallback, useEffect, useState } from 'react';
import { Usb } from 'lucide-react';
import { apiFetch } from '../../api';
import { fmtTs, modeClass, modeLabel, StorageMode } from '../../utils/deviceSecurity';
import { GRANT_LABEL, SOURCE_LABEL, STATE_LABEL, UsbGrantRow, durLabel, remainLabel } from './usbUtil';

interface PcUsb {
  ring: string;
  ring_mode: StorageMode;
  base: StorageMode;
  effective: StorageMode;
  exception: boolean;
  usb2: boolean;
  allow: { id: string; vid: string; pid: string; serial: string; mode: string; label: string }[];
  grants: UsbGrantRow[];
  state: { devices?: { label: string; decision: string; why?: string; vid?: string; pid?: string }[] } | null;
  state_ts: number | null;
}

const DECISION: Record<string, { text: string; cls: string }> = {
  allowed: { text: '허용', cls: 'badge-ok' },
  readonly: { text: '읽기 전용', cls: 'badge-warn' },
  blocked: { text: '차단', cls: 'badge-danger' },
};

/** PC 상세: USB 저장매체 (적용 근거 · 연결된 장치 판정 · 임시 허용 이력, v3.0 P3) */
export const UsbPcSection: React.FC<{ machineId: string; refreshKey?: unknown }> = ({ machineId, refreshKey }) => {
  const [d, setD] = useState<PcUsb | null>(null);
  const load = useCallback(async () => {
    try {
      setD(await apiFetch<PcUsb>(`/usb/pc/${encodeURIComponent(machineId)}`));
    } catch {
      setD(null);
    }
  }, [machineId]);
  useEffect(() => {
    load();
  }, [load, refreshKey]);
  if (!d) return null;
  const now = Date.now() / 1000;
  const act = d.grants.filter((g) => g.state === 'active');
  const devices = d.state?.devices || [];
  return (
    <div className="usb-pc-section">
      <h4 style={{ margin: '0 0 10px', fontSize: 13.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
        <Usb size={14} /> USB 저장매체
      </h4>
      {!d.usb2 && (
        <div style={{ fontSize: 12, color: '#f59e0b', marginBottom: 8 }}>
          에이전트 1.6 미만: 그룹 정책·임시 허용만 적용됩니다 (승인 USB·사용 요청·오프라인 코드·변조 감지 미지원).
        </div>
      )}
      <div style={{ fontSize: 12.5, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
        지금 적용: <span className={`badge ${modeClass(d.effective)}`}>{modeLabel(d.effective)}</span>
        <span className="cell-sub">
          {act.length ? `임시 허용 (${SOURCE_LABEL[act[0].source]}) · ` : ''}
          {d.exception ? `PC 예외 '${modeLabel(d.base)}'` : `그룹 ${d.ring} 정책 '${modeLabel(d.ring_mode)}'`}
          {d.allow.length ? ` · 승인 USB ${d.allow.length}개` : ''}
        </span>
      </div>
      {act.map((g) => (
        <div key={g.id} className="cell-sub" style={{ color: '#d97706', marginBottom: 4 }}>
          임시 {GRANT_LABEL[g.mode]} · {remainLabel((g.end || 0) - now)} (~ {fmtTs(g.end)}) · {g.reason || '-'}
        </div>
      ))}
      {devices.length > 0 && (
        <div className="table-wrap" style={{ marginTop: 6 }}>
          <table className="data-table" style={{ fontSize: 12 }}>
            <thead><tr><th>연결된 장치</th><th>VID:PID</th><th>판정</th><th>근거</th></tr></thead>
            <tbody>
              {devices.map((x, i) => (
                <tr key={i}>
                  <td>{x.label}</td>
                  <td className="mono">{x.vid ? `${x.vid}:${x.pid}` : '-'}</td>
                  <td><span className={`badge ${DECISION[x.decision]?.cls || ''}`}>{DECISION[x.decision]?.text || x.decision}</span></td>
                  <td className="cell-sub" style={{ display: 'table-cell' }}>
                    {x.why?.startsWith('allowlist') ? '승인 USB' : x.why === 'grant' ? '임시 허용' : x.why === 'class' ? '휴대 기기 정책' : '정책'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="cell-sub" style={{ marginTop: 4 }}>보고 {fmtTs(d.state_ts)}</div>
        </div>
      )}
      {d.grants.length > 0 && (
        <div className="cell-sub" style={{ marginTop: 8 }}>
          최근 임시 허용·요청:{' '}
          {d.grants.slice(0, 5).map((g) => `${fmtTs(g.created_at).slice(0, -3)} ${SOURCE_LABEL[g.source]} ${GRANT_LABEL[g.mode]} ${durLabel(g.minutes)} (${STATE_LABEL[g.state].text})`).join(' · ')}
        </div>
      )}
    </div>
  );
};
