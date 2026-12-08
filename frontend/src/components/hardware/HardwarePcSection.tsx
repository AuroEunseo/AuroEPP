import React, { useCallback, useEffect, useState } from 'react';
import { MemoryStick, RefreshCw } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { BITLOCKER, DISK_STATUS, SECURE_BOOT, WIN11, fmtGb, fmtTs, tpmBadge } from './hwUtil';

interface PcHw {
  hw: boolean;
  ts: number | null;
  asset_key: string;
  disk_status: string;
  data: any;
  changes: { id: number; kind_label: string; before: string; after: string; detected_at: number; acked_at: number | null }[];
}

const B: React.FC<{ b: { text: string; cls: string } }> = ({ b }) => <span className={`badge ${b.cls}`}>{b.text}</span>;

/** PC 상세: 하드웨어 (자산 정보 · 디스크 건강 · 보안 상태 · 최근 부품 변경, v3.0 P5) */
export const HardwarePcSection: React.FC<{ machineId: string; refreshKey?: unknown }> = ({ machineId, refreshKey }) => {
  const [d, setD] = useState<PcHw | null>(null);
  const load = useCallback(async () => {
    try {
      setD(await apiFetch<PcHw>(`/hardware/pc/${encodeURIComponent(machineId)}`));
    } catch {
      setD(null);
    }
  }, [machineId]);
  useEffect(() => {
    load();
  }, [load, refreshKey]);
  if (!d) return null;
  const rescan = async () => {
    try {
      await apiFetch('/hardware/scan', { machine_ids: [machineId] });
      alert('다시 수집을 요청했습니다. 켜진 PC는 1~2분 안에 반영됩니다.');
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const x = d.data;
  const s = x?.system || {};
  const sec = x?.security || {};
  return (
    <div className="drv-pc-section">
      <h4 style={{ margin: '0 0 10px', fontSize: 13.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
        <MemoryStick size={14} /> 하드웨어
        {d.hw && <button className="btn btn-ghost" style={{ marginLeft: 'auto', fontSize: 11.5 }} onClick={rescan}><RefreshCw size={11} /> 다시 수집</button>}
      </h4>
      {!d.hw && <div style={{ fontSize: 12, color: '#f59e0b', marginBottom: 8 }}>에이전트 1.8 미만: 디스크 건강·보안 상태·부품 변경 감지를 지원하지 않습니다.</div>}
      {!x ? <div className="cell-sub">보고된 하드웨어 정보가 없습니다.</div> : (
        <>
          <div className="hw-kv">
            <span>모델</span><b>{s.mfr} {s.model}</b>
            <span>자산 키</span><b className="mono">{d.asset_key || '미기록'}</b>
            <span>BIOS</span><b>{s.bios_version || '-'} <span className="cell-sub">({s.bios_date || '-'})</span></b>
            <span>CPU</span><b>{x.cpu?.name || '-'} <span className="cell-sub">{x.cpu?.cores}코어/{x.cpu?.threads}스레드</span></b>
            <span>메모리</span><b>{x.ram?.total_gb}GB <span className="cell-sub">{(x.ram?.slots || []).map((m: any) => `${m.slot} ${m.gb}GB`).join(' · ')}</span></b>
            <span>보안</span>
            <span style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
              <B b={tpmBadge(sec.tpm?.present ? (sec.tpm.enabled ? sec.tpm.version || 'on' : 'off') : 'none')} />
              <span className="cell-sub">Secure Boot</span><B b={SECURE_BOOT[sec.secure_boot] || SECURE_BOOT.unknown} />
              <span className="cell-sub">BitLocker</span><B b={BITLOCKER[sec.bitlocker] || BITLOCKER.unknown} />
              <B b={WIN11[x.win11?.state] || WIN11.unknown} />
            </span>
          </div>
          <div className="table-wrap" style={{ marginTop: 8 }}>
            <table className="data-table" style={{ fontSize: 12 }}>
              <thead><tr><th>디스크</th><th>상태</th><th>마모 · 온도</th></tr></thead>
              <tbody>
                {(x.disks || []).map((k: any, i: number) => (
                  <tr key={i}>
                    <td>{k.model}<div className="cell-sub">{k.media} · {k.bus} · {fmtGb(k.gb)}</div></td>
                    <td><B b={DISK_STATUS[k.status] || DISK_STATUS.unknown} />{k.why && <div className="cell-sub">{k.why}</div>}</td>
                    <td className="mono">{k.wear ?? '-'}% · {k.temp ?? '-'}℃</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="cell-sub" style={{ marginTop: 6 }}>수집 {fmtTs(d.ts)}</div>
          {d.changes.length > 0 && (
            <div className="cell-sub" style={{ marginTop: 6 }}>
              최근 변경: {d.changes.slice(0, 3).map((c) => `${c.kind_label} ${c.before} → ${c.after}${c.acked_at ? '' : ' (미확인)'}`).join(' · ')}
            </div>
          )}
        </>
      )}
    </div>
  );
};
