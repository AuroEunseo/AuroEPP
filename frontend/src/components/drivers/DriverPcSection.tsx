import React, { useCallback, useEffect, useState } from 'react';
import { Cpu, Lock, RefreshCw } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { ACTION_STATE, DrvAction, Rollback, fmtTs } from './drvUtil';

interface PcDrv {
  drv: boolean;
  ts: number | null;
  total: number;
  inbox: number;
  devices: { device_id: string; name: string; cls: string; ver: string; date: string; provider: string; signed: boolean;
    problem: number; problem_label: string; pin: { id: number; ver: string } | null; rollback: Rollback | null }[];
  actions: DrvAction[];
}

/** PC 상세: 드라이버 (문제 장치 · 타사 드라이버 · 고정 · 롤백 이력, v3.0 P4) */
export const DriverPcSection: React.FC<{ machineId: string; refreshKey?: unknown }> = ({ machineId, refreshKey }) => {
  const [d, setD] = useState<PcDrv | null>(null);
  const load = useCallback(async () => {
    try {
      setD(await apiFetch<PcDrv>(`/drivers/pc/${encodeURIComponent(machineId)}`));
    } catch {
      setD(null);
    }
  }, [machineId]);
  useEffect(() => {
    load();
  }, [load, refreshKey]);
  if (!d) return null;
  const probs = d.devices.filter((x) => x.problem && x.problem !== 22);
  const rescan = async () => {
    try {
      await apiFetch('/drivers/scan', { machine_ids: [machineId] });
      alert('다시 수집을 요청했습니다. 켜진 PC는 1~2분 안에 반영됩니다.');
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  return (
    <div className="drv-pc-section">
      <h4 style={{ margin: '0 0 10px', fontSize: 13.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
        <Cpu size={14} /> 드라이버
        {d.drv && <button className="btn btn-ghost" style={{ marginLeft: 'auto', fontSize: 11.5 }} onClick={rescan}><RefreshCw size={11} /> 다시 수집</button>}
      </h4>
      {!d.drv && <div style={{ fontSize: 12, color: '#f59e0b', marginBottom: 8 }}>에이전트 1.7 미만: 드라이버 인벤토리·롤백·버전 고정을 지원하지 않습니다.</div>}
      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
        {d.ts ? `장치 ${d.total}개 (Windows 기본 ${d.inbox}개) · 문제 ${probs.length}개 · 수집 ${fmtTs(d.ts)}` : '보고된 인벤토리가 없습니다.'}
      </div>
      {d.devices.length > 0 && (
        <div className="table-wrap" style={{ maxHeight: 260, overflowY: 'auto' }}>
          <table className="data-table" style={{ fontSize: 12 }}>
            <thead><tr><th>장치</th><th>버전</th><th>상태</th></tr></thead>
            <tbody>
              {d.devices.slice(0, 40).map((x) => (
                <tr key={x.device_id}>
                  <td>{x.name}<div className="cell-sub">{x.cls} · {x.provider}</div></td>
                  <td className="mono">{x.ver || '-'}<div className="cell-sub">{x.date}</div></td>
                  <td>
                    {x.problem ? <span className={`badge ${x.problem === 22 ? '' : 'badge-danger'}`}>{x.problem_label}</span> : <span className="cell-sub">정상</span>}
                    {!x.signed && x.ver && <span className="badge badge-danger" style={{ marginLeft: 4 }}>서명 없음</span>}
                    {x.pin && <div className="cell-sub"><Lock size={10} /> {x.pin.ver} 고정</div>}
                    {x.rollback && <div className="cell-sub">롤백 가능 → {x.rollback.to_ver}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {d.actions.length > 0 && (
        <div className="cell-sub" style={{ marginTop: 8 }}>
          최근 롤백: {d.actions.slice(0, 3).map((a) => `${a.device_name} ${a.from_ver}→${a.to_ver} (${ACTION_STATE[a.state].text})`).join(' · ')}
        </div>
      )}
    </div>
  );
};
