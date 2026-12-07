import React, { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { DrvProblem, fmtTs } from './drvUtil';

/** D2 문제 장치: 장치 관리자 오류 코드가 있는 장치 (사용 안 함은 제외) */
export const DriverProblemsPanel: React.FC<{ refreshKey: number; onOpenPc: (mid: string) => void }> = ({ refreshKey, onOpenPc }) => {
  const [rows, setRows] = useState<DrvProblem[]>([]);
  useEffect(() => {
    apiFetch<{ rows: DrvProblem[] }>('/drivers/problems').then((r) => setRows(r.rows)).catch((e) => alert(errorMessage(e)));
  }, [refreshKey]);
  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <h3 className="panel-title"><AlertTriangle size={15} style={{ color: '#ef4444' }} /><span>문제 장치 ({rows.length})</span></h3>
        <span className="page-desc">새로 생기면 '문제 장치 발생' 알림 · 해결되면 다음 수집 때 목록에서 빠짐 · '사용 안 함'(코드 22)은 제외</span>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th>PC</th><th>장치</th><th>오류</th><th>드라이버</th><th>발생</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.machine_id}|${r.device_id}`}>
                <td><a className="link" onClick={() => onOpenPc(r.machine_id)}><strong>{r.hostname}</strong></a></td>
                <td>{r.name || '(이름 없음)'}<div className="cell-sub mono">{r.hwid || r.device_id}</div></td>
                <td><span className="badge badge-danger">코드 {r.code}</span><div className="cell-sub">{r.label}</div></td>
                <td className="mono">{r.ver || '없음'}<div className="cell-sub">{r.provider}</div></td>
                <td className="ts">{fmtTs(r.since)}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={5} className="empty-cell">문제 장치가 없습니다.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
};
