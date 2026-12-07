import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { DriverInventoryPanel } from '../components/drivers/DriverInventoryPanel';
import { DriverProblemsPanel } from '../components/drivers/DriverProblemsPanel';
import { DriverDeployPanel } from '../components/drivers/DriverDeployPanel';
import { DriverPinsPanel } from '../components/drivers/DriverPinsPanel';
import { DrvSummary, fmtTs } from '../components/drivers/drvUtil';

type Tab = 'inventory' | 'problems' | 'deploy' | 'pins';

/** 드라이버 관리 (v3.0 P4): 인벤토리 · 문제 장치 · INF 배포 · 버전 고정·롤백 */
export const DriversPage: React.FC = () => {
  const { state, showToast, role, openAgent, lastRefreshed } = useConsole();
  const isAdmin = role === 'admin';
  const [tab, setTab] = useState<Tab>('inventory');
  const [sum, setSum] = useState<DrvSummary | null>(null);
  const [rev, setRev] = useState(0);

  const loadSum = useCallback(async () => {
    try {
      setSum(await apiFetch<DrvSummary>('/drivers/summary'));
    } catch {
      /* 요약은 보조 정보 */
    }
  }, []);
  useEffect(() => {
    loadSum();
  }, [loadSum, lastRefreshed]);
  const changed = () => {
    setRev((r) => r + 1);
    loadSum();
  };
  const rescanAll = async () => {
    if (!confirm('관리 중인 모든 PC(에이전트 1.7 이상)에 드라이버 인벤토리를 다시 수집하게 할까요?\n켜진 PC는 1~2분 안에 반영되고, 꺼진 PC는 다음 연결 때 수집합니다.')) return;
    try {
      const r = await apiFetch<{ sent: number; skipped: number }>('/drivers/scan', {});
      showToast(`✓ 다시 수집 요청 ${r.sent}대${r.skipped ? ` (구버전 ${r.skipped}대 제외)` : ''}`);
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const rings = Object.keys(state.policies);
  const openPc = (mid: string) => {
    const a = state.agents.find((x) => x.machine_id === mid);
    if (a) openAgent(a);
  };

  const kpi = (label: string, value: React.ReactNode, sub: string, color: string, go?: Tab) => (
    <div className="glass-card kpi-card" onClick={go ? () => setTab(go) : undefined} style={go ? { cursor: 'pointer' } : undefined}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value mono" style={{ color }}>{value}</span>
      <span className="kpi-sub">{sub}</span>
    </div>
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">드라이버 관리</h2>
          <p className="page-desc">
            PC마다 설치된 장치 드라이버와 문제 장치를 모으고, 서명된 INF 드라이버를 배포하며, 문제가 된 버전은 이전 버전으로 롤백하고
            Windows 업데이트가 덮어쓰지 못하게 고정합니다. 인벤토리는 하루 한 번(바뀐 경우만) 보고됩니다.
          </p>
        </div>
        <button className="btn btn-ghost" onClick={rescanAll}><RefreshCw size={13} /> 전체 다시 수집</button>
      </div>

      <div className="kpi-grid">
        {kpi('보고 PC', `${sum?.reported ?? '–'} / ${sum?.pcs ?? '–'}`, sum?.legacy ? `에이전트 1.7 미만 ${sum.legacy}대` : `마지막 수집 ${fmtTs(sum?.last_ts)}`, 'var(--accent-text)')}
        {kpi('타사 드라이버', `${sum?.models ?? '–'}종`, `장치 ${sum?.third_party ?? '–'}개${sum?.unsigned ? ` · 서명 없음 ${sum.unsigned}` : ''}`, 'var(--text-primary)', 'inventory')}
        {kpi('문제 장치', `${sum?.problems ?? '–'}개`, sum?.problem_pcs ? `PC ${sum.problem_pcs}대 →` : '오류 코드 있는 장치', sum?.problems ? '#f43f5e' : '#10b981', 'problems')}
        {kpi('버전 고정', `${sum?.pins ?? '–'}건`, sum?.pin_drift ? `고정과 다른 장치 ${sum.pin_drift}개 →` : `등록 드라이버 ${sum?.packages ?? 0}개`, sum?.pin_drift ? '#d97706' : 'var(--text-primary)', 'pins')}
      </div>

      <div className="chip-group" style={{ margin: '4px 0 14px' }}>
        {([['inventory', '인벤토리'], ['problems', `문제 장치${sum?.problems ? ` (${sum.problems})` : ''}`], ['deploy', '드라이버 배포'],
          ['pins', '버전 고정 · 롤백']] as [Tab, string][]).map(([k, l]) => (
          <button key={k} className={`chip ${tab === k ? 'on' : ''} ${k === 'problems' && sum?.problems ? 'attn' : ''}`} onClick={() => setTab(k)}>{l}</button>
        ))}
      </div>

      {tab === 'inventory' && <DriverInventoryPanel isAdmin={isAdmin} refreshKey={rev} onChanged={changed} showToast={showToast} />}
      {tab === 'problems' && <DriverProblemsPanel refreshKey={rev} onOpenPc={openPc} />}
      {tab === 'deploy' && <DriverDeployPanel agents={state.agents} rings={rings} isAdmin={isAdmin} refreshKey={rev} onChanged={changed} showToast={showToast} />}
      {tab === 'pins' && <DriverPinsPanel agents={state.agents} rings={rings} isAdmin={isAdmin} refreshKey={rev} onChanged={changed} showToast={showToast} />}
    </>
  );
};
