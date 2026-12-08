import React, { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { HwAssetsPanel, HwChangesPanel, HwDisksPanel, HwSecurityPanel } from '../components/hardware/HwPanels';
import { HwSummary, downloadXlsx, fmtTs } from '../components/hardware/hwUtil';

type Tab = 'assets' | 'disks' | 'security' | 'changes';

/** 하드웨어 자산 (v3.0 P5): 자산 대장 · 디스크 건강 · 보안 상태·Win11 · 부품 변경 이력 · 엑셀 */
export const HardwareAssetsPage: React.FC = () => {
  const { state, showToast, openAgent, lastRefreshed } = useConsole();
  const [tab, setTab] = useState<Tab>('assets');
  const [sum, setSum] = useState<HwSummary | null>(null);
  const [rev, setRev] = useState(0);
  const [busy, setBusy] = useState(false);

  const loadSum = useCallback(async () => {
    try {
      setSum(await apiFetch<HwSummary>('/hardware/summary'));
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
    if (!confirm('관리 중인 모든 PC(에이전트 1.8 이상)에 하드웨어 정보를 다시 수집하게 할까요?\n켜진 PC는 1~2분 안에 반영되고, 꺼진 PC는 다음 연결 때 수집합니다.')) return;
    try {
      const r = await apiFetch<{ sent: number; skipped: number }>('/hardware/scan', {});
      showToast(`✓ 다시 수집 요청 ${r.sent}대${r.skipped ? ` (구버전 ${r.skipped}대 제외)` : ''}`);
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  const exportXlsx = async () => {
    setBusy(true);
    try {
      await downloadXlsx();
      showToast('✓ 자산 대장 엑셀을 내려받았습니다');
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const openPc = (mid: string) => {
    const a = state.agents.find((x) => x.machine_id === mid);
    if (a) openAgent(a);
  };
  const w = sum?.win11;
  const bad = (sum?.disk_warn ?? 0) + (sum?.disk_bad ?? 0);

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
          <h2 className="page-title">하드웨어 자산</h2>
          <p className="page-desc">
            PC마다 모델·BIOS·메인보드 시리얼·CPU·메모리·디스크를 모아 자산 대장을 만들고, 디스크 수명·온도와 TPM·Secure Boot·BitLocker·
            Windows 11 준비도를 보여 줍니다. 메모리·디스크·메인보드가 바뀌면 알리고 확인 처리를 남깁니다. 하루 한 번(바뀐 경우만) 보고됩니다.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-ghost" onClick={rescanAll}><RefreshCw size={13} /> 전체 다시 수집</button>
          <button className="btn btn-primary" onClick={exportXlsx} disabled={busy}><Download size={13} /> {busy ? '만드는 중…' : '엑셀 내보내기'}</button>
        </div>
      </div>

      <div className="kpi-grid">
        {kpi('보고 PC', `${sum?.reported ?? '–'} / ${sum?.pcs ?? '–'}`, sum?.legacy ? `에이전트 1.8 미만 ${sum.legacy}대` : `모델 ${sum?.models ?? '–'}종 · ${fmtTs(sum?.last_ts)}`, 'var(--accent-text)', 'assets')}
        {kpi('디스크 경고', `${bad}대`, bad ? `위험 ${sum?.disk_bad ?? 0} · 경고 ${sum?.disk_warn ?? 0} →` : '마모·온도·오류 이상 없음', bad ? '#f43f5e' : '#10b981', 'disks')}
        {kpi('Windows 11', `${(w?.using ?? 0) + (w?.ready ?? 0)} / ${sum?.reported ?? '–'}`, w?.not_ready ? `요건 미충족 ${w.not_ready}대 →` : `TPM 2.0 ${sum?.tpm2 ?? 0} · BitLocker ${sum?.bl_on ?? 0}`, w?.not_ready ? '#d97706' : 'var(--text-primary)', 'security')}
        {kpi('부품 변경', `${sum?.changes_open ?? '–'}건`, sum?.changes_open ? '확인 대기 →' : '확인할 변경 없음', sum?.changes_open ? '#d97706' : 'var(--text-primary)', 'changes')}
      </div>

      <div className="chip-group" style={{ margin: '4px 0 14px' }}>
        {([['assets', '자산 대장'], ['disks', `디스크 건강${bad ? ` (${bad})` : ''}`], ['security', '보안 상태 · Win11'],
          ['changes', `변경 이력${sum?.changes_open ? ` (${sum.changes_open})` : ''}`]] as [Tab, string][]).map(([k, l]) => (
          <button key={k} className={`chip ${tab === k ? 'on' : ''} ${(k === 'disks' && bad) || (k === 'changes' && sum?.changes_open) ? 'attn' : ''}`} onClick={() => setTab(k)}>{l}</button>
        ))}
      </div>

      {tab === 'assets' && <HwAssetsPanel refreshKey={rev} onOpenPc={openPc} />}
      {tab === 'disks' && <HwDisksPanel refreshKey={rev} onOpenPc={openPc} />}
      {tab === 'security' && <HwSecurityPanel refreshKey={rev} onOpenPc={openPc} />}
      {tab === 'changes' && <HwChangesPanel refreshKey={rev} onChanged={changed} showToast={showToast} onOpenPc={openPc} />}
    </>
  );
};
