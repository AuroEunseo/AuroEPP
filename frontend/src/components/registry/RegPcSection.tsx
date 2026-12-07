import React, { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ApiError, apiFetch, errorMessage } from '../../api';
import { PolicyItem, RegCompRow } from '../../types';
import { RegItemEditor } from './RegItemEditor';
import { COMP_LABEL } from './regUtil';

interface Props {
  machineId: string;
  hostname: string;
  isAdmin: boolean;
  reg2?: boolean;
  compliance: RegCompRow[];
  pcItems: PolicyItem[];
  onSaved: () => void;
}

/** PC 상세: 레지스트리 정책 준수 현황 + PC 전용 정책 (그룹 정책 위에 덮어씀, v3.0 P2) */
export const RegPcSection: React.FC<Props> = ({ machineId, hostname, isAdmin, reg2, compliance, pcItems, onSaved }) => {
  const [draft, setDraft] = useState<PolicyItem[]>(pcItems);
  const [loaded, setLoaded] = useState(JSON.stringify(pcItems));
  const saved = JSON.stringify(pcItems);
  useEffect(() => {
    if (saved !== loaded) {
      setDraft(pcItems);
      setLoaded(saved);
    }
  }, [saved, loaded, pcItems]);
  const dirty = JSON.stringify(draft) !== saved;
  const bad = compliance.filter((c) => c.state !== 'compliant');

  const save = async (confirm_risky = false): Promise<void> => {
    try {
      const r = await apiFetch<{ skipped_on_agent: number }>(`/reg/pc/${encodeURIComponent(machineId)}`, { items: draft, confirm_risky }, 'PUT');
      if (r.skipped_on_agent) alert(`이 PC의 에이전트가 구버전이라 정책 항목 ${r.skipped_on_agent}개는 적용되지 않습니다 (에이전트 1.5 이상 필요).`);
      onSaved();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.data?.code === 'RISKY_POLICY') {
        const list = (e.data.items || []).map((x: string) => `  • ${x}`).join('\n');
        if (window.confirm(`${e.message}\n\n${list}\n\n이 값을 ${hostname} 에 배포할까요?`)) return save(true);
        return;
      }
      alert(errorMessage(e));
    }
  };

  return (
    <div className="reg-pc-section">
      <h4 style={{ margin: '0 0 10px', fontSize: 13.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
        <ShieldCheck size={14} /> 레지스트리 정책 준수 · PC 전용 정책
      </h4>
      {!reg2 && (
        <div style={{ fontSize: 12, color: '#f59e0b', marginBottom: 8 }}>
          에이전트 1.5 미만: 준수 현황 보고·HKCU·새 형식 항목·값 조회를 지원하지 않습니다 (이전 형식 정책만 적용).
        </div>
      )}
      <div style={{ fontSize: 12, marginBottom: 8, color: 'var(--text-secondary)' }}>
        {compliance.length
          ? `정책 ${compliance.length}개 중 준수 ${compliance.length - bad.length}개${bad.length ? ` · 확인 필요 ${bad.length}개` : ''}`
          : '보고된 준수 현황이 없습니다.'}
      </div>
      {bad.length > 0 && (
        <div className="table-wrap" style={{ marginBottom: 12 }}>
          <table className="data-table" style={{ fontSize: 12 }}>
            <thead><tr><th>정책 값</th><th>상태</th><th>내용</th></tr></thead>
            <tbody>
              {bad.map((c) => (
                <tr key={c.key}>
                  <td className="mono" style={{ wordBreak: 'break-all' }}>{c.hive}\{c.path}\{c.name}</td>
                  <td><span className={`badge ${COMP_LABEL[c.state].cls}`}>{COMP_LABEL[c.state].text}</span></td>
                  <td style={{ color: 'var(--text-secondary)' }}>
                    {c.msg || (c.state === 'reapplied' ? `24시간 안에 ${c.drifts}번 바뀌어 되돌림` : c.state === 'pending' ? '로그인한 사용자 없음' : '-')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div style={{ fontSize: 12, fontWeight: 700, margin: '6px 0' }}>PC 전용 정책 ({draft.length}개) — 같은 값이면 그룹 정책보다 우선</div>
      <RegItemEditor items={draft} onChange={setDraft} readOnly={!isAdmin} emptyText="PC 전용 정책이 없습니다 (그룹 정책만 적용)." />
      {isAdmin && (
        <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
          <button className="btn btn-primary" disabled={!dirty} onClick={() => save()}>PC 전용 정책 저장 및 배포</button>
          {dirty && <button className="btn btn-ghost" onClick={() => setDraft(pcItems)}>되돌리기</button>}
        </div>
      )}
    </div>
  );
};
