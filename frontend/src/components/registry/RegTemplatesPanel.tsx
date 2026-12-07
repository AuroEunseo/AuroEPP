import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Save, Trash2 } from 'lucide-react';
import { apiFetch, errorMessage } from '../../api';
import { useConsole } from '../../context/ConsoleContext';
import { PolicyItem, RegTemplateDef } from '../../types';
import { fullPath, showValue } from './regUtil';

interface Props {
  ring: string;
  customItems: PolicyItem[];
  onApply: (items: PolicyItem[]) => void;
}

/** 레지스트리 정책 템플릿 (기본 7종 + 관리자 저장 템플릿, v3.0 P2) */
export const RegTemplatesPanel: React.FC<Props> = ({ ring, customItems, onApply }) => {
  const { role, showToast } = useConsole();
  const isAdmin = role === 'admin';
  const [list, setList] = useState<RegTemplateDef[]>([]);
  const [err, setErr] = useState('');

  const load = useCallback(async () => {
    try {
      setList((await apiFetch<{ templates: RegTemplateDef[] }>('/reg/templates')).templates);
      setErr('');
    } catch (e) {
      setErr(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const apply = (t: RegTemplateDef) => {
    onApply(t.items);
    showToast(`[${t.name}] 항목을 ${ring} 정책 초안에 넣었습니다. [정책 저장 및 즉시 배포]를 눌러야 PC에 적용됩니다.`);
  };

  const saveAsTemplate = async () => {
    const live = customItems.filter((x) => x.op !== 'delete');
    if (!live.length) return alert('템플릿으로 저장할 사용자 지정 항목이 없습니다. [정책 편집]에서 먼저 항목을 추가하세요.');
    const name = prompt(`현재 사용자 지정 항목 ${live.length}개를 템플릿으로 저장합니다. 템플릿 이름:`);
    if (!name?.trim()) return;
    try {
      await apiFetch('/reg/templates', { name: name.trim(), description: `${ring} 그룹 사용자 지정 항목에서 저장`, items: live });
      load();
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  const remove = async (t: RegTemplateDef) => {
    if (!confirm(`템플릿 [${t.name}] 을(를) 삭제할까요? (이미 배포한 정책에는 영향 없음)`)) return;
    try {
      await apiFetch(`/reg/templates/${encodeURIComponent(t.id)}`, undefined, 'DELETE');
      load();
    } catch (e) {
      alert(errorMessage(e));
    }
  };

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">정책 템플릿 ({list.length}개)</h3>
          <p className="page-desc">
            자주 쓰는 설정 묶음입니다. [초안에 넣기]를 누르면 현재 그룹({ring}) 정책 초안에 들어가고, 정책을 저장해야 배포됩니다.
          </p>
        </div>
        {isAdmin && (
          <button className="btn btn-ghost" onClick={saveAsTemplate}>
            <Save size={13} /> 사용자 지정 항목을 템플릿으로 저장
          </button>
        )}
      </div>
      {err && <div style={{ fontSize: 12, color: '#f43f5e' }}>{err}</div>}
      <div className="policy-blocks-grid">
        {list.map((t) => (
          <div key={t.id} className="policy-block">
            <div>
              <div className="policy-block-top">
                <h3 className="policy-block-title">{t.name}</h3>
                <span className={`badge ${t.builtin ? 'badge-ok' : ''}`}>{t.builtin ? '기본' : `사용자 · ${t.created_by || ''}`}</span>
              </div>
              <p className="policy-block-desc">{t.description}</p>
            </div>
            <div className="policy-block-meta mono" style={{ whiteSpace: 'normal', wordBreak: 'break-all' }}>
              {t.items.map((i) => (
                <div key={fullPath(i)}>{fullPath(i)} = {showValue(i)}</div>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button className="btn btn-primary" style={{ padding: '5px 11px', fontSize: 11.5 }} onClick={() => apply(t)} disabled={!isAdmin}>
                <Plus size={12} /> 초안에 넣기
              </button>
              {isAdmin && !t.builtin && (
                <button className="btn btn-ghost" style={{ padding: '5px 11px', fontSize: 11.5 }} onClick={() => remove(t)}>
                  <Trash2 size={12} /> 삭제
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
};
