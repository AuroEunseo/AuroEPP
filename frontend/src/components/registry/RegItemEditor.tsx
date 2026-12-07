import React, { useState } from 'react';
import { Plus } from 'lucide-react';
import { PolicyItem, RegType } from '../../types';
import { REG_TYPES, fullPath, itemHive, parseValue, showValue } from './regUtil';

const LBL: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 };
const FULL: React.CSSProperties = { width: '100%' };

interface Props {
  items: PolicyItem[];
  onChange: (next: PolicyItem[]) => void;
  readOnly?: boolean;
  emptyText?: string;
}

/** 레지스트리 정책 항목 추가·수정·삭제 예약 (그룹 정책 · PC 전용 정책 공용, v3.0 P2) */
export const RegItemEditor: React.FC<Props> = ({ items, onChange, readOnly, emptyText }) => {
  const [hive, setHive] = useState<'HKLM' | 'HKCU'>('HKLM');
  const [path, setPath] = useState('');
  const [name, setName] = useState('');
  const [type, setType] = useState<RegType>('DWORD');
  const [value, setValue] = useState('');

  const add = () => {
    const p = path.trim().replace(/^\\+|\\+$/g, '');
    const n = name.trim();
    if (!p || !n) return alert('키 경로와 값 이름을 입력하세요.');
    let v;
    try {
      v = parseValue(type, value);
    } catch (e: any) {
      return alert(e.message);
    }
    const item: PolicyItem = { hive, path: p, name: n, type, value: v };
    const key = fullPath(item).toUpperCase();
    onChange([...items.filter((x) => fullPath(x).toUpperCase() !== key), item]);
    setName('');
    setValue('');
  };

  const toggleDelete = (item: PolicyItem) =>
    onChange(
      items.map((x) => {
        if (x !== item) return x;
        if (x.op === 'delete') {
          const { op, ...rest } = x;
          return rest as PolicyItem;
        }
        return { ...x, op: 'delete' as const };
      })
    );

  const remove = (item: PolicyItem) => onChange(items.filter((x) => x !== item));

  return (
    <div>
      {!readOnly && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 8, alignItems: 'end' }}>
          <label style={LBL}>
            <span className="page-desc">하이브</span>
            <select className="select-dark" style={FULL} value={hive} onChange={(e) => setHive(e.target.value as 'HKLM' | 'HKCU')}>
              <option value="HKLM">HKLM</option>
              <option value="HKCU">HKCU (사용자별)</option>
            </select>
          </label>
          <label style={{ ...LBL, gridColumn: 'span 2' }}>
            <span className="page-desc">키 경로</span>
            <input className="input-dark mono" style={FULL} value={path} onChange={(e) => setPath(e.target.value)}
                   placeholder={hive === 'HKLM' ? 'SOFTWARE\\Policies\\Microsoft\\Windows\\Example' : 'Software\\Policies\\Example'} />
          </label>
          <label style={LBL}>
            <span className="page-desc">값 이름</span>
            <input className="input-dark mono" style={FULL} value={name} onChange={(e) => setName(e.target.value)} placeholder="ExampleValue" />
          </label>
          <label style={LBL}>
            <span className="page-desc">형식</span>
            <select className="select-dark" style={FULL} value={type} onChange={(e) => setType(e.target.value as RegType)}>
              {REG_TYPES.map((t) => <option key={t.v} value={t.v}>{t.label}</option>)}
            </select>
          </label>
          <label style={LBL}>
            <span className="page-desc">값</span>
            {type === 'MULTI_SZ' ? (
              <textarea className="textarea-dark mono" style={FULL} rows={2} value={value} onChange={(e) => setValue(e.target.value)} placeholder={'줄마다 1개'} />
            ) : (
              <input className="input-dark mono" style={FULL} value={value} onChange={(e) => setValue(e.target.value)}
                     placeholder={type === 'BINARY' ? '00 ff 10' : type === 'DWORD' || type === 'QWORD' ? '0' : 'value'} />
            )}
          </label>
          <button className="btn btn-ghost" onClick={add}><Plus size={13} /> 추가 / 수정</button>
        </div>
      )}
      {!readOnly && (
        <p className="page-desc" style={{ marginTop: 6 }}>
          허용 위치: HKLM\SOFTWARE, HKLM\SYSTEM\CurrentControlSet\Control, HKCU\Software, HKCU\Control Panel.
          서비스·로그온·자동 실행·보안 공급자·Kaspersky 키 등 보호 경로는 저장 시 거부됩니다. HKCU 값은 로그인한 사용자마다 적용됩니다.
        </p>
      )}
      {items.length > 0 ? (
        <div className="table-wrap" style={{ marginTop: 12 }}>
          <table className="data-table">
            <thead><tr><th>레지스트리 값</th><th>형식</th><th>정책 값</th><th>상태</th><th></th></tr></thead>
            <tbody>
              {items.map((item, i) => (
                <tr key={`${fullPath(item)}-${i}`}>
                  <td className="mono" style={{ wordBreak: 'break-all' }}>
                    {itemHive(item) === 'HKCU' && <span className="badge" style={{ marginRight: 5, fontSize: 10 }}>사용자별</span>}
                    {fullPath(item)}
                  </td>
                  <td>{item.op === 'delete' ? '-' : item.type}</td>
                  <td className="mono" style={{ maxWidth: 260, wordBreak: 'break-all' }}>{showValue(item)}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{item.op === 'delete' ? '삭제 예약' : '적용 예정'}</td>
                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    {!readOnly && (
                      <>
                        <button className={`btn ${item.op === 'delete' ? 'btn-ghost' : 'btn-rose'}`} onClick={() => toggleDelete(item)}>
                          {item.op === 'delete' ? '삭제 취소' : '삭제 예약'}
                        </button>{' '}
                        <button className="btn btn-ghost" onClick={() => remove(item)} title="정책에서 항목만 빼기 (PC의 값은 그대로 둠)">
                          목록에서 빼기
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        emptyText && <div className="page-desc" style={{ marginTop: 10 }}>{emptyText}</div>
      )}
    </div>
  );
};
