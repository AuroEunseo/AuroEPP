import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';
import { TotpSetup } from './TotpSetup';

/** 설정 › 내 2단계 인증 (관리자: 필수·다른 기기로 다시 등록 / 운영자: 선택해서 켜기·끄기) — v3.0 P6, C6 */
export const TwoFactorPanel: React.FC<{ onToast: (m: string) => void }> = ({ onToast }) => {
  const [st, setSt] = useState<{ enabled: boolean; required: boolean } | null>(null);
  const [mode, setMode] = useState<'' | 'setup' | 'switch' | 'disable'>('');
  const [code, setCode] = useState('');
  const [pw, setPw] = useState('');
  const [switchCode, setSwitchCode] = useState('');
  const load = useCallback(() => {
    apiFetch<{ enabled: boolean; required: boolean }>('/auth/totp/status').then(setSt).catch(() => setSt(null));
  }, []);
  useEffect(load, [load]);
  if (!st) return null;
  const disable = async () => {
    try {
      await apiFetch('/auth/totp/disable', { password: pw, code });
      onToast('2단계 인증을 껐습니다.');
      setMode('');
      setPw('');
      setCode('');
      load();
    } catch (e) {
      alert(errorMessage(e));
    }
  };
  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <h3 className="panel-title">
          <ShieldCheck size={16} style={{ color: 'var(--accent-text)' }} />
          <span>2단계 인증 (OTP)</span>
        </h3>
        <span className={`badge ${st.enabled ? 'badge-ok' : st.required ? 'badge-warn' : ''}`}>{st.enabled ? '등록됨' : '사용 안 함'}</span>
      </div>
      <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--text-secondary)' }}>
        로그인할 때 비밀번호와 함께 휴대폰 OTP 앱의 6자리 코드를 입력합니다.
        {st.required ? ' 관리자 계정은 필수입니다.' : ' 운영자는 선택해서 켤 수 있습니다.'} 같은 코드는 두 번 쓸 수 없고, 5번 틀리면 처음부터 다시 로그인합니다.
      </p>
      {mode === 'setup' && <TotpSetup onDone={() => { setMode(''); onToast('✓ 2단계 인증을 등록했습니다.'); load(); }} onCancel={() => setMode('')} />}
      {mode === 'switch' && (switchCode.length === 6
        ? <TotpSetup currentCode={switchCode} onDone={() => { setMode(''); setSwitchCode(''); onToast('✓ 새 기기로 다시 등록했습니다.'); load(); }} onCancel={() => { setMode(''); setSwitchCode(''); }} />
        : (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12.5 }}>
            지금 기기의 코드:
            <input className="input-dark mono" maxLength={6} style={{ width: 110 }} value={code} onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, ''))} />
            <button className="btn btn-primary" disabled={code.length !== 6} onClick={() => { setSwitchCode(code); setCode(''); }}>다음</button>
            <button className="btn btn-ghost" onClick={() => setMode('')}>취소</button>
          </div>
        ))}
      {mode === 'disable' && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 12.5 }}>
          <input className="input-dark" type="password" placeholder="비밀번호" value={pw} onChange={(e) => setPw(e.target.value)} />
          <input className="input-dark mono" placeholder="OTP 코드" maxLength={6} style={{ width: 110 }} value={code} onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, ''))} />
          <button className="btn btn-rose" disabled={!pw || code.length !== 6} onClick={disable}>끄기</button>
          <button className="btn btn-ghost" onClick={() => setMode('')}>취소</button>
        </div>
      )}
      {!mode && (
        <div style={{ display: 'flex', gap: 8 }}>
          {!st.enabled && <button className="btn btn-primary" onClick={() => setMode('setup')}>등록 시작</button>}
          {st.enabled && <button className="btn btn-ghost" onClick={() => { setCode(''); setMode('switch'); }}>다른 기기로 다시 등록</button>}
          {st.enabled && !st.required && <button className="btn btn-ghost" onClick={() => { setCode(''); setMode('disable'); }}>끄기</button>}
        </div>
      )}
    </section>
  );
};
