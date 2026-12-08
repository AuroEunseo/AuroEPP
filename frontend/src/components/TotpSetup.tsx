import React, { useEffect, useState } from 'react';
import { ShieldCheck, Smartphone } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';

/** 2단계 인증(OTP 앱) 등록: 비밀키 발급 → QR 코드 스캔(또는 키 직접 입력) → 6자리 코드로 확인 (v3.0 P6, C6) */
export const TotpSetup: React.FC<{
  forced?: boolean;
  /** 이미 등록한 계정이 다른 기기로 바꿀 때: 지금 기기의 코드 */
  currentCode?: string;
  onDone: () => void;
  onCancel?: () => void;
}> = ({ forced, currentCode, onDone, onCancel }) => {
  const [data, setData] = useState<{ secret: string; uri: string; qr_svg: string } | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    apiFetch<{ secret: string; uri: string; qr_svg: string }>('/auth/totp/setup', { code: currentCode || '' })
      .then(setData)
      .catch((e) => setError(errorMessage(e)));
  }, [currentCode]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await apiFetch('/auth/totp/enable', { code });
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ fontWeight: 700, fontSize: 14, display: 'flex', alignItems: 'center', gap: 6 }}>
        <ShieldCheck size={16} style={{ color: 'var(--accent-text)' }} /> 2단계 인증 등록
      </div>
      {forced && (
        <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.55 }}>
          관리자 계정은 2단계 인증이 필수입니다. 휴대폰의 OTP 앱(Google Authenticator · Microsoft Authenticator 등)에 등록한 뒤
          표시되는 6자리 코드를 입력하세요. 다음 로그인부터 비밀번호와 함께 이 코드를 입력합니다.
        </div>
      )}
      {data ? (
        <div style={{ display: 'flex', gap: 14, alignItems: 'center', flexWrap: 'wrap' }}>
          <img className="totp-qr" alt="2단계 인증 등록 QR 코드" src={`data:image/svg+xml;utf8,${encodeURIComponent(data.qr_svg)}`} />
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.6, flex: 1, minWidth: 180 }}>
            <Smartphone size={13} /> OTP 앱에서 QR 코드를 스캔하세요.
            <br />스캔할 수 없으면 키를 직접 입력:
            <div className="mono" style={{ fontSize: 13, color: 'var(--text-primary)', marginTop: 4, wordBreak: 'break-all' }}>{data.secret}</div>
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>(시간 기반 · 6자리 · 30초)</div>
          </div>
        </div>
      ) : (
        !error && <div style={{ fontSize: 12 }}>등록 키를 만드는 중…</div>
      )}
      <div>
        <label style={{ display: 'block', fontSize: 12, marginBottom: 6 }}>앱에 표시된 6자리 코드</label>
        <input className="input-dark mono" inputMode="numeric" autoComplete="one-time-code" maxLength={7}
          style={{ width: 160, fontSize: 18, letterSpacing: 3 }} value={code} onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, ''))} />
      </div>
      {error && <div style={{ fontSize: 12.5, color: '#f43f5e' }}>{error}</div>}
      <div style={{ display: 'flex', gap: 8 }}>
        <button type="submit" className="btn btn-primary" disabled={busy || !data || code.length !== 6}>등록 완료</button>
        {onCancel && <button type="button" className="btn btn-ghost" onClick={onCancel}>취소</button>}
      </div>
    </form>
  );
};
