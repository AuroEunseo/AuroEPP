import React, { useState } from 'react';
import { LogIn, ShieldCheck } from 'lucide-react';
import { apiFetch, errorMessage, setSession } from '../api';
import { PasswordChangeForm } from './PasswordChangeForm';
import { TotpSetup } from './TotpSetup';
import logoUrl from '../assets/ac1.png';

interface Props {
  /** 로그인(및 필요 시 최초 비밀번호 변경)까지 완료되면 호출 */
  onLoggedIn: (username: string) => void;
  /** 세션은 있으나 임시 비밀번호 상태로 돌아온 경우 바로 변경 화면 표시 */
  forcePasswordChange?: boolean;
  /** 관리자 2단계 인증 등록 전 (v3.0 P6) */
  forceTotpSetup?: boolean;
  usernameHint?: string;
}

type Step = 'password' | 'mfa' | 'pwchange' | 'totp';

export const LoginScreen: React.FC<Props> = ({ onLoggedIn, forcePasswordChange, forceTotpSetup, usernameHint }) => {
  const [username, setUsername] = useState(usernameHint || 'admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<Step>(forcePasswordChange ? 'pwchange' : forceTotpSetup ? 'totp' : 'password');
  const [mfaToken, setMfaToken] = useState('');
  const [code, setCode] = useState('');

  /** 세션을 받은 뒤: 임시 비밀번호 → 변경, 관리자 2단계 인증 미등록 → 등록, 아니면 콘솔로 */
  const afterSession = async (u: string, mustChange: boolean) => {
    if (mustChange) return setStep('pwchange');
    try {
      const st = await apiFetch<{ setup_required: boolean }>('/auth/totp/status');
      if (st.setup_required) return setStep('totp');
    } catch {
      /* 확인 실패 시 콘솔에서 다시 안내 */
    }
    onLoggedIn(u);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await apiFetch<{ token?: string; username: string; must_change?: boolean; mfa_required?: boolean; mfa_token?: string }>(
        '/auth/login',
        { username, password }
      );
      setPassword('');
      if (res.mfa_required && res.mfa_token) {
        setMfaToken(res.mfa_token);
        setCode('');
        setStep('mfa');
        return;
      }
      setSession(res.token || '', res.username);
      await afterSession(res.username, !!res.must_change);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const submitCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; username: string; must_change: boolean }>('/auth/login/totp', {
        mfa_token: mfaToken,
        code,
      });
      setSession(res.token, res.username);
      await afterSession(res.username, res.must_change);
    } catch (err) {
      const msg = errorMessage(err);
      setError(msg === 'UNAUTHORIZED' ? '인증 시간이 지났습니다. 처음부터 다시 로그인하세요.' : msg);
      if (/처음부터/.test(msg)) setStep('password');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <div className="glass-card login-card">
        <div className="brand-group" style={{ marginBottom: 22 }}>
          <img src={logoUrl} className="brand-logo brand-logo-img" alt="AURORA" />
          <div>
            <h1 className="brand-title">AURORA Endpoint Control</h1>
            <p className="brand-sub">엔터프라이즈 패치 및 에이전트 중앙 관제</p>
          </div>
        </div>

        {step === 'pwchange' ? (
          <PasswordChangeForm firstLogin onChanged={() => afterSession(username, false)} />
        ) : step === 'totp' ? (
          <TotpSetup forced onDone={() => onLoggedIn(username)} />
        ) : step === 'mfa' ? (
          <form onSubmit={submitCode} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ fontWeight: 700, fontSize: 14, display: 'flex', alignItems: 'center', gap: 6 }}>
              <ShieldCheck size={16} style={{ color: 'var(--accent-text)' }} /> 2단계 인증
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              OTP 앱에 표시된 <b>{username}</b> 계정의 6자리 코드를 입력하세요.
            </div>
            <input className="input-dark mono" inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={7}
              style={{ fontSize: 20, letterSpacing: 4, textAlign: 'center' }} value={code}
              onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, ''))} />
            {error && <div style={{ fontSize: 12.5, color: '#f43f5e' }}>{error}</div>}
            <button type="submit" className="btn btn-primary" disabled={busy || code.length !== 6} style={{ width: '100%', padding: 10 }}>
              {busy ? '확인 중...' : '확인'}
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => { setStep('password'); setError(''); }}>처음으로</button>
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>
              휴대폰을 잃어버렸다면 다른 관리자에게 [설정 › 콘솔 계정]에서 2단계 인증 초기화를 요청하세요.
            </div>
          </form>
        ) : (
          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
              <label style={{ display: 'block', fontSize: 12, marginBottom: 6 }}>아이디</label>
              <input
                className="input-dark"
                style={{ width: '100%' }}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
              />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: 12, marginBottom: 6 }}>비밀번호</label>
              <input
                type="password"
                className="input-dark"
                style={{ width: '100%' }}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                autoFocus
              />
            </div>
            {error && <div style={{ fontSize: 12.5, color: '#f43f5e' }}>{error}</div>}
            <button type="submit" className="btn btn-primary" disabled={busy} style={{ width: '100%', padding: 10 }}>
              <LogIn size={14} /> {busy ? '확인 중...' : '로그인'}
            </button>
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>
              최초 접속 시 임시 비밀번호는 서버 PC의
              <br />
              <span className="mono">C:\ProgramData\AURORA\Server\initial_admin_password.txt</span> 에 있습니다.
              <br />
              (관리자 권한으로만 열 수 있습니다)
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
