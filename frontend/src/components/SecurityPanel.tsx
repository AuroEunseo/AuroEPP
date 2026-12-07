import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { apiFetch, errorMessage } from '../api';

type SecStatus = {
  tls: boolean;
  request_scheme: string;
  tls_fingerprint: string;
  host: string;
  admin_allowed_ips: string[];
  cors_origins: string[];
  enrollment_key_set: boolean;
  max_pending: number;
  register_per_min: number;
  require_signed_packages: boolean;
  default_usb_mode: 'allow' | 'readonly' | 'block';
  security_log_mb: number;
  signing_fingerprint: string;
  signing_key_created: number | null;
  agents_total: number;
  agents_legacy: number;
  retention_days: number;
  update_retention_days: number;
  require_malware_scan: boolean;
  setup_incomplete: string[];
  agent_install_hint: { args: string[]; command: string };
};

const fp = (v: string) => (v ? v.match(/.{1,4}/g)!.slice(0, 16).join(' ') : '-');
const USB = { allow: '허용', readonly: '읽기 전용', block: '차단' };

/** 설정 › 보안 상태 (조회는 모든 계정, 변경은 관리자 전용) */
export const SecurityPanel: React.FC<{ isAdmin: boolean; onToast: (m: string) => void }> = ({ isAdmin, onToast }) => {
  const [st, setSt] = useState<SecStatus | null>(null);
  const [ips, setIps] = useState('');
  const [enroll, setEnroll] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const s = await apiFetch<SecStatus>('/security/status');
      setSt(s);
      setIps((s.admin_allowed_ips || []).join(', '));
    } catch (e) {
      onToast(errorMessage(e));
    }
  }, [onToast]);
  useEffect(() => {
    load();
  }, [load]);

  const save = async (changes: Record<string, any>, confirmMsg?: string) => {
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    setBusy(true);
    try {
      const r = await apiFetch<{ restart_required: boolean }>('/security/settings', changes, 'PUT');
      onToast(r.restart_required ? '✓ 저장했습니다. 서버(콘솔 앱)를 다시 시작하면 적용됩니다.' : '✓ 보안 설정을 저장했습니다.');
      await load();
    } catch (e) {
      alert(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  if (!st) return null;
  const item = (k: string, v: React.ReactNode, mono = false, tone?: string) => (
    <div className="sec-item">
      <div className="k">{k}</div>
      <div className={`v ${mono ? 'mono' : ''}`} style={tone ? { color: tone } : undefined}>{v}</div>
    </div>
  );
  const ok = '#10b981', warn = '#f59e0b';

  return (
    <section className="glass-card panel">
      <div className="panel-header">
        <h3 className="panel-title">
          <ShieldCheck size={16} style={{ color: 'var(--accent-text)' }} />
          <span>보안 상태 · 설정</span>
        </h3>
      </div>
      <div className="sec-grid">
        {item('통신 암호화', st.tls ? 'HTTPS (인증서 고정)' : 'HTTP — 사내망 평문', false, st.tls ? ok : warn)}
        {st.tls && item('서버 인증서 지문 (SHA-256)', fp(st.tls_fingerprint), true)}
        {item('서명 키 지문 (정책·명령 서명)', fp(st.signing_fingerprint), true)}
        {item('서명 키 생성일', st.signing_key_created ? new Date(st.signing_key_created * 1000).toLocaleString('ko-KR') : '-')}
        {item('콘솔 접속 허용 IP', st.admin_allowed_ips.length ? st.admin_allowed_ips.join(', ') : '제한 없음', false,
          st.admin_allowed_ips.length ? ok : warn)}
        {item('외부 출처(CORS) 허용', st.cors_origins.length ? st.cors_origins.join(', ') : '없음 (같은 출처만)', false, ok)}
        {item('에이전트 등록 키', st.enrollment_key_set ? '사용 중' : '사용 안 함', false, st.enrollment_key_set ? ok : warn)}
        {item('등록 제한', `IP당 분당 ${st.register_per_min}건 · 승인 대기 최대 ${st.max_pending}대`)}
        {item('설치 파일 코드 서명', st.require_signed_packages ? '유효한 서명만 등록' : '서명 확인 후 표시만', false,
          st.require_signed_packages ? ok : undefined)}
        {item('저장장치 기본 정책 (그룹 정책 미지정 시)', USB[st.default_usb_mode])}
        {item('PC의 Windows 보안 로그 최대 크기', st.security_log_mb ? `${st.security_log_mb}MB 이상으로 유지` : '관리 안 함',
          false, st.security_log_mb ? ok : warn)}
        {item('에이전트 1.2 미만', `${st.agents_legacy} / ${st.agents_total}대`, false, st.agents_legacy ? warn : ok)}
        {item('로그 보관', `일반·장치·DB 백업 ${st.retention_days}일 · 업데이트 ${st.update_retention_days}일`)}
        {item('설치 파일 백신 검사', st.require_malware_scan ? '검사 못 하면 등록 거부' : '검사 못 하면 경고 후 등록', false,
          st.require_malware_scan ? ok : undefined)}
        {item('보안 설정 미완료', st.setup_incomplete.length ? st.setup_incomplete.join(' · ') : '없음', false,
          st.setup_incomplete.length ? warn : ok)}
      </div>
      <div className="sec-install">
        <div className="k">에이전트 설치 명령 (첫 연결부터 이 서버의 서명 키·인증서만 신뢰)</div>
        <code className="mono">{st.agent_install_hint.command}</code>
        <button className="btn btn-ghost" onClick={() => navigator.clipboard?.writeText(st.agent_install_hint.command).then(
          () => onToast('✓ 설치 명령을 복사했습니다.'), () => onToast('복사하지 못했습니다.'))}>복사</button>
        <p className="admin-only-note">
          관리자 권한 명령 프롬프트에서 실행합니다. /SIGNFP·/TLSFP 를 넣으면 같은 망의 다른 서버가 첫 응답을 바꿔치기해도
          에이전트가 신뢰하지 않습니다. 등록 키는 직접 입력하세요.
        </p>
      </div>
      <p className="page-desc" style={{ marginTop: 10 }}>
        signing.key · accounts.key · server_tls.* 는 서버 데이터 폴더(C:\ProgramData\AURORA\Server)에 있습니다. 서명 키를 잃으면
        관리 중인 모든 PC가 정책·명령을 거부하므로, DB 백업과 함께 안전한 곳에 백업하세요.
      </p>

      {isAdmin ? (
        <div className="sec-form">
          <label>HTTPS 사용</label>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button className="btn btn-ghost" disabled={busy}
              onClick={() => save({ tls: !st.tls }, st.tls
                ? 'HTTPS 를 끄면 인증서를 고정한 에이전트(1.2 이상)는 연결을 거부합니다. 정말 끌까요?'
                : 'HTTPS 로 전환합니다. 서버 재시작 후 적용되며, 에이전트 1.2 미만 PC는 연결이 끊깁니다. 계속할까요?')}>
              {st.tls ? 'HTTPS 끄기' : 'HTTPS 켜기'}
            </button>
            <span className="admin-only-note">서버 재시작 후 적용</span>
          </div>
          <label>콘솔 접속 허용 IP/대역</label>
          <div style={{ display: 'flex', gap: 8 }}>
            <input className="input-dark" style={{ flex: 1 }} placeholder="예: 192.168.10.0/24, 10.0.0.5" value={ips}
              onChange={(e) => setIps(e.target.value)} />
            <button className="btn btn-ghost" disabled={busy}
              onClick={() => save({ admin_allowed_ips: ips.split(/[,\s]+/).filter(Boolean) })}>저장</button>
          </div>
          <label>에이전트 등록 키</label>
          <div style={{ display: 'flex', gap: 8 }}>
            <input className="input-dark" style={{ flex: 1 }} type="password" autoComplete="new-password"
              placeholder={st.enrollment_key_set ? '변경할 때만 입력 (비우고 저장하면 해제)' : '설치 시 agent_config.json 의 enroll_key 와 같은 값'}
              value={enroll} onChange={(e) => setEnroll(e.target.value)} />
            <button className="btn btn-ghost" disabled={busy}
              onClick={() => save({ enrollment_key: enroll.trim() }, enroll.trim() ? undefined : '등록 키를 해제할까요?').then(() => setEnroll(''))}>
              저장
            </button>
          </div>
          <label>저장장치 기본 정책 — 그룹 정책을 정하지 않은 그룹에 적용 (그룹별 정책은 장치 보안 › 저장장치 정책)</label>
          <select className="select-dark" value={st.default_usb_mode} disabled={busy}
            onChange={(e) => save({ default_usb_mode: e.target.value })}>
            <option value="allow">허용</option>
            <option value="readonly">읽기 전용</option>
            <option value="block">차단</option>
          </select>
          <label>Windows 보안 로그 최대 크기</label>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <select className="select-dark" value={st.security_log_mb} disabled={busy}
              onChange={(e) => save({ security_log_mb: Number(e.target.value) },
                Number(e.target.value) ? undefined : '보안 로그 크기를 관리하지 않으면 파일 반출 기록이 덮어쓰여 빠질 수 있습니다. 계속할까요?')}>
              {[128, 256, 512, 1024, 2048, 4096].map((v) => <option key={v} value={v}>{v >= 1024 ? `${v / 1024}GB` : `${v}MB`}</option>)}
              <option value={0}>관리 안 함</option>
            </select>
            <span className="admin-only-note">모든 PC에 바로 적용 · 지금보다 작을 때만 늘림 (그룹 정책으로 고정된 PC는 실패 알림)</span>
          </div>
          <label>설치 파일 코드 서명 필수</label>
          <input type="checkbox" checked={st.require_signed_packages} disabled={busy}
            onChange={(e) => save({ require_signed_packages: e.target.checked })} />
          <label>설치 파일 백신 검사 필수</label>
          <input type="checkbox" checked={!!st.require_malware_scan} disabled={busy}
            onChange={(e) => save({ require_malware_scan: e.target.checked })} />
        </div>
      ) : (
        <p className="admin-only-note">보안 설정 변경은 관리자 계정만 할 수 있습니다.</p>
      )}
    </section>
  );
};
