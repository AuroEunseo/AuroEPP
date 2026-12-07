/** v3.0 P3 USB 저장매체 화면 공용 타입·도우미 */
import { StorageMode } from '../../utils/deviceSecurity';

export type GrantMode = 'allow' | 'readonly';
export type GrantState = 'requested' | 'active' | 'expired' | 'revoked' | 'rejected';

export interface UsbRing {
  ring: string;
  mode: StorageMode;
  set: boolean;
  updated_by: string;
  updated_at: number | null;
  pcs: number;
  exceptions: number;
  legacy: number;
}

export interface UsbOverview {
  rings: UsbRing[];
  default_mode: StorageMode;
  requested: number;
  active: number;
  allowlist: number;
  blocked_day: number;
  tamper_day: number;
  exceptions: number;
  legacy: number;
}

export interface UsbGrantRow {
  id: number;
  machine_id: string;
  hostname: string;
  mode: GrantMode;
  minutes: number;
  state: GrantState;
  source: 'console' | 'request' | 'offline';
  reason: string;
  user: string;
  start: number | null;
  end: number | null;
  remaining: number;
  decided_by: string;
  decided_at: number | null;
  note: string;
  created_at: number;
}

export interface UsbAllowRow {
  id: number;
  vid: string;
  pid: string;
  serial: string;
  label: string;
  mode: GrantMode;
  scope: 'all' | 'ring' | 'pc';
  target: string;
  target_label: string;
  note: string;
  created_by: string;
  created_at: number;
}

export interface UsbCodeRow {
  id: number;
  machine_id: string;
  hostname: string;
  mode: GrantMode;
  minutes: number;
  reason: string;
  issued_by: string;
  issued_at: number;
  valid_until: number;
  used_at: number | null;
  state: 'used' | 'expired' | 'unused';
}

export const GRANT_LABEL: Record<GrantMode, string> = { allow: '허용', readonly: '읽기 전용' };
export const SOURCE_LABEL: Record<string, string> = { console: '콘솔', request: '사용 요청', offline: '오프라인 코드' };
export const STATE_LABEL: Record<GrantState, { text: string; cls: string }> = {
  requested: { text: '승인 대기', cls: 'badge-warn' },
  active: { text: '사용 중', cls: 'badge-ok' },
  expired: { text: '기간 만료', cls: '' },
  revoked: { text: '회수', cls: 'badge-danger' },
  rejected: { text: '거부', cls: 'badge-danger' },
};
export const SCOPE_LABEL: Record<string, string> = { all: '전체 PC', ring: '그룹', pc: 'PC' };

export const GRANT_DURATIONS = [
  { minutes: 60, label: '1시간' },
  { minutes: 240, label: '4시간' },
  { minutes: 480, label: '8시간' },
  { minutes: 1440, label: '1일' },
  { minutes: 4320, label: '3일' },
  { minutes: 10080, label: '7일' },
];
// 오프라인 코드는 15분 단위 최대 24시간
export const CODE_DURATIONS = [
  { minutes: 30, label: '30분' },
  { minutes: 60, label: '1시간' },
  { minutes: 120, label: '2시간' },
  { minutes: 240, label: '4시간' },
  { minutes: 480, label: '8시간' },
  { minutes: 1440, label: '24시간' },
];

export const durLabel = (m: number) =>
  m % 1440 === 0 ? `${m / 1440}일` : m % 60 === 0 ? `${m / 60}시간` : `${m}분`;

export const remainLabel = (sec: number) => {
  if (sec <= 0) return '종료';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (h >= 24) return `${Math.floor(h / 24)}일 ${h % 24}시간 남음`;
  return h ? `${h}시간 ${m}분 남음` : `${Math.max(1, m)}분 남음`;
};

/** 파일 반출 기록 → [승인 목록에 추가] 로 넘기는 장치 정보 (화면 이동 후 한 번 읽고 지움) */
export const PREFILL_KEY = 'aurora.usbAllowPrefill';
export interface AllowPrefill {
  vid: string;
  pid: string;
  serial: string;
  label: string;
  machine_id?: string;
}
export function takePrefill(): AllowPrefill | null {
  try {
    const raw = sessionStorage.getItem(PREFILL_KEY);
    if (!raw) return null;
    sessionStorage.removeItem(PREFILL_KEY);
    return JSON.parse(raw);
  } catch {
    return null;
  }
}
export function putPrefill(p: AllowPrefill) {
  try {
    sessionStorage.setItem(PREFILL_KEY, JSON.stringify(p));
  } catch {
    /* 저장소를 쓸 수 없으면 빈 양식으로 열림 */
  }
}
