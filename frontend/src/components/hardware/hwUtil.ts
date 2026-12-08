/** v3.0 P5 하드웨어 자산 화면 공용 타입·도우미 */
import { getSessionToken } from '../../api';

export interface HwSummary {
  pcs: number;
  reported: number;
  legacy: number;
  disk_warn: number;
  disk_bad: number;
  unhealthy_pcs: number;
  tpm2: number;
  sb_on: number;
  bl_on: number;
  win11: { using: number; ready: number; not_ready: number; unknown: number };
  changes_open: number;
  models: number;
  last_ts: number | null;
}

export interface HwAsset {
  machine_id: string;
  hostname: string;
  ring: string;
  ip: string;
  asset_key: string;
  dup_key: boolean;
  mfr: string;
  model: string;
  bios: string;
  bios_version: string;
  board: string;
  board_serial: string;
  bios_serial: string;
  cpu: string;
  cores: number;
  ram_gb: number;
  ram_slots: number;
  disk_count: number;
  disk_gb: number;
  disk_text: string;
  disk_status: string;
  tpm: string;
  secure_boot: string;
  bitlocker: string;
  win11: string;
  os: string;
  os_build: string;
  collected_at: number | null;
}

export interface HwModel {
  mfr: string;
  model: string;
  count: number;
  bios: { ver: string; count: number }[];
  warn: number;
  w11_ready: number;
}

export interface HwDisk {
  machine_id: string;
  hostname: string;
  model: string;
  serial: string;
  media: string;
  bus: string;
  gb: number;
  health: string;
  status: string;
  why: string;
  wear: number | null;
  temp: number | null;
  hours: number | null;
  errors: number;
  collected_at: number | null;
}

export interface HwSec {
  machine_id: string;
  hostname: string;
  model: string;
  tpm: string;
  secure_boot: string;
  bitlocker: string;
  win11: string;
  fails: string[];
  os: string;
}

export interface HwChange {
  id: number;
  machine_id: string;
  hostname: string;
  kind: string;
  kind_label: string;
  alert: boolean;
  before: string;
  after: string;
  detected_at: number;
  acked_by: string;
  acked_at: number | null;
  note: string;
}

export const DISK_STATUS: Record<string, { text: string; cls: string }> = {
  ok: { text: '정상', cls: 'badge-ok' },
  warning: { text: '경고', cls: 'badge-warn' },
  unhealthy: { text: '위험', cls: 'badge-danger' },
  unknown: { text: '알 수 없음', cls: '' },
};

export const WIN11: Record<string, { text: string; cls: string }> = {
  using: { text: 'Win11 사용 중', cls: 'badge-ok' },
  ready: { text: '업그레이드 가능', cls: 'badge-ok' },
  not_ready: { text: '요건 미충족', cls: 'badge-danger' },
  unknown: { text: '확인 불가', cls: '' },
};

export const BITLOCKER: Record<string, { text: string; cls: string }> = {
  on: { text: '켜짐', cls: 'badge-ok' },
  off: { text: '꺼짐', cls: 'badge-warn' },
  suspended: { text: '일시 중지', cls: 'badge-warn' },
  encrypting: { text: '암호화 중', cls: '' },
  decrypting: { text: '해제 중', cls: 'badge-warn' },
  unknown: { text: '알 수 없음', cls: '' },
};

export const SECURE_BOOT: Record<string, { text: string; cls: string }> = {
  on: { text: '켜짐', cls: 'badge-ok' },
  off: { text: '꺼짐', cls: 'badge-warn' },
  unsupported: { text: '레거시 BIOS', cls: 'badge-danger' },
  unknown: { text: '알 수 없음', cls: '' },
};

export function tpmBadge(t: string): { text: string; cls: string } {
  if (t === 'none') return { text: '없음', cls: 'badge-danger' };
  if (t === 'off') return { text: '꺼짐', cls: 'badge-warn' };
  if (t.startsWith('2')) return { text: `TPM ${t}`, cls: 'badge-ok' };
  if (t) return { text: `TPM ${t}`, cls: 'badge-warn' };
  return { text: '-', cls: '' };
}

export const fmtTs = (ts?: number | null) => {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};

export const fmtGb = (gb: number) => (gb >= 1000 ? `${(gb / 1000).toFixed(gb % 1000 ? 1 : 0)}TB` : `${gb}GB`);

/** 자산 대장 엑셀 내려받기 (세션 토큰이 헤더라 a href 대신 fetch → blob) */
export async function downloadXlsx(): Promise<void> {
  const res = await fetch('/api/hardware/export.xlsx', { headers: { 'X-Session-Token': getSessionToken() } });
  if (!res.ok) {
    let msg = `내보내기 실패 (${res.status})`;
    try {
      msg = (await res.json()).detail || msg;
    } catch {
      /* 무시 */
    }
    throw new Error(msg);
  }
  const blob = await res.blob();
  const cd = res.headers.get('Content-Disposition') || '';
  const name = /filename="([^"]+)"/.exec(cd)?.[1] || 'hardware_assets.xlsx';
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
