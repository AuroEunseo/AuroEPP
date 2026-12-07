/** v3.0 P4 드라이버 관리 화면 공용 타입·도우미 */
import { getSessionToken } from '../../api';

export interface DrvSummary {
  pcs: number;
  reported: number;
  legacy: number;
  devices: number;
  third_party: number;
  models: number;
  problems: number;
  problem_pcs: number;
  pins: number;
  pin_drift: number;
  unsigned: number;
  packages: number;
  last_ts: number | null;
}

export interface DrvVersion {
  ver: string;
  date: string;
  provider: string;
  count: number;
}

export interface DrvGroup {
  hwid: string;
  name: string;
  cls: string;
  pcs: number;
  versions: DrvVersion[];
  problems: number;
  unsigned: number;
  inbox: boolean;
  pins: { id: number; ver: string; scope: string }[];
  drift: number;
}

export interface Rollback {
  from_inf: string;
  orig: string;
  to_inf: string;
  to_ver: string;
  to_date: string;
}

export interface DrvDeviceRow {
  machine_id: string;
  hostname: string;
  ring: string;
  device_id: string;
  name: string;
  ver: string;
  date: string;
  provider: string;
  inf: string;
  signed: boolean;
  problem: number;
  problem_label: string;
  pin: { id: number; ver: string } | null;
  drv: boolean;
  rollback: Rollback | null;
}

export interface DrvProblem {
  machine_id: string;
  hostname: string;
  device_id: string;
  name: string;
  cls: string;
  hwid: string;
  ver: string;
  provider: string;
  code: number;
  label: string;
  since: number | null;
}

export interface DrvPin {
  id: number;
  hwid: string;
  version: string;
  name: string;
  scope: 'all' | 'ring' | 'pc';
  target: string;
  target_label: string;
  note: string;
  created_by: string;
  created_at: number;
  devices: number;
  drift: number;
}

export interface DrvAction {
  id: number;
  machine_id?: string;
  hostname?: string;
  device_name: string;
  from_ver: string;
  to_ver: string;
  state: 'sent' | 'done' | 'failed';
  msg: string;
  created_by: string;
  created_at: number;
  done_at?: number | null;
}

export interface DrvUpload {
  upload_id: string;
  filename: string;
  size: number;
  sha256: string;
  kind: string;
  sig_status: string;
  sig_label: string;
  sig_signer: string;
  drv: { infs: string[]; cats: number; provider: string; cls: string; version: string; date: string } | null;
}

export const SCOPE_LABEL: Record<string, string> = { all: '전체 PC', ring: '그룹', pc: 'PC' };
export const ACTION_STATE: Record<string, { text: string; cls: string }> = {
  sent: { text: '진행 중', cls: 'badge-warn' },
  done: { text: '완료', cls: 'badge-ok' },
  failed: { text: '실패', cls: 'badge-danger' },
};

export const fmtTs = (ts?: number | null) => (ts ? new Date(ts * 1000).toLocaleString('ko-KR') : '-');

/** 드라이버 zip 업로드 (프로그램 업로드와 같은 API, 진행률 표시) */
export function uploadDriverZip(file: File, onProgress: (pct: number) => void): Promise<DrvUpload> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/packages/upload');
    xhr.setRequestHeader('X-Session-Token', getSessionToken());
    xhr.setRequestHeader('X-File-Name', encodeURIComponent(file.name));
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(Math.round((e.loaded * 100) / e.total));
    xhr.onload = () => {
      let body: any = {};
      try {
        body = JSON.parse(xhr.responseText || '{}');
      } catch {
        /* 무시 */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else reject(new Error(body.detail || `업로드 실패 (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error('네트워크 오류로 업로드하지 못했습니다.'));
    xhr.send(file);
  });
}
