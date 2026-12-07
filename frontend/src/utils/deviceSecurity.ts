/** 장치 보안(저장장치 정책 · 장치/파일 기록) 공용 표시 도우미 */

export type StorageMode = 'allow' | 'readonly' | 'block';

export const STORAGE_MODES: { key: StorageMode; label: string; desc: string; cls: string }[] = [
  { key: 'allow', label: '허용', desc: '제한 없음', cls: 'badge-ok' },
  { key: 'readonly', label: '읽기 전용', desc: '열기만 가능 · 복사·저장 불가', cls: 'badge-warn' },
  { key: 'block', label: '차단', desc: '연결 즉시 비활성화', cls: 'badge-danger' },
];

export const modeLabel = (m?: string | null) => STORAGE_MODES.find((x) => x.key === m)?.label || '미확인';
export const modeClass = (m?: string | null) => STORAGE_MODES.find((x) => x.key === m)?.cls || '';

export type EndpointRow = {
  id: number;
  machine_id: string;
  hostname: string;
  category: string;
  event: string;
  details: Record<string, any>;
  ts: number;
};

export const CATEGORY_LABEL: Record<string, string> = {
  file_transfer: '파일 반출',
  removable_storage: '저장장치',
  network: '네트워크',
  updates: 'Windows 업데이트',
  console: '콘솔',
};

const EVENT_LABEL: Record<string, Record<string, string>> = {
  file_transfer: { write: '파일 쓰기', delete: '파일 삭제' },
  removable_storage: { connected: '연결', disconnected: '분리', blocked: '차단됨', readonly: '읽기 전용 적용',
    allowlisted: '승인 USB 허용', tamper: '변조 감지·복구', external: '외부 차단 의심' },
  network: { connected: '연결', disconnected: '연결 끊김', ip_changed: 'IP 변경' },
};

export const eventLabel = (category: string, event: string) => EVENT_LABEL[category]?.[event] || event;

export const eventTone = (category: string, event: string): string => {
  if (event === 'blocked' || event === 'tamper') return 'badge-danger';
  if (event === 'external') return 'badge-warn';
  if (event === 'allowlisted') return 'badge-ok';
  if (category === 'file_transfer') return event === 'write' ? 'badge-warn' : '';
  if (event === 'readonly') return 'badge-warn';
  if (event === 'connected') return 'badge-ok';
  return '';
};

const TAMPER_LABEL: Record<string, string> = {
  policy: '정책 키 값 삭제·변경', device_enabled: '차단한 장치를 다시 켬', readonly_cleared: '쓰기 금지 해제',
  device_error: '장치 오류 상태', readonly_external: 'AuroEPP 가 걸지 않은 읽기 전용',
};

const KIND_LABEL: Record<string, string> = { usb_disk: 'USB 디스크', sd_card: 'SD 카드', portable: '휴대 기기' };

/** 기록 한 건을 사람이 읽기 쉬운 한 줄 요약으로 */
export function describeEndpoint(row: { category: string; details: Record<string, any> }): string {
  const d = row.details || {};
  if (row.category === 'file_transfer') {
    const parts = [d.path || d.file_name];
    if (d.count > 1) parts.push(`${d.count}회`);
    if (d.device) parts.push(`장치: ${d.device}`);
    return parts.filter(Boolean).join(' · ');
  }
  if (row.category === 'removable_storage') {
    if (d.what && !d.model) {
      // v3.0 P3 변조·외부 차단 의심 (정책 키 등 장치가 아닌 항목)
      return [TAMPER_LABEL[d.what] || d.what, d.name ? `${d.key || ''}\\${d.name}` : '', d.label].filter(Boolean).join(' · ');
    }
    const parts = [d.model || d.label || '이름 없는 장치', KIND_LABEL[d.kind] || '', d.size_gb ? `${d.size_gb}GB` : '', d.drives || ''];
    if (d.vid) parts.push(`${d.vid}:${d.pid}${d.usb_serial ? ` S/N ${d.usb_serial}` : ''}`);
    else if (d.serial) parts.push(`S/N ${d.serial}`);
    if (d.what) parts.push(TAMPER_LABEL[d.what] || d.what);
    if (d.result && d.result !== 'ok') parts.push(`처리 실패: ${d.result}`);
    return parts.filter(Boolean).join(' · ');
  }
  if (row.category === 'network') {
    const type = d.connection_type === 'wifi' ? 'Wi-Fi' : '유선';
    const ip = d.ipv4 ? `IP ${d.ipv4}${d.previous_ipv4 ? ` (이전 ${d.previous_ipv4})` : ''}` : '';
    return [type, d.ssid || d.profile, d.interface, ip].filter(Boolean).join(' · ');
  }
  return Object.values(d).join(' ');
}

/** CSV 내보내기 (엑셀에서 한글이 깨지지 않도록 BOM 포함) */
export function downloadCsv(filename: string, header: string[], rows: (string | number)[][]) {
  const esc = (v: string | number) => {
    let s = String(v ?? '');
    // 엑셀 수식 주입 방지: =, +, -, @, 탭/CR 로 시작하는 값은 앞에 ' 를 붙여 글자로 취급
    if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const text = '﻿' + [header, ...rows].map((r) => r.map(esc).join(',')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(a.href);
    a.remove();
  }, 1500);
}

export const fmtTs = (ts?: number | null) => (ts ? new Date(ts * 1000).toLocaleString('ko-KR') : '-');
