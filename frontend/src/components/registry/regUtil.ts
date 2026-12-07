import { PolicyItem, RegCompState, RegType } from '../../types';

export const REG_TYPES: { v: RegType; label: string }[] = [
  { v: 'DWORD', label: 'DWORD (32비트 숫자)' },
  { v: 'QWORD', label: 'QWORD (64비트 숫자)' },
  { v: 'SZ', label: '문자열' },
  { v: 'EXPAND_SZ', label: '확장 문자열 (%변수%)' },
  { v: 'MULTI_SZ', label: '다중 문자열 (줄마다 1개)' },
  { v: 'BINARY', label: '바이너리 (16진수)' },
];

export const COMP_LABEL: Record<RegCompState, { text: string; cls: string }> = {
  compliant: { text: '준수', cls: 'badge-ok' },
  reapplied: { text: '변경 감지·재적용', cls: 'badge-warn' },
  failed: { text: '적용 실패', cls: 'badge-danger' },
  pending: { text: '로그온 대기', cls: '' },
  suspended: { text: '롤백으로 일시 해제', cls: '' },
};

export const itemHive = (i: PolicyItem) => (i.hive || 'HKLM').toUpperCase();
export const itemKey = (i: PolicyItem) => `${itemHive(i)}\\${i.path}\\${i.name}`.toUpperCase();
export const fullPath = (i: PolicyItem) => `${itemHive(i)}\\${i.path}\\${i.name}`;

export function showValue(i: PolicyItem): string {
  if (i.op === 'delete') return '삭제 예정';
  if (Array.isArray(i.value)) return i.value.join(' ⏎ ');
  if (i.type === 'BINARY') return `0x${String(i.value)} (${String(i.value).length / 2}바이트)`;
  return String(i.value);
}

/** 화면 입력(문자열) → 형식에 맞는 값. 잘못되면 오류 문구를 던진다 */
export function parseValue(type: RegType, raw: string): string | number | string[] {
  const t = raw.trim();
  if (type === 'DWORD' || type === 'QWORD') {
    if (!/^\d+$/.test(t)) throw new Error(`${type}는 0 이상의 정수로 입력하세요.`);
    if (type === 'DWORD') {
      const n = Number(t);
      if (n > 4294967295) throw new Error('DWORD 범위(0~4294967295)를 벗어났습니다.');
      return n;
    }
    // QWORD 는 자바스크립트 숫자 정밀도를 넘을 수 있어 9007199254740991 초과는 문자열로 보낸다 (서버가 정수로 바꿈)
    return BigInt(t) > BigInt(Number.MAX_SAFE_INTEGER) ? t : Number(t);
  }
  if (type === 'MULTI_SZ') {
    const lines = raw.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (!lines.length) throw new Error('다중 문자열은 한 줄 이상 입력하세요.');
    return lines;
  }
  if (type === 'BINARY') {
    const hex = t.replace(/\s+/g, '').replace(/^0x/i, '');
    if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new Error('바이너리는 16진수 두 자리씩 입력하세요 (예: 00 ff 10).');
    return hex.toLowerCase();
  }
  return raw;
}

/** 키가 같은 항목은 바꾸고 새 항목은 뒤에 붙인다 */
export function mergeItems(base: PolicyItem[], add: PolicyItem[]): PolicyItem[] {
  const keys = new Set(add.map(itemKey));
  return [...base.filter((x) => !keys.has(itemKey(x))), ...add];
}

export function downloadCsv(filename: string, rows: (string | number)[][]) {
  const esc = (v: string | number) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const blob = new Blob(['﻿' + rows.map((r) => r.map(esc).join(',')).join('\r\n')], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
