import React from 'react';
import { WuJob } from '../../types';

export const WU_ACTIVE = ['queued', 'sent', 'window', 'downloading', 'installing'];
export const WU_CANCELLABLE = ['queued', 'sent', 'window', 'downloading', 'installing'];

const CLS: Record<string, string> = {
  done: 'badge-ok',
  partial: 'badge-warn',
  failed: 'badge-danger',
  cancelled: '',
  reboot: 'badge-warn',
};

/** 업데이트 설치 작업 상태 배지 (+ 진행률 막대) */
export const WuJobBadge: React.FC<{ job?: WuJob | null; compact?: boolean }> = ({ job, compact }) => {
  if (!job) return <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>-</span>;
  const running = job.state === 'downloading' || job.state === 'installing';
  const cls = CLS[job.state] ?? 'badge-warn';
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: compact ? 0 : 140 }}>
      <span className={`badge ${cls}`} style={{ alignSelf: 'flex-start' }} title={job.detail}>
        업데이트 · {job.state_label}
        {running ? ` ${job.progress}%` : ''}
      </span>
      {running && (
        <div style={{ height: 4, borderRadius: 2, background: 'var(--border-subtle)', overflow: 'hidden' }}>
          <div style={{ width: `${job.progress}%`, height: '100%', background: 'var(--accent-primary)' }} />
        </div>
      )}
    </div>
  );
};
