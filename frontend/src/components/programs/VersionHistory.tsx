import React, { useEffect, useState } from 'react';
import { History } from 'lucide-react';
import { apiFetch } from '../../api';

interface Ver {
  id: number;
  version: string;
  filename: string;
  size: number;
  created_by: string;
  created_at: number;
  current: boolean;
  installed_count: number;
  success: number;
  failed: number;
  file_ok: boolean;
}

/** 버전별 패키지 이력 (S6): 같은 이름으로 등록된 버전들, 누르면 그 버전으로 이동 */
export const VersionHistory: React.FC<{ packageId: number; refreshKey: unknown; onSelect: (id: number) => void }> = ({ packageId, refreshKey, onSelect }) => {
  const [vers, setVers] = useState<Ver[]>([]);
  useEffect(() => {
    apiFetch<{ versions: Ver[] }>(`/packages/${packageId}/versions`).then((r) => setVers(r.versions)).catch(() => setVers([]));
  }, [packageId, refreshKey]);
  if (vers.length <= 1) return null;
  return (
    <div className="version-history">
      <History size={13} /> 버전 이력
      {vers.map((v) => (
        <button key={v.id} className={`chip ${v.current ? 'on' : ''}`} onClick={() => onSelect(v.id)}
          title={`${v.filename} · ${new Date(v.created_at * 1000).toLocaleDateString('ko-KR')} ${v.created_by} 등록`}>
          {v.version || '(버전 없음)'} · 설치 {v.installed_count}대{v.failed ? ` · 실패 ${v.failed}` : ''}{v.file_ok ? '' : ' · 파일 없음'}
        </button>
      ))}
    </div>
  );
};
