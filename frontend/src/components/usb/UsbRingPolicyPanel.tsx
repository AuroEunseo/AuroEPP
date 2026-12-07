import React from 'react';
import { Layers } from 'lucide-react';
import { STORAGE_MODES, StorageMode, fmtTs, modeLabel } from '../../utils/deviceSecurity';
import { UsbOverview } from './usbUtil';

interface Props {
  overview: UsbOverview | null;
  isAdmin: boolean;
  busy: boolean;
  onSet: (ring: string, mode: StorageMode) => void;
}

/** 그룹(배포 링)별 기본 저장장치 정책 카드 (U1). PC 예외가 없는 PC는 이 값을 따른다 */
export const UsbRingPolicyPanel: React.FC<Props> = ({ overview, isAdmin, busy, onSet }) => {
  if (!overview) return null;
  return (
    <section className="glass-card panel usb-ring-panel">
      <div className="panel-header">
        <h3 className="panel-title">
          <Layers size={15} style={{ color: 'var(--accent-text)' }} />
          <span>그룹 정책</span>
        </h3>
        <span className="page-desc">
          적용 순서: 임시 허용 → PC 예외 → 그룹 정책 · 승인 USB 는 차단이어도 지정한 모드로 사용 · 변경은 켜진 PC에 10초 안에 반영
        </span>
      </div>
      <div className="usb-ring-grid">
        {overview.rings.map((r) => (
          <div key={r.ring} className="usb-ring-card">
            <div className="usb-ring-head">
              <strong className="mono">{r.ring} · {modeLabel(r.mode)}</strong>
              <span className="cell-sub">
                PC {r.pcs}대{r.exceptions ? ` · 예외 ${r.exceptions}대` : ''}
                {r.legacy ? ` · 구버전 ${r.legacy}대` : ''}
              </span>
            </div>
            <div className="seg" style={{ marginTop: 8 }}>
              {STORAGE_MODES.map((m) => (
                <button key={m.key} disabled={busy || !isAdmin || r.mode === m.key}
                  title={isAdmin ? m.desc : `${m.desc} (관리자 전용)`}
                  className={`seg-btn ${r.mode === m.key ? `on ${m.key}` : ''}`} onClick={() => onSet(r.ring, m.key)}>
                  {m.label}
                </button>
              ))}
            </div>
            <div className="cell-sub" style={{ marginTop: 6 }}>
              {r.set ? `${r.updated_by} · ${fmtTs(r.updated_at)}` : `미지정 — 기본값 '${modeLabel(overview.default_mode)}' 적용`}
            </div>
          </div>
        ))}
      </div>
      {overview.legacy > 0 && (
        <p className="page-desc" style={{ marginTop: 8, color: '#d97706' }}>
          에이전트 1.6 미만 PC {overview.legacy}대: 그룹 정책·임시 허용은 적용되지만 승인 USB 목록·사용 요청·오프라인 코드·변조 감지는
          에이전트를 올린 뒤 동작합니다.
        </p>
      )}
    </section>
  );
};
