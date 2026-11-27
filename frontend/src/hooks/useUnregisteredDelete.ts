import { useCallback } from 'react';
import { apiFetch, errorMessage } from '../api';
import { useConsole } from '../context/ConsoleContext';
import { Agent } from '../types';

/** 미등록 PC(승인 대기·거부) 영구 삭제 — 관리자 전용
 *  에이전트가 아직 실행 중인 PC는 다음 등록 요청 때 승인 대기로 다시 나타난다. */
export function useUnregisteredDelete() {
  const { showToast, fetchState, state } = useConsole();
  return useCallback(
    async (targets: Agent[]): Promise<boolean> => {
      if (!targets.length) return false;
      const alive = targets.filter((a) => a.alive).length;
      const names = targets.slice(0, 8).map((a) => a.hostname).join(', ') + (targets.length > 8 ? ` 외 ${targets.length - 8}대` : '');
      const warn = alive
        ? `\n\n※ 이 중 ${alive}대는 에이전트가 아직 응답 중이라 삭제 후 곧 승인 대기로 다시 나타납니다.\n   다시 나타나지 않게 하려면 삭제 대신 '거부'로 두거나 해당 PC의 에이전트를 제거하세요.`
        : '';
      if (!window.confirm(`미등록 PC ${targets.length}대를 목록에서 영구 삭제합니다.\n대상: ${names}${warn}\n\n계속할까요?`)) return false;
      try {
        const r = await apiFetch<{ deleted: number; skipped_active: string[]; still_running: string[] }>(
          '/agents/bulk-delete', { machine_ids: targets.map((a) => a.machine_id) });
        showToast(`🗑 미등록 PC ${r.deleted}대를 영구 삭제했습니다.` +
          (r.still_running.length ? ` (응답 중 ${r.still_running.length}대는 다시 등록될 수 있음)` : ''));
        fetchState();
        return true;
      } catch (e) {
        alert(errorMessage(e));
        return false;
      }
    },
    [showToast, fetchState, state]
  );
}
