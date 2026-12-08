/** 에이전트가 보고하는 Windows 업데이트 항목 (대기/이력 공용) */
export interface UpdateItem {
  id?: string;
  kb: string;
  title: string;
  size?: number; // 바이트
  sev?: string;
  cat?: string;
  hid?: boolean; // 숨김(차단) 여부
  dl?: boolean;
  rb?: boolean;
  date?: string;
  rc?: number; // 결과 코드: 2 성공, 3 부분 성공, 4 실패, 5 중단
  op?: number; // 1 설치, 2 제거
  drv?: boolean; // 드라이버 업데이트 (에이전트 1.4+)
  hr?: string; // 설치 이력의 오류 코드 (에이전트 1.4+)
}

/** v3.0 P1: Windows 업데이트 설치 작업 */
export type WuJobState =
  | 'queued' | 'sent' | 'window' | 'downloading' | 'installing' | 'reboot'
  | 'done' | 'partial' | 'failed' | 'cancelled';

export interface WuJobResult {
  uid: string;
  kb: string;
  title: string;
  drv?: boolean;
  phase: 'download' | 'install' | 'skip';
  rc: number | null;
  rc_text?: string;
  hr: string;
  hr_text?: string;
  reboot?: boolean;
  note?: string;
}

export interface WuJob {
  id: number;
  state: WuJobState;
  state_label: string;
  progress: number;
  detail: string;
  mode: 'all' | 'selected';
  count: number;
  reboot_required: boolean;
  created_by: string;
  created_at: number;
  updated_at: number;
  finished_at?: number | null;
  results?: WuJobResult[];
  hostname?: string;
  machine_id?: string;
}

export interface WuFailure {
  rc: number | null;
  rc_text: string;
  hr: string;
  hr_text: string;
  phase: string;
  at: number;
}

export interface WuRuleRef {
  ring: string;
  action: 'block' | 'allow' | 'install';
}

/** 사내 PC가 보고한 업데이트 (UpdateID 기준) */
export interface WuUpdateRow {
  update_id: string;
  kb: string;
  title: string;
  kind: 'software' | 'driver';
  category: string;
  severity: string;
  size: number;
  reboot: boolean;
  last_seen: number;
  pending: number;
  hidden: number;
  failed: number;
  installed: number;
  uid_rules: WuRuleRef[];
  kb_rules: WuRuleRef[];
}

export interface WuUpdateAgent {
  machine_id: string;
  hostname: string;
  ring: string;
  online: boolean;
  state: 'pending' | 'hidden' | 'installed' | 'failed';
  rc: number | null;
  rc_text: string;
  hr: string;
  hr_text: string;
  phase: string;
  updated_at: number;
}

export interface MaintWindowCfg {
  enabled: boolean;
  days: number[]; // 월=0 … 일=6
  start: string;
  end: string;
  grace_min: number;
  auto_reboot: boolean;
}

export interface Agent {
  machine_id: string;
  hostname: string;
  ip: string;
  os_name: string;
  os_build: string;
  mac_addr?: string;
  cpu_info?: string;
  ram_gb?: string;
  token_preview: string;
  status: 'pending' | 'active' | 'rejected';
  ring: string;
  last_seen: number;
  online?: boolean;
  alive?: boolean; // 승인 대기/거부 PC가 최근 등록 요청을 보냈는지 (통신 확인)
  applied_hash: string;
  target_hash?: string;
  reboot_required: boolean;
  hotfix: string;
  agent_ver: string;
  pend: UpdateItem[];
  hist_count?: number;
  queued_count?: number; // 다음 부팅(재연결) 시 적용될 대기 명령 수
  boot_ts?: number | null;
  reconnect_waiting?: boolean; // 재부팅 명령 후 재연결 확인 중
  upd_ts?: number;
  usb_storage_blocked?: boolean;
  usb_storage_applied?: boolean | null;
  /** 저장장치 정책 (allow · readonly · block) 과 에이전트가 적용을 확인한 정책 */
  usb_mode?: 'allow' | 'readonly' | 'block';
  usb_mode_applied?: 'allow' | 'readonly' | 'block' | null;
  /** 마지막 정책 적용 실패 사유 */
  usb_apply_msg?: string;
  /** 임시 허용 종료 시각 (없으면 null) */
  usb_temp_until?: number | null;
  /** v3.0 P3: 기본 정책(그룹 정책 또는 PC 예외) · PC 예외 여부 · 진행 중 임시 허용 모드 · 에이전트 1.6 이상 여부 */
  usb_base?: 'allow' | 'readonly' | 'block';
  usb_exception?: boolean;
  usb_grant_mode?: '' | 'allow' | 'readonly';
  usb_grant_until?: number | null;
  usb2?: boolean;
  usb_devices?: { label: string; decision: string; why?: string }[];
  /** 메인보드 시리얼 ('미기록' = 제조사가 기록하지 않음) */
  board_serial?: string;
  /** 진행 중이거나 최근(3일) 끝난 업데이트 설치 작업 */
  wu_job?: WuJob | null;
  /** v3.0 P2: 구버전 에이전트라 보내지 않은 정책 항목 수, PC 전용 정책 수, 정책 준수 집계 */
  policy_skipped?: number;
  pc_policy_count?: number;
  reg_comp?: RegCompSummary | null;
}

/** v3.0 P2: 레지스트리 값 형식 (DWORD·SZ 외 4종 추가) */
export type RegType = 'DWORD' | 'QWORD' | 'SZ' | 'EXPAND_SZ' | 'MULTI_SZ' | 'BINARY';

export interface PolicyItem {
  hive?: 'HKLM' | 'HKCU'; // 없으면 HKLM (이전 형식)
  path: string;
  name: string;
  type: RegType;
  value: string | number | string[];
  op?: 'delete';
  note?: string;
}

export interface RegBlockDef {
  id: string;
  title: string;
  desc: string;
  hive?: 'HKLM' | 'HKCU';
  path: string;
  name: string;
  type: 'DWORD' | 'SZ';
  enabledValue: number | string;
  disabledValue: number | string;
  hasParam?: 'days' | 'version';
  paramName?: string;
}

export interface RegTemplateDef {
  id: string;
  name: string;
  description: string;
  builtin: boolean;
  items: PolicyItem[];
  created_by?: string;
}

export type RegCompState = 'compliant' | 'reapplied' | 'failed' | 'pending' | 'suspended';

export interface RegCompRow {
  key: string;
  hive: string;
  path: string;
  name: string;
  state: RegCompState;
  msg: string;
  drifts: number;
  users: number;
  checked_at?: number;
}

export interface RegCompSummary {
  compliant: number;
  reapplied: number;
  failed: number;
  pending: number;
  suspended: number;
  total: number;
}

export interface RegCompItem extends Omit<RegCompRow, 'state' | 'msg' | 'drifts' | 'users'>, Omit<RegCompSummary, 'total'> {
  agents: (RegCompRow & { machine_id: string; hostname: string })[];
}

export interface RegQueryInfo {
  id: number;
  hive: string;
  path: string;
  name: string;
  target: string;
  target_count: number;
  skipped: number;
  received: number;
  created_by: string;
  created_at: number;
}

export interface RegQueryValue {
  sid: string;
  user: string;
  exists: boolean;
  type: string;
  value: string;
}

export interface RegQueryResultRow {
  machine_id: string;
  hostname: string;
  ring: string;
  online: boolean;
  ok: boolean;
  msg: string;
  values: RegQueryValue[];
  received_at: number;
}

export interface KbRule {
  kb: string;
  ring: string;
  action: 'block' | 'allow' | 'install';
  note?: string;
}

export interface EventLog {
  id: number;
  ts: number;
  host: string;
  msg: string;
}

export interface CatalogItem {
  kb: string;
  title: string;
  category: string;
  summary: string;
  release_date: string;
  source: string;
  installed_count: number;
  pending_count: number;
}

export interface DashboardState {
  now: number;
  agents: Agent[];
  pending_agents: Agent[];
  rejected_agents: Agent[];
  policies: Record<string, { items: PolicyItem[]; hash: string }>;
  rules: KbRule[];
  events: EventLog[];
  catalog?: CatalogItem[];
  notification_count: number;
  defaults?: { target_release: string };
  server?: { host: string; port: number };
  limits?: { online_sec: number; pending_alive_sec: number; retention_days: number; history_keep: number };
}

export interface RegistryChange {
  id: number;
  ts: number;
  source: 'policy' | 'rollback' | 'drift';
  policy_hash: string;
  path: string;
  name: string;
  op: 'set' | 'delete';
  old_exists: boolean;
  old_type: number | null;
  old_value: any;
  new_exists: boolean;
  new_type: number | null;
  new_value: any;
  rollback_state: '' | 'requested' | 'done' | 'failed';
  rollback_ts?: number | null;
  rollback_msg?: string;
}

export interface QueuedCommand {
  id: number;
  type: string;
  label: string;
  payload: Record<string, any>;
  created_at: number;
}

export interface AgentDetail {
  machine_id: string;
  deployments?: Deployment[];
  online: boolean;
  boot_ts?: number | null;
  reconnect_waiting?: boolean;
  queued_commands: QueuedCommand[];
  hist: UpdateItem[];
  hist_ts?: number | null;
  registry_changes: RegistryChange[];
  wu_jobs?: WuJob[];
  wu_failed?: Record<string, WuFailure>;
  wu_supports_jobs?: boolean;
  reg_compliance?: RegCompRow[];
  pc_policy?: PolicyItem[];
  reg2?: boolean;
}

export interface NotificationItem {
  id: number;
  ts: number;
  level: 'info' | 'warn' | 'error';
  category: string;
  title: string;
  message: string;
  machine_id: string;
}

export interface AccessLogItem {
  id: number;
  ts: number;
  username: string;
  ip: string;
  action: string;
  ok: boolean;
  detail: string;
}

export interface SystemStatus {
  ready: boolean;
  phase: string;
  message: string;
  steps: { ts: number; phase: string; message: string }[];
  error: string;
  backup_file: string;
  rebuilt_tables: string[];
}

export interface ConsoleAccount {
  username: string;
  role: 'admin' | 'operator';
  role_label: string;
  must_change: boolean;
  created_by: string;
  created_at: number;
  updated_at: number;
  last_active?: number | null;
  /** v3.0 P6: 2단계 인증 등록 여부 · 운영자 관리 범위(null = 전체) */
  totp?: boolean;
  totp_required?: boolean;
  scope?: string[] | null;
}

/** 10초 주기 경량 상태 (온라인 판정 + 변경 감지) */
export interface Presence {
  now: number;
  rev: string;
  last_seen: Record<string, number>;
  notification_count: number;
  online_sec: number;
}

/** 좌측 메뉴 키 */
export type MenuKey =
  | 'dashboard'
  | 'pcs-managed'
  | 'pcs-pending'
  | 'pcs-rejected'
  | 'notifications'
  | 'policy-registry'
  | 'policy-rules'
  | 'device-usb-policy'
  | 'device-file-logs'
  | 'drivers'
  | 'hardware'
  | 'programs'
  | 'logs'
  | 'logs-filtered'
  | 'settings';

/** 사내 공용 프로그램 (배포용 설치 파일) */
export interface SoftwarePackage {
  sig_status?: string;
  sig_label?: string;
  sig_signer?: string;
  av_status?: string;
  id: number;
  name: string;
  version: string;
  publisher: string;
  filename: string;
  size: number;
  sha256: string;
  kind: 'msi' | 'exe' | 'script' | 'driver';
  install_args: string;
  uninstall_cmd: string;
  detect_name: string;
  timeout_min: number;
  notes: string;
  created_by: string;
  created_at: number;
  updated_at: number;
  installed_count?: number;
  active_count?: number;
  failed_count?: number;
  requested_count?: number;
  /** 에이전트 '프로그램 설치 센터' 공개 여부·설명·아이콘 */
  description: string;
  self_service: boolean;
  self_approval: boolean;
  has_icon: boolean;
  icon_rev: number;
  /** v3.0 P6 */
  detect_type?: string;
  detect_value?: string;
  detect_label?: string;
  prereq_ids?: number[];
  script_type?: string;
  update_count?: number;
}

/** PC 1대에 대한 프로그램 설치/삭제 요청 */
export interface Deployment {
  id: number;
  package_id: number;
  machine_id: string;
  action: 'install' | 'uninstall';
  status:
    | 'requested'
    | 'queued'
    | 'sent'
    | 'downloading'
    | 'installing'
    | 'uninstalling'
    | 'success'
    | 'failed'
    | 'cancelled'
    | 'rejected'
    | 'waiting';
  status_label: string;
  progress: number;
  exit_code: number | null;
  message: string;
  requested_by: string;
  created_at: number;
  updated_at: number;
  package_name: string;
  package_version: string;
  hostname?: string;
  /** v3.0 P6: 스크립트 출력 끝 4KB · 단계 배포 · 재시도 */
  output?: string;
  rollout_id?: number | null;
  attempt?: number;
}

export interface PackageStatusRow {
  machine_id: string;
  hostname: string;
  ip: string;
  ring: string;
  online: boolean;
  installed: boolean;
  installed_version: string;
  software_ts: number | null;
  deployment: Deployment | null;
  /** v3.0 P6: none | installed | update */
  state?: string;
  agent_ver?: string;
  p6?: boolean;
}
