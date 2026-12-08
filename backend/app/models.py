import time
from sqlalchemy import Boolean, Column, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from .database import Base

# 참고: 기존 DB에 새로 추가되는 컬럼은 반드시 server_default 또는 nullable 로 정의한다.
#       (migrations.py 가 기존 데이터를 새 테이블로 복사할 때 빈 값이 채워지도록)


class Agent(Base):
    __tablename__ = "agents"

    machine_id = Column(String(64), primary_key=True, index=True)
    hostname = Column(String(128), nullable=False)
    ip = Column(String(64), default="")
    os_name = Column(String(128), default="")
    os_build = Column(String(64), default="")
    mac_addr = Column(String, default="-", server_default="-")
    cpu_info = Column(String, default="-", server_default="-")
    ram_gb = Column(String, default="-", server_default="-")

    # 에이전트 PC에서 생성한 고유 토큰의 해시값 및 콘솔 표시용 마스킹 문자열
    token_hash = Column(String(128), nullable=False)
    token_preview = Column(String(32), default="")

    # pending(승인대기) | active(정상등록) | rejected(거부됨)
    status = Column(String(20), default="pending", index=True)
    ring = Column(String(32), default="ring1")

    last_seen = Column(Float, default=time.time)
    applied_hash = Column(String(32), default="")
    reboot_required = Column(Boolean, default=False)
    hotfix = Column(Text, default="")  # 설치 KB 목록 (길이 제한 없음)
    agent_ver = Column(String(32), default="1.0")

    pend_json = Column(Text, default="[]")
    hist_json = Column(Text, default="[]")  # 설치/제거 이력, 최대 HISTORY_KEEP 건
    upd_ts = Column(Float, nullable=True)
    hist_ts = Column(Float, nullable=True)  # 이력이 마지막으로 갱신된 시각
    boot_ts = Column(Float, nullable=True)  # PC 마지막 부팅 시각 (에이전트 보고)
    service_started_at = Column(Float, nullable=True)  # 에이전트 서비스 시작 시각
    # 재부팅 명령 전달 후 재연결 확인 (since: 명령 전달 시각, until: 확인 기한)
    reconnect_watch_since = Column(Float, nullable=True)
    reconnect_watch_until = Column(Float, nullable=True)
    # 설치된 프로그램 목록 ('프로그램 추가/제거' 기준, 설치 여부 확인용) [{name, version, publisher}]
    software_json = Column(Text, default="[]", server_default="[]")
    software_ts = Column(Float, nullable=True)
    usb_storage_blocked = Column(Boolean, default=False, server_default="0")
    usb_storage_applied = Column(Boolean, nullable=True)
    # 저장장치 정책: '' = 이전 버전 값(usb_storage_blocked)을 따름 | allow | readonly | block
    usb_mode = Column(String(16), default="", server_default="")
    usb_mode_applied = Column(String(16), nullable=True)  # 에이전트가 적용을 확인한 모드
    usb_temp_until = Column(Float, nullable=True)  # 임시 허용 종료 시각
    usb_temp_prev = Column(String(16), default="", server_default="")  # 임시 허용 종료 후 돌아갈 모드
    usb_apply_msg = Column(String(256), default="", server_default="")  # 마지막 정책 적용 실패 사유 (성공 시 빈 값)
    board_serial = Column(String(128), default="", server_default="")  # 메인보드 시리얼
    # v3.0 P3 USB: usb_mode 는 '기본 정책'(그룹 정책 또는 PC 예외). 임시 허용은 usb_grants 표 (아래는 빠른 조회용 요약)
    usb_exception = Column(Boolean, default=False, server_default="0")  # True 면 그룹 정책 대신 usb_mode 고정
    usb_grant_mode = Column(String(16), default="", server_default="")  # 진행 중 임시 허용 중 가장 넓은 모드
    usb_grant_until = Column(Float, nullable=True)
    usb_ocode_key = Column(String(64), default="", server_default="")  # 오프라인 코드용 PC 비밀키 (hex)
    usb_state_json = Column(Text, default="", server_default="")  # 에이전트가 보고한 장치 판정 요약
    usb_state_ts = Column(Float, nullable=True)
    # v3.0 P4 드라이버: 마지막 인벤토리 해시·수집 시각, 드라이버 저장소 목록(롤백 가능 판단)
    drv_hash = Column(String(32), default="", server_default="")
    drv_ts = Column(Float, nullable=True)
    drv_store_json = Column(Text, default="", server_default="")
    # v3.0 P6 감지 규칙(파일·레지스트리) 평가 결과 {package_id: 버전 또는 ""}
    pkg_detect_json = Column(Text, default="{}", server_default="{}")

    commands = relationship("AgentCommand", back_populates="agent", cascade="all, delete-orphan")
    reg_changes = relationship("RegistryChange", back_populates="agent", cascade="all, delete-orphan")
    deployments = relationship("PackageDeployment", back_populates="agent", cascade="all, delete-orphan")


class AgentCommand(Base):
    """개별 PC 전용 명령 큐 (오프라인이면 보관 후 다음 부팅·재연결 시 전달, COMMAND_KEEP_DAYS 경과 시 만료)"""
    __tablename__ = "agent_commands"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    # scan, install_all, install_kb, hide_kb, unhide_kb, reboot, shutdown, report_history, reg_rollback
    cmd_type = Column(String(32), nullable=False)
    payload_json = Column(Text, default="{}")
    # queued(대기) | delivered(전달됨, 에이전트 수신 확인 대기)
    status = Column(String(20), default="queued", index=True)
    created_at = Column(Float, default=time.time, index=True)
    delivered_at = Column(Float, nullable=True)

    agent = relationship("Agent", back_populates="commands")


class RegistryChange(Base):
    """에이전트가 정책/롤백으로 변경한 레지스트리 값의 변경 전·후 기록 (롤백용)"""
    __tablename__ = "registry_changes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    cid = Column(String(64), unique=True, index=True)  # 에이전트가 발급한 변경 고유 ID (중복 보고 방지)
    ts = Column(Float, default=time.time, index=True)
    source = Column(String(16), default="policy")  # policy | rollback
    policy_hash = Column(String(32), default="")
    path = Column(String(512), nullable=False)
    name = Column(String(256), nullable=False)
    op = Column(String(16), default="set")  # set | delete
    old_exists = Column(Boolean, default=False)
    old_type = Column(Integer, nullable=True)  # winreg 타입 코드 (REG_SZ=1, REG_DWORD=4 ...)
    old_value = Column(Text, default="null")  # JSON
    new_exists = Column(Boolean, default=True)
    new_type = Column(Integer, nullable=True)
    new_value = Column(Text, default="null")  # JSON
    rollback_state = Column(String(16), default="", server_default="")  # '' | requested | done | failed
    rollback_ts = Column(Float, nullable=True)
    rollback_msg = Column(String(256), default="", server_default="")

    agent = relationship("Agent", back_populates="reg_changes")


class SoftwarePackage(Base):
    """사내 공용 프로그램 (업로드한 설치 파일 + 무인 설치 정보)"""
    __tablename__ = "software_packages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    version = Column(String(64), default="")
    publisher = Column(String(128), default="")
    filename = Column(String(256), nullable=False)
    stored_name = Column(String(128), nullable=False)  # 서버 보관 파일명 (packages/ 아래)
    size = Column(Integer, default=0)
    sha256 = Column(String(64), nullable=False)
    kind = Column(String(8), default="exe")  # msi | exe | driver (INF zip, v3.0 P4) | script (ps1·cmd, v3.0 P6)
    install_args = Column(String(512), default="")  # MSI: 추가 속성, EXE: 무인 설치 옵션
    uninstall_cmd = Column(String(1024), default="")  # 비우면 '프로그램 추가/제거' 정보로 자동 제거
    detect_name = Column(String(256), default="")  # 설치 여부 확인용 표시 이름(부분 일치)
    timeout_min = Column(Integer, default=30)
    notes = Column(Text, default="")
    # 에이전트 '프로그램 설치 센터' (사용자 셀프 설치)
    description = Column(String(500), default="")  # 설치 센터에 보이는 설명
    self_service = Column(Boolean, default=False)  # 설치 센터에 공개
    self_approval = Column(Boolean, default=False)  # True: 관리자 승인 후 설치 / False: 누르면 바로 설치
    icon_type = Column(String(8), default="")  # png | ico ('' = 아이콘 없음)
    icon_rev = Column(Integer, default=0)  # 아이콘 교체 시 증가 (화면 캐시 갱신용)
    # 업로드 시 검사 결과: sig_status = valid | unsigned | invalid | unknown(Windows 아닌 서버 등)
    sig_status = Column(String(16), default="")
    sig_signer = Column(String(256), default="")
    av_status = Column(String(16), default="")  # clean | detected | skipped
    # v3.0 P6 감지 규칙(S2): name(표시 이름 = detect_name) | msi(ProductCode) | file(파일 버전) | reg(레지스트리 값)
    detect_type = Column(String(8), default="name", server_default="name")
    detect_value = Column(String(512), default="", server_default="")
    prereq_json = Column(Text, default="[]", server_default="[]")  # 선행 프로그램 ID 목록 (S6)
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time)
    updated_at = Column(Float, default=time.time)

    deployments = relationship("PackageDeployment", back_populates="package", cascade="all, delete-orphan")


class PackageDeployment(Base):
    """프로그램 설치/삭제 요청 1건 (PC 1대 기준) 의 진행 상태"""
    __tablename__ = "package_deployments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    package_id = Column(Integer, ForeignKey("software_packages.id", ondelete="CASCADE"), index=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    action = Column(String(16), default="install")  # install | uninstall
    # requested(셀프 설치 승인 대기) | queued(PC 꺼짐·대기) | sent(전달됨) | downloading | installing | uninstalling
    # | success | failed | cancelled | rejected(승인 거절)
    status = Column(String(16), default="queued", index=True)
    progress = Column(Integer, default=0)
    exit_code = Column(Integer, nullable=True)
    message = Column(String(512), default="")
    command_id = Column(Integer, nullable=True)  # 아직 전달 전이면 대기열 명령 ID (취소용)
    requested_by = Column(String(64), default="")
    # v3.0 P6: 스크립트 출력 끝 4KB(S4) · 단계 배포 ID(S5) · 시도 횟수(재시도) · 선행 프로그램 배포 ID(S6, status=waiting)
    output = Column(Text, default="", server_default="")
    rollout_id = Column(Integer, nullable=True, index=True)
    rollout_stage = Column(Integer, nullable=True)
    attempt = Column(Integer, default=1, server_default="1")
    after_id = Column(Integer, nullable=True)
    created_at = Column(Float, default=time.time, index=True)
    updated_at = Column(Float, default=time.time)

    package = relationship("SoftwarePackage", back_populates="deployments")
    agent = relationship("Agent", back_populates="deployments")


class Policy(Base):
    __tablename__ = "policies"

    ring = Column(String(32), primary_key=True)
    items_json = Column(Text, default="[]")


class KbRule(Base):
    __tablename__ = "kb_rules"

    kb = Column(String(20), primary_key=True)
    ring = Column(String(32), primary_key=True)  # '*' 또는 특정 링 이름
    action = Column(String(16), nullable=False)  # block | allow | install
    note = Column(String(256), default="")
    updated_at = Column(Float, default=time.time)


class EventLog(Base):
    __tablename__ = "event_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(Float, default=time.time, index=True)
    host = Column(String(128), nullable=False)
    msg = Column(Text, nullable=False)


class UpdateObservation(Base):
    """Windows Update metadata and result snapshots retained for 90 days."""
    __tablename__ = "update_observations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_key = Column(String(64), unique=True, index=True, nullable=False)
    machine_id = Column(String(64), index=True, nullable=False)
    hostname = Column(String(128), default="")
    update_id = Column(String(128), default="", index=True)
    kb = Column(String(32), default="", index=True)
    title = Column(String(512), default="")
    category = Column(String(256), default="")
    state = Column(String(24), default="available")
    result_code = Column(Integer, nullable=True)
    observed_at = Column(Float, default=time.time, index=True)


class EndpointLog(Base):
    """Operational endpoint telemetry retained for 30 days."""
    __tablename__ = "endpoint_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), index=True, nullable=False)
    hostname = Column(String(128), default="")
    category = Column(String(32), index=True, nullable=False)  # network | removable_storage | file_transfer
    event = Column(String(32), default="")
    event_uid = Column(String(40), nullable=True, index=True)  # 에이전트가 붙인 고유 ID (재전송 중복 방지)
    details_json = Column(Text, default="{}")
    occurred_at = Column(Float, default=time.time, index=True)


class AccessLog(Base):
    """관리자 콘솔 접속 로그 (로그인 성공/실패, 로그아웃, 비밀번호 변경)"""
    __tablename__ = "access_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(Float, default=time.time, index=True)
    username = Column(String(64), default="")
    ip = Column(String(64), default="")
    action = Column(String(32), nullable=False)  # login | login_fail | logout | password_change ...
    ok = Column(Boolean, default=True)
    detail = Column(String(256), default="")


class Notification(Base):
    """콘솔 알림 탭에 표시할 '확인 필요' 이벤트. 관리자가 확인하면 삭제된다."""
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(Float, default=time.time, index=True)
    level = Column(String(8), default="info")  # info | warn | error
    category = Column(String(32), default="")  # register | command | policy | rollback | agent | system | security
    title = Column(String(128), nullable=False)
    message = Column(Text, default="")
    machine_id = Column(String(64), default="")


class UpdateCatalog(Base):
    __tablename__ = "update_catalog"
    kb = Column(String, primary_key=True, index=True)
    title = Column(String, default="")
    category = Column(String, default="누적/보안 업데이트")
    summary = Column(String, default="")
    release_date = Column(String, default="")
    source = Column(String, default="agent")  # 'microsoft' | 'agent'
    updated_at = Column(Float, default=0.0)


# ==========================================================
# v3.0 P1: Windows 업데이트 수집·설치 (UpdateID 기준)
# ==========================================================
class WuUpdate(Base):
    """에이전트가 보고한 Windows 업데이트 메타데이터 (UpdateID 기준, KB 번호 없는 드라이버 포함)"""
    __tablename__ = "wu_updates"

    update_id = Column(String(64), primary_key=True)
    kb = Column(String(32), default="", index=True)
    title = Column(String(512), default="")
    kind = Column(String(16), default="software")  # software | driver
    category = Column(String(256), default="")
    severity = Column(String(32), default="")
    size = Column(Float, default=0)
    reboot = Column(Boolean, default=False)
    first_seen = Column(Float, default=time.time)
    last_seen = Column(Float, default=time.time, index=True)


class AgentUpdateState(Base):
    """PC별 업데이트 상태: pending(대기) | hidden(숨김) | installed | failed (마지막 설치 결과 포함)"""
    __tablename__ = "agent_update_states"

    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    update_id = Column(String(64), primary_key=True, index=True)
    state = Column(String(16), default="pending", index=True)
    result_code = Column(Integer, nullable=True)
    hresult = Column(String(16), default="")
    phase = Column(String(16), default="")  # download | install (실패 단계)
    updated_at = Column(Float, default=time.time)


class UpdateRule(Base):
    """UpdateID 규칙 (KB 번호가 없는 업데이트용). KB 규칙(kb_rules)과 함께 적용되며 같은 업데이트면 이 규칙이 우선"""
    __tablename__ = "update_rules"

    update_id = Column(String(64), primary_key=True)
    ring = Column(String(32), primary_key=True)  # '*' 또는 링 이름
    action = Column(String(16), nullable=False)  # block | allow | install
    kb = Column(String(32), default="")
    title = Column(String(512), default="")
    note = Column(String(256), default="")
    updated_at = Column(Float, default=time.time)


class WuJob(Base):
    """Windows 업데이트 설치 작업 1건 (PC 1대). 에이전트가 진행률·업데이트별 결과를 보고"""
    __tablename__ = "wu_jobs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    mode = Column(String(16), default="all")  # all | selected
    uids_json = Column(Text, default="[]")
    # queued(전달 전) | sent | window | downloading | installing | reboot | done | partial | failed | cancelled
    state = Column(String(16), default="queued", index=True)
    progress = Column(Integer, default=0)
    detail = Column(String(256), default="")
    results_json = Column(Text, default="[]")
    reboot_required = Column(Boolean, default=False)
    agent_rev = Column(Integer, default=0)  # 에이전트 보고 순번 (늦게 도착한 옛 보고 무시)
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time, index=True)
    updated_at = Column(Float, default=time.time)
    finished_at = Column(Float, nullable=True)


class MaintWindow(Base):
    """배포 그룹(ring)별 업데이트 설치 유지보수 시간대"""
    __tablename__ = "maint_windows"

    ring = Column(String(32), primary_key=True)
    enabled = Column(Boolean, default=False)
    days = Column(String(32), default="0,1,2,3,4")  # 월=0 … 일=6, 시작 시각이 속한 날 기준
    start = Column(String(5), default="22:00")
    end = Column(String(5), default="06:00")  # 시작보다 이르면 다음 날까지
    grace_min = Column(Integer, default=60)  # 로그인 사용자가 있을 때 재부팅 유예(분)
    auto_reboot = Column(Boolean, default=False)  # 기본은 강제 재부팅하지 않음
    updated_at = Column(Float, default=time.time)


# ==========================================================
# v3.0 P2: 범용 레지스트리 정책 엔진
# ==========================================================
class PcPolicy(Base):
    """PC 전용 레지스트리 정책 (그룹 정책 위에 덮어씀: 같은 하이브·경로·값 이름이면 PC 항목이 우선)"""
    __tablename__ = "pc_policies"

    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    items_json = Column(Text, default="[]")
    updated_by = Column(String(64), default="")
    updated_at = Column(Float, default=time.time)


class RegTemplate(Base):
    """관리자가 저장한 레지스트리 정책 템플릿 (기본 템플릿은 코드에 내장 — reg.py)"""
    __tablename__ = "reg_templates"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    description = Column(String(500), default="")
    items_json = Column(Text, default="[]")
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time)


class RegCompliance(Base):
    """PC별 정책 항목 준수 현황 (에이전트 1.5+ 보고, 보고마다 PC 단위로 교체)"""
    __tablename__ = "reg_compliance"

    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    item_key = Column(String(800), primary_key=True)
    hive = Column(String(8), default="HKLM")
    path = Column(String(512), default="")
    name = Column(String(256), default="")
    # compliant | reapplied(24시간 안에 되돌림) | failed | pending(HKCU 로그온 대기) | suspended(롤백 일시 해제)
    state = Column(String(16), default="compliant", index=True)
    msg = Column(String(256), default="")
    drifts = Column(Integer, default=0)
    users = Column(Integer, default=0)
    policy_hash = Column(String(32), default="")
    checked_at = Column(Float, default=time.time)


class RegQuery(Base):
    """레지스트리 값 수집 조회 요청"""
    __tablename__ = "reg_queries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    hive = Column(String(8), default="HKLM")
    path = Column(String(512), nullable=False)
    name = Column(String(256), nullable=False)
    target = Column(String(64), default="*")  # '*' | 링 이름 | 'pcs'
    target_count = Column(Integer, default=0)
    skipped = Column(Integer, default=0)  # 구버전 에이전트 등 제외 대수
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time, index=True)


class RegQueryResult(Base):
    __tablename__ = "reg_query_results"

    query_id = Column(Integer, ForeignKey("reg_queries.id", ondelete="CASCADE"), primary_key=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    ok = Column(Boolean, default=True)
    msg = Column(String(256), default="")
    values_json = Column(Text, default="[]")
    received_at = Column(Float, default=time.time)


# ============================================================ v3.0 P3 USB 저장매체
class UsbRingPolicy(Base):
    """그룹(배포 링)별 기본 저장장치 정책 (U1). PC 예외가 없으면 이 값을 따른다"""
    __tablename__ = "usb_ring_policies"

    ring = Column(String(32), primary_key=True)
    mode = Column(String(16), default="block")  # allow | readonly | block
    updated_by = Column(String(64), default="")
    updated_at = Column(Float, default=time.time)


class UsbAllow(Base):
    """승인 USB 목록 (U2): VID·PID·(시리얼) 일치 장치는 그룹·PC 정책이 차단이어도 지정 모드로 허용"""
    __tablename__ = "usb_allowlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    vid = Column(String(4), nullable=False)
    pid = Column(String(4), nullable=False)
    serial = Column(String(128), default="")  # 빈 값 = 같은 모델 전체
    label = Column(String(64), default="")
    mode = Column(String(16), default="allow")  # allow | readonly
    scope = Column(String(8), default="all")  # all | ring | pc
    target = Column(String(64), default="")  # 링 이름 또는 machine_id
    note = Column(String(200), default="")
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time)


class UsbGrant(Base):
    """임시 허용·사용 요청 (U3·U4·U6). requested → active → expired | revoked, requested → rejected"""
    __tablename__ = "usb_grants"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    hostname = Column(String(128), default="")
    mode = Column(String(16), default="allow")  # allow | readonly
    minutes = Column(Integer, default=60)
    state = Column(String(16), default="requested", index=True)
    source = Column(String(16), default="console")  # console | request | offline
    reason = Column(String(200), default="")
    requested_user = Column(String(64), default="")  # 요청한 Windows 계정 (운영자에게는 가려서 표시)
    rid = Column(String(40), default="", index=True)  # 에이전트 요청 ID · 오프라인 코드 ID (중복 방지)
    start = Column(Float, nullable=True)
    end = Column(Float, nullable=True)
    decided_by = Column(String(64), default="")
    decided_at = Column(Float, nullable=True)
    note = Column(String(200), default="")  # 거부·회수 사유
    created_at = Column(Float, default=time.time, index=True)


class UsbOfflineCode(Base):
    """오프라인 코드 발급 이력 (U6). 코드 자체는 저장하지 않는다 (발급 화면에서 한 번만 표시)"""
    __tablename__ = "usb_offline_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    hostname = Column(String(128), default="")
    mode = Column(String(16), default="allow")
    minutes = Column(Integer, default=60)
    code_key = Column(String(32), default="", index=True)  # 발급 시각(시간):nonce — 사용 보고와 맞춰 봄
    reason = Column(String(200), default="")
    issued_by = Column(String(64), default="")
    issued_at = Column(Float, default=time.time)
    valid_until = Column(Float, nullable=True)
    used_at = Column(Float, nullable=True)


# ============================================================ v3.0 P4 드라이버 관리
class DriverInv(Base):
    """PC별 장치·드라이버 인벤토리 (D1) + 문제 장치 코드 (D2). 에이전트 보고 시 PC 단위로 교체"""
    __tablename__ = "driver_inv"

    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    device_id = Column(String(400), primary_key=True)
    name = Column(String(200), default="")
    cls = Column(String(64), default="", index=True)
    hwid = Column(String(300), default="", index=True)
    mfr = Column(String(128), default="")
    provider = Column(String(128), default="")
    ver = Column(String(64), default="")
    date = Column(String(16), default="")
    inf = Column(String(64), default="")
    signed = Column(Boolean, default=True)
    signer = Column(String(128), default="")
    inbox = Column(Boolean, default=False)
    problem = Column(Integer, default=0, index=True)
    problem_since = Column(Float, nullable=True)
    updated_at = Column(Float, default=time.time)


class DriverPin(Base):
    """드라이버 버전 고정 (D4): 하드웨어 ID 단위, 범위 전체·그룹·PC. Windows 업데이트 덮어쓰기만 막는다"""
    __tablename__ = "driver_pins"

    id = Column(Integer, primary_key=True, autoincrement=True)
    hwid = Column(String(300), nullable=False)
    version = Column(String(64), default="")
    name = Column(String(200), default="")
    scope = Column(String(8), default="all")  # all | ring | pc
    target = Column(String(64), default="")
    note = Column(String(200), default="")
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time)


class DriverAction(Base):
    """드라이버 롤백 요청·결과 이력"""
    __tablename__ = "driver_actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    hostname = Column(String(128), default="")
    kind = Column(String(16), default="rollback")
    device_id = Column(String(400), default="")
    device_name = Column(String(200), default="")
    from_ver = Column(String(64), default="")
    to_ver = Column(String(64), default="")
    from_inf = Column(String(64), default="")
    state = Column(String(16), default="sent")  # sent | done | failed
    msg = Column(String(256), default="")
    pin_id = Column(Integer, nullable=True)
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time, index=True)
    done_at = Column(Float, nullable=True)


# ============================================================ v3.0 P5 하드웨어 자산
class HwInv(Base):
    """PC별 하드웨어 구성 (H1~H4). 집계·필터용 값은 열로, 전체는 JSON 으로 보관"""
    __tablename__ = "hw_inv"

    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), primary_key=True)
    data_json = Column(Text, default="")
    hash = Column(String(32), default="")
    collected_at = Column(Float, nullable=True)
    asset_key = Column(String(128), default="", index=True)  # 메인보드 S/N (없으면 BIOS S/N)
    mfr = Column(String(128), default="")
    model = Column(String(128), default="", index=True)
    bios_version = Column(String(128), default="")
    ram_gb = Column(Float, default=0)
    disk_status = Column(String(16), default="unknown", index=True)  # ok | warning | unhealthy | unknown
    tpm = Column(String(16), default="")       # 2.0 | 1.2 | off | none
    secure_boot = Column(String(16), default="unknown")
    bitlocker = Column(String(16), default="unknown")
    win11 = Column(String(16), default="unknown", index=True)  # using | ready | not_ready | unknown


class HwChange(Base):
    """부품 변경 이력 (H3): RAM · 디스크 · 메인보드 · CPU · BIOS. 관리자·운영자가 확인 처리"""
    __tablename__ = "hw_changes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(64), ForeignKey("agents.machine_id", ondelete="CASCADE"), index=True)
    hostname = Column(String(128), default="")
    kind = Column(String(16), default="")  # ram | disk | board | cpu | bios
    before = Column(String(512), default="")
    after = Column(String(512), default="")
    detected_at = Column(Float, default=time.time, index=True)
    acked_by = Column(String(64), default="")
    acked_at = Column(Float, nullable=True)
    note = Column(String(200), default="")


# ============================================================ v3.0 P6 단계 배포
class Rollout(Base):
    """그룹(ring) 순서 배포 (S5): 앞 그룹 실패율이 기준 이하일 때만 다음 그룹으로 (PKG-3)"""
    __tablename__ = "rollouts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    package_id = Column(Integer, ForeignKey("software_packages.id", ondelete="CASCADE"), index=True)
    rings_json = Column(Text, default="[]")  # 진행 순서
    stage = Column(Integer, default=0)  # 현재 단계 (rings 인덱스)
    # scheduled | running | paused | halted(실패율 초과 자동 중단) | stopped(관리자 중지) | done
    state = Column(String(12), default="scheduled", index=True)
    start_at = Column(Float, nullable=True)
    stage_started_at = Column(Float, nullable=True)
    fail_pct = Column(Integer, default=10)  # 실패율 기준 %
    retry_max = Column(Integer, default=1)  # 실패한 PC 자동 재시도 횟수
    stage_wait_h = Column(Integer, default=24)  # 꺼진 PC를 기다리는 최대 시간 (지나면 도달한 PC만으로 판정)
    note = Column(String(200), default="")
    msg = Column(String(300), default="")  # 마지막 판정·중단 사유
    created_by = Column(String(64), default="")
    created_at = Column(Float, default=time.time)
    updated_at = Column(Float, default=time.time)
