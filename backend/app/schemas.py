import re
from typing import Annotated, List, Optional, Dict, Any
from pydantic import AfterValidator, BaseModel, Field, StringConstraints

# 제어 문자(ESC·CR·LF·NUL 등)는 콘솔 표시·로그 위장에 쓰일 수 있어 저장 전에 제거한다
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def _clean(v: str) -> str:
    return _CTRL.sub("", v).strip()


def Text(max_len: int, min_len: int = 0):
    """길이 상한 + 제어 문자 제거 문자열 (무인증 입력·에이전트 보고값 공통)"""
    return Annotated[str, StringConstraints(min_length=min_len, max_length=max_len), AfterValidator(_clean)]


# machine_id: Windows MachineGuid(36자) 또는 uuid5 — 영숫자와 {}.-_: 만 허용
MachineId = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9{}._:-]+$")]
# agent_token: secrets.token_urlsafe(32) = 43자 (이전 버전 uuid4 hex 32자 포함)
AgentToken = Annotated[str, StringConstraints(min_length=20, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]


class RegisterRequest(BaseModel):
    machine_id: MachineId
    hostname: Text(128, 1)
    os_name: Text(128)
    os_build: Text(64)
    agent_token: AgentToken
    agent_ver: Text(32) = "1.0"

class DecisionRequest(BaseModel):
    approve: bool
    ring: str = "ring1"

class RingChangeRequest(BaseModel):
    ring: str

class PolicySaveRequest(BaseModel):
    ring: str
    items: List[Dict[str, Any]]
    confirm_risky: bool = False  # 보안 기능을 끄는 정책 값이 포함돼도 저장 (콘솔에서 한 번 더 확인한 경우)

class RuleRequest(BaseModel):
    kb: str
    ring: str = "*"
    action: str  # block | allow | install | none
    note: str = ""

class CommandRequest(BaseModel):
    machine_ids: List[str]
    type: str
    payload: Dict[str, Any] = Field(default_factory=dict)

class CheckinRequest(BaseModel):
    # 목록 상한은 에이전트가 한 번에 보내는 최대치(예: 장치 기록 200건)의 수 배로 잡아 정상 보고는 막지 않는다.
    # 요청 본문 전체 크기는 main.py 의 본문 크기 상한(체크인 8MB)이 따로 막는다.
    hostname: Text(128, 1)
    os_name: Optional[Text(128)] = None
    os_build: Optional[Text(64)] = None
    mac_addr: Text(256) = ""
    cpu_info: Text(256) = ""
    ram_gb: Text(32) = ""
    applied_hash: Text(128) = ""
    reboot_required: bool = False
    hotfix: Text(8000) = ""
    agent_ver: Text(32) = "1.0"
    results: List[Dict[str, Any]] = Field(default_factory=list, max_length=500)
    updates: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=5000)
    # 정기 보고: 설치/제거 이력 최근 30건
    history: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=500)
    # 상세 모달에서 요청한 전체 이력 (설치/제거, 최대 100건) → 서버 보관분을 교체
    history_full: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=500)
    # 에이전트가 수행한 레지스트리 변경 기록 (변경 전/후 값)
    reg_changes: List[Dict[str, Any]] = Field(default_factory=list, max_length=2000)
    # 재연결 확인용: PC 부팅 시각, 에이전트 서비스 시작 시각, 서비스 시작 후 첫 체크인 여부
    boot_ts: Optional[float] = None
    service_started_at: Optional[float] = None
    first_checkin: bool = False
    # 설치된 프로그램 목록 (서비스 시작 후 첫 보고, 프로그램 설치/삭제 후, 검색 요청 시에만 전송)
    software: Optional[List[Dict[str, Any]]] = Field(default=None, max_length=5000)
    endpoint_events: List[Dict[str, Any]] = Field(default_factory=list, max_length=1000)
    board_serial: Text(128) = ""
    # 명령 수신 확인을 지원하는 에이전트: 받은 명령 ID 를 다음 체크인 때 돌려준다
    ack_supported: bool = False
    acks: List[str] = Field(default_factory=list, max_length=1000)
    # v3.0 P1: 업데이트 설치 작업 보고 (바뀐 작업만, 업데이트별 결과 포함) · 에이전트 지원 기능 목록
    wu_jobs: List[Dict[str, Any]] = Field(default_factory=list, max_length=100)
    caps: List[Text(32)] = Field(default_factory=list, max_length=20)
    # v3.0 P2: 레지스트리 정책 준수 현황 (바뀐 경우에만)
    reg_compliance: Optional[Dict[str, Any]] = None
    # v3.0 P3 USB: 임직원 사용 요청 · 오프라인 코드 사용 기록 · 장치 판정 요약
    usb_requests: List[Dict[str, Any]] = Field(default_factory=list, max_length=20)
    usb_offline: List[Dict[str, Any]] = Field(default_factory=list, max_length=50)
    usb_state: Optional[Dict[str, Any]] = None
    # v3.0 P4: 드라이버 인벤토리 (해시가 바뀐 경우만 보냄)
    drivers: Optional[Dict[str, Any]] = None
    # v3.0 P5: 하드웨어 자산 (해시가 바뀐 경우만 보냄)
    hw: Optional[Dict[str, Any]] = None
    # v3.0 P6: 감지 규칙(파일·레지스트리) 평가 결과 {package_id: 버전}
    pkg_detect: Optional[Dict[str, Any]] = None


class LoginRequest(BaseModel):
    username: Annotated[str, StringConstraints(max_length=64)]
    password: Annotated[str, StringConstraints(max_length=256)]


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class AccountCreateRequest(BaseModel):
    username: str
    role: str = "operator"  # admin | operator
    password: str = ""  # 비우면 임시 비밀번호 자동 발급


class AccountRoleRequest(BaseModel):
    role: str


class ScanRequest(BaseModel):
    machine_ids: List[str] = Field(default_factory=list)  # 비우면 온라인 PC 전체

class PackageCreateRequest(BaseModel):
    upload_id: str
    name: str
    version: str = ""
    publisher: str = ""
    install_args: str = ""
    uninstall_cmd: str = ""
    detect_name: str = ""
    timeout_min: int = 30
    notes: str = ""
    description: str = ""
    self_service: bool = False
    self_approval: bool = False
    detect_type: str = "name"  # v3.0 P6: name | msi | file | reg
    detect_value: str = ""
    prereq_ids: List[int] = Field(default_factory=list, max_length=5)


class PackageUpdateRequest(BaseModel):
    name: str
    version: str = ""
    publisher: str = ""
    install_args: str = ""
    uninstall_cmd: str = ""
    detect_name: str = ""
    timeout_min: int = 30
    notes: str = ""
    description: str = ""
    self_service: bool = False
    self_approval: bool = False
    detect_type: str = "name"  # v3.0 P6: name | msi | file | reg
    detect_value: str = ""
    prereq_ids: List[int] = Field(default_factory=list, max_length=5)


class DeployRequest(BaseModel):
    machine_ids: List[str]
    action: str = "install"  # install | uninstall


class ProgressReport(BaseModel):
    deployment_id: int
    status: str
    progress: int = 0
    message: str = ""
    exit_code: Optional[int] = None
    output: str = Field(default="", max_length=8192)  # v3.0 P6 스크립트 출력 끝부분


class SelfInstallRequest(BaseModel):
    user: str = ""  # 설치 센터에서 요청한 Windows 사용자 이름 (기록용)


class RejectRequest(BaseModel):
    reason: str = ""


class UsbStoragePolicyRequest(BaseModel):
    mode: Optional[str] = None  # allow | readonly | block
    blocked: Optional[bool] = None  # 이전 버전 호환
    minutes: Optional[int] = None  # mode=allow 일 때 임시 허용 시간 (분), 지나면 이전 모드로 복귀
