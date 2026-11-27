"""에이전트 앱(트레이) 로그온 자동 실행 작업 보장

설치 프로그램과 트레이 앱도 작업을 등록하지만, 32비트 설치 프로그램에서 등록이 실패하거나
작업이 지워진 경우 재부팅 후 트레이가 뜨지 않는다. 서비스(SYSTEM)가 시작할 때마다 같은 이름의
작업을 아래 설정으로 다시 만들어 항상 같은 상태를 유지한다.

- 모든 사용자 로그온 시, 로그온 15초 후 실행 (작업 표시줄이 준비된 뒤)
- 가장 높은 권한(관리자 계정은 권한 상승 상태)으로 실행, 우선순위 보통
- 실패 시 1분 간격으로 3회 재시도, 이미 실행 중이면 새로 실행하지 않음
"""
import glob
import os
import subprocess
import sys
from xml.sax.saxutils import escape

from agent_log import get_logger
from config import DATA_DIR

log = get_logger()

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
TASK_NAME = r"\AURORA\AURORA Update Agent Tray"  # 이전 버전·설치 파일과 같은 이름 유지
STARTUP_ARG = "--minimized"


def find_tray_exe() -> str:
    """서비스 엔진(resources\\AuroraAgentEngine\\…exe) 위치에서 설치 폴더의 트레이 앱 exe 를 찾는다"""
    if not getattr(sys, "frozen", False):
        return ""
    install_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(sys.executable))))
    for path in sorted(glob.glob(os.path.join(install_dir, "*.exe"))):
        name = os.path.basename(path).lower()
        if "uninstall" in name:
            continue
        if "aurora" in name and "agent" in name:
            return path
    return ""


def task_xml(exe: str) -> str:
    work = os.path.dirname(exe)
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>AURORA Endpoint Agent 트레이 자동 시작 (로그온 시)</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>{STARTUP_ARG}</Arguments>
      <WorkingDirectory>{escape(work)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def ensure_tray_task() -> str:
    """작업을 (다시) 등록하고 결과 메시지를 돌려준다 (실패 시 경고 문구)"""
    if not IS_WIN:
        return ""
    exe = find_tray_exe()
    if not exe:
        return ""
    path = os.path.join(DATA_DIR, "tray_task.xml")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-16") as f:
            f.write(task_xml(exe))
        r = subprocess.run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", path, "/F"],
                           capture_output=True, text=True, timeout=30, creationflags=NOWIN)
        if r.returncode != 0:
            msg = (r.stdout or r.stderr).strip()[:200]
            log.warning("트레이 자동 시작 작업 등록 실패: %s", msg)
            return f"트레이 자동 시작 작업 등록 실패: {msg}"
        log.info("트레이 자동 시작 작업 확인 완료 (%s)", exe)
        return ""
    except Exception as e:  # noqa: BLE001
        log.warning("트레이 자동 시작 작업 등록 실패: %s", e)
        return f"트레이 자동 시작 작업 등록 실패: {e}"
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
