"""설치 파일 업로드 검사 (서버)

1) 형식: 확장자와 실제 내용이 맞는지 (EXE = PE 헤더 'MZ'+'PE\\0\\0', MSI = OLE 복합 문서 서명)
2) 코드 서명: Windows 서버에서 PowerShell Get-AuthenticodeSignature 로 서명 상태·서명자 확인
3) 백신 검사: Microsoft Defender(MpCmdRun.exe)가 있으면 해당 파일만 검사

설정 require_signed_packages = true 이면 서명이 유효하지 않은 파일은 등록하지 않는다.
"""
import glob
import os
import subprocess
import sys

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")


def check_format(path: str, kind: str) -> str:
    """문제가 있으면 오류 메시지, 정상이면 ''"""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError as e:
        return f"파일을 읽을 수 없습니다: {e}"
    if kind == "msi":
        return "" if head.startswith(OLE_MAGIC) else "MSI 설치 파일 형식이 아닙니다 (내용이 확장자와 다름)."
    if not head.startswith(b"MZ") or len(head) < 64:
        return "Windows 실행 파일(EXE) 형식이 아닙니다 (내용이 확장자와 다름)."
    pe_off = int.from_bytes(head[60:64], "little")
    if pe_off + 4 > len(head):
        try:
            with open(path, "rb") as f:
                f.seek(pe_off)
                sig = f.read(4)
        except OSError:
            sig = b""
    else:
        sig = head[pe_off:pe_off + 4]
    return "" if sig == b"PE\x00\x00" else "Windows 실행 파일(EXE) 형식이 아닙니다 (PE 헤더 없음)."


def check_signature(path: str) -> tuple[str, str]:
    """(상태, 서명자) 상태 = valid | unsigned | invalid | unknown"""
    if not IS_WIN:
        return "unknown", ""
    ps = ("$s = Get-AuthenticodeSignature -LiteralPath $env:AURORA_PKG; "
          "Write-Output ([string]$s.Status); Write-Output ([string]$s.SignerCertificate.Subject)")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
                           creationflags=NOWIN, env=dict(os.environ, AURORA_PKG=path))
        lines = (r.stdout or "").splitlines() + ["", ""]
        st = lines[0].strip()
        if st == "Valid":
            return "valid", lines[1].strip()[:256]
        if st == "NotSigned":
            return "unsigned", ""
        return ("invalid", lines[1].strip()[:256]) if st else ("unknown", "")
    except Exception:  # noqa: BLE001
        return "unknown", ""


def _mpcmdrun() -> str:
    if not IS_WIN:
        return ""
    base = os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform")
    cands = sorted(glob.glob(os.path.join(base, "*", "MpCmdRun.exe")))
    if cands:
        return cands[-1]
    p = os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
    return p if os.path.exists(p) else ""


def scan_malware(path: str) -> str:
    """clean | detected | skipped"""
    exe = _mpcmdrun()
    if not exe:
        return "skipped"
    try:
        r = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
                           capture_output=True, timeout=600, creationflags=NOWIN)
        return {0: "clean", 2: "detected"}.get(r.returncode, "skipped")
    except Exception:  # noqa: BLE001
        return "skipped"


SIG_LABEL = {"valid": "서명 유효", "unsigned": "서명 없음", "invalid": "서명 손상·불일치", "unknown": "확인 불가"}
