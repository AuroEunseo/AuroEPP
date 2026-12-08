"""설치 파일 업로드 검사 (서버)

1) 형식: 확장자와 실제 내용이 맞는지 (EXE = PE 헤더 'MZ'+'PE\\0\\0', MSI = OLE 복합 문서 서명)
2) 코드 서명: Windows 서버에서 PowerShell Get-AuthenticodeSignature 로 서명 상태·서명자 확인
3) 백신 검사: Microsoft Defender(MpCmdRun.exe)가 있으면 해당 파일만 검사

설정 require_signed_packages = true 이면 서명이 유효하지 않은 파일은 등록하지 않는다.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

IS_WIN = sys.platform == "win32"
NOWIN = 0x08000000 if IS_WIN else 0
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")


def check_format(path: str, kind: str) -> str:
    """문제가 있으면 오류 메시지, 정상이면 ''"""
    if kind == "driver":
        return check_driver_zip(path)
    if kind == "script":
        return check_script(path)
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


def check_script(path: str) -> str:
    """스크립트(v3.0 P6): 텍스트 파일인지 (UTF-8 · UTF-16(BOM) · CP949). 실행 파일을 확장자만 바꿔 올리는 것을 막는다"""
    try:
        with open(path, "rb") as f:
            data = f.read(1024 * 1024 + 1)
    except OSError as e:
        return f"파일을 읽을 수 없습니다: {e}"
    if data.startswith(b"MZ"):
        return "스크립트 파일이 아닙니다 (실행 파일 형식)."
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            data.decode("utf-16")
            return ""
        except UnicodeDecodeError:
            return "스크립트 문자 인코딩을 읽을 수 없습니다."
    if b"\x00" in data:
        return "스크립트 파일이 아닙니다 (텍스트가 아닌 내용 포함)."
    for enc in ("utf-8-sig", "cp949"):
        try:
            data.decode(enc)
            return ""
        except UnicodeDecodeError:
            continue
    return "스크립트 문자 인코딩을 읽을 수 없습니다 (UTF-8 · UTF-16 · CP949 만 지원)."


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


# ==========================================================
# 드라이버 묶음 (v3.0 P4): INF + SYS + CAT 를 담은 zip
# ==========================================================
DRV_MAX_FILES = 3000
DRV_MAX_BYTES = 2 * 1024 ** 3


def check_driver_zip(path: str) -> str:
    """zip 구조 검사: 경로 탈출·절대 경로 금지, 크기 제한, .inf 와 .cat 필수"""
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            bad = z.testzip()
    except (zipfile.BadZipFile, OSError) as e:
        return f"zip 압축 파일 형식이 아닙니다: {e}"
    if bad:
        return f"압축이 손상되었습니다: {bad}"
    if len(infos) > DRV_MAX_FILES:
        return f"압축 안의 파일이 너무 많습니다 ({len(infos)}개, 최대 {DRV_MAX_FILES}개)."
    if sum(i.file_size for i in infos) > DRV_MAX_BYTES:
        return "압축을 풀면 2GB 를 넘습니다."
    names = [i.filename.replace("\\", "/") for i in infos]
    for n in names:
        if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"):
            return f"허용되지 않는 경로가 들어 있습니다: {n[:80]}"
    if not any(n.lower().endswith(".inf") for n in names):
        return "압축 안에 드라이버 설치 정보(.inf) 파일이 없습니다."
    if not any(n.lower().endswith(".cat") for n in names):
        return "압축 안에 카탈로그(.cat) 파일이 없습니다 — 서명되지 않은 드라이버는 등록할 수 없습니다."
    return ""


def _inf_text(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="ignore")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", errors="ignore")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp949", errors="ignore")


def parse_inf(text: str) -> dict:
    """[Version] 섹션의 DriverVer·Provider·Class 와 [Strings] 치환"""
    strings, version, section = {}, {}, ""
    for line in text.splitlines():
        line = line.split(";", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip().lower()
            continue
        if "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        v = v.strip().strip('"')
        if section == "version":
            version[k.lower()] = v
        elif section == "strings":
            strings[k.lower()] = v

    def sub(v: str) -> str:
        return re.sub(r"%([^%]+)%", lambda mm: strings.get(mm.group(1).lower(), mm.group(0)), v or "")

    dv = [x.strip() for x in sub(version.get("driverver", "")).split(",")]
    date = ""
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", dv[0] if dv else "")
    if m:
        date = f"{m.group(3)}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"
    return {"provider": sub(version.get("provider", ""))[:128], "cls": sub(version.get("class", ""))[:64],
            "version": (dv[1] if len(dv) > 1 else "")[:64], "date": date}


def driver_meta(path: str) -> dict:
    """INF 정보(첫 INF 기준) + 카탈로그 서명 상태 (모든 .cat 이 유효해야 valid)"""
    infs, metas = [], []
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            if i.filename.lower().endswith(".inf") and i.file_size < 8 * 1024 * 1024:
                infs.append(os.path.basename(i.filename))
                metas.append(parse_inf(_inf_text(z.read(i))))
        cats = [i for i in z.infolist() if i.filename.lower().endswith(".cat")]
        sig, signer = "unknown", ""
        if IS_WIN and cats:
            work = tempfile.mkdtemp(prefix="aurora_cat_")
            try:
                states = []
                for n, c in enumerate(cats[:50]):
                    target = os.path.join(work, f"{n}.cat")
                    with open(target, "wb") as f:
                        f.write(z.read(c))
                    states.append(check_signature(target))
                sts = {st for st, _ in states}
                sig = "valid" if sts == {"valid"} else ("invalid" if "invalid" in sts else
                                                         "unsigned" if "unsigned" in sts else "unknown")
                signer = next((sg for st, sg in states if sg), "")
            finally:
                shutil.rmtree(work, ignore_errors=True)
    first = next((m for m in metas if m["version"]), metas[0] if metas else {})
    return {"infs": infs[:20], "cats": len(cats), "provider": first.get("provider", ""), "cls": first.get("cls", ""),
            "version": first.get("version", ""), "date": first.get("date", ""), "sig_status": sig, "sig_signer": signer}
