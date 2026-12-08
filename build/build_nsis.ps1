$ErrorActionPreference = "Stop"
$Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }

Write-Host "=== 0. 기존 PyInstaller .spec 캐시 정리 ===" -ForegroundColor Cyan
Remove-Item "$Root\*.spec" -Force -ErrorAction SilentlyContinue

Write-Host "=== 0-1. Python 의존성 설치·확인 (requirements.txt 고정 버전) ===" -ForegroundColor Cyan
# 빌드 PC에 깔려 있던 아무 버전이나 묶이지 않도록, 고정 버전을 설치한 뒤 핵심 보안 버전을 확인한다
python -m pip install --disable-pip-version-check -r "$Root\backend\requirements.txt" -r "$Root\agent\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw "pip install 실패" }
python -c "import starlette, fastapi, sys; v=tuple(int(x) for x in starlette.__version__.split('.')[:3]); print('fastapi', fastapi.__version__, '/ starlette', starlette.__version__); sys.exit(0 if v >= (1, 3, 1) else 1)"
if ($LASTEXITCODE -ne 0) { throw "starlette 1.3.1 미만 — 알려진 취약점이 있는 버전으로는 빌드하지 않습니다" }

Write-Host "=== 1. Vite 프론트엔드 빌드 ===" -ForegroundColor Cyan
Set-Location "$Root\frontend"
# npm ci: package-lock.json 그대로 설치 (npm install 은 빌드할 때마다 lock 파일을 바꿔 버전이 흔들림)
npm ci
if ($LASTEXITCODE -ne 0) { throw "frontend npm ci 실패" }
npm run build
if ($LASTEXITCODE -ne 0) { throw "frontend build 실패" }

Write-Host "=== 2. 백엔드 엔진 빌드 (--onedir) ===" -ForegroundColor Cyan
Set-Location $Root
pyinstaller --noconfirm --onedir --clean `
    --name "AuroraServerEngine" `
    --paths "$Root\backend" `
    --collect-submodules "app" `
    --add-data "$Root\backend\static;static" `
    --distpath "$Root\electron-console\resources" `
    --hidden-import "uvicorn.logging" `
    --hidden-import "uvicorn.loops" `
    --hidden-import "uvicorn.loops.auto" `
    --hidden-import "uvicorn.protocols" `
    --hidden-import "uvicorn.protocols.http" `
    --hidden-import "uvicorn.protocols.http.auto" `
    --hidden-import "uvicorn.lifespan" `
    --hidden-import "uvicorn.lifespan.on" `
    "$Root\build\server_entry.py"

Write-Host "=== 3. 에이전트 엔진 빌드 (--onedir) ===" -ForegroundColor Cyan
pyinstaller --noconfirm --onedir --clean `
    --name "AuroraAgentEngine" `
    --paths "$Root\agent" `
    --add-data "$Root\agent\worker.py;." `
    --distpath "$Root\electron-agent\resources" `
    --hidden-import "worker" `
    --hidden-import "win32timezone" `
    --hidden-import "acl" `
    --hidden-import "win32security" `
    --hidden-import "win32evtlog" `
    --hidden-import "endpoint_telemetry" `
    --hidden-import "dlp_audit" `
    --hidden-import "autostart" `
    --hidden-import "transport" `
    --hidden-import "wua_com" `
    --hidden-import "wu_jobs" `
    --hidden-import "reg_engine" `
    --hidden-import "reg_rules" `
    --hidden-import "usb_control" `
    --hidden-import "usb_code" `
    --hidden-import "user_pipe" `
    --hidden-import "wmi_inv" `
    --hidden-import "hw_inv" `
    --hidden-import "win32pipe" `
    --hidden-import "win32file" `
    --hidden-import "win32com.client" `
    --hidden-import "pythoncom" `
    --hidden-import "win32ts" `
    "$Root\agent\service.py"

Write-Host "=== 4. NSIS 설치 마법사 빌드 (Console & Agent) ===" -ForegroundColor Cyan
Set-Location "$Root\electron-console"
npm ci
if ($LASTEXITCODE -ne 0) { throw "electron-console npm ci 실패" }
npm run build:win
if ($LASTEXITCODE -ne 0) { throw "electron-console 빌드 실패" }

Set-Location "$Root\electron-agent"
npm ci
if ($LASTEXITCODE -ne 0) { throw "electron-agent npm ci 실패" }
npm run build:win
if ($LASTEXITCODE -ne 0) { throw "electron-agent 빌드 실패" }

Write-Host "=== 완료! dist-installers 폴더를 확인하세요 ===" -ForegroundColor Green
Get-ChildItem "$Root\dist-installers\*.exe"