@echo off
chcp 65001 > nul
cd /d "%~dp0"

if not exist "%~dp0logs" mkdir "%~dp0logs"

:: 개발용 실행 스크립트 — 이 PC 안에서만 접속되도록 127.0.0.1 로 띄운다.
::  - 자동 재시작(--reload)·Vite 개발 서버는 소스 파일을 그대로 노출하므로 사내망(0.0.0.0)에 열지 않는다.
::  - 다른 PC(에이전트)로 시험할 때는 build.bat 으로 만든 콘솔 앱(서버 엔진)을 사용한다.
::  - 경로는 이 파일 위치 기준 (PC마다 다른 사용자 폴더 경로를 넣지 않음)

:: 1. 백엔드 구동 (로그: logs\backend.log)
start "AURORA Backend" cmd /k "cd /d "%~dp0backend" && python -m uvicorn app.main:app --host 127.0.0.1 --port 1557 --reload > "%~dp0logs\backend.log" 2>&1"

:: 2. 프론트엔드(Vite) 구동 (로그: logs\frontend.log)
start "AURORA Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev -- --host 127.0.0.1 > "%~dp0logs\frontend.log" 2>&1"
