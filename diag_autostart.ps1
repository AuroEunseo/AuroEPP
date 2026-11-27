# AURORA 에이전트 자동 시작 진단 (관리자 PowerShell 에서 실행) - 결과: 같은 폴더의 diag_autostart.txt
$out = Join-Path $PSScriptRoot 'diag_autostart.txt'
$r = New-Object System.Collections.Generic.List[string]
function W($t) { $r.Add([string]$t) }
W "=== 실행 시각: $(Get-Date -Format s) / PowerShell $($PSVersionTable.PSVersion) / 64bit=$([Environment]::Is64BitProcess)"
W "=== 현재 사용자"; W (whoami); W ((whoami /groups) -match 'S-1-5-32-544|S-1-16-' -join "`n")
W "=== 서비스"; W ((sc.exe query AuroraUpdateAgent) -join "`n"); W ((sc.exe qc AuroraUpdateAgent) -join "`n")
W "=== 예약 작업 (\AURORA\)"
$tasks = Get-ScheduledTask -TaskPath '\AURORA\' -ErrorAction SilentlyContinue
if (-not $tasks) { W "작업 없음" }
foreach ($t in $tasks) {
  $i = Get-ScheduledTaskInfo -InputObject $t
  W ("작업: {0} | 상태: {1} | 마지막 실행: {2} | 결과: 0x{3:X} | 다음 실행: {4}" -f $t.TaskName, $t.State, $i.LastRunTime, $i.LastTaskResult, $i.NextRunTime)
  W ("  실행: {0} {1}" -f $t.Actions[0].Execute, $t.Actions[0].Arguments)
  W ("  실행 파일 있음: {0}" -f (Test-Path -LiteralPath $t.Actions[0].Execute))
  W ("  주체: User={0} Group={1} RunLevel={2} LogonType={3}" -f $t.Principal.UserId, $t.Principal.GroupId, $t.Principal.RunLevel, $t.Principal.LogonType)
  W ("  트리거: {0}" -f (($t.Triggers | ForEach-Object { $_.CimClass.CimClassName + ' user=' + $_.UserId + ' delay=' + $_.Delay }) -join '; '))
}
W "=== 실행 중인 트레이/엔진 프로세스"
W ((Get-Process | Where-Object { $_.ProcessName -like '*AURORA*' -or $_.ProcessName -like 'AuroraAgent*' } | ForEach-Object { "$($_.ProcessName) pid=$($_.Id) session=$($_.SessionId) start=$($_.StartTime)" }) -join "`n")
W "=== 작업 스케줄러 기록 (최근 20건, 기록이 꺼져 있으면 비어 있음)"
try {
  Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -MaxEvents 400 -ErrorAction Stop |
    Where-Object { $_.Message -like '*AURORA*' } | Select-Object -First 20 |
    ForEach-Object { W ("{0} [{1}] {2}" -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(220, ($_.Message -replace '\s+', ' ').Length))) }
} catch { W "기록 읽기 실패: $($_.Exception.Message)" }
W "=== 응용 프로그램 오류 로그 (최근 AURORA 관련)"
try {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 300 -ErrorAction Stop |
    Where-Object { $_.Message -like '*AURORA*' -or $_.Message -like '*Aurora*' } | Select-Object -First 10 |
    ForEach-Object { W ("{0} [{1}] {2}" -f $_.TimeCreated, $_.ProviderName, ($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(300, ($_.Message -replace '\s+', ' ').Length))) }
} catch { W "없음 또는 읽기 실패: $($_.Exception.Message)" }
W "=== 에이전트 로그 마지막 15줄"
$log = Join-Path $env:ProgramData 'AURORA\logs\agent.log'
if (Test-Path $log) { W ((Get-Content $log -Tail 15 -Encoding UTF8) -join "`n") } else { W "로그 없음" }
W "=== 데이터 폴더 권한"; W ((icacls (Join-Path $env:ProgramData 'AURORA')) -join "`n")
$r | Out-File -FilePath $out -Encoding utf8
Write-Host "완료: $out"
