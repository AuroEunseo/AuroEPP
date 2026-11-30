<#
  AURORA Endpoint Agent - 설치 시 서버 연결 값 기록 (installer.nsh 에서 호출)

  설치 명령 예 (관리자 권한):
    "AURORA Endpoint Agent Setup.exe" /S /SERVER=192.168.0.10 /PORT=1557 /SIGNFP=<64자리> /TLSFP=<64자리> /ENROLLKEY=<등록 키>

  - 콘솔 › 설정 › 보안 상태의 '에이전트 설치 명령'을 그대로 쓰면 된다.
  - SIGNFP/TLSFP 가 있으면 에이전트는 첫 연결부터 그 지문의 서명 키·인증서만 신뢰한다(바꿔치기 방지).
  - 기존 agent_config.json 의 값은 지정한 항목만 덮어쓰고 나머지는 유지한다.
  - 값 형식이 틀리면 그 항목은 기록하지 않고 설치 로그에 남긴다 (설치는 계속).
#>
param(
  [string]$Server = "",
  [string]$Port = "",
  [string]$SignFp = "",
  [string]$TlsFp = "",
  [string]$EnrollKey = ""
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'AURORA'
$file = Join-Path $dir 'agent_config.json'
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$cfg = [ordered]@{}
if (Test-Path $file) {
  try {
    $old = Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $old.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
  } catch { Write-Output "[aurora-config] 기존 설정을 읽지 못해 새로 만듭니다: $($_.Exception.Message)" }
}

function Normalize-Fp([string]$v) { return (($v -replace '[\s:]', '').ToLowerInvariant()) }

if ($Server) {
  $h = ($Server -replace '^(?i)https?://', '') -replace '/.*$', ''
  if ($h -match '^[A-Za-z0-9.\-]{1,253}$') { $cfg['server_ip'] = $h } else { Write-Output "[aurora-config] SERVER 형식 오류 → 무시" }
}
if ($Port) {
  $n = 0
  if ([int]::TryParse($Port, [ref]$n) -and $n -ge 1 -and $n -le 65535) { $cfg['server_port'] = $n } else { Write-Output "[aurora-config] PORT 형식 오류 → 무시" }
}
foreach ($pair in @(@('signing_fingerprint', $SignFp), @('tls_fingerprint', $TlsFp))) {
  if ($pair[1]) {
    $fp = Normalize-Fp $pair[1]
    if ($fp -match '^[0-9a-f]{64}$') { $cfg[$pair[0]] = $fp } else { Write-Output "[aurora-config] $($pair[0]) 는 SHA-256 64자리여야 합니다 → 무시" }
  }
}
if ($EnrollKey) {
  if ($EnrollKey.Length -le 128 -and $EnrollKey -notmatch '[\x00-\x1f"]') { $cfg['enroll_key'] = $EnrollKey } else { Write-Output "[aurora-config] ENROLLKEY 형식 오류 → 무시" }
}
if (-not $cfg.Contains('server_port')) { $cfg['server_port'] = 1557 }

$json = $cfg | ConvertTo-Json -Depth 3
[System.IO.File]::WriteAllText($file, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Output ("[aurora-config] 저장: " + (($cfg.Keys | ForEach-Object { if ($_ -eq 'enroll_key') { "$_=(설정됨)" } else { "$_=$($cfg[$_])" } }) -join ', '))
