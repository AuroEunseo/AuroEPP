const { app, BrowserWindow, Tray, Menu, nativeImage, ipcMain, dialog, shell, clipboard } = require('electron');
const { exec, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');
const net = require('net');
const https = require('https');
const os = require('os');
const crypto = require('crypto');

const DATA_DIR = path.join(process.env.PROGRAMDATA || 'C:\\ProgramData', 'AURORA');
const IDENTITY_FILE = path.join(DATA_DIR, 'identity.json');
// 관제 서버 주소의 단일 설정 지점 (서비스·워커·트레이 모두 이 파일만 사용)
const CONFIG_FILE = path.join(DATA_DIR, 'agent_config.json');
// 서비스가 기록하는 표시용 상태 (일반 사용자도 읽을 수 있는 공개 폴더, 비밀값 없음)
const PUBLIC_DIR = path.join(DATA_DIR, 'public');
// HTTPS 인증서 고정값 (서비스가 처음 연결할 때 저장) · 정책 서명 공개키 · 서명 검증 상태
const TLS_PIN_FILE = path.join(DATA_DIR, 'server_tls.json');
const PUBKEY_FILE = path.join(DATA_DIR, 'server_signing.pub');
const CONTROL_STATE_FILE = path.join(DATA_DIR, 'control_state.json');
// 서비스가 남기는 연결 진단 로그 (부팅 후 재연결 실패 시 원인 확인용)
const AGENT_LOG_FILE = path.join(DATA_DIR, 'logs', 'agent.log');
const DEFAULT_SERVER_IP = '127.0.0.1';
const DEFAULT_SERVER_PORT = 1557;
// 작업 스케줄러 작업 이름은 제품명이 바뀌어도 유지 (기존 설치본과 같은 이름이어야 제거·업데이트 시 정리됨)
const AUTOSTART_TASK = 'AURORA Update Agent Tray';
const APP_TITLE = 'AURORA Endpoint Agent';

// 로그인 자동 실행 인수: --minimized (작업 스케줄러 자동 시작 작업과 동일)
// --tray / --hidden 은 이전 버전 설치본 호환용으로만 인식
const STARTUP_ARG = '--minimized';
const START_MINIMIZED = [STARTUP_ARG, '--tray', '--hidden'].some((a) => process.argv.includes(a));

let mainWindow = null;
let balloonShown = false; // 창 닫기 안내 풍선은 실행 후 한 번만
let tray = null;
let isQuitting = false;

// 외부 아이콘 파일 없이도 선명하게 표시되는 16x16 내장 시안(Cyan) 트레이 아이콘
const TRAY_ICON_DATA_URL =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAWklEQVR4nGNgGJbgPxQzpKWl/WdkZGRgYmJigLJhGKwBiiHg6uvr/4eHh/+H8YEmwTQMDw8HYmJi/v/9+xeiB6YaWRjZALhiZANQxckGoIkTNYDUwR41gPgAAJ9/J+7S5Y1NAAAAAElFTkSuQmCC';

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function readJsonSafe(filePath, fallback) {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    }
  } catch (e) {}
  return fallback;
}

// 공개 폴더 → (이전 버전) 데이터 폴더 순서로 읽기
function readStatusFile(name, fallback) {
  const pub = path.join(PUBLIC_DIR, name);
  return fs.existsSync(pub) ? readJsonSafe(pub, fallback) : readJsonSafe(path.join(DATA_DIR, name), fallback);
}

// 관리자 권한 여부: 데이터 폴더(관리자·SYSTEM 전용)의 식별 파일을 읽을 수 있는지로 판단
function hasAgentAccess() {
  try {
    fs.accessSync(IDENTITY_FILE, fs.constants.R_OK);
    fs.readFileSync(IDENTITY_FILE);
    return true;
  } catch (e) {
    return false;
  }
}

function tokenFingerprint(token) {
  return token ? `SHA256:${crypto.createHash('sha256').update(String(token), 'utf8').digest('hex').slice(0, 12)}` : '';
}

// ------------------------------------------------------------------
// 관제 서버 요청 (서비스와 같은 규칙: HTTPS 인증서를 고정했으면 지문이 같을 때만, HTTP 로 내려가지 않음)
// ------------------------------------------------------------------
function tlsPin() {
  const pin = readJsonSafe(TLS_PIN_FILE, {});
  const preset = String(readJsonSafe(CONFIG_FILE, {}).tls_fingerprint || '').replace(/:/g, '').toLowerCase();
  return pin.fp || preset || '';
}

function serverRequest({ hostname, port, path: apiPath, method = 'GET', headers = {}, body = null, timeout = 8000 }) {
  return new Promise((resolve, reject) => {
    const pin = tlsPin();
    const opts = { hostname, port, path: apiPath, method, timeout, headers, agent: false };
    let req;
    const send = () => {
      if (body) req.write(body);
      req.end();
    };
    if (pin) {
      // 인증서 체인 대신 고정한 SHA-256 지문으로 서버를 확인 (사설 인증서·IP 주소 접속 지원)
      req = https.request({ ...opts, rejectUnauthorized: false, minVersion: 'TLSv1.2' }, resolve);
      req.on('socket', (sock) => {
        sock.once('secureConnect', () => {
          const raw = sock.getPeerCertificate(false).raw;
          const fp = raw ? crypto.createHash('sha256').update(raw).digest('hex') : '';
          if (fp !== pin) {
            req.destroy(new Error('관제 서버 인증서가 고정된 인증서와 다릅니다 (연결 거부)'));
            return;
          }
          send();
        });
      });
    } else {
      req = http.request(opts, resolve);
    }
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    if (!pin) send();
  });
}

// 사용자가 'http://192.168.0.10:1557' 형태로 입력해도 순수 호스트명만 추출
function normalizeHost(rawIp) {
  return (
    String(rawIp || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .replace(/:\d+$/, '') || DEFAULT_SERVER_IP
  );
}

function readServerConfig() {
  const cfg = readJsonSafe(CONFIG_FILE, {});
  let ip = cfg.server_ip;
  let port = cfg.server_port;
  if (!ip && cfg.server_url) {
    // 이전 버전 설정 파일 호환
    const m = String(cfg.server_url).match(/^(?:https?:\/\/)?([^/:]+)(?::(\d+))?/i);
    if (m) {
      ip = m[1];
      port = m[2];
    }
  }
  return {
    server_ip: normalizeHost(ip || DEFAULT_SERVER_IP),
    server_port: parseInt(port, 10) || DEFAULT_SERVER_PORT,
  };
}

// 설치 시 지정한 값(등록 키·HTTPS 인증서 지문·서명 키 지문)은 서버 주소를 바꿔도 유지한다.
// (이전 버전은 서버 주소만 다시 써서 트레이 앱이 실행될 때마다 이 값들이 지워졌다)
const PRESERVED_CONFIG_KEYS = ['enroll_key', 'tls_fingerprint', 'signing_fingerprint'];

function writeServerConfig(ip, port) {
  ensureDataDir();
  const prev = readJsonSafe(CONFIG_FILE, {});
  const payload = {
    server_ip: normalizeHost(ip),
    server_port: parseInt(port, 10) || DEFAULT_SERVER_PORT,
  };
  for (const k of PRESERVED_CONFIG_KEYS) {
    if (prev && typeof prev[k] === 'string' && prev[k]) payload[k] = prev[k];
  }
  const text = JSON.stringify(payload, null, 2);
  // 내용이 같으면 다시 쓰지 않는다 (불필요한 파일 쓰기·서비스 재시작 방지)
  try {
    if (fs.readFileSync(CONFIG_FILE, 'utf8') === text) return payload;
  } catch (_e) { /* 없음 */ }
  fs.writeFileSync(CONFIG_FILE, text, 'utf8');
  return payload;
}

function getAutostartScriptPath() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'tasks', 'aurora-autostart.ps1')
    : path.join(__dirname, 'resources', 'tasks', 'aurora-autostart.ps1');
}

// 작업 스케줄러 자동 시작 작업 등록/해제/조회 (관리자 권한 앱은 Run 레지스트리로 자동 실행되지 않음)
function runAutostartTask(action) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      [
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', getAutostartScriptPath(),
        '-Action', action,
        '-TaskName', AUTOSTART_TASK,
        '-Exe', process.execPath,
        '-Arguments', STARTUP_ARG,
        '-Scope', 'AllUsers',
      ],
      { windowsHide: true },
      (err, stdout) => {
        const out = String(stdout || '').trim();
        resolve({ ok: !err && !out.startsWith('ERROR'), registered: out.includes('REGISTERED') && !out.includes('NOT_'), message: out });
      }
    );
  });
}

function getEngineExePath() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'AuroraAgentEngine', 'AuroraAgentEngine.exe')
    : path.join(__dirname, 'resources', 'AuroraAgentEngine', 'AuroraAgentEngine.exe');
}

function checkServiceStatus() {
  return new Promise((resolve) => {
    exec('sc query AuroraUpdateAgent', (err, stdout) => {
      if (err) return resolve('NOT_INSTALLED');
      if (stdout.includes('RUNNING')) return resolve('RUNNING');
      if (stdout.includes('STOPPED')) return resolve('STOPPED');
      return resolve('UNKNOWN');
    });
  });
}

function pingServer(ip, port) {
  return new Promise((resolve) => {
    const cleanHost = normalizeHost(ip);
    const cleanPort = parseInt(port, 10) || DEFAULT_SERVER_PORT;
    serverRequest({ hostname: cleanHost, port: cleanPort, path: '/api/health', timeout: 2500 })
      .then((res) => {
        res.resume();
        resolve(res.statusCode === 200);
      })
      .catch(() => resolve(false));
  });
}

// Windows 부팅 시 서비스 자동 시작(auto) + 장애 복구 + 트레이 앱 로그인 자동 실행 + 마지막 서버 재연결 강제
function ensureBootPersistenceAndReconnect() {
  ensureDataDir();

  // 1. 마지막 연결 서버 설정(agent_config.json) 보존 (없으면 기본값, 이전 형식이면 새 형식으로 정리)
  const cfg = readServerConfig();
  try {
    writeServerConfig(cfg.server_ip, cfg.server_port);
  } catch (e) {
    // 표준 사용자로 실행된 경우: 설정·서비스는 관리자 권한이 필요하므로 표시 기능만 동작
    return;
  }

  // 2. 로그인 자동 실행: 작업 스케줄러(가장 높은 권한, 모든 사용자 로그온, --minimized)
  //    설치 파일이 등록하지만, 누락된 경우를 대비해 실행 시마다 확인 후 재등록한다.
  //    이전 버전이 등록한 HKCU 로그인 항목은 중복 실행 방지를 위해 정리한다.
  if (app.isPackaged) {
    try {
      for (const args of [[STARTUP_ARG], ['--tray']]) {
        const legacy = { path: process.execPath, args };
        if (app.getLoginItemSettings(legacy).openAtLogin) {
          app.setLoginItemSettings({ ...legacy, openAtLogin: false });
        }
      }
    } catch (e) {}
    runAutostartTask('query').then((r) => {
      if (!r.registered) runAutostartTask('register');
    });
  }

  // 3. Windows 부팅 시 백그라운드 서비스 자동 시작 및 실패 시 자동 재시작 설정 + 즉시 기동
  const exePath = getEngineExePath();
  exec('sc query AuroraUpdateAgent', (err) => {
    if (err) {
      if (fs.existsSync(exePath)) {
        exec(
          `"${exePath}" install && sc config AuroraUpdateAgent start= auto && sc failure AuroraUpdateAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000 && "${exePath}" start`
        );
      }
    } else {
      exec(
        'sc config AuroraUpdateAgent start= auto & sc failure AuroraUpdateAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000 & net start AuroraUpdateAgent'
      );
    }
  });
}

function restartAgentService() {
  return new Promise((resolve) => {
    const exePath = getEngineExePath();

    exec('sc query AuroraUpdateAgent', (err) => {
      if (err) {
        exec(
          `"${exePath}" install && sc config AuroraUpdateAgent start= auto && sc failure AuroraUpdateAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000 && "${exePath}" start`,
          (e2, _out, err2) => {
            resolve({
              ok: !e2,
              message: e2
                ? `서비스 설치 실패 (관리자 권한 확인): ${err2 || e2.message}`
                : '서비스 설치 및 시작 완료 (서버로 등록 요청 송신 중)',
            });
          }
        );
      } else {
        exec('net stop AuroraUpdateAgent', () => {
          exec(
            'sc config AuroraUpdateAgent start= auto & net start AuroraUpdateAgent',
            (e2, _out, err2) => {
              const alreadyRunning = err2 && err2.includes('2182');
              const ok = !e2 || alreadyRunning;
              resolve({
                ok,
                message: ok
                  ? '서비스 재시작 완료 (저장된 서버로 강제 연결 시도 중)'
                  : `서비스 시작 실패: ${err2 || e2.message}`,
              });
            }
          );
        });
      }
    });
  });
}

function sendShutdownLogToServer() {
  return new Promise((resolve) => {
    const identity = readJsonSafe(IDENTITY_FILE, {});
    const config = readServerConfig();

    if (!identity.machine_id || !identity.agent_token) return resolve();

    const body = JSON.stringify({
      machine_id: identity.machine_id,
      reason: '에이전트 트레이 메뉴에서 프로그램 종료 실행',
    });
    serverRequest({
      hostname: config.server_ip,
      port: config.server_port,
      path: '/api/agent/shutdown',
      method: 'POST',
      timeout: 2500,
      body,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        'X-Agent-Token': identity.agent_token,
      },
    })
      .then((res) => {
        res.on('data', () => {});
        res.on('end', resolve);
      })
      .catch(() => resolve());
  });
}

async function performFullShutdown() {
  if (isQuitting) return;
  isQuitting = true;

  await sendShutdownLogToServer();

  exec('net stop AuroraUpdateAgent', () => {
    if (tray) tray.destroy();
    app.exit(0);
  });
}

// 화면: home(메인) | store(프로그램 설치) | server(서버 연결 관리)
const VIEWS = ['home', 'store', 'server'];

function showWindow(view = 'home') {
  const v = VIEWS.includes(view) ? view : 'home';
  if (!mainWindow || mainWindow.isDestroyed()) {
    createMainWindow(false, v);
    return;
  }
  mainWindow.webContents.send('navigate', v);
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

ipcMain.handle('get-state', async () => {
  const id = readJsonSafe(IDENTITY_FILE, { machine_id: '', agent_token: '' });
  const config = readServerConfig();
  const serviceStatus = await checkServiceStatus();
  const serverReachable = await pingServer(config.server_ip, config.server_port);
  // 서비스가 기록하는 보안 정책·연결 상태
  const status = readStatusFile('agent_status.json', {});
  const pin = readJsonSafe(TLS_PIN_FILE, {});
  return {
    // 화면에는 토큰 원문을 보내지 않는다 (지문만 표시 · 콘솔의 '토큰 지문'과 대조)
    identity: { machine_id: id.machine_id || '', token_fp: tokenFingerprint(id.agent_token) },
    config,
    serviceStatus,
    serverReachable,
    storageMode: status.storage_mode || '',
    usb: status.usb || null, // v3.0 P3: 그룹/PC 정책 · 임시 허용 남은 시간 · 요청 처리 결과 (비밀값 없음)
    limited: !hasAgentAccess(),
    secure: { scheme: status.scheme || (pin.fp ? 'https' : ''), tls_fp: pin.fp || '', control_ok: status.control_ok,
      control_error: status.control_error || '', server_error: status.server_error || '' },
  };
});

ipcMain.handle('get-tasks', () => readTasks().tasks);

// ------------------------------------------------------------------
// v3.0 P3: USB 사용 요청 · 오프라인 코드 — 표준 사용자도 쓸 수 있도록 서비스의 로컬 파이프로 전달
// (PC 인증 정보는 서비스만 갖고, 요청한 Windows 계정은 서비스가 파이프에서 직접 확인한다)
// ------------------------------------------------------------------
const USB_PIPE = '\\\\.\\pipe\\AuroraEPP-User';
function pipeCall(msg, timeout = 8000) {
  return new Promise((resolve) => {
    let done = false;
    let buf = '';
    const finish = (r) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (e) {}
      resolve(r);
    };
    const sock = net.connect(USB_PIPE, () => sock.write(JSON.stringify(msg)));
    sock.setTimeout(timeout, () => finish({ ok: false, message: '에이전트 서비스 응답 시간 초과' }));
    sock.on('data', (d) => {
      buf += d.toString('utf8');
      try {
        finish(JSON.parse(buf));
      } catch (e) { /* 메시지가 나뉘어 오면 이어서 받음 */ }
    });
    sock.on('error', () => finish({ ok: false, message: '에이전트 서비스에 연결할 수 없습니다 (서비스 1.6 이상 · 실행 중인지 확인).' }));
    sock.on('end', () => finish({ ok: false, message: '에이전트 서비스가 응답 없이 연결을 닫았습니다.' }));
  });
}
ipcMain.handle('usb-request', (_e, { mode, minutes, reason }) =>
  pipeCall({ op: 'usb_request', mode: String(mode), minutes: parseInt(minutes, 10), reason: String(reason || '').slice(0, 200) }));
ipcMain.handle('usb-code', (_e, { code }) => pipeCall({ op: 'offline_code', code: String(code || '').slice(0, 40) }));

const NEED_ADMIN = { ok: false, needAdmin: true, message: '관리자 권한이 필요합니다. [관리자 권한으로 다시 열기]를 누르세요.' };

ipcMain.handle('save-config', async (_event, { ip, port }) => {
  try {
    writeServerConfig(ip, port);
  } catch (e) {
    return e.code === 'EPERM' || e.code === 'EACCES' ? NEED_ADMIN : { ok: false, message: `저장 실패: ${e.message}` };
  }
  return await restartAgentService();
});

ipcMain.handle('copy-fingerprint', () => {
  const id = readJsonSafe(IDENTITY_FILE, {});
  const fp = tokenFingerprint(id.agent_token);
  if (fp) clipboard.writeText(`${id.machine_id} ${fp}`);
  return fp;
});

// 서버를 다시 설치해 서명 키·인증서가 바뀐 경우: 이 PC에 고정된 값을 지우고 다음 연결 값으로 다시 고정
ipcMain.handle('repin-server', async () => {
  const r = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['다시 고정', '취소'],
    defaultId: 1,
    cancelId: 1,
    title: '서버 키 다시 고정',
    message: '이 PC에 고정된 관제 서버의 서명 키와 HTTPS 인증서를 지우고, 다음에 연결하는 서버의 값을 새로 신뢰합니다.',
    detail: '관리자가 서버를 다시 설치했거나 인증서를 교체했다고 확인한 경우에만 실행하세요. 다른 서버로 바꿔치기된 상황이라면 그 서버를 신뢰하게 됩니다.',
  });
  if (r.response !== 0) return { ok: false, message: '취소했습니다.' };
  try {
    for (const f of [PUBKEY_FILE, CONTROL_STATE_FILE, TLS_PIN_FILE]) {
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  } catch (e) {
    return e.code === 'EPERM' || e.code === 'EACCES' ? NEED_ADMIN : { ok: false, message: e.message };
  }
  return await restartAgentService();
});

// 표준 사용자로 실행 중일 때: 같은 앱을 관리자 권한으로 다시 실행
ipcMain.handle('relaunch-admin', () => {
  app.releaseSingleInstanceLock(); // 새로 뜨는 관리자 권한 창이 실행 잠금을 얻을 수 있도록
  execFile('powershell.exe', ['-NoProfile', '-Command',
    `Start-Process -FilePath '${process.execPath.replace(/'/g, "''")}' -ArgumentList '--elevated' -Verb RunAs`],
  { windowsHide: true }, (err) => {
    if (!err) {
      isQuitting = true;
      if (tray) tray.destroy();
      app.exit(0);
    } else {
      app.requestSingleInstanceLock(); // UAC 취소 시 원래 창 유지
    }
  });
  return true;
});

ipcMain.handle('open-log', () => {
  if (fs.existsSync(AGENT_LOG_FILE)) {
    shell.openPath(AGENT_LOG_FILE);
    return true;
  }
  return false;
});

ipcMain.handle('restart-service', async () => {
  return await restartAgentService();
});

// ------------------------------------------------------------------
// 프로그램 설치 센터 (관리자가 '셀프 설치 허용'으로 공개한 프로그램을 사용자가 직접 설치)
//  - 목록·아이콘 조회와 설치 요청만 서버에 보낸다. 실제 설치 명령은 서버가 서명해서 서비스에 전달하므로
//    이 창(트레이 앱)이 직접 설치를 실행하지 않는다.
// ------------------------------------------------------------------
function agentRequest(method, apiPath, body, { raw = false, timeout = 8000 } = {}) {
  return new Promise((resolve) => {
    const identity = readJsonSafe(IDENTITY_FILE, {});
    const config = readServerConfig();
    if (!identity.machine_id || !identity.agent_token) {
      return resolve({ status: 0, error: hasAgentAccess()
        ? '아직 서버에 등록되지 않은 PC입니다. (콘솔에서 승인 후 사용 가능)'
        : '표준 사용자 권한으로 실행 중이라 설치 센터를 쓸 수 없습니다. [서버 연결 관리 › 관리자 권한으로 다시 열기]를 이용하세요.' });
    }
    const payload = body === undefined ? null : JSON.stringify(body);
    serverRequest({
      hostname: config.server_ip,
      port: config.server_port,
      path: apiPath,
      method,
      timeout,
      body: payload,
      headers: {
        'X-Machine-ID': identity.machine_id,
        'X-Agent-Token': identity.agent_token,
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
      },
    })
      .then((res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size <= 512 * 1024) chunks.push(c);
        });
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          if (raw) return resolve({ status: res.statusCode, buffer: buf, type: String(res.headers['content-type'] || '') });
          let json = {};
          try {
            json = JSON.parse(buf.toString('utf8') || '{}');
          } catch (e) {}
          resolve({ status: res.statusCode, json, error: res.statusCode >= 400 ? json.detail || `서버 오류 (${res.statusCode})` : '' });
        });
      })
      .catch((e) => resolve({ status: 0, error: e.message === 'timeout' ? '관제 서버 응답 시간 초과'
        : `관제 서버에 연결할 수 없습니다 (${e.code || e.message})` }));
  });
}

const iconCache = new Map(); // `${id}:${rev}` → data URL

ipcMain.handle('catalog-list', async () => {
  const r = await agentRequest('GET', '/api/agent/catalog');
  if (r.error) return { ok: false, error: r.error, items: [] };
  return { ok: true, items: r.json.items || [] };
});

ipcMain.handle('catalog-icon', async (_e, { id, rev }) => {
  const key = `${parseInt(id, 10)}:${parseInt(rev, 10)}`;
  if (iconCache.has(key)) return iconCache.get(key);
  const r = await agentRequest('GET', `/api/agent/catalog/${parseInt(id, 10)}/icon`, undefined, { raw: true });
  let url = '';
  if (r.status === 200 && r.buffer && r.buffer.length) {
    const type = r.type.startsWith('image/png') ? 'image/png' : r.type.startsWith('image/x-icon') ? 'image/x-icon' : '';
    if (type) url = `data:${type};base64,${r.buffer.toString('base64')}`;
  }
  iconCache.set(key, url);
  return url;
});

// v3.0 P6 설치 센터 요청 이력
ipcMain.handle('catalog-history', async () => {
  const r = await agentRequest('GET', '/api/agent/requests');
  if (r.error) return { ok: false, error: r.error, items: [] };
  return { ok: true, items: r.json.items || [] };
});

ipcMain.handle('catalog-request', async (_e, { id }) => {
  let user = '';
  try {
    user = os.userInfo().username;
  } catch (e) {}
  const r = await agentRequest('POST', `/api/agent/catalog/${parseInt(id, 10)}/request`, { user });
  if (r.error) return { ok: false, error: r.error };
  return { ok: true, ...r.json };
});

// ------------------------------------------------------------------
// 작업 현황 (서비스가 기록하는 tasks.json → 트레이 메뉴 '진행 중인 작업' / 설정 창)
// ------------------------------------------------------------------
const TASKS_FILE = path.join(PUBLIC_DIR, 'tasks.json');
let lastTasksStamp = 0;
let notifiedFinished = null; // 이미 알림을 띄운 완료 작업 ID

function readTasks() {
  const data = fs.existsSync(TASKS_FILE) ? readJsonSafe(TASKS_FILE, { updated: 0, tasks: [] })
    : readJsonSafe(path.join(DATA_DIR, 'tasks.json'), { updated: 0, tasks: [] }); // 이전 버전 서비스
  return { updated: data.updated || 0, tasks: Array.isArray(data.tasks) ? data.tasks : [] };
}

function taskLabel(t) {
  const pct = t.progress != null && !t.finished && t.status === '다운로드 중' ? ` ${t.progress}%` : '';
  const state = t.finished ? (t.ok ? '완료' : '실패') : t.status;
  return `${t.title} — ${state}${pct}`;
}

async function confirmQuit() {
  const parent = mainWindow && !mainWindow.isDestroyed() && mainWindow.isVisible() ? mainWindow : null;
  const opts = {
    type: 'warning',
    buttons: ['종료', '취소'],
    defaultId: 1,
    cancelId: 1,
    title: `${APP_TITLE} 종료`,
    message: '에이전트와 백그라운드 서비스를 종료할까요?',
    detail: '종료하면 관제 서버에 종료 기록이 남고, 다시 실행할 때까지 원격 업데이트·프로그램 설치가 중단됩니다.',
  };
  const res = parent ? await dialog.showMessageBox(parent, opts) : await dialog.showMessageBox(opts);
  if (res.response === 0) await performFullShutdown();
}

// 트레이 메뉴: 처리 중인 작업 → 창 열기 버튼 2개 → 종료
function buildTrayMenu(tasks) {
  const active = tasks.filter((t) => !t.finished);
  const head = active.length
    ? [
        { label: `처리 중인 작업 ${active.length}건`, enabled: false },
        ...active.slice(0, 6).map((t) => ({ label: `   ${taskLabel(t)}`, enabled: false })),
        ...(active.length > 6 ? [{ label: `   외 ${active.length - 6}건`, enabled: false }] : []),
      ]
    : [{ label: '처리 중인 작업 없음', enabled: false }];
  return Menu.buildFromTemplate([
    ...head,
    { type: 'separator' },
    { label: '프로그램 설치 창 열기', click: () => showWindow('store') },
    { label: '서버 연결 관리 열기', click: () => showWindow('server') },
    { type: 'separator' },
    { label: '프로그램 종료', click: () => confirmQuit() },
  ]);
}

// 2초마다 작업 현황을 읽어 트레이 메뉴·툴팁을 갱신하고, 프로그램 설치가 끝나면 알림 풍선 표시
// USB 요청 처리 결과(승인·거부)를 트레이 풍선으로 알림 (처음 읽은 상태는 기준값으로만 기록)
let usbSeen = null;
function refreshUsbRequests() {
  if (!tray || tray.isDestroyed()) return;
  const usb = (readStatusFile('agent_status.json', {}) || {}).usb;
  const reqs = (usb && Array.isArray(usb.requests)) ? usb.requests : [];
  const cur = new Map(reqs.map((r) => [r.rid, r.state]));
  if (usbSeen === null) {
    usbSeen = cur;
    return;
  }
  for (const r of reqs) {
    if (usbSeen.get(r.rid) === r.state) continue;
    if (r.state === 'active') {
      const until = r.until ? new Date(r.until * 1000).toLocaleString('ko-KR') : '';
      tray.displayBalloon({ title: 'USB 사용 요청 승인',
        content: `${r.mode === 'allow' ? '사용' : '읽기 전용'} 허용${until ? ` (${until}까지)` : ''}. 저장장치를 다시 연결하세요.` });
    } else if (r.state === 'rejected') {
      tray.displayBalloon({ title: 'USB 사용 요청 거부', content: (r.note || '관리자가 요청을 거부했습니다.').slice(0, 200), iconType: 'warning' });
    }
  }
  usbSeen = cur;
}

function refreshTasks() {
  if (!tray || tray.isDestroyed()) return;
  refreshUsbRequests();
  const { updated, tasks } = readTasks();
  if (updated === lastTasksStamp) return;
  lastTasksStamp = updated;
  tray.setContextMenu(buildTrayMenu(tasks));
  const active = tasks.filter((t) => !t.finished);
  const tip = active.length ? `${APP_TITLE} — ${taskLabel(active[0])}${active.length > 1 ? ` 외 ${active.length - 1}건` : ''}` : `${APP_TITLE} (백그라운드 상시 실행 중)`;
  tray.setToolTip(tip.slice(0, 120));

  const finished = tasks.filter((t) => t.finished);
  if (notifiedFinished === null) {
    notifiedFinished = new Set(finished.map((t) => t.id)); // 앱 시작 전 완료분은 알리지 않음
    return;
  }
  for (const t of finished) {
    if (notifiedFinished.has(t.id)) continue;
    notifiedFinished.add(t.id);
    if (t.kind === 'package') {
      tray.displayBalloon({
        title: t.ok ? '프로그램 작업 완료' : '프로그램 작업 실패',
        content: `${t.title}${t.detail ? `\n${t.detail}` : ''}`.slice(0, 250),
      });
    } else if (t.kind === 'security') {
      tray.displayBalloon({
        title: '회사 보안 정책 안내',
        content: `${t.title}${t.detail ? `\n${t.detail}` : ''}`.slice(0, 250),
        iconType: 'warning',
      });
    }
  }
}

function createTray() {
  const icon = nativeImage
    .createFromDataURL(TRAY_ICON_DATA_URL)
    .resize({ width: 16, height: 16 });
  tray = new Tray(icon);
  tray.setToolTip(`${APP_TITLE} (백그라운드 상시 실행 중)`);
  tray.setContextMenu(buildTrayMenu([]));
  // 왼쪽 클릭도 메뉴를 바로 띄운다 (처리 중 작업 확인 + 창 열기), 더블클릭은 메인 화면
  tray.on('click', () => tray.popUpContextMenu());
  tray.on('double-click', () => showWindow('home'));
  refreshTasks();
  setInterval(refreshTasks, 2000);
}

function createMainWindow(startHidden = false, view = 'home') {
  mainWindow = new BrowserWindow({
    width: 820,
    height: 640,
    minWidth: 680,
    minHeight: 540,
    show: !startHidden,
    autoHideMenuBar: true,
    backgroundColor: '#090d16',
    title: APP_TITLE,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true, // 렌더러를 OS 샌드박스에서 실행 (preload 는 contextBridge·ipcRenderer 만 사용)
    },
  });

  // 창 안에서 다른 주소로 이동하거나 새 창을 여는 것을 막는다 (외부 링크는 기본 브라우저로)
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith('file://')) e.preventDefault();
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
      if (tray && !balloonShown) {
        balloonShown = true;
        tray.displayBalloon({
          title: APP_TITLE,
          content: '트레이에서 계속 실행 중입니다. 트레이 아이콘을 누르면 처리 중인 작업과 메뉴가 보입니다.',
        });
      }
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'), { hash: view });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    showWindow('home');
  });

  app.whenReady().then(() => {
    ensureBootPersistenceAndReconnect();
    createTray();
    createMainWindow(START_MINIMIZED, 'home');
  });
}