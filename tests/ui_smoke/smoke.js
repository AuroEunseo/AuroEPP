// 콘솔 화면 스모크 테스트
//  로그인 → 모든 메뉴 순회 → PC 상세 → 검색 → 정책 그룹 전환 → KB 입력 → 프로그램별 PC 현황
//  각 화면의 텍스트(시간 표시는 <TS> 등으로 정규화)를 JSON으로 저장한다.
//  사용법: node smoke.js <출력파일.json> <콘솔 주소> <admin 비밀번호>
const { chromium } = require('playwright');
const fs = require('fs');

const [OUT, BASE, PW] = process.argv.slice(2);
const norm = (t) =>
  t
    .replace(/\d{4}[.-] ?\d{1,2}[.-] ?\d{1,2}\.? ?(오전|오후)? ?\d{1,2}:\d{2}(:\d{2})?/g, '<TS>')
    .replace(/(오전|오후) \d{1,2}:\d{2}:\d{2}/g, '<TS>')
    .replace(/\d+초 전/g, '<N>초 전')
    .replace(/(?<![0-9A-Fa-f]{4}):\d{4,5}\b/g, ':<PORT>') // 포트 (USB VID:PID 는 제외)
    .replace(/포트 \d+/g, '포트 <PORT>')
    .replace(/서명 키 [A-Za-z0-9+/=]+…/g, '서명 키 <KEY>…')
    .replace(/\b[0-9a-f]{4}( [0-9a-f]{4}){7,}\b/g, '<FP>') // 서명 키·인증서 지문 (실행마다 새 키)
    .replace(/\/(SIGNFP|TLSFP)=[0-9a-f]{64}/g, '/$1=<FP>') // 에이전트 설치 명령의 지문
    .replace(/\d+일 \d+시간 남음|\d+시간 \d+분 남음|\d+분 남음/g, '<REMAIN>') // USB 임시 허용 남은 시간
    .replace(/[ \t]+/g, ' ')
    .trim();

(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1400, height: 1000 } });
  const errs = [];
  p.on('pageerror', (e) => errs.push(e.message));
  p.on('console', (m) => m.type() === 'error' && errs.push(m.text()));
  p.on('dialog', (d) => d.accept());
  const snap = {};
  const shot = async (k) => (snap[k] = norm(await p.innerText('body')));

  await p.goto(BASE);
  await p.waitForTimeout(600);
  await shot('login');
  await p.fill('input[autocomplete=username]', 'admin');
  await p.fill('input[autocomplete=current-password]', PW);
  await p.click('button[type=submit]');
  await p.waitForTimeout(3500);
  await shot('dashboard');

  const sub = (t) => `.nav-sub-item:has-text("${t}")`;
  const top = (t) => `.nav-item:has-text("${t}")`;
  const menus = [
    [sub('관리중 PC'), 'pcs_managed'],
    [sub('승인 대기 PC'), 'pcs_pending'],
    [sub('거부 PC'), 'pcs_rejected'],
    [sub('레지스트리 정책'), 'policy_registry'],
    [sub('Windows 업데이트 규칙'), 'policy_rules'],
    [sub('저장장치 정책'), 'device_storage'],
    [sub('파일 반출 기록'), 'device_logs'],
    [top('드라이버 관리'), 'drivers'],
    [top('하드웨어 자산'), 'hardware'],
    [top('프로그램 관리'), 'programs'],
    [top('알림'), 'notifications'],
    [top('로그 관리'), 'logs'],
    [sub('필터 로그'), 'logs_filtered'],
    [top('설정'), 'settings'],
  ];
  for (const [sel, key] of menus) {
    await p.click(sel);
    await p.waitForTimeout(700);
    await shot(key);
  }

  await p.click(sub('관리중 PC'));
  await p.waitForTimeout(400);
  await p.click('tbody tr >> nth=0');
  await p.waitForTimeout(6000); // PC 상세의 이력 재요청이 반영될 때까지 대기
  await shot('drawer');
  await p.click('.drawer-backdrop', { position: { x: 20, y: 20 } });
  await p.waitForTimeout(300);

  await p.fill('input[placeholder*="검색"]', 'SAMPLE-02');
  await p.waitForTimeout(300);
  await shot('pcs_search');

  await p.click(sub('레지스트리 정책'));
  await p.waitForTimeout(400);
  const ringSel = await p.$('select');
  if (ringSel) {
    await ringSel.selectOption('ring0');
    await p.waitForTimeout(400);
  }
  await shot('policy_ring0');

  // v3.0 P2: 레지스트리 정책 화면의 템플릿 · 준수 현황 · 값 조회 탭 (ring1 기준)
  if (ringSel) {
    await ringSel.selectOption('ring1');
    await p.waitForTimeout(400);
  }
  for (const [label, key] of [['템플릿', 'reg_templates'], ['준수 현황', 'reg_compliance'], ['값 조회', 'reg_query']]) {
    await p.click(`.chip:has-text("${label}")`);
    await p.waitForTimeout(800);
    if (key === 'reg_query') {
      await p.click('tbody tr:has-text("#1") >> nth=0');
      await p.waitForTimeout(800);
    }
    await shot(key);
  }
  await p.click('.chip:has-text("정책 편집")');
  await p.waitForTimeout(300);

  // v3.0 P3: 저장장치 정책의 승인 USB 목록 · 임시 허용·요청 탭, 파일 반출 기록의 저장장치 연결·차단 탭
  await p.click(sub('저장장치 정책'));
  await p.waitForTimeout(600);
  for (const [label, key] of [['승인 USB 목록', 'usb_allowlist'], ['임시 허용 · 요청', 'usb_grants']]) {
    await p.click(`.chip:has-text("${label}")`);
    await p.waitForTimeout(900);
    await shot(key);
  }
  await p.click(sub('파일 반출 기록'));
  await p.waitForTimeout(500);
  await p.click('.chip:has-text("저장장치 연결·차단")');
  await p.waitForTimeout(900);
  await shot('device_logs_usb');

  // v3.0 P4: 드라이버 관리 — 인벤토리 펼침 · 문제 장치 · 드라이버 배포 · 버전 고정·롤백
  await p.click(top('드라이버 관리'));
  await p.waitForTimeout(800);
  await p.click('tr.drv-row >> nth=0');
  await p.waitForTimeout(900);
  await shot('drivers_expand');
  for (const [label, key] of [['문제 장치', 'drivers_problems'], ['드라이버 배포', 'drivers_deploy'], ['버전 고정 · 롤백', 'drivers_pins']]) {
    await p.click(`.chip:has-text("${label}")`);
    await p.waitForTimeout(900);
    await shot(key);
  }

  // v3.0 P5: 하드웨어 자산 — 디스크 건강 · 보안 상태·Win11 · 변경 이력
  await p.click(top('하드웨어 자산'));
  await p.waitForTimeout(800);
  for (const [label, key] of [['디스크 건강', 'hw_disks'], ['보안 상태 · Win11', 'hw_security'], ['변경 이력', 'hw_changes']]) {
    await p.click(`.chip:has-text("${label}")`);
    await p.waitForTimeout(900);
    await shot(key);
  }

  await p.click(sub('Windows 업데이트 규칙'));
  await p.waitForTimeout(400);
  const kb = await p.$('input[placeholder*="KB"]');
  if (kb) await kb.fill('KB5022222');
  await shot('rules_input');

  // 프로그램 관리: 첫 프로그램의 PC별 현황
  await p.click(top('프로그램 관리'));
  await p.waitForTimeout(500);
  await p.click('tbody tr >> nth=0');
  await p.waitForTimeout(1200);
  await shot('programs_status');
  // v3.0 P6: 스크립트 실행 결과(출력)
  await p.click('tbody tr:has-text("합성 디스크 정리 점검") strong');
  await p.waitForTimeout(1200);
  await p.click('.script-output summary');
  await p.waitForTimeout(300);
  await shot('programs_script');

  fs.writeFileSync(OUT, JSON.stringify({ snap, errs }, null, 1));
  console.log(`화면 ${Object.keys(snap).length}개 기록, 런타임 오류 ${errs.length}건`);
  await b.close();
})();
