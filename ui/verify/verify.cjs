// [NEW DRAFT] Headless UI verification against the REAL server and the REAL launcher (local Firefox ESR, loopback only, no external requests).
// usage: FOXEDGE_VERIFY_FIREFOX=/path/to/firefox node ui/verify/verify.cjs [outDir]
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.resolve(process.argv[2] || path.join(ROOT, 'docs', 'ui-screenshots'));
const FIREFOX = process.env.FOXEDGE_VERIFY_FIREFOX;
fs.mkdirSync(OUT, { recursive: true });
const rows = []; let failed = 0;
const check = (name, ok, detail = '') => { rows.push({ name, ok, detail }); if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`); };

(async () => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'fe-ui-'));
  const env = { ...process.env, MOZ_HEADLESS: '1', FOXEDGE_PROXY_URI: 'socks5://127.0.0.1:9', FOXEDGE_NO_SPLASH: '1' };
  const srv = spawn('python3', ['-B', path.join(ROOT, 'ui', 'server.py'), '--data-dir', data, ...(FIREFOX ? ['--firefox', FIREFOX] : [])], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const url = await new Promise((res, rej) => { let buf = ''; srv.stdout.on('data', (d) => { buf += d; const m = buf.match(/http:\/\/127\.0\.0\.1:\d+\/#t=\S+/); if (m) res(m[0]); }); setTimeout(() => rej(new Error('server did not start')), 15000); });
  const origin = new URL(url).origin;
  const browser = await chromium.launch();
  const logs = { console: [], pageerrors: [], external: [], requests: 0 };
  async function ctxPage(opts) {
    const ctx = await browser.newContext({ deviceScaleFactor: 1, ...opts });
    const page = await ctx.newPage();
    page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) logs.console.push(`${m.type()}: ${m.text()}`); });
    page.on('pageerror', (e) => logs.pageerrors.push(String(e)));
    page.on('request', (r) => { logs.requests++; const u = r.url(); if (!u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('blob:')) logs.external.push(u); });
    return { ctx, page };
  }
  const shot = (page, name) => page.screenshot({ path: path.join(OUT, name + '.png'), fullPage: true });
  const go = async (page, view) => { await page.evaluate((v) => window.__fe.go(v), view); await page.waitForTimeout(80); };
  async function open(page, extra = '') { await page.goto(url.replace('/#', '/' + extra + '#')); await page.waitForSelector('.card'); }

  // 1. dark + light, every view
  for (const scheme of ['dark', 'light']) {
    const { ctx, page } = await ctxPage({ viewport: { width: 1180, height: 820 }, colorScheme: scheme });
    await open(page);
    const bg = await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor);
    check(`theme: auto follows ${scheme} scheme`, bg === (scheme === 'dark' ? 'rgb(14, 17, 22)' : 'rgb(246, 247, 249)'), bg);
    for (const v of ['profiles', 'backends', 'privacy', 'network', 'diagnostics']) { await go(page, v); await shot(page, `${v}-${scheme}`); }
    await ctx.close();
  }

  // 2. explicit theme toggle overrides the OS scheme
  { const { ctx, page } = await ctxPage({ viewport: { width: 1180, height: 820 }, colorScheme: 'dark' });
    await open(page, '?theme=light'); const bg = await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor);
    check('theme: explicit light overrides dark OS', bg === 'rgb(246, 247, 249)', bg);
    await page.click('#theme'); await page.click('#theme'); const t = await page.evaluate(() => document.documentElement.getAttribute('data-theme')); check('theme: button cycles light -> auto -> dark', t === 'dark', String(t)); await ctx.close(); }

  // 3. REAL launch with the real launcher (running state) and REAL failure (uBO not staged => the real policy guard refuses)
  if (FIREFOX) {
    const { ctx, page } = await ctxPage({ viewport: { width: 1180, height: 900 }, colorScheme: 'dark' });
    await open(page);
    await page.click('article:has-text("Wallet Vault") >> text=Launch');
    await page.waitForSelector('.launch');
    await page.waitForSelector('.launch .pill.green:has-text("RUNNING")', { timeout: 60000 });
    await page.waitForTimeout(1500);
    const states = await page.$$eval('.launch .step', (els) => els.map((e) => [e.querySelector('.label').childNodes[0].textContent.trim(), e.dataset.state]));
    check('launch: real events drive the stepper', states.some(([l, s]) => /Launching isolated/.test(l) && s === 'ok') && states.some(([l, s]) => /Validating/.test(l) && s === 'ok'), JSON.stringify(states));
    const t1 = await page.textContent('#elapsed'); await page.waitForTimeout(700); const t2 = await page.textContent('#elapsed');
    check('launch: live elapsed timer advances', t1 !== t2, `${t1} -> ${t2}`);
    check('launch: Cancel button present while running', (await page.locator('.launch button:has-text("Cancel")').count()) === 1);
    check('launch: technical trace is collapsible and holds raw events', (await page.$eval('.trace pre', (e) => e.textContent)).includes('"step":"validate"'));
    await shot(page, 'launch-running-dark');
    await page.click('.launch button:has-text("Cancel")');
    await page.waitForSelector('.launch .pill:has-text("SESSION ENDED"), .launch .pill:has-text("STOPPED")', { timeout: 30000 });
    check('launch: Cancel ends the session cleanly', (await page.locator('.launch .note.red').count()) === 0, 'no failure card after a user cancel');
    await shot(page, 'launch-cancelled-dark');
    await page.click('.launch button:has-text("Dismiss")');
    await page.click('article:has-text("Disposable Browsing") >> text=Launch');
    await page.waitForSelector('.launch .note.red', { timeout: 60000 });
    const card = await page.textContent('.launch .note.red');
    check('error: exact remediation card from the real guard', /uBlock/i.test(card) && /What to do/.test(card), card.slice(0, 160));
    await shot(page, 'launch-error-dark');
    await ctx.close();
    const n = await ctxPage({ viewport: { width: 390, height: 844 }, colorScheme: 'dark' });
    await open(n.page); await n.page.click('article:has-text("Disposable Browsing") >> text=Launch'); await n.page.waitForSelector('.launch .note.red', { timeout: 60000 });
    await shot(n.page, 'launch-error-narrow'); await n.ctx.close();
  } else console.log('SKIP  real launch checks (set FOXEDGE_VERIFY_FIREFOX)');

  // 4. narrow viewport: no horizontal scroll, nav reachable
  for (const [w, scheme] of [[390, 'dark'], [390, 'light'], [320, 'dark']]) {
    const { ctx, page } = await ctxPage({ viewport: { width: w, height: 844 }, colorScheme: scheme });
    await open(page);
    for (const v of ['profiles', 'diagnostics']) { await go(page, v); const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth); check(`narrow ${w}px ${scheme} ${v}: no horizontal overflow`, over <= 0, `overflow ${over}px`); if (w === 390 && scheme === 'dark') await shot(page, `${v}-narrow`); }
    await ctx.close();
  }

  // 5. keyboard: tab order, visible focus, no positive tabindex, Enter activates nav
  { const { ctx, page } = await ctxPage({ viewport: { width: 1180, height: 820 }, colorScheme: 'dark' });
    await open(page);
    check('keyboard: no positive tabindex anywhere', (await page.$$eval('[tabindex]', (e) => e.filter((x) => Number(x.getAttribute('tabindex')) > 0).length)) === 0);
    const order = [];
    for (let i = 0; i < 9; i++) { await page.keyboard.press('Tab'); order.push(await page.evaluate(() => { const a = document.activeElement; const cs = getComputedStyle(a); return { t: (a.getAttribute('aria-label') || a.textContent || a.tagName).trim().slice(0, 28), outline: cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2 }; })); }
    check('keyboard: tab order is skip-link, theme, then the five sections', /Skip/.test(order[0].t) && /theme/i.test(order[1].t) && /Profiles/.test(order[2].t) && /Diagnostics/.test(order[6].t), order.map((o) => o.t).join(' > '));
    check('keyboard: every focused control shows a >=2px focus ring', order.every((o) => o.outline), JSON.stringify(order.filter((o) => !o.outline)));
    await page.keyboard.press('Tab'); await page.keyboard.press('Tab'); await shot(page, 'focus-ring-dark');
    await page.focus('a[href="#backends"]'); await page.keyboard.press('Enter'); await page.waitForTimeout(100);
    check('keyboard: Enter on a nav link switches view', (await page.textContent('h1')) === 'Backends');
    check('a11y: landmarks and one h1', (await page.locator('main').count()) === 1 && (await page.locator('nav[aria-label]').count()) === 1 && (await page.locator('h1').count()) === 1);
    check('a11y: live region exists', (await page.locator('[aria-live="polite"]').count()) === 1);
    await ctx.close(); }

  // 6. reduced motion / --no-anim: the REAL stylesheet must stop the spinner
  for (const [label, opts, extra] of [['animated by default', {}, ''], ['prefers-reduced-motion', { reducedMotion: 'reduce' }, ''], ['--no-anim (?noanim=1)', {}, '?noanim=1']]) {
    const { ctx, page } = await ctxPage({ viewport: { width: 900, height: 700 }, ...opts });
    await open(page, extra);
    const name = await page.evaluate(() => { const li = document.createElement('li'); li.className = 'step'; li.dataset.state = 'start'; li.innerHTML = '<span class="mark"><svg class="ico"></svg></span>'; document.querySelector('main').append(li); return getComputedStyle(li.querySelector('.ico')).animationName; });
    const expect = label === 'animated by default' ? 'spin' : 'none';
    check(`motion: ${label} -> spinner animation ${expect}`, name === expect, name); await ctx.close();
  }

  // 7. forms: unauthenticated page shows guidance, never data
  { const { ctx, page } = await ctxPage({ viewport: { width: 900, height: 700 } });
    await page.goto(origin + '/'); await page.waitForSelector('.card'); check('auth: page without a token shows guidance and no data', /Open the URL printed/.test(await page.textContent('main')) && !/Disposable/.test(await page.textContent('main')));
    await ctx.close(); }

  // 8. globals
  check('network: zero external requests', logs.external.length === 0, `${logs.requests} requests, external: ${JSON.stringify(logs.external.slice(0, 5))}`);
  check('console: zero errors or warnings', logs.console.length === 0 && logs.pageerrors.length === 0, JSON.stringify([...logs.console, ...logs.pageerrors].slice(0, 5)));
  let tok = 'unknown'; try { execFileSync('python3', [path.join(ROOT, 'ui', 'tokens', 'build_tokens.py'), '--check', '--quiet']); tok = 'ok'; } catch { tok = 'FAIL'; }
  check('contrast: WCAG AA tokens (dark + light) and tokens.css in sync', tok === 'ok');

  await browser.close(); srv.kill('SIGTERM');
  fs.rmSync(data, { recursive: true, force: true });
  console.log(`\n${rows.length - failed}/${rows.length} passed`);
  fs.writeFileSync(path.join(OUT, 'verification.json'), JSON.stringify({ rows }, null, 1));
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
