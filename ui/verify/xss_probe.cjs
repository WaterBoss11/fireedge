// [NEW DRAFT] Pentest v2 UI probe (P4-1): hostile text in launcher events / stderr / profile names must render as TEXT only.
// usage: node ui/verify/xss_probe.cjs      (needs Playwright + the bundled Chromium; loopback only)
const { chromium } = require('playwright');
const { spawn } = require('node:child_process');
const path = require('node:path');
const rows = []; let failed = 0;
const check = (name, ok, detail = '') => { rows.push(ok); if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : '  <- ' + detail}`); };
(async () => {
  const srv = spawn('python3', ['-B', path.join(__dirname, 'xss_server.py')], { stdio: ['ignore', 'pipe', 'inherit'] });
  const url = await new Promise((res, rej) => { let b = ''; srv.stdout.on('data', (d) => { b += d; const m = b.match(/http:\/\/127\.0\.0\.1:\d+\/#t=\S+/); if (m) res(m[0]); }); setTimeout(() => rej(new Error('server did not start')), 20000); });
  const origin = new URL(url).origin;
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const external = [], dialogs = [], violations = [];
  const fresh = async () => {
    const pg = await ctx.newPage();
    pg.on('request', (r) => { if (!r.url().startsWith(origin) && !r.url().startsWith('data:')) external.push(r.url()); });
    pg.on('dialog', async (d) => { dialogs.push(d.message()); await d.dismiss(); });
    pg.on('console', (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) violations.push(m.text()); });
    await pg.goto(url);
    return pg;
  };
  let page = await fresh();
  await page.waitForSelector('#nav a');
  check('boot: zero outbound requests (everything is same-origin)', external.length === 0, JSON.stringify(external));
  // hostile but schema-valid profile name: every character the schema still allows
  const name = `a&b'c\`{{7+7}}\${1+1}%s`;
  const api = (p, b) => page.evaluate(async ([p, b, t]) => { const r = await fetch(p, { method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: JSON.stringify(b) }); return r.status + ' ' + (await r.text()).slice(0, 160); }, [p, b, url.split('#t=')[1]]);
  const created = await api('/api/profiles', { preset: 'disposable-browsing', id: 'hostile-name', name });
  check('profile with a punctuation-heavy name is accepted', created.startsWith('200'), created);
  check('markup in a profile name is rejected by the schema', (await api('/api/profiles', { preset: 'disposable-browsing', id: 'hostile-2', name: '<img src=x onerror=1>' })).startsWith('400'));
  await page.close();
  page = await fresh();
  await page.waitForFunction(() => document.body.innerText.includes('Disposable Browsing') && [...document.querySelectorAll('button')].some((b) => b.textContent.trim() === 'Launch'), null, { timeout: 15000 });
  const shown = await page.evaluate(() => document.body.innerText);
  check('the punctuation-heavy name is shown literally (no template evaluation, no markup)', shown.includes(name) && !shown.includes("{{14}}"), JSON.stringify(shown.split('\n').filter((l) => /a&b|hostile|\{\{/.test(l))));
  // launch with the hostile stub launcher: events, remediation, error and stderr all carry markup
  await page.evaluate(() => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Launch').click());
  await page.waitForFunction(() => document.body.innerText.includes('<img src=x'), null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(1200);
  const probe = await page.evaluate(() => ({
    pwned: window.__pwned ?? null,
    injectedImg: !!document.querySelector('img[src="x"]'),
    injectedSvgOnload: !!document.querySelector('svg[onload]'),
    inlineScripts: [...document.querySelectorAll('script')].filter((s) => !s.src).length,
    onattrs: [...document.querySelectorAll('*')].filter((e) => [...e.attributes].some((a) => /^on/i.test(a.name))).length,
    text: document.body.innerText,
    jsLinks: [...document.querySelectorAll('a[href^="javascript:"]')].length,
  }));
  check('hostile launcher text is displayed as text (it appears on the page)', probe.text.includes('<img src=x') || probe.text.includes('onerror'), probe.text.slice(0, 300));
  check('no script ran (window.__pwned is unset)', probe.pwned === null, String(probe.pwned));
  check('no injected <img>, <svg onload>, inline <script> or on* attribute', !probe.injectedImg && !probe.injectedSvgOnload && probe.inlineScripts === 0 && probe.onattrs === 0, JSON.stringify(probe));
  check('no javascript: link', probe.jsLinks === 0);
  check('no alert/confirm/prompt dialog opened', dialogs.length === 0, JSON.stringify(dialogs));
  check('still zero outbound requests after the hostile session', external.length === 0, JSON.stringify(external));
  const csp = await page.evaluate(async () => (await fetch('/')).headers.get('content-security-policy'));
  check('CSP forbids inline script and external origins', /default-src 'self'/.test(csp) && /script-src 'self'/.test(csp) && !/unsafe-inline|unsafe-eval/.test(csp), csp);
  await page.evaluate(() => { const s = document.createElement('script'); s.textContent = 'window.__csp = 1'; document.head.append(s); });
  check('CSP actually blocks an injected inline script (defence in depth)', (await page.evaluate(() => window.__csp ?? null)) === null);
  await browser.close();
  srv.kill();
  console.log(`\n${rows.length} checks, ${failed} FAIL`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
