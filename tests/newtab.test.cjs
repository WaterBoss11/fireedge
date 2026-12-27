const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '..', 'newtab', 'address.js'), 'utf8');
const { webAddress, destination } = vm.runInNewContext(source + '\n;({webAddress,destination})', {
  URL,
});
test('open web addresses directly and preserve ports and timestamps', () => {
  assert.equal(destination(' example.org/docs '), 'https://example.org/docs');
  assert.equal(destination('http://localhost:3000'), 'http://localhost:3000/');
  assert.equal(destination('localhost:8000'), 'https://localhost:8000/');
  assert.equal(
    destination('https://www.youtube.com/watch?v=Abc_def-123&t=42s'),
    'https://www.youtube.com/watch?v=Abc_def-123&t=42s',
  );
});
test('search terms stay in a single query parameter', () => {
  assert.equal(destination('   '), null);
  const query = 'C++ & Rust #1';
  const url = new URL(destination(query));
  assert.equal(url.origin, 'https://www.google.com');
  assert.deepEqual([...url.searchParams], [['q', query]]);
});
test('reject unsafe shortcut schemes', () => {
  for (const input of [
    'javascript:alert(1)',
    'data:text/html,test',
    'file:///tmp/test',
    'example.com\\unsafe',
    'chrome://settings',
    'a word',
  ])
    assert.equal(webAddress(input), null);
});
test('rejected URLs with credentials do not become searches', () => {
  for (const input of [
    'https://user:pass@example.org',
    'user:pass@example.org',
    'https://guest@example.org',
    'https://user:pass@bad host/',
  ])
    assert.equal(destination(input), null);
});
test('the two extensions keep separate permissions', () => {
  const home = require('../newtab/manifest.json');
  const resume = require('../resume/manifest.json');
  assert.equal(home.chrome_url_overrides.newtab, 'index.html');
  assert.deepEqual(home.permissions ?? [], []);
  assert.deepEqual(home.content_scripts ?? [], []);
  assert.deepEqual(resume.permissions, ['storage']);
  assert.deepEqual(
    resume.content_scripts.flatMap((c) => c.matches),
    ['https://www.youtube.com/*'],
  );
  for (const m of [home, resume]) {
    assert.deepEqual(m.host_permissions ?? [], []);
    assert.match(m.content_security_policy.extension_pages, /connect-src 'none'/);
  }
});

test('onion inputs never fall through to a normal tab or a search', () => {
  for (const text of ['example.onion', 'https://example.ONION./path', 'sub.example.onion:80/',
    'example%2eonion', 'example。onion', 'open example.onion please']) {
    assert.equal(destination(text), null);
    assert.equal(webAddress(text), null);
  }
  assert.equal(destination('onion soup'), 'https://www.google.com/search?q=onion%20soup');
});

test('encoded and formatted onion text stays out of search and shortcuts', () => {
  for (const text of [
    'example.%6Fnion', 'example%252e%256fnion', 'example.on\u200bion', 'example.ｏｎｉｏｎ',
    'example%EF%BC%8Eonion', 'example.on\tion', 'https://example.net/?next=test%2e%6fnion',
  ]) {
    assert.equal(destination(text), null);
    assert.equal(webAddress(text), null);
  }
  assert.equal(destination('onion soup 50% off'), 'https://www.google.com/search?q=onion%20soup%2050%25%20off');
  assert.equal(destination('example.onionring.org'), 'https://example.onionring.org/');
});

test('wallet addresses and payment requests stay out of shortcuts and search', () => {
  for (const text of [
    'monero:fixture?tx_amount=0.1', 'BITCOIN:fixture?amount=1',
    'monero-wallet:fixture', 'pay ethereum:fixture@1', 'dogecoin:fixture',
    'lightning:fixture', 'litecoin:fixture', 'wc:fixture',
    'mon\u200bero%3Afixture', 'https://example.org/?uri=bitcoin%253Afixture',
    'ｂｉｔｃｏｉｎ：fixture', '4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge',
    'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
  ]) {
    assert.equal(destination(text), null);
    assert.equal(webAddress(text), null);
  }
  assert.equal(destination('bitcoin price'), 'https://www.google.com/search?q=bitcoin%20price');
  assert.equal(destination('https://bitcoin.org'), 'https://bitcoin.org/');
});

// ---- [NEW DRAFT] Daily-Driver polish: zero egress, reduced motion, mode indicator ----
const root = path.join(__dirname, '..', 'newtab');
const page = Object.fromEntries(['index.html', 'style.css', 'app.js', 'address.js'].map((n) => [n, fs.readFileSync(path.join(root, n), 'utf8')]));

test('new-tab page loads nothing remote: no external URLs, scripts, fonts, frames or network APIs', () => {
  const html = page['index.html'];
  const attrs = [...html.matchAll(/\b(?:src|href|action|poster|data)="([^"]*)"/g)].map((m) => m[1]);
  for (const value of attrs) assert.doesNotMatch(value, /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i, 'remote or scheme URL: ' + value);
  assert.deepEqual(
    [...html.matchAll(/<script\b[^>]*>/g)].map((m) => m[0]),
    ['<script defer src="address.js">', '<script defer src="app.js">'],
  );
  assert.doesNotMatch(html, /<(?:iframe|object|embed|frame|base|style)\b|\son[a-z]+=|style="/i);
  const css = page['style.css'];
  assert.doesNotMatch(css, /@import|https?:|\/\/[a-z0-9.-]+\./i);
  for (const [, u] of css.matchAll(/url\(\s*['"]?([^'")]+)/g)) assert.match(u, /^[a-z0-9._-]+$/i, 'non-local css url ' + u);
  for (const name of ['app.js', 'address.js'])
    assert.doesNotMatch(
      page[name],
      /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|Worker|SharedWorker|eval)\b|new\s+Function|\bimport\s*\(|\.src\s*=|createElement\(\s*['"](?:script|link|img|iframe)/,
      name,
    );
  // The only absolute URLs are navigation targets the user clicks: fixed shortcuts and the search URL.
  const hosts = new Set([...(page['app.js'] + page['address.js']).matchAll(/https:\/\/([a-z0-9.-]+)\//gi)].map((m) => m[1]));
  assert.deepEqual([...hosts].sort(), ['github.com', 'mail.google.com', 'www.google.com', 'www.netflix.com', 'www.youtube.com']);
});

test('the page carries a CSP identical to the extension CSP, so it is also locked down when opened as a local file', () => {
  const meta = page['index.html'].match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
  assert.ok(meta, 'meta CSP missing');
  assert.equal(meta[1], require('../newtab/manifest.json').content_security_policy.extension_pages);
});

test('startup animation is local, under 500 ms, honors prefers-reduced-motion and can be switched off', () => {
  const css = page['style.css'];
  const rules = [...css.matchAll(/html\[data-intro='on'\][^{]*\{([^}]*)\}/g)].map((m) => m[1]);
  assert.equal(rules.length, 2, 'reveal and edge-draw rules');
  for (const body of rules) {
    const m = body.match(/animation:\s*(\S+)\s+([0-9.]+)(m?s)/);
    assert.ok(m, body);
    assert.ok((m[3] === 's' ? Number(m[2]) * 1000 : Number(m[2])) <= 500, 'animation too long: ' + body);
    assert.doesNotMatch(body, /\bdelay\b|infinite/);
  }
  const reduced = css.match(/@media \(prefers-reduced-motion: reduce\) \{([\s\S]*?)\n\}/);
  assert.ok(reduced, 'prefers-reduced-motion rule missing');
  assert.match(reduced[1], /animation:\s*none\s*!important/);
  assert.match(reduced[1], /transition:\s*none\s*!important/);
  // Off by default in the markup, switched on only by the local setting, which has a visible checkbox.
  assert.match(page['index.html'], /<html[^>]*data-intro="off"/);
  assert.match(page['index.html'], /<input id="intro" type="checkbox"/);
  assert.match(page['app.js'], /dataset\.intro = state\.intro \? 'on' : 'off'/);
  assert.match(page['app.js'], /intro: obj\.intro !== false/);
  assert.match(page['app.js'], /\['glow', 'font', 'show', 'intro'\]/);
});

test('mode indicator: Daily Driver by default, Strict OPSEC when data-mode=opsec, honest in both', () => {
  const html = page['index.html'], css = page['style.css'];
  assert.match(html, /<html[^>]*data-mode="daily"/);
  assert.match(html, /<p id="mode" role="status">/);
  assert.match(html, /class="mode-daily"[\s\S]*?<strong>Daily Driver Mode\.<\/strong>[\s\S]*?not anonymity/);
  assert.match(html, /class="mode-opsec"[\s\S]*?<strong>Strict OPSEC Mode \(experimental, unaudited\)\.<\/strong>[\s\S]*?does not replace Tor Browser or Tails/);
  assert.match(css, /html\[data-mode='daily'\] \.mode-opsec,\s*html\[data-mode='opsec'\] \.mode-daily\s*\{\s*display: none;/);
  for (const hidden of ['#search', '#links', '#tune']) assert.ok(css.includes("html[data-mode='opsec'] " + hidden), hidden);
  assert.doesNotMatch(html + page['app.js'], /anonymous(?!ity)|untraceable|undetectable|guarantee|military/i);
  // The launcher's start-page rewrite depends on exactly one marker.
  assert.equal(html.split('data-mode="daily"').length - 1, 1);
});

test('quick links to the offline scrubber and link sanitizer: local, both modes, no extra scripts, no remote URLs', () => {
  const html = page['index.html'], css = page['style.css'];
  const nav = html.match(/<nav id="tools"[^>]*>([\s\S]*?)<\/nav>/);
  assert.ok(nav, 'tools nav missing');
  assert.deepEqual([...nav[1].matchAll(/<a href="([^"]+)">([^<]+)<\/a>/g)].map((m) => [m[1], m[2]]), [
    ['tools/metadata_scrubber.html', 'Image metadata scrubber'],
    ['tools/link_cleaner.html', 'Link share sanitizer'],
  ]);
  assert.doesNotMatch(css, /html\[data-mode='opsec'\] #tools/, 'the tools stay available in OPSEC Mode (scrub before you upload)');
  // The target pages exist, carry their own strict CSP, and every asset they load is a local sibling file.
  for (const name of ['metadata_scrubber', 'link_cleaner']) {
    const target = fs.readFileSync(path.join(__dirname, '..', 'tools', name + '.html'), 'utf8');
    const csp = target.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /connect-src 'none'/);
    assert.doesNotMatch(csp, /https?:|unsafe-|\*/);
    for (const [, ref] of target.matchAll(/(?:src|href)="([^"]+)"/g)) {
      assert.match(ref, /^[a-z_]+\.(?:js|css)$/, ref);
      assert.ok(fs.existsSync(path.join(__dirname, '..', 'tools', ref)), ref + ' missing');
    }
  }
  // blob: is the only addition to the extension CSP (the scrubber's local preview); nothing remote is allowed.
  const csp = require('../newtab/manifest.json').content_security_policy.extension_pages;
  assert.match(csp, /img-src 'self' blob:;/);
  assert.doesNotMatch(csp, /https?:|data:|unsafe-|\*/);
});
