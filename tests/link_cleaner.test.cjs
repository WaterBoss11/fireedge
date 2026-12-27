// [NEW DRAFT] Link cleaner tests (JS). Shared corpus: tests/fixtures/link_cases.json (also run by gecko/test_link_cleaner.py).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'tools', 'link_cleaner.js'), 'utf8');
const ctx = vm.createContext({});
vm.runInContext(source, ctx);
const { RULES } = ctx.LinkCleaner;
// results are created in the vm realm: round-trip through JSON so deepEqual compares plain main-realm values
const clean = (u) => JSON.parse(JSON.stringify(ctx.LinkCleaner.clean(u)));
const corpus = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'link_cases.json'), 'utf8'));

for (const c of corpus.ok) {
  test('clean: ' + c.name, () => {
    const r = clean(c.input);
    assert.equal(r.ok, true, r.error);
    assert.equal(r.output, c.output);
    assert.deepEqual(r.warnings.map((w) => w.code).sort(), [...c.warnings].sort());
    if (c.removed) assert.deepEqual(r.removed.map((x) => x.name), c.removed);
    else if (!r.unwrapped.length) assert.deepEqual(r.removed, []);
    assert.equal(r.unwrapped.length, c.unwrapped || 0);
    if (c.pathRemoved) assert.deepEqual(r.pathRemoved, c.pathRemoved);
    assert.equal(r.changed, r.output !== c.input.trim());
    // idempotent: cleaning a cleaned link changes nothing and adds no removals
    const again = clean(r.output);
    assert.equal(again.output, r.output);
    assert.equal(again.changed, false);
  });
}
for (const c of corpus.bad) {
  test('reject: ' + c.name, () => {
    const r = clean(c.input);
    assert.equal(r.ok, false);
    assert.ok(r.error.includes(c.error), `"${r.error}" should mention "${c.error}"`);
    assert.equal(r.output, undefined, 'a rejected link never yields output');
  });
}

test('reject: non-text and over-long input', () => {
  for (const v of [null, undefined, 123, {}, ['https://a.example']]) assert.equal(clean(v).ok, false);
  assert.match(clean('https://example.com/' + 'a'.repeat(9000)).error, /longer than/);
  assert.equal(clean('https://example.com/' + 'a'.repeat(8000)).ok, true);
});

test('wrapper chains deeper than the limit are not followed forever', () => {
  let url = 'https://example.com/final?utm_source=x';
  for (let i = 0; i < 6; i++) url = 'https://www.google.com/url?q=' + encodeURIComponent(url);
  const r = clean(url);
  assert.equal(r.ok, true);
  assert.ok(r.unwrapped.length <= 3);
  assert.ok(r.warnings.some((w) => w.code === 'wrapper-target-invalid'));
});

test('functional parameters are never removed from a list of common real-world links', () => {
  const keep = [
    'https://www.youtube.com/watch?v=abc&t=1m30s&list=PL1&index=2&start=5&end=9',
    'https://example.com/search?q=a+b&page=2&per_page=50&sort=asc&lang=en&id=7&token=abc&session=1&code=xyz&state=s',
    'https://maps.google.com/?q=48.85,2.35&z=12&hl=en',
    'https://www.google.com/search?q=cats&num=20&start=40&tbm=isch',
    'https://github.com/o/r/blob/main/a.js?plain=1#L10-L20',
    'https://example.com/#:~:text=hello%20world',
  ];
  for (const u of keep) { const r = clean(u); assert.equal(r.output, u); assert.equal(r.removed.length, 0); }
});

test('scoping: ambiguous names are removed only on their own sites', () => {
  const names = ['si', 'feature', 's', 't', 'ref', 'tag', 'source', 'sp', 'ved', 'trk'];
  for (const n of names) assert.equal(clean(`https://unrelated.example/p?${n}=1`).output, `https://unrelated.example/p?${n}=1`, n);
  assert.equal(clean('https://www.youtube.com/watch?v=a&t=5').output, 'https://www.youtube.com/watch?v=a&t=5');
  assert.equal(clean('https://x.com/a/status/1?t=5').output, 'https://x.com/a/status/1');
  assert.equal(clean('https://youtu.be/a?feature=share').output, 'https://youtu.be/a');
});

test('rules: every listed name is lower-case and unique; shortener list covers the required domains', () => {
  const all = [...RULES.global.exact, ...RULES.hosts.flatMap((g) => g.exact || [])];
  for (const n of all) assert.equal(n, n.toLowerCase(), n);
  assert.equal(new Set(RULES.global.exact).size, RULES.global.exact.length);
  for (const d of ['t.co', 'bit.ly', 'tinyurl.com', 'vm.tiktok.com', 'lnkd.in']) assert.ok(RULES.shorteners.includes(d), d);
  for (const n of ['fbclid', 'gclid', 'mc_eid', '_hsenc', 'igsh', 'igshid', 'msclkid', 'yclid', 'ref_src', 'ref_url']) assert.ok(RULES.global.exact.includes(n), n);
  assert.ok(RULES.global.prefix.includes('utm_'));
});

test('no network, storage or dynamic-code APIs', () => {
  assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|eval|importScripts|require)\b|new Function/.test(source));
  assert.ok(!/(?:https?|wss?|ftp):\/\/[a-z0-9-]+\.[a-z]{2,}/i.test(source), 'no hard-coded endpoints');
});

test('UI page contract: strict CSP, local assets only, no inline code, no network or storage APIs', () => {
  const dir = path.join(root, 'tools');
  const html = fs.readFileSync(path.join(dir, 'link_cleaner.html'), 'utf8');
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
  const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(d['default-src'], ["'none'"]);
  assert.deepEqual(d['script-src'], ["'self'"]);
  assert.deepEqual(d['connect-src'], ["'none'"]);
  assert.ok(!/unsafe-|https?:|\*/.test(csp), csp);
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html) && !/\son[a-z]+\s*=/i.test(html) && !/<style|\sstyle=/i.test(html));
  for (const m of html.matchAll(/(?:src|href)="([^"]+)"/g)) assert.match(m[1], /^link_cleaner[\w]*\.(?:js|css)$/, m[1]);
  for (const f of ['link_cleaner.html', 'link_cleaner.css', 'link_cleaner_ui.js']) {
    const text = fs.readFileSync(path.join(dir, f), 'utf8');
    if (f.endsWith('.js')) assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|innerHTML|eval|importScripts)\b|new Function/.test(text), f);
    if (!f.endsWith('.html')) assert.ok(!/(?:https?|wss?|ftp):\/\//.test(text), f + ' mentions an external URL');
  }
});
