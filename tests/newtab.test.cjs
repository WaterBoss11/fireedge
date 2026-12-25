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
