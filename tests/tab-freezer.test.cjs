const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const dir = path.join(__dirname, '..', 'labs', 'tab-freezer');
const core = require(path.join(dir, 'freezer-core.js'));
const background = require(path.join(dir, 'background.js'));
const IMG = 'data:image/jpeg;base64,/9j/4AAQSkZJRg==';
const tabOf = (over = {}) => ({ id: 7, url: 'https://example.org/a', title: 'A', active: false, pinned: false, audible: false, discarded: false, incognito: false, favIconUrl: '', ...over });
const ctx = (over = {}) => ({ dirty: new Set(), media: new Set(), store: new core.SnapshotStore(), ...over });

function harness(tabs, opts = {}) {
  const calls = { update: [], storageSet: [], capture: [] };
  const listeners = {};
  const on = (name) => ({ addListener: (f) => { listeners[name] = f; } });
  const browser = {
    runtime: { getURL: (p) => 'moz-extension://uuid/' + p, onMessage: on('message') },
    tabs: {
      query: async () => tabs.map((t) => ({ ...t })),
      get: async (id) => { const t = tabs.find((x) => x.id === id); if (!t) throw new Error('gone'); return { ...t }; },
      captureTab: async (id, o) => { calls.capture.push([id, o]); return opts.image === undefined ? IMG : opts.image; },
      update: async (id, p) => { calls.update.push([id, p]); const t = tabs.find((x) => x.id === id); if (t && p.url) t.url = p.url; },
      onRemoved: on('removed'), onUpdated: on('updated'), onActivated: on('activated'),
    },
    windows: { onRemoved: on('winRemoved') },
    storage: { local: { get: async () => ({}), set: async (v) => { calls.storageSet.push(v); } } },
  };
  let now = 1000;
  const bg = background.create(browser, core, { now: () => now, setInterval: () => 0 });
  return { bg, calls, listeners, browser, advance: (ms) => { now += ms; }, tabs };
}

test('only background http(s) tabs are candidates', () => {
  assert.equal(core.exclusionReason(tabOf(), ctx()), null);
  assert.equal(core.exclusionReason(tabOf({ active: true }), ctx()), 'active tab');
  assert.equal(core.exclusionReason(tabOf({ pinned: true }), ctx()), 'pinned');
  assert.equal(core.exclusionReason(tabOf({ audible: true }), ctx()), 'audio or media');
  assert.equal(core.exclusionReason(tabOf(), ctx({ media: new Set([7]) })), 'audio or media');
  assert.equal(core.exclusionReason(tabOf({ incognito: true }), ctx()), 'private window');
  assert.equal(core.exclusionReason(tabOf(), ctx({ dirty: new Set([7]) })), 'unsaved form input');
  for (const url of ['about:preferences', 'moz-extension://x/frozen.html', 'file:///etc/hosts', 'view-source:https://a.b', 'data:text/html,x', 'javascript:1', 'ftp://a/', 'blob:https://a/1', '']) {
    assert.match(core.exclusionReason(tabOf({ url }), ctx()), /scheme|unparsable/, url);
  }
  const store = new core.SnapshotStore();
  store.set(7, {});
  assert.equal(core.exclusionReason(tabOf(), ctx({ store })), 'already frozen');
});

test('idle minutes are clamped and default to 3', () => {
  assert.equal(core.DEFAULT_IDLE_MINUTES, 3);
  assert.equal(core.idleMinutes(undefined), 3);
  assert.equal(core.idleMinutes('abc'), 3);
  assert.equal(core.idleMinutes(0), 1);
  assert.equal(core.idleMinutes(99999), 240);
  assert.equal(core.idleMinutes(5.4), 5);
});

test('only real captured images and data: favicons are accepted', () => {
  assert.equal(core.safeImage(IMG), IMG);
  for (const bad of ['https://evil/x.jpg', 'data:text/html;base64,AAAA', 'javascript:1', '', null, 'data:image/jpeg;base64,<script>']) assert.equal(core.safeImage(bad), '');
  assert.equal(core.safeFavicon('https://example.org/favicon.ico'), '');
  assert.equal(core.safeFavicon('chrome://global/skin/icons/defaultFavicon.svg'), '');
  assert.match(core.safeFavicon('data:image/png;base64,AAAA'), /^data:image\/png/);
});

test('a tab is frozen only after the idle timeout, never while active', async () => {
  const h = harness([tabOf({ id: 1, active: true }), tabOf({ id: 2, url: 'https://example.org/b', title: 'B' })]);
  await h.bg.tick();                                         // t=0: starts the clocks
  h.advance(2 * 60000 + 59000);
  await h.bg.tick();
  assert.equal(h.bg.store.size, 0, 'not yet 3 minutes');
  h.advance(2000);
  await h.bg.tick();
  assert.deepEqual(h.bg.store.ids(), [2], 'the active tab 1 is never frozen');
  assert.deepEqual(h.calls.capture.map((c) => c[0]), [2]);
  assert.equal(h.calls.capture[0][1].format, 'jpeg');
  assert.equal(h.calls.update.length, 1);
  assert.equal(h.calls.update[0][1].url, 'moz-extension://uuid/frozen.html?tab=2');
  const entry = h.bg.store.get(2);
  assert.deepEqual([entry.url, entry.title, entry.image], ['https://example.org/b', 'B', IMG]);
});

test('excluded tabs are never captured', async () => {
  const h = harness([tabOf({ id: 1, active: true }), tabOf({ id: 2, pinned: true }), tabOf({ id: 3, audible: true }),
    tabOf({ id: 4, url: 'about:config' }), tabOf({ id: 5, url: 'file:///x' }), tabOf({ id: 6, url: 'moz-extension://x/y' }), tabOf({ id: 8 })]);
  h.bg.dirty.add(8);
  await h.bg.tick();
  h.advance(10 * 60000);
  await h.bg.tick();
  assert.deepEqual(h.calls.capture, []);
  assert.equal(h.bg.store.size, 0);
});

test('a tab that became active while it was being captured is not frozen', async () => {
  const tabs = [tabOf({ id: 2 })];
  const h = harness(tabs);
  h.browser.tabs.captureTab = async () => { tabs[0].active = true; return IMG; };
  assert.equal(await h.bg.freeze(tabs[0]), false);
  assert.equal(h.bg.store.size, 0);
  assert.deepEqual(h.calls.update, []);
});

test('a failed capture or a non-image result freezes nothing', async () => {
  const h = harness([tabOf()], { image: 'https://evil/x' });
  assert.equal(await h.bg.freeze(tabOf()), false);
  const h2 = harness([tabOf()]);
  h2.browser.tabs.captureTab = async () => { throw new Error('denied'); };
  assert.equal(await h2.bg.freeze(tabOf()), false);
  assert.equal(h2.bg.store.size, 0);
});

test('wake restores the original url and deletes the snapshot first', async () => {
  const h = harness([tabOf({ id: 2 })]);
  await h.bg.freeze(tabOf({ id: 2 }));
  assert.equal(h.bg.store.size, 1);
  let sizeDuringNavigation = -1;
  const update = h.browser.tabs.update;
  h.browser.tabs.update = async (id, p) => { sizeDuringNavigation = h.bg.store.size; return update(id, p); };
  const ok = await h.bg.onMessage({ type: 'wake', tabId: 2 }, { url: 'moz-extension://uuid/frozen.html?tab=2' });
  assert.equal(ok, true);
  assert.equal(sizeDuringNavigation, 0, 'snapshot is gone before navigation starts');
  assert.equal(h.tabs[0].url, 'https://example.org/a');
  assert.equal(await h.bg.onMessage({ type: 'wake', tabId: 2 }, { url: 'moz-extension://uuid/frozen.html?tab=2' }), false);
});

test('closing a tab, navigating away and closing all purge the snapshot', async () => {
  const h = harness([tabOf({ id: 2 }), tabOf({ id: 3, url: 'https://example.org/c' })]);
  await h.bg.freeze(tabOf({ id: 2 }));
  await h.bg.freeze(tabOf({ id: 3, url: 'https://example.org/c' }));
  h.bg.start && await h.bg.start();
  h.listeners.removed(2);
  assert.deepEqual(h.bg.store.ids(), [3]);
  h.listeners.updated(3, { status: 'loading' }, { url: 'moz-extension://uuid/frozen.html?tab=3' });
  assert.deepEqual(h.bg.store.ids(), [3], 'the frozen page loading itself is not leaving');
  h.listeners.updated(3, { url: 'https://other.example/' }, { url: 'https://other.example/' });
  assert.equal(h.bg.store.size, 0, 'user navigated the frozen tab elsewhere');
});

test('only our own pages can read a snapshot or wake a tab; pages cannot', async () => {
  const h = harness([tabOf({ id: 2 })]);
  await h.bg.freeze(tabOf({ id: 2 }));
  assert.equal(h.bg.onMessage({ type: 'get', tabId: 2 }, { url: 'https://evil.example/', tab: { id: 9 } }), undefined);
  assert.equal(h.bg.onMessage({ type: 'wake', tabId: 2 }, { url: 'https://evil.example/' }), undefined);
  assert.equal(h.bg.store.size, 1);
  const got = await h.bg.onMessage({ type: 'get', tabId: 2 }, { url: 'moz-extension://uuid/frozen.html?tab=2' });
  assert.equal(got.image, IMG);
});

test('the content script flag excludes a tab, and clears when it navigates', async () => {
  const h = harness([tabOf({ id: 2 })]);
  h.bg.onMessage({ type: 'dirty' }, { url: 'https://example.org/a', tab: { id: 2 } });
  assert.equal(core.exclusionReason(tabOf({ id: 2 }), ctx({ dirty: h.bg.dirty })), 'unsaved form input');
  h.bg.onUpdated(2, { status: 'loading' }, { url: 'https://example.org/a' });
  assert.equal(h.bg.dirty.has(2), false);
});

test('nothing is written to storage except the idle-minutes number', async () => {
  const h = harness([tabOf({ id: 2 })]);
  await h.bg.freeze(tabOf({ id: 2 }));
  await h.bg.onMessage({ type: 'wake', tabId: 2 }, { url: 'moz-extension://uuid/frozen.html?tab=2' });
  assert.deepEqual(h.calls.storageSet, []);
});

test('source: no network, no persistent storage, no eval, no remote anything', () => {
  const files = fs.readdirSync(dir).filter((f) => /\.(js|html|css)$/.test(f));
  assert.ok(files.length >= 8);
  for (const f of files) {
    const text = fs.readFileSync(path.join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    for (const bad of [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /EventSource/, /localStorage/, /sessionStorage/, /indexedDB/, /\bcaches\b/, /\beval\s*\(/, /new Function/, /importScripts/, /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i, /downloads\./, /cookies\./, /webRequest/]) {
      assert.doesNotMatch(text, bad, `${f}: ${bad}`);
    }
    if (f !== 'options.js') assert.doesNotMatch(text, /storage\.(local|sync|session)\.set/, f);
  }
  assert.doesNotMatch(fs.readFileSync(path.join(dir, 'frozen.html'), 'utf8'), /<script(?![^>]*\bsrc=)|\son\w+=|https?:\/\//i);
});

test('manifest: separate extension, minimal permissions, strict CSP, persistent background', () => {
  const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  assert.equal(m.manifest_version, 2);
  assert.deepEqual([...m.permissions].sort(), ['<all_urls>', 'storage', 'tabs']);
  assert.equal(m.background.persistent, true, 'the in-memory Map must not be torn down by an event page');
  assert.match(m.content_security_policy, /default-src 'none'/);
  assert.match(m.content_security_policy, /script-src 'self'/);
  assert.doesNotMatch(m.content_security_policy, /unsafe|https?:|\*/);
  assert.equal(m.browser_specific_settings.gecko.id, 'tab-freezer@fireedge.invalid');
  assert.deepEqual(m.content_scripts[0].matches, ['http://*/*', 'https://*/*']);
});

test('the wallet review package does not contain the freezer', () => {
  const list = fs.readFileSync(path.join(__dirname, '..', 'labs', 'artifact-files.txt'), 'utf8');
  assert.doesNotMatch(list, /tab-freezer/);
});
