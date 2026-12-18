const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const file = (name) => fs.readFileSync(path.join(__dirname, '..', 'resume', name), 'utf8');
const script = new vm.Script(file('storage.js') + '\n' + file('resume.js'));
const A = 'Abc_def-123',
  B = 'Bbc_def-123';
const url = (id) => 'https://www.youtube.com/watch?v=' + id;
const key = (id) => 'yt:' + id;
function seeded(seconds = 128) {
  return { [key(A)]: { seconds, saved: Date.now() } };
}
const flush = () => new Promise((resolve) => setImmediate(resolve));
async function openPage(data = {}, id = A, opts = {}) {
  const events = {};
  const listen = (key, fn) => {
    events[key] = fn;
  };
  const classes = new Set(opts.classes);
  const video = {
    currentTime: 0,
    duration: 600,
    seeking: false,
    paused: false,
    ended: false,
    readyState: 4,
    seekable: { length: 1, end: () => 600 },
    tagName: 'VIDEO',
    plays: 0,
    async play() {
      this.plays++;
      if (opts.blocked) throw new Error('Autoplay blocked');
      this.paused = false;
    },
    pause() {
      this.paused = true;
    },
    ...opts.media,
  };
  const player = {
    querySelector: () => video,
    classList: { contains: (c) => classes.has(c) },
    closest: () => ({ getAttribute: () => player.id }),
    id,
  };
  const local = {
    async get(k) {
      return k === null ? { ...data } : { [k]: data[k] };
    },
    async remove(keys) {
      for (const k of [keys].flat()) delete data[k];
    },
    async set(items) {
      Object.assign(data, items);
    },
  };
  const location = { href: opts.href || url(id) };
  let now = 5000;
  const document = {
    addEventListener: listen,
    getElementById: () => player,
    wasDiscarded: !!opts.discarded,
    hidden: opts.hidden ?? false,
  };
  const context = {
    location,
    document,
    URL,
    window: { addEventListener: listen },
    chrome: {
      storage: { local },
      runtime: { id: 'test' },
      extension: { inIncognitoContext: !!opts.private },
    },
    performance: { now: () => now, getEntriesByType: () => [{ type: opts.nav || 'navigate' }] },
  };
  script.runInNewContext(context);
  const fire = (name = 'timeupdate', t = video.currentTime, ms = 2100, target = video) => {
    now += ms;
    video.currentTime = t;
    events[name]?.({ target });
  };
  await flush();
  return { video, classes, fire, data, location, player, events, document };
}
test('a hard stop with no pagehide restores the last committed second', async () => {
  const data = {};
  let page = await openPage(data);
  page.fire('timeupdate', 31.7);
  page.fire('timeupdate', 32, 300);
  assert.equal(data[key(A)].seconds, 31);
  page.fire('timeupdate', 34.7);
  await flush();
  page = null;
  const after = await openPage(data);
  assert.equal(after.video.currentTime, 34);
  after.fire('seeked', 34, 40);
  after.fire('timeupdate', 39);
  assert.equal(data[key(A)].seconds, 39);
  assert.deepEqual(Object.keys(data[key(A)]).sort(), ['paused', 'saved', 'seconds']);
});
for (const options of [
  { nav: 'navigate' },
  { nav: 'reload' },
  { discarded: true },
  { nav: 'back_forward' },
]) {
  test('playing video resumes on ' + (options.nav || 'discard restore'), async () => {
    const p = await openPage();
    p.fire('playing', 96);
    const next = await openPage(p.data, A, { ...options, hidden: false, media: { paused: true } });
    assert.equal(next.video.currentTime, 96);
    assert.equal(next.video.plays, 1);
    next.video.paused = true;
    next.fire('pause', 97);
    next.fire('canplay', 97);
    assert.equal(next.video.plays, 1);
  });
}
test('old checkpoints work and hidden tabs wait until visible', async () => {
  const p = await openPage(seeded(), A, { hidden: true, media: { paused: true } });
  p.fire('seeked', 128);
  assert.equal(p.video.plays, 0);
  assert.equal(p.data[key(A)].paused, undefined);
  p.document.hidden = false;
  p.fire('visibilitychange');
  assert.equal(p.video.plays, 1);
});
test('a pause in the same second survives even if YouTube starts playback', async () => {
  const p = await openPage();
  p.fire('playing', 45.3);
  p.video.paused = true;
  p.fire('pause', 45.5, 200);
  assert.equal(p.data[key(A)].paused, true);
  const next = await openPage(p.data, A, { hidden: false, media: { paused: true } });
  assert.equal(next.video.currentTime, 45);
  next.video.paused = false;
  next.fire('playing', 45);
  assert.equal(next.video.paused, true);
  assert.equal(next.video.plays, 0);
});
test('YouTube starting twice after a seek respects pause until the user plays', async () => {
  const data = seeded(271);
  data[key(A)].paused = true;
  const p = await openPage(data, A, { nav: 'reload' });
  assert.equal(p.video.paused, true);
  p.video.paused = false;
  p.fire('play', 271, 500);
  assert.equal(p.video.paused, true);
  p.video.paused = false;
  p.fire('playing', 271, 650);
  assert.equal(p.video.paused, true);
  assert.equal(p.data[key(A)].paused, true);
  p.events.keydown({ key: 'k' });
  p.video.paused = false;
  p.fire('playing', 271, 100);
  assert.equal(p.video.paused, false);
  assert.equal(p.data[key(A)].paused, false);
});
test('autoplay denial leaves the position intact and is never retried', async () => {
  const p = await openPage(seeded(), A, { hidden: false, blocked: true, media: { paused: true } });
  p.fire('seeked', 128);
  p.fire('canplay', 128);
  p.fire('visibilitychange');
  assert.equal(p.video.plays, 1);
  assert.equal(p.video.currentTime, 128);
  assert.equal(p.video.paused, true);
});
test('no autoplay for timestamp links, new videos, ads or manual input', async () => {
  for (const opts of [
    { href: url(A) + '&t=5s' },
    { classes: ['ad-showing'] },
    { media: { readyState: 0 } },
    { fresh: true },
  ]) {
    const p = await openPage(opts.fresh ? {} : seeded(), A, {
      ...opts,
      hidden: false,
      media: { paused: true, ...opts.media },
    });
    p.events.keydown({ key: 'k' });
    p.video.readyState = 4;
    p.fire('canplay');
    assert.equal(p.video.plays, 0);
  }
});
for (const kind of ['pause', 'seeked', 'pagehide', 'visibilitychange']) {
  test(kind + ' writes between regular saves and survives reload', async () => {
    const page = await openPage({}, A, { hidden: kind === 'visibilitychange' });
    page.fire('playing', 12);
    page.video.paused = kind === 'pause' || kind === 'seeked';
    page.fire(kind, 47.8, 100);
    assert.equal((await openPage(page.data, A, { nav: 'reload' })).video.currentTime, 47);
  });
}
test('explicit timestamps win on new links, reloads recover later progress', async () => {
  for (const suffix of ['&t=14s', '&start=14', '#t=14', '&time_continue=14']) {
    const href = url(A) + suffix;
    const page = await openPage(seeded(), A, { href, media: { currentTime: 14 } });
    assert.equal(page.video.currentTime, 14);
    page.fire('timeupdate', 53);
    assert.equal((await openPage(page.data, A, { href, nav: 'reload' })).video.currentTime, 53);
    assert.equal((await openPage(page.data, A, { href, discarded: true })).video.currentTime, 53);
  }
});
test('navigation cannot assign the old video position to the next video', async () => {
  const p = await openPage(seeded());
  p.fire('seeked', 128);
  p.fire('yt-navigate-start', 150);
  p.location.href = url(B);
  p.fire('yt-navigate-finish');
  await flush();
  p.fire('timeupdate', 151);
  assert.equal(p.data[key(B)], undefined);
  p.player.id = B;
  p.fire('playing', 8);
  assert.equal(p.data[key(B)].seconds, 8);
  p.fire('yt-navigate-start', 9);
  p.location.href = url(A);
  p.player.id = A;
  p.fire('yt-navigate-finish', 0);
  await flush();
  assert.equal(p.video.currentTime, 150);
});
test('ads do not overwrite the checkpoint or get auto-seeked', async () => {
  const p = await openPage(seeded(), A, { classes: ['ad-showing'] });
  p.fire('timeupdate', 6);
  p.fire('ended', 20);
  assert.equal(p.data[key(A)].seconds, 128);
  assert.equal(p.video.currentTime, 20);
  p.classes.clear();
  p.fire('playing', 0);
  assert.equal(p.video.currentTime, 128);
});
test('private mode, live, previews and Shorts are ignored', async () => {
  for (const opts of [
    { classes: ['ytp-live'] },
    { private: true },
    { media: { duration: Infinity } },
    { href: 'https://www.youtube.com/shorts/' + A },
    { href: 'https://www.youtube.com/' },
    { href: 'https://www.youtube.com/watch?v=bad' },
  ]) {
    const p = await openPage({}, A, opts);
    p.fire('timeupdate', 25);
    assert.deepEqual(p.data, {});
  }
  const p = await openPage();
  p.fire('timeupdate', 100, 2000, { tagName: 'VIDEO' });
  assert.deepEqual(p.data, {});
});
test('a deliberate rewind stays put and finished videos clear', async () => {
  const p = await openPage(seeded());
  p.fire('seeked', 128);
  p.fire('seeked', 15);
  p.fire('canplay', 15);
  assert.equal(p.video.currentTime, 15);
  assert.equal(p.data[key(A)].seconds, 15);
  p.fire('ended', 600);
  assert.deepEqual(p.data, {});
});
test('waiting for metadata does not clobber saved progress', async () => {
  const p = await openPage(seeded(), A, { media: { readyState: 0, duration: NaN } });
  p.fire('timeupdate', 0);
  p.video.readyState = 3;
  p.video.duration = 600;
  p.fire('loadeddata');
  assert.equal(p.video.currentTime, 128);
});
test('expiry and 100-video retention', async () => {
  const data = seeded();
  data[key(A)].saved -= 31 * 86400000;
  for (let i = 0; i < 110; i++)
    data[key(String(i).padStart(11, '0'))] = { seconds: 5, saved: Date.now() - i };
  const p = await openPage(data);
  assert.equal(p.video.currentTime, 0);
  p.fire('timeupdate', 11);
  await flush();
  assert.equal(Object.keys(data).length, 100);
  assert.equal(data[key(A)].seconds, 11);
});
test('a player reset during startup retries once, but respects a manual restart', async () => {
  const p = await openPage(seeded());
  p.fire('seeked', 128, 100);
  p.fire('playing', 0, 300);
  assert.equal(p.video.currentTime, 128);
  p.events.keydown({ key: 'Home' });
  p.fire('seeked', 0, 100);
  assert.equal(p.data[key(A)], undefined);
  p.fire('playing', 0, 100);
  assert.equal(p.video.currentTime, 0);
});
test('older paused tab does not overwrite progress when it closes', async () => {
  const p = await openPage();
  p.fire('playing', 40);
  p.video.paused = true;
  p.fire('pause', 43);
  const next = await openPage(p.data);
  next.fire('seeked', 43);
  assert.equal(next.video.paused, true);
  next.events.keydown({ key: 'k' });
  await next.video.play();
  next.fire('playing', 43);
  next.fire('timeupdate', 90);
  p.fire('pagehide', 43);
  assert.equal(p.data[key(A)].seconds, 90);
});
test('clear and resume-last popup work without a network request', async () => {
  const data = seeded(3661),
    items = {};
  const el = (k) =>
    (items[k] ??= {
      dataset: {},
      addEventListener: (event, fn) => {
        el(k)[event] = fn;
      },
      querySelector: el,
    });
  let onChange;
  const context = {
    document: { getElementById: el, querySelector: el, addEventListener: el('panel').addEventListener },
    chrome: {
      storage: {
        onChanged: { addListener: (fn) => { onChange = fn; } },
        local: {
          get: async () => data,
          clear: async () => {
            delete data[key(A)];
          },
        },
      },
    },
  };
  vm.runInNewContext(file('storage.js') + '\n' + file('popup.js'), context);
  await flush();
  assert.equal(el('resume').href, url(A) + '&t=3661s');
  assert.equal(el('time').textContent, '1:01:01');
  context.document.hidden = true;
  data[key(A)].seconds = 293;
  onChange({ [key(A)]: {} }, 'local');
  await flush();
  assert.equal(el('time').textContent, '1:01:01');
  context.document.hidden = false;
  el('panel').visibilitychange();
  await flush();
  assert.equal(el('resume').href, url(A) + '&t=293s');
  data[key(A)].seconds = 297;
  onChange({ [key(A)]: {} }, 'local');
  await flush();
  assert.equal(el('time').textContent, '04:57');
  await el('button').click();
  assert.ok(data[key(A)]);
  await el('button').click();
  assert.equal(el('resume').hidden, true);
});
