(() => {
  'use strict';
  if (chrome.extension?.inIncognitoContext) return;
  let current = null,
    previous = '',
    initial = true,
    pendingNavigation = false;
  const reload =
    document.wasDiscarded || performance.getEntriesByType('navigation')[0]?.type === 'reload';
  const player = () => document.getElementById('movie_player');
  const mainVideo = () => player()?.querySelector('video.html5-main-video');
  const ad = (p) => p.classList.contains('ad-showing') || p.classList.contains('ad-interrupting');
  function watchId(url) {
    const id = url.searchParams.get('v');
    return url.pathname === '/watch' && id && checkpoints.valid(id) ? id : '';
  }
  function matches(p, v, s) {
    if (!p || ad(p)) return false;
    const displayed = p.closest('ytd-watch-flexy, ytd-watch-grid')?.getAttribute('video-id');
    return (
      (!displayed || displayed === s.id) &&
      v.readyState >= 2 &&
      Number.isFinite(v.duration) &&
      v.duration > 0 &&
      !p.classList.contains('ytp-live')
    );
  }
  function syncPage() {
    const url = new URL(location.href);
    const id = watchId(url);
    if (id === previous && !initial) return;
    const recovered = initial && reload;
    previous = id;
    initial = false;
    current = null;
    if (!id) return;
    const timed =
      ['t', 'start', 'time_continue'].some((k) => url.searchParams.has(k)) ||
      /(?:^#|&)t=/.test(url.hash);
    const s = (current = {
      id,
      ready: false,
      restored: false,
      lastTime: -1,
      lastWrite: 0,
      explicit: timed && !recovered,
      target: 0,
      interacted: false,
      wrote: false,
    });
    checkpoints
      .get(id)
      .then((item) => {
        if (current !== s) return;
        s.target = item?.seconds || 0;
        // Older saves have no pause flag. Treat those as unfinished playback.
        if (item && !s.explicit && !s.interacted && !s.manualPlayback) {
          s.pendingPlayback = item.paused === true ? 'pause' : 'play';
        }
        s.ready = true;
        update('ready');
      })
      .catch(() => {});
  }
  function restorePlayback(s, video) {
    if (!s.pendingPlayback || s.manualPlayback || s.interacted || s.finished) return;
    if (s.pendingPlayback === 'pause') {
      // YouTube can call play again as it finishes buffering the initial seek.
      // Keep the saved pause through startup. Explicit user input cancels it.
      s.pauseUntil ??= performance.now() + 8000;
      if (performance.now() >= s.pauseUntil) s.pendingPlayback = null;
      else if (!video.paused) video.pause();
      return;
    }
    if (document.hidden) {
      if (!video.paused) video.pause();
      return;
    }
    // A browser autoplay rejection must not cause repeated attempts or unmuting.
    s.pendingPlayback = null;
    if (video.paused) video.play().catch(() => {});
  }
  function update(kind, source) {
    if (pendingNavigation || !chrome.runtime?.id) return;
    const v = mainVideo();
    if (!v || (source && v !== source)) return;
    if (!current || current.id !== watchId(new URL(location.href))) {
      syncPage();
      if (!current?.ready) return;
    }
    const s = current,
      p = player();
    if (!s?.ready || !matches(p, v, s) || v.seeking) return;
    const t = v.currentTime;
    if (!Number.isFinite(t) || t < 0) return;
    if (kind === 'ended' || v.ended) {
      s.pendingPlayback = null;
      if (!s.finished) checkpoints.forget(s.id).catch(() => {});
      s.finished = true;
      s.restored = true;
      s.target = 0;
      return;
    }
    // A new media source can briefly replace the restored position with zero.
    // Retry once during startup only, never after a deliberate scrub.
    if (
      s.restored &&
      s.seekStart !== undefined &&
      !s.retried &&
      !s.interacted &&
      t < 2 &&
      s.target >= 5 &&
      performance.now() - s.seekStart < 8000 &&
      (kind === 'playing' || kind === 'loadeddata')
    ) {
      s.retried = true;
      s.restored = false;
    }
    if (!s.restored) {
      if (kind === 'pause' || kind === 'pagehide' || kind === 'hidden') return;
      if (s.target >= v.duration - 1) s.pendingPlayback = null;
      if (
        !s.explicit &&
        !s.interacted &&
        s.target >= 1 &&
        s.target < v.duration - 1 &&
        Math.abs(t - s.target) > 1
      ) {
        if (v.seekable.length && v.seekable.end(v.seekable.length - 1) < s.target) return;
        try {
          s.restored = true;
          s.seekTarget = s.target;
          s.seekStart = performance.now();
          v.currentTime = s.target;
          if (!v.seeking) restorePlayback(s, v);
          return;
        } catch {
          s.restored = false;
          return;
        }
      }
      s.restored = true;
    }
    if (s.seekTarget) {
      if (Math.abs(t - s.seekTarget) > 2 && !s.interacted && performance.now() - s.seekStart < 4000)
        return;
      s.seekTarget = 0;
    }
    if (kind !== 'pause' && kind !== 'pagehide' && kind !== 'hidden') restorePlayback(s, v);
    if (s.pendingPlayback && v.paused) return;
    if (s.finished && t > v.duration - 1) return;
    if (s.interacted && kind === 'seeked' && t < 1) {
      s.target = 0;
      s.lastTime = -1;
      s.wrote = false;
      checkpoints.forget(s.id).catch(() => {});
      return;
    }
    if (!v.paused && kind === 'playing') s.played = true;
    if (t < 1 || t >= v.duration || kind === 'ready' || kind === 'loadeddata') return;
    if (kind === 'timeupdate' && (v.paused || (s.wrote && performance.now() - s.lastWrite < 2000)))
      return;
    if (v.paused && (!s.played || kind === 'hidden' || kind === 'pagehide') && kind !== 'seeked')
      return;
    if (!v.paused) s.played = true;
    const seconds = Math.floor(t);
    if (s.lastTime === seconds && s.lastPaused === v.paused && s.wrote) return;
    s.finished = false;
    s.lastTime = seconds;
    s.lastPaused = v.paused;
    s.lastWrite = performance.now();
    s.wrote = true;
    const initialSave = !s.cleaned;
    s.cleaned = true;
    checkpoints
      .save(s.id, seconds, v.paused)
      .then(() => {
        if (initialSave) return checkpoints.recent();
      })
      .catch(() => {
        s.wrote = false;
      });
  }
  // Capture media events because they do not bubble. No polling or background worker.
  for (const kind of [
    'play',
    'playing',
    'timeupdate',
    'loadeddata',
    'seeked',
    'pause',
    'ended',
    'canplay',
  ]) {
    document.addEventListener(
      kind,
      (e) => {
        if (e.target?.tagName === 'VIDEO') update(kind, e.target);
      },
      true,
    );
  }
  document.addEventListener(
    'yt-navigate-start',
    () => {
      if (current && watchId(new URL(location.href)) === current.id) update('pagehide');
      pendingNavigation = true;
    },
    true,
  );
  function settle() {
    pendingNavigation = false;
    syncPage();
    update('ready');
  }
  for (const name of ['yt-navigate-finish', 'yt-page-data-updated', 'yt-navigate-error']) {
    document.addEventListener(name, settle, true);
  }
  document.addEventListener(
    'pointerdown',
    (e) => {
      if (current && e.target?.closest?.('.ytp-progress-bar')) {
        current.interacted = true;
        current.pendingPlayback = null;
      }
      if (
        current &&
        e.target?.closest?.('video,.ytp-play-button,.ytp-large-play-button,.html5-video-container')
      ) {
        current.manualPlayback = true;
        current.pendingPlayback = null;
      }
    },
    true,
  );
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.target?.closest?.('input,textarea,[contenteditable]')) return;
      if (current && [' ', 'k', 'K', 'MediaPlayPause'].includes(e.key)) {
        current.manualPlayback = true;
        current.pendingPlayback = null;
      }
      if (current && /^(ArrowRight|ArrowLeft|Home|End|j|l|[0-9])$/.test(e.key)) {
        current.interacted = true;
        current.pendingPlayback = null;
      }
    },
    true,
  );
  document.addEventListener('visibilitychange', () => {
    update(document.hidden ? 'hidden' : 'visible');
  });
  window.addEventListener('pagehide', () => update('pagehide'));
  window.addEventListener('pageshow', settle);
  syncPage();
})();
