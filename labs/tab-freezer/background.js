/* [NEW DRAFT] Tab freezer background page. Snapshots exist only in `store` (a Map in this page's memory): never localStorage, IndexedDB,
   storage.*, or disk. Each is dropped when its tab wakes, closes, navigates away, or this page ends (browser exit). The only thing kept
   in storage.local is the idle-minutes number. There is no network code in this extension. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.FreezerBackground = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";

  function create(browser, core, options) {
    const opts = Object.assign({ checkEveryMs: 30000, now: () => Date.now(), setInterval: (f, ms) => setInterval(f, ms) }, options);
    const store = new core.SnapshotStore();
    const dirty = new Set(), media = new Set(), backgroundSince = new Map();
    let idleMs = core.DEFAULT_IDLE_MINUTES * 60000;
    const frozenUrl = (tabId) => browser.runtime.getURL("frozen.html") + "?tab=" + encodeURIComponent(tabId);

    function purge(tabId) { store.delete(tabId); dirty.delete(tabId); media.delete(tabId); backgroundSince.delete(tabId); }

    async function freeze(tab) {
      if (core.exclusionReason(tab, { dirty, media, store }) !== null) return false;
      let image;
      try { image = await browser.tabs.captureTab(tab.id, { format: "jpeg", quality: 55, scale: 0.6 }); } catch (error) { return false; }
      image = core.safeImage(image);
      if (!image) return false;
      const fresh = await browser.tabs.get(tab.id).catch(() => null);          // re-check: it may have been activated while capturing
      if (!fresh || core.exclusionReason(fresh, { dirty, media, store }) !== null) return false;
      store.set(tab.id, { image, url: fresh.url, title: String(fresh.title || fresh.url), favicon: core.safeFavicon(fresh.favIconUrl) });
      try { await browser.tabs.update(tab.id, { url: frozenUrl(tab.id) }); } catch (error) { purge(tab.id); return false; }
      return true;
    }

    async function tick() {
      const now = opts.now();
      const tabs = await browser.tabs.query({});
      const live = new Set(tabs.map((t) => t.id));
      for (const id of backgroundSince.keys()) if (!live.has(id)) purge(id);
      for (const tab of tabs) {
        if (tab.active) { backgroundSince.delete(tab.id); continue; }
        if (!backgroundSince.has(tab.id)) backgroundSince.set(tab.id, now);
        if (now - backgroundSince.get(tab.id) >= idleMs) await freeze(tab);
      }
    }

    async function wake(tabId) {
      const entry = store.get(tabId);
      purge(tabId);                                                          // the snapshot is gone before navigation starts
      if (entry) await browser.tabs.update(tabId, { url: entry.url });
      return Boolean(entry);
    }

    function onMessage(message, sender) {
      if (!message || typeof message.type !== "string") return undefined;
      const fromOurPage = sender && sender.url && sender.url.startsWith(browser.runtime.getURL(""));
      if (message.type === "dirty" && sender && sender.tab && !fromOurPage) { dirty.add(sender.tab.id); return undefined; }
      if (!fromOurPage) return undefined;
      if (message.type === "get" && typeof message.tabId === "number") {
        const entry = store.get(message.tabId);
        return Promise.resolve(entry ? { image: entry.image, url: entry.url, title: entry.title, favicon: entry.favicon } : null);
      }
      if (message.type === "wake" && typeof message.tabId === "number") return wake(message.tabId);
      if (message.type === "config") { idleMs = core.idleMinutes(message.minutes) * 60000; return Promise.resolve(true); }
      return undefined;
    }

    function onUpdated(tabId, change, tab) {
      if (change.audible === true) media.add(tabId);
      const leaving = change.url !== undefined || change.status === "loading";
      if (leaving && store.has(tabId) && !String((change.url !== undefined ? change.url : tab.url) || "").startsWith(frozenUrl(tabId))) purge(tabId);
      if (leaving && !store.has(tabId)) { dirty.delete(tabId); if (change.status === "loading") media.delete(tabId); }
    }

    function onActivated(info) { backgroundSince.delete(info.tabId); }
    function onDeactivated(tabId) { backgroundSince.set(tabId, opts.now()); }

    async function start() {
      try {
        const saved = await browser.storage.local.get("idleMinutes");
        idleMs = core.idleMinutes(saved.idleMinutes) * 60000;
      } catch (error) { /* keep the default */ }
      browser.runtime.onMessage.addListener(onMessage);
      browser.tabs.onRemoved.addListener(purge);
      browser.tabs.onUpdated.addListener(onUpdated);
      browser.tabs.onActivated.addListener((info) => { onActivated(info); if (info.previousTabId !== undefined) onDeactivated(info.previousTabId); });
      browser.windows.onRemoved.addListener(() => { tick().catch(() => {}); });
      opts.setInterval(() => { tick().catch(() => {}); }, opts.checkEveryMs);
    }
    return { store, dirty, media, backgroundSince, tick, freeze, wake, onMessage, onUpdated, onActivated, onDeactivated, purge, start,
             setIdleMinutes: (m) => { idleMs = core.idleMinutes(m) * 60000; } };
  }

  return { create };
});
if (typeof browser !== "undefined" && typeof module === "undefined") FreezerBackground.create(browser, FreezerCore).start();
