/* [NEW DRAFT] Pure logic for the tab freezer: which tabs may be frozen, and the in-memory snapshot store. No browser APIs, no network. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.FreezerCore = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";
  const DEFAULT_IDLE_MINUTES = 3, MIN_IDLE_MINUTES = 1, MAX_IDLE_MINUTES = 240;

  function idleMinutes(value) {
    const n = Number(value);
    if (!Number.isFinite(n)) return DEFAULT_IDLE_MINUTES;
    return Math.min(MAX_IDLE_MINUTES, Math.max(MIN_IDLE_MINUTES, Math.round(n)));
  }

  /** Why this tab must NOT be frozen, or null. ctx: { dirty: Set<tabId>, media: Set<tabId>, store: SnapshotStore }. */
  function exclusionReason(tab, ctx) {
    if (!tab || typeof tab.id !== "number" || tab.id < 0) return "not a real tab";
    if (tab.active) return "active tab";
    if (tab.pinned) return "pinned";
    if (tab.audible || ctx.media.has(tab.id)) return "audio or media";
    if (tab.discarded) return "already discarded";
    if (tab.incognito) return "private window";
    if (ctx.dirty.has(tab.id)) return "unsaved form input";
    if (ctx.store.has(tab.id)) return "already frozen";
    let url;
    try { url = new URL(tab.url); } catch (error) { return "unparsable url"; }
    if (url.protocol !== "http:" && url.protocol !== "https:") return "scheme " + url.protocol;   // about:, moz-extension:, file:, ...
    return null;
  }

  /** Snapshots live ONLY in this Map. Nothing here touches storage, and every exit path calls delete(). */
  class SnapshotStore {
    constructor() { this.map = new Map(); }
    set(tabId, entry) { this.map.set(tabId, entry); }
    get(tabId) { return this.map.get(tabId); }
    has(tabId) { return this.map.has(tabId); }
    delete(tabId) { return this.map.delete(tabId); }
    clear() { this.map.clear(); }
    get size() { return this.map.size; }
    ids() { return [...this.map.keys()]; }
  }

  /** Only a data: URL favicon is shown: any other favicon URL would be a network request from the frozen page. */
  function safeFavicon(url) {
    return typeof url === "string" && /^data:image\/(png|x-icon|vnd\.microsoft\.icon|jpeg|gif|webp|svg\+xml)[;,]/i.test(url) ? url : "";
  }

  /** Only a real captured image may be shown. */
  function safeImage(dataUrl) {
    return typeof dataUrl === "string" && /^data:image\/(jpeg|webp|png);base64,[A-Za-z0-9+/=]+$/.test(dataUrl) ? dataUrl : "";
  }

  return { DEFAULT_IDLE_MINUTES, idleMinutes, exclusionReason, SnapshotStore, safeFavicon, safeImage };
});
