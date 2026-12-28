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
    return typeof url === "string" && /^data:image\/(png|x-icon|vnd\.microsoft\.icon|jpeg|gif|webp)[;,]/i.test(url) ? url : "";
  }

  /** Text shown on the frozen card. A page controls its title, so it is capped and stripped of control and bidi characters
   *  (otherwise a 10 000 character title pushes the real URL off the screen of a page whose address bar shows only our origin). */
  function displayTitle(title) {
    const text = String(title == null ? "" : title).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, " ").replace(/\s+/g, " ").trim();
    return (text.length > 200 ? text.slice(0, 200) + "\u2026" : text) || "Untitled";
  }

  /** The URL as text for the card: embedded credentials (http://user:pw@host/) are removed, length is capped. Display only; the real URL is untouched. */
  function displayUrl(url) {
    let text = String(url == null ? "" : url);
    try { const u = new URL(text); u.username = ""; u.password = ""; text = u.href; } catch (error) { /* not parseable: show it as is, capped */ }
    text = text.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "");
    return text.length > 300 ? text.slice(0, 300) + "\u2026" : text;
  }

  /** Only a real captured image may be shown. */
  function safeImage(dataUrl) {
    return typeof dataUrl === "string" && /^data:image\/(jpeg|webp|png);base64,[A-Za-z0-9+/=]+$/.test(dataUrl) ? dataUrl : "";
  }

  return { DEFAULT_IDLE_MINUTES, idleMinutes, exclusionReason, SnapshotStore, safeFavicon, safeImage, displayTitle, displayUrl };
});
