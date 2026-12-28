/* [NEW DRAFT] Frozen tab page: asks the background page (memory only) for this tab's snapshot and shows it. Clicking restores the page. */
(async function () {
  "use strict";
  const tab = await browser.tabs.getCurrent();
  const entry = await browser.runtime.sendMessage({ type: "get", tabId: tab.id });
  if (!entry) {
    // After a browser restart or an extension reload the snapshot is gone but the original page is still the previous history entry.
    document.getElementById("gone").hidden = false;
    document.getElementById("back").addEventListener("click", () => history.back());
    return;
  }
  // The tab title and icon stay generic: the page's own title and icon would be written into the session store for a "RAM only" tab.
  document.getElementById("shot").src = entry.image;
  document.getElementById("title").textContent = FreezerCore.displayTitle(entry.title);
  document.getElementById("url").textContent = FreezerCore.displayUrl(entry.url);
  if (entry.favicon) {
    const icon = document.getElementById("icon");
    icon.src = entry.favicon;
    icon.hidden = false;
  }
  document.getElementById("stage").hidden = false;
  let waking = false;
  async function wake() {
    if (waking) return;
    waking = true;
    const woke = await browser.runtime.sendMessage({ type: "wake", tabId: tab.id });
    if (!woke) { waking = false; history.back(); }
  }
  document.getElementById("overlay").addEventListener("click", wake);
  document.getElementById("overlay").addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") wake(); });
})();
