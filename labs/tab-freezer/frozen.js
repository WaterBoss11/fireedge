/* [NEW DRAFT] Frozen tab page: asks the background page (memory only) for this tab's snapshot and shows it. Clicking restores the page. */
(async function () {
  "use strict";
  const tab = await browser.tabs.getCurrent();
  const entry = await browser.runtime.sendMessage({ type: "get", tabId: tab.id });
  if (!entry) { document.getElementById("gone").hidden = false; return; }
  document.title = entry.title;
  document.getElementById("shot").src = entry.image;
  document.getElementById("title").textContent = entry.title;
  document.getElementById("url").textContent = entry.url;
  if (entry.favicon) {
    const icon = document.getElementById("icon");
    icon.src = entry.favicon;
    icon.hidden = false;
    const link = document.createElement("link");
    link.rel = "icon";
    link.href = entry.favicon;
    document.head.appendChild(link);
  }
  document.getElementById("stage").hidden = false;
  let waking = false;
  async function wake() {
    if (waking) return;
    waking = true;
    await browser.runtime.sendMessage({ type: "wake", tabId: tab.id });
  }
  document.getElementById("overlay").addEventListener("click", wake);
  document.getElementById("overlay").addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") wake(); });
})();
