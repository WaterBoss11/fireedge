/* [NEW DRAFT] Tells the background page that the user typed into a form control, so the tab is never frozen over unsaved input.
   Sends one fixed message, no field contents, and stays silent after the first report. Runs in every frame (iframes, about:blank). */
(function () {
  "use strict";
  let reported = false;
  const NOT_TEXT = /^(hidden|button|submit|reset|image)$/i;
  function typed(event) {
    if (reported || !event.isTrusted) return;
    // composedPath()[0] is the real target even inside an open shadow root; a closed one still reports the host. Any trusted input
    // event counts (text fields, contenteditable of any spelling, designMode editors, sliders): over-reporting only skips a freeze.
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    const el = path[0] || event.target;
    if (el && String(el.tagName || "").toLowerCase() === "input" && NOT_TEXT.test(el.type || "")) return;
    reported = true;
    browser.runtime.sendMessage({ type: "dirty" }).catch(() => {});
  }
  addEventListener("input", typed, true);
  addEventListener("change", typed, true);
})();
