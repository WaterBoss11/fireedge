/* [NEW DRAFT] Tells the background page that the user typed into a form control, so the tab is never frozen over unsaved input.
   Sends one fixed message, no field contents, and stays silent after the first report. */
(function () {
  "use strict";
  let reported = false;
  function typed(event) {
    if (reported || !event.isTrusted) return;
    const el = event.target;
    if (!el || !(el.matches && el.matches("input, textarea, select, [contenteditable=''], [contenteditable='true']"))) return;
    if (el.matches("input[type=hidden], input[type=button], input[type=submit], input[type=reset]")) return;
    reported = true;
    browser.runtime.sendMessage({ type: "dirty" }).catch(() => {});
  }
  addEventListener("input", typed, true);
  addEventListener("change", typed, true);
})();
