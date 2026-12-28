(async function () {
  "use strict";
  const box = document.getElementById("minutes");
  const saved = await browser.storage.local.get("idleMinutes");
  box.value = FreezerCore.idleMinutes(saved.idleMinutes);
  box.addEventListener("change", async () => {
    const minutes = FreezerCore.idleMinutes(box.value);
    box.value = minutes;
    await browser.storage.local.set({ idleMinutes: minutes });
    await browser.runtime.sendMessage({ type: "config", minutes });
  });
})();
