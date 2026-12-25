// Included only in the disposable CI copy. Report a fixed result on loopback.
(() => {
  const report = result => location.replace("RESULT_ORIGIN" + result);
  let stage = "identity";
  try {
    if (location.protocol !== "moz-extension:" || browser.runtime.id !== "foxedge-newtab@fireedge.invalid" ||
        document.title !== "FoxEdge" || !document.querySelector("#search") ||
        !navigator.userAgent.includes("Gecko/") || navigator.userAgent.includes("Chrome/") ||
        document.querySelector("h1").innerText.replace(/\s/g, "") !== "FoxEdge") throw Error();
    stage = "search";
    if (destination("normal search") !== "https://www.google.com/search?q=normal%20search" ||
        destination("example.onion") !== null) throw Error();
    const present = () => [...document.querySelectorAll("#links a")].some(a =>
      a.textContent.includes("Local fixture") && a.href === "https://example.invalid/");
    if (sessionStorage.getItem("ci-reloading")) {
      stage = "reload";
      if (!present() || document.querySelectorAll("#links .tile").length !== 6) throw Error();
      report("pass");
      return;
    }
    stage = "initial";
    if (document.querySelectorAll("#links .tile").length !== 5 || present()) throw Error();
    stage = "shortcut";
    document.querySelector(".tile.add").click();
    document.querySelector("#name").value = "Local fixture";
    document.querySelector("#url").value = "https://example.invalid/";
    document.querySelector("#edit").requestSubmit();
    if (!present()) throw Error();
    sessionStorage.setItem("ci-reloading", "1");
    location.reload();
  } catch {
    report(stage);
  }
})();
