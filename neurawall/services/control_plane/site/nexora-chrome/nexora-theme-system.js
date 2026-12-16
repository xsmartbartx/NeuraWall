(function () {
  var root = document.documentElement, query;
  function apply() {
    var saved = null;
    try { saved = /(?:^|;\s*)nx-theme=(light|dark|system)(?:;|$)/.exec(document.cookie); } catch (error) {}
    var choice = saved ? saved[1] : "system";
    root.setAttribute("data-nx-theme", choice === "system" ? (query && query.matches ? "dark" : "light") : choice);
  }
  function reapply() {
    try { apply(); } catch (error) {}
  }
  try {
    query = window.matchMedia("(prefers-color-scheme: dark)");
    if (query.addEventListener) query.addEventListener("change", reapply);
    else query.addListener(reapply);
  } catch (error) {}
  try { apply(); } catch (error) { root.setAttribute("data-nx-theme", "light"); }
  window.addEventListener("pageshow", function (event) { if (event.persisted) reapply(); });
})();
