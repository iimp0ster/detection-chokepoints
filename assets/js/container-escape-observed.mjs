const explorer = document.querySelector("[data-observed-explorer]");
const params = new URLSearchParams(window.location.search);

const notice = document.querySelector("[data-retired-catalog-link]");
if (notice) {
  function showRetiredAnchor() {
    const hash = window.location.hash.slice(1);
    const retired = /^(intel-|candidate-|sigma-research-|tv-|runtime-binding-profile$|additional-procedure-candidates$)/.test(hash)
      && !document.getElementById(hash);
    notice.hidden = !retired;
    if (retired) {
      notice.scrollIntoView();
      notice.focus({preventScroll:true});
    }
  }
  window.addEventListener("hashchange", showRetiredAnchor);
  showRetiredAnchor();
}

if (explorer && !params.has("variation") && (params.has("objective") || params.has("route"))) {
  explorer.querySelector("[data-observed-workspace]").hidden = true;
  explorer.querySelector("[data-retired-route]").hidden = false;
} else if (explorer) {
  const variation = explorer.querySelector("#observed-variation");
  const sources = [...explorer.querySelectorAll("[data-telemetry]")];
  const paths = [...explorer.querySelectorAll("[data-observed-path]")];
  const requested = params.get("variation");
  if (paths.some(path => path.dataset.observedPath === requested)) variation.value = requested;

  function render() {
    const missing = new Map(sources.filter(source => !source.checked)
      .map(source => [source.dataset.telemetry, source.dataset.label]));
    for (const path of paths) {
      path.hidden = path.dataset.observedPath !== variation.value;
      if (path.hidden) continue;
      for (const step of path.querySelectorAll("[data-evidence]")) {
        const gaps = step.dataset.evidence.split(" ").filter(id => missing.has(id)).map(id => missing.get(id));
        const status = step.querySelector("[data-observation-status]");
        status.textContent = gaps.length ? `Missing telemetry · ${gaps.join(", ")}`
          : "Selected telemetry includes the sources for this check.";
        status.hidden = false;
      }
    }
  }

  variation.addEventListener("change", () => {
    const url = new URL(window.location.href);
    url.searchParams.set("variation", variation.value);
    window.history.replaceState(null, "", url);
    render();
  });
  sources.forEach(source => source.addEventListener("change", render));
  explorer.querySelector("[data-observed-controls]").hidden = false;
  render();
}
