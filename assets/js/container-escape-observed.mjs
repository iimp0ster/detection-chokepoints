export function legacyExerciseDestination(current, target, procedureIds) {
  const query = current.searchParams.get("variation");
  const fromHash = /^(?:#path-|#exercise-)([a-z0-9-]+)$/.exec(current.hash)?.[1];
  const variation = [query, fromHash].find(id => procedureIds.has(id));
  if (!variation && (current.searchParams.has("objective") || current.searchParams.has("route"))) {
    return {notice: "retired"};
  }
  if (!variation && (current.searchParams.has("variation") || fromHash)) {
    return {notice: "unknown"};
  }

  const destination = new URL(target, current);
  destination.search = current.search;
  destination.searchParams.set("mode", "explore");
  if (variation) destination.searchParams.set("variation", variation);
  destination.hash = variation ? "exercise-" + variation : "interactive-chokepoint-exercise";
  return {destination};
}

if (typeof document !== "undefined") {
  const bridge = document.querySelector("[data-legacy-exercise]");
  const retiredAnchor = document.querySelector("[data-retired-catalog-link]");

  if (bridge) {
    const ids = new Set([...bridge.querySelectorAll("[data-legacy-variation]")].map(link => link.dataset.legacyVariation));
    const {destination, notice} = legacyExerciseDestination(new URL(window.location.href), bridge.dataset.target, ids);
    if (destination) window.location.replace(destination);
    else if (notice === "retired") bridge.querySelector("[data-retired-route]").hidden = false;
    else if (notice === "unknown") bridge.querySelector("[data-unknown-variation]").hidden = false;
  }

  if (retiredAnchor) {
    function showRetiredAnchor() {
      const hash = window.location.hash.slice(1);
      const retired = /^(intel-|candidate-|sigma-research-|tv-|runtime-binding-profile$|additional-procedure-candidates$)/.test(hash)
        && !document.getElementById(hash);
      retiredAnchor.hidden = !retired;
      if (retired) {
        retiredAnchor.scrollIntoView();
        retiredAnchor.focus({preventScroll: true});
      }
    }
    window.addEventListener("hashchange", showRetiredAnchor);
    showRetiredAnchor();
  }
}
