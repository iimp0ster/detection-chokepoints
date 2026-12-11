export function overlapCounts(subjects, documented) {
  return {selected: subjects.size, documented: [...documented].filter(id => subjects.has(id)).length};
}

export function wantedRelationships(model, route) {
  return route ? route.steps : model.context;
}

function mountOverlap(overlap) {
  const find = selector => overlap.querySelector(selector);
  const actors = find("[data-campaign-actors]");
  const checks = [...actors.querySelectorAll("input")];
  const matrix = [...overlap.querySelectorAll("[data-overlap-row]")];
  const cards = [...overlap.querySelectorAll("[data-ttp-card]")];
  function tally() {
    const subjects = new Set(checks.filter(box => box.checked).map(box => box.value));
    for (const row of matrix) {
      const cells = [...row.querySelectorAll("[data-overlap-subject]")];
      const counts = overlapCounts(subjects, new Set(cells.filter(cell => cell.dataset.documented === "true")
        .map(cell => cell.dataset.overlapSubject)));
      row.querySelector("[data-overlap-count]").textContent = counts.selected
        ? counts.documented + " of " + counts.selected : "No subjects selected";
      for (const cell of cells) cell.hidden = !subjects.has(cell.dataset.overlapSubject);
    }
    for (const header of overlap.querySelectorAll("thead [data-overlap-subject]"))
      header.hidden = !subjects.has(header.dataset.overlapSubject);
    for (const card of cards) {
      const memberships = [...card.querySelectorAll("[data-ttp-subject]")];
      const documented = memberships.filter(item => item.dataset.documented === "true");
      const counts = overlapCounts(subjects, new Set(documented.map(item => item.dataset.ttpSubject)));
      for (const item of memberships) item.hidden = !subjects.has(item.dataset.ttpSubject);
      card.querySelector("[data-ttp-count]").textContent = counts.documented + " of " + counts.selected;
    }
    find("[data-campaign-count]").textContent = subjects.size + " of " + checks.length + " subjects selected.";
  }

  actors.addEventListener("change", tally);
  find("#ttp-clear").addEventListener("click", () => {
    for (const box of checks) box.checked = true;
    tally();
  });
  actors.hidden = false;
  tally();
}

if (typeof document !== "undefined") {
  for (const overlap of document.querySelectorAll("[data-campaign-archive] [data-campaign-overlap]"))
    mountOverlap(overlap);
}
