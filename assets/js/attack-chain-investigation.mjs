const investigation = document.querySelector("[data-chain-investigation]");
const graph = document.getElementById("terrain-traversal");
const controls = graph?.querySelector("[data-terrain-controls]");
const chooser = graph?.querySelector("[data-terrain-route]");

if (investigation && chooser && controls) {
  investigation.addEventListener("click", (event) => {
    const link = event.target.closest("[data-investigation-graph-route]");
    if (!link || controls.hidden || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const route = link.dataset.investigationGraphRoute;
    if (![...chooser.options].some((option) => option.value === route)) return;
    event.preventDefault();
    chooser.value = route;
    chooser.dispatchEvent(new Event("change", { bubbles: true }));
    location.hash = graph.id;
    graph.scrollIntoView();
    chooser.focus({ preventScroll: true });
  });
}
