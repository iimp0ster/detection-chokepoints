import {element} from "./behavior-graph.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {inspectorSection, replaceLensInspector} from "./lens-inspector.mjs";
import {describeLens, placementFor} from "./lens-evidence.mjs";
import {arrangeTerrainGraph} from "./terrain-graph-layout.mjs";

const indexed = rows => new Map(rows.map(row => [row.id, row]));
const option = (value, label) => Object.assign(element("option", "", label), {value});

export function overlapCounts(subjects, documented) {
  return {selected: subjects.size, documented: [...documented].filter(id => subjects.has(id)).length};
}

export function wantedRelationships(model, route) {
  return route ? route.steps : model.context;
}

function mount(root) {
  const model = JSON.parse(root.dataset.campaignModel);
  const find = selector => root.querySelector(selector);
  const nodes = model.nodes.map(node => ({...node, key: "node:" + node.id}));
  const byNode = indexed(nodes);
  const operations = indexed(model.operations);
  const objectives = indexed(model.objectives);
  const available = new Set();
  const routes = indexed(model.routes);
  const edges = indexed(model.relationships.map(edge => ({
    ...edge, key: "edge:" + edge.id,
    evidence: {
      direct: Object.fromEntries(edge.direct.map(id => [id, {note: model.telemetry[id]}])),
      context: Object.fromEntries(edge.support.map(id => [id, {note: model.telemetry[id]}]))
    },
    placement: placementFor(edge.state, Boolean(edge.catalog), Boolean(edge.catalog?.artifact))
  })));
  const selectedView = find("[data-campaign-view]");
  const objective = find("[data-campaign-objective]");
  const route = find("[data-campaign-route]");
  const scope = find("[data-campaign-scope]");
  const panel = find("[data-campaign-graph]");
  const coverage = find("[data-campaign-coverage]");
  const overlap = find("[data-campaign-overlap]");
  const heading = find("[data-campaign-heading]");
  const inspector = find("[data-campaign-inspector]");
  let selection;

  function describe(key) {
    return describeLens(edges.get(key.slice(5)), available);
  }

  function renderInspector() {
    const edge = edges.get(selection.slice(5));
    if (!edge) {
      heading.textContent = byNode.get(selection.slice(5)).name;
      replaceLensInspector(inspector, selection, element("p", "", "Choose a relationship to inspect the evidence."));
      return;
    }
    heading.textContent = edge.label;
    const op = operations.get(edge.operation);
    const ref = find("#campaign-relationship-" + edge.id);
    const visibility = describe(selection);
    const active = routes.get(route.value);
    const selectedScope = active
      ? (active.steps.at(-1) === edge.id ? "Required outcome of the selected route" : "Required interaction on the selected route")
      : (edge.state === "reported" ? "Reported procedure example" : "Optional investigation context");
    const place = inspectorSection("Catalog and detector applicability", ref.querySelector("[data-campaign-placement]").cloneNode(true));
    const sections = [
      inspectorSection("Source → bridge → sink",
        element("p", "", byNode.get(edge.from).name + " → " + edge.label + " → " + byNode.get(edge.to).name),
        element("p", "", selectedScope),
        element("p", "", op.platform + ". " + op.boundary + ".")),
      inspectorSection("Potential visibility and conclusion limits",
        element("p", "", visibility.label + ". " + edge.limit),
        element("p", "", edge.direct.length ? "Direct observations: " + edge.direct.map(id => model.telemetry[id]).join(", ") + "." : "No direct telemetry mapped."),
        element("p", "", edge.support.length ? "Supporting evidence: " + edge.support.map(id => model.telemetry[id]).join(", ") + "." : "No supporting telemetry mapped.")),
      place
    ];
    const report = ref.querySelector("[data-campaign-report]");
    if (report) sections.push(inspectorSection("Source-backed evidence", report.cloneNode(true)));
    replaceLensInspector(inspector, selection, ...sections);
    find("[data-campaign-status]").textContent = edge.label + ". " + selectedScope + ". " + visibility.label + ".";
  }

  const graph = createLensGraph(root, {
    onSelect(key) {
      selection = key;
      graph.update(selection, describe);
      renderInspector();
    },
    onDraw() { graph.update(selection, describe); },
    arrange: arrangeTerrainGraph
  });

  function chooseRoutes() {
    const matching = model.routes.filter(item => item.objective === objective.value);
    route.replaceChildren(...matching.map(item => option(item.id, item.label)),
      option("context", "Optional context and reported examples"));
  }

  function summarizeCoverage(trace) {
    if (selectedView.value === "telemetry") {
      const count = trace.filter(edge => edge.direct.some(id => available.has(id))).length;
      coverage.textContent = count + " of " + trace.length + " listed relationships have a selected direct source. Actual visibility depends on collection, attribution and corroboration.";
    }
    if (selectedView.value === "strategy") {
      const list = element("ul");
      for (const edge of trace) {
        list.append(element("li", "", edge.label + " · " + (edge.catalog?.artifact
          ? "Reviewed catalog candidate. Campaign applicability unverified."
          : "Detector unassigned.")));
      }
      coverage.replaceChildren(element("p", "", "Detection placement within the selected scope"), list);
    }
  }

  function show() {
    const isOverlap = selectedView.value === "overlap";
    for (const selector of [objective, route]) selector.parentElement.hidden = isOverlap;
    panel.hidden = isOverlap;
    find("[data-campaign-lenses]").hidden = selectedView.value !== "telemetry";
    coverage.hidden = !["telemetry", "strategy"].includes(selectedView.value);
    if (isOverlap) {
      overlap.open = true;
      scope.textContent = "Compare documented subjects. The selection is independent of the modeled routes.";
      return;
    }
    const active = routes.get(route.value);
    scope.textContent = active ? active.starting + " " + objectives.get(active.objective).impact
      : "Independent context and report references. These relationships belong to no required route.";
    const trace = wantedRelationships(model, active).map(id => edges.get(id));
    summarizeCoverage(trace);
    selection = trace.find(edge => edge.key === selection)?.key || trace[0].key;
    graph.replace(projectTrace(nodes, trace, {trace: active?.label || "Context and reported evidence"}));
    renderInspector();
  }

  const actors = find("[data-campaign-actors]");
  const checks = [...actors.querySelectorAll("input")];
  const matrix = [...overlap.querySelectorAll("[data-overlap-row]")];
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
    find("[data-campaign-count]").textContent = subjects.size + " of " + checks.length + " subjects selected.";
  }

  selectedView.addEventListener("change", show);
  objective.addEventListener("change", () => { chooseRoutes(); show(); });
  route.addEventListener("change", show);
  actors.addEventListener("change", tally);
  find("#ttp-clear").addEventListener("click", () => { checks.forEach(box => { box.checked = true; }); tally(); });
  find("[data-campaign-lenses]").addEventListener("change", event => {
    const box = event.target;
    if (box.checked) available.add(box.value);
    else available.delete(box.value);
    summarizeCoverage(wantedRelationships(model, routes.get(route.value)).map(id => edges.get(id)));
    graph.update(selection, describe);
    renderInspector();
  });
  find("[data-inspector-jump]").addEventListener("click", () => heading.focus());
  find("[data-campaign-controls]").hidden = false;
  actors.hidden = false;
  if (!location.hash.startsWith("#campaign-")) find("[data-campaign-reference]").open = false;
  function showLinkedOverlap() {
    if (![overlap.id, find("#ttp-overlap-title").id].includes(location.hash.slice(1))) return;
    selectedView.value = "overlap";
    show();
  }
  window.addEventListener("hashchange", showLinkedOverlap);
  chooseRoutes();
  tally();
  show();
  showLinkedOverlap();
}

if (typeof document !== "undefined")
  for (const root of document.querySelectorAll("[data-campaign-model]")) mount(root);
