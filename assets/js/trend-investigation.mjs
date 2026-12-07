import {element} from "./behavior-graph.mjs";
import {describeLens, placementFor, evidenceRoles} from "./lens-evidence.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {inspectorSection, replaceLensInspector} from "./lens-inspector.mjs";
import {arrangeTerrainGraph} from "./terrain-graph-layout.mjs";

export function relationshipsInView(edges, view) {
  if (view === "process") return edges.filter(edge => edge.state === "reported" && edge.kind === "reported_process_spawn");
  if (view === "placement") return edges.filter(edge => edge.mapping || edge.state === "unresolved");
  return edges;
}

export function trendPlacement(edge) {
  const boundary = edge.mapping?.scope === "same-boundary";
  const candidate = boundary && Boolean(edge.mapping.catalogCandidates?.length);
  const placement = placementFor(edge.state, boundary, candidate);
  return candidate ? {...placement, label: "Reviewed catalog candidate. Case applicability unverified"} : placement;
}

function mount(root) {
  const study = JSON.parse(root.dataset.trendCase);
  const nodes = study.nodes.map(node => ({...node, key: "node:" + node.id}));
  const edges = study.edges.map(edge => ({
    ...edge, key: "edge:" + edge.id,
    evidence: {[edge.role]: {[edge.surface]: {note: edge.surfaceLabel}}},
    placement: trendPlacement(edge)
  }));
  const byKey = new Map([...nodes, ...edges].map(item => [item.key, item]));
  const available = new Set();
  const ui = root.querySelector("[data-trend-controls]");
  const view = root.querySelector("[data-trend-view]");
  const canvas = root.querySelector("[data-trend-graph]");
  const inspector = root.querySelector("[data-trend-inspector]");
  const heading = root.querySelector("[data-trend-heading]");
  const status = root.querySelector("[data-trend-status]");
  let selection;

  function describe(key) {
    return describeLens(byKey.get(key)?.evidence ? byKey.get(key) : null, available);
  }
  function renderInspector() {
    const label = selection.label || selection.name;
    heading.textContent = label;
    if (!selection.evidence) {
      replaceLensInspector(inspector, selection.key, element("p", "", "Choose a connected relationship to inspect its evidence."));
      status.textContent = label;
      return;
    }
    const visibility = describe(selection.key);
    const supports = inspectorSection("Potential visibility",
      element("p", "", evidenceRoles[selection.role] + " · " + selection.surfaceLabel),
      element("p", "", visibility.label + ". " + selection.limit));
    const reference = root.querySelector('[id="case-' + study.id + '-' + selection.id + '"]');
    const link = reference?.querySelector("[data-trend-catalog]");
    const practitioner = reference?.querySelector("[data-trend-practitioner]");
    const placement = inspectorSection("Catalog and detector placement",
      element("p", "", selection.mapping?.limit || "Placement unassigned for this relationship."));
    if (link) placement.append(link.cloneNode(true));
    replaceLensInspector(inspector, selection.key,
      inspectorSection("Source → bridge → sink",
        element("p", "", byKey.get("node:" + selection.from).name + " → " + selection.label + " → " + byKey.get("node:" + selection.to).name),
        element("p", "", "Source status · " + selection.state)),
      supports, placement, ...(practitioner ? [practitioner.cloneNode(true)] : []));
    status.textContent = label + ". " + selection.state + ". " + visibility.label;
  }

  const graph = createLensGraph(root, {
    onSelect(key) {
      selection = byKey.get(key);
      graph.update(key, describe);
      renderInspector();
    },
    onDraw() { graph.update(selection.key, describe); },
    arrange: arrangeTerrainGraph
  });
  function updateView() {
    const visible = relationshipsInView(edges, view.value);
    canvas.hidden = !visible.length;
    root.querySelector("[data-trend-empty]").hidden = Boolean(visible.length);
    if (visible.length) {
      selection = visible.find(edge => edge.key === selection?.key)
        || visible.find(edge => edge.mapping?.scope === "same-boundary") || visible[0];
      graph.replace(projectTrace(nodes, visible, study.groups));
      renderInspector();
    }
  }
  const sources = new Map();
  for (const edge of edges) {
    if (!sources.has(edge.surface)) sources.set(edge.surface, edge.surfaceLabel);
  }
  for (const [id, name] of sources) {
    const label = element("label", "trend-lens-option");
    const control = element("input");
    control.type = "checkbox";
    control.value = id;
    control.addEventListener("change", () => {
      if (control.checked) available.add(id);
      else available.delete(id);
      if (!canvas.hidden) {
        graph.update(selection.key, describe);
        renderInspector();
      }
    });
    label.append(control, document.createTextNode(" " + name));
    root.querySelector("[data-trend-sources]").append(label);
  }
  root.querySelector("[data-inspector-jump]").addEventListener("click", () => heading.focus());
  view.addEventListener("change", updateView);
  ui.hidden = false;
  updateView();
  root.querySelector("[data-trend-static]").open = false;
}

function revealRelationshipReference() {
  const target = document.getElementById(location.hash.slice(1));
  const reference = target?.closest("[data-trend-static]");
  if (!reference) return;
  const compact = reference.closest("[data-agentic-case]");
  if (compact) compact.open = true;
  reference.open = true;
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-trend-case]")) mount(root);
  revealRelationshipReference();
  window.addEventListener("hashchange", revealRelationshipReference);
}
