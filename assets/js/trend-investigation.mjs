import {element} from "./behavior-graph.mjs";
import {describeLens, placementFor, evidenceRoles} from "./lens-evidence.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {inspectorSection, replaceLensInspector} from "./lens-inspector.mjs";
import {arrangeTerrainGraph} from "./terrain-graph-layout.mjs";

const agenticResourceChecks = {
  a01: "At CloudWatch Logs, verify the result of the scoped log query and the affected resource. Attribute it using principal and session evidence.",
  a02: "At the called AWS service, compare the exact operation result with the scoped identity and session. Registration and credential issuance are separate decisions.",
  a03: "Check the database result, receiver file state or runtime evidence for the selected operation. Verify each resource and its link to the initiating context separately.",
  a04: "At the Azure resource provider, confirm the scoped deletion or failure. Follow a key operation with covered storage data-plane evidence to assess any use."
};

function presentAgenticStudy(study) {
  const questions = [
    ["exposure", "change", "What is changing?"],
    ["timing", "measurement", "What does the measured evidence establish?"],
    ["fingerprints", "consistency", "What remains behaviorally consistent?"],
    ["investigations", "procedures", "Which downstream procedures are documented?"],
    ["terrain", "boundaries", "Which native boundaries remain relevant?"],
    ["validation", "decision", "What should a constrained defender do differently?"]
  ];
  for (const [id, key, title] of questions) {
    const heading = study.querySelector("#" + id + " > h2");
    heading.textContent = title;
    heading.dataset.trendQuestion = key;
  }
  study.querySelector("#fingerprints .study-lead").append(
    " The native operations in the case reports retain their own platform authorization and resource boundaries.");
  study.querySelector("#investigations .study-lead").textContent =
    "The case evidence covers AWS log and identity activity, Linux workload and peer operations, and Azure resource decisions. Inspect the selected relationship for the principal, result and missing joins.";
  study.querySelector("#validation .study-lead").append(
    " When telemetry is limited, start with the native result for the claimed operation and add the source that can attribute it.");
}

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
  const resourceCheck = root.querySelector("[data-trend-resource-check]")?.textContent.trim()
    || (root.closest(".agentic-study") && agenticResourceChecks[study.id]);
  let selection;

  for (const option of [...view.options]) {
    if (option.value === "behavior") continue;
    const relationships = relationshipsInView(edges, option.value);
    if (!relationships.length) {
      option.remove();
    } else if (option.value === "placement" && relationships.some(edge => edge.state === "unresolved")) {
      option.textContent = relationships.some(edge => edge.mapping)
        ? "Catalog mappings and unresolved relationships"
        : "Unresolved relationships";
    }
  }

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
    const placementLabel = selection.placement?.label
      || (selection.mapping?.scope === "related-context" ? "Related catalog context" : "No reviewed catalog placement assigned");
    const placement = inspectorSection("Catalog and detector placement",
      element("p", "", placementLabel));
    if (selection.mapping?.limit) placement.append(element("p", "", selection.mapping.limit));
    if (link) placement.append(link.cloneNode(true));
    const relationship = selection.role === "direct" ? "Source → bridge → sink" : "Evidence relationship";
    const interaction = inspectorSection(relationship,
      element("p", "", byKey.get("node:" + selection.from).name + " → " + selection.label + " → " + byKey.get("node:" + selection.to).name),
      element("p", "", "Source status · " + selection.state));
    if (resourceCheck) {
      const check = element("p");
      check.append(element("strong", "", "Verify at the resource"), " " + resourceCheck);
      interaction.append(check);
    }
    replaceLensInspector(inspector, selection.key, interaction, supports, placement,
      ...(practitioner ? [practitioner.cloneNode(true)] : []));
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
  const agenticStudy = document.querySelector(".agentic-study");
  if (agenticStudy) presentAgenticStudy(agenticStudy);
  revealRelationshipReference();
  window.addEventListener("hashchange", revealRelationshipReference);
}
