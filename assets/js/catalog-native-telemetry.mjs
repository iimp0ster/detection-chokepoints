import {element} from "./behavior-graph.mjs";
import {lensDisclosure} from "./lens-inspector.mjs";
import {sourceRow} from "./catalog-applied-evidence.mjs";

const titles = {
  endpoint: "Device investigation", cloud: "Cloud and workload investigation",
  identity: "Tenant investigation", network: "Transaction investigation",
  resource: "Resource investigation"
};
const edgeLabels = {
  spawned: "Spawned process", "mapped-image": "Mapped image", "registered-service": "Registered service",
  "submitted-request": "Submitted request", "returned-result": "Returned result",
  "observed-state": "Observed state", "delivered-observation": "Delivered observation"
};
const canvasTypes = {
  process:"process", image:"module", file:"file", device:"application", service:"task",
  principal:"identity", session:"identity", request:"api", workload:"application",
  resource:"resource", exchange:"network", producer:"application", receipt:"file"
};

export function canvasEntity(type) {
  return {type: canvasTypes[type] || "context", typeLabel: type};
}

export function rowFits(row, relationship, route) {
  return row.relationship === relationship &&
    (!route || !row.bindings.length || row.bindings.some(link => link.route === route));
}

export function selectedObservation(projection, requested, relationship, route) {
  const rows = projection?.observations || [];
  const explicit = rows.find(row => row.id === requested);
  if (explicit && (!explicit.relationship || rowFits(explicit, relationship, route))) return explicit;
  return rows.find(row => rowFits(row, relationship, route))
    || (rows.every(row => !row.relationship) ? rows[0] || null : null);
}

export function nativeEdges(projection, edgeIds, route) {
  const result = new Map();
  for (const row of projection?.observations || []) {
    if (!row.kind || !edgeIds.has(row.relationship) || !rowFits(row, row.relationship, route)) continue;
    if (result.has(row.relationship)) continue;
    const endpoints = [row.from, row.to].map(id => projection.entities.find(item => item.id === id));
    result.set(row.relationship, {row, endpoints, label: edgeLabels[row.kind]});
  }
  return result;
}

export function candidateVisibility(selected) {
  return selected ? "Selected · potential visibility" : "Unselected · candidate schema";
}

export function addRows(container, projection, active, open, onSelect, inspect) {
  const tracks = new Map();
  for (const row of projection.observations) {
    if (!tracks.has(row.track)) tracks.set(row.track, []);
    tracks.get(row.track).push(row);
  }
  const list = element("div", "native-ledger-tracks");
  for (const [label, rows] of tracks) {
    const track = element("details", "native-ledger-track");
    track.dataset.nativeTrack = label;
    track.open = open.has(label) || rows.some(row => row.id === active?.id);
    const summary = element("summary");
    const counts = new Map();
    for (const row of rows) counts.set(row.basisLabel, (counts.get(row.basisLabel) || 0) + 1);
    summary.append(element("span", "", label),
      element("small", "", [...counts].map(([basis, count]) => count + " " + basis).join(" / ")));
    track.append(summary);
    for (const row of rows) {
      const button = element("button", "behavior-canvas-control");
      button.type = "button";
      button.dataset.nativeRow = row.id;
      button.setAttribute("aria-pressed", String(row.id === active?.id));
      button.append(element("span", "", row.label), element("small", "", row.basisLabel));
      if (row.kind) button.append(element("small", "", edgeLabels[row.kind]));
      button.addEventListener("click", () => onSelect(row));
      track.append(button);
      if (row.id === active?.id && inspect) track.append(inspectButton(inspect));
    }
    list.append(track);
  }
  container.append(list);
}

function inspectButton(onInspect) {
  const button = element("button", "behavior-canvas-control", "Inspect selected evidence");
  button.type = "button";
  button.dataset.nativeInspect = "";
  button.addEventListener("click", onInspect);
  return button;
}

function detailLine(label, value, selector) {
  const line = element("p", "", " " + value);
  line.prepend(element("strong", "", label + "."));
  if (selector) line.dataset[selector] = "";
  return line;
}

function detailsFor(row, projection, application, record, edge, route) {
  const details = element("div", "native-ledger-readout");
  const timing = [];
  const provenance = [];
  const bind = row?.bindings.find(link => rowFits(row, edge?.id, route) && (!route || link.route === route));
  if (row) {
    details.dataset.nativeBasis = row.basis;
    details.append(element("h4", "", row.label),
      element("p", "behavior-kicker", record.label + " / " + row.basisLabel));
    if (row.kind) {
      const [left, right] = [row.from, row.to].map(id => projection.entities.find(item => item.id === id));
      details.append(detailLine("Report facts", left.label + " (" + left.type + ") "
        + " / " + edgeLabels[row.kind] + " / " + right.label + " (" + right.type + ")"));
    }
    if (row.result) details.append(detailLine("Reported result", row.result));
    details.append(detailLine(row.basis === "unresolved" ? "Evidence gap" : "Evidence supports", row.detail));
    if (!row.relationship && row.basis === "retained") details.append(detailLine("Modeled route",
      "This timing observation has no exact route binding."));
    provenance.push(sourceRow(application, row.source));
    if (row.basis === "reported") timing.push(detailLine("Source time", (row.reportedTime || "Unpublished")
      + ". Original event and collector receipt times are unavailable in this projection."));
    for (const cutoff of row.cutoffs || []) {
      const item = record.cutoffs[cutoff];
      timing.push(detailLine(item.at, item.decision));
    }
  } else {
    details.append(element("h4", "", record.label), element("p", "behavior-kicker", record.kindLabel),
      detailLine("Case evidence", record.observation),
      detailLine("Selected relationship", "No projected observation is bound to this selection."));
    provenance.push(sourceRow(application, record.source));
  }
  details.append(detailLine("Conclusion limit", record.limit, "workspaceLimit"));
  if (bind?.grade === "reported") {
    const anchor = element("a", "workspace-placement-link", "Exact defensive placement");
    anchor.href = "#" + bind.placement;
    details.append(anchor);
  }
  if (timing.length) {
    const section = lensDisclosure("native-timing", "Occurrence, receipt and decision cutoff", ...timing);
    // Retained cutoff decisions are findings in their own right.
    if (row.cutoffs?.length) section.dataset.defaultOpen = "";
    details.append(section);
  }
  details.append(lensDisclosure("native-provenance", "Source, scope and defensive follow-up",
    ...provenance, detailLine("Source scope", projection?.scope || record.startingConditions),
    detailLine("Observation window", record.window), detailLine("Next evidence", record.next)));
  return details;
}

function visibility(state, model, projection, onChange) {
  const checks = element("div", "native-ledger-candidates");

  const record = state.caseRecord;
  for (const row of projection?.candidateSchemas || []) {
    const id = record.id + ":" + row.id;
    const toggle = element("input");
    toggle.type = "checkbox";
    toggle.dataset.nativeSchema = row.id;
    toggle.checked = state.nativeSchemas.has(id);
    toggle.addEventListener("change", () => {
      if (toggle.checked) state.nativeSchemas.add(id);
      else state.nativeSchemas.delete(id);
      onChange();
    });
    const label = element("label", "ce-lens", row.producer + " · " + row.family);
    label.prepend(toggle);
    checks.append(label, element("p", "", row.fields + " " + row.limit), sourceRow(model.appliedEvidence, row.source));
  }
  for (const [index, row] of (record?.telemetry || []).entries()) {
    const selected = row.surface ? state.lenses.has(row.surface) : state.caseSources.has(record.id + ":" + index);
    const panelRow = element("details", "catalog-native-candidate");
    panelRow.dataset.nativeCandidate = row.surface || String(index);
    panelRow.dataset.lensDetail = "native-candidate-" + index;
    const fields = projection?.schemaDetails?.[row.surface] || row.fields;
    panelRow.append(element("summary", "", row.producer + " · " + row.event + " · " + candidateVisibility(selected)),
      element("p", "", "Documented fields · " + fields), element("p", "", row.prerequisites),
      element("p", "", "Join · " + row.join), element("p", "", row.limit),
      sourceRow(model.appliedEvidence, row.source));
    checks.append(panelRow);
  }
  if (!checks.childElementCount) checks.append(element("p", "", "No case-specific native event schema is admitted here. The modeled source switches describe possible visibility for the selected relationship."));
  checks.append(element("p", "", "Availability cannot supply an original event, result, or independent receipt."));
  return lensDisclosure("native-schemas", "Candidate producers, fields and joins", checks);
}

export function nativeInspector(state, model, edge, route, onChange) {
  const config = model.telemetryProjection;
  const record = state.caseRecord;
  const projection = config.cases[record.id];
  const row = selectedObservation(projection, state.observation, edge?.id, route);
  const main = detailsFor(row, projection, model.appliedEvidence, record, edge, route);
  const selected = record.telemetry.filter((item, index) => item.surface ? state.lenses.has(item.surface)
    : state.caseSources.has(record.id + ":" + index)).map(item => item.event);
  for (const item of projection?.candidateSchemas || []) {
    if (state.nativeSchemas.has(record.id + ":" + item.id)) selected.push(item.family);
  }
  const statement = detailLine("Case candidate visibility", selected.length
    ? selected.join(", ") + " selected for potential visibility. Historical evidence stays fixed."
    : "No case-specific source selected. Review modeled source sets under defensive placement.", "nativeVisibility");
  const provenance = main.querySelector("[data-lens-detail]");
  main.insertBefore(statement, provenance);
  if (config.profile === "endpoint" && projection?.candidateSchemas?.length) {
    const moduleSelected = ["sysmon-image", "edr-module", "forwarded-image"].some(id => state.lenses.has(id));
    const boundary = element("p", "", moduleSelected
      ? "For the mapping, verify the original image-load producer and process lifetime. Forwarded copies are one original."
      : "Process records alone cannot establish the reported mapping. Sysmon Event 7 is a candidate image-load schema.");
    main.insertBefore(boundary, provenance);
  }
  return [main, visibility(state, model, projection, onChange)];
}

export function renderNative(panel, state, model, edge, route, onSelect, inspect) {
  if (!panel) return;
  const record = state.caseRecord;
  panel.hidden = state.perspective !== "telemetry" || !record || state.workspaceMode === "modeled";
  if (panel.hidden) return;
  const projection = model.telemetryProjection.cases[record.id];
  const focused = panel.contains(document.activeElement) ? document.activeElement.dataset.nativeRow : null;
  const prior = panel.dataset.telemetryCase === record.id
    ? new Set([...panel.querySelectorAll("[data-native-track][open]")].map(el => el.dataset.nativeTrack))
    : new Set();
  panel.dataset.telemetryCase = record.id;
  const active = selectedObservation(projection, state.observation, edge?.id, route);
  const profile = titles[model.telemetryProjection.profile];
  panel.replaceChildren(element("h4", "", profile));
  if (projection?.observations.length) {
    panel.append(element("p", "workspace-count-note", "Counts describe listed case evidence items. Report or display order does not establish sequence."));
    addRows(panel, projection, active, prior, onSelect, inspect);
    if (!active) panel.append(inspectButton(inspect));
  } else {
    panel.append(inspectButton(inspect), detailLine("Evidence-limited view", record.next));
  }
  if (focused) [...panel.querySelectorAll("[data-native-row]")]
    .find(target => target.dataset.nativeRow === focused)?.focus({preventScroll:true});
}
