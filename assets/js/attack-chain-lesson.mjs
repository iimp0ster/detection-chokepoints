import {element} from "./behavior-graph.mjs";
import {describeLens, guideNavigation} from "./lens-evidence.mjs";

const labels = {
  reported: "Reported observation",
  potential: "Potential visibility",
  corroboration: "Required corroboration",
  "reviewed-detector": "Reviewed detector applicability"
};

const artifactLabels = {
  process: "Process execution",
  file: "File operation",
  service: "Service or protection state",
  auth: "Authentication or authorization",
  platform: "Platform operation",
  transfer: "Transfer or delivery",
  state: "Resource state operation",
  outcome: "Result and evidence limits",
  telemetry: "Telemetry and correlation"
};

const option = (value, text) => Object.assign(element("option", "", text), {value});
const link = (href, text) => Object.assign(element("a", "", text), {href});
const statusLabel = state => state === "sample-capability" ? "Sample capability" :
  state[0].toUpperCase() + state.slice(1);

const routeRoles = {
  required: "Required in this route",
  optional: "Optional in this route",
  context: "Context for this view",
  verification: "Evidence required to verify the effect"
};

export function reportKey(record) {
  return JSON.stringify([record.source, record.case]);
}

export function reportLabel(record, subjects, lesson) {
  const subject = subjects.get(record.subject) || lesson.subjectLabels?.[record.subject] || record.subject;
  return subject + " · " + record.case + " (" + record.source + ")";
}

export function routeRecords(edge, records, report) {
  return edge.evidence.map(id => records.get(id)).filter(record =>
    record && (!report || reportKey(record) === report));
}

export function observedRelationship(record, binding) {
  return record.relationships.find(item => (item.id || item.route) === binding);
}

export function observationRoutes(lesson, records, surfaces) {
  const routes = [
    {id: "case-observations", label: "Independent case and report observations",
      objective: "Inspect the selected report", starting: "Each interaction stands on its own.",
      limitation: "The diagram leaves execution order and causal joins open.", nodes: [], edges: []},
    {id: "sample-observations", label: "Sample and reconstruction evidence",
      objective: "Inspect the selected analysis", starting: "These interactions describe analyzed artifacts.",
      limitation: "Incident execution and effects require separate evidence.", nodes: [], edges: []}
  ];
  for (const item of lesson.observations || []) {
    const record = records.get(item.record);
    const relationship = observedRelationship(record, item.relationship);
    const operationResult = item.result || relationship.procedure?.operationResult || record.procedure?.operationResult;
    const route = routes[item.state === "sample-capability" ? 1 : 0];
    const id = "observation-" + item.record + "--" + item.relationship;
    const from = id + "-source";
    const to = id + "-resource";
    const scoped = item.surfaces || [...new Set(relationship.surfaces.map(row => row.id))];
    route.nodes.push(
      {id: from, name: item.from, type: "context", typeLabel: "Source context", description: item.from + "."},
      {id: to, name: item.to, type: "resource", typeLabel: "Affected resource or result", description: item.limit});
    route.edges.push({id, from, to, group: id, label: item.title, state: item.state, requirement: "context",
      evidence: [record.id], relationship: item.relationship, surfaces: scoped, instruction: item,
      observation: scoped.map(id => surfaces.get(id)).join(" · "), result: operationResult + " " + item.limit});
  }
  return routes.filter(route => route.edges.length);
}

export function recordEvidence(route, edge, record, lesson) {
  if (!record || !edge.evidence.includes(record.id)) return {rows: []};
  const acceptedRoute = lesson.relationshipRoutes?.[route.id] || route.modelRoute || route.id;
  const relationship = edge.relationship ? observedRelationship(record, edge.relationship) :
    record.relationships.find(item => item.route === acceptedRoute);
  const procedure = relationship?.procedure || (relationship && record.relationships.length === 1 ? record.procedure : null);
  const rows = (relationship?.surfaces || []).filter(item => (edge.surfaces || lesson.surfaces[edge.id])?.includes(item.id));
  return {relationship, procedure, rows};
}

export function lensProjection(rows, edge) {
  const evidence = {direct: {}, relationship: {}, outcome: {}, context: {}};
  for (const row of rows) {
    if (row.kind === "reviewed-detector") continue;
    // Outcome checks remain corroborative even if a related operation is reported.
    const supporting = row.kind === "corroboration" || edge.requirement === "verification" ||
      edge.state === "unresolved" || edge.state === "sample-capability";
    const role = supporting ? (edge.requirement === "verification" ? "outcome" : "relationship") : "direct";
    evidence[role][row.id] = {note: row.note};
  }
  return {evidence};
}

function fieldList(fields) {
  const list = element("dl", "lesson-fields");
  for (const [label, value, kind] of fields) {
    if (!value) continue;
    const pair = element("div", kind || "");
    pair.append(element("dt", "", label), element("dd", "", value));
    list.append(pair);
  }
  return list;
}

function section(title, ...body) {
  const part = element("section", "lesson-part");
  part.append(element("h4", "", title), ...body);
  return part;
}

function typedArtifact(type, ...body) {
  const artifact = element("div", "lesson-artifact");
  artifact.dataset.artifactType = type;
  artifact.append(element("h5", "", artifactLabels[type]), ...body);
  return artifact;
}

export function learningController(root, lesson) {
  const edition = root.closest(".study-article").querySelector("[data-evolution]");
  const series = JSON.parse(edition.dataset.model);
  const records = new Map(series.editions[series.manifest.current].records.map(record => [record.id, record]));
  const subjects = new Map(series.editions[series.manifest.current].population.map(subject => [subject.id, subject.name]));
  const surfaces = new Map(series.manifest.surfaces.map(surface => [surface.id, surface.label]));
  const observations = observationRoutes(lesson, records, surfaces);
  const available = new Set();
  const answers = new Map();
  const artifact = new Map();
  const chooser = root.querySelector("[data-terrain-report]");
  const modes = [...root.querySelectorAll("[data-terrain-mode]")];
  let report = "";
  let mode = "learn";

  function candidates(route) {
    const cases = new Map();
    for (const edge of route.edges) {
      for (const record of routeRecords(edge, records, "")) {
        cases.set(reportKey(record), record);
      }
    }
    return cases;
  }

  function scope(route, selectedReport) {
    const cases = candidates(route);
    const independent = observations.includes(route);
    report = cases.has(selectedReport) ? selectedReport : independent ? cases.keys().next().value : "";
    const options = [...cases].map(([key, record]) => option(key, reportLabel(record, subjects, lesson)));
    if (!independent) options.unshift(option("", "Route overview · linked reports"));
    chooser.replaceChildren(...options);
    chooser.value = report;
    return {...route, edges: route.edges.filter(edge => routeRecords(edge, records, report).length)};
  }

  function selectedRecord(route, edge) {
    const choices = routeRecords(edge, records, report);
    const id = artifact.get(route.id + "/" + edge.id);
    return choices.find(record => record.id === id) || choices.find(record => record.id === edge.ref) || choices[0];
  }

  function artifactPicker(route, edge, record, refresh) {
    const choices = routeRecords(edge, records, report);
    const selector = element("select");
    selector.replaceChildren(...choices.map(item => option(item.id, item.id + " · " + item.scope)));
    selector.value = record.id;
    selector.addEventListener("change", () => {
      artifact.set(route.id + "/" + edge.id, selector.value);
      refresh("[data-selected-artifact]");
    });
    selector.dataset.selectedArtifact = "";
    const label = element("label", "lesson-artifact-label", "Evidence record");
    label.append(selector);
    return label;
  }

  function selectedEvidence(route, edge) {
    return recordEvidence(route, edge, selectedRecord(route, edge), lesson);
  }

  function describe(route, edge) {
    if (mode !== "telemetry" || !edge) return {visibility: "contextual", mark: "", label: edge ? edge.requirement + " · " + edge.state : "Terrain entity"};
    const {rows} = selectedEvidence(route, edge);
    if (!rows.some(row => row.kind !== "reviewed-detector")) {
      return {visibility: "unmapped", mark: "–", label: "No telemetry mapped for this record and relationship"};
    }
    return describeLens(lensProjection(rows, edge), available);
  }

  function defensivePractice(edge, record, rows) {
    const details = element("details", "lesson-defense");
    details.append(element("summary", "", "Investigation, prevention and detector scope"),
      fieldList([["Investigation starting point", "Inspect " + edge.observation + " for the selected actor or resource."],
        ["Detector effectiveness in this case", "Unmeasured. A reviewed catalog claim carries its own validation and prerequisites."]]));
    const references = root.querySelectorAll('.study-disclosure [data-lesson-catalog="' + record.id + '"]');
    for (const reference of references) {
      const item = reference.firstElementChild.cloneNode(true);
      if (reference.dataset.assessment === "direct") {
        const binding = lesson.annotationEdges?.[reference.dataset.annotation];
        const detail = item.querySelector("[data-catalog-detail]");
        if (rows.length && binding === (edge.relationship || edge.id)) {
          detail.querySelector("strong").textContent = "Direct mapping for this interaction";
        } else {
          detail.replaceChildren(element("p", "lesson-limit", "This catalog mapping belongs to a different interaction in the record."));
        }
      }
      details.append(item);
    }
    if (!references.length) {
      details.append(element("p", "lesson-limit", "No reviewed catalog annotation establishes procedure-specific prevention or detector applicability here."));
    }
    return details;
  }

  function procedureSection(route, edge, record, graphTransition) {
    const {rows, procedure, relationship} = recordEvidence(route, edge, record, lesson);
    const heading = element("p", "lesson-source", record.scope + " · " + record.case);
    const references = element("p", "lesson-source");
    references.append(link("#" + record.anchor, "Full evidence"), " · ", link(record.sourceUrl, "Original source " + record.source));
    if (record.locator) references.append(" · " + record.locator);
    if (!rows.length) {
      return section("Linked record context", heading,
        fieldList([["Result in the linked record", record.effect]]), references);
    }

    const instruction = edge.instruction || lesson.instruction[edge.id];
    const details = lesson.legacyArtifacts?.[record.id];
    const legacy = !details?.relationship || details.relationship === relationship?.route ? details : null;
    const unavailable = "Unavailable in the accepted record.";
    const fields = [
      ["Record objective or operation", record.objective === procedure?.platformOperation ? null : record.objective],
      ["Principal or process", procedure?.principalOrProcess || legacy?.principal || unavailable],
      ["Native operation", procedure?.platformOperation || instruction.operation || edge.label],
      ["Artifact or inert argument summary", procedure?.argumentSummary || legacy?.artifact || unavailable]
    ];
    const part = section("Artifact and case evidence", heading);
    if (edge.state !== "reported" || edge.requirement === "verification") {
      part.append(element("p", "lesson-limit", "The source record describes its own operation. See the selected interaction above for what remains open."));
    }
    const transition = procedure ? [procedure.source, procedure.bridge, procedure.sink] :
      [instruction.from, instruction.operation, instruction.to];
    part.append(typedArtifact(instruction.type, fieldList(fields)),
      typedArtifact("outcome", fieldList([
        [transition.some(Boolean) ? "Source → bridge → sink" : "Graph source → bridge → sink",
          transition.some(Boolean) ? transition.map(value => value || unavailable).join(" → ") : graphTransition],
        [!procedure && record.relationships.length > 1 ? "Whole report result (context)" : "Record operation result",
          procedure?.operationResult || record.effect],
        ["Independent outcome", procedure?.independentOutcome || "No separate outcome field in this record.", "lesson-effect"],
        ["Evidence limit", procedure?.evidenceLimit || record.visibility || unavailable, "lesson-limit"]
      ])));
    if (!procedure) part.append(element("p", "lesson-source", "Report context · " + record.operation));
    const nativeRows = rows.map(row => {
      const native = procedure?.nativeTelemetry?.find(item => item.surface === row.id);
      return [labels[row.kind] + " · " + surfaces.get(row.id), native ?
        row.note.replace(" Native evidence: " + native.producerAndJoin + ".", "") + " " + native.producerAndJoin : row.note];
    });
    part.append(typedArtifact("telemetry", fieldList(nativeRows)));
    if (procedure?.catalogApplicability?.catalog) {
      const reviewed = procedure.catalogApplicability;
      const place = element("p", "lesson-source");
      const catalog = root.dataset.catalogRoot + reviewed.catalog + "/#";
      place.append(link(catalog + "recent-tradecraft-research", "Catalog applicability"), " · " + reviewed.assessment);
      for (const coordinate of reviewed.coordinates || []) {
        place.append(" · ", link(catalog + coordinate.placement, coordinate.relationship + " (" + coordinate.placement + ")"));
      }
      place.append(". " + reviewed.detector);
      part.append(place);
    }
    for (const row of rows.filter(item => item.catalog && item.placement)) {
      const place = element("p", "lesson-source");
      place.append(link(root.dataset.catalogRoot + row.catalog + "/#" + row.placement, "Reviewed catalog placement"));
      part.append(place);
    }
    part.append(references);
    return part;
  }

  function telemetrySection(route, edge, refresh) {
    const {rows, procedure} = selectedEvidence(route, edge);
    const part = section("Available telemetry");
    const mapped = rows.filter(row => row.kind !== "reviewed-detector");
    const group = element("fieldset", "lesson-sources");
    group.append(element("legend", "", "Sources for this evidence record"));
    for (const id of new Set(mapped.map(row => row.id))) {
      const box = Object.assign(element("input"), {type: "checkbox", checked: available.has(id), value: id});
      box.dataset.lessonSource = "";
      box.addEventListener("change", () => {
        if (box.checked) available.add(id);
        else available.delete(id);
        refresh('[data-lesson-source][value="' + id + '"]');
      });
      const label = element("label", "", surfaces.get(id));
      label.prepend(box);
      group.append(label);
    }
    if (mapped.length) part.append(group);
    const result = describe(route, edge);
    const feedback = element("p", "lesson-telemetry-result", result.label + ".");
    feedback.setAttribute("role", "status");
    part.append(feedback);
    const list = element("ul", "lesson-evidence-roles");
    for (const row of rows) {
      const native = procedure?.nativeTelemetry?.find(item => item.surface === row.id);
      const item = element("li", row.kind === "corroboration" ? "lesson-limit" : "");
      const availability = row.kind === "reviewed-detector" ? "" :
        available.has(row.id) ? " · Available in this scenario" : " · Unavailable in this scenario";
      const facts = native ? row.note.replace(" Native evidence: " + native.producerAndJoin + ".", "") : row.note;
      item.append(element("strong", "", labels[row.kind] + " · " + surfaces.get(row.id) + availability),
        element("p", "", facts), ...(native ? [element("p", "", native.producerAndJoin)] : []));
      if (row.catalog) item.append(link(root.dataset.catalogRoot + row.catalog + "/#" + row.placement, "Reviewed catalog placement"));
      list.append(item);
    }
    if (rows.length) part.append(list);
    part.append(element("p", "lesson-limit", "Selected sources show potential visibility. Attribute the operation with a scoped join and verify the effect at the resource. Forwarded copies share one evidence origin."));
    return part;
  }

  function guide(route, edge, choose) {
    const index = route.edges.indexOf(edge);
    const nav = guideNavigation(route.edges, index);
    const controls = element("div", "lesson-step");
    const position = element("strong", "", (index + 1) + " of " + route.edges.length);
    const previous = element("button", "behavior-canvas-control", "Previous");
    const next = element("button", "behavior-canvas-control", "Next");
    for (const [button, position] of [[previous, nav.previous], [next, nav.next]]) {
      button.type = "button";
      button.disabled = position === null;
      button.addEventListener("click", () => choose("edge:" + route.edges[position].id, true));
    }
    controls.append(previous, position, next);
    const part = section(edge.requirement === "verification" ? "Check the outcome evidence" : "Follow the interaction", controls);
    const check = edge.instruction?.check || lesson.checks[edge.id];
    if (!check) return part;
    const choices = element("fieldset", "lens-judgment lesson-check");
    choices.append(element("legend", "", check.question));
    const feedback = element("p", "lesson-answer");
    feedback.setAttribute("role", "status");
    for (const [index, [answer, explanation]] of check.answers.entries()) {
      const radio = Object.assign(element("input"), {type: "radio", name: root.id + "-check",
        checked: answers.get(edge.id) === index});
      radio.addEventListener("change", () => {
        answers.set(edge.id, index);
        feedback.textContent = explanation;
      });
      if (radio.checked) feedback.textContent = explanation;
      const label = element("label", "", answer);
      label.prepend(radio);
      choices.append(label);
    }
    part.append(choices, feedback);
    return part;
  }

  function render(route, edge, choose, refresh) {
    const record = selectedRecord(route, edge);
    const instruction = edge.instruction || lesson.instruction[edge.id];
    const from = route.nodes.find(node => node.id === edge.from);
    const to = route.nodes.find(node => node.id === edge.to);
    const transition = from.name + " → " + (instruction.operation || edge.label) + " → " + to.name;
    const {rows} = selectedEvidence(route, edge);
    const roles = [...new Set(rows.map(row => labels[row.kind]))];
    const recordRole = roles.join(" · ") || "Context only for this interaction";
    const judgment = fieldList([
      ["Route evidence status", statusLabel(edge.state)],
      ["Selected record", recordRole + " · " + record.scope],
      ["Route role", routeRoles[edge.requirement]],
      ...(mode === "learn" ? [
        ["Operation and terrain", transition, "lesson-terrain-fact"],
        ["Why it matters", instruction.why]
      ] : []),
      ["What to observe", edge.observation, "lesson-telemetry-result"],
      ["Verify at the resource", route.resourceCheck],
      [edge.requirement === "verification" ? "Outcome evidence or gap" : "Operation evidence or gap",
        edge.result, edge.state === "unresolved" ? "lesson-limit" : "lesson-effect"]
    ]);
    const overview = section("Selected interaction", judgment);
    if (mode === "learn") return [overview, guide(route, edge, choose)];
    const picker = artifactPicker(route, edge, record, refresh);
    if (mode === "telemetry") {
      overview.append(picker);
      const evidence = telemetrySection(route, edge, refresh);
      evidence.append(defensivePractice(edge, record, rows));
      return [overview, evidence];
    }
    overview.append(picker);
    const evidence = procedureSection(route, edge, record, transition);
    evidence.append(defensivePractice(edge, record, rows));
    return [overview, evidence];
  }

  function listen(onScope, onMode) {
    chooser.addEventListener("change", () => onScope(chooser.value));
    for (const button of modes) button.addEventListener("click", () => {
      mode = button.dataset.terrainMode;
      root.dataset.perspective = mode;
      for (const other of modes) other.setAttribute("aria-pressed", String(button === other));
      onMode();
    });
    root.dataset.perspective = mode;
  }

  return {scope, describe, render, listen, observations};
}
