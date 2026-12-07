import {element} from "./behavior-graph.mjs";
import {describeLens, guideNavigation} from "./lens-evidence.mjs";

const labels = {
  reported: "Reported observation",
  potential: "Potential visibility",
  corroboration: "Required corroboration",
  "reviewed-detector": "Reviewed detector applicability"
};

const option = (value, text) => Object.assign(element("option", "", text), {value});
const link = (href, text) => Object.assign(element("a", "", text), {href});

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

export function recordEvidence(route, edge, record, lesson) {
  if (!record || !edge.evidence.includes(record.id)) return {rows: []};
  const acceptedRoute = lesson.relationshipRoutes?.[route.id] || route.modelRoute || route.id;
  const relationship = record.relationships.find(item => item.route === acceptedRoute);
  const procedure = relationship?.procedure || (relationship && record.relationships.length === 1 ? record.procedure : null);
  const rows = (relationship?.surfaces || []).filter(item => lesson.surfaces[edge.id]?.includes(item.id));
  return {relationship, procedure, rows};
}

export function lensProjection(rows, edge) {
  const evidence = {direct: {}, relationship: {}, outcome: {}, context: {}};
  for (const row of rows) {
    if (row.kind === "reviewed-detector") continue;
    // Outcome checks remain corroborative even if a related operation is reported.
    const supporting = row.kind === "corroboration" || edge.requirement === "verification" || edge.state === "unresolved";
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

export function learningController(root, lesson) {
  const edition = root.closest(".study-article").querySelector("[data-evolution]");
  const series = JSON.parse(edition.dataset.model);
  const records = new Map(series.editions[series.manifest.current].records.map(record => [record.id, record]));
  const subjects = new Map(series.editions[series.manifest.current].population.map(subject => [subject.id, subject.name]));
  const surfaces = new Map(series.manifest.surfaces.map(surface => [surface.id, surface.label]));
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
    report = cases.has(selectedReport) ? selectedReport : "";
    chooser.replaceChildren(option("", "Route overview · linked reports"), ...[...cases].map(([key, record]) =>
      option(key, reportLabel(record, subjects, lesson))));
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

  function mine(route, edge) {
    return recordEvidence(route, edge, selectedRecord(route, edge), lesson);
  }

  function describe(route, edge) {
    if (mode !== "telemetry" || !edge) return {visibility: "contextual", mark: "", label: edge ? edge.requirement + " · " + edge.state : "Terrain entity"};
    const {rows} = mine(route, edge);
    if (!rows.some(row => row.kind !== "reviewed-detector")) {
      return {visibility: "unmapped", mark: "–", label: "No telemetry mapped for this record and relationship"};
    }
    return describeLens(lensProjection(rows, edge), available);
  }

  function procedureSection(route, edge, record) {
    const {rows, procedure} = recordEvidence(route, edge, record, lesson);
    const heading = element("p", "lesson-source", record.scope + " · " + record.case);
    const fields = procedure ? [
      ["Principal or process", procedure.principalOrProcess],
      ["Native platform operation", procedure.platformOperation],
      ["Artifact or argument summary", procedure.argumentSummary],
      ["Resource transition", [procedure.source, procedure.bridge, procedure.sink].filter(Boolean).join(" → ")],
      ["Operation result", procedure.operationResult],
      ["Independent outcome", procedure.independentOutcome, "lesson-effect"],
      ["Evidence limit", procedure.evidenceLimit, "lesson-limit"]
    ] : [
      ["Reported operation or context", record.operation],
      ["Reported result or limit", record.effect, "lesson-effect"],
      ["Visibility limit", record.visibility, "lesson-limit"]
    ];
    const references = element("p", "lesson-source");
    references.append(link("#" + record.anchor, "Full evidence"), " · ", link(record.sourceUrl, "Original source " + record.source));
    if (record.locator) references.append(" · " + record.locator);
    const part = section(rows.length ? "Artifact and case evidence" : "Linked record context", heading);
    if (rows.length && (edge.state !== "reported" || edge.requirement === "verification")) {
      part.append(element("p", "lesson-limit", "The source record describes its own operation. See the selected interaction above for what remains open."));
    }
    part.append(fieldList(fields));
    if (procedure?.catalogApplicability?.catalog) {
      const reviewed = procedure.catalogApplicability;
      const place = element("p", "lesson-source");
      place.append(link(root.dataset.catalogRoot + reviewed.catalog + "/#recent-tradecraft-research", "Catalog applicability"),
        " · " + reviewed.assessment + ". " + reviewed.detector);
      part.append(place);
    }
    part.append(references);
    return part;
  }

  function telemetrySection(route, edge, refresh) {
    const {rows, procedure} = mine(route, edge);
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
    part.append(element("p", "lesson-limit", "Selected sources suggest where to look. Attribution and the resulting effect still require matching records."));
    return part;
  }

  function guide(route, edge, choose) {
    const index = route.edges.indexOf(edge);
    const nav = guideNavigation(route.edges, index);
    const controls = element("div", "lesson-step");
    const position = element("strong", "", nav.progress);
    const previous = element("button", "behavior-canvas-control", "Previous");
    const next = element("button", "behavior-canvas-control", "Next");
    for (const [button, position] of [[previous, nav.previous], [next, nav.next]]) {
      button.type = "button";
      button.disabled = position === null;
      button.addEventListener("click", () => choose("edge:" + route.edges[position].id, true));
    }
    controls.append(previous, position, next);
    const part = section("Follow the interaction", controls);
    const check = lesson.checks[edge.id];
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
    const judgment = fieldList([
      ["Evidence status", edge.state[0].toUpperCase() + edge.state.slice(1)],
      ["Observation surface", edge.observation, "lesson-telemetry-result"],
      ["Result or limit", edge.result, edge.state === "unresolved" ? "lesson-limit" : "lesson-effect"]
    ]);
    const overview = section("Selected interaction", judgment);
    if (!mine(route, edge).rows.length) {
      const context = element("p", "lesson-limit", "This linked record supplies context. It has no telemetry mapped to this interaction.");
      context.dataset.lessonContext = "";
      overview.append(context);
    }
    if (mode === "learn") return [overview, guide(route, edge, choose)];
    const picker = artifactPicker(route, edge, record, refresh);
    if (mode === "telemetry") {
      overview.append(picker);
      return [overview, telemetrySection(route, edge, refresh)];
    }
    const from = route.nodes.find(node => node.id === edge.from);
    const to = route.nodes.find(node => node.id === edge.to);
    overview.append(fieldList([["Source → bridge → sink", from.name + " → " + edge.label + " → " + to.name]]), picker);
    return [overview, procedureSection(route, edge, record)];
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

  return {scope, describe, render, listen};
}
