import {projectCatalog} from "./investigations/catalog/adapter.mjs";
import {mountCatalogWorkspace} from "./investigations/catalog/workspace.mjs";
import {element} from "./behavior-graph.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {describeLens, evidenceMatrix, guideNavigation, investigationPlan, placementFor} from "./lens-evidence.mjs";
import {inspectorSection, lensDisclosure, replaceLensInspector} from "./lens-inspector.mjs";

import {arrangeTerrainGraph} from "./terrain-graph-layout.mjs";
import {terrainInspector} from "./catalog-terrain.mjs";
import {appliedControls, appliedInspector, investigationView, linksFor, relationshipGrade} from "./catalog-applied-evidence.mjs";
import {canvasEntity, nativeEdges, nativeInspector, renderNative, selectedObservation} from "./catalog-native-telemetry.mjs";
import {conceptualReplay, reportedReplay, retainedReplay} from "./catalog-replay-model.mjs";
import {mountCatalogReplay} from "./catalog-replay.mjs";

export function guideLead(matrix, telemetry) {
  const {direct} = investigationPlan(matrix);
  if (direct.selected.length) {
    return direct.selected[0].note + (direct.missing.length ? " A second mapped source may offer another view of the step." : "");
  }
  const alternatives = direct.missing.map(entry => telemetry[entry.id].label);
  if (alternatives.length) {
    const choices = new Intl.ListFormat("en", {type: "disjunction"}).format(alternatives);
    return "For an initial lead, try " + choices + ".";
  }
  return "This step has no mapped direct source. Check a related interaction for an initial lead.";
}

const defaultStages = [
  {title: "Find the boundary", hint: ({edge, focus}) => edge?.id === focus.id
    ? focus.detail : "Select “" + focus.label + "” to examine the boundary.", follow: true},
  {title: "Find an investigation lead", hint: ({edge, matrix, telemetry}) => edge
    ? guideLead(matrix, telemetry) : "Select a relationship to see what its records could show."},
  {title: "Decide what the evidence supports", judgment: true, hint: ({edge, matrix, telemetry}) => {
    if (!edge) return "Choose a relationship to compare the available evidence with the claim.";
    const plan = investigationPlan(matrix);
    const guidance = [];
    for (const [role, claim] of [["relationship", "the relationship"], ["outcome", "the later effect"]]) {
      if (plan[role].selected.length) guidance.push(plan[role].selected[0].note);
      else if (plan[role].missing.length) {
        const source = telemetry[plan[role].missing[0].id].label;
        guidance.push(source + " could help check " + claim + ".");
      }
    }
    return [...guidance, edge.limit].join(" ");
  }}
];

export function mountCatalogLens(root, model) {
  const find = selector => root.querySelector(selector);
  const modeButtons = [...root.querySelectorAll("[data-catalog-mode]")];
  const inspector = find("[data-catalog-inspector]");
  const heading = find("[data-inspector-heading]");
  const returnToEvidence = find("[data-inspector-return]");
  returnToEvidence.addEventListener("click", () => {
    returnToEvidence.hidden = true;
    const jump = find("[data-native-inspect]");
    const target = jump?.getClientRects().length ? jump : find("[data-catalog-case]");
    target?.focus({preventScroll:true});
    target?.scrollIntoView({block:"center",behavior:"instant"});
  });
  const jump = find("[data-inspector-jump]");
  const sourceFeedback = find("[data-catalog-source-feedback]");
  const message = find("[data-catalog-announcement]");
  const guide = find("[data-catalog-guide]");
  const judgment = find("[data-catalog-judgment]");
  const back = find("[data-catalog-back]");
  const next = find("[data-catalog-next]");
  const follow = find("[data-catalog-follow]");
  const nodes = new Map(model.nodes.map(node => ["node:" + node.id, node]));
  const edges = new Map(model.edges.map(edge => ["edge:" + edge.id, edge]));
  const terrainPilot = model.format === "catalog-lens/terrain-pilot";
  const context = {
    localCheck: root.dataset.practiceCheck ? JSON.parse(root.dataset.practiceCheck) : null,
    checkAnchor: root.dataset.practiceAnchor,
    routeMembership: new Map([...root.querySelectorAll("[data-catalog-fallback] [data-route-membership]")].map(item => [item.dataset.routeMembership, item])),
    disclosures: root.dataset.assumptionDisclosures ? JSON.parse(root.dataset.assumptionDisclosures) : [],
  };
  const stages = terrainPilot ? model.lessons : defaultStages;
  const routeSelect = find("[data-catalog-route]");
  const caseSelect = find("[data-catalog-case]");
  const caseSummary = find("[data-catalog-case-summary]");
  const caseEvidence = find("[data-catalog-case-evidence]");
  const nativePanel = find("[data-catalog-native]");
  const workspaceGraph = find("[data-workspace-graph]");
  const workspaceMode = find("[data-workspace-mode]");
  const sourceControls = find("[data-workspace-source-controls]");
  const routeNote = find("[data-workspace-route-note]");
  const workspaceButtons = [...root.querySelectorAll("[data-workspace-view]")];
  const applied = model.appliedEvidence;
  const compact = find("[data-catalog-investigation]");
  let compactWorkspace;
  const answers = new Map();
  const focus = edges.get("edge:" + model.focus);
  const objective = model.learning?.goal || "Find an initial lead for “" + focus.label + "” and explain its limit.";
  const state = {perspective: "behavior", mode: "explore", key: "edge:" + focus.id, stage: 0,
    lenses: new Set(), caseSources: new Set(), caseRecord: null, investigation: null,
    observation: null, nativeSchemas: new Set(), workspaceMode: "evidence"};
  const nativeNodes = new Map();
  function currentRoute() {
    return model.terrainRoutes?.find(r => r.id === routeSelect?.value);
  }

  function projection() {
    return model.telemetryProjection?.cases[state.caseRecord?.id];
  }

  function caseWorkspace() {
    return Boolean(nativePanel && state.caseRecord && state.perspective === "telemetry" && state.mode !== "learn");
  }

  function evidenceWorkspace() {
    return caseWorkspace() && state.workspaceMode === "evidence";
  }

  function reportEdges(route, routeEdges) {
    return nativeEdges(projection(), new Set(routeEdges.map(edge => edge.id)), route?.id);
  }

  function traceForPerspective() {
    const previous = nativeNodes.get(state.key);
    if (previous) state.key = "edge:" + previous.nativeRelationships[0];
    for (const key of nativeNodes.keys()) nodes.delete(key);
    nativeNodes.clear();
    if (state.investigation) {
      const {nodes: pointNodes, edge} = state.investigation;
      return projectTrace(pointNodes.map(node => ({...node, name: node.label, key: "node:" + node.id})),
        [{...edge, key: "edge:" + edge.id}], {[edge.group]: "Separate investigation"});
    }
    const route = currentRoute();
    const routeEdges = route ? model.edges.filter(e => route.required.includes(e.id) || route.optional.includes(e.id)) : model.edges;
    const observed = evidenceWorkspace() ? reportEdges(route, routeEdges) : new Map();
    const displayedEdges = observed.size ? routeEdges.filter(edge => observed.has(edge.id)) : routeEdges;
    const vertex = [];
    const groupNames = {...model.groups};
    for (const [relation, view] of observed) {
      view.group = "reported-native:" + view.row.track;
      groupNames[view.group] = "Reported / " + view.row.track;
      const [left, right] = view.endpoints.map(item => {
        const id = "observation-" + item.id;
        const key = "node:" + id;
        const existing = nativeNodes.get(key);
        if (existing) {
          existing.nativeRelationships.push(relation);
          return id;
        }
        const node = {id, key, name: item.label, label: item.label, ...canvasEntity(item.type),
          detail: "Report-scoped " + item.type + " · " + item.label, nativeRelationships: [relation]};
        nativeNodes.set(key, node);
        nodes.set(key, node);
        vertex.push(node);
        return id;
      });
      view.from = left;
      view.to = right;
    }
    return projectTrace(
      [...model.nodes.map(node => ({...node, name: node.label, key: "node:" + node.id})), ...vertex],
      displayedEdges.map(edge => ({
        ...edge, ...(observed.has(edge.id) ? {from: observed.get(edge.id).from, to: observed.get(edge.id).to,
          group:observed.get(edge.id).group, state:"reported", kind: observed.get(edge.id).row.kind} : {}),
        key: "edge:" + edge.id,
        label: observed.get(edge.id)?.label || (terrainPilot && state.perspective === "terrain"
          ? edge.mechanism.component + " · " + edge.label : edge.label),
        placement: observed.has(edge.id) ? null : terrainPilot
          ? placementFor(edge.placement.assessment === "unverified" ? "unresolved" : "contextual", edge.boundary, edge.placement.assessment === "candidate")
          : placementFor(edge.state, edge.boundary, Boolean(edge.detector))
      })), groupNames
    );
  }
  const graph = createLensGraph(root, {onSelect: select, onDraw: updateGraph, arrange: terrainPilot ? arrangeTerrainGraph : null});

  const replay = mountCatalogReplay(root, (frame, changed) => {
    replay.markRows(frame);
    if (changed) {
      updateGraph();
      if (frame?.relationship && !workspaceGraph.hidden) graph.reveal();
    }
    if (changed) {
      root.removeAttribute("data-replay-flash");
      if (frame?.relationship && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        requestAnimationFrame(() => {
          if (replay.frame === frame) root.setAttribute("data-replay-flash", "");
        });
      }
    }
  });

  function inspectEvidence() {
    replay?.close();
    returnToEvidence.hidden = false;
    heading.focus({preventScroll:true});
    heading.scrollIntoView({block:"start",behavior:"instant"});
  }

  function syncReplay() {
    if (!replay) return;
    let current = null;
    if (state.mode !== "learn") {
      const route = currentRoute();
      const record = state.caseRecord;
      if (record) current = retainedReplay(record, projection())
        || reportedReplay(record, projection(), applied.sources, route?.id);
      else current = conceptualReplay(route, model.edges);
    }
    const sources = [...state.lenses].map(id => ({id, label: model.telemetry[id].label}));
    replay.sync(current, sources, state.caseRecord ? "Case replay unavailable for this selection. Use case evidence, or choose the Concept evidence view for modeled traversal."
      : "Choose a modeled route to replay its required relationships.");
  }

  function replaceTrace() {
    workspaceGraph.hidden = evidenceWorkspace() && !graphEdgesForSelection().size;
    graph.replace(traceForPerspective());
  }

  function announce(text) {
    message.textContent = text;
  }

  function updateGraph() {
    const explicitRow = projection()?.observations?.find(row => row.id === state.observation);
    const graphKey = replay?.frame ? (replay.frame.relationship ? "edge:" + replay.frame.relationship : "")
      : evidenceWorkspace() && explicitRow && !explicitRow.kind ? "" : state.key;
    graph.update(graphKey, key => {
      const edge = edges.get(key);
      const grade = relationshipGrade(state.caseRecord, edge?.id, currentRoute()?.id);
      const description = !terrainPilot || state.perspective === "telemetry"
        ? describeLens(edge, state.lenses)
        : {visibility: "unmapped", mark: "", label: edge?.scope || nodes.get(key)?.label || ""};
      return {...description, caseGrade: grade, label: description.label + (grade
        ? " · Case evidence: " + grade : "")};
    });
    if (applied) {
      const page = root.closest("article,main") || root.parentElement;
      for (const link of page.querySelectorAll("[data-terrain-rel]")) {
        const grade = relationshipGrade(state.caseRecord, link.dataset.terrainRel, link.dataset.terrainRoute);
        if (grade) link.dataset.caseGrade = grade;
        else delete link.dataset.caseGrade;
      }
    }
  }

  function select(key, keepObservation = false) {
    replay?.close();
    state.key = key;
    if (!keepObservation && !nodes.has(key)) state.observation = null;
    sourceFeedback.hidden = true;
    render();
    const item = edges.get(key) || nodes.get(key);
    announce(item.label + ". " + describeLens(edges.get(key), state.lenses).label + ".");
  }

  function matrixFor(edge) {
    return edge ? evidenceMatrix(edge, model.telemetry).map(row => ({
      source: row.source,
      roles: row.roles.map(role => ({...role, available: state.lenses.has(row.source)}))
    })) : [];
  }

  function displayMatrix(matrix) {
    const table = element("table", "lens-matrix");
    table.append(element("caption", "ce-kicker", "Telemetry for this relationship"));
    const head = table.createTHead().insertRow();
    for (const label of ["Telemetry", "Evidence role"]) {
      const cell = element("th", "", label);
      cell.scope = "col";
      head.append(cell);
    }
    const body = table.createTBody();
    for (const row of matrix) {
      const line = body.insertRow();
      const label = element("th", "", model.telemetry[row.source].label);
      label.scope = "row";
      line.append(label);
      line.insertCell().textContent = row.roles.length
        ? row.roles.map(role => role.label).join(" · ") : "No mapped relevance";
    }
    return table;
  }

  function reference(href, label) {
    const result = element("a", "", label);
    result.href = href;
    return result;
  }

  function renderInspector(edge, node, matrix) {
    const item = edge || node;
    const children = [element("p", "behavior-kicker", edge
      ? edge.state === "unresolved" ? "Unresolved relationship" : "Contextual relationship"
      : "Selected entity"),
      element("h4", "", item.label)];

    if (evidenceWorkspace()) {
      const relation = edge || edges.get("edge:" + node?.nativeRelationships?.[0]);
      const route = currentRoute();
      const grade = relationshipGrade(state.caseRecord, relation?.id, route?.id);
      const row = selectedObservation(projection(), state.observation, relation?.id, route?.id);
      const content = nativeInspector(state, model, relation, route?.id, () => {
        sourceFeedback.hidden = true;
        render();
      });
      if (node?.nativeRelationships) content[0].prepend(
        element("p", "behavior-kicker", "Selected " + node.typeLabel + " / " + node.label));
      if (relation && !state.investigation) {
        const heading = row?.relationship ? "Modeled route, evidence requirements and defensive placement"
          : "Separate modeled context and possible defensive placement";
        content.push(lensDisclosure("workspace-strategy", heading,
          ...terrainInspector(model, relation, state.perspective, state.mode, state.lenses,
            {...context, caseRecord: state.caseRecord, caseGrade: grade})));
      }
      if (state.investigation) {
        content.push(lensDisclosure("workspace-point", "Separate investigation and defensive follow-up",
          ...appliedInspector(applied, state.caseRecord, relation, route?.id, state.lenses, state.caseSources,
            state.investigation.point, state.perspective),
          element("p", "", "Artifact unassigned for this investigation. Seek independent health or state before attributing impairment.")));
      }
      const selection = [state.caseRecord.id, state.key, state.observation].join("/");
      const activeSchema = inspector.contains(document.activeElement) ? document.activeElement.dataset.nativeSchema : null;
      replaceLensInspector(inspector, selection, ...content);
      if (activeSchema) [...inspector.querySelectorAll("[data-native-schema]")]
        .find(input => input.dataset.nativeSchema === activeSchema)?.focus({preventScroll:true});
      return;
    }

    if (node) {
      if (node.nativeRelationships) {
        const related = node.nativeRelationships.map(relation => {
          const button = element("button", "behavior-canvas-control", edges.get("edge:" + relation).label);
          button.type = "button";
          button.addEventListener("click", () => select("edge:" + relation));
          return button;
        });
        replaceLensInspector(inspector, state.key, ...children, element("p", "", node.detail), ...related);
        return;
      }
      if (state.investigation) {
        const point = state.investigation;
        const button = element("button", "behavior-canvas-control", "Open the investigation boundary");
        button.type = "button";
        button.addEventListener("click", () => select("edge:" + point.edge.id));
        replaceLensInspector(inspector, state.key, ...children, element("p", "", item.detail), button);
        return;
      }
      const route = currentRoute();
      const related = model.edges.filter(rel => (rel.from === node.id || rel.to === node.id)
        && (!route || route.required.includes(rel.id) || route.optional.includes(rel.id)));
      const links = element("ul", "lens-related");
      for (const rel of related) {
        const row = element("li");
        const button = element("button", "behavior-canvas-control", rel.label);
        button.type = "button";
        button.addEventListener("click", () => {
          select("edge:" + rel.id);
          graph.focus(state.key);
        });
        row.append(button);
        links.append(row);
      }
      replaceLensInspector(inspector, state.key, ...children, element("p", "", item.detail), links);
      return;
    }

    if (terrainPilot) {
      const sections = appliedInspector(applied, state.caseRecord, edge, currentRoute()?.id,
        state.lenses, state.caseSources, state.investigation?.point, state.perspective);
      if (state.investigation) {
        const artifact = inspectorSection("Detector placement", element("p", "",
          "Artifact unassigned for this investigation. Collect the candidate observation and assess independent health or state before attributing impairment."));
        replaceLensInspector(inspector, state.key, ...sections, artifact);
        return;
      }
      const grade = relationshipGrade(state.caseRecord, edge.id, currentRoute()?.id);
      replaceLensInspector(inspector, state.key, ...terrainInspector(
        model, edge, state.perspective, state.mode, state.lenses,
        {...context, caseRecord: state.caseRecord, caseGrade: grade}, sections
      ));
      return;
    }
    const placement = placementFor(edge.state, edge.boundary, Boolean(edge.detector));
    const prepared = describeLens(edge, state.lenses);
    const plan = investigationPlan(matrix);
    const lead = plan.direct.selected[0] ?? plan.relationship.selected[0] ?? plan.context.selected[0] ?? plan.outcome.selected[0];
    const visible = inspectorSection("What can I see?",
      element("p", "ce-selection-status", prepared.mark + " " + prepared.label),
      element("p", "", lead?.note ?? item.detail));
    const conclusion = inspectorSection("What can I conclude?", element("p", "", edge.limit));
    const detector = inspectorSection("Where should I place a detector?",
      element("p", "ce-selection-kind", placement ? placement.mark + " " + placement.label : "No detector placement mapped"));
    if (edge.boundary) detector.append(element("p", "", edge.boundary));
    if (edge.detector && placement?.kind === "candidate") {
      detector.append(reference(edge.detector.href, edge.detector.tier + " Sigma rule for this stage"));
    }

    const links = element("ul", "lens-inspector-links");
    if (state.mode === "strategy") {
      if (!plan.direct.selected.length) {
        const upstream = model.edges.find(candidate => candidate.group === edge.group
          && candidate.to === edge.from && investigationPlan(matrixFor(candidate)).direct.selected.length);
        if (upstream) {
          const alternative = element("button", "behavior-canvas-control", "Follow upstream lead: " + upstream.label);
          alternative.type = "button";
          alternative.addEventListener("click", () => {
            select("edge:" + upstream.id);
            graph.focus(state.key);
          });
          detector.append(alternative);
        }
      }
      const row = element("li");
      row.append(reference("#detection-strategy", "Open catalog detection guidance"));
      links.append(row);
      detector.append(links);
    }
    const contributions = element("ul");
    for (const row of matrix) {
      for (const role of row.roles) {
        contributions.append(element("li", "", (role.available ? "✓ " : "○ ") + model.telemetry[row.source].label
          + " · " + role.label + ". " + role.note));
      }
    }
    const endpoints = element("p", "", "Source — " + nodes.get("node:" + edge.from).label
      + " · Bridge — " + edge.label + " · Sink — " + nodes.get("node:" + edge.to).label);
    const details = lensDisclosure("sources", "Source and telemetry mappings", endpoints, contributions,
      reference(edge.stageHref, "Catalog stage — " + edge.stage));
    children.push(visible, conclusion, detector);
    if (state.mode === "strategy") children.push(lensDisclosure("matrix", "Telemetry matrix", displayMatrix(matrix)));
    children.push(details);
    replaceLensInspector(inspector, state.key, ...children);
  }

  function renderJudgment(stage, edge) {
    if (terrainPilot) {
      judgment.hidden = false;
      if (judgment.dataset.step === String(state.stage)) return;
      judgment.dataset.step = state.stage;
      const choices = element("fieldset", "lens-judgment");
      choices.append(element("legend", "", "Choose an explanation"));
      const result = element("p", "ce-guide-feedback");
      result.setAttribute("role", "status");
      for (const [index, answer] of stage.answers.entries()) {
        const label = element("label", "", answer.label);
        const input = element("input");
        input.type = "radio";
        input.name = root.id + "-lesson-" + state.stage;
        input.checked = answers.get(state.stage) === index;
        if (input.checked) result.textContent = answer.feedback;
        input.addEventListener("change", () => {
          answers.set(state.stage, index);
          result.textContent = answer.feedback;
        });
        label.prepend(input);
        choices.append(label);
      }
      judgment.replaceChildren(choices, result);
      return;
    }
    const learning = model.learning;
    judgment.hidden = !stage.judgment || !learning || edge?.id !== focus.id;
    if (judgment.hidden || judgment.childElementCount) return;
    const choices = element("fieldset", "lens-judgment");
    choices.append(element("legend", "", learning.question));
    const result = element("p", "ce-guide-feedback");
    for (const answer of learning.answers) {
      const label = element("label", "", answer.label);
      const option = element("input");
      option.type = "radio";
      option.name = root.id + "-judgment";
      option.addEventListener("change", () => {
        result.textContent = answer.feedback;
        announce(answer.feedback);
      });
      label.prepend(option);
      choices.append(label);
    }
    judgment.append(choices, result);
  }

  function graphEdgesForSelection() {
    const route = currentRoute();
    return reportEdges(route, route ? model.edges.filter(edge =>
      route.required.includes(edge.id) || route.optional.includes(edge.id)) : model.edges);
  }

  function render() {
    const edge = edges.get(state.key);
    const node = nodes.get(state.key);
    const matrix = matrixFor(edge);
    updateGraph();
    jump.textContent = "Inspect " + (edge || node).label + " ↓";
    renderInspector(edge, node, matrix);
    if (caseEvidence) caseEvidence.hidden = !state.caseRecord;
    const sourceLinks = [...root.querySelectorAll("template[data-playbook-origin]")].find(item => item.dataset.playbookOrigin === edge?.id);
    if (sourceLinks) inspector.append(sourceLinks.content.cloneNode(true));
    if (evidenceWorkspace()) jump.textContent = "Inspect selected evidence";
    const route = currentRoute()?.id;
    if (workspaceMode) {
      const inCase = caseWorkspace();
      workspaceMode.hidden = !inCase;
      routeNote.hidden = !inCase || !currentRoute() || evidenceWorkspace() && !graphEdgesForSelection().size;
      if (!routeNote.hidden) routeNote.textContent = (state.routeNotice ? "Model filter changed to " : "Model filter / ")
        + currentRoute().label + ". The filter does not identify the incident route.";
      root.toggleAttribute("data-workspace-evidence", evidenceWorkspace());
      const hasReportGraph = graphEdgesForSelection().size > 0;
      workspaceGraph.hidden = evidenceWorkspace() && !hasReportGraph;
      for (const button of workspaceButtons) button.setAttribute("aria-pressed",
        String(button.dataset.workspaceView === state.workspaceMode));
      find("[data-lens-viewport]").setAttribute("aria-label", evidenceWorkspace()
        ? "Reported relationships canvas" : "Behavioral trace canvas");
      if (sourceControls.dataset.presentation !== String(inCase)) {
        sourceControls.dataset.presentation = String(inCase);
        sourceControls.open = !inCase;
      }
    }
    renderNative(nativePanel, state, model, edge || edges.get("edge:" + node?.nativeRelationships?.[0]), route, chooseObservation, inspectEvidence);
    syncReplay();
    syncInvestigation();
    const deepLink = caseSummary?.querySelector("[data-case-deep-link]");
    if (deepLink) {
      deepLink.href = caseHref();
      if (root.dataset.catalogReady && location.search !== new URL(deepLink.href).search) {
        history.replaceState(history.state, "", deepLink.href);
      }
    }
    guide.hidden = state.mode !== "learn";
    for (const button of modeButtons) button.setAttribute("aria-pressed", String(button.dataset.catalogMode === state.mode));
    if (guide.hidden) return;
    const navigation = guideNavigation(stages, state.stage);
    find("[data-catalog-progress]").textContent = navigation.progress;
    find("[data-catalog-prompt]").textContent = terrainPilot ? navigation.stage.question : navigation.stage.title;
    find("[data-catalog-hint]").textContent = terrainPilot ? "Consider “" + edges.get("edge:" + navigation.stage.relationship).label + "”." : (state.stage === 0 ? objective + " " : "")
      + navigation.stage.hint({edge, matrix, focus, telemetry: model.telemetry});
    renderJudgment(navigation.stage, edge);
    follow.hidden = terrainPilot ? edge?.id === navigation.stage.relationship : !navigation.stage.follow || edge?.id === focus.id;
    back.hidden = navigation.previous === null;
    next.textContent = navigation.next === null ? "Explore further" : "Next";
  }

  function syncInvestigation() {
    if (!compact?.open || !root.dataset.catalogReady) return;
    if (!compactWorkspace) {
      compactWorkspace = mountCatalogWorkspace(compact, projectCatalog(model, applied), {onSelect({kind, id}) {
        const key = kind + ":" + id;
        if ((kind === "edge" ? edges : nodes).has(key) && key !== state.key) select(key);
      }});
      compact.dataset.ready = "true";
    }
    const [kind, id] = state.key.split(":");
    compactWorkspace.sync({caseId:state.caseRecord?.id || "", routeId:currentRoute()?.id || "", selection:{kind,id}});
  }

  compact?.addEventListener("toggle", syncInvestigation);

  function chooseObservation(row) {
    replay?.close();
    state.observation = row.id;
    const route = currentRoute();
    const supported = row.bindings.find(link => link.route === route?.id) || row.bindings[0];
    if (supported && route && supported.route !== route.id) {
      state.routeNotice = true;
      routeSelect.value = supported.route;
      showRoute();
    }
    const key = "edge:" + row.relationship;
    if (edges.has(key)) select(key, true);
    else render();
    announce(row.label + ". " + row.basisLabel + ".");
  }

  function followLesson() {
    const id = stages[state.stage].relationship;
    const route = currentRoute();
    if (route && !route.required.includes(id) && !route.optional.includes(id)) {
      routeSelect.value = "";
      showRoute();
    }
    state.key = "edge:" + id;
  }

  function setMode(mode) {
    if (mode === "learn" && state.caseRecord) setCase("");
    state.mode = mode;
    if (terrainPilot && mode === "learn") followLesson();
    render();
    announce(mode === "learn" ? "Learn. " + guideNavigation(stages, state.stage).progress + "."
      : mode === "strategy" ? "Detection Strategy." : "Explore.");
  }

  function move(stage) {
    state.stage = stage;
    if (terrainPilot) followLesson();
    render();
    find("[data-catalog-prompt]").focus();
    announce(guideNavigation(stages, stage).progress + ".");
  }

  function showRoute() {
    const route = model.terrainRoutes.find(r => r.id === routeSelect.value);
    const strip = find("[data-route-traversal]");
    strip.replaceChildren();
    if (route) {
      const sequence = element("ol", "terrain-itinerary");
      for (const step of route.steps) {
        const row = element("li");
        const e = edges.get("edge:" + step.id);
        if (step.handoff) row.append(element("span", "terrain-handoff", "Input handoff · " + step.handoff.label));
        const button = element("button", "behavior-canvas-control", e.label);
        button.type = "button";
        button.addEventListener("click", () => select("edge:" + step.id));
        row.append(button);
        sequence.append(row);
      }
      strip.append(element("p", "", "Modeled sequence · " + route.label), sequence);
      for (const id of route.optional) strip.append(element("p", "", "Optional anchor · " + edges.get("edge:" + id).label));
      const current = (edges.get(state.key)?.id || nativeNodes.get(state.key)?.nativeRelationships[0]);
      if (!route.required.includes(current) && !route.optional.includes(current)) {
        state.key = "edge:" + route.required[0];
      }
    }
    replaceTrace();
    render();
  }

  function caseHref() {
    const href = new URL(location.href);
    href.searchParams.set("case", state.caseRecord.id);
    if (routeSelect.value) href.searchParams.set("route", routeSelect.value);
    else href.searchParams.delete("route");
    const relationship = edges.get(state.key)?.id || nativeNodes.get(state.key)?.nativeRelationships[0];
    const observation = selectedObservation(projection(), state.observation, relationship, currentRoute()?.id);
    href.searchParams.delete("relationship");
    href.searchParams.delete("modelRelationship");
    if (relationship) href.searchParams.set(evidenceWorkspace() && !observation?.relationship
      ? "modelRelationship" : "relationship", relationship);
    if (observation) href.searchParams.set("observation", observation.id);
    else href.searchParams.delete("observation");
    href.searchParams.set("view", state.perspective);
    if (state.workspaceMode === "modeled") href.searchParams.set("projection", "modeled");
    else href.searchParams.delete("projection");
    href.hash = root.id;
    return href.pathname + href.search + href.hash;
  }

  function setCase(id, requested = {}) {
    replay?.close();
    const prior = state.investigation;
    if (prior) {
      edges.delete("edge:" + prior.edge.id);
      for (const node of prior.nodes) nodes.delete("node:" + node.id);
    }
    state.caseRecord = applied.cases.find(item => item.id === id) || null;
    state.workspaceMode = requested.mode === "modeled" ? "modeled" : "evidence";
    state.routeNotice = false;
    state.observation = requested.observation || null;
    state.investigation = state.caseRecord ? investigationView(applied, state.caseRecord) : null;
    const point = state.investigation;
    caseSelect.value = state.caseRecord?.id || "";
    routeSelect.disabled = Boolean(point);
    sourceFeedback.hidden = true;
    caseSummary.replaceChildren();
    caseSummary.className = "catalog-applied-summary";
    if (state.caseRecord && state.mode === "learn") state.mode = "explore";
    if (point) {
      edges.set("edge:" + point.edge.id, point.edge);
      for (const node of point.nodes) nodes.set("node:" + node.id, node);
      routeSelect.value = "";
      find("[data-route-traversal]").replaceChildren();
      state.key = "edge:" + point.edge.id;
    } else {
      const preferred = state.caseRecord?.mappings[0];
      const requestedRoute = model.terrainRoutes.find(route => route.id === requested.route);
      routeSelect.value = requestedRoute?.id || preferred?.route || "";
      if (prior || !edges.has(state.key)) state.key = "edge:" + focus.id;
    }
    if (state.caseRecord) {
      caseSummary.append(...appliedControls(state.caseRecord, state.caseSources, render, caseHref()));
    }
    showRoute();
    if (!point) {
      const route = currentRoute();
      const available = route ? route.required.concat(route.optional) : model.edges.map(edge => edge.id);
      const requestedEdge = requested.relationship || state.caseRecord?.mappings[0]?.relationship;
      if (available.includes(requestedEdge)) select("edge:" + requestedEdge, true);
    }
    if (!state.caseRecord) {
      const href = new URL(location.href);
      if (href.searchParams.has("case")) {
        for (const key of ["case", "route", "view", "relationship", "modelRelationship", "observation", "projection"]) href.searchParams.delete(key);
        history.replaceState(history.state, "", href);
      }
      announce("Concept view. Modeled routes.");
    }
    else announce(state.caseRecord.label + ". " + state.caseRecord.kindLabel + ".");
  }

  caseSelect?.addEventListener("change", () => setCase(caseSelect.value));
  routeSelect?.addEventListener("change", () => {
    state.routeNotice = false;
    showRoute();
  });
  if (terrainPilot) {
    const page = root.closest("article,main") || root.parentElement;
    page?.addEventListener("click", event => {
      const link = event.target.closest("a[data-applied-case]");
      if (!caseSelect || !link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      state.perspective = "terrain";
      find("[data-catalog-perspective]").value = "terrain";
      setCase(link.dataset.appliedCase);
      heading.focus();
    });
    const map = page?.querySelector("[data-terrain-map]");
    map?.addEventListener("click", event => {
      const link = event.target.closest("a[data-terrain-rel]");
      if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const key = "edge:" + link.dataset.terrainRel;
      if (!edges.has(key)) return;
      event.preventDefault();
      if (state.investigation) setCase("");
      routeSelect.value = link.dataset.terrainRoute;
      state.perspective = "terrain";
      find("[data-catalog-perspective]").value = "terrain";
      state.mode = "strategy";
      showRoute();
      select(key);
      heading.focus();
      heading.scrollIntoView({block: "center"});
    });
    const theme = page?.querySelector("[data-pilot-theme]");
    if (theme) {
      function setTheme(dark) {
        document.documentElement.dataset.theme = dark ? "dark" : "light";
        theme.textContent = dark ? "Light theme" : "Dark theme";
      }
      setTheme(!matchMedia("(prefers-color-scheme: light)").matches);
      theme.hidden = false;
      theme.addEventListener("click", () => setTheme(document.documentElement.dataset.theme !== "dark"));
    }
  }
  for (const button of workspaceButtons) {
    button.addEventListener("click", () => {
      state.workspaceMode = button.dataset.workspaceView;
      replaceTrace();
      render();
      announce(button.textContent + " view.");
    });
  }
  const perspectives = find("[data-catalog-perspective]");
  caseEvidence?.addEventListener("click", () => {
    state.workspaceMode = "evidence";
    perspectives.value = "telemetry";
    perspectives.dispatchEvent(new Event("change"));
    inspectEvidence();
  });
  perspectives?.addEventListener("change", () => {
    state.perspective = perspectives.value;
    replaceTrace();
    render();
    announce(perspectives.selectedOptions[0].textContent + " perspective. " + (edges.get(state.key) || nodes.get(state.key)).label);
  });
  for (const button of modeButtons) button.addEventListener("click", () => setMode(button.dataset.catalogMode));
  for (const input of root.querySelectorAll("[data-catalog-source]")) {
    input.checked = false;
    input.addEventListener("change", () => {
      if (input.checked) state.lenses.add(input.value);
      else state.lenses.delete(input.value);
      const step = replay?.frame;
      const edge = edges.get(step?.relationship ? "edge:" + step.relationship : state.key);
      const roles = matrixFor(edge).find(row => row.source === input.value)?.roles || [];
      const item = edge || nodes.get(state.key);
      const visibility = describeLens(edge, state.lenses);
      const feedback = roles.length && input.checked ? roles[0].note + " " + edge.limit
        : roles.length ? "Removed from “" + item.label + "”. " + visibility.label + ". " + edge.limit
        : "No mapped contribution to “" + item.label + "”.";
      sourceFeedback.textContent = model.telemetry[input.value].label + ". " + feedback;
      sourceFeedback.hidden = false;
      render();
      announce(sourceFeedback.textContent);
    });
  }
  back.addEventListener("click", () => move(guideNavigation(stages, state.stage).previous));
  next.addEventListener("click", () => {
    const navigation = guideNavigation(stages, state.stage);
    if (navigation.next !== null) move(navigation.next);
    else {
      setMode("explore");
      modeButtons.find(button => button.dataset.catalogMode === "explore").focus();
    }
  });
  follow.addEventListener("click", () => {
    if (terrainPilot && routeSelect.value) {
      routeSelect.value = "";
      showRoute();
    }
    select("edge:" + (terrainPilot ? stages[state.stage].relationship : focus.id));
    graph.focus(state.key);
  });
  jump.addEventListener("click", () => heading.focus());
  inspector.addEventListener("click", event => {
    const anchor = event.target.closest('a[href^="#lens-stage-"]');
    const target = anchor && root.closest("article")?.querySelector(anchor.hash);
    if (target instanceof HTMLDetailsElement) target.open = true;
  });
  find("[data-catalog-ui]").hidden = false;
  replaceTrace();
  render();
  if (caseSelect) {
    const query = new URLSearchParams(location.search);
    const preferredCase = compact && !location.hash && !location.search ? projectCatalog(model, applied).profile.primaryCase : "";
    const id = query.get("case") || query.get("vaCase") || location.hash.match(/^#applied-case-(.+)$/)?.[1] || preferredCase;
    if (applied.cases.some(item => item.id === id)) {
      const view = query.get("view");
      if (["behavior", "terrain", "telemetry"].includes(view)) {
        state.perspective = view;
        perspectives.value = view;
      }
      setCase(id, {route: query.get("route") || query.get("vaRoute"), relationship: query.get("relationship") || query.get("modelRelationship") || query.get("vaRelationship"), observation: query.get("observation"),
        mode: query.get("projection")});
    } else if (query.has("vaRoute") || query.has("vaRelationship")) {
      if (model.terrainRoutes.some(route => route.id === query.get("vaRoute"))) {
        routeSelect.value = query.get("vaRoute");
        showRoute();
      }
      const key = "edge:" + query.get("vaRelationship");
      if (edges.has(key)) select(key);
    }
  }
  find("[data-catalog-fallback]").hidden = true;
  find("[data-lens-modes]").hidden = false;
  root.dataset.catalogReady = "true";
  syncInvestigation();
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-catalog-lens]")) {
    try {
      const model = JSON.parse(root.dataset.model);
      if (["catalog-lens/v1", "catalog-lens/terrain-pilot"].includes(model.format)) mountCatalogLens(root, model);
    } catch (error) {
      root.querySelector("[data-catalog-ui]").hidden = true;
      console.warn("Inline Lens Explorer unavailable.", error);
    }
  }
}
