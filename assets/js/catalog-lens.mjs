import {element} from "./behavior-graph.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {describeLens, evidenceMatrix, guideNavigation, investigationPlan, placementFor} from "./lens-evidence.mjs";
import {inspectorSection, lensDisclosure, replaceLensInspector} from "./lens-inspector.mjs";

import {arrangeTerrainGraph} from "./terrain-graph-layout.mjs";
import {terrainInspector} from "./catalog-terrain.mjs";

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
    disclosures: root.dataset.assumptionDisclosures ? JSON.parse(root.dataset.assumptionDisclosures) : [],
  };
  const stages = terrainPilot ? model.lessons : defaultStages;
  const routeSelect = find("[data-catalog-route]");
  const answers = new Map();
  const focus = edges.get("edge:" + model.focus);
  const objective = model.learning?.goal || "Find an initial lead for “" + focus.label + "” and explain its limit.";
  const state = {perspective: "behavior", mode: "explore", key: "edge:" + focus.id, stage: 0, lenses: new Set()};
  function currentRoute() {
    return model.terrainRoutes?.find(r => r.id === routeSelect?.value);
  }

  function traceForPerspective() {
    const route = currentRoute();
    const routeEdges = route ? model.edges.filter(e => route.required.includes(e.id) || route.optional.includes(e.id)) : model.edges;
    return projectTrace(
      model.nodes.map(node => ({...node, name: node.label, key: "node:" + node.id})),
      routeEdges.map(edge => ({
        ...edge, key: "edge:" + edge.id,
        label: terrainPilot && state.perspective === "terrain" ? edge.mechanism.component + " · " + edge.label : edge.label,
        placement: terrainPilot
          ? placementFor(edge.placement.assessment === "unverified" ? "unresolved" : "contextual", edge.boundary, edge.placement.assessment === "candidate")
          : placementFor(edge.state, edge.boundary, Boolean(edge.detector))
      })), model.groups
    );
  }
  const graph = createLensGraph(root, {onSelect: select, onDraw: updateGraph, arrange: terrainPilot ? arrangeTerrainGraph : null});

  function announce(text) {
    message.textContent = text;
  }

  function updateGraph() {
    graph.update(state.key, key => {
      const edge = edges.get(key);
      if (!terrainPilot || state.perspective === "telemetry") return describeLens(edge, state.lenses);
      return {visibility: "unmapped", mark: "", label: edge?.scope || nodes.get(key)?.label || ""};
    });
  }

  function select(key) {
    state.key = key;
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

    if (node) {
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
      replaceLensInspector(inspector, state.key, ...terrainInspector(
        model, edge, state.perspective, state.mode, state.lenses, context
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

  function render() {
    const edge = edges.get(state.key);
    const node = nodes.get(state.key);
    const matrix = matrixFor(edge);
    updateGraph();
    jump.textContent = "Inspect " + (edge || node).label + " ↓";
    renderInspector(edge, node, matrix);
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
      state.key = "edge:" + route.required[0];
    }
    graph.replace(traceForPerspective());
    render();
  }
  routeSelect?.addEventListener("change", showRoute);
  if (terrainPilot) {
    const page = root.closest("article,main") || root.parentElement;
    const map = page?.querySelector("[data-terrain-map]");
    map?.addEventListener("click", event => {
      const link = event.target.closest("a[data-terrain-rel]");
      if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const key = "edge:" + link.dataset.terrainRel;
      if (!edges.has(key)) return;
      event.preventDefault();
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
  const perspectives = find("[data-catalog-perspective]");
  perspectives?.addEventListener("change", () => {
    state.perspective = perspectives.value;
    graph.replace(traceForPerspective());
    render();
    announce(perspectives.selectedOptions[0].textContent + " perspective. " + (edges.get(state.key) || nodes.get(state.key)).label);
  });
  for (const button of modeButtons) button.addEventListener("click", () => setMode(button.dataset.catalogMode));
  for (const input of root.querySelectorAll("[data-catalog-source]")) {
    input.checked = false;
    input.addEventListener("change", () => {
      if (input.checked) state.lenses.add(input.value);
      else state.lenses.delete(input.value);
      const edge = edges.get(state.key);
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
  graph.replace(traceForPerspective());
  render();
  find("[data-catalog-fallback]").hidden = true;
  find("[data-lens-modes]").hidden = false;
  root.dataset.catalogReady = "true";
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
