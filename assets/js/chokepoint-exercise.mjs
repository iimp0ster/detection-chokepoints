import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {guideNavigation, placementFor, traceVisibility} from "./lens-evidence.mjs";
import {inspectorSection, lensDisclosure, replaceLensInspector} from "./lens-inspector.mjs";

export {guideNavigation};

const format = "chokepoint-exercise/v1";
const roles = {
  lead: "Detection lead",
  relationship: "Corroborate the relationship",
  outcome: "Corroborate the outcome"
};
const kinds = {
  workload: ["Workload"], service: ["Service"], process: ["Process"],
  activity: ["Runtime activity"], file: ["Host file"], kernel: ["Kernel resource"],
  artifact: ["Reported artifact"], target: ["Target context"], outcome: ["Outcome"]
};
const graphEntityTypes = {
  workload: "application", service: "task", process: "process", activity: "operation",
  file: "file", kernel: "resource", artifact: "file", target: "resource", outcome: "outcome"
};

export function evidenceState(needs, selected) {
  const groups = Object.fromEntries(Object.entries(needs).map(([role, sources]) => {
    const keys = Object.keys(sources);
    const available = keys.filter(id => selected.has(id));
    return [role, {available, complete: available.length === keys.length}];
  }));
  const count = Object.values(groups).reduce((total, group) => total + group.available.length, 0);
  const visibility = count === 0 ? "missing"
    : Object.values(groups).every(group => group.complete) ? "relevant" : "partial";
  return {groups, visibility, outcomeUnverified: Boolean(needs.outcome)};
}


function roleUpdate(role, group, needs, telemetry) {
  const missing = Object.keys(needs[role]).filter(id => !group.available.includes(id));
  const names = ids => ids.map(id => telemetry[id].label).join(", ");
  const selected = group.available.length ? names(group.available) + " could help check the " + role + "." : "";
  const gaps = missing.length ? "Look for " + names(missing) + " to help check the " + role + "." : "";
  return [selected, gaps].filter(Boolean).join(" ");
}

export function corroborationStage({selection, sequence, selectedLenses, telemetry}) {
  const needs = selection.evidenceNeeds;
  const state = evidenceState(needs, selectedLenses);
  const relationship = state.groups.relationship;
  const outcome = state.groups.outcome;
  if (!relationship && !outcome) {
    const index = sequence.findIndex(item => item.key === selection.key);
    const follow = sequence.slice(index + 1).find(item =>
      item.type === "edge" && (item.evidenceNeeds.relationship || item.evidenceNeeds.outcome));
    const lead = Object.entries(needs.lead).map(([lens, contribution]) => telemetry[lens].label + ". " + contribution);
    return {
      title: "Follow the detection lead",
      copy: lead.join(" "),
      feedback: state.groups.lead.complete
        ? follow
          ? "The selected source could give you a lead. Follow it to the next relationship to see what else you could collect."
          : "The selected source could give you a lead. Compare it with another documented interaction on the trace."
        : "Choose a mapped lead source to see what it could contribute.",
      follow
    };
  }

  const feedback = [
    relationship && roleUpdate("relationship", relationship, needs, telemetry),
    outcome && roleUpdate("outcome", outcome, needs, telemetry),
    outcome && "The outcome in this exercise stays unverified."
  ].filter(Boolean).join(" ");
  return {
    title: relationship ? "Add evidence to test the relationship" : "Look for evidence of the outcome",
    copy: relationship && outcome
      ? "Relationship records help tie the action to the target. Outcome records help check what happened afterward."
      : relationship
        ? "Add a source that could link the actor, action or target. Check which fields would connect those records."
        : "Add a source that could show the later effect. Look for an exact link back to the reported action.",
    feedback
  };
}

export const guideStages = [
  {
    present: ({procedure}) => ({title: "Follow the reported path", copy: procedure.summary,
      feedback: procedure.guide.reportedNote})
  },
  {
    requiresEdge: true,
    present: ({procedure}) => ({title: "Find a detection opportunity", copy: procedure.guide.question})
  },
  {
    present: ({selection, selectedLenses}) => ({
      title: "Start with a detection lead",
      copy: "Try the smallest set of sources that could start an investigation. Check the Detection lead in the inspector.",
      feedback: evidenceState(selection.evidenceNeeds, selectedLenses).groups.lead.complete
        ? "You selected the sources for this lead. Check the operation and its context before drawing a conclusion."
        : "Look for the missing lead sources in the inspector."
    })
  },
  {present: corroborationStage}
];

const referenceRoles = {
  direct: "Direct evidence", upstream: "Upstream lead", downstream: "Later corroboration"
};
const comparisonRoles = {
  lead: "Lead", relationship: "Relationship", outcome: "Later outcome"
};


export function requestedExercise(url, procedureIds) {
  const fromFragment = url.hash.startsWith("#exercise-") ? url.hash.slice("#exercise-".length) : null;
  const requested = [url.searchParams.get("variation"), fromFragment].find(id => procedureIds.has(id));
  const mode = url.searchParams.get("mode");
  return {procedure: requested, mode: ["learn", "explore", "strategy"].includes(mode) ? mode : requested ? "explore" : "learn",
    scrollToExercise: procedureIds.has(fromFragment)};
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-chokepoint-exercise]")) {
    try {
      const model = JSON.parse(root.dataset.model);
      if (model.format === format) mountExercise(root, model);
    } catch (error) {
      console.warn("Interactive exercise unavailable.", error);
    }
  }
}

function mountExercise(root, model) {
  const get = selector => root.querySelector(selector);
  const inspector = get("[data-inspector]");
  const comparisonPanel = get("[data-shared-comparison]");
  const inspectorHeading = get("[data-inspector-heading]");
  const jump = get("[data-inspector-jump]");
  const procedureButtons = [...root.querySelectorAll("[data-procedure]")];
  const modeButtons = [...root.querySelectorAll("[data-mode]")];
  const previous = get("[data-guide-back]");
  const follow = get("[data-guide-follow]");
  const next = get("[data-guide-next]");
  const lensFeedback = get("[data-lens-feedback]");
  const announcement = get("[data-announcement]");
  const procedures = new Map();
  const occurrences = new Map();

  for (const procedure of model.procedures) {
    const nodes = new Map(procedure.nodes.map(node => [node.id, {...node, type: "node", key: "node:" + node.id}]));
    const edges = procedure.edges.map(edge => ({...edge, type: "edge", key: "edge:" + edge.id,
      from: nodes.get(edge.from), to: nodes.get(edge.to)}));
    const sequence = [edges[0].from, ...edges.flatMap(edge => [edge, edge.to])];
    const traceNodes = [...nodes.values()].map(node => ({...node,
      typeLabel: kinds[node.kind][0], type: graphEntityTypes[node.kind]}));
    const traceEdges = edges.map(edge => ({id: edge.id, key: edge.key, label: edge.name,
      from: edge.from.id, to: edge.to.id, kind: edge.trace.kind,
      state: edge.trace.state, placement: exercisePlacement(edge)}));
    const trace = projectTrace(traceNodes, traceEdges);
    procedures.set(procedure.id, {...procedure, sequence, trace, items: new Map(sequence.map(item => [item.key, item]))});
    for (const item of sequence) {
      if (!item.checkpoint) continue;
      if (!occurrences.has(item.checkpoint)) occurrences.set(item.checkpoint, []);
      occurrences.get(item.checkpoint).push({procedure, item});
    }
  }

  const initial = root.id === "interactive-chokepoint-exercise"
    ? requestedExercise(new URL(window.location.href), procedures) : {mode: "learn"};
  const selectedLenses = new Set();
  const progress = new Map();
  let mode = initial.mode;
  let procedure;
  let exercise;
  let selection;
  let nextInteraction;
  const graph = createLensGraph(root, {
    onSelect: key => selectItem(procedure.items.get(key)),
    onDraw: updateGraph
  });

  function announce(text) {
    announcement.textContent = text;
  }

  function openProcedure(id, {checkpoint, animate = false} = {}) {
    procedure = procedures.get(id);
    exercise = progress.get(id) ?? {step: 0, choice: null, selected: null};
    progress.set(id, exercise);
    const shared = checkpoint && procedure.sequence.find(item => item.checkpoint === checkpoint);
    const initialItem = mode === "learn" ? procedure.sequence[0] : procedure.items.get("edge:" + procedure.guide.targetEdge);
    selection = shared || procedure.items.get(exercise.selected) || initialItem;
    exercise.selected = selection.key;
    lensFeedback.hidden = true;

    const source = get("[data-source]");
    source.href = procedure.source.url;
    source.textContent = procedure.source.name + " · " + procedure.source.published;
    get("[data-reported-status]").textContent = procedure.reportedStatus;
    graph.replace(procedure.trace, animate);
    renderSelection();
  }

  function currentGuide() {
    return guideNavigation(guideStages, exercise.step);
  }

  function selectItem(item) {
    selection = item;
    exercise.selected = item.key;
    if (mode === "learn" && currentGuide().stage.requiresEdge) exercise.choice = item.key;
    lensFeedback.hidden = true;
    renderSelection();
    const feedback = answerFeedback();
    announce(selectionMessage() + (feedback ? " " + feedback : ""));
  }

  function sharedEntries() {
    const entries = occurrences.get(selection.checkpoint) ?? [];
    return new Set(entries.map(({procedure: entry}) => entry.id)).size > 1 ? entries : [];
  }

  function answerFeedback() {
    if (mode !== "learn" || !currentGuide().stage.requiresEdge || exercise.choice !== selection.key) return "";
    if (selection.type !== "edge") return "Pick an arrow to examine the relationship.";
    if (selection.id === procedure.guide.targetEdge) return procedure.guide.feedback;
    const target = procedure.items.get("edge:" + procedure.guide.targetEdge);
    return selection.why + " Compare that with “" + target.name + "”.";
  }

  function exercisePlacement(edge) {
    return placementFor(edge.trace.state, edge.checkpoint, edge.rules?.some(ref => ref.role === "direct"));
  }

  function describeItem(item) {
    const state = evidenceState(item.evidenceNeeds, selectedLenses);
    const direct = (item.type === "edge" ? item.directTelemetry : []).some(id => selectedLenses.has(id));
    const mapped = Object.values(state.groups).some(group => group.available.length);
    return traceVisibility(direct, mapped);
  }

  function updateGraph() {
    graph.update(selection.key, key => describeItem(procedure.items.get(key)));
  }

  function renderSelection() {
    const shared = sharedEntries();
    for (const button of procedureButtons) {
      const active = button.dataset.procedure === procedure.id;
      const match = shared.some(entry => entry.procedure.id === button.dataset.procedure);
      button.setAttribute("aria-pressed", String(active));
      button.dataset.shared = String(match);
      button.querySelector("[data-shared-label]").hidden = !match;
    }
    updateGraph();
    jump.textContent = "Inspect " + selection.name + " ↓";
    renderInspector(shared);
    renderGuide();
  }

  function selectionMessage() {
    const state = evidenceState(selection.evidenceNeeds, selectedLenses);
    return selection.name + ". " + describeItem(selection).label
      + (state.outcomeUnverified ? ". Outcome unverified in exercise." : ".");
  }

  function renderInspector(shared) {
    const item = selection;
    const checkpoint = item.checkpoint && model.checkpoints[item.checkpoint];
    const placement = item.type === "edge" && exercisePlacement(item);
    const {visibility, mark, label} = describeItem(item);
    const status = element("p", "ce-selection-status");
    status.dataset.visibility = visibility;
    status.append(element("span", "ce-status", mark + " " + label));
    if (item.evidenceNeeds.outcome) status.append(element("span", "ce-outcome", "? Outcome unverified in exercise"));

    const visible = inspectorSection("What can I see?", status,
      element("p", "", item.type === "edge" ? item.why : item.meaning));
    const conclusion = inspectorSection("What can I conclude?", element("p", "", item.evidence));
    if (item.limit) conclusion.append(element("p", "", item.limit));
    const feedback = answerFeedback();
    if (feedback) conclusion.append(element("p", "ce-guide-feedback", feedback));
    const detector = inspectorSection("Where should I place a detector?",
      element("p", "ce-selection-kind", placement ? placement.mark + " " + placement.label : "No detector placement mapped"));
    if (checkpoint) detector.append(element("p", "", checkpoint.title));
    if (item.rules?.length) detector.append(linkList(item.rules.map(ref => evidenceLink(ref, "rules"))));
    if (mode === "strategy") detector.append(link("#detection-strategy", "Open the validated telemetry matrix"));

    const mapping = lensDisclosure("mapping", "Telemetry mappings", renderEvidence(item.evidenceNeeds));
    if (item.type === "edge") {
      mapping.append(element("p", "", "Source — " + item.from.name + " · Bridge — " + item.name + " · Sink — " + item.to.name));
    }
    const scope = procedure.id + "/" + item.key;
    replaceLensInspector(inspector, scope, element("h4", "", item.name), visible, conclusion, detector,
      mapping, renderSources(item));
    comparisonPanel.hidden = !shared.length;
    const comparisonKey = shared.length ? scope : "";
    if (comparisonPanel.dataset.interaction !== comparisonKey) {
      replaceLensInspector(comparisonPanel, comparisonKey, ...(shared.length
        ? [lensDisclosure("compare", "Compare this interaction across " + shared.length + " procedures", renderComparison(checkpoint, shared))]
        : []));
    }
  }

  function renderEvidence(needs) {
    const evidence = element("div", "ce-evidence");
    for (const [role, title] of Object.entries(roles)) {
      if (!needs[role]) continue;
      const list = element("ul");
      list.setAttribute("role", "list");
      for (const [id, contribution] of Object.entries(needs[role])) {
        const selected = selectedLenses.has(id);
        const row = element("li", "ce-evidence-entry");
        row.dataset.available = String(selected);
        const icon = element("span", "", selected ? "✓" : "○");
        icon.setAttribute("aria-hidden", "true");
        row.append(icon, element("strong", "", model.telemetry[id].label),
          element("span", "ce-sr", selected ? " selected" : " missing"),
          element("p", "", contribution));
        list.append(row);
      }
      evidence.append(element("h5", "", title), list);
    }
    return evidence;
  }

  function renderComparison(checkpoint, shared) {
    const comparison = element("div", "ce-compare");
    const list = element("ul", "ce-compare-list");
    list.setAttribute("role", "list");
    comparison.append(element("p", "", checkpoint.comparison ?? checkpoint.interaction));
    for (const {procedure: other, item} of shared) {
      const row = element("li");
      const button = element("button", "ce-compare-choice");
      button.type = "button";
      if (other.id === procedure.id && item.key === selection.key) button.setAttribute("aria-current", "true");
      button.append(element("strong", "", other.title), element("span", "ce-compare-interaction", item.name));
      for (const [role, label] of Object.entries(comparisonRoles)) {
        const sources = item.evidenceNeeds[role];
        if (!sources) continue;
        const group = element("span", "ce-compare-role");
        group.append(element("strong", "", label));
        for (const [id, contribution] of Object.entries(sources)) {
          group.append(element("span", "", model.telemetry[id].label + ". " + contribution));
        }
        button.append(group);
      }
      const detectors = item.rules?.length
        ? item.rules.map(ref => evidenceName(ref, "rules")).join(", ")
        : "No mapped Sigma rule";
      const detector = element("span", "ce-compare-role");
      detector.append(element("strong", "", "Detector"), element("span", "", detectors));
      button.append(detector);
      button.addEventListener("click", () => {
        switchProcedure(other.id, item.checkpoint);
        graph.focus(selection.key);
      });
      row.append(button);
      list.append(row);
    }
    comparison.append(list);
    return comparison;
  }

  function renderSources(item) {
    const details = lensDisclosure("source",
      item.logs?.length ? "Source, artifacts, synthetic logs and replay" : "Source, artifacts and replay");
    if (item.sourceDetail) details.append(element("p", "", item.sourceDetail));
    details.append(element("p", "", procedure.guide.reportedNote),
      element("p", "", procedure.source.locator));
    if (item.artifact) {
      const artifact = element("p");
      if (item.artifact.value) artifact.append(element("code", "", item.artifact.value), document.createTextNode(" "));
      artifact.append(document.createTextNode(item.artifact.context));
      details.append(artifact);
    }
    const logs = (item.logs ?? []).map(ref => evidenceLink(ref, "logs"));
    details.append(linkList([...logs, link(procedure.href, "Tradecraft and artifacts"),
      link(model.replay.href, model.replay.label)]));
    return details;
  }

  function evidenceName(ref, kind) {
    const evidence = model[kind][ref.id];
    const context = kind === "rules" ? evidence.maturity : evidence.basis.toLowerCase();
    return evidence.label + " (" + context + ")";
  }

  function evidenceLink(ref, kind) {
    const edge = ref.via && procedure.items.get("edge:" + ref.via);
    const scope = referenceRoles[ref.role] + (edge ? " from " + edge.name : "");
    return link(model[kind][ref.id].href, evidenceName(ref, kind) + " · " + scope);
  }

  function renderGuide() {
    get("[data-guide]").hidden = mode !== "learn";
    for (const button of modeButtons) {
      button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
    }
    if (mode !== "learn") return;
    const navigation = currentGuide();
    const presentation = navigation.stage.present({procedure, selection, sequence: procedure.sequence,
      selectedLenses, telemetry: model.telemetry});
    const choice = procedure.items.get(exercise.choice);
    get("[data-guide-progress]").textContent = navigation.progress;
    get("[data-guide-heading]").textContent = presentation.title;
    get("[data-guide-copy]").textContent = presentation.copy;
    get("[data-guide-feedback]").textContent = presentation.feedback ?? "";
    get("[data-guide-feedback]").hidden = !presentation.feedback;
    previous.hidden = navigation.previous === null;
    next.disabled = Boolean(navigation.stage.requiresEdge && choice?.type !== "edge");
    next.textContent = navigation.next === null ? "Explore further" : "Next";
    nextInteraction = presentation.follow;
    follow.hidden = !nextInteraction;
    follow.textContent = nextInteraction ? "Follow " + nextInteraction.name : "";
  }

  function updateUrl() {
    if (root.id !== "interactive-chokepoint-exercise") return;
    const url = new URL(window.location.href);
    url.searchParams.set("variation", procedure.id);
    url.searchParams.set("mode", mode);
    url.hash = root.id;
    window.history.replaceState(window.history.state, "", url);
  }

  function switchProcedure(id, checkpoint) {
    if (id === procedure.id && !checkpoint) return;
    openProcedure(id, {checkpoint, animate: true});
    updateUrl();
    announce(procedure.title + ". " + selectionMessage());
  }

  function setMode(nextMode) {
    if (mode === nextMode) return;
    mode = nextMode;
    renderSelection();
    updateUrl();
    announce(nextMode === "learn" ? "Learn mode. " + currentGuide().progress + "."
      : nextMode === "strategy" ? "Detection Strategy mode." : "Explore mode.");
  }

  for (const button of procedureButtons) {
    button.addEventListener("click", () => switchProcedure(button.dataset.procedure, selection.checkpoint));
  }
  for (const button of modeButtons) {
    button.addEventListener("click", () => setMode(button.dataset.mode));
  }
  for (const input of root.querySelectorAll("[data-lens]")) {
    input.checked = false;
    input.addEventListener("change", () => {
      const id = input.value;
      if (input.checked) selectedLenses.add(id);
      else selectedLenses.delete(id);
      renderSelection();
      const contributions = item => Object.values(item.evidenceNeeds).map(sources => sources[id]).filter(Boolean);
      const contribution = contributions(selection);
      const mapped = procedure.sequence.find(item => item.type === "edge" && contributions(item).length)
        ?? procedure.sequence.find(item => contributions(item).length);
      const elsewhere = mapped ? "On “" + mapped.name + ",” this source can help. " + contributions(mapped).join(" ")
        : "This trace has no mapped use for this source.";
      const name = model.telemetry[id].label;
      const openQuestion = selection.limit || (selection.evidenceNeeds.outcome ? "The outcome remains unverified." : selection.evidence);
      const explanation = input.checked
        ? contribution.length ? contribution[0] + " " + openQuestion : elsewhere
        : contribution.length ? "Removed from “" + selection.name + "”. " + describeItem(selection).label + ". " + openQuestion
          : "No mapped contribution to “" + selection.name + "”.";
      lensFeedback.replaceChildren(element("strong", "", name + ". "), document.createTextNode(explanation));
      lensFeedback.hidden = false;
      announce(name + ". " + explanation + " " + selectionMessage());
    });
  }
  function moveGuide(index) {
    exercise.step = index;
    renderSelection();
    get("[data-guide-heading]").focus();
    announce(currentGuide().progress + ".");
  }

  previous.addEventListener("click", () => moveGuide(currentGuide().previous));
  next.addEventListener("click", () => {
    const index = currentGuide().next;
    if (index === null) {
      setMode("explore");
      modeButtons.find(button => button.dataset.mode === "explore").focus();
    } else {
      moveGuide(index);
    }
  });
  follow.addEventListener("click", () => {
    if (!nextInteraction) return;
    selectItem(nextInteraction);
    graph.focus(selection.key);
  });
  jump.addEventListener("click", () => {
    inspectorHeading.scrollIntoView({block: "start"});
    inspectorHeading.focus({preventScroll: true});
  });

  inspector.addEventListener("click", event => {
    const anchor = event.target.closest("a[href^='#']");
    if (!anchor) return;
    const target = document.getElementById(anchor.hash.slice(1));
    if (target instanceof HTMLDetailsElement) target.open = true;
    if (anchor.hash === model.replay.href && target?.querySelector("details")) target.querySelector("details").open = true;
  });

  function followHash() {
    const current = requestedExercise(new URL(window.location.href), procedures);
    if (!current.scrollToExercise) return;
    mode = current.mode;
    openProcedure(current.procedure);
    root.scrollIntoView();
  }
  if (root.id === "interactive-chokepoint-exercise") window.addEventListener("hashchange", followHash);

  get("[data-exercise-ui]").hidden = false;
  openProcedure(initial.procedure ?? model.procedures[0].id);
  get("[data-exercise-modes]").hidden = false;
  get("[data-exercise-fallback]").hidden = true;
  if (initial.scrollToExercise) root.scrollIntoView();
}

function element(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function link(href, text) {
  const anchor = element("a", "", text);
  anchor.href = href;
  return anchor;
}

function linkList(links) {
  const list = element("ul", "ce-links");
  for (const anchor of links) {
    const row = element("li");
    row.append(anchor);
    list.append(row);
  }
  return list;
}
