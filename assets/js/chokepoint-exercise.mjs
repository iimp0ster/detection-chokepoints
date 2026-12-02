const format = "chokepoint-exercise/v1";
const roles = {
  lead: "Detection lead",
  relationship: "Corroborate the relationship",
  outcome: "Corroborate the outcome"
};
const visibilityLabels = {
  missing: ["○", "Missing telemetry"],
  partial: ["◐", "Partial visibility"],
  relevant: ["●", "Relevant telemetry selected"]
};
const kinds = {
  workload: ["Workload", "M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z M4 7.5l8 4.5 8-4.5 M12 12v9"],
  service: ["Service", "M4 4h16v6H4z M4 14h16v6H4z M7 7h1 M7 17h1 M15 7h2 M15 17h2"],
  process: ["Process", "M3 5h18v14H3z M7 9l3 3-3 3 M12 15h5"],
  activity: ["Runtime activity", "M3 12h4l3-7 4 14 3-7h4"],
  file: ["Host file", "M6 3h8l4 4v14H6z M14 3v5h4 M9 13h6 M9 17h6"],
  kernel: ["Kernel resource", "M7 7h10v10H7z M10 10h4v4h-4z M9 3v4 M15 3v4 M9 17v4 M15 17v4 M3 9h4 M3 15h4 M17 9h4 M17 15h4"],
  artifact: ["Reported artifact", "M5 4h10l4 4v12H5z M14 4v5h5 M8 13h8 M8 16h5"],
  target: ["Target context", "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16 M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6 M12 2v4 M12 18v4 M2 12h4 M18 12h4"],
  outcome: ["Outcome", "M4 5h16v13H4z M8 10h8 M8 14h5 M9 18v3 M15 18v3"]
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

export function requestedExercise(url, procedureIds) {
  const fromFragment = url.hash.startsWith("#exercise-") ? url.hash.slice("#exercise-".length) : null;
  const requested = [url.searchParams.get("variation"), fromFragment].find(id => procedureIds.has(id));
  const mode = url.searchParams.get("mode");
  return {procedure: requested, mode: mode === "learn" || mode === "explore" ? mode : requested ? "explore" : "learn",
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
  const trace = get("[data-trace]");
  const inspector = get("[data-inspector]");
  const inspectorHeading = get("#ce-inspector-title");
  const jump = get("[data-inspector-jump]");
  const procedureButtons = [...root.querySelectorAll("[data-procedure]")];
  const modeButtons = [...root.querySelectorAll("[data-mode]")];
  const previous = get("[data-guide-back]");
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
    procedures.set(procedure.id, {...procedure, sequence, items: new Map(sequence.map(item => [item.key, item]))});
    for (const item of sequence) {
      if (!item.checkpoint) continue;
      if (!occurrences.has(item.checkpoint)) occurrences.set(item.checkpoint, []);
      occurrences.get(item.checkpoint).push({procedure, item});
    }
  }

  const initial = requestedExercise(new URL(window.location.href), procedures);
  const selectedLenses = new Set();
  const progress = new Map();
  let mode = initial.mode;
  let procedure;
  let exercise;
  let selection;
  let graphControls;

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
    trace.toggleAttribute("data-entering", animate);
    graphControls = procedure.sequence.map(graphControl);
    trace.replaceChildren(...graphControls.map(({row}) => row));
    renderSelection();
  }

  function graphControl(item) {
    const row = element("li");
    const inlineFeedback = element("p", "ce-inline-feedback");
    inlineFeedback.hidden = true;
    const button = element("button", "ce-graph-control ce-" + item.type);
    button.type = "button";
    button.dataset.item = item.id;
    button.setAttribute("aria-controls", "ce-inspector");
    if (item.checkpoint) button.dataset.checkpoint = item.checkpoint;
    row.append(button, inlineFeedback);

    const copy = element("span", "ce-graph-copy");
    const caption = element("span", "ce-graph-status");
    const mark = element("span", "ce-status");
    mark.setAttribute("aria-hidden", "true");
    if (item.type === "node") {
      const [label, shape] = kinds[item.kind];
      const icon = element("span", "ce-node-icon");
      icon.append(drawSvg([[shape, ""]]));
      caption.append(element("span", "ce-kind", label + " · "), mark);
      copy.append(element("span", "ce-node-name", item.name), caption);
      button.append(icon, copy);
    } else {
      copy.append(element("span", "ce-edge-name", item.name), mark);
      button.append(arrow(Boolean(item.checkpoint)), copy);
      mark.classList.add("ce-graph-status");
    }
    button.addEventListener("click", () => {
      selection = item;
      exercise.selected = item.key;
      if (mode === "learn" && exercise.step === 1) exercise.choice = item.key;
      lensFeedback.hidden = true;
      renderSelection();
      const feedback = answerFeedback();
      announce(selectionMessage() + (feedback ? " " + feedback : ""));
    });
    return {row, button, item, mark, inlineFeedback};
  }

  function sharedEntries() {
    const entries = occurrences.get(selection.checkpoint) ?? [];
    return new Set(entries.map(({procedure: entry}) => entry.id)).size > 1 ? entries : [];
  }

  function answerFeedback() {
    if (mode !== "learn" || exercise.step !== 1 || exercise.choice !== selection.key) return "";
    if (selection.type !== "edge") return "Pick an arrow to examine the relationship.";
    if (selection.id === procedure.guide.targetEdge) return procedure.guide.feedback;
    const target = procedure.items.get("edge:" + procedure.guide.targetEdge);
    return selection.why + " Compare that with “" + target.name + "”.";
  }

  function renderGraphFeedback() {
    const feedback = answerFeedback();
    for (const {row, item, inlineFeedback} of graphControls) {
      const active = item.key === selection.key;
      inlineFeedback.textContent = active ? feedback : "";
      inlineFeedback.hidden = !active || !feedback;
      if (active && jump.parentElement !== row) row.append(jump);
    }
  }

  function renderSelection() {
    const related = selection.type === "edge" ? [selection.from.key, selection.to.key] : [];
    const shared = sharedEntries();
    for (const button of procedureButtons) {
      const active = button.dataset.procedure === procedure.id;
      const match = shared.some(entry => entry.procedure.id === button.dataset.procedure);
      button.setAttribute("aria-pressed", String(active));
      button.dataset.shared = String(match);
      button.querySelector("[data-shared-label]").hidden = !match;
    }
    for (const {button, item, mark} of graphControls) {
      const state = evidenceState(item.evidenceNeeds, selectedLenses);
      const [symbol, label] = visibilityLabels[state.visibility];
      const descriptor = item.type === "edge"
        ? "Relationship. " + item.name + ". " + item.from.name + " to " + item.to.name
        : "Node. " + item.name + ". " + kinds[item.kind][0];
      const checkpoint = item.checkpoint ? ". Candidate chokepoint" : "";
      const outcome = state.outcomeUnverified ? ". Outcome unverified in exercise" : "";
      button.setAttribute("aria-label", descriptor + checkpoint + ". " + label + outcome);
      button.setAttribute("aria-pressed", String(item.key === selection.key));
      button.dataset.visibility = state.visibility;
      button.dataset.related = String(related.includes(item.key));
      mark.textContent = symbol + " " + label + (state.outcomeUnverified ? " · ? Outcome unverified" : "");
    }
    jump.textContent = "Inspect " + selection.name + " ↓";
    renderGraphFeedback();
    renderInspector(shared);
    renderGuide();
  }

  function selectionMessage() {
    const state = evidenceState(selection.evidenceNeeds, selectedLenses);
    return selection.name + ". " + visibilityLabels[state.visibility][1]
      + (state.outcomeUnverified ? ". Outcome unverified in exercise." : ".");
  }

  function renderInspector(shared) {
    const item = selection;
    const state = evidenceState(item.evidenceNeeds, selectedLenses);
    const checkpoint = item.checkpoint && model.checkpoints[item.checkpoint];
    const status = element("p", "ce-selection-status");
    const [symbol, label] = visibilityLabels[state.visibility];
    status.dataset.visibility = state.visibility;
    status.append(element("span", "ce-status", symbol + " " + label));
    if (state.outcomeUnverified) status.append(element("span", "ce-outcome", "? Outcome unverified in exercise"));

    const children = [
      element("span", "ce-selection-kind", checkpoint ? "◇ " + checkpoint.title
        : item.type === "edge" ? "Relationship" : kinds[item.kind][0]),
      element("h4", "", item.name),
      status,
      element("p", "", item.type === "edge" ? item.why : item.meaning),
      renderEvidence(item.evidenceNeeds),
      element("p", "", item.evidence)
    ];
    if (item.limit) children.push(element("p", "", item.limit));
    if (item.rules?.length) children.push(linkList(item.rules.map(id => ruleLink(model.rules[id]))));
    else children.push(element("p", "", "No published Sigma rule maps to this selection."));
    if (shared.length) children.push(renderComparison(checkpoint, shared));
    children.push(renderSources(item));
    inspector.replaceChildren(...children);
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
    comparison.append(element("h5", "", "Compare this interaction"), element("p", "", checkpoint.interaction));
    for (const {procedure: other, item} of shared) {
      const row = element("li");
      const button = element("button", "ce-compare-choice");
      button.type = "button";
      if (other.id === procedure.id && item.key === selection.key) button.setAttribute("aria-current", "true");
      const sourceNames = sources => Object.keys(sources ?? {}).map(id => model.telemetry[id].label).join(", ");
      const lead = sourceNames(item.evidenceNeeds.lead);
      const corroboration = [sourceNames(item.evidenceNeeds.relationship), sourceNames(item.evidenceNeeds.outcome)].filter(Boolean).join(", ");
      const detector = item.rules?.length
        ? item.rules.map(id => model.rules[id].label + " (" + model.rules[id].maturity + ")").join(", ")
        : "No mapped Sigma rule";
      button.append(element("strong", "", other.title),
        element("span", "", item.name + " · Lead from " + lead.toLowerCase()));
      if (corroboration) button.append(element("span", "", "Corroborate with " + corroboration.toLowerCase()));
      button.append(element("span", "", detector));
      button.addEventListener("click", () => {
        switchProcedure(other.id, item.checkpoint);
        graphControls.find(control => control.item.key === selection.key)?.button.focus();
      });
      row.append(button);
      list.append(row);
    }
    comparison.append(list);
    return comparison;
  }

  function renderSources(item) {
    const details = element("details", "ce-selection-details");
    details.open = inspector.querySelector("details")?.open ?? false;
    details.append(element("summary", "", item.logs?.length ? "Source, artifacts, synthetic logs and replay" : "Source, artifacts and replay"));
    if (item.sourceDetail) details.append(element("p", "", item.sourceDetail));
    details.append(element("p", "", procedure.guide.reportedNote),
      element("p", "", procedure.source.locator));
    if (item.artifact) {
      const artifact = element("p");
      if (item.artifact.value) artifact.append(element("code", "", item.artifact.value), document.createTextNode(" "));
      artifact.append(document.createTextNode(item.artifact.context));
      details.append(artifact);
    }
    const logs = (item.logs ?? []).map(id => {
      const log = model.logs[id];
      return link(log.href, log.label + " (" + log.basis.toLowerCase() + ")");
    });
    details.append(linkList([...logs, link(procedure.href, "Tradecraft and artifacts"),
      link(model.replay.href, model.replay.label)]));
    return details;
  }

  function renderGuide() {
    get("[data-guide]").hidden = mode !== "learn";
    for (const button of modeButtons) {
      button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
    }
    if (mode !== "learn") return;
    const choice = procedure.items.get(exercise.choice);
    const state = evidenceState(selection.evidenceNeeds, selectedLenses);
    const stages = [
      ["Follow the reported path", procedure.summary, procedure.guide.reportedNote],
      ["Find a detection opportunity", procedure.guide.question, ""],
      ["Start with a detection lead", "Try the smallest set of sources that could start an investigation. Check the Detection lead in the inspector.",
        state.groups.lead.complete ? "You selected the sources for this lead. Check the operation and its context before drawing a conclusion."
          : "Look for the missing lead sources in the inspector."],
      ["Add evidence to test the relationship", "Add a corroborating source and read what it contributes. Look for an exact link between the records.",
        state.outcomeUnverified ? "An outcome needs linked evidence from the host or recipient. The outcome in this exercise stays unverified."
          : "Matching fields and scope help establish the relationship. Lens choices show potential visibility."]
    ];
    const [title, copy, feedback] = stages[exercise.step];
    get("[data-guide-progress]").textContent = "Step " + (exercise.step + 1) + " of " + stages.length;
    get("[data-guide-heading]").textContent = title;
    get("[data-guide-copy]").textContent = copy;
    get("[data-guide-feedback]").textContent = feedback;
    get("[data-guide-feedback]").hidden = !feedback;
    previous.hidden = exercise.step === 0;
    next.disabled = exercise.step === 1 && choice?.type !== "edge";
    next.textContent = exercise.step === stages.length - 1 ? "Explore further" : "Next";
  }

  function updateUrl() {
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
    renderGraphFeedback();
    renderGuide();
    updateUrl();
    announce(nextMode === "learn" ? "Learn mode. Step " + (exercise.step + 1) + " of 4." : "Explore mode.");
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
      const explanation = input.checked
        ? contribution.join(" ") || elsewhere
        : "Marked unavailable for this exercise.";
      lensFeedback.replaceChildren(element("strong", "", name + ". "), document.createTextNode(explanation));
      lensFeedback.hidden = false;
      announce(name + ". " + explanation + " " + selectionMessage());
    });
  }
  previous.addEventListener("click", () => {
    exercise.step -= 1;
    renderGraphFeedback();
    renderGuide();
    get("[data-guide-heading]").focus();
  });
  next.addEventListener("click", () => {
    if (exercise.step === 3) {
      setMode("explore");
      modeButtons.find(button => button.dataset.mode === "explore").focus();
      return;
    }
    exercise.step += 1;
    renderGraphFeedback();
    renderGuide();
    get("[data-guide-heading]").focus();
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
  window.addEventListener("hashchange", followHash);

  openProcedure(initial.procedure ?? model.procedures[0].id);
  get("[data-exercise-ui]").hidden = false;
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

function ruleLink(rule) {
  return link(rule.href, rule.label + " (" + rule.maturity + ")");
}

function drawSvg(paths) {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  for (const [drawing, name] of paths) {
    const path = document.createElementNS(namespace, "path");
    if (name) path.setAttribute("class", name);
    path.setAttribute("d", drawing);
    svg.append(path);
  }
  return svg;
}

function arrow(checkpoint) {
  const paths = [["M12 2v19", "ce-line"], ["M8 17l4 5 4-5", ""]];
  if (checkpoint) paths.push(["M12 6l4 4-4 4-4-4 4-4z", "ce-diamond"]);
  return drawSvg(paths);
}
