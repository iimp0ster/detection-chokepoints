import {drawEntityIcon} from "./entity-icons.mjs";

const ns = "http://www.w3.org/2000/svg";
const el = (tag, cls, text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};
const svg = (tag, attrs = {}, text) => {
  const node = document.createElementNS(ns, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
};

function metric(value) {
  return typeof value === "number" ? value.toLocaleString("en-US") : value;
}

function renderMeasurements(study, root) {
  const section = el("section", "measurements");
  section.setAttribute("aria-label", `${study.title} measured evidence`);
  const max = Math.max(...study.measurements.map(item => typeof item.value === "number" ? item.value : 0), 1);
  for (const item of study.measurements) {
    const card = el("article", "measurement");
    const heading = el("h3", "metric-label", item.label);
    const value = el("p", "metric-value", `${metric(item.value)} ${item.unit}`);
    const track = el("div", "metric-track");
    track.setAttribute("aria-hidden", "true");
    const fill = el("span", "metric-fill");
    const ratio = typeof item.value === "number" ? Math.max(5, Math.sqrt(item.value / max) * 100) : 28;
    fill.style.setProperty("--metric-width", `${ratio}%`);
    track.append(fill);
    const scope = el("p", "metric-scope", item.scope || item.secondary || "");
    if (item.secondary && item.scope) scope.append(document.createTextNode(` · ${item.secondary}`));
    card.append(heading, value, track, scope);
    section.append(card);
  }
  root.append(section);
}

function renderGraph(study, view, root) {
  const graph = el("section", "relationship-view");
  const header = el("header", "view-heading");
  const title = el("h3", "view-title", view.label);
  const source = el("p", "view-source", view.source);
  header.append(title, source);
  const canvas = svg("svg", {class:"relationship-canvas", role:"group", "aria-label":view.label, viewBox:"0 0 920 280"});
  const defs = svg("defs");
  const marker = svg("marker", {id:`arrow-${study.id}-${view.id}`, viewBox:"0 0 8 8", refX:"7", refY:"4", markerWidth:"7", markerHeight:"7", orient:"auto"});
  marker.append(svg("path", {d:"M1 1.5 6 4 1 6.5", class:"arrowhead"}));
  defs.append(marker);
  canvas.append(defs);
  const groups = new Map();
  const count = view.groups.length;
  view.groups.forEach((group, index) => {
    const width = (880 - (count - 1) * 14) / count;
    const x = 20 + index * (width + 14);
    groups.set(group.id, {x, y:24, width, height:228});
    canvas.append(svg("rect", {x, y:24, width, height:228, rx:16, class:"scope-boundary"}), svg("text", {x:x+14, y:47, class:"scope-label"}, group.label));
  });
  const positions = new Map();
  for (const group of view.groups) {
    const members = view.nodes.filter(node => node.group === group.id);
    const box = groups.get(group.id);
    members.forEach((node, index) => {
      const x = box.x + 18;
      const y = 68 + index * Math.min(78, 130 / Math.max(1, members.length - 1 || 1));
      positions.set(node.id, {x, y, width:box.width-36, height:54});
    });
  }
  for (const edge of view.edges) {
    const a = positions.get(edge.from), b = positions.get(edge.to);
    if (!a || !b) continue;
    const x1 = a.x+a.width, y1 = a.y+a.height/2, x2 = b.x, y2 = b.y+b.height/2;
    const mid = (x1+x2)/2;
    const path = svg("path", {d:`M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`, class:`relationship ${edge.state}`, "data-edge":edge.id, "marker-end":`url(#arrow-${study.id}-${view.id})`});
    path.append(svg("title", {}, `${edge.label}. ${edge.limit}`));
    canvas.append(path);
    const label = svg("text", {x:mid, y:Math.min(y1,y2)-8, class:`relationship-label ${edge.state}`, "text-anchor":"middle"}, edge.label);
    canvas.append(label);
  }
  for (const node of view.nodes) {
    const box = positions.get(node.id);
    const group = svg("g", {class:"entity", role:"button", tabindex:"0", "data-node":node.id, transform:`translate(${box.x} ${box.y})`});
    group.append(svg("rect", {width:box.width, height:box.height, rx:10, class:"entity-surface"}));
    const icon = svg("g", {class:"entity-icon", transform:"translate(13 17)"});
    icon.append(drawEntityIcon(node.kind));
    group.append(icon, svg("text", {x:42, y:25, class:"entity-label"}, node.label), svg("text", {x:42, y:41, class:"entity-kind"}, node.kind));
    const select = () => selectItem({type:"node", study, view, node}, graph);
    group.addEventListener("click", select);
    group.addEventListener("keydown", event => { if (["Enter"," "].includes(event.key)) { event.preventDefault(); select(); } });
    canvas.append(group);
  }
  for (const edge of view.edges) {
    const hit = canvas.querySelector(`[data-edge="${CSS.escape(edge.id)}"]`);
    hit?.addEventListener("click", () => selectItem({type:"edge", study, view, edge}, graph));
  }
  const relationships = el("div", "relationship-list");
  relationships.setAttribute("role", "list");
  relationships.setAttribute("aria-label", `${view.label} relationships`);
  for (const edge of view.edges) {
    const button = el("button", "relationship-choice");
    button.type = "button";
    button.dataset.edgeTarget = edge.id;
    button.dataset.state = edge.state;
    button.dataset.operation = edge.operation;
    button.dataset.limit = edge.limit;
    button.setAttribute("aria-pressed", "false");
    button.setAttribute("aria-label", `${edge.label}. ${edge.state}. ${edge.limit}`);
    button.append(el("span", "", edge.label), el("small", "state " + edge.state, edge.state));
    button.addEventListener("click", () => selectItem({type:"edge", study, view, edge}, graph));
    relationships.append(button);
  }
  if (!view.edges.length) relationships.append(el("p", "empty-relationships", "No qualified transaction relationship is available in this reported scope."));
  const inspector = el("aside", "inspector");
  inspector.setAttribute("aria-live", "polite");
  inspector.append(el("h4", "", "Evidence inspector"), el("p", "", "Select an entity or relationship to inspect its evidence state."));
  graph.append(header, canvas, relationships, inspector);
  root.append(graph);
  return graph;
}

function selectItem(item, graph) {
  graph.querySelectorAll("[aria-pressed]").forEach(node => node.setAttribute("aria-pressed", "false"));
  graph.querySelectorAll(".relationship[data-selected]").forEach(node => node.removeAttribute("data-selected"));
  const inspector = graph.querySelector(".inspector");
  if (item.type === "node") {
    graph.querySelector(`[data-node="${CSS.escape(item.node.id)}"]`)?.setAttribute("aria-pressed", "true");
    inspector.replaceChildren(el("h4", "", item.node.label));
    inspector.append(fields([["Identity",item.node.id],["Scope",item.view.groups.find(group => group.id === item.node.group)?.label],
      ["Type",item.node.kind],["Evidence layer",item.study.evidenceLayer]]));
  } else {
    graph.querySelector(`[data-edge-target="${CSS.escape(item.edge.id)}"]`)?.setAttribute("aria-pressed", "true");
    graph.querySelector(`[data-edge="${CSS.escape(item.edge.id)}"]`)?.setAttribute("data-selected", "");
    inspector.replaceChildren(el("h4", "", item.edge.label));
    inspector.append(fields([["Relationship ID",item.edge.id],["State",item.edge.state],
      ["Operation",item.edge.operation],["Conclusion limit",item.edge.limit]]));
  }
}

function fields(rows) {
  const list = el("dl", "field-list");
  for (const [label, value] of rows) list.append(el("dt", "", label), el("dd", "", value));
  return list;
}

function setupReplay(root, stage) {
  const controls = el("section", "replay-controls");
  const label = el("div");
  label.append(el("strong", "", "Evidence admission walkthrough"),
    el("span", "", "The steps illustrate evidence admission. Review the source scope for supported timing."));
  const transport = el("div", "transport");
  const status = el("p");
  status.setAttribute("role", "status");
  status.dataset.replayStatus = "";
  const positions = new Map();
  let timer;
  const graph = () => stage.firstElementChild;

  function pause() {
    window.clearInterval(timer);
    timer = undefined;
  }

  function activeEdges() {
    return [...stage.querySelectorAll(".relationship")];
  }

  function paint() {
    const edges = activeEdges();
    const position = positions.get(graph());
    status.textContent = position === undefined
      ? (edges.length ? "No relationship admitted" : "No qualified relationship is available in this scope")
      : "Evidence view " + (position + 1) + " of " + edges.length + " · " + edges[position].querySelector("title").textContent;
  }

  function step() {
    const edges = activeEdges();
    if (edges.length) {
      const position = ((positions.get(graph()) ?? -1) + 1) % edges.length;
      positions.set(graph(), position);
      if (position === 0) edges.forEach(edge => edge.removeAttribute("data-admitted"));
      edges[position].setAttribute("data-admitted", "");
    }
    paint();
  }

  const start = () => {
    if (timer || !activeEdges().length) return;
    step();
    timer = window.setInterval(step, 1300);
  };
  const restart = () => { positions.delete(graph()); step(); };
  for (const [caption, action] of [["Play", start], ["Pause", pause], ["Restart", restart], ["Step", step]]) {
    const button = el("button", "", caption);
    button.type = "button";
    button.addEventListener("click", action);
    transport.append(button);
  }
  controls.append(label, transport, status);
  root.append(controls);
  paint();
  window.addEventListener("pagehide", pause);
  return {pause, paint};
}

function renderStudy(study, root) {
  const heading = el("header", "study-heading");
  const scope = el("div");
  scope.append(el("p", "eyebrow", study.evidenceLayer), el("h2", "", "Evidence relationships"), el("p", "", study.question));
  heading.append(scope);
  root.append(heading);
  renderMeasurements(study, root);
  const gaps = el("details", "limits");
  const gapList = el("ul");
  gapList.append(...study.gaps.map(gap => el("li", "", gap)));
  gaps.append(el("summary", "", "Measurement and evidence limits"), gapList);
  const selector = el("nav", "view-selector");
  selector.setAttribute("aria-label", study.title + " investigation scopes");
  const stage = el("div", "view-stage");
  root.append(gaps, selector, stage);
  const graphs = new Map();
  function show(view) {
    if (!graphs.has(view.id)) graphs.set(view.id, renderGraph(study, view, stage));
    stage.replaceChildren(graphs.get(view.id));
  }

  show(study.views[0]);
  const replay = setupReplay(root, stage);
  study.views.forEach((view, index) => {
    const button = el("button", "", view.label);
    button.type = "button";
    button.setAttribute("aria-pressed", String(index === 0));
    button.addEventListener("click", () => {
      replay.pause();
      for (const control of selector.children) control.setAttribute("aria-pressed", String(control === button));
      show(view);
      replay.paint();
    });
    selector.append(button);
  });
  const conclusion = el("aside", "conclusion");
  conclusion.append(el("strong", "", "Defensive interpretation"), el("p", "", study.conclusion));
  root.append(conclusion);
}

for (const container of document.querySelectorAll("[data-trend-investigation]")) {
  const root = container.querySelector("[data-trend-interactive]");
  const url = new URL("../../data/investigations/trends/" + container.dataset.trendInvestigation + ".json", import.meta.url);
  fetch(url).then(response => {
    if (!response.ok) throw new Error("Investigation data unavailable");
    return response.json();
  }).then(study => {
    if (study.id !== container.dataset.trendInvestigation) throw new Error("Investigation route mismatch");
    renderStudy(study, root);
    root.hidden = false;
    container.dataset.ready = "true";
  }).catch(error => console.warn("Evidence relationships unavailable.", error));
}
