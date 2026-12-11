import {drawEntityIcon} from "./entity-icons.mjs";
import {createTerrainIllustration} from "./terrain-illustration.mjs";
import {studyRelations} from "./study-relations.mjs";
import {disclosure, el, facts} from "./view.mjs";
import {mountPresentation} from "./presentation.mjs";

const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attributes, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  if (text) node.textContent = text;
  return node;
}

function endpointLayout(example, mobile, compact) {
  const targets = new Set(example.relationships.map(edge => edge.to));
  const children = new Map();
  for (const {from, to} of example.relationships) {
    if (!children.has(from)) children.set(from, []);
    children.get(from).push(to);
  }
  const roots = example.entities.filter(entity => !targets.has(entity.id)).map(entity => entity.id);
  const forest = window.d3.hierarchy(null, id => id === null ? roots : children.get(id));
  const width = mobile ? 352 : compact ? 510 : 565;
  const boxHeight = mobile ? 47 : compact ? 34 : 44;
  const pitch = mobile ? 52 : compact ? 42 : 55;
  const columns = mobile ? 100 : compact ? 112 : 118;
  const boxes = [];
  forest.eachBefore(({data, depth}) => {
    if (!depth) return;
    const x = 14 + (depth - 1) * (mobile ? 24 : compact ? 26 : 31);
    const y = (compact ? 33 : 38) + boxes.length * pitch;
    boxes.push({id:data, x, y, width:width - columns - x, height:boxHeight});
  });
  if (new Set(boxes.map(box => box.id)).size !== example.entities.length) throw new Error("Endpoint evidence has no scoped hierarchy");
  const positions = new Map(boxes.map(box => [box.id, box]));
  const edges = example.relationships.map(edge => {
    const source = positions.get(edge.from);
    const destination = positions.get(edge.to);
    const x = source.x + 12;
    const y = destination.y + destination.height / 2;
    return [{x, y:source.y + source.height}, {x, y}, {x:destination.x, y}];
  });
  const height = boxes.at(-1).y + boxHeight + 7;
  return {width, height, boxes, edges, groups:[{x:4, y:4, width:width - 8, height:height - 8, label:example.host}]};
}

function fitLabel(text, width, characterWidth) {
  const available = Math.max(2, Math.floor(width / characterWidth));
  return text.length <= available ? text : text.slice(0, available - 1).trimEnd() + "…";
}

function renderGraph(container, example, small, compact, choose) {
  const graphId = "study-arrow-" + example.id;
  const layout = example.view === "endpoint" ? endpointLayout(example, small, compact)
    : example.positions[small ? "mobile" : compact ? "compact" : "desktop"];
  const canvas = svg("svg", {viewBox:"0 0 " + layout.width + " " + layout.height,
    class:"study-evidence-graph", role:"group", "aria-label":example.graphLabel, width:layout.width, height:layout.height});
  const definitions = svg("defs", {});
  const arrow = svg("marker", {id:graphId, viewBox:"0 0 8 8", refX:7, refY:4,
    markerWidth:8, markerHeight:8, orient:"auto", markerUnits:"userSpaceOnUse"});
  arrow.append(svg("path", {d:"M1 1 6 4 1 7", class:"study-arrow"}));
  definitions.append(arrow);
  canvas.append(definitions);
  for (const group of layout.groups) {
    canvas.append(svg("rect", {x:group.x,y:group.y,width:group.width,height:group.height,rx:9,class:"study-scope"}),
      svg("text", {x:group.x+8,y:group.y+15,class:"study-scope-label"}, fitLabel(group.label, group.width-16, 6)));
    canvas.lastElementChild.append(svg("title", {}, group.label));
  }
  for (const [index, edge] of example.relationships.entries()) {
    const sections = Array.isArray(layout.edges[index][0]) ? layout.edges[index] : [layout.edges[index]];
    for (const [sectionIndex, section] of sections.entries()) {
      const points = section.map(point => point.x + "," + point.y).join(" ");
      const path = svg("polyline", {points, class:"study-relationship", "data-record":edge.evidence});
      if (sectionIndex === sections.length - 1) path.setAttribute("marker-end","url(#" + graphId + ")");
      path.append(svg("title", {}, studyRelations[edge.type][0] + " · " + edge.evidence));
      canvas.append(path);
    }
  }
  const entities = new Map(example.entities.map(entity => [entity.id,entity]));
  for (const box of layout.boxes) {
    const entity = entities.get(box.id);
    const item = svg("g", {transform:"translate(" + box.x + " " + box.y + ")", role:"button", tabindex:0,
      "data-study-entity":entity.id, "aria-pressed":"false", "aria-label":entity.label + " · " + entity.qualifier});
    const icon = svg("g", {transform:"translate(8 " + (box.height / 2 - 8) + ")", class:"study-entity-icon"});
    icon.append(drawEntityIcon(entity.kind));
    item.append(svg("rect",{width:box.width,height:box.height,rx:7,class:"study-entity-box"}), icon,
      svg("text",{x:30,y:box.height/2-2,class:"study-entity-name"}, fitLabel(entity.label, box.width-36, 7)),
      svg("text",{x:30,y:box.height/2+11,class:"study-entity-qualifier"}, fitLabel(entity.qualifier, box.width-36, 6)),
      svg("title", {}, entity.label + " · " + entity.qualifier));
    const select = () => choose(entity.record, item);
    item.addEventListener("click", select);
    item.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        select();
      }
    });
    canvas.append(item);
  }
  container.replaceChildren(canvas);
}

async function mount(root) {
  const slug = root.dataset.studyInvestigation;
  const series = JSON.parse(root.closest(".study-article").querySelector("[data-evolution]").dataset.model);
  const edition = series.manifest.current;
  const records = new Map(series.editions[edition].records.map(record => [record.id,record]));
  const response = await fetch(new URL("../../data/investigations/chains/" + slug + ".json", import.meta.url));
  if (!response.ok) throw new Error("Evidence geometry unavailable");
  const {canonicalEdition, cases} = await response.json();
  if (canonicalEdition !== edition || cases.some(item => item.records.some(({id}) => !records.has(id)))) {
    throw new Error("Evidence geometry needs the current canonical edition");
  }
  if (cases.some(item => item.view === "endpoint") && !window.d3?.hierarchy) {
    if (document.readyState !== "complete") await new Promise(resolve => window.addEventListener("load", resolve, {once:true}));
    if (!window.d3?.hierarchy) throw new Error("Endpoint layout unavailable");
  }

  const find = selector => root.querySelector(selector);
  const chooser = find("[data-study-case]");
  const density = find("[data-study-density]");
  const heading = find("[data-study-heading]");
  const intro = find("[data-study-scope]");
  const evidence = find("[data-study-records]");
  const inspector = find("[data-study-inspector]");
  const canvas = find("[data-study-graph]");
  const workspace = find("[data-investigation-workspace]");
  const relationships = find("[data-study-relationships]");
  const relationshipList = find("[data-study-relationship-list]");
  const mobile = matchMedia("(max-width: 1020px)");
  const compact = () => !mobile.matches && density.value === "compact";
  const saved = new Map();
  let example;
  let selected;
  let selectedEntity;
  let origin;
  chooser.append(...cases.map(item => new Option(item.title,item.id)));
  const lifecycle = new AbortController();
  if (slug === "infostealers" || slug === "aitm") {
    const illustration = createTerrainIllustration(slug, lifecycle.signal);
    find("[data-study-art]").append(illustration.disclosure);
    window.addEventListener("pagehide", illustration.pause);
  }

  function revealCanonical(anchor) {
    find("dialog").close();
    for (let node = document.getElementById(anchor); node; node = node.parentElement) {
      if (node instanceof HTMLDetailsElement) node.open = true;
    }
  }

  function select(id, control, entityId = control?.dataset.studyEntity) {
    selected = id;
    selectedEntity = entityId;
    origin = control;
    saved.set(example.id, {id, entityId});
    const canonical = records.get(id);
    const label = example.records.find(item => item.id === id).basis;
    const record = canonical.procedure;
    const entity = example.entities.find(item => item.id === selectedEntity);
    const reference = el("a", "Open canonical record " + id);
    reference.href = "#" + canonical.anchor;
    reference.addEventListener("click", () => revealCanonical(canonical.anchor));
    heading.textContent = canonical.objective;
    inspector.replaceChildren(el("p", label + " · Native instance records unavailable"),
      facts([...(entity ? [["Entity",entity.label + " · " + entity.qualifier]] : []),["Source",canonical.source],["Locator",canonical.locator],["Case",canonical.case],
        ["Observation window",canonical.observationWindow],["Relationship",canonical.relationships[0].id],
        ["Operation",record.bridge],["Reported result",record.operationResult],
        ["Independent outcome",record.independentOutcome],["Evidence limit",record.evidenceLimit]]),
      disclosure("Candidate telemetry and joins", facts(record.nativeTelemetry.map(item => [item.surface,item.producerAndJoin]))), reference);
    for (const button of evidence.querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.studyRecord === selected));
    }
    for (const node of canvas.querySelectorAll("[data-study-entity]")) {
      const item = example.entities.find(entity => entity.id === node.dataset.studyEntity);
      node.setAttribute("aria-pressed", String(item.record === id && (!selectedEntity || selectedEntity === item.id)));
    }
  }

  function draw() {
    const focused = document.activeElement?.dataset.studyEntity;
    const position = [canvas.scrollLeft, canvas.scrollTop];
    renderGraph(canvas, example, mobile.matches, compact(), select);
    const control = focused && canvas.querySelector('[data-study-entity="' + CSS.escape(focused) + '"]');
    select(selected, control || (origin?.isConnected ? origin : chooser), selectedEntity);
    canvas.scrollTo(...position);
    control?.focus?.({preventScroll:true});
  }

  function changeScope() {
    example = cases.find(item => item.id === chooser.value);
    const reference = find("[data-study-reference]");
    reference.href = example.referenceAnchor;
    intro.replaceChildren(el("strong", example.title + " · " + example.basis), el("p", example.question), el("p", example.limit));
    evidence.replaceChildren(...example.records.map(({id}) => {
      const button = el("button",records.get(id).objective);
      button.type = "button";
      button.dataset.studyRecord = id;
      button.addEventListener("click", () => select(id, button));
      return button;
    }));
    const previous = saved.get(example.id);
    selected = previous?.id || example.records[0].id;
    selectedEntity = previous?.entityId;
    relationships.hidden = !example.relationships.length;
    relationshipList.replaceChildren(...example.relationships.map(edge => {
      const from = example.entities.find(entity => entity.id === edge.from);
      const to = example.entities.find(entity => entity.id === edge.to);
      const button = el("button", from.label + " → " + to.label + " · " + studyRelations[edge.type][0] + " · " + edge.evidence);
      button.type = "button";
      button.addEventListener("click", () => select(edge.evidence, button, to.id));
      const item = el("li");
      item.append(button);
      return item;
    }));
    origin = chooser;
    draw();
  }

  function syncDensity() {
    density.parentElement.hidden = mobile.matches;
    if (example) draw();
  }
  const views = find("[data-study-views]");
  views.addEventListener("click", event => {
    const control = event.target.closest("[data-study-view]");
    if (!control) return;
    const value = control.dataset.studyView;
    workspace.dataset.studyView = value;
    for (const button of views.children) button.setAttribute("aria-pressed", String(button === control));
    find("[data-study-events]").open = value === "evidence";
    find("[data-study-details]").open = value !== "graph";
  });
  find("[data-study-return]").addEventListener("click", () => {
    if (!origin?.isConnected || !origin.getClientRects().length) origin = chooser;
    origin.focus();
  });
  find("[data-study-reference]").addEventListener("click", () => revealCanonical(example.referenceAnchor.slice(1)));
  mountPresentation(root);
  chooser.addEventListener("change", changeScope);
  density.addEventListener("change", syncDensity);
  mobile.addEventListener("change", syncDensity);
  syncDensity();
  changeScope();
  root.hidden = false;
  root.dataset.ready = "true";
}

for (const root of document.querySelectorAll("[data-study-investigation]")) {
  mount(root).catch(error => console.warn("Study investigation unavailable.", error));
}
