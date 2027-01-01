import {mountPresentation} from "./investigations/presentation.mjs";
import {element} from "./behavior-graph.mjs";
import {observationRoutes, observedRelationship} from "./attack-chain-lesson.mjs";

const url = (href, name) => Object.assign(element("a", "", name), {href});
const option = (value, label) => Object.assign(element("option", "", label), {value});

const roles = {
  reported: "Reported observation",
  potential: "Candidate telemetry",
  corroboration: "Required corroboration"
};

export function directMappingFits(profile, row, annotation, lesson) {
  const binding = lesson.annotationEdges?.[annotation];
  return row.directAnnotations?.includes(annotation) && binding === (profile.edge || profile.relationship);
}

export function investigationContexts(profiles, terrain, lesson, records, surfaces) {
  const modelIds = new Set(terrain.routes.map(route => route.id));
  const views = new Map(profiles.map(profile => [profile.id, {
    ...profile, group: modelIds.has(profile.id) ? "Routes and optional context" : "Reported procedures"
  }]));
  for (const route of observationRoutes(lesson, records, surfaces)) {
    for (const edge of route.edges) {
      const record = records.get(edge.evidence[0]);
      const id = record.id + "/" + edge.relationship;
      if (views.has(id)) continue;
      const observation = edge.instruction;
      const relationship = observedRelationship(record, edge.relationship);
      const capability = edge.state === "sample-capability";
      const basis = capability ? "Sample capability" :
        edge.state === "reported" ? "Responder-reported observation" : "Responder attribution";
      const directAnnotations = edge.state === "reported" ?
        Object.keys(lesson.annotationEdges || {}).filter(id => lesson.annotationEdges[id] === edge.relationship) : [];
      views.set(id, {
        id, label: record.source + " · " + edge.label,
        group: capability ? "Sample evidence" : "Reported procedures",
        basis, view: observation.type === "process" ? "endpoint" : "resource",
        host: observation.from, anchor: observation.type === "process" ? observation.to : observation.operation,
        ...(!capability && observation.type !== "process" ? {resource: observation.to} : {}),
        limit: observation.limit, relationship: edge.relationship,
        rows: [{
          id: "observation", family: observation.type === "process" ? "Process activity" :
            surfaces.get(relationship.surfaces[0]?.id) || "Reported procedure",
          label: edge.label, basis,
          operation: observation.operation + ". " + observation.result,
          attribution: relationship.procedure?.principalOrProcess || "Use the case source to establish a scoped actor-to-operation join.",
          outcome: relationship.procedure?.independentOutcome || observation.limit,
          records: [record.id], directAnnotations
        }]
      });
    }
  }
  return views;
}

function openEvidence(fragment = location.hash) {
  const target = document.getElementById(fragment.slice(1));
  for (let node = target; node; node = node.parentElement) {
    if (node.tagName === "DETAILS") node.open = true;
  }
}

function tile(label, text, className = "") {
  const node = element("div", "chain-investigation-tile " + className);
  node.append(element("span", "", label), element("strong", "", text));
  return node;
}

function factList(fields) {
  const list = element("dl", "chain-investigation-facts");
  for (const [label, claim] of fields) {
    const pair = element("div", "");
    pair.append(element("dt", "", label), element("dd", "", claim));
    list.append(pair);
  }
  return list;
}

function disclosure(title, ...content) {
  const details = element("details", "study-disclosure");
  details.append(element("summary", "", title), ...content);
  return details;
}

function entityBoard(profile) {
  const board = element("div", "chain-investigation-entities");
  board.dataset.investigationView = profile.view;
  const host = element("section", "chain-investigation-boundary");
  host.append(element("h3", "", profile.host));

  if (profile.view === "endpoint") {
    const tree = element("ul", "chain-investigation-tree");
    const start = element("li", "");
    const anchor = tile("Focus", profile.anchor, "chain-investigation-anchor");
    if (profile.parent) {
      start.append(tile("Reported launcher", profile.parent.label));
      const branch = element("ul", "");
      const child = element("li", "");
      child.append(element("span", "chain-investigation-relation", profile.parent.relation),
        anchor, element("p", "chain-investigation-note", profile.parent.note));
      branch.append(child);
      start.append(branch);
    } else {
      start.append(anchor);
    }
    if (profile.children?.length) {
      const branches = element("ul", "");
      for (const item of profile.children) {
        const child = element("li", "");
        child.append(element("span", "chain-investigation-relation", item.relation),
          tile("Process activity", item.label), element("p", "chain-investigation-note", item.note));
        branches.append(child);
      }
      start.append(branches);
    }
    tree.append(start);
    host.append(tree);
  } else {
    host.append(tile(profile.view === "session" ? "Session or transfer" : "Operation", profile.anchor,
      "chain-investigation-anchor"));
    if (profile.resource) host.append(tile("Resource in scope", profile.resource));
  }

  if (profile.view === "session") {
    const origin = element("section", "chain-investigation-boundary chain-investigation-origin");
    origin.append(element("h3", "", "Client boundary"), tile("Origin context", profile.context));
    const connector = element("span", "chain-investigation-boundary-link",
      profile.id.includes("/") ? "Attributed connection" : "Modeled connection");
    board.append(origin, connector);
  }
  board.append(host);
  return board;
}

function mount(root) {
  const workbench = root.querySelector("[data-investigation]");
  const find = selector => workbench.querySelector(selector);
  const chooser = find("[data-investigation-context]");
  const scope = find("[data-investigation-scope]");
  const canvas = find("[data-investigation-canvas]");
  const inspector = find("[data-investigation-inspector]");
  const heading = find("#ransomware-inspector-title");
  const announcement = find("[data-investigation-status]");
  const lesson = JSON.parse(root.dataset.learning);
  const series = JSON.parse(root.closest(".study-article").querySelector("[data-evolution]").dataset.model);
  const records = new Map(series.editions[series.manifest.current].records.map(record => [record.id, record]));
  const surfaces = new Map(series.manifest.surfaces.map(surface => [surface.id, surface.label]));
  const profiles = investigationContexts(JSON.parse(root.dataset.chainInvestigation),
    JSON.parse(root.dataset.terrainStudy), lesson, records, surfaces);
  const groups = new Map();
  const controls = new Map();
  const parameters = new URL(location.href).searchParams;
  const saved = history.state?.ransomwareInvestigation;
  let profile;
  let observation;

  for (const view of profiles.values()) {
    if (!groups.has(view.group)) {
      const group = element("optgroup");
      group.label = view.group;
      groups.set(view.group, group);
      chooser.append(group);
    }
    groups.get(view.group).append(option(view.id, view.label));
  }

  function pivots(row) {
    const result = element("div", "chain-investigation-pivots");
    if (profile.basis === "Modeled route") return result;
    for (const id of row.records) {
      const references = root.querySelectorAll('.study-disclosure [data-lesson-catalog="' + id + '"]');
      for (const reference of references) {
        const annotation = reference.dataset.annotation;
        const assessment = reference.dataset.assessment;
        if (assessment === "direct" && !directMappingFits(profile, row, annotation, lesson)) continue;
        const mapping = reference.querySelector("[data-annotation-copy]").cloneNode(true);
        const title = mapping.querySelector(".lesson-catalog-title strong");
        const detail = mapping.querySelector("[data-catalog-detail]");
        title.prepend(element("span", "chain-investigation-assessment",
          assessment === "direct" ? "Direct catalog mapping" : assessment + " catalog context"));
        if (assessment !== "direct") {
          detail.prepend(element("p", "chain-investigation-note",
            "This is a related investigation lead. Its applicability to the selected procedure remains limited."));
        }
        const exactPlacement = detail.querySelector(".lesson-fields dd a");
        if (assessment === "direct" && exactPlacement) {
          title.append(" · ", url(exactPlacement.href, "Open exact placement"));
        }
        mapping.append(disclosure("Mapping evidence and detector scope", detail));
        result.append(mapping);
      }
    }
    return result;
  }

  function provenance(row) {
    const entries = element("ul", "terrain-evidence-links");
    const producers = element("div", "chain-investigation-producers");
    for (const id of row.records) {
      const record = records.get(id);
      const relationship = observedRelationship(record, profile.relationship);
      const entry = element("li", "");
      entry.append(url("#" + record.anchor, id + " · Evidence record"), " · ",
        url(record.sourceUrl, record.source + " source"));
      entries.append(entry);
      if (!relationship) continue;
      const claims = relationship.surfaces.filter(item => item.kind !== "reviewed-detector").map(item => [
        (roles[item.kind] || item.kind) + " · " + surfaces.get(item.id), item.note
      ]);
      if (claims.length) {
        producers.append(element("h5", "", id), factList(claims));
      }
    }
    return [entries, ...(producers.childElementCount ?
      [disclosure("Source producers and evidence roles", producers)] : [])];
  }

  function applySelection(row, fromBoard = false) {
    observation = row.id;
    const button = controls.get(row.id);
    for (const [id, control] of controls) control.setAttribute("aria-pressed", String(id === row.id));
    heading.textContent = row.label;
    const placements = pivots(row);
    const back = element("button", "behavior-canvas-control chain-investigation-return", "Return to observation");
    back.type = "button";
    back.addEventListener("click", () => button.focus());
    inspector.replaceChildren(element("p", "chain-investigation-basis", row.basis),
      factList([
        ["Native operation", row.operation],
        ["Attribution", row.attribution],
        ["Independent resource outcome", row.outcome]
      ]),
      element("h4", "", "Detection Chokepoints"),
      placements.childElementCount ? placements : element("p", "chain-investigation-note",
        "No reviewed catalog placement is bound to the selected record and operation."),
      element("h4", "", "Source evidence"), ...provenance(row),
      back);
    announcement.textContent = row.label + ". " + row.basis + ".";
    if (fromBoard && matchMedia("(max-width: 780px)").matches) {
      heading.focus({preventScroll: true});
      heading.scrollIntoView({block: "start", behavior: "instant"});
    }
  }

  function draw(view, requested) {
    profile = view;
    chooser.value = profile.id;
    scope.replaceChildren(element("p", "chain-investigation-basis", profile.basis),
      element("p", "", profile.limit));
    const board = entityBoard(profile);
    const activity = element("div", "chain-investigation-activity");
    activity.append(element("h3", "", profile.view === "endpoint" ? "Same-host observations and checks" :
      "Resource observations and checks"));
    canvas.replaceChildren(board, activity);
    canvas.dataset.investigationScope = profile.id;
    controls.clear();

    const groups = new Map();
    for (const row of profile.rows) {
      if (!groups.has(row.family)) {
        const block = element("section", "chain-investigation-lane");
        block.dataset.activityFamily = row.family;
        block.append(element("h4", "", row.family));
        if (row.family === "Independent resource check") canvas.append(block);
        else activity.append(block);
        groups.set(row.family, block);
      }
      const button = element("button", "chain-investigation-observation");
      button.type = "button";
      button.dataset.investigationRow = row.id;
      button.setAttribute("aria-controls", "ransomware-evidence-inspector");
      button.append(element("strong", "", row.label), element("span", "", row.basis));
      button.addEventListener("click", () => applySelection(row, true));
      groups.get(row.family).append(button);
      controls.set(row.id, button);
    }
    applySelection(profile.rows.find(row => row.id === requested) || profile.rows[0]);
  }

  chooser.addEventListener("change", () => draw(profiles.get(chooser.value)));
  workbench.querySelector('a[href="#ttp-overlap-title"]').addEventListener("click", () => openEvidence("#ttp-overlap-title"));
  inspector.addEventListener("click", event => {
    const link = event.target.closest("a[href]");
    if (!link || !new URL(link.href).pathname.includes("/chokepoints/")) return;
    history.replaceState({...history.state, ransomwareInvestigation:{context:profile.id, observation}}, "");
  });
  const context = profiles.get(saved?.context || parameters.get("context"));
  draw(context || profiles.values().next().value, saved?.observation || parameters.get("observation"));
  if (context) {
    const supporting = workbench.closest("[data-supporting-investigation]");
    if (supporting) supporting.open = true;
  }
  mountPresentation(workbench);
  workbench.hidden = false;
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-chain-investigation]")) mount(root);
  openEvidence();
  window.addEventListener("hashchange", () => openEvidence());
}
