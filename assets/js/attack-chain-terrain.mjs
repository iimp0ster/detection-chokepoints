import {element} from "./behavior-graph.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";
import {learningController} from "./attack-chain-lesson.mjs";

// These labels group entities on an existing platform without joining evidence.
const boundaries = {
  "share-encrypt": {"Network file service": ["share-context", "share-files"]},
  "local-encrypt": {"Endpoint": ["local-context", "local-files"]},
  "directory-persistence": {"Tenant directory": ["directory", "account"]},
  "esxi-native": {"ESXi host": ["session", "program"]},
  "esxi-admission": {"ESXi host": ["staged", "decision"]},
  "proxmox-management": {"Proxmox management plane": ["principal", "console"]},
  "windows-collection": {"Windows endpoint": ["runtime", "browser", "archive"]},
  "macos-collection": {"macOS endpoint": ["collector", "store"]},
  "onprem-policy": {"Directory": ["authority", "policy", "assignment"]}
};

export function routeProjection(route) {
  const groups = new Map(Object.entries(boundaries[route.id] || {}).flatMap(
    ([label, members]) => members.map(id => [id, label])));
  return projectTrace(route.nodes.map(node => ({...node, key: "node:" + node.id, boundary: groups.get(node.id)})),
    route.edges.map(edge => ({...edge, key: "edge:" + edge.id, kind: "resource_access"})),
    {trace: route.label, ...Object.fromEntries(route.edges.filter(edge => edge.group).map(edge => [edge.group, edge.label]))});
}

function openEvidence() {
  const target = document.getElementById(location.hash.slice(1));
  if (!target) return;
  if (target.tagName === "DETAILS") target.open = true;
  for (let ancestor = target.parentElement; ancestor; ancestor = ancestor.parentElement)
    if (ancestor.tagName === "DETAILS") ancestor.open = true;
}

function placeControls(root) {
  const graph = root.querySelector(".behavior-graph");
  const controls = element("details", "terrain-diagram-controls");
  controls.append(element("summary", "", "Diagram controls"),
    graph.querySelector(".behavior-toolbar"), graph.querySelector(".behavior-navigation"));
  graph.append(controls);
}

function mount(root) {
  placeControls(root);
  const data = JSON.parse(root.dataset.terrainStudy);
  const find = selector => root.querySelector(selector);
  const chooser = find("[data-terrain-route]");
  const lesson = root.dataset.learning ? learningController(root, JSON.parse(root.dataset.learning)) : null;
  const routes = [...data.routes, ...(lesson?.observations || [])];
  if (lesson?.observations.length) {
    const choices = element("optgroup");
    choices.label = "More procedural evidence";
    for (const route of lesson.observations)
      choices.append(Object.assign(element("option", "", route.label), {value: route.id}));
    chooser.append(choices);
  }
  const heading = find("[data-terrain-inspector-title]");
  const body = find("[data-terrain-inspector]");
  const status = find("[data-terrain-status]");
  const compare = find("[data-terrain-compare]");
  let route = data.routes[0];
  let selection = "edge:" + route.edges[0].id;
  const describe = key => {
    const edge = route.edges.find(item => "edge:" + item.id === key);
    if (lesson) return lesson.describe(route, edge);
    return {visibility: "contextual", mark: "", label: edge ? edge.requirement + " · " + edge.state : "Terrain entity"};
  };

  const graph = createLensGraph(root, {
    terrainTraversal: true,
    onSelect: choose,
    onDraw() {
      graph.update(selection, describe);
      for (const button of root.querySelectorAll("button[data-edge-id]")) {
        const edge = route.edges.find(item => item.id === button.dataset.edgeId);
        button.dataset.terrainRole = edge.requirement;
        const role = edge.requirement === "verification" ? "Outcome check" :
          edge.group ? "Observation" : edge.requirement;
        button.querySelector("small").prepend(element("span", "terrain-role", role));
      }
    }
  });

  function choose(key, moveFocus = false) {
    selection = key;
    const edge = route.edges.find(item => "edge:" + item.id === key);
    if (edge) {
      heading.textContent = edge.label;
      if (lesson) {
        body.replaceChildren(...lesson.render(route, edge, choose, restore => {
          choose(selection);
          body.querySelector(restore)?.focus({preventScroll: true});
        }));
      } else {
        const template = find('template[data-terrain-detail="' + route.id + '/' + edge.id + '"]');
        body.replaceChildren(template.content.cloneNode(true));
      }
      status.textContent = edge.label + ". " + edge.requirement + ". " + edge.state + ".";
    } else {
      const node = route.nodes.find(item => "node:" + item.id === key);
      if (!node) return;
      heading.textContent = node.name;
      const links = element("ul", "terrain-evidence-links");
      for (const relationship of route.edges.filter(item => [item.from, item.to].includes(node.id))) {
        const row = element("li");
        const control = element("button", "", relationship.label);
        control.type = "button";
        control.addEventListener("click", () => choose("edge:" + relationship.id, true));
        row.append(control);
        links.append(row);
      }
      body.replaceChildren(element("p", "", node.description), links);
      status.textContent = node.name + ". " + node.typeLabel + ".";
    }
    graph.update(selection, describe);
    if (moveFocus) heading.focus();
  }

  function render(preferred = "") {
    const selected = routes.find(item => item.id === chooser.value);
    route = lesson ? lesson.scope(selected, preferred) : selected;
    find("[data-terrain-objective]").textContent = selected.objective + ".";
    find("[data-terrain-starting]").textContent = selected.starting;
    find("[data-terrain-limit]").textContent = selected.limitation;
    const comparison = routes.find(item => item.id === selected.compareWith);
    compare.hidden = !comparison;
    compare.value = comparison?.id || "";
    compare.textContent = comparison ? "Compare: " + comparison.label : "";
    const valid = route.edges.some(edge => "edge:" + edge.id === selection
      || "node:" + edge.from === selection || "node:" + edge.to === selection);
    if (!valid) selection = "edge:" + route.edges[0].id;
    graph.replace(routeProjection(route));
    choose(selection);
  }

  find("[data-terrain-controls]").hidden = false;
  find("[data-terrain-canvas]").hidden = false;
  chooser.addEventListener("change", () => render(find("[data-terrain-report]")?.value));
  compare.addEventListener("click", () => {
    chooser.value = compare.value;
    render();
    chooser.focus();
  });
  lesson?.listen(render, () => choose(selection));
  find("[data-inspector-jump]").addEventListener("click", () => heading.focus());
  render();
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-terrain-study]")) mount(root);
  openEvidence();
  window.addEventListener("hashchange", openEvidence);
}
