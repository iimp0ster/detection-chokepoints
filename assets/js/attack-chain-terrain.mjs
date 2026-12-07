import {element} from "./behavior-graph.mjs";
import {createLensGraph, projectTrace} from "./lens-graph.mjs";

export function routeProjection(route) {
  return projectTrace(route.nodes.map(node => ({...node, key: "node:" + node.id})),
    route.edges.map(edge => ({...edge, key: "edge:" + edge.id, kind: "resource_access"})),
    {trace: route.label});
}

function openEvidence() {
  const target = document.getElementById(location.hash.slice(1));
  if (!target) return;
  if (target.tagName === "DETAILS") target.open = true;
  for (let ancestor = target.parentElement; ancestor; ancestor = ancestor.parentElement)
    if (ancestor.tagName === "DETAILS") ancestor.open = true;
}

function mount(root) {
  const data = JSON.parse(root.dataset.terrainStudy);
  const find = selector => root.querySelector(selector);
  const chooser = find("[data-terrain-route]");
  const heading = find("[data-terrain-inspector-title]");
  const body = find("[data-terrain-inspector]");
  const status = find("[data-terrain-status]");
  let route = data.routes[0];
  let selection = "edge:" + route.edges[0].id;
  const describe = key => {
    const edge = route.edges.find(item => "edge:" + item.id === key);
    return {visibility: "contextual", mark: "", label: edge ? edge.requirement + " · " + edge.state : "Terrain entity"};
  };

  const graph = createLensGraph(root, {
    onSelect: choose,
    onDraw() {
      graph.update(selection, describe);
      for (const button of root.querySelectorAll("button[data-edge-id]")) {
        const edge = route.edges.find(item => item.id === button.dataset.edgeId);
        button.dataset.terrainRole = edge.requirement;
        button.querySelector("small").prepend(element("span", "terrain-role", edge.requirement + " · "));
      }
    }
  });

  function choose(key, moveFocus = false) {
    selection = key;
    const edge = route.edges.find(item => "edge:" + item.id === key);
    if (edge) {
      const template = find('template[data-terrain-detail="' + route.id + '/' + edge.id + '"]');
      heading.textContent = edge.label;
      body.replaceChildren(template.content.cloneNode(true));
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

  function render() {
    route = data.routes.find(item => item.id === chooser.value);
    find("[data-terrain-objective]").textContent = route.objective + ".";
    find("[data-terrain-starting]").textContent = route.starting;
    find("[data-terrain-limit]").textContent = route.limitation;
    selection = "edge:" + route.edges[0].id;
    graph.replace(routeProjection(route));
    choose(selection);
  }

  find("[data-terrain-controls]").hidden = false;
  find("[data-terrain-canvas]").hidden = false;
  chooser.addEventListener("change", render);
  find("[data-inspector-jump]").addEventListener("click", () => heading.focus());
  render();
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-terrain-study]")) mount(root);
  openEvidence();
  window.addEventListener("hashchange", openEvidence);
}
