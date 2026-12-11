import {drawGraphCanvas, element, positionBoundaryAnchor, SCALE_STEPS, scrollToGraphGroup} from "./behavior-graph.mjs";

let nextInstance = 0;

export function projectTrace(nodes, edges, groupTitles = {}) {
  const vertices = new Map(nodes.map(node => [node.id, {...node, links: []}]));
  const groups = new Map();
  return edges.map((edge, index) => {
    const groupId = edge.group || "trace";
    if (!groups.has(groupId)) groups.set(groupId, {id: groupId, heading: groupTitles[groupId] || "Behavioral trace"});
    const from = vertices.get(edge.from);
    const to = vertices.get(edge.to);
    const relationship = {...edge, from, to, index, group: groups.get(groupId)};
    from.links.push(relationship);
    to.links.push(relationship);
    return relationship;
  });
}

function revealAxis(rects, label, start, end, origin, size) {
  const first = Math.min(...rects.map(rect => rect[start]));
  const last = Math.max(...rects.map(rect => rect[end]));
  if (last - first > size) {
    return (label[start] + label[end]) / 2 - origin - size / 2;
  }
  return first < origin ? first - origin : Math.max(0, last - origin - size);
}

export function createLensGraph(root, {onSelect, onDraw, arrange, terrainTraversal = false}) {
  const find = selector => root.querySelector(selector);
  const canvas = find("[data-lens-canvas]");
  const viewport = find("[data-lens-viewport]");
  const groups = find("[data-lens-group]");
  const relationship = find("[data-lens-relationship]");
  const expand = find("[data-lens-expand]");
  const reveal = find("[data-lens-reveal]");
  const zoomButtons = [...root.querySelectorAll("[data-lens-zoom]")];
  const namespace = "lens-" + ++nextInstance;
  let edges = [];
  let graph;
  let scale = 0;
  let animateTrace = false;
  let compactScroll = [0, 0];
  let selectedEdge;
  let viewportHeight;

  function revealSelection(explicit = false) {
    const control = graph?.relationships.get(selectedEdge);
    if (!control) return;
    const label = control.button.querySelector(".behavior-connector-copy").getBoundingClientRect();
    const rects = [label, control.line.getBoundingClientRect(),
      graph.nodes.get(selectedEdge.from).getBoundingClientRect(),
      graph.nodes.get(selectedEdge.to).getBoundingClientRect()];
    const frame = viewport.getBoundingClientRect();
    viewport.scrollLeft += revealAxis(rects, label, "left", "right", frame.left + viewport.clientLeft, viewport.clientWidth);
    viewport.scrollTop += revealAxis(rects, label, "top", "bottom", frame.top + viewport.clientTop, viewport.clientHeight);
    if (explicit) {
      // The user requested a reveal. An expanded canvas can put the relationship
      // outside the document viewport even when it fits inside the graph.
      control.button.scrollIntoView({block: "nearest", inline: "nearest"});
      control.button.focus({preventScroll: true});
    }
  }

  function selectRelationship(edge) {
    onSelect(edge.key);
    if (reveal) revealSelection();
  }

  function draw() {
    if (!edges.length) return;
    const active = document.activeElement;
    const focusedItem = reveal && canvas.contains(active) ? active.dataset.item : null;
    const focusedNode = focusedItem && active.classList.contains("behavior-node");
    const next = drawGraphCanvas(canvas, viewport, edges, {
      namespace, scale, terrainTraversal, terrainSpacing: Boolean(arrange), relationshipTargets: true, lensCompact: true,
      onNode: node => onSelect(node.key),
      onEdge: selectRelationship
    });
    if (!next) return;
    graph = next;
    root.toggleAttribute("data-lens-zoomed", scale > 0);
    if (animateTrace) canvas.firstElementChild.classList.add("lens-trace-enter");
    animateTrace = false;
    groups.parentElement.hidden = graph.groups.length < 2;
    groups.replaceChildren(...graph.groups.map(({edges, group}) => option(edges[0].id, group.heading)));
    relationship.replaceChildren(option("", "Choose a relationship"), ...edges.map(edge => option(edge.id, edge.label)));
    find("[data-lens-scale]").textContent = Math.round(SCALE_STEPS[scale] * 100) + "%";
    for (const button of zoomButtons) {
      button.disabled = (button.dataset.lensZoom === "out" && scale === 0)
        || (button.dataset.lensZoom === "in" && scale === SCALE_STEPS.length - 1);
    }
    onDraw();
    const placeMarkers = () => {
      if (graph !== next) return;
      if (arrange) arrange(graph);
      else {
        for (const [edge, control] of graph.relationships) {
          if (edge.placement) positionBoundaryAnchor(control.line, control.anchor, control.button.parentElement, true);
        }
      }
      if (reveal) revealSelection();
    };
    placeMarkers();
    if (document.fonts.status !== "loaded") document.fonts.ready.then(placeMarkers);
    if (focusedItem) {
      const controls = focusedNode ? graph.nodes.values() : [...graph.relationships.values()].map(control => control.button);
      for (const button of controls) {
        if (button.dataset.item === focusedItem) {
          button.focus({preventScroll: true});
          break;
        }
      }
    }
  }

  function option(value, name) {
    const item = element("option", "", name);
    item.value = value;
    return item;
  }

  function navigate(id, group) {
    const edge = edges.find(item => item.id === id);
    const control = graph?.relationships.get(edge);
    if (!control) return;
    if (reveal) return selectRelationship(edge);
    if (group) scrollToGraphGroup(viewport, control.button.closest(".behavior-component"));
    else control.button.scrollIntoView({block: "nearest", inline: "nearest"});
    onSelect(edge.key);
  }

  relationship.addEventListener("change", () => navigate(relationship.value, false));
  groups.addEventListener("change", () => navigate(groups.value, true));
  reveal?.addEventListener("click", () => revealSelection(true));
  for (const button of zoomButtons) {
    button.addEventListener("click", () => {
      const action = button.dataset.lensZoom;
      scale = action === "fit" ? 0 : scale + (action === "in" ? 1 : -1);
      if (action === "fit") viewport.scrollTo(0, 0);
      draw();
    });
  }
  expand.addEventListener("click", () => {
    const expanded = !root.hasAttribute("data-canvas-expanded");
    if (expanded) compactScroll = [viewport.scrollLeft, viewport.scrollTop];
    root.toggleAttribute("data-canvas-expanded", expanded);
    expand.setAttribute("aria-expanded", String(expanded));
    expand.textContent = expanded ? "Collapse canvas" : "Expand canvas";
    draw();
    if (!expanded && !reveal) viewport.scrollTo(...compactScroll);
  });
  new ResizeObserver(() => {
    const heightChanged = viewport.clientHeight !== viewportHeight;
    viewportHeight = viewport.clientHeight;
    if (viewport.clientWidth && viewport.clientWidth !== graph?.width) draw();
    else if (reveal && heightChanged) revealSelection();
  }).observe(viewport);

  return {
    replace(next, animate = false) {
      edges = next;
      animateTrace = animate;
      if (!reveal) viewport.scrollTo(0, 0);
      draw();
    },
    update(selected, describe) {
      if (!graph) return;
      selectedEdge = null;
      const related = new Set();
      for (const [edge, control] of graph.relationships) {
        const active = edge.key === selected;
        const linked = edge.from.key === selected || edge.to.key === selected;
        if (active) for (const node of [edge.from, edge.to]) related.add(node.key);
        const placement = edge.placement;
        const visibility = updateGraphControl(control.button, edge, active, describe, control.status);
        control.line.dataset.lensEdge = edge.id;
        control.line.dataset.lensVisibility = visibility;
        control.ports.dataset.lensVisibility = visibility;
        if (placement) {
          control.anchor.dataset.placement = placement.kind;
          control.cue.dataset.placement = placement.kind;
        }
        control.line.classList.toggle("behavior-path-active", active || linked);
        control.line.classList.toggle("behavior-boundary-active", active && Boolean(placement));
        control.button.classList.toggle("behavior-boundary-active", active && Boolean(placement));
        const wasVisible = control.anchor.classList.contains("behavior-anchor-active");
        control.anchor.classList.toggle("behavior-anchor-active", Boolean(placement));
        control.anchor.classList.toggle("lens-boundary-selected", active && Boolean(placement));
        control.cue.hidden = !placement;
        if (!wasVisible && placement) {
          control.cue.textContent = placement.mark;
          if (placement.kind === "gap") {
            control.anchor.firstElementChild.setAttribute("d", "M0 -5A5 5 0 1 1 0 5A5 5 0 1 1 0 -5Z");
          }
        }
        if (active) {
          selectedEdge = edge;
          relationship.value = edge.id;
          const component = graph.groups.find(group => group.edges.includes(edge));
          groups.value = component.edges[0].id;
        }
      }
      if (!selectedEdge) relationship.value = "";
      if (reveal) reveal.disabled = !selectedEdge;
      for (const [node, button] of graph.nodes) {
        updateGraphControl(button, node, node.key === selected, describe, button.querySelector("small"));
        button.classList.toggle("behavior-node-on-path", node.key === selected || related.has(node.key));
      }
      if (arrange) arrange(graph);
    },
    reveal() { revealSelection(); },
    focus(key) {
      if (!graph) return;
      for (const [item, button] of graph.nodes) {
        if (item.key === key) return button.focus();
      }
      for (const [edge, {button}] of graph.relationships) {
        if (edge.key === key) return button.focus();
      }
    }
  };
}

function updateGraphControl(button, item, active, describe, caption) {
  const {visibility, mark, label, caseGrade} = describe(item.key);
  button.dataset.item = item.id;
  button.dataset.visibility = visibility;
  if (caseGrade) button.dataset.caseGrade = caseGrade;
  else delete button.dataset.caseGrade;
  button.setAttribute("aria-pressed", String(active));
  if (!button.dataset.evidenceLabel) {
    button.dataset.evidenceLabel = button.getAttribute("aria-label");
    button.removeAttribute("aria-label");
  }
  button.setAttribute("aria-description", button.dataset.evidenceLabel
    + (item.placement ? " " + item.placement.label + "." : "") + " " + label + ".");
  let badge = caption.querySelector(".lens-visibility-mark");
  if (!badge) {
    badge = element("span", "lens-visibility-mark");
    badge.setAttribute("aria-hidden", "true");
    caption.append(badge);
  }
  badge.textContent = mark;
  badge.title = label;
  return visibility;
}
