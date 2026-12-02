// Throwaway preview. The production component will use a validated data contract.
const root = document.querySelector("[data-cep]");

if (root) initialize(root);

function initialize(exercise) {
  const model = JSON.parse(exercise.dataset.model);
  const guide = JSON.parse(exercise.dataset.guide);
  const graph = exercise.querySelector("[data-graph]");
  const inspector = exercise.querySelector("[data-inspector]");
  const sourceLink = exercise.querySelector("[data-source]");
  const sourceStatus = exercise.querySelector("[data-source-status]");
  const announcement = exercise.querySelector("[data-announcement]");
  const procedureButtons = [...exercise.querySelectorAll("[data-procedure]")];
  const layoutButtons = [...exercise.querySelectorAll("[data-layout]")];
  const references = exercise.querySelector("[data-cep-references]").content;
  const initialUrl = new URL(window.location.href);
  const requestedProcedure = initialUrl.searchParams.get("variation");
  const procedures = new Map(guide.variations.map(variation => [variation.id, variation]));
  const selectedLenses = new Set();
  const selections = new Map();
  const visibilityLabels = {
    missing: ["○", "Missing telemetry"],
    partial: ["◐", "Partial visibility"],
    relevant: ["●", "Relevant telemetry selected"]
  };

  let variation = procedures.get(requestedProcedure) ?? guide.variations[0];
  let path;
  let layout = initialUrl.searchParams.get("prototype") === "trace" ? "trace" : "path";
  let selection;
  let graphControls;

  function visibility(item) {
    const needed = [...item.lead, ...(item.corroborate ?? [])];
    const count = needed.filter(id => selectedLenses.has(id)).length;
    if (count === 0) return "missing";
    return count < needed.length ? "partial" : "relevant";
  }

  function loadPath(id, followCheckpoint) {
    variation = procedures.get(id);
    const preview = model.procedures[id];
    const edges = preview.edges.map((edge, index) => ({
      ...edge,
      type: "edge",
      step: variation.steps[index],
      checkpoint: variation.steps[index].chokepoint,
      from: preview.nodes[index],
      to: preview.nodes[index + 1]
    }));
    path = {
      nodes: preview.nodes.map(node => ({...node, type: "node"})),
      edges
    };
    const sequence = path.nodes.flatMap((node, index) => index < edges.length ? [node, edges[index]] : [node]);
    const match = edges.find(edge => followCheckpoint && edge.checkpoint === followCheckpoint);
    selection = match ?? sequence.find(item => item.id === (selections.get(id) ?? preview.focus)) ?? sequence[0];
    selections.set(id, selection.id);

    const source = guide.sources[variation.source];
    sourceLink.href = source.url;
    sourceLink.textContent = source.name + " · " + source.published;
    sourceLink.title = variation.locator;
    sourceStatus.textContent = variation.status;

    graph.style.setProperty("--cep-count", String(edges.length));
    graphControls = sequence.map(renderGraphControl);
    graph.replaceChildren(...graphControls.map(control => control.row));
    renderSelection();
  }

  function renderGraphControl(item) {
    const row = element("li");
    const button = element("button", "cep-graph-button cep-" + item.type);
    button.type = "button";
    button.dataset.item = item.id;
    row.append(button);

    const marks = [];
    if (item.type === "node") {
      const kind = element("span", "cep-kind", item.kind);
      button.append(element("span", "cep-node-name", item.short), kind);
      const mark = element("span", "cep-state");
      kind.append(document.createTextNode(" "), mark);
      marks.push(mark);
    } else {
      if (item.checkpoint) button.dataset.checkpoint = item.checkpoint;
      const mark = element("span", "cep-state cep-edge-compact");
      const detailMark = element("span", "cep-state");
      const description = element("span", "cep-edge-description");
      description.append(element("span", "", item.name), detailMark);
      button.append(connector(Boolean(item.checkpoint)), mark, description);
      marks.push(mark, detailMark);
    }
    button.addEventListener("click", () => {
      selection = item;
      selections.set(variation.id, item.id);
      renderSelection();
    });
    return {row, button, item, marks};
  }

  function renderLayout() {
    exercise.dataset.activeLayout = layout;
    for (const button of layoutButtons) {
      button.setAttribute("aria-pressed", String(button.dataset.layout === layout));
    }
  }

  function renderSelection() {
    const checkpoint = selection.checkpoint;
    const shared = checkpoint ? guide.variations.filter(candidate =>
      candidate.steps.some(step => step.chokepoint === checkpoint)) : [];
    for (const button of procedureButtons) {
      const active = button.dataset.procedure === variation.id;
      const highlight = shared.length > 1 && shared.some(item => item.id === button.dataset.procedure);
      button.setAttribute("aria-pressed", String(active));
      button.dataset.shared = String(highlight);
      button.querySelector(".cep-shared-label").hidden = !highlight;
    }

    for (const {button, item, marks} of graphControls) {
      const status = visibility(item);
      const [symbol, label] = visibilityLabels[status];
      const description = item.type === "edge"
        ? "Interaction: " + item.from.name + " to " + item.to.name + ". " + item.name
        : "Node: " + item.name;
      const checkpointLabel = item.checkpoint ? ". Candidate chokepoint" : "";
      const outcomeLabel = item.outcome ? ". Outcome unverified in this exercise" : "";
      button.setAttribute("aria-label", description + checkpointLabel + ". " + label + outcomeLabel);
      button.setAttribute("aria-pressed", String(item === selection));
      button.title = description + ". " + label;
      button.dataset.visibility = status;
      marks.forEach((mark, index) => {
        const outcome = item.outcome ? " · ?" : "";
        mark.textContent = (index === 0 ? symbol : symbol + " " + label) + outcome;
        mark.setAttribute("aria-hidden", "true");
      });
    }

    renderInspector(selection, shared);
    announcement.textContent = selection.name + ". " + visibilityLabels[visibility(selection)][1]
      + (selection.outcome ? ". Outcome unverified in this exercise." : ".");
  }

  function renderInspector(item, shared) {
    const status = visibility(item);
    const [symbol, label] = visibilityLabels[status];
    const category = item.checkpoint ? "Candidate chokepoint" : item.type === "edge" ? "Interaction" : "Node";
    const visibilityLine = element("p", "cep-current-state");
    visibilityLine.dataset.visibility = status;
    visibilityLine.append(element("span", "cep-state", symbol + " " + label));
    if (item.outcome) visibilityLine.append(element("span", "cep-outcome", "? Outcome unverified in exercise"));

    const children = [
      element("span", "cep-selection-kind", item.checkpoint ? "◇ " + guide.chokepoints[item.checkpoint].title : category),
      element("h4", "", item.name),
      visibilityLine,
      element("p", "", item.type === "edge" ? item.why : item.meaning)
    ];

    if (shared.length > 1) {
      const names = shared.filter(candidate => candidate.id !== variation.id).map(candidate => candidate.title);
      children.push(element("p", "cep-overlap", "Also seen in " + names.join(", ") + "."));
    }

    const telemetry = element("div", "cep-telemetry-summary");
    addTelemetryGroup(telemetry, "Detection lead", item.lead);
    if (item.corroborate?.length) addTelemetryGroup(telemetry, "Corroborating sources", item.corroborate);
    children.push(telemetry, element("p", "", item.evidence));
    if (item.limit) children.push(element("p", "", item.limit));

    const ruleLinks = (item.rules ?? []).map(id => references.querySelector('[data-rule="' + id + '"]'));
    if (ruleLinks.length) children.push(linkList(ruleLinks));
    else children.push(element("p", "", "No catalog Sigma rule covers this selection."));

    const details = element("details", "cep-selection-details");
    const heading = item.logs?.length ? "Artifacts, synthetic logs and replay" : "Artifacts and replay";
    details.append(element("summary", "", heading));
    if (item.type === "edge") details.append(element("p", "", item.step.detail));
    details.append(element("p", "cep-source-locator", variation.locator));
    const artifact = variation.artifacts.find(candidate => candidate.label === item.artifact);
    if (artifact) {
      const paragraph = element("p");
      if (artifact.value) paragraph.append(element("code", "", artifact.value), document.createTextNode(" "));
      paragraph.append(document.createTextNode(artifact.context));
      details.append(paragraph);
    }
    const logLinks = (item.logs ?? []).map(id => references.querySelector('[data-log="' + id + '"]'));
    details.append(linkList([
      ...logLinks,
      linkTo("#intel-" + variation.id, "Tradecraft and source artifacts"),
      linkTo("#emulation", "Offline telemetry replay")
    ]));
    details.open = inspector.querySelector("details")?.open ?? false;
    children.push(details);
    inspector.replaceChildren(...children);
  }

  function addTelemetryGroup(container, heading, keys) {
    const list = element("ul");
    for (const id of keys) {
      const source = guide.telemetry[id];
      const available = selectedLenses.has(id);
      const row = element("li", "", (available ? "✓ " : "○ ") + source.label);
      row.dataset.available = String(available);
      row.title = source.fields;
      row.append(element("span", "cep-sr", available ? " selected" : " missing"));
      list.append(row);
    }
    const title = element("p");
    title.append(element("strong", "", heading));
    container.append(title, list);
  }

  function updatePreviewUrl() {
    const url = new URL(window.location.href);
    url.searchParams.set("prototype", layout);
    url.searchParams.set("variation", variation.id);
    window.history.replaceState(null, "", url);
  }

  for (const button of layoutButtons) {
    button.addEventListener("click", () => {
      layout = button.dataset.layout;
      renderLayout();
      updatePreviewUrl();
    });
  }
  for (const button of procedureButtons) {
    button.addEventListener("click", () => {
      if (button.dataset.procedure === variation.id) return;
      loadPath(button.dataset.procedure, selection.checkpoint);
      updatePreviewUrl();
    });
  }
  for (const input of exercise.querySelectorAll("[data-lens]")) {
    input.addEventListener("change", () => {
      if (input.checked) selectedLenses.add(input.value);
      else selectedLenses.delete(input.value);
      renderSelection();
    });
  }

  // The existing page owns the evidence cards. Open the linked disclosure.
  inspector.addEventListener("click", event => {
    const link = event.target.closest("a[href^='#']");
    if (!link) return;
    const target = document.getElementById(link.hash.slice(1));
    if (target?.tagName === "DETAILS") target.open = true;
    if (target?.id === "emulation") target.querySelector("details").open = true;
  });

  renderLayout();
  loadPath(variation.id);
  exercise.querySelector("[data-cep-ui]").hidden = false;
  exercise.querySelector("[data-layout-switch]").hidden = false;
  exercise.querySelector("[data-cep-fallback]").hidden = true;
}

function element(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function linkList(links) {
  const list = element("ul", "cep-links");
  for (const link of links.filter(Boolean)) {
    const row = element("li");
    row.append(link.cloneNode(true));
    list.append(row);
  }
  return list;
}

function linkTo(href, text) {
  const link = element("a", "", text);
  link.href = href;
  return link;
}

function connector(checkpoint) {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 44 30");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");

  function path(shape, className) {
    const line = document.createElementNS(namespace, "path");
    line.setAttribute("d", shape);
    line.setAttribute("class", className);
    line.setAttribute("stroke", "currentColor");
    line.setAttribute("stroke-width", "1.5");
    line.setAttribute("fill", "none");
    svg.append(line);
  }

  path("M1 15H40", "cep-edge-line");
  path("M34 10L41 15L34 20", "cep-edge-arrow");
  if (checkpoint) path("M20 9L26 15L20 21L14 15Z", "cep-edge-marker");
  return svg;
}
