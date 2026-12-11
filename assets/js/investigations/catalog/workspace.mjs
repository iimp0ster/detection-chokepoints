import {evidenceFor, visibleEdges} from "./adapter.mjs";
import {renderCatalogGraph} from "./renderer.mjs";

const element = (tag,className,text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

function appendField(list,label,value) {
  list.append(element("dt","",label),element("dd","",value || "Unavailable"));
}

function appendLinkField(list,label,source) {
  const term = element("dt","",label);
  const value = element("dd","");
  if (source?.url) {
    const link = element("a","",source.label || source.url);
    link.href = source.url; link.target = "_blank"; link.rel = "noreferrer";
    value.append(link);
  } else value.textContent = source?.label || "Unavailable";
  list.append(term,value);
}

export function mountCatalogWorkspace(root,projection,{onSelect}) {
  const graph = root.querySelector("[data-catalog-adoption-graph]");
  const evidence = root.querySelector("[data-catalog-adoption-evidence]");
  const inspector = root.querySelector("[data-catalog-adoption-inspector]");
  const finding = root.querySelector("[data-catalog-adoption-finding]");
  const provenance = root.querySelector("[data-catalog-adoption-provenance]");
  let restoreFocus = null;
  const state = {routeId:"",caseId:"",selected:null};
  provenance.textContent = "Canonical relationship and candidate telemetry view";

  function caseSource(record) {
    return record ? projection.sources[record.source] || null : null;
  }

  function renderEvidence(selected) {
    const relationship = selected?.kind === "edge" ? selected.id : null;
    const currentCase = projection.cases.find(item => item.id === state.caseId);
    const result = relationship ? evidenceFor(projection,relationship,state.caseId) : null;
    const rows = result?.telemetry || currentCase?.telemetry || [];
    evidence.replaceChildren();
    if (!rows.length) {
      evidence.append(element("p","catalog-empty",state.caseId ?
        "No case-qualified telemetry row supports this selection." :
        "Select a reported or platform case to inspect candidate telemetry."));
      return;
    }
    for (const row of rows) {
      const item = element("button","catalog-evidence-row");
      item.type = "button";
      item.append(element("strong","",row.event || row.source),element("span","",row.producer || "Producer unavailable"),
        element("span","",row.fields || "Fields unavailable"));
      item.addEventListener("click",() => showTelemetry(row));
      evidence.append(item);
    }
  }

  function showTelemetry(row) {
    const list = element("dl","catalog-fields");
    appendField(list,"Producer",row.producer);
    appendField(list,"Event",row.event);
    appendField(list,"Fields",row.fields);
    appendField(list,"Prerequisites",row.prerequisites);
    appendField(list,"Join",row.join);
    appendField(list,"Limit",row.limit);
    inspector.replaceChildren(element("h3","","Candidate telemetry"),list);
  }

  function renderCaseInspector(record) {
    const source = caseSource(record);
    const list = element("dl","catalog-fields");
    appendField(list,"Evidence layer",record ? `${record.kind} · ${record.label}` : "Modeled route");
    if (record) {
      appendLinkField(list,"Source",source);
      appendField(list,"Source revision",source?.revision);
      appendField(list,"Source locator",source?.locator);
      appendField(list,"Observation window",record.window);
    }
    appendField(list,"Starting conditions",record?.startingConditions || "Defined by each modeled route");
    appendField(list,"Observed",record?.observation || "No incident observation selected");
    appendField(list,"Unresolved",record?.limit || projection.profile.limit);
    inspector.replaceChildren(element("h3","",record ? "Case evidence" : "Modeled relationships"),list);
  }

  function renderSelection(selection) {
    if (!selection) {renderCaseInspector(projection.cases.find(item => item.id === state.caseId)); return;}
    if (selection.kind === "node") {
      const node = projection.nodes.find(item => item.id === selection.id);
      if (!node) {state.selected = null; renderCaseInspector(projection.cases.find(item => item.id === state.caseId)); return;}
      const list = element("dl","catalog-fields");
      appendField(list,"Canonical entity",node.id);
      appendField(list,"Type",node.type);
      appendField(list,"Qualified boundary",projection.profile.boundaryLabels[node.group]);
      inspector.replaceChildren(element("h3","",node.label),list);
      return;
    }
    const result = evidenceFor(projection,selection.id,state.caseId);
    if (!result) {state.selected = null; renderCaseInspector(projection.cases.find(item => item.id === state.caseId)); return;}
    const currentCase = result.caseRecord;
    const source = caseSource(currentCase);
    const mappings = currentCase ? result.mapping.filter(item => !state.routeId || item.route === state.routeId) : [];
    const grades = [...new Set(mappings.map(item => item.grade).filter(Boolean))];
    const findings = [...new Set(mappings.map(item => item.finding).filter(Boolean))];
    const list = element("dl","catalog-fields");
    appendField(list,"Relationship",result.edge.id);
    appendField(list,"Native operation",result.edge.operation);
    appendField(list,"Observation claim",result.edge.placement.claim);
    appendField(list,"Evidence needed",result.edge.placement.correlation);
    appendField(list,"Conclusion limit",result.edge.placement.limit);
    appendField(list,"MED status",result.edge.placement.med);
    appendField(list,"Case grade",grades.join(", ") || "Modeled only");
    appendField(list,"Case finding",findings.join(" ") || "No case-qualified finding");
    if (currentCase) {
      appendLinkField(list,"Source",source);
      appendField(list,"Source revision",source?.revision);
      appendField(list,"Source locator",source?.locator);
      appendField(list,"Observation window",currentCase.window);
    }
    appendField(list,"Reviewed artifacts",result.bindings.map(item => item.artifact).join(", ") || "None");
    inspector.replaceChildren(element("h3","",result.edge.label),list);
  }

  function choose(selection) {
    const valid = selection?.kind === "edge" ? visibleEdges(projection,state).some(edge => edge.id === selection.id) :
      selection?.kind === "node" && projection.nodes.some(item => item.id === selection.id);
    if (!valid) return;
    state.selected = selection;
    restoreFocus = selection;
    render();
    onSelect(selection);
  }

  function render() {
    const {edges} = renderCatalogGraph(graph,projection,state,choose);
    finding.textContent = `${projection.profile.question} ${projection.profile.limit}`;
    if (state.selected?.kind === "edge" && !edges.some(edge => edge.id === state.selected.id)) state.selected = null;
    renderSelection(state.selected);
    renderEvidence(state.selected);
    if (restoreFocus) {
      const selection = restoreFocus; restoreFocus = null;
      requestAnimationFrame(() => {
        const selector = selection.kind === "edge" ? `[data-relationship-button="${CSS.escape(selection.id)}"]` :
          `[data-entity="${CSS.escape(selection.id)}"]`;
        graph.querySelector(selector)?.focus();
      });
    }
  }

  let lastWidth;
  const observer = new ResizeObserver(([entry]) => {
    const width = entry.contentRect.width;
    if (width === lastWidth || width === 0) return;
    lastWidth = width;
    if (state.selected && graph.contains(document.activeElement)) restoreFocus = state.selected;
    render();
  });
  observer.observe(graph);
  return {
    sync({caseId, routeId, selection}) {
      if (state.caseId === caseId && state.routeId === routeId &&
          state.selected?.kind === selection?.kind && state.selected?.id === selection?.id && graph.firstChild) return;
      Object.assign(state,{caseId,routeId,selected:selection});
      render();
    }
  };
}
