import {element} from "./behavior-graph.mjs";
import {inspectorSection, lensDisclosure} from "./lens-inspector.mjs";

const grades = {
  reported: "Reported relationship",
  lab: "Lab-observed relationship",
  synthetic: "Authored relationship",
  documented: "Documented platform behavior",
  context: "Context only"
};

export function linksFor(caseRecord, relationship, route) {
  return (caseRecord?.mappings || []).filter(link => link.relationship === relationship
    && (!route || link.route === route));
}

export function relationshipGrade(caseRecord, relationship, route) {
  const links = linksFor(caseRecord, relationship, route);
  return (links.find(link => link.grade !== "context") || links[0])?.grade;
}

export function sourceRow(applied, id) {
  const source = applied.sources[id];
  const link = element("a", "", source.label);
  // Site-relative citations already have their base URL assigned in the rendered fallback.
  const local = [...document.querySelectorAll("[data-applied-source]")].find(item => item.dataset.appliedSource === id);
  link.href = local?.getAttribute("href") || source.url;
  const row = element("p", "", " · " + source.revision + " · " + source.locator);
  row.prepend(link);
  return row;
}

export function investigationView(applied, caseRecord) {
  const point = applied.investigations.find(item => item.id === caseRecord.investigation);
  if (!point) return null;
  const id = "investigation-" + point.id;
  const label = point.label;
  return {
    point, nodes: [
      {id: id + "-source", label: point.actor, type: "application", detail: point.component},
      {id: id + "-sink", label: point.resource, type: "resource", detail: point.interface}
    ],
    edge: {id, from: id + "-source", to: id + "-sink", label, state: "contextual", kind: "modeled-observation",
      group: id, detail: point.claim, scope: point.layer, limit: point.limit,
      evidence: {}, mechanism: {component: point.component}}
  };
}

function contextRows(caseRecord) {
  return [
    element("p", "", caseRecord.platform + " · " + caseRecord.window + "."),
    element("p", "", caseRecord.startingConditions),
    element("p", "", "Comparison · " + caseRecord.comparison),
    element("p", "", "Next observation · " + caseRecord.next)
  ];
}

export function appliedInspector(applied, caseRecord, edge, route, lenses, caseSources, point, perspective) {
  if (!caseRecord) return [];
  const links = linksFor(caseRecord, edge.id, route);
  const caseSection = inspectorSection(caseRecord.label,
    element("p", "behavior-kicker", caseRecord.kindLabel),
    element("p", "", caseRecord.observation),
    sourceRow(applied, caseRecord.source));
  if (point) {
    caseSection.append(element("p", "ce-selection-status", "Separate investigation · modeled observation"),
      element("p", "", point.layer + " · " + point.component + " · " + point.interface),
      element("p", "", point.actor + " → " + point.label + " → " + point.resource),
      element("p", "", point.claim), element("p", "", point.limit));
  } else {
    for (const link of links) {
      caseSection.append(element("p", "ce-selection-status", grades[link.grade] + " / modeled route cross-reference · " + link.route),
        element("p", "", link.finding));
    }
    if (!links.length) {
      const crossReference = linksFor(caseRecord, edge.id).length > 0;
      caseSection.append(element("p", "ce-selection-status", crossReference
        ? "This case has a cross-reference for this relationship under another modeled route. The selected route remains unestablished."
        : "This case does not establish the selected relationship."));
    }
  }
  caseSection.append(element("p", "", "Conclusion limit · " + caseRecord.limit),
    lensDisclosure("case-" + caseRecord.id, "Case scope and defensive follow-up", ...contextRows(caseRecord)));
  if (caseRecord.cutoffs) {
    const replay = inspectorSection("Recorded evidence and cutoff",
      element("p", "", "These decisions replay the referenced evidence. Selecting sources does not change the recorded result."),
      ...caseRecord.cutoffs.map(row => element("p", "", row.at + " · " + row.decision)));
    caseSection.append(replay);
  }

  const rows = [];
  (point || links.length || !caseRecord.mappings.length ? caseRecord.telemetry : []).forEach((row, index) => {
    const canonical = row.surface && edge.placement?.roles.some(role => role.surface === row.surface);
    if (row.surface && (!canonical || !links.length)) return;
    const selected = row.surface ? lenses.has(row.surface) : caseSources.has(caseRecord.id + ":" + index);
    rows.push(lensDisclosure("case-source-" + index, row.producer + " · " + row.event
      + " · " + (selected ? "Selected" : "Unselected") + " · Platform-documented candidate",
      element("p", "", "Fields · " + row.fields),
      element("p", "", row.prerequisites),
      element("p", "", "Join · " + row.join),
      element("p", "", "Limit · " + row.limit),
      sourceRow(applied, row.source)));
  });
  if (!rows.length) return [caseSection];
  const telemetry = inspectorSection("Candidate native observations",
    element("p", "", "Availability marks what could be collected. It does not provide a case record."), ...rows);
  return [caseSection, telemetry];
}

export function appliedControls(caseRecord, caseSources, onChange, caseHref) {
  const label = element("p", "behavior-kicker", caseRecord.kindLabel);
  const link = element("a", "", "Open this case and selection");
  link.href = caseHref;
  link.dataset.caseDeepLink = "";
  const line = element("p");
  line.append(link);
  const sources = element("fieldset", "ce-lenses");
  sources.append(element("legend", "", "Additional candidate telemetry"));
  caseRecord.telemetry.forEach((source, index) => {
    if (source.surface) return;
    const caption = element("label", "ce-lens", source.event);
    const input = element("input");
    const id = caseRecord.id + ":" + index;
    input.type = "checkbox";
    input.checked = caseSources.has(id);
    input.dataset.catalogCaseSource = id;
    input.addEventListener("change", () => {
      if (input.checked) caseSources.add(id);
      else caseSources.delete(id);
      onChange();
    });
    caption.prepend(input);
    sources.append(caption);
  });
  return sources.childElementCount > 1
    ? [label, line, lensDisclosure("case-availability", "Additional candidate sources", sources)] : [label, line];
}
