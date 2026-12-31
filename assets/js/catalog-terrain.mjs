import {element} from "./behavior-graph.mjs";
import {inspectorSection, lensDisclosure} from "./lens-inspector.mjs";

export function requirementStatus(placement, available) {
  return placement.bundles.map(bundle => ({
    bundle, missing: bundle.filter(source => !available.has(source))
  }));
}

export function evidenceSourceState(options) {
  if (!options.length) {
    return {
      label: "Evidence requirements unresolved",
      detail: "This placement has no documented source set for the stated observation."
    };
  }
  if (options.some(option => !option.missing.length)) {
    return {
      label: "Candidate source set selected",
      detail: "Check that the required events were collected, recorded the stated result, and support the necessary joins."
    };
  }
  return {
    label: "Coverage incomplete",
    detail: "Each candidate set is missing at least one source. The selected sources may still support a narrower observation."
  };
}

export function matchesLocalCheck(check, edge) {
  return Boolean(check
    && check.relationship === edge.id
    && check.placement === edge.placement.id
    && check.claim === edge.placement.claimId);
}

export function placementDisclosures(disclosures, operation, edge, artifact = null) {
  return disclosures.filter(item => item.operation === operation
    && item.relationship === edge.id
    && item.placement === edge.placement.id
    && item.claim === edge.placement.claimId
    && item.artifact === artifact);
}

function assumptionDisclosure(record) {
  function row(label, value) {
    const line = element("p", "", " · " + value);
    line.prepend(element("strong", "", label));
    return line;
  }
  return lensDisclosure(record.id, "Assumptions & Blind Spots",
    row("Scope", record.scope), row("Limit", record.limit),
    row("Defensive check", record.compensation),
    row(record.status === "contradicted" ? "Stronger inference" : "Assumption status", record.status.replaceAll("-", " ")));
}

export function artifactApplicability(binding, available) {
  if (binding.matchingSurfaces.some(id => available.has(id))) return "Matching event family selected. Field mapping and backend support still need verification.";
  if (binding.alternativeSurfaces.some(id => available.has(id))) return "Alternative observation selected. Translate the provider schema and verify equivalent predicate semantics.";
  return "Required event family unavailable.";
}

export function terrainInspector(model, edge, perspective, mode, lenses, context, applied = []) {
  const {localCheck, checkAnchor, disclosures, caseRecord, caseGrade} = context;
  const p = edge.placement;
  const operation = model.relationships[edge.id].operation;
  const parts = [...applied, element("h4", "", edge.label)];
  const source = model.entities[edge.from].label;
  const sink = model.entities[edge.to].label;
  const usage = context.routeMembership?.get(edge.id);
  if (usage) parts.push(inspectorSection("Route use", usage.cloneNode(true)));
  if (perspective === "behavior") {
    parts.push(inspectorSection("What happens here?", element("p", "", source + " → " + edge.label + " → " + sink),
      element("p", "", model.objective.text)));
  }
  if (perspective === "terrain") {
    const op = edge.mechanism;
    parts.push(inspectorSection(op.component, element("p", "", op.interfaces), element("p", "", op.constraint)));
  }
  if (perspective === "telemetry" || mode === "strategy") {
    const visibility = inspectorSection("Available evidence", element("p", "", p.claim));
    for (const row of p.roles) {
      const s = model.surfaces[row.surface];
      visibility.append(element("p", "", (lenses.has(row.surface) ? "Selected" : "Available to select")
        + " · " + s.label + " · " + row.role + ". " + row.note + " " + s.prerequisite));
    }
    if (!p.roles.length) visibility.append(element("p", "", "No observation surface mapped at this boundary."));
    parts.push(visibility);
  }
  const options = requirementStatus(p, lenses);
  const state = evidenceSourceState(options);
  const candidate = inspectorSection("Evidence level", element("p", "ce-selection-status", state.label),
    element("p", "", state.detail), element("p", "", p.claim));
  if (options.length > 1) candidate.append(element("p", "", "Any one of these candidate combinations could support this claim after its prerequisites are verified."));
  for (const {bundle, missing} of options) {
    const names = ids => ids.map(id => model.surfaces[id].label).join(" + ");
    candidate.append(element("p", "", names(bundle) + (missing.length ? " · Missing " + names(missing)
      : " · Sources selected")));
  }
  candidate.append(element("p", "", p.correlation));
  const validation = element("p", "", "Validation: " + p.validationLabel + ". Telemetry requirements are proposed.");
  validation.dataset.validationStatus = p.validation.status;
  const detector = inspectorSection("Detector placement", element("p", "", model.markerLabels[p.assessment]),
    validation);
  const contracts = caseRecord && (!caseGrade || caseGrade === "context") ? [] : p.contracts;
  if (caseRecord && p.contracts.length && !contracts.length) {
    detector.append(element("p", "", "No reviewed artifact applies to the case evidence at this selection. Concept view retains the modeled placement."));
  } else if (!contracts.length) {
    detector.append(element("p", "", "Artifact unassigned. Select an operational profile when a detector is specified."));
  } else if (caseRecord) {
    detector.append(element("p", "", "The reviewed binding describes the modeled predicate. A case-level match requires the original records and supported field semantics."));
  }
  for (const binding of contracts) {
    const id = binding.artifact;
    const a = model.artifacts[id];
    const link = element("a", "", a.profile + " · " + a.path.split("/").pop());
    link.href = "https://github.com/iimp0ster/detection-chokepoints/blob/" + a.revision + "/" + a.path;
    link.dataset.artifactId = id;
    detector.append(link, element("p", "ce-selection-status", artifactApplicability(binding, lenses)),
      element("p", "", binding.coverage), lensDisclosure("requirements-" + id, "Predicate and implementation prerequisites",
        element("p", "", binding.provider), element("p", "", "Predicate: " + binding.predicate),
        element("p", "", "Fields: " + binding.fields.join(", ")), element("p", "", binding.externalCorrelation),
        element("p", "", binding.prerequisite)), lensDisclosure("artifact-" + id, "Artifact identity",
      element("p", "", "Sigma ID · " + a.nativeId), element("p", "", "Source revision · " + a.revision),
      element("p", "", "SHA-256 · " + a.digests.at(-1))));
    detector.append(...placementDisclosures(disclosures, operation, edge, id).map(assumptionDisclosure));
  }
  detector.dataset.placementId = p.id;
  const limits = inspectorSection("Conclusion limit", element("p", "", p.limit),
    ...placementDisclosures(disclosures, operation, edge).map(assumptionDisclosure));
  parts.push(candidate, limits);
  if (matchesLocalCheck(localCheck, edge)) {
    const checkLink = element("a", "", "Check a local case");
    checkLink.href = "#" + checkAnchor;
    const check = inspectorSection("Apply this placement", checkLink,
      lensDisclosure("local-case", "Local evidence criteria",
        element("p", "", localCheck.affirmative),
        element("p", "", localCheck.comparison),
        element("p", "", localCheck.escalation)));
    parts.push(check);
  }
  parts.push(detector);
  return parts;
}
