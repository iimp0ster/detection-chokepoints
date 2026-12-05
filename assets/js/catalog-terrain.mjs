import {element} from "./behavior-graph.mjs";
import {inspectorSection, lensDisclosure} from "./lens-inspector.mjs";

export function requirementStatus(placement, available) {
  return placement.bundles.map(bundle => ({
    bundle, missing: bundle.filter(source => !available.has(source))
  }));
}

export function artifactApplicability(binding, available) {
  if (binding.matchingSurfaces.some(id => available.has(id))) return "Matching event family selected. Field mapping and backend support still need verification.";
  if (binding.alternativeSurfaces.some(id => available.has(id))) return "Alternative observation selected. Translate the provider schema and verify equivalent predicate semantics.";
  return "Required event family unavailable.";
}

export function terrainInspector(model, edge, perspective, mode, lenses) {
  const p = edge.placement;
  const parts = [element("p", "behavior-kicker", edge.scope), element("h4", "", edge.label)];
  const source = model.entities[edge.from].label;
  const sink = model.entities[edge.to].label;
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
  const candidate = inspectorSection("Claim evidence", element("p", "", p.claim));
  if (!options.length) candidate.append(element("p", "", "A sufficient combination remains unresolved."));
  if (options.length > 1) candidate.append(element("p", "", "Any one of these candidate combinations could support this claim after its prerequisites are verified."));
  for (const {bundle, missing} of options) {
    const names = ids => ids.map(id => model.surfaces[id].label).join(" + ");
    candidate.append(element("p", "", names(bundle) + (missing.length ? " · Missing " + names(missing)
      : " · Sources selected. Verify collection and correlation.")));
  }
  candidate.append(element("p", "", p.correlation));
  const validation = element("p", "", "Validation: " + p.validationLabel + ". Telemetry requirements are proposed.");
  validation.dataset.validationStatus = p.validation.status;
  const detector = inspectorSection("Detector placement", element("p", "", model.markerLabels[p.assessment]),
    validation);
  if (!p.contracts.length) detector.append(element("p", "", "Artifact unassigned. Select an operational profile when a detector is specified."));
  for (const binding of p.contracts) {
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
  }
  detector.dataset.placementId = p.id;
  parts.push(inspectorSection("Conclusion limit", element("p", "", p.limit)), candidate, detector);
  return parts;
}
