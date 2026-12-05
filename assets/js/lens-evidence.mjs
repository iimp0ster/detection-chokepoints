export const evidenceRoles = {
  direct: "Direct step visibility",
  relationship: "Relationship corroboration",
  outcome: "Later outcome corroboration",
  context: "Context"
};

export function evidenceMatrix(edge, telemetry) {
  return Object.keys(telemetry).map(source => {
    const entries = Object.entries(evidenceRoles).filter(([role]) => edge.evidence[role]?.[source]);
    return {source, roles: entries.map(([role, label]) => ({role, label, ...edge.evidence[role][source]}))};
  });
}

export function traceVisibility(direct, supporting) {
  if (direct) return {visibility: "relevant", mark: "●", label: "Direct source selected"};
  if (supporting) return {visibility: "partial", mark: "◐", label: "Supporting source selected"};
  return {visibility: "missing", mark: "○", label: "Mapped telemetry unavailable"};
}

export function describeLens(edge, available) {
  if (!edge) return {visibility: "unmapped", mark: "–", label: "Select a relationship for telemetry mappings"};
  const hasSource = role => Object.keys(edge.evidence[role] || {}).some(source => available.has(source));
  return traceVisibility(hasSource("direct"), ["relationship", "outcome", "context"].some(hasSource));
}

export function placementFor(state, boundary, hasDirectDetector) {
  if (state === "unresolved") return {kind: "gap", mark: "?", label: "Placement unverified"};
  if (hasDirectDetector) return {kind: "candidate", mark: "C1", label: "Reviewed detector candidate"};
  if (boundary) return {kind: "boundary", mark: "B1", label: "Known boundary, detector unassigned"};
  return null;
}

// This plan expresses potential visibility by role. It does not ingest records
// or evaluate attributed execution, outcomes, or measured efficacy.
export function investigationPlan(matrix) {
  return Object.fromEntries(Object.keys(evidenceRoles).map(role => {
    const entries = matrix.flatMap(row => row.roles.filter(entry => entry.role === role)
      .map(entry => ({...entry, id: row.source})));
    return [role, {
      selected: entries.filter(entry => entry.available),
      missing: entries.filter(entry => !entry.available)
    }];
  }));
}


export function guideNavigation(stages, index) {
  const total = stages.length;
  const position = index + 1;
  return {stage: stages[index], progress: "Step " + position + " of " + total,
    previous: index > 0 ? index - 1 : null, next: position < total ? position : null};
}
