const titles = {
  concept: "Conceptual traversal",
  report: "Source-supported relationship walkthrough",
  retained: "Qualified native evidence replay",
  training: "Synthetic training replay"
};

function plan(id, type, note, frames) {
  if (!frames.length) return null;
  return {id, type, title: titles[type], note, frames};
}

export function conceptualReplay(route, edges) {
  if (!route) return null;
  const frames = route.steps.flatMap(({id}) => {
    const edge = edges.find(row => row.id === id);
    if (!edge) return [];
    const behavior = edge.label + ". " + edge.detail;
    const sources = edge.placement?.roles.map(row => row.surface) || [];
    const limit = edge.placement?.limit || edge.limit;
    const common = {relationship: id, behavior, limit, sources};
    return [
      {...common, id: id + "/operation", stage: "behavior", title: edge.label,
        production: "Potential producer evidence is considered in the next instruction."},
      {...common, id: id + "/visibility", stage: "collection", title: "Observation opportunity",
        production: sources.length ? "Mapped producers could record aspects of this operation if instrumented."
          : "No producer is mapped for this operation.",
        collection: "Actual collection and receipt depend on the configured sensors and pipeline."}
    ];
  });
  return plan("concept/" + route.id, "concept",
    route.label + ". Instructional order follows the required modeled route. Optional anchors stay in the workspace. No incident timing or sensor records are implied.", frames);
}

// Briefs summarize admitted rows; the projection still owns relationships, times and scope.
const reportBriefs = {
  "hazybeacon-module-map": {
    "module-observation": ["Unit 42 reports mscorsvw.exe mapping mscorsvc.dll.",
      "Original load record, ancestry and loader branch are unpublished."]
  },
  "sysdig-aws-caller-and-management-requests": {
    orientation: ["Reported STS lookup returned caller identity.",
      "Session linkage to later requests and resource effects remain unresolved."],
    management: ["Separate management inventory requests were reported.",
      "Session linkage, management results and resource effects remain unresolved."]
  }
};

export function reportedReplay(record, projection, evidenceSources, route) {
  const supported = (projection?.observations || []).filter(row => row.basis === "reported" && row.kind
    && (!route || row.bindings.some(binding => binding.route === route)));
  const frames = supported.flatMap(row => {
    const [from, to] = [row.from, row.to].map(id => projection.entities.find(entity => entity.id === id));
    if (!from || !to) return [];
    const source = evidenceSources[row.source]?.label;
    const report = [row.reportedTime && "Report time " + row.reportedTime, source, row.result].filter(Boolean).join(" · ");
    const [brief, caution] = reportBriefs[record.id]?.[row.id] || [];
    const common = {brief, caution, caseId: record.id, observation: row.id, relationship: row.relationship,
      behavior: from.label + " / " + row.label + " / " + to.label + ". " + row.detail,
      availability: report || "The published account supplies this bounded relationship.",
      limit: projection.scope};
    return [
      {...common, id: row.id + "/report", stage: "behavior", title: row.label,
        production: "Published reporting supports this relationship."},
      {...common, id: row.id + "/limits", stage: "collection", title: "Original record limits",
        brief: brief && (record.id === "hazybeacon-module-map"
          ? "The reported mapping has no collector receipt in this projection."
          : "Original request records and collector receipts are unavailable."),
        production: "Original producer event and fields are unpublished in this projection.",
        collection: "No collector receipt is available for this reported relationship."}
    ];
  });
  return plan("report/" + record.id + "/" + (route || "all"), "report",
    "Walkthrough order is for reading. Report times are identified when supplied. Playback adds no event timestamps, ancestry, session joins or outcomes.", frames);
}

export function retainedReplay(record, projection) {
  if (record.id !== "retained-php-timing" || record.kind !== "lab" || record.cutoffs?.length !== 2) return null;
  const rows = ["child", "control"].map(id => projection?.observations.find(row => row.id === id));
  if (rows.some(row => row?.basis !== "retained" || !row.original || row.cutoffs?.join() !== "0,1")
    || rows[0].original === rows[1].original) return null;
  const common = {caseId: record.id, behavior: record.observation, limit: record.limit,
    caution: "Both reads preceded response receipt. Two retained examples, no general waiting threshold.",
    production: "Separate original read observations in two scoped examples. Exact occurrence times are unavailable here.",
    collection: "Receipt is compared at the retained decision cutoffs."};
  return plan("retained/" + record.id, "retained",
    "Retained lab evidence. The two cutoffs are relative to application response receipt. Playback speed is a reading aid.", [
      {...common, id: "occurrence", stage: "behavior", title: "What occurred before the cutoff",
        brief: "Both reads occurred before the response; availability differed.",
        behavior: "Both scoped reads occurred before response receipt. The records do not order the two examples against one another.",
        availability: "Use the retained decisions to compare when those originals were available."},
      ...record.cutoffs.map((cutoff, index) => ({
        ...common, id: "cutoff/" + index, stage: "availability", title: cutoff.at,
        availability: cutoff.decision,
        brief: index ? "Both original read records were available."
          : "Child example available. Authorized control coverage limited.",
        evidence: [{row: rows[0].id, text: rows[0].label + " / Available"},
          {row: rows[1].id, highlight: Boolean(index), text: rows[1].label + (index ? " / Available" : " / Coverage limited")}]
      }))
    ]);
}
