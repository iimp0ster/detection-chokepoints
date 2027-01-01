import {profileFor} from "./profiles.mjs";

const groupFor = type => ({
  identity:"identity",process:"endpoint",application:"platform",api:"platform",task:"platform",
  resource:"resource",outcome:"resource",file:"resource",module:"resource"
}[type] || "platform");

const iconFor = type => ({
  identity:"logon",process:"process",application:"host",api:"cloud",task:"registry",
  resource:"storage",outcome:"boundary",file:"file",module:"module"
}[type] || "boundary");

const clone = value => JSON.parse(JSON.stringify(value));

function routeMembership(entry) {
  const memberships = new Map(Object.keys(entry.relationships).map(id => [id,[]]));
  for (const route of entry.routes) {
    for (const id of route.required) memberships.get(id)?.push({route:route.id,necessity:"required"});
    for (const id of route.optional || []) memberships.get(id)?.push({route:route.id,necessity:"optional"});
  }
  return memberships;
}

function caseMappings(caseFile) {
  const byRelationship = new Map();
  for (const item of caseFile.cases || []) {
    for (const mapping of item.mappings || []) {
      const rows = byRelationship.get(mapping.relationship) || [];
      rows.push({caseId:item.id,caseLabel:item.label,kind:item.kind,source:item.source,window:item.window,
        grade:mapping.grade,route:mapping.route,operation:mapping.operation,placement:mapping.placement,
        claim:mapping.claim,finding:mapping.finding});
      byRelationship.set(mapping.relationship,rows);
    }
  }
  return byRelationship;
}

function normalizedCases(caseFile) {
  return (caseFile.cases || []).map(item => ({
    id:item.id,label:item.label,kind:item.kind,source:item.source,window:item.window,
    platform:item.platform,startingConditions:item.startingConditions,observation:item.observation,
    limit:item.limit,comparison:item.comparison,next:item.next,
    mappings:clone(item.mappings || []),telemetry:clone(item.telemetry || [])
  }));
}

export function projectCatalog(entry, caseFile) {
  if (!["terrain-catalog/v2", "catalog-lens/terrain-pilot"].includes(entry.format)) throw new Error(`Unsupported entry format for ${entry.slug}`);
  if (caseFile.format !== "terrain-cases/v1" || caseFile.slug !== entry.slug) {
    throw new Error(`Case contract does not match ${entry.slug}`);
  }
  const profile = profileFor(entry.slug);
  const memberships = routeMembership(entry);
  const evidence = caseMappings(caseFile);
  const nodes = Object.entries(entry.entities).map(([id,value]) => ({
    id,label:value.label,type:value.type,group:groupFor(value.type),icon:iconFor(value.type)
  }));
  const edges = Object.entries(entry.relationships).map(([id,value]) => ({
    id,from:value.from,to:value.to,label:value.bridge,kind:value.kind,operation:value.operation,
    inputs:clone(value.inputs || []),routes:memberships.get(id),placement:{
      id:value.placement.id,claimId:value.placement.claimId,claim:value.placement.claim,
      limit:value.placement.limit,correlation:value.placement.correlation,
      validation:clone(value.placement.validation),med:value.placement.med,assessment:value.placement.assessment,
      roles:clone(value.placement.roles || []),bundles:clone(value.placement.bundles || [])
    },evidence:clone(evidence.get(id) || [])
  }));
  const cases = normalizedCases(caseFile);
  const primaryCase = cases.find(item => item.id === profile.primaryCase)?.id || cases[0]?.id || null;
  return {
    format:"catalog-visualization-adoption/v1",slug:entry.slug,title:entry.title,classification:profile.classification,
    objective:clone(entry.objective),platform:entry.platform,terrain:entry.terrain,excluded:entry.excluded,
    profile:{...clone(profile),primaryCase},nodes,edges,
    routes:entry.routes.map(route => ({id:route.id,label:route.label,context:route.context,
      required:[...route.required],optional:[...(route.optional || [])],start:route.start,arrival:route.arrival})),
    cases,sources:clone(caseFile.sources || {}),telemetry:clone(entry.surfaces || {}),
    detectorBindings:clone(entry.reviewedBindings || []),artifacts:clone(entry.artifacts || {}),
    provenance:{entryFormat:entry.format,caseFormat:caseFile.format,evidenceLayer:"canonical source projection",
      generatedRecords:false,nativeRecords:false,syntheticRecords:false}
  };
}

export function visibleEdges(projection, {routeId = "", caseId = ""} = {}) {
  const route = projection.routes.find(item => item.id === routeId);
  const selected = route ? new Set(route.required.concat(route.optional)) : null;
  const edges = selected ? projection.edges.filter(edge => selected.has(edge.id)) : projection.edges;
  if (!caseId) return edges;
  return edges.filter(edge => edge.evidence.some(item => item.caseId === caseId && (!routeId || item.route === routeId)));
}

export function evidenceFor(projection, relationshipId, caseId = "") {
  const edge = projection.edges.find(item => item.id === relationshipId);
  if (!edge) return null;
  const caseRecord = caseId ? projection.cases.find(item => item.id === caseId) : null;
  const mapping = edge.evidence.filter(item => !caseId || item.caseId === caseId);
  const telemetry = caseRecord?.telemetry.filter(item => !item.surface ||
    edge.placement.roles.some(role => role.surface === item.surface)) || [];
  const bindings = projection.detectorBindings.filter(item => item.relationship === edge.id
    && item.operation === edge.operation && item.placement === edge.placement.id
    && item.claim === edge.placement.claimId);
  return {edge,caseRecord,mapping,telemetry,bindings};
}
