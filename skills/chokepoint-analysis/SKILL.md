---
name: chokepoint-analysis
description: Map threat intel or defensive telemetry to digital terrain, a candidate detection chokepoint, a normalized detection shape, and evidence-backed links to other chokepoints. Use for evidence-backed detections, Attack Chains, and intel-to-detection feed entries.
---

# Chokepoint Analysis

Turn a scoped source observation into a terrain map and a detection placement an analyst can check. Start with the [Chokepoint Identification Framework](../../FRAMEWORK.md) and evidence you are authorized to use. Draft the map, detection shape, supporting evidence and Catalog alignment. Keep unobserved routes and untested detectors at candidate status.

## Use the current public Catalog

On each analysis, consult the current public Detection Chokepoints source. Follow [Catalog alignment](references/catalog-alignment.md) to resolve the revision, read the matching Catalog and Attack Chains records, and cite their stable IDs. Reuse the researched terrain, routes and evidence contract when the enforced boundary matches the case. If a match requires an unsupported assumption, keep it conditional and name the gap. The skill reads the Catalog at analysis time.

## Map what moved

- Cite the report passage, export scope or retained record. State the producer, time window and counted unit. Separate external observations from what the affected environment recorded.
- Define the objective and starting state. Name the platform and version, resource manager, interfaces, and authorization or trust conditions that constrain the route.
- Trace **source → bridge → sink** for each supported route. Name the initiating principal, session or workload, the interface it crossed, and the resource or state it reached. Mark required and optional operations, alternate starting states, and which system owns each decision or observation.
- Select a boundary the scoped route must cross and name a sensor that can observe it. Explain the variants it covers, alternate routes outside its scope, and legitimate activity that crosses it. If no boundary is supportable, report the gap.

## Normalize the detection shape

Describe the actor-to-operation-to-resource relationship in plain language before picking a field or event ID. Then name the minimum records and join keys needed to establish it. Give each producer its own role. For an HTTP path, for example, the ingress and origin may share a trusted request ID. At a proxy or other shared intermediary, verify whether an identity belongs to the intermediary or to the originating workload. A later process or file change still needs a device or workload identity and an independently observed result. Time proximity on its own leaves the join open.

For each candidate, phrase the alert claim at the earliest supported level. Then state what record would establish acceptance or state change and what would confirm the next effect. Check a routine lookalike and call out coverage gaps. Labels, provider classifications and fixtures keep their original scope. For a particular SIEM, verify the native event family, mapped fields, audit settings and retained values against its local data before qualifying the detection.

## Link to existing chokepoints

Use the verified Catalog revision and preserve the existing terminology and IDs. Use this relation vocabulary when adding a link.

- **Same boundary** when both cases depend on the same enforced operation on the same kind of resource.
- **Upstream or downstream** when the first operation can supply an input or outcome for the second. Name what must be observed to join them and mark an unverified handoff as conditional.
- **Shared telemetry** when two boundaries can use the same records but have different operations, actors or effects.

For the analyst, lead with what was observed and what to check next. Include the terrain and routes, the matched Catalog boundary or new candidate, the normalized detection shape, log producers and joins, follow-on proof, and remaining limits. Include the public Catalog revision and any Attack Chain edition used. For a feed, retain provenance, scope, candidate status and relation predicates in the machine-readable version. Catalog or rule changes are separate proposals for review.

Use published reports or defensive telemetry from an authorized environment. Keep credentials, private case identifiers, internal endpoints and raw payloads out of examples intended for sharing. Record where evidence is unavailable and carry that limit into the candidate claim.

Read [the worked example](references/edge-example.md) when mapping decoy or exposure intel into an owned-device investigation or linking a potential downstream chokepoint.
