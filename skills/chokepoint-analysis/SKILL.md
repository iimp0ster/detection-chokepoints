---
name: chokepoint-analysis
description: Map threat intel or defensive telemetry to digital terrain, a candidate detection chokepoint, a normalized detection shape, and evidence-backed links to other chokepoints. Use for evidence-backed detections, Attack Chains, and intel-to-detection feed entries.
---

# Chokepoint Analysis

Turn a scoped observation into a detection placement an analyst can check in their own environment. Start with the [Chokepoint Identification Framework](../../FRAMEWORK.md), the existing [Catalog](../../chokepoints/) and [Attack Chains](../../attack-chains/), and source evidence you are authorized to use. Reuse an existing boundary when it fits the scope.

## Map what moved

- Cite the report passage, export scope or retained record. State the producer, time window and counted unit. Separate external observations from what the affected environment recorded.
- Trace the **source → bridge → sink**. Name the initiating principal, session or workload, the interface it crossed, and the resource or state it reached. Show any ownership, trust, execution or authorization change. Identify which system owns each decision or observation.
- Select a boundary that the claimed activity has to cross in this terrain and that a named sensor can observe. Explain which variants share it, which variants take a different route and which lookalike activity can cross it legitimately. If no boundary is supportable, report the gap.

## Normalize the detection shape

Describe the actor-to-operation-to-resource relationship in plain language before picking a field or event ID. Then name the minimum records and join keys needed to establish it. Give each producer its own role. For an HTTP path, for example, the ingress and origin may share a trusted request ID. At a proxy or other shared intermediary, verify whether an identity belongs to the intermediary or to the originating workload. A later process or file change still needs a device or workload identity and an independently observed result. Time proximity on its own leaves the join open.

For each candidate, phrase the alert claim at the earliest supported level. Then state what record would establish acceptance or state change and what would confirm the next effect. Check a routine lookalike and call out coverage gaps. Labels, provider classifications and fixtures keep their original scope. For a particular SIEM, verify the native event family, mapped fields, audit settings and retained values against its local data before qualifying the detection.

## Link to existing chokepoints

Look for an existing Catalog boundary before proposing a new one. Use this relation vocabulary when adding a link.

- **Same boundary** when both cases depend on the same enforced operation on the same kind of resource.
- **Upstream or downstream** when the first operation can supply an input or outcome for the second. Name what must be observed to join them and mark an unverified handoff as conditional.
- **Shared telemetry** when two boundaries can use the same records but have different operations, actors or effects.

For the analyst, lead with the observed tradecraft and a decision about what to pull, what to alert on or what would expand incident scope. Provide the terrain, proposed chokepoint, normalized detection shape, available logs, follow-on proof, related anchors and evidence limits. For a feed, keep the source, scope, candidate status, and relation predicates in the machine-readable version too.

Use published reports or defensive telemetry from an authorized environment. Keep credentials, private case identifiers, internal endpoints and raw payloads out of examples intended for sharing. Record where evidence is unavailable and carry that limit into the candidate claim.

Read [the worked example](references/edge-example.md) when mapping decoy or exposure intel into an owned-device investigation or linking a potential downstream chokepoint.
