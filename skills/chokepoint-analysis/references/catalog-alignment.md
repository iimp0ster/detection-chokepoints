# Align with the public Detection Chokepoints research

## Resolve the research snapshot

1. Start with the public [Detection Chokepoints repository](https://github.com/iimp0ster/detection-chokepoints). Use the current public `main` revision for a current analysis, or the explicitly requested historical revision. Refresh the public ref when access is available. Read its committed files so an unpublished branch or dirty worktree cannot supply public research by accident.
2. If offline, use the most recent public revision available in the checkout and disclose its SHA with the freshness limit. If no public snapshot can be checked, mark Catalog alignment unverified. Separate the public repository revision from the deployed site when they differ.
3. Start with [the framework](../../../FRAMEWORK.md), [the contributor guide](../../../CONTRIBUTING.md) and the Catalog links in the [README](../../../README.md) at that same revision. Follow the structure those files describe. The paths below describe the current source layout.

## Resolve and reuse a boundary

- Read the matching [terrain entry](../../../scripts/terrain_pilot/entries/) for its objective, platform, routes, operations and evidence. Use the stable slug and published operation, route and artifact IDs where available. Check the [Catalog YAML](../../../chokepoints/) for the entry's variations, linked rules and compatibility fields. A title, keyword or shared ATT&CK technique can find candidates. Compare the actual caller, interface, enforced operation, resource and scope to decide the relationship.
- For a linked [Attack Chain](../../../attack-chains/), check its [terrain data](../../../_data/attack_chain_terrain.json) and the study's [edition manifest](../../../_data/attack_chains/) where present. Use the manifest's `current` edition unless the analysis calls for a historical edition. Cite the edition ID, source path and relevant route or evidence ID. Use a page fragment only when it is verified.
- For a matching boundary, reuse the published model and distinguish what the new observation confirms, what is a new variation of the same boundary, and what the existing research excludes. Keep the published evidence ceiling. Read an applicable reviewed binding before inheriting a detection predicate or claiming coverage. Compare the producer, event fields, joins and prerequisites with the actual local telemetry.
- If the fit is partial, report the closest existing IDs and the difference in scope or operation. Label the proposed extension as a candidate. If there is no defensible match after checking plausible neighbors, state what paths were checked and why a new candidate is needed.

**Example.** An observation of a start request against an existing Windows service can align to the `existing` route of the `remote-execution-tools` terrain entry. A new service registration pertains to a different route in that entry. A supported request shows a request. Establish actual workload or effect with separately attributed evidence. Recheck the current entry before reusing either route ID or its evidence contract.

Report the public commit, Catalog slug, applicable route or operation IDs, evidence or binding references, the relationship and any unresolved gap. Re-read these source records on later analyses so the skill follows new Catalog revisions without maintaining a separate copy.
