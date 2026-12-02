# Chokepoint exercise contract

## Authoring and rendering

The Jekyll build runs [the exercise projector](../scripts/chokepoint_exercises.py) through the existing aggregation script. It creates an ignored data file for Liquid. The [v1 schema](chokepoint-exercise.v1.schema.json) defines the resulting public model. Validate the schema and references with `python scripts/chokepoint_exercises.py`.

Container Escape uses an [authoring overlay](../_data/chokepoint_exercises/container-escape-variations.yml) for graph labels, relationships, prompts and evidence contributions. The projector joins the tradecraft, Sigma index and sample metadata by ID. Every graph item names a documented source step. An edge declares its endpoints and the telemetry that could observe that step directly. A node must touch the edge for its source step.

Rules and samples carry a published evidence scope with a procedure and step ID. A checkpoint, when present, must agree with that trace. Namespace launch samples name the later namespace request as their checkpoint context and keep the utility launch as their evidence step. Graph item links have an explicit role.

| Role | Validation |
| --- | --- |
| Direct | The published evidence step matches the selected item’s source step. |
| Upstream | The link names an earlier edge in the same trace and the evidence scope matches that edge’s step. |
| Downstream | The link names a later edge in the same trace and the item maps an outcome evidence source. Sigma selectors are scoped to direct or upstream detection leads. |

The [Jekyll include](../_includes/chokepoint-exercise.html) and the [Detection Strategy matrix](../_includes/container-escape-practitioner-coverage.html) render from the same projection the [browser component](../assets/js/chokepoint-exercise.mjs) uses. The matrix shows direct step visibility, relationship corroboration and later outcome corroboration. Learn uses the stage list for progress, navigation, completion and announcements. The component keeps selections and progress when a reader switches modes.

Lead sources support a starting point. Relationship sources help tie the exact caller, action and target together. Outcome sources help investigate a later effect. The source report keeps its own outcome and provenance. Lens selections describe potential visibility and leave actual observations and outcomes unverified.

## Verification

Use the Jekyll build to check that the static trace, telemetry matrix and evidence anchors agree with the projected data. Run the Python regression suite after building. The Node tests exercise all 32 lens combinations and verify that Learn navigation follows the stage list after adding or removing a stage.

## Existing links

| Incoming link | Destination |
| --- | --- |
| Container Escape page without exercise parameters | Learn |
| Variation link or valid candidate procedure query | Explore for that procedure |
| Old Container Escape Explorer with a valid variation query or path fragment | Same procedure in the embedded Explorer |
| Old modeled objective or route | Retirement notice and links to documented procedures |
| Unknown legacy procedure | List of documented procedures |
| Legacy path with JavaScript disabled | Four links into the static exercise |
| Existing tradecraft, Sigma, log and replay fragments | The original evidence sections |

The main Lens Explorer continues to handle its Windows and PHP studies. The old retirement notices for archived Container Escape research stay available.

## Reusing the component

An entry can supply resolved v1 data under `_data/chokepoint_exercises/` and mount the include after its variations. A small source adapter is preferable when the entry already has published procedure, artifact and detection IDs. Reuse those IDs and anchors in the projection. Add a sidebar link and a built-page test that verifies every referenced anchor.

- **ClickFix** already documents variants and detection stages. Most of the work is checking which reported variants traverse each stage and authoring telemetry contributions for clipboard seeding and interpreter execution. Treat second-stage retrieval as an optional reported path where appropriate. The ordinary catalog layout needs an exercise mount and sidebar link.
- **SSH Land-and-Run** already documents staging, immediate and delayed consumption, and cases where a file read supplies evidence that process creation misses. Author separate documented traces and link their existing evidence and rule sections. The ordinary catalog layout needs the same mount as ClickFix.
- **Other entries** can use separate documented traces and shared checkpoint IDs. The v1 contract expects each trace to be a connected sequence. A graph that branches within one procedure would require a contract and renderer change.
