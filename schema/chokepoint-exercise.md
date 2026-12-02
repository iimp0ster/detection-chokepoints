# Chokepoint exercise contract

## Authoring and rendering

The Jekyll build runs [the exercise projector](../scripts/chokepoint_exercises.py) through the existing aggregation script. It creates an ignored data file for Liquid. The [v1 schema](chokepoint-exercise.v1.schema.json) defines the resulting public model. Validate the schema and references with `python scripts/chokepoint_exercises.py`.

Container Escape uses a small [authoring overlay](../_data/chokepoint_exercises/container-escape-variations.yml). It adds graph labels, relationships, teaching prompts and fields to look for. The projector joins the existing tradecraft, Sigma index and exercise samples by ID. Procedure IDs come from the catalog. Node and edge IDs are scoped to their procedure. Each edge names its source step, its start node and its end node. The documented step assigns the shared checkpoint ID. A mismatched step order, broken path or cross-procedure rule or log reference fails validation.

The [Jekyll include](../_includes/chokepoint-exercise.html) renders the static trace and reference links. It passes the same model to the [browser component](../assets/js/chokepoint-exercise.mjs). The component manages Learn and Explore, selected lenses, the active graph item and guided progress per procedure. It draws the relationship connectors and entity icons in SVG and uses native buttons and checkboxes for interaction. The renderer contains no Container Escape behavior or route definitions.

Each evidence entry explains what the selected source could contribute. Lead sources support a starting point. Relationship sources help tie the exact caller, action and target together. Outcome sources help corroborate the resulting effect. The state labels indicate which sources the reader selected. The source report carries its own outcome and provenance. The exercise reports no detector performance or measured minimum.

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
