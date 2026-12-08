# Chokepoint Identification Framework

> Framework adapted from [Matt Graeber's threat research methodology at Red Canary](https://redcanary.com/blog/threat-detection/threat-research-questions/).

## Derive the strategy

1. **Objective.** Name the resource or state to reach. For example, reading a local file and starting a child process are distinct objectives.

2. **Digital terrain.** Identify the resource manager, caller identity, interfaces and access controls for the platform and version.

3. **Alternative procedures.** Trace each route from source through the native operation to the affected resource. Mark optional stages and record which starting conditions make the route possible.

4. **Chokepoint.** Find the operation shared by the modeled routes, or a set of boundaries that collectively covers them. Name the routes outside that claim.

5. **Claim-specific telemetry.** For a single decision, such as observing a request or attributing an effect, identify the original producers and exact joins it needs. A forwarded event adds delivery resilience and shares its original producer.

6. **Assumptions and detector logic.** Test necessity with a counterexample. Apply ADE to the rule's intended scope and compare supported positives, benign controls and missing fields in a declared backend.

7. **Defensive placement.** Choose a Research, Hunt or Analyst role according to the available producers and the action a result supports. Consider prevention or an additional observer when they cover a different boundary.

8. **Residual limits.** Record the tested routes, backend and evidence. Revisit the placement when tradecraft, collection or local policy changes.

## What the evidence supports

| Question | What to record |
| --- | --- |
| What must happen? | A native interaction required under the stated objective, starting conditions and terrain. Revisit the scope when a supported route reaches the objective without it. |
| What can vary? | Tools, identities, timing, protocols and other implementation choices. A stable fingerprint can help select a case while the operation remains possible without it. |
| What did the sensor observe? | The original producer, event family and recorded fields. State whether it saw an attempt, acceptance or result. |
| What corroboration does the defender require? | The independent records and join keys used to evaluate a claim. A duplicate event adds delivery redundancy while retaining the original producer. |
| Was the activity malicious? | Compare policy, authorization and surrounding actions. An ordinary native operation can occur in approved and malicious activity. |
| What was the outcome and who caused it? | Establish the resource effect with its own evidence. Bind it to the process, principal or session before making a causal claim. Organization or campaign attribution requires its own support. |

## Worked example

On the conventional Windows loader routes, a startup import and a runtime module request converge at resolution and mapping. Consider an image-load event for a process that never invokes the mapped module. The event still supports the mapping claim. Execution requires a separate observation tied to that process and image. Approved and unapproved loads can produce the same mapping event, so check authorization separately.

Compare candidate telemetry bundles for each claim. Record which cases they confirm, which controls they incorrectly confirm, and which cases become unresolved when producers or join keys are missing. Report the tested routes and environment alongside any measured rate. See the [site reference and relationship map](https://iimp0ster.github.io/detection-chokepoints/framework/).

## Operational profiles

**Research.** Baseline legitimate and unusual relationships. Explore collection and test hypotheses.

**Hunt.** Prioritize cases using actor, target, local policy and earlier activity.

**Analyst.** Select results for actionable triage when local tuning and validation support it.

A filter can improve triage while excluding a route. Validate the intended claim and record what the filter misses.

## Challenge the stated coverage

Check necessity against alternate routes and starting conditions. Check each source for its original producer, event meaning, available keys and development of the expected outcome. A native boundary can hold while the observation, attribution or alert remains unavailable.

For detector logic, use the upstream Adversarial Detection Engineering taxonomy. Evaluate normalization, alternative in-scope procedures, context and predicate semantics against a predeclared expectation. Distinguish a reproducible defect in the intended scope from an accepted exclusion, a collection gap or an untested hypothesis. Record a complementary placement when it answers a needed claim. [ADE taxonomy maintained by Nikolas Bielski and Daniel Koifman](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework/blob/491bb85fe7e45d4f862cf555f0b919d5740eb0f1/docs/taxonomy/overview.md)
