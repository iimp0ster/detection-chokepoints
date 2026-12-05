# Chokepoint Identification Framework

> Framework adapted from [Matt Graeber's threat research methodology at Red Canary](https://redcanary.com/blog/threat-detection/threat-research-questions/).

## Derive the strategy

1. **Objective.** Name the resource or state to reach. For example, reading a local file and starting a child process are distinct objectives.

2. **Digital terrain.** Identify the resource manager, caller identity, interfaces and access controls for the platform and version.

3. **Required interaction.** Trace each route as source, operation and target. Identify the input consumed by the next operation and any optional steps.

4. **Chokepoint.** Find the operation shared by the modeled routes, or a set of boundaries that collectively covers them. Name the routes outside that claim.

5. **Telemetry.** Map each producer to what it records. A forwarded copy of a record shares the original producer. A later effect needs a correlation key.

6. **Detection strategy.** Specify the claim, boundary, evidence combinations, joins and gaps. Bind a rule only to an applicable predicate and event family.

7. **Operational tuning.** Choose a profile for how the result will be used. Document local exclusions and the routes those exclusions can miss.

8. **Validation.** Test the claim against cases and controls. Record the tested environment, observations and limits. Proposed collection requirements remain hypotheses.

## Worked example

On the conventional Windows loader routes, a startup import and a runtime module request converge at resolution and mapping. An image-load record can identify a mapped image in a process. Attributing execution to that image requires additional evidence. A forwarded copy of the same image-load record adds a delivery path and shares the original producer.

## Operational profiles

**Research.** Baseline legitimate and unusual relationships. Explore collection and test hypotheses.

**Hunt.** Prioritize cases using actor, target, local policy and earlier activity.

**Analyst.** Select results for actionable triage when local tuning and validation support it.

A filter can improve triage while excluding a route. Validate the intended claim and record what the filter misses.
