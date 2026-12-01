---
layout: default
title: "Container Escapes: Detecting Isolation Boundary Abuse"
description: "Follow host data access, host execution, and SSH trust through different container isolation boundaries."
---

<link rel="stylesheet" href="{{ '/assets/css/detection-lens-explorer.css' | relative_url }}" />

<section class="ac-index-hero lens-research">
  <div class="ac-index-hero-inner">
    <h1>Container Escapes: Detecting Isolation Boundary Abuse</h1>
    <p>Follow the operation from workload to host or destination, then check what the evidence can confirm.</p>
  </div>
</section>

<section class="max-w-[1100px] mx-auto px-6 py-8 ac-prose lens-research" markdown="1">

A workload sends a request to a container runtime. The runtime starts another container. A host file is read and its contents come back. Each step answers a different question. Who sent the request? Which process read the file? Did the data reach the requester? In 2026, Sysdig reported that an attacker used Docker management access from a workload and recovered host-file contents. It also reported reads from the Kubernetes API. Those API reads belong to a separate control-plane path. [Sysdig, Phase 1 and Phase 2](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape)

Start with the result you need to explain. Use the host or destination evidence to establish what happened, then work back to the workload, management principal, or host actor that caused it.

[Follow the three paths in the Lens Explorer]({{ '/lens-explorer/container-escape/' | relative_url }}) · [Container Escape Variations in the catalog]({{ '/chokepoints/container-escape-variations/' | relative_url }})

## Did the workload obtain host data?

1. **Find the protected object.** A host mount or namespace transition tells you which resources might be reachable. For a completed read, resolve the object to determine whether it belongs to the host. Bind the source version when you need to establish acquisition of designated data. An approved diagnostic or backup can touch the same file.
2. **Follow the bytes through the runtime.** A daemon can read on behalf of a workload. containerd also disclosed a path that made a read-only copy available in a workload. A completed local read supports access to that copy. To establish host provenance, find the copy or job record that binds the original version to what was delivered.
3. **Check the recipient and policy.** Confirm who received the data and which policy applied. A successful Kubernetes Secret request can explain how a workload obtained credential material. Check whether the data actually came from the designated node object before making a host-data claim.

[containerd advisory, Impact](https://github.com/containerd/containerd/security/advisories/GHSA-crp2-qrr5-8pq7#impact) · [Kubernetes, hostPath](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath) · [Container credential access lesson]({{ '/lens-explorer/' | relative_url }}?lesson=resilience)

## Did attacker-controlled code execute under host authority?

1. **Qualify the execution context.** A namespace operation can explain the route. Record the namespace type and target, the result, and the relevant process instance. PID namespace reassociation affects later children. A namespace event by itself leaves host execution open.
2. **Check what the runtime actually did.** Bind a daemon or shim request to the instance or operation it created. Distinguish a workload-originated request from an external API caller deploying a new container.
3. **Follow the later launch.** A runtime binary change can precede execution by a normal operator. Check that the launch consumed the affected generation. A nearby process start could have consumed a clean binary or come from an unrelated maintenance job.

[runc disclosure, Overview](https://www.openwall.com/lists/oss-security/2019/02/11/2) · [containerd shim advisory, Impact](https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4#impact) · [Linux setns, PID namespaces](https://man7.org/linux/man-pages/man2/setns.2.html#DESCRIPTION)

When a downstream execution uses shared-writable file staging, the existing Land and Run entry covers that interaction. Check the staging evidence before applying it. [Linux Shared-Writable Staging to Execution]({{ '/chokepoints/ssh-land-and-run/' | relative_url }})

## Would the server accept a new key?

1. **Find the change.** A local trust file can change through direct host access, a delegated job, or approved rotation. Identify the affected account and the exact change before assigning a cause.
2. **Check effective trust.** Resolve which key sources the server uses for that account and whether the new key would be eligible under the effective account and connection policy. A write can be ineffective. A configured central publisher can change effective trust without a node escape.
3. **Check for later use.** An authenticated session answers a separate question. Start with the destination account and credential evidence, then work back to the authorized change or originating workload.

[OpenSSH, key lookup and trust directives](https://man.openbsd.org/sshd_config) · [Datadog, SSH persistence and campaign impact](https://securitylabs.datadoghq.com/articles/analysis-of-teamtnt-doppelganger/) · [Docker SSH backdoors lesson]({{ '/lens-explorer/' | relative_url }}?lesson=minimum)

## Where to look first

<div class="table-wrapper overflow-x-auto" role="region" aria-label="Defensive observation points" tabindex="0" markdown="1">

| What you have | What it can establish | What to look for next |
|---|---|---|
| Admission or API audit | Who requested a deployment or operation and the recorded disposition at the retained audit stage | Runtime instance, accepted job, completed operation |
| Endpoint or kernel event | A resolved host operation or process context, if the sensor captured it | Boot-scoped workload identity, exact object or code generation, applicable authorization |
| Host integrity record | A runtime file or trust source changed | Which actor did it, whether the change took effect, what later consumed it |
| Destination or off-node evidence | Data reached a recipient, trust became effective, or a host action occurred, within the scope of the witness | Exact lineage to the initiating actor and a check for an authorized alternative |

</div>

Without runtime telemetry, start from the evidence you have. A host integrity change and a destination authentication record can justify investigation even while workload origin remains open. A read-only disclosure can remain invisible if neither the host read nor the recipient is observable.

## What the studies checked

<div class="table-wrapper overflow-x-auto" role="region" aria-label="Study findings" tabindex="0" markdown="1">

| Study | Finding | Scope |
|---|---|---|
| Gate B, synthetic | 4/4 primary positive canary writes confirmed with the full modeled evidence set | Direct and delegated paths used different evidence combinations. |
| Gate C, measured | 8/8 primary delegated effects and 0/8 primary direct effects confirmed with full instrumentation | Two delayed positive controls are outside the primary counts. The study used a fixed canary and an instrumented helper. |
| Gate C.2, measured | 24/39 downstream effects and 7/14 causal links confirmed with supplemental evidence | The study used inert records and a fake read marker. These were distinct claims with different denominators. |
| Gate C.3, synthetic | The complementary observation model confirmed 16/16 downstream effects compared with 10/16 in the original model | Replay of modeled observations. |

</div>

Use the studies to compare what evidence adds to a claim. The graphs show proposed routes and simulated placements. The lab rows measure or model specific canary behavior, with their own scope and evidence labels. [Published research studies]({{ '/research/' | relative_url }})

## Runtime task-start requester binding
{: #runtime-requester-binding }

Can a defender distinguish an unexpected containerd task start from approved administration when native records lack a requester-to-task key? We evaluated five harmless native cases after a separate passing qualification. Each scored case had one task start. We replayed the same five completed windows across all 16 evidence profiles. The 16 additional qualification replays bring the archived total to 96 rows. Gate C.2 remains a separate cohort with different claims and denominators. Gate C.3 remains synthetic, and the original 80-case native study remains unexecuted.

### Atomic matches and correlated findings

In offline replay, the pinned Research Sigma topic selector matched the exact `/tasks/start` topic in native event projections from 5/5 scored cases, including 2/2 approved starts. The separate experimental correlation retained 1/1 unexpected start, escalated 0/2 approved starts, excluded 1/1 unrelated start, and left 1/1 conflicting-policy case unresolved. The full native profile reproduced 5/5 final synthetic dispositions. [Task-start Sigma rule]({{ '/chokepoints/container-escape-variations/#sigma-research-containerd-task-start' | relative_url }})

<div class="table-wrapper overflow-x-auto" role="region" aria-label="Scored task-start cases" tabindex="0" markdown="1">

| Scored case | Atomic matches | Synthetic and native final disposition |
|---|---:|---|
| Routine approved start | 1 | Authorized |
| Unexpected start | 1 | Unexpected |
| Approved administrative equivalent | 1 | Authorized |
| Unrelated start | 1 | Out of scope |
| Conflicting policy | 1 | Unresolved |
{: .data-table }

</div>

The selector remains a lifecycle lead. The correlation candidate requires a backend to preserve the exact topic, runtime namespace and task ID, Linux Audit requester fields, process lifetime, bounded time and applicable policy. All five Sigma candidates remain at Research maturity. An unresolved or unreported finding leaves authorization open.

### Why the minimum differed

- **R** is the native containerd task-start event, including the runtime namespace, task ID and task PID.
- **D** is the Linux Audit client launch with exact arguments, login UID and session. The client PID belongs to the requester process.
- **A** is the separately sealed operational policy. The evaluator matched actor, action, namespace, object and validity interval against bounded times. An applicable allow or deny required one matching policy record. Missing, conflicting or nonunique records left the decision unresolved.
- **H** is the independently collected running-state readback and PID lifetime witness. It corroborated the task generation in the same verified single-writer capture window.

The synthetic fixture supplied the exact requester-to-task instance key, so **RDA** reproduced all five final dispositions in the model. Native Linux Audit recorded the authenticated login UID, session and exact local launch arguments. The containerd event reported the task ID and PID. **RDH** supported bounded requester binding in 4/4 in-scope cases by matching the audited object to the start and corroborating the running generation. The verified single-writer condition constrained competing requests. The generation check addressed PID reuse. A nearby timestamp alone leaves the binding unresolved.

**RDAH** was the smallest tested native profile that reproduced all five final dispositions. Adding A to RDH qualified two allows and one deny. The policy conflict remained unresolved even with a supported binding. The unrelated start was outside the designated scope. The sealed policy and single-writer condition were experimental inputs. The result supports requester inference within those windows. Direct RPC causality, concurrent production attribution, successful container escape detection and universal chokepoint coverage remain unestablished.

### Native evidence ablation

Each row covers the same five completed scored windows. Bindings and running witnesses count only the four in-scope cases. The decision columns partition all five. All source combinations use the same experimental scope and qualification conditions.

<div class="table-wrapper overflow-x-auto" role="region" aria-label="Native task-start evidence ablation" tabindex="0" markdown="1">

| Profile | Atomic matches | Bindings | Running witnesses | Authorized | Unexpected | Out of scope | Unresolved |
|---|---:|---:|---:|---:|---:|---:|---:|
| None | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| R | 5 | 0 | 0 | 0 | 0 | 1 | 4 |
| D | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| A | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| H | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| RD | 5 | 0 | 0 | 0 | 0 | 1 | 4 |
| RA | 5 | 0 | 0 | 0 | 0 | 1 | 4 |
| RH | 5 | 0 | 4 | 0 | 0 | 1 | 4 |
| DA | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| DH | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| AH | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| RDA | 5 | 0 | 0 | 0 | 0 | 1 | 4 |
| RDH | 5 | 4 | 4 | 0 | 0 | 1 | 4 |
| RAH | 5 | 0 | 4 | 0 | 0 | 1 | 4 |
| DAH | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| RDAH | 5 | 4 | 4 | 2 | 1 | 1 | 1 |
{: .data-table }

</div>

These are final-window comparisons. The native capture lacked comparable first-availability timestamps across sources for the synthetic early cutoff. Production latency, event loss and false positive rates remain unmeasured.

### Reusing the workflow

1. Start with a reported objective and security boundary. Use KubeHound's attack-path model to assess possible Kubernetes reachability and prerequisites. Its paths frame research questions. This pilot measured native operation records separately. [Reviewed KubeHound source](https://github.com/DataDog/KubeHound/tree/2a0de2661bd3db5e1dc6117efec47fe3995f6752)
2. Define a harmless named scenario with exact steps, checks, approved equivalents, unrelated activity and conflicting evidence. The reviewed TTPForge schema supports named steps, prerequisites and structured results. The native run used scoped Ludus and Proxmox management, a local launcher and the containerd client with runc. [Reviewed TTPForge step results](https://github.com/facebookincubator/TTPForge/blob/508f9154b9898d1ca343d6624c4b33186b2329a4/pkg/blocks/results.go)
3. Generate deterministic offline evidence and validate observations before evaluating detectors. EvidenceForge generated the Linux syslog background. A local renderer generated explicitly synthetic containerd-shaped records. Ground truth stayed separate from selector and correlation inputs. [Reviewed EvidenceForge formats](https://github.com/Cisco-Talos/EvidenceForge/blob/79fcfcdf3726168dacfede5a27aab2aa7a2f3d69/docs/reference/EVIDENCE_FORMATS.md)
4. Provision a disposable environment through approved automation. Verify effective isolation, collector readiness, memory-only raw capture and a clean disk checkpoint. Qualify ordinary runtime function first. Stage-level receipts separated launch failures from observation failures. A separate runtime diagnostic confirmed that the native snapshot mount denied execution of the inert entrypoint. A dedicated volatile runtime location restored ordinary operation and preserved the evidence mount restrictions.
5. Collect native records from reviewed harmless operations. Verify each restoration independently. Replay sealed policy and sanitized observations before joining the scored case labels. Compare the same cases across source combinations and carry unsupported findings forward as unresolved.

The native work used 10 cumulative dispatches and 25 minutes 17.73 seconds of native execution, including qualification and diagnostic work. All 6 final-phase restorations verified. The disposable guest finished powered off, isolated and restored. Independent review reproduced 96/96 archived replay rows.

## Research backlog
{: #what-remains-open }

- Distinguish simultaneous requesters and task generations under concurrency, retries, restarts, and delayed or missing events.
- Validate the authorization-aware correlation in a supported backend against representative administrative controls. Measure evidence availability and timing before revisiting maturity.
- Trace runtime jobs to later host effects, copy provenance, and effective destination trust as separate claims. Assess other routes independently before drawing cross-variant conclusions.

</section>
