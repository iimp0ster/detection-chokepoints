---
layout: chokepoint
title: Container Escape Variations
description: "Follow the routes from a Linux workload to host data, host execution, or persistent SSH trust."
permalink: /chokepoints/container-escape-variations/
catalog_kind: research-profile
profile_maturity: Research
mitre_ids: [T1611]
research_url: /research/container-escape/
explorer_url: /lens-explorer/container-escape/
threat_summary: "Sysdig reported Docker management access from a workload, recovery of host files, and an nsenter fallback. The same report describes a separate Kubernetes API read. Start with the result you can establish."
threat_source: "https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape"
threat_source_label: "Sysdig, Phase 1 and Phase 2"
scope_note: "The research has not established a universal observable container escape chokepoint."
related_entries:
  - slug: ssh-land-and-run
    relationship: Execution
    scope: "Follow when host code is staged in a shared-writable location and then consumed."
  - slug: web-shells
    relationship: Persistence
    scope: "Follow when a web shell provides foothold or persistence. Effective SSH trust has a separate evidence contract."
  - slug: browser-credential-theft
    relationship: Credential Access
    scope: "Follow when the protected target is a browser credential store and the downstream activity meets the entry's mechanism."
  - slug: edr-bypass-techniques
    relationship: Defense Evasion
    scope: "Compare separately evidenced security-tool impairment within the entry's platform scope. Container escape alone establishes no impairment."
---

<section class="cp-section-card" id="attack-chokepoints" markdown="1">
<div class="cp-section-heading-row">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/chokepoint.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading">Attack Chokepoints <span class="section-sub">Research candidates</span></h2>
</div>

<div id="boundaries" markdown="1">

### Isolation boundaries
{: #isolation-boundaries }

To establish an escape, identify the originating workload, its isolation boundary and the host resource or authority it reached. T1611 covers workload escape; T1610 covers deployment. Distinguish external managers, new workloads and host-native actors. Kubernetes Secret access or cloud actions can meet an objective without escaping the node. [ATT&CK T1610, Deploy Container](https://attack.mitre.org/techniques/T1610/)

**Prerequisites.** Identify the actor, node, expected policy and available access. Configuration, permissions, version and lifecycle determine possible routes. Mounts, shared namespaces and management grants may predate compromise.

**What varies.** A workload may access a mapping, change namespaces, delegate to a controller or read a runtime-created copy. Process starts, namespace transitions, host writes and new grants depend on the route.

</div>

<div id="candidates" markdown="1">

### Candidates by objective
{: #candidates-by-objective }

<div class="table-wrapper" role="region" aria-label="Candidates by objective" tabindex="0" markdown="1">

| Objective | Necessary interaction for the candidate | What else can explain the result |
| --- | --- | --- |
| Host action through delegation | A privileged controller performs the host-enabled operation. This is the highest-priority candidate. Bind the authenticated requester and completed job to the exact host result. | A direct host grant, a different controller, deployment by an external principal, or approved administration. |
| Acquisition of protected host data | A recipient acquires a representation derived from the protected version. Establish whether that recipient was outside the intended policy. Observe direct read, delegated delivery, or copy materialization and receipt as appropriate. | Approved backup or projection, a stale copy, or a different management-plane source. |
| Execution under host authority | A qualified host action must occur. For runtime binary replacement, a later invocation has to consume the affected generation. Scope this candidate to that mechanism. | A valid package update or unrelated launch. Namespace, daemon, or scheduler execution can avoid runtime replacement. |
| Persistent SSH trust | The applicable server resolution accepts the exact key as eligible for the named account and connection context. A local trust input is one scoped candidate. | Key rotation, authorized administration, or a configured publisher. Authentication and additional factors are later claims. |

</div>

Downstream effects include credential access, execution, persistent trust, integrity changes and service disruption. Compare modeled routes and prevention cuts for [protected host data]({{ '/lens-explorer/container-escape/' | relative_url }}?objective=data), [host execution]({{ '/lens-explorer/container-escape/' | relative_url }}?objective=execution), or [persistent SSH trust]({{ '/lens-explorer/container-escape/' | relative_url }}?objective=trust).

</div>
</section>

<section class="cp-section-card" id="variations" aria-labelledby="variations-title" markdown="1">

<div class="cp-section-heading-row">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-variations.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="variations-title">Tradecraft Variations</h2>
</div>

Variations describe ways attackers pursue an objective. They are grouped by behavior, not by exploit or campaign. One attack can involve several variations.

### Different routes, same objective

Two ways to acquire protected host data:

<div class="table-wrapper" role="region" aria-label="Comparing two routes to protected host data" tabindex="0" markdown="1">

| Source example | What varies | What to look for |
| --- | --- | --- |
| [Sysdig incident]({{ '/chokepoints/container-escape-variations/' | relative_url }}#intel-sysdig-docker-delegation) (in the wild) | A Docker-managed job accesses host data. | Bind the requester and completed job to the delivered host data. |
| [Containerd CRI advisory]({{ '/chokepoints/container-escape-variations/' | relative_url }}#intel-containerd-cri-copy) (vulnerability disclosure) | Provisioning makes a host copy readable inside a workload. | Bind the original data version to the copy and recipient. |

</div>

Both raise the same question: **Did the recipient acquire protected host data?** The evidence differs by route. Other objectives include host execution and SSH persistence. Some control-plane routes never cross host isolation.

[Compare attack paths in Lens Explorer]({{ '/lens-explorer/container-escape/' | relative_url }}?objective=data) or [see what your telemetry can establish](#detection-strategy).

{% include container-escape-intelligence.html %}

<details class="research-field-notes" markdown="1">
<summary>Mechanism notes</summary>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Namespace abuse</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

Sysdig reports an `nsenter` fallback. Reassociation requires a usable target context and sufficient authority. Check the namespace type, identity and operation result. For PID namespace changes, follow the later child. Approved debugging and runtime housekeeping can look similar. The report does not confirm an effect for every transition. [Sysdig, Phase 1](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) · [Linux setns, PID namespaces](https://man7.org/linux/man-pages/man2/setns.2.html#DESCRIPTION) · [Kubernetes node debugging](https://kubernetes.io/docs/tasks/debug/debug-cluster/kubectl-node-debug/)

</div>
</details>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Host filesystem exposure</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

Host mappings can expose resources before compromise. Aqua reported host filesystem access, cron changes and execution, but provides limited operation-level lineage. Check the resolved object, completed operation and policy. Backup and node agents can produce similar activity. [Aqua, “Using rootkits in the wild,” steps 1–4](https://www.aquasec.com/blog/advanced-persistent-threat-techniques-container-attacks/) · [Kubernetes hostPath](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath)

</div>
</details>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Runtime management abuse</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

A runtime daemon can perform host-enabled jobs for a workload or provision privileged workloads for external callers. CVE-2020-15257 exposed an abstract containerd shim endpoint under specific network-namespace and UID conditions, so a mounted socket is only one route. Identify the authenticated caller, request result, completed job and target. [Sysdig, Phase 1](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) · [Datadog, “Malicious payload deployment”](https://securitylabs.datadoghq.com/articles/analysis-of-teamtnt-doppelganger/) · [containerd shim advisory, Impact](https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4#impact)

</div>
</details>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Kernel and runtime vulnerabilities</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

Cgroup v1 research separates a host control change from later host execution. Shared-kernel research demonstrates a memory corruption route. Runtime disclosures describe leaked host references, binary replacement and redirected privileged writes. Check the affected component and prerequisites. Tie later execution to the affected generation or earlier action. [Unit 42, CVE-2022-0492, Figures 7–9](https://unit42.paloaltonetworks.com/cve-2022-0492-cgroups/) · [CVE-2022-0185, kCTF full-chain discussion](https://www.willsroot.io/2022/01/cve-2022-0185.html) · [runc reference advisory](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv#impact) · [runc original lifecycle disclosure](https://www.openwall.com/lists/oss-security/2019/02/11/2) · [runc write-redirection advisory](https://github.com/opencontainers/runc/security/advisories/GHSA-cgrx-mc8f-2prm#impact)

</div>
</details>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Runtime-mediated disclosure</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

The containerd CRI advisory describes read-only host copies exposed during provisioning. Later reads can stay inside the workload. Bind the original data version to the copy and recipient. Matching contents may be stale or unrelated. [containerd CRI advisory, Impact](https://github.com/containerd/containerd/security/advisories/GHSA-crp2-qrr5-8pq7#impact)

</div>
</details>

<details class="chokepoint-item">
<summary class="chokepoint-header"><span class="cp-title">Composed boundary interactions</span><span aria-hidden="true" class="cp-chevron">▸</span></summary>
<div class="chokepoint-body" markdown="1">

Wiz demonstrated a read-only host mapping that exposed a Unix socket and a separate daemon job that created a privileged workload. Mapping and job authorization are distinct controls. The demonstration establishes reach and broader access; protected-data delivery or host execution needs separate evidence. [Wiz, “Privilege escalation & RCE”](https://www.wiz.io/blog/nvidia-ai-vulnerability-deep-dive-cve-2024-0132)

</div>
</details>

</details>

</section>

<section class="cp-section-card" id="detection-strategy" aria-labelledby="detection" markdown="1">
<div class="cp-section-heading-row">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-detection.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="detection">Detection Strategy</h2>
</div>

<!-- defensive-coverage -->

{% include container-runtime-binding.html class="research-field-notes" %}

<details class="research-field-notes" id="detection-notes" markdown="1">
<summary>Field and correlation notes</summary>

An exposure or request is a lead. Join the authenticated requester, runtime task and terminal operation to the resolved host target. Compare the intended authorization for that workload and time. Confirm the outcome with independent evidence before attributing it. A shared host or a nearby timestamp alone can join unrelated work.

For a copied resource, bind the original version to the recipient. For runtime integrity, use the same executable generation. For SSH, verify the actual trust source and named account. [ATT&CK DET0219](https://attack.mitre.org/detectionstrategies/DET0219/)

</details>

<div class="catalog-research-note" id="limits" markdown="1">

### Research limits
{: #research-limits }

Gate B and Gate C.3 are synthetic. Gates C and C.2 measured inert fixtures with scoped attribution. A separate [requester-binding study]({{ '/research/container-escape/#runtime-requester-binding' | relative_url }}) tested five inert task starts in verified single-writer windows. Field performance and false positive rates remain unmeasured. Workload attribution across concurrent requests, completed host actions and late terminal records remain open. [Published Research Studies]({{ '/research/#lab-results-and-synthetic-replays' | relative_url }})

</div>

</section>

<section class="cp-section-card" id="prevention" aria-labelledby="prevention-and-deception" markdown="1">
<div class="cp-section-heading-row" id="controls">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-prevention.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="prevention-and-deception">Prevention and Deception</h2>
</div>

- **Limit exposure.** Restrict grants, workload privileges, and host resources to authorized scope. Check runtime, kernel, shim, and device integration lifecycle before crediting remediation.
- **Restrict the completed job.** Apply job authorization at the controller where eligible. Validate it independently of socket reach. The copied version and any earlier effects require separate handling.
- **Protect destination inputs.** Enforce policy at the actual host service, executable, or trust provider. Verify the effective policy and the relevant route before claiming coverage.
- **Use inert decoys.** A nonfunctional management endpoint or labeled nonsecret object can reveal unexpected contact. Keep the decoy isolated from real runtime authority. Bind the signal to the decoy and actor. Decoy contact establishes interest or access to that surface.

</section>
