---
layout: default
title: Container Escape Intelligence Traceability
description: Source provenance, evidence relationships, and research gaps for Container Escape Variations.
permalink: /research/container-escape/intelligence-traceability/
---

<section class="max-w-[1100px] mx-auto px-6 py-8 ac-prose" markdown="1">

# Container Escape Intelligence Traceability

The crosswalk covers 14 source-backed behaviors and all five Research Sigma rules. Some sources describe observed campaigns, while others establish disclosed or demonstrated mechanisms. Diagnostic and synthetic canaries stay in the validation layer. [Crosswalk in Variations]({{ '/chokepoints/container-escape-variations/#intelligence-crosswalk' | relative_url }}) · [Detection Strategy and Sigma]({{ '/chokepoints/container-escape-variations/#container-escape-sigma' | relative_url }})

## Audit of the approved baseline

<div class="table-wrapper" role="region" aria-label="Approved baseline mapping audit" tabindex="0" markdown="1">

| Baseline surface | Explicit relationships | Traceability added by this amendment |
| --- | --- | --- |
| Catalog profile | Source citations in six mechanism summaries. Candidate chokepoints by objective. | Dated evidence locators, initiating boundary, modeled interaction and collection links per source-backed behavior. |
| Behavioral graph | Route-level source IDs, stage labels, placement IDs, provenance and evidence contracts. | Exact objective, route and stage references for the part the source informs. External Docker and Kubernetes API entry remain outside the host routes. |
| Defensive coverage and telemetry value | Broad variation IDs, evidence requirements, relevance cells and measured value for the designated cohort. | Source behavior linked to existing variation families and capability IDs. The relevance and value measurements retain their existing cohorts. |
| Sigma evidence cards | Rule-specific source fragments, selector fields, collector dependencies and replay notes. | An explicit source-to-selector relationship and separate validation references for every rule, with links in both directions. |
| KubeHound and validation | The compatibility assessment captured edge semantics. The experiments captured narrow evidence and disposition claims. | Publication-safe edge classifications and cohort-specific links. The sidecar leaves graph reachability and experimental observations as separate records. |
{: .data-table }

</div>

Baseline [PR #211 at a9561e3](https://github.com/iimp0ster/detection-chokepoints/tree/a9561e3f6aed7e539065e7c60d2750c8ae3ce3ea) and native integration [PR #213 at 8943840](https://github.com/iimp0ster/detection-chokepoints/tree/89438404fb2c7f0c0f68fd6028b2548c88dd98b9).

## Source and validation boundaries

- The Sysdig and Aqua campaign reports describe observed activity. Aqua attributes its case to TeamTNT. Datadog reports a separate external Docker campaign with TeamTNT similarities. Its analyzed scripts support a trust-input hypothesis. The graph's workload-origin and effective-trust branches add assumptions that need separate evidence.
- Maintainer advisories explain affected mechanisms. The Wiz, Unit 42 and kCTF sources contribute research demonstrations. The records in this crosswalk support those provenance classes. In-the-wild exploitation claims require a source reporting such activity for the specific mechanism.
- KubeHound computes modeled exposure from an inventory and grant snapshot. Graph stages and placement IDs project a source into this site's existing routes. Hypothetical extensions such as central SSH trust publication remain separate from the incident corpus. Platform documentation and adjacent catalog entries supply context.
- Exact incident artifact matching would require the original event in the selector's field representation. The five rules have source-derived selector logic or a related behavioral observation. All five have offline selector checks. The native representative selector evidence applies to the containerd lifecycle topic alone. In the separate Gate C.2 delegated cohort, D/H confirmed 9/9 downstream effects and 0/7 causal links. W/D/A/H confirmed 9/9 effects and 7/7 causal links. Those evidence labels apply within Gate C.2. Gate C.3 remains synthetic. The separate 80-case native study remains unexecuted. [Rule evidence cards]({{ '/chokepoints/container-escape-variations/#container-escape-sigma' | relative_url }}) · [Gate C.2 evidence]({{ '/research/#lab-results-and-synthetic-replays' | relative_url }})
- Native requester binding used R, the containerd task-start event, D, Linux Audit of the requesting client, and H, the running-state and PID lifetime witness. A was sealed operational policy. Verified single-writer conditions bounded the inference. The atomic selector matched 5/5 scored cases. Correlation retained 1/1 unexpected start, escalated 0/2 approved starts, excluded 1/1 unrelated start and left 1/1 conflict unresolved. RDH supported 4/4 in-scope bindings. RDAH reproduced all five final dispositions and was the smallest tested native profile. Synthetic RDA sufficed with a modeled exact link. These are task-start results. Direct RPC causality, concurrent production attribution, host escape detection and universal chokepoint coverage remain unestablished. [Native and synthetic comparison]({{ '/research/container-escape/#runtime-requester-binding' | relative_url }})

Four source-backed behaviors inform the five existing selectors. The other ten crosswalk entries identify collection hypotheses and rule gaps for the named mechanism. The Gate B and Gate C.3 canaries linked from the scheduler variation illustrate effect evidence in modeled conditions. They leave the reported mount-to-scheduler sequence unvalidated.

## KubeHound compatibility and research gaps

Relationships use the pinned KubeHound revision `2a0de2661bd3db5e1dc6117efec47fe3995f6752`. A direct mechanism match covers a specific leg under the model's documented prerequisites. Partial matches share a narrower mechanism. Prerequisite and downstream-effect relationships mark neighboring interactions. An unimplemented capability has a documented edge and lacks a registered computation at the pin. No equivalent records a mechanism outside the reviewed edge set. [Attack reference](https://kubehound.io/reference/attacks/) · [Pinned attack index](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/index.md) · [Pinned builder registry](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/pkg/kubehound/graph/edge/registry.go)

- `EXPLOIT_CONTAINERD_SOCK` describes mounted socket reach to another container and carries the upstream T1610 label. The reviewed pin supplies no edge builder. It leaves the Docker runtime interface, authenticated job acceptance, task generation and eventual host effect unobserved. The pin also documents `IDENTITY_IMPERSONATE` without a registered computation. [Socket edge](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/EXPLOIT_CONTAINERD_SOCK.md) · [Impersonation edge](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/IDENTITY_IMPERSONATE.md)
- `VOLUME_ACCESS` and `VOLUME_DISCOVER` describe inventory exposure. `EXPLOIT_HOST_READ` is a direct mechanism match for the subset of the modeled mapping route with a supported read-only sensitive HostPath. `EXPLOIT_HOST_WRITE` is a partial match for writable resource access preceding modeled scheduler consumption or a trust change. The read and write builders operate from Volume to Node even though the reference describes the logical container route. `EXPLOIT_HOST_TRAVERSE` concerns reach from a parent host mount to a projected credential volume on the same node. Broad runtime reference handling, individual reads and retained source versions need different evidence. [Read builder](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/pkg/kubehound/graph/edge/exploit_host_read.go#L60-L90) · [Write builder](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/pkg/kubehound/graph/edge/exploit_host_write.go#L72-L106) · [Traverse edge](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/EXPLOIT_HOST_TRAVERSE.md)
- Backlog a separate control-plane path model. `POD_CREATE`, `POD_EXEC`, `POD_PATCH` and `ROLE_BIND` have no corresponding approved route here. Bind the API actor, request stage and outcome to the exact object, resulting workload generation or effective grant. Admission and scheduling would be separate proposed interactions. `POD_ATTACH` and `CONTAINER_ATTACH` describe topology. Shared process namespaces describe context. [Pinned attack index](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/index.md)
- Backlog distinct host privilege mechanisms. `CE_MODULE_LOAD`, `CE_SYS_PTRACE` and `CE_UMH_CORE_PATTERN` are absent from the approved route set. Qualify each operation, privilege prerequisite, intended policy and independently observed result. The existing shared-kernel memory-corruption and cgroup routes describe different interactions. [Pinned attack index](https://github.com/DataDog/KubeHound/blob/2a0de2661bd3db5e1dc6117efec47fe3995f6752/docs/reference/attacks/index.md)
- Backlog collection and rule gaps for runtime-to-recipient provenance, scheduler input consumption, device-derived runtime reach, abstract shim requests, kernel and control-object transitions, and effective trust resolution. A copy needs source and recipient version binding. A host write needs exact object identity and subsequent consumption. External runtime callers need interface-specific requester and job evidence. For API credential replay, qualify the authenticated principal, request result and independently supported workload attribution.

## Reusable sidecar contract

`container-escape-intelligence/v1` is an additive publication mapping. `references` assigns stable IDs to dated primary sources and provenance. `variations` supplies stable behavior IDs, one or more evidence entries with exact locators, the initiating boundary, objective, candidate chokepoint, ATT&CK, telemetry IDs and limitations. Its `paths` array references existing objective, route, one-based stage and placement IDs. An empty array marks a source-backed mechanism outside the frozen graph. Multiple records can reference the same interaction. One source-backed behavior can point to multiple placements and rules.

`edges` records KubeHound relationships and their scope at the pinned revision. `rule_evidence` connects an existing rule ID to one or more variation IDs. Its relationship describes how the source informs the selector. `validations` identifies separately collected or modeled evidence, with links and scope kept on the relevant relationships. The contract can support a future interactive view. Canonical graph data, telemetry matrices, studies and evaluation logic keep their existing meanings.


## Mechanism notes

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

## Source and validation details by variation

{% assign intel = site.data.container_escape_intelligence %}
{% assign procedures = site.data.container_escape_procedures %}
{% assign bundle = site.data.container_escape_sigma %}
{% for variation in intel.variations %}
<h3 id="research-{{ variation.id | escape }}">{{ variation.title | escape }}</h3>
<p><a href="{{ '/chokepoints/container-escape-variations/' | relative_url }}#intel-{{ variation.id | escape }}">View tradecraft card</a></p>
{% for item in variation.evidence %}
  {% assign ref = intel.references[item.ref] %}
  <p>{{ ref.provenance | escape }}. {{ ref.campaign | escape }} <a href="{{ ref.url | escape }}">{{ ref.title | escape }}</a> · {{ item.locator | escape }}</p>
{% endfor %}
{% assign procedure = procedures.procedures[variation.id] %}
{% if procedure %}
<p>{{ procedure.basis | escape }} {{ procedure.note | escape }}</p>
{% for item in procedure.sources %}
  {% assign ref = procedures.references[item.ref] %}
  <p><a href="{{ ref.url | escape }}">{{ ref.title | escape }}</a> · {{ item.locator | escape }}</p>
{% endfor %}
{% endif %}
{% for check in variation.validation %}
  {% assign validation = intel.validations[check.ref] %}
  <p>{{ validation.provenance | escape }}. {{ check.scope | escape }} <a href="{{ validation.url | relative_url }}">{{ validation.title | escape }}</a></p>
{% endfor %}
<p><strong>Evidence limit:</strong> {{ variation.limit | escape }}</p>
{% endfor %}

## Sigma rule evidence and maturity review

{% for rule in bundle.rules %}
<h3 id="validation-{{ rule.id | escape }}">{{ rule.title | escape }}</h3>
<p><a href="{{ '/chokepoints/container-escape-variations/' | relative_url }}#sigma-{{ rule.id | escape }}">View Sigma rule</a></p>
<p>{{ rule.basis | escape }}. {{ rule.fragment | escape }}</p>
<ul>{% for ref in rule.sources %}<li><a href="{{ ref.url | escape }}">{{ ref.title | escape }}</a> · {{ ref.locator | escape }}</li>{% endfor %}</ul>
<p>{{ rule.origin | escape }}</p>
<p><strong>Matched fields</strong></p>
<ul>{% for match in rule.matches %}<li><code>{{ match | escape }}</code></li>{% endfor %}</ul>
<p><strong>Validation:</strong> {{ rule.validation | escape }}</p>
{% assign mapping = intel.rule_evidence[rule.id] %}
{% if mapping %}
<p>{{ mapping.relationship | escape }}. {{ mapping.basis | escape }}</p>
{% for id in mapping.validation %}
  {% assign validation = intel.validations[id] %}
  <p><a href="{{ validation.url | relative_url }}">{{ validation.title | escape }}</a> · {{ validation.provenance | escape }}</p>
{% endfor %}
<p>{{ mapping.limit | escape }}</p>
{% endif %}
<p><strong>Hunt review:</strong> {{ rule.hunt_gate | escape }}</p>
<p><strong>Analyst review:</strong> {{ rule.analyst_gate | escape }}</p>
{% endfor %}

</section>
