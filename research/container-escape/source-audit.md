---
layout: default
title: Container Escape Source Audit
description: Primary reports, reviewed artifacts and placement decisions for the tradecraft catalog.
permalink: /research/container-escape/source-audit/
---

<section class="max-w-[1100px] mx-auto px-6 py-8 ac-prose" markdown="1">

# Container Escape Source Audit

The catalog covers four reported variations. It links each to the source artifact, the interaction a defender can check and the rules that apply. The original research crosswalk and its validation stay available in the archive. [Tradecraft catalog]({{ '/chokepoints/container-escape-variations/#variations' | relative_url }}) · [Research archive]({{ '/research/container-escape/archive/' | relative_url }})

## Campaign evidence

<div class="table-wrapper" role="region" aria-label="Campaign source evidence" tabindex="0" markdown="1">

| Source and publication | Evidence reviewed | Catalog decision |
| --- | --- | --- |
| Sysdig, June 4, 2026 | Phase 1. Docker API excerpts show workload-origin socket activity, follow-on privileged containers and returned host credential-file output. The namespace fallback excerpt shows `nsenter` targeting PID 1. Phase 2 shows the Secret collection request and returned records. | Keep Docker socket abuse and the namespace attempt as distinct views of the same incident. The host data return belongs to the Docker route. The fallback's separate result is open. The Copy Fail probe found its required surface unavailable. Kubernetes Secret access stays under related activity. [Report](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) |
| Aqua Nautilus, August 26, 2021 | “Using rootkits in the wild,” steps 1 through 4, reports a host filesystem mount, a host cron change and execution of `cronb.sh`. The activity chart describes the campaign's volume. | Keep host mount abuse. The article describes the reported sequence with limited per-operation lineage. Its chart supplies campaign context. [Report](https://www.aquasec.com/blog/advanced-persistent-threat-techniques-container-attacks/) |
| Aqua Nautilus, November 3, 2021 | The recovered `calm.sh` figure shows cgroup release-helper references and miner-related logic. The highlighted Tracee figure under Detection shows `security_file_open`, `openat` and a `release_agent` pathname. Aqua reports script behavior aimed at terminating competing host miners. | Keep the cgroup helper variation. The event supports an attempted control-file modification. Aqua places the campaign's own miner inside the container. The figure alone leaves the helper's effect open. [Report](https://www.aquasec.com/blog/threat-alert-container-escape/) |
| Aqua Nautilus, July 7, 2022 | Figure 1 shows the 8220 campaign flow. Figure 2 shows the initial container command. Figure 5 shows scheduler logic in the recovered script. | Keep external Docker deployment as related activity. Aqua attributes the observed honeypot entry to a misconfigured Docker daemon. The report relates the script to Confluence attacks through shared indicators. A separate container escape is unverified. [Report](https://www.aquasec.com/blog/8220-gang-confluence-vulnerability-cve-2022-26134/) |
| Datadog Security Labs, February 1, 2024 | Campaign diagram, “Malicious payload deployment,” and “Persistence: Backdooring SSH configuration all the way down.” The flow and script excerpts show external Docker API activity and an SSH trust-input target. | Keep deployment and persistence as related activity. The starting principal was external. The script establishes an intended change. Effective trust and later authentication need separate evidence. [Report](https://securitylabs.datadoghq.com/articles/analysis-of-teamtnt-doppelganger/) |
{: .data-table }

</div>

The intake review compared the existing procedure and intelligence sidecars with their original reports. The local corpus also has cgroup-based process enrichment and Kubernetes credential-abuse material. Those references inform telemetry and adjacent behavior. Neither adds a documented host escape to this set.

## Technical references

- Unit 42, July 18, 2024, surveys host mounts, namespaces and other escape mechanisms. Its technical examples inform what to collect. Campaign status comes from the original reports above. [Container Breakouts](https://unit42.paloaltonetworks.com/container-escape-techniques/)
- Brandon Edwards and Nick Freeman, Black Hat USA 2019, explain process and container boundaries in “Required Reading: Container Basics” and organize example techniques by prerequisites. The deck is technical context for the archived mechanisms. [A Compendium of Container Escapes](https://i.blackhat.com/USA-19/Thursday/us-19-Edwards-Compendium-Of-Container-Escapes-up.pdf)

## Rule scope

Keep the `nsenter` process rule as an invocation lead. Its selector observes the executable name. The protected-host-read watch applies to the host-file read reported by Sysdig when the actual object is watched. It observes an audit record and needs a resolved object and independent evidence of delivery. The containerd task-start, runc FileCreate and SSH key-file rules remain in the archive at Research maturity. The containerd representative pilot validates its own lifecycle signal. The Sysdig incident used Docker. [Practitioner rules]({{ '/chokepoints/container-escape-variations/#container-escape-sigma' | relative_url }}) · [Archived rules]({{ '/research/container-escape/archive/#container-escape-sigma' | relative_url }})

</section>
