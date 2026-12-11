---
layout: chokepoint
title: Container Escape Variations
description: "See how attackers used Docker, host mounts, namespaces and cgroup helpers to reach a Linux host."
permalink: /chokepoints/container-escape-variations/
catalog_kind: research-profile
profile_maturity: Research
mitre_ids: [T1611]
exercise_profile: container-escape-variations
threat_summary: "Sysdig tracked a compromised workload that used Docker to read host files. Aqua reported a host mount followed by a cron job, and a separate campaign that targeted a cgroup release helper."
threat_source: "https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape"
threat_source_label: "Sysdig incident, Phase 1"
scope_note: "Trace the workload to the host operation it reached."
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
  <h2 class="cp-section-heading">Attack Chokepoints</h2>
</div>

<p>{{ page.scope_note | escape }} {{ page.threat_summary | escape }} <a href="{{ page.threat_source | escape }}">{{ page.threat_source_label | escape }}</a></p>
{% for technique in page.mitre_ids %}
<p><a href="https://attack.mitre.org/techniques/{{ technique | replace: '.', '/' | escape }}/">{{ technique | escape }} Escape to Host</a></p>
{% endfor %}

<p class="research-field-notes" id="retired-container-escape-content" data-retired-catalog-link tabindex="-1" hidden>
  That research material moved offline. <a href="#variations">Open the documented variations</a>.
</p>

<div id="boundaries" markdown="1">

### Isolation boundaries
{: #isolation-boundaries }

An escape starts in a workload and reaches host data or authority. Identify the workload and the host operation before attributing the crossing. External Docker deployments and Kubernetes API reads start at different boundaries.

</div>

<div id="candidates" markdown="1">

### Where to look
{: #candidates-by-objective }

{% assign guide = site.data.container_escape_tradecraft %}
{% for checkpoint in guide.chokepoints %}
<details class="research-field-notes" id="chokepoint-{{ checkpoint[0] }}">
  <summary>{{ checkpoint[1].title | escape }}</summary>
  <p>{{ checkpoint[1].interaction | escape }} {{ checkpoint[1].observe | escape }}</p>
  <p>{{ checkpoint[1].blind_spot | escape }}</p>
  <p><strong>Documented variations</strong>
  {% for variation in guide.variations %}
    {% assign placements = variation.steps | map: "chokepoint" %}
    {% if placements contains checkpoint[0] %}<a href="#intel-{{ variation.id }}">{{ variation.title | escape }}</a>{% endif %}
  {% endfor %}
  </p>
</details>
{% endfor %}

<p>Sysdig and Aqua both report access to a host object. A credential-file read and a scheduler-input write call for different records. <a href="#interactive-chokepoint-exercise">Compare the procedures</a>.</p>
</div>
</section>

<section class="cp-section-card" id="variations" aria-labelledby="variations-title" markdown="1">

<div class="cp-section-heading-row">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-variations.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="variations-title">Tradecraft Variations</h2>
</div>

{% include container-escape-tradecraft.html %}


</section>

{% include chokepoint-exercise.html profile=page.exercise_profile %}

<!-- catalog-profile-detection -->

<section class="cp-section-card" id="detection-strategy" aria-labelledby="detection" markdown="1">
<div class="cp-section-heading-row">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-detection.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="detection">Detection Strategy</h2>
</div>

{% include container-escape-practitioner-coverage.html %}

<details class="research-field-notes" id="detection-notes" markdown="1">
<summary>Field and correlation notes</summary>

Tie the requester and operation result to the exact host object or process. Check approved node maintenance before escalating. Use the same container ID, process lifetime or audit event ID when joining records. [ATT&CK DET0219](https://attack.mitre.org/detectionstrategies/DET0219/)

</details>

<div class="catalog-research-note" id="limits" markdown="1">

### Rule limits
{: #research-limits }

Production detection performance and false-positive rates are unmeasured.

</div>

</section>

<section class="cp-section-card" id="prevention" aria-labelledby="prevention-and-deception" markdown="1">
<div class="cp-section-heading-row" id="controls">
  <div class="cp-section-icon" aria-hidden="true">
    <img class="cp-section-pixel" src="{{ '/assets/img/pixel/sec-prevention.png' | relative_url }}" alt="" width="22" height="22" />
  </div>
  <h2 class="cp-section-heading" id="prevention-and-deception">Prevention and Deception</h2>
</div>

- Restrict workload access to runtime sockets and sensitive host mounts. Audit approved exceptions at admission and on the node.
- Limit shared host namespaces and privileged workloads. Review which workloads can change host cgroup controls.
- Protect host scheduler inputs. Investigate a change and identify the host process that consumed it.
- Use a nonfunctional management endpoint to flag unexpected contact. Keep it separate from the real daemon.

</section>
