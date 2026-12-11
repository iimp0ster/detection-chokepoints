---
layout: default
title: Ransomware Attack Chain
description: "Compare ransomware objectives, reported technique reuse and evidence across scoped campaign routes."
permalink: /attack-chains/ransomware/
---

{% assign editions = site.data.attack_chains.ransomware %}
{% assign latest_id = editions.manifest.current %}
{% assign latest = editions.editions[latest_id] %}
{% assign campaign = site.data.ransomware_campaign %}
{% assign corpus = site.data.ransomware_campaign_corpus %}
{% assign overlap = site.data[campaign.overlap] %}
{% include trend-study-assets.html navigation=true %}
{% include lens-graph-styles.html %}
{% assign terrain = site.data.attack_chain_terrain.ransomware %}
<link rel="stylesheet" href="{{ '/assets/css/attack-chain-terrain.css' | relative_url }}">
<link rel="stylesheet" href="{{ '/assets/css/ransomware-investigation.css' | relative_url }}">
<script type="module" src="{{ '/assets/js/ransomware-investigation.mjs' | relative_url }}"></script>
<link rel="stylesheet" href="{{ '/assets/css/campaign-routes.css' | relative_url }}">
<link rel="stylesheet" href="{{ '/assets/css/attack-chain-editions.css' | relative_url }}">
<script type="module" src="{{ '/assets/js/attack-chain-editions.mjs' | relative_url }}"></script>
<script type="module" src="{{ '/assets/js/campaign-routes.mjs' | relative_url }}"></script>

<div class="study-layout editorial-study campaign-study attack-chain-study">
  <header class="study-opening terrain-opening" id="overview">
    <p class="study-breadcrumb"><a href="{{ '/attack-chains/' | relative_url }}">Attack Chains</a> / Ransomware</p>
    <h1>Ransomware attack routes</h1>
    <p class="study-deck">{{ terrain.opening | escape }} <a href="#evidence-{{ terrain.findings.first[1] | escape }}">Read the cited evidence</a>.</p>
  </header>
  {% include trend-study-navigation.html entries="shared-playbook|Playbook;playbook-routes|Routes;playbook-defend|Defensive priorities;terrain-traversal|Reported cases;research-history|Research and sources" %}
  <article class="study-article" aria-label="Ransomware research">
    {% include shared-playbook.html series=editions terrain=terrain overlap=overlap corpus=corpus defense="Start with the affected file, service or data scope. Correlate the operation with the workload or session and seek independent proof of the result." %}
    {% include attack-chain-terrain.html terrain=terrain study="ransomware" playbook=true %}
    <details class="study-disclosure terrain-research">
      <summary>Research history, comparison and sources</summary>
      <div class="study-disclosure-body">
    {% include attack-chain-terrain-findings.html terrain=terrain %}
    <div class="study-opening-grid">
      <div>
        <h3>Research scope</h3>
        <p class="study-deck">A network file service can apply file changes while the encryptor runs elsewhere. Responders attributed that route in Akira and Qilin. Each case still needs evidence at the affected resource.</p>
        <p class="study-decision"><strong>For defenders</strong> Start with the affected file, service or data scope. Correlate the operation with the workload or session and seek independent proof of the result.</p>
      </div>
      <dl class="study-scope">
        <div><dt>December research scope</dt><dd>{{ latest.population.size }} subjects and {{ latest.reconstructions }} reconstructions. The edition includes {{ latest.procedures }} procedures across the core cases and comparison material.</dd></div>
        <div><dt>Observation window</dt><dd>{{ latest.observationWindow | escape }}</dd></div>
        <div><dt>Modeled scope</dt><dd>Local storage, a writable share, external data delivery and a demand. Existing access can precede the route.</dd></div>
      </dl>
    </div>
    {% include ransomware-research-story.html %}
    {% include attack-chain-editions.html series=editions archive="historical-archive" %}
    {% include ransomware-research-convergence.html %}
    {% include ransomware-research-defensive.html series=editions %}
    <section class="study-chapter" aria-labelledby="research-methodology">
      <h2 id="research-methodology">What the corpus documents</h2>
      <p class="study-lead">Command and scripting interpreters, recovery inhibition and encryption for impact appear for all five subjects in the archived comparison. This measures documented reuse across the corpus. Individual incidents may follow different paths.</p>
      <p class="study-prose">The original <a href="https://github.com/christina23/kitsune">Kitsune extraction</a> used <a href="https://orkl.eu/">ORKL</a> and vendor reporting. The source register preserves extractor names and available dates. Some report titles have more than one source identifier. The corpus provides procedure evidence and has no common incident denominator.</p>
    </section>
    <section class="study-chapter" aria-labelledby="modeled-routes">
      <h2 id="modeled-routes">Compare routes by objective</h2>
      <p class="study-prose">The same kinds of file changes can start from a local workload or an existing writable share. An acquired copy can predate an observed disclosure route. Service stops, credential access, preparation and lateral movement can help explain how an incident developed.</p>
      {% include campaign-explorer.html model=campaign corpus=corpus overlap=overlap %}
    </section>
    <section class="study-chapter" aria-labelledby="reported-relationships">
      <h2 id="reported-relationships">Reported procedures and their limits</h2>
      <ul>
      {% for item in campaign.evidence %}
        {% assign record = corpus.procedures | where: "id", item[1].procedure | first %}
        <li id="{{ item[0] | escape }}">{{ item[1].summary | escape }} <a href="#procedure-{{ record.id | escape }}">Procedure {{ record.id | escape }}</a></li>
      {% endfor %}
      </ul>
      <p class="study-prose">Separate procedures can involve different victims, affiliates or samples. The record leaves process ancestry and cross-report incident links unresolved.</p>
    </section>
    <section class="study-chapter" aria-labelledby="defensive-strategy">
      <h2 id="defensive-strategy">Prioritize by evidence and impact</h2>
      <div class="trend-table-scroll" tabindex="0" role="region" aria-label="Detection prioritization dimensions">
      <table class="study-data-table">
        <thead><tr><th scope="col">Dimension</th><th scope="col">Use in this study</th></tr></thead>
        <tbody>
          <tr><th scope="row">Observed reuse</th><td>Use documented subject counts to decide what to review first. Unknown memberships remain unknown.</td></tr>
          <tr><th scope="row">Required interaction and alternatives</th><td>Compare the named objective and starting conditions. A process-side view of local changes can miss file-server mutations from an existing session.</td></tr>
          <tr><th scope="row">Visibility and sufficiency</th><td>Correlate file or resource identity to the workload or session. Add readback or destination evidence for a stronger result. The workspace labels candidate visibility and reported observations.</td></tr>
          <tr><th scope="row">Detector applicability</th><td>The reviewed service-state candidate applies to a narrow transition predicate. File outcome, recovery, and transfer boundaries have gaps. Follow the canonical placement for its inputs and limits.</td></tr>
          <tr><th scope="row">Validation</th><td>Campaign-level detection performance is unmeasured. Local validation requires representative benign operations and independently confirmed outcomes.</td></tr>
          <tr><th scope="row">Potential impact</th><td>Prioritize verified changes to critical files, recovery resources or protected data. Demand claims and tool observations alone leave impact open.</td></tr>
        </tbody>
      </table>
      </div>
      <details class="study-disclosure">
        <summary>Context from the original practitioner guide</summary>
        <div class="study-disclosure-body">
          <p>Correlate unusual support-tool sessions with an approved ticket and identified operator. Use authentication and endpoint records to verify remote reachability and the requested work. Credential-process access is an investigation lead and can lack completed read evidence. A cluster of stop events provides service disruption context. Validate backup viability with the recovery provider and confirm the affected data independently.</p>
          <p>Related catalog context includes <a href="{{ '/chokepoints/renamed-rmm-tools/' | relative_url }}">Renamed RMM Tools</a>, <a href="{{ '/chokepoints/clickfix-techniques/' | relative_url }}">ClickFix Techniques</a>, <a href="{{ '/chokepoints/remote-execution-tools/' | relative_url }}">Remote Execution Tools</a> and <a href="{{ '/chokepoints/ransomware-service-manipulation/' | relative_url }}">Ransomware Service Manipulation</a>.</p>
        </div>
      </details>
    </section>
    <section class="study-chapter" aria-labelledby="supporting-evidence">
      <h2 id="supporting-evidence">Supporting evidence and source register</h2>
      {% include campaign-sources.html corpus=corpus overlap=overlap %}
      <h3 id="related-attack-chains">Related attack chains</h3>
      <p><a href="{{ '/attack-chains/infostealers/' | relative_url }}">Infostealers</a> and <a href="{{ '/attack-chains/aitm/' | relative_url }}">AiTM / Phishing Kits</a> describe possible upstream ecosystems. A specific handoff needs its own evidence.</p>
    </section>
      </div>
    </details>
  </article>
</div>
