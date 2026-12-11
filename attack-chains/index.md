---
layout: default
title: Attack Chains
description: "Compare scoped adversary routes, contemporary evidence and historical research across five studies."
permalink: /attack-chains/
---

{% include trend-study-assets.html %}
<link rel="stylesheet" href="{{ '/assets/css/attack-chain-editions.css' | relative_url }}">
{% assign library = site.data.attack_chain_editorial %}
<div class="study-layout trends-publication attack-chain-index">
  <header class="study-opening">
    <h1>Attack Chains</h1>
    <p class="study-deck">Compare what changed in reported adversary procedures, which platform interactions persist, and where defenders can verify an outcome.</p>
  </header>
  <section class="trends-library" aria-labelledby="attack-chain-studies">
    <h2 id="attack-chain-studies">Research studies</h2>
    <div class="trends-entry-list">
      {% for slug in library.order %}
      {% assign entry = library.studies[slug] %}
      {% assign series = site.data.attack_chains[slug] %}
      {% assign edition = series.editions[series.manifest.current] %}
      <article class="trends-entry">
        <h3><a href="{{ series.manifest.permalink | relative_url }}">{{ entry.title | escape }}</a></h3>
        <p>{{ entry.finding | escape }}</p>
        <p class="study-decision"><strong>Defensive focus</strong> {{ entry.defense | escape }}</p>
        <details class="study-disclosure">
          <summary>Edition and scope</summary>
          <div class="study-disclosure-body">
            <p class="trends-entry-source"><a href="{{ series.manifest.permalink | relative_url }}#edition-{{ edition.id | escape }}">{{ edition.title | escape }}</a> · {{ edition.observationWindow | escape }}</p>
            <p class="study-caption">{{ entry.scope | escape }} <a href="{{ series.manifest.permalink | relative_url }}#{{ entry.historyAnchor | escape }}">{{ entry.history | escape }}</a>.</p>
          </div>
        </details>
      </article>
      {% endfor %}
    </div>
  </section>
  <footer class="trends-contribute">
    <p>Historical matrices describe reuse within archived source populations. The contemporary studies distinguish scoped routes, observations and outcomes. Rolling comparisons are qualitative where comparable denominators are unavailable.</p>
  </footer>
</div>
