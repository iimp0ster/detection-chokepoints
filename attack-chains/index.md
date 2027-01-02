---
layout: default
title: Attack Chains
description: "Compare scoped adversary routes, contemporary evidence and historical research across five studies."
permalink: /attack-chains/
---

{% include trend-study-assets.html %}
{% assign library = site.data.attack_chain_editorial %}
<div class="study-layout trends-publication">
  <header class="study-opening">
    <h1>Attack Chains</h1>
    <p class="study-deck">Start with a route and decide which evidence to check first. Follow the result to the affected resource and use the Full graph and source records to compare cases.</p>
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
        <p class="trends-entry-source"><a href="{{ series.manifest.permalink | relative_url }}#edition-{{ edition.id | escape }}">{{ edition.title | escape }}</a> · {{ edition.observationWindow | escape }}</p>
        <p>{{ entry.finding | escape }}</p>
        <p class="study-decision"><strong>First defensive check</strong> {{ entry.defense | escape }}</p>
        <p><a href="{{ series.manifest.permalink | relative_url }}#chain-investigation">Investigate {{ entry.title | escape }}</a> · <a href="{{ series.manifest.permalink | relative_url }}#terrain-traversal">Full graph</a></p>
        <p class="study-caption">{{ entry.scope | escape }} <a href="{{ series.manifest.permalink | relative_url }}#{{ entry.historyAnchor | escape }}">{{ entry.history | escape }}</a>.</p>
      </article>
      {% endfor %}
    </div>
  </section>
  <footer class="trends-contribute">
    <p>Historical matrices describe reuse within archived source populations. The contemporary studies distinguish scoped routes, observations and outcomes. Rolling comparisons are qualitative where comparable denominators are unavailable.</p>
  </footer>
</div>
