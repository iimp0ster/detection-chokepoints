---
layout: default
title: Trends
description: "Source-backed studies of adversary tradecraft, digital terrain, and defensive evidence."
permalink: /trends/
---

{% include trend-study-assets.html %}
{% assign clickfix = site.data.clickgrab_trends %}
{% assign edge = site.data.edge_exploits %}
{% assign masq = site.data.masq_infra_hunts.meta %}
{% assign nov = clickfix.domain_monthly | where: "month", "2025-11" | first %}
{% assign may = clickfix.domain_monthly | where: "month", "2026-05" | first %}
<div class="study-layout trends-publication">
  <header class="study-opening">
    <h1>Trends</h1>
    <p class="study-deck">What changes in adversary tradecraft, what the evidence supports, and where defenders can observe it.</p>
  </header>
  <section class="trends-library" aria-labelledby="published-studies">
    <h2 id="published-studies">Published studies</h2>
    <article class="trends-entry trends-entry-feature">
      <div>
        <h3><a href="{{ '/trends/clickgrab/' | relative_url }}">ClickFix delivery and MaaS</a></h3>
        <p class="trends-entry-source">Longitudinal collection and separate incident reports · August 2025 to partial July 2026 for classified domains</p>
        <p>Delivery changed from a November installer concentration to a May cohort dominated by commands without a literal URL. The ROMULUS and ErrTraffic cases show how the subsequent endpoint paths can differ.</p>
        <p class="study-decision"><strong>Defensive focus</strong> Connect the lure to the Windows interaction and inspect what ran next.</p>
        <p class="study-caption">ClickGrab crawl · {{ clickfix.meta.date_range }} · {{ clickfix.meta.total_sites_crawled }} sites crawled, {{ clickfix.meta.total_malicious }} flagged as malicious, {{ clickfix.meta.total_reports }} daily reports. Export generated {{ clickfix.meta.generated }}.</p>
      </div>
      <figure class="trends-distribution">
        <figcaption>Two findings from the classified domain archive</figcaption>
        <dl>
          <div><dt>November 2025 · MSIExec</dt><dd><span class="trends-share-bar" aria-hidden="true"><span style="width:{{ nov.msiexec | times: 100.0 | divided_by: nov.n }}%"></span></span>{{ nov.msiexec }} of {{ nov.n }} classified domains</dd></div>
          <div><dt>May 2026 · No URL in captured text</dt><dd><span class="trends-share-bar" aria-hidden="true"><span style="width:{{ may.no_url | times: 100.0 | divided_by: may.n }}%"></span></span>{{ may.no_url }} of {{ may.n }} classified domains</dd></div>
        </dl>
        <p class="study-caption">ClickFix Hunter. The bars represent different classifications in separate months. Command text leaves later network activity unresolved.</p>
      </figure>
    </article>
    <div class="trends-entry-list">
      <article class="trends-entry">
        <h3><a href="{{ '/trends/agentic-offensive-frameworks/' | relative_url }}">Agentic Offensive Frameworks</a></h3>
        <p class="trends-entry-source">Indexed ARTEX observations on December 3–4, 2026 · separate published AWS, Linux and Azure cases</p>
        <p>Four investigations trace cloud authorization, workload execution and independently supported resource effects. The available case timings leave AI acceleration unresolved.</p>
        <p class="study-decision"><strong>Defensive focus</strong> Identify the initiating workload or principal and verify the operation at the affected resource.</p>
      </article>
      <article class="trends-entry">
        <h3><a href="{{ '/trends/masq-infra/' | relative_url }}">Software impersonation infrastructure</a></h3>
        <p class="trends-entry-source">Archived hunts · {{ masq.date_range }} · separate September and early October 2026 Armorsteal reporting</p>
        <p>Lookalike pages led to different delivery mechanisms. In the reported Armorsteal sample, a genuine installer ran alongside separate unauthorized staging.</p>
        <p class="study-decision"><strong>Defensive focus</strong> Verify the download’s origin, then scope the resulting endpoint or identity activity.</p>
        <p class="study-caption">{{ masq.hunt_count }} reviewed hunts across {{ masq.brands_targeted | size }} brands, {{ masq.confirmed_delivery_count }} with confirmed delivery artifacts. Separate pipeline aggregate of {{ site.data.masq_infra.meta.record_count }} records.</p>
      </article>
      <article class="trends-entry">
        <h3><a href="{{ '/trends/edge-exploits/' | relative_url }}">Edge device exploit trends</a></h3>
        <p class="trends-entry-source">Defused Cyber decoy telemetry · {{ edge.meta.date_range }} with collection gaps</p>
        <p>CitrixBleed 2 dominates the cumulative major-severity count. {{ edge.latest_export.major_targets[0].name }} led the latest export. The counts describe alerts on decoys.</p>
        <p class="study-decision"><strong>Defensive focus</strong> Check exposed services and seek device-side evidence of any effect.</p>
        <p class="study-caption">{{ edge.meta.total_events_display }} major-severity alerts. Latest export generated {{ edge.meta.generated }}.</p>
      </article>
    </div>
  </section>
  <footer class="trends-contribute">
    <p>Trends studies draw on crawled infrastructure, public incident reports, and open datasets. See the <a href="https://github.com/{{ site.github_username }}/{{ site.github_repo }}/blob/main/CONTRIBUTING.md">contribution guide</a> if you have research to share.</p>
  </footer>
</div>