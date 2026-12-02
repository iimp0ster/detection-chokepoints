---
layout: default
title: Research Studies
description: Published measurements of Windows child-process starts and PHP file reads.
---

<link rel="stylesheet" href="{{ '/assets/css/detection-lens-explorer.css' | relative_url }}" />

<section class="ac-index-hero lens-research">
  <div class="ac-index-hero-inner">
    <h1>Research Studies</h1>
    <p>Compare the records used to confirm child-process starts and file reads.</p>
  </div>
</section>

<section class="max-w-[1100px] mx-auto px-6 py-8 ac-prose lens-research" markdown="1">

[Compare telemetry in the Lens Explorer]({{ '/lens-explorer/' | relative_url }}) · [Read the framework]({{ '/framework/' | relative_url }})

## Published studies
{: #lab-results-and-synthetic-replays }

<div class="table-wrapper overflow-x-auto" role="region" aria-label="Published studies" tabindex="0" markdown="1">

| Study | Result | Scope |
| --- | --- | --- |
| Windows child-process starts | Sysmon events, tied to the exact request and process instance, confirmed 11 of 11 expected child starts. In a separate workstation run, WMI polling produced four observations across 11 expected starts and supported 0 of 11 exact confirmations. | The lab measured process creation. It did not measure a later command effect or production coverage. |
| PHP file reads | A child process and an in-process PHP worker read the same canary. The study confirmed 7 of 7 research reads. An approved route also read the file. | Check policy and attribution separately from read completion. The delegated test used a job key and an independent destination result. The reads used a test file and establish no disclosure of real data. |

</div>

## Read the results

Each count applies to its study. Use the Lens Explorer to check which records support an observed operation, an exact actor or an independent result.

## Where the evidence stops

Container escape research moved offline. [Read the documented tradecraft]({{ '/chokepoints/container-escape-variations/' | relative_url }}).

</section>
