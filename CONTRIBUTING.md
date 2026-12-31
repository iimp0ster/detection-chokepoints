# Contributing to Detection Chokepoints

Thank you for contributing to this community detection engineering resource.
This guide explains how to submit new chokepoints, add variations to existing entries,
improve sigma rules, and keep the repository organized.

---

## Core Principle

Scope the objective and routes before claiming an operation is necessary. Document interfaces, actors, resources and the evidence a defender needs to distinguish an attempted operation from its outcome.

Edit the matching JSON in `scripts/terrain_pilot/entries/`. The schema defines stable references. The projector checks route handoffs, evidence producers and artifact predicates. Reuse a shared component ID only when its documented platform scope matches. Keep the legacy YAML and download paths compatible.

## Catalog Research Order

Use original threat intelligence to select variations. Mark attempted, blocked and completed activity separately. Model the documented procedure before naming candidate chokepoints. Use detection research to show what the available telemetry can establish.

Use ClickFix as the presentation reference. Link each variation to source evidence, observable artifacts and relevant rules. Carry those same relationships into the Lens Explorer and future catalog interfaces. Keep experiments and detailed validation in offline or private research storage unless approved for publication.

---

## Chokepoint Analysis Skill

The [Chokepoint Analysis skill](skills/chokepoint-analysis/SKILL.md) maps an objective, starting conditions and alternate routes, then specifies the evidence needed to make a detection claim. It checks the public Catalog and Attack Chains at the source revision used for each analysis.

- **Codex** — Load the entire `skills/chokepoint-analysis/` directory and invoke `$chokepoint-analysis`.
- **Claude Code** — From the repository root, run `claude --plugin-dir .` and invoke `/detection-chokepoints:chokepoint-analysis`.

Both clients use the same instructions and references. Keep the public checkout current to pick up Catalog updates.

## Types of Contributions

### 1. New Chokepoint Entry
A new technique or attack requirement not yet documented in the repo.

**Requirements:**
- Complete YAML entry (all required fields per `schema/chokepoint-schema.yml`)
- `PageStandardVersion: 1` so the complete review contract is enforced in CI
- `AttackerControls` and `AttackerCannotControl` lists filled in — these must be written before chokepoint stages
- Explicit routes, required operations, alternatives, evidence gaps and scoped claims in the terrain model
- Reviewed bindings for applicable artifacts with the exact predicate, event family, provider, fields, prerequisites and limitations. Leave ambiguous placements unassigned.
- Source-linked procedure material on every variation; do not repeat a bottom-page references list
- Evidence-safe raw-log samples, prevention controls, an inert lab emulation, OSINT pivots, and a related chokepoint

### 2. New Variation on Existing Chokepoint
A new tool, family, or method that exploits an existing chokepoint.

**Requirements:**
- Update the `Variations:` list in the relevant YAML file with all required variation fields (see [Variation Fields](#variation-fields) below)
- Add an `EvolutionTimeline:` entry with `DetectionImpact` explaining whether existing detections still cover the new variant
- Update `CHANGELOG.md`

### 3. Improved Sigma Rule
Better detection logic, reduced false positives, or a new operational selection.

**Requirements:**
- Maintain the existing rule at its current version as a comment or separate file
  if the logic change is substantial
- Document what changed and why in a comment block at the top of the rule
- Test against known-good and known-bad scenarios before submitting

### 4. IOK Lure Detection Rule
Sigma-based rules for phishing/lure page detection via web proxy or phish.report.

**Requirements:**
- Rule file at `iok-rules/<chokepoint>/<name>.yml`
- Uses `html`, `js`, `dom`, `requests`, and/or `headers` matchers
- See `iok-rules/clickfix/clickfix-lure.yml` as reference
- Link from the relevant chokepoint YAML under `EarlyDetections:`

### 5. Emulation Script
PowerShell/bash scripts that simulate chokepoint behavior in a controlled lab.

**Requirements:**
- Script at `emulation/<chokepoint>/emulate.ps1` (or `.sh`)
- Must include `SafetyNotes` — lab use only, isolated VM only
- Map to an Atomic Red Team technique ID via `AtomicRef`
- Outbound connections must point to benign destinations (e.g., `example.com`)

### 6. Intel Resource
A free, community-accessible resource that helps hunt a specific chokepoint.

**Requirements:**
- Link from the relevant chokepoint YAML under `Intel:`
- Create a doc under `intel/` explaining how to use the resource
- Must be freely accessible (no paywalled intel feeds)

---

## Chokepoint YAML Schema

All chokepoint entries live at `chokepoints/<tactic>/<technique-name>.yml`.

**Valid tactic directory names:**
```
initial-access/
execution/
persistence/
privilege-escalation/
defense-evasion/
credential-access/
discovery/
lateral-movement/
collection/
command-and-control/
exfiltration/
impact/
```

**Required fields** (see `schema/chokepoint-schema.yml` for full definitions):

| Field | Type | Example |
|-------|------|---------|
| `Name` | string | `"ClickFix Techniques"` |
| `PageStandardVersion` | integer | `1` |
| `Id` | UUIDv4 | `"c7f2a1b4-3e8d-4a9c-8b5f-2d1e6f0a7c3b"` |
| `MitreIds` | list | `["T1204.001", "T1204.004"]` |
| `Tactics` | list | `["Initial Access"]` |
| `Techniques` | list | `["User Execution: Malicious Copy and Paste"]` |
| `DetectionPriority` | enum | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `ThreatPrevalence` | enum | `VERY HIGH`, `HIGH`, `MEDIUM`, `LOW`, `EMERGING` |
| `DetectionDifficulty` | enum | `LOW`, `MEDIUM`, `HIGH` |
| `Description` | string | 2-4 sentences |
| `LastUpdated` | date | `"2026-03-10"` |
| `Author` | string | `"@your-handle"` |

**Generating a UUIDv4 for the `Id` field:**
```bash
python3 -c "import uuid; print(uuid.uuid4())"
```

Use the YAML template at `templates/chokepoint-template.yml` as a starting point.

### Framework Fields (required for new entries)

These must be filled **before** writing chokepoint stages. If you can't list at least
one item the attacker cannot control, this may not be a chokepoint.

| Field | Purpose |
|-------|---------|
| `Prerequisites` | Conditions that must be true for the attack to succeed |
| `AttackerControls` | List of things the attacker can change (variables — lures, encoding, infra) |
| `AttackerCannotControl` | List of invariant prerequisites (the chokepoints — the things your detections target) |
| `TheConstant` | One sentence stating the invariant proven across variations |

See `FRAMEWORK.md` for the full methodology.

### Chokepoint Stage Fields

Each stage in `Chokepoints:` requires:

| Field | Purpose |
|-------|---------|
| `Stage` | Observable behavior name (e.g., "Clipboard Seeding") — not a kill chain phase |
| `Input` | What state exists before this stage fires |
| `Invariant` | What MUST the attacker do at this stage, regardless of variant |
| `Observable` | Specific telemetry artifact (event IDs, field values) |
| `WhyCantBypass` | Why the attacker cannot skip this step — the most important sentence in the stage |
| `LogSources` | Log sources that cover this stage |
| `DetectionTier` | Legacy operational profile. The terrain binding supplies placement. |
| `SigmaRef` | Relative path to the Sigma/IOK rule |

Optional but recommended:

| Field | Purpose |
|-------|---------|
| `BypassNote` | Known evasion paths — renders as a red callout |
| `TruePositive` | Real log example with `Title`, `Log`, `KeySignal` |

### Variation Fields

Each entry in `Variations:` supports different fields depending on the technique type.

**Required for all variations:**

| Field | Purpose |
|-------|---------|
| `Name` | Tool or method name |
| `FirstSeen` | Quarter or date (e.g., `"2024-Q1"`) |
| `Status` | `Active`, `Emerging`, `Declining`, `Legacy`, `Disrupted` |
| `SourceURL` | Full URL to the original report grounding this variation |
| `NotesShort` | One-line summary for card header |
| `Notes` | 2-3 sentences on what makes this variant different |
| `VariantId` | URL-safe slug (e.g., `"clickfix-original"`) |
| `ChokepointMapping` | Maps variant back to chokepoint stages (e.g., `"clipboard write → powershell.exe (parent: explorer.exe) → outbound HTTP"`) |

**For initial access / social engineering techniques** (ClickFix, Renamed RMM):

| Field | Purpose |
|-------|---------|
| `Lure` | What the user sees — visual elements, social engineering narrative, interaction flow |
| `LureTags` | List of identifying elements (e.g., `"Cloudflare impersonation"`, `"Win+R instruction"`) |
| `LurePreview` | Path to HTML lure recreation (e.g., `/assets/lures/clickfix-original.html`) |
| `Payloads` | List of per-platform payloads with `Platform`, `Command` (defanged), and `Note` |

**For post-compromise techniques** (EDR Bypass, Ransomware, Remote Execution):

| Field | Purpose |
|-------|---------|
| `Command.Invocation` | The actual CLI command or tool invocation (defanged) |
| `Command.Context` | When/how this command is typically executed |
| `Command.Artifacts` | List of observable artifacts (e.g., `"Sysmon EID 1: sc.exe with 'stop'"`) |

**Important rules for variations:**
1. Defang all IOCs: `hxxps[://]`, `[.]com`, etc.
2. Payload examples must be sourced from the `SourceURL` article — not fabricated
3. Use one original `SourceURL` per variation; add independently sourced variations rather than repeating a general references list
4. If a field is empty or absent, the template will not render that section

---

## Sigma Rule Requirements

Sigma rules live at `sigma-rules/<technique-name>/<level>.yml` where level is
`research`, `hunt`, or `analyst`.

**Each rule must include:**
- `title` — descriptive, specific to what it catches
- `id` — UUIDv4 (different from the chokepoint entry ID)
- `status` — `experimental` for new submissions
- `description` — the intended claim and selection
- `references` — at minimum the MITRE technique URL and one blog/report
- `author` — your handle
- `date` — submission date in `YYYY/MM/DD` format
- `tags` — MITRE ATT&CK tags (`attack.<tactic>`, `attack.t<id>`) + `detection.maturity.<level>`
- `logsource` — must use standard Sigma logsource categories
- `detection` — valid Sigma detection block
- `falsepositives` — list realistic FP scenarios
- `level` describes Sigma severity. Research, Hunt and Analyst describe operational use. Existing tag and file names remain compatible.

**Common logsource categories:**
```yaml
# Process creation (Sysmon EID 1 or Security EID 4688)
logsource:
  category: process_creation
  product: windows

# Network connection (Sysmon EID 3)
logsource:
  category: network_connection
  product: windows

# File events (Sysmon EID 11)
logsource:
  category: file_event
  product: windows

# Windows event log (System, Security, etc.)
logsource:
  product: windows
  service: system   # or: security, application, sysmon
```

---

## PR Process

1. **Fork** the repository
2. **Create a branch** named `<your-handle>/<chokepoint-name>` (e.g., `jsmith/browser-cred-theft`)
3. **Copy** `templates/chokepoint-template.yml` to `chokepoints/<tactic>/<name>.yml`
4. **Fill in** `AttackerControls` and `AttackerCannotControl` first — then write stages
5. **Keep** `PageStandardVersion: 1`; `scripts/validate_schema.py` blocks incomplete drafts and migrated pages
6. **Create** sigma rules in `sigma-rules/<name>/research.yml`, `hunt.yml`, `analyst.yml`
7. **Update** `CHANGELOG.md` with your entry
8. **Submit** a PR with the checklist below completed

**PR Description Checklist:**

```markdown
## Chokepoint Submission

- [ ] Name the target, route scope and excluded mechanisms.
- [ ] Verify source, bridge, sink and each required input handoff.
- [ ] Identify direct observations, corroboration and unresolved evidence.
- [ ] Bind artifacts by predicate. Document their local deployment prerequisites.
- [ ] Exercise the strategy with JavaScript disabled and test an incompatible mapping.
- [ ] Record validation scope and provenance for any measured result.

## What is the chokepoint?

[One sentence describing the invariant prerequisite]

## Why can't attackers bypass this condition?

[Brief explanation of why this requirement cannot be avoided]

## Test environment / validation

[How did you validate this detection? What logs/telemetry did you use?]
```

---

## Check the publication boundary locally

Run `python scripts/check_publication_boundary.py` before committing. It checks staged files and the rest of the index. To enable the same check for each commit in this clone, run `git config core.hooksPath .githooks`. If the clone already uses a hook manager, call the Python check from its pre-commit hook.

CI checks the tracked source and the production Jekyll artifact separately. Use `python scripts/verify_pages_release.py digest _site` after a local production build. The checks report categories and counts. Inspect the changed files locally and keep any sensitive findings out of PR comments and logs. An intentional public evidence exception requires an exact path, a reviewed digest or example fingerprints, and a reason in `scripts/publication-exceptions.json`.

### Refresh the approved Agentic artifact digests

The Pages verifier pins the compiled Agentic study page and its stylesheet in
`APPROVED_AGENTIC_FILES` in `scripts/verify_pages_release.py`. Shared templates,
navigation and metadata can change the rendered page. Review shared styles
and workbench changes visually even when the two pinned files keep their bytes.

1. Build the proposed revision in two separate clean LF checkouts using the
   production dependencies and base URL. Use these commands in each checkout.

   ```sh
   python scripts/aggregate.py
   JEKYLL_ENV=production bundle exec jekyll build --baseurl /detection-chokepoints
   sha256sum _site/trends/agentic-offensive-frameworks/index.html _site/assets/css/agentic-study.css
   ```

2. Confirm both runs produce the same two hashes. Compare the compiled page and
   stylesheet with the last approved projection. Review changes to the displayed
   content, source links, evidence inspector and layout.
3. For an intentional change to either output, include the rendered diff and both
   hashes in the PR. Update only the affected digest entries and require
   independent review of the exact revised head. Changes that leave the compiled
   bytes identical need no digest update.
4. Run `python scripts/verify_pages_release.py digest _site` and the hosted
   regression and link checks on the revised candidate. Keep the private-content
   restrictions and owner release checks in place.

## Arcade design changes

`assets/css/theme-arcade.css` owns the shared typography and palette. Use locally hosted Press Start 2P for primary headings, VT323 for section headings, and JetBrains Mono for prose, data and code. Preserve the light theme and its focus contrast along with the navy, orange and yellow dark palette.

Run `node tests/design-contract.cjs _site` against the production build with Playwright and Chromium available. The regression workflow loads the existing pinned graph and chart assets, waits for local fonts and checks actual computed styles. For a material change to the design system, include font-loaded before-and-after captures at desktop, tablet and mobile widths in both themes and obtain owner approval.

## What Not to Submit

| Don't submit | Why |
|-------------|-----|
| Raw IP/domain/hash lists | These are IOCs, not chokepoints; they belong in threat intel feeds |
| Detection for a single tool by name | Too narrow; reframe around the chokepoint the tool exploits |
| Vendor-specific content | Must be applicable across vendor products (tool-agnostic) |
| Rules without `falsepositives` field | Understanding FP scenarios is part of the entry quality bar |
| MITRE IDs not in the current ATT&CK framework | Verify at https://attack.mitre.org/ before submitting |
| Fabricated payload examples | Payload commands in variations must be sourced from the cited `SourceURL` |

---

## Code of Conduct

This repository is for **defensive** security content. Contributions must be usable
by defenders. Do not submit offensive tooling, payload generation code, or content
designed to evade detection rather than enable it.

---

## Questions?

Open a GitHub Issue with the `question` label. Tag relevant chokepoint files in the
issue body so maintainers can provide context-aware answers.
