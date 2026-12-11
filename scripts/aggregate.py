#!/usr/bin/env python3
"""
Pre-build script for the Detection Chokepoints Jekyll site.

Reads YAML entries from chokepoints/<tactic>/*.yml, reads matching sigma rule
files from sigma-rules/<dir>/{research,hunt,analyst}.yml, and generates:

  - _data/chokepoints.yml        (Jekyll data layer for Liquid templates)
  - assets/js/search-index.json and _data/catalog_search.json (catalog inventory and search)
  - _chokepoints/<slug>.md       (Jekyll collection stubs, one per chokepoint)
  - _data/chokepoint_exercises_generated.json (public graph and evidence references)

Run before `jekyll build`. The GitHub Actions workflow does this automatically.
"""

from hashlib import sha256
import glob
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHOKEPOINTS_GLOB = os.path.join(REPO_ROOT, "chokepoints", "*", "*.yml")
SIGMA_RULES_DIR = os.path.join(REPO_ROOT, "sigma-rules")
DATA_DIR = os.path.join(REPO_ROOT, "_data")
COLLECTION_DIR = os.path.join(REPO_ROOT, "_chokepoints")
ASSETS_JS_DIR = os.path.join(REPO_ROOT, "assets", "js")
SIGMA_LEVELS = ("research", "hunt", "hunt-network", "analyst")


def extract_sigma_dir(detections):
    """Derive the sigma-rules sub-directory from the first SigmaRule path.

    e.g. "sigma-rules/clickfix/research.yml" -> "clickfix"
    """
    for det in detections or []:
        rule_path = det.get("SigmaRule", "")
        if rule_path:
            parts = rule_path.replace("\\", "/").split("/")
            if len(parts) >= 2:
                return parts[1]
    return None


def read_sigma_rules(sigma_dir):
    """Return a dict mapping level -> raw YAML text (or None if file missing)."""
    rules = {}
    if not sigma_dir:
        return rules
    for level in SIGMA_LEVELS:
        path = os.path.join(SIGMA_RULES_DIR, sigma_dir, f"{level}.yml")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                rules[level] = fh.read()
        else:
            rules[level] = None
    return rules


def artifact_contents(paths, root):
    """Resolve published rule paths once. Preserve all source bytes, including final newlines."""
    result = {}
    for name in sorted(set(paths)):
        path = PurePosixPath(name)
        if (path.as_posix() != name or path.is_absolute() or ".." in path.parts
                or "\\" in name or path.parts[0] not in {"sigma-rules", "iok-rules"}
                or path.suffix not in {".yml", ".yaml"}):
            raise ValueError(f"Invalid catalog rule path: {name}")
        file = (root / path).resolve(strict=True)
        if not file.is_relative_to(root.resolve() / path.parts[0]):
            raise ValueError(f"Rule outside catalog directory: {name}")
        result[name] = file.read_bytes().decode("utf-8")
    return result


def load_chokepoints():
    """Load, enrich, and return all chokepoint entries as a list of dicts."""
    entries = []
    for path in sorted(glob.glob(CHOKEPOINTS_GLOB)):
        tactic = os.path.basename(os.path.dirname(path))
        slug = os.path.splitext(os.path.basename(path))[0]

        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)

        if not data or not isinstance(data, dict):
            print(f"Warning: skipping empty/invalid YAML at {path}", file=sys.stderr)
            continue

        # Computed fields (prefixed with _ so contributors know they're generated)
        data["_tactic"] = tactic
        data["_slug"] = slug
        data["_source_path"] = os.path.relpath(path, REPO_ROOT)

        sigma_dir = extract_sigma_dir(data.get("Detections", []))
        data["_sigma_dir"] = sigma_dir
        sigma_rules = read_sigma_rules(sigma_dir)
        for level in SIGMA_LEVELS:
            data[f"_sigma_{level}"] = sigma_rules.get(level)

        data["_example_prerequisites"] = [
            "; ".join(f"{key}: {value}" for key, value in item.items())
            if isinstance(item, dict) else item for item in data.get("Prerequisites", [])
        ]

        # Embed emulation script content (if referenced)
        emulation = data.get("EmulationScript") or {}
        emulation_file = emulation.get("File", "") if isinstance(emulation, dict) else ""
        if emulation_file:
            script_path = os.path.join(REPO_ROOT, emulation_file.replace("/", os.sep))
            if os.path.exists(script_path):
                with open(script_path, "r", encoding="utf-8") as fh:
                    data["_emulation_content"] = fh.read()
            else:
                data["_emulation_content"] = None
                print(f"Warning: emulation script not found: {script_path}", file=sys.stderr)
        else:
            data["_emulation_content"] = None

        # Flatten text fields for search index
        prereqs = data.get("Prerequisites", []) or []
        data["_prerequisites_text"] = " ".join(str(p) for p in prereqs)

        variations = data.get("Variations", []) or []
        data["_variation_names"] = " ".join(
            str(v.get("Name", "")) for v in variations if isinstance(v, dict)
        )

        # Build _keywords: concatenated text from fields not in the main description.
        # Covers tool names, DPAPI terms, log sources, invariant language, bypass names —
        # anything a defender might type that wouldn't match Name/Description alone.
        def _t(v):
            return str(v).strip() if v else ""

        techniques   = data.get("Techniques", []) or []
        chokepoints  = data.get("Chokepoints", []) or []
        bypasses     = data.get("KnownBypasses", []) or []
        prevention   = data.get("PreventionOpportunities", []) or []
        deception    = data.get("DeceptionOpportunities", []) or []

        kw = []
        # MITRE technique names (e.g. "OS Credential Dumping: LSASS Memory")
        kw.extend(_t(t) for t in techniques)
        # Variation names + first 250 chars of their notes (tool-specific keywords)
        for v in variations:
            if not isinstance(v, dict):
                continue
            if v.get("Name"):
                kw.append(_t(v["Name"]))
            notes = _t(v.get("Notes"))
            if notes:
                kw.append(notes[:250])
        # Chokepoint invariant text and log source names
        for cp in chokepoints:
            if not isinstance(cp, dict):
                continue
            if cp.get("Invariant"):
                kw.append(_t(cp["Invariant"]))
            for ls in (cp.get("LogSources") or []):
                kw.append(_t(ls))
        # Known bypass names (e.g. "Chrome App-Bound Encryption", "DPAPI")
        for bp in bypasses:
            if not isinstance(bp, dict):
                continue
            if bp.get("Bypass"):
                kw.append(_t(bp["Bypass"])[:150])
        # Opportunities are useful search context, but never substitute for a
        # detection stage or indicate that a control/decoy is deployed.
        for opp in prevention:
            if isinstance(opp, dict):
                kw.extend(_t(opp.get(field))[:150] for field in ("Category", "Control", "Impact") if opp.get(field))
        for opp in deception:
            if isinstance(opp, dict):
                kw.extend(_t(opp.get(field))[:150] for field in ("Category", "Objective", "Placement", "Signal") if opp.get(field))

        data["_keywords"] = " ".join(kw)

        entries.append(data)

    return entries


def write_data_file(entries):
    """Write _data/chokepoints.yml for Jekyll Liquid templates."""
    os.makedirs(DATA_DIR, exist_ok=True)
    out_path = os.path.join(DATA_DIR, "chokepoints.yml")
    with open(out_path, "w", encoding="utf-8") as fh:
        yaml.dump(entries, fh, default_flow_style=False, allow_unicode=True,
                  sort_keys=False)
    print(f"  Wrote {os.path.relpath(out_path, REPO_ROOT)} ({len(entries)} entries)")


def write_search_index(entries):
    """Publish one catalog inventory for navigation, search and relationship views."""
    from validate_defensive_coverage import validate_catalog

    os.makedirs(ASSETS_JS_DIR, exist_ok=True)
    practice_path = Path(DATA_DIR) / "catalog_practice.yml"
    practice = yaml.safe_load(practice_path.read_text(encoding="utf-8"))
    _, profiles = validate_catalog(Path(REPO_ROOT))
    index = []
    for e in entries:
        row = {
            "id": e.get("Id", ""),
            "name": e.get("Name", ""),
            "slug": e["_slug"],
            "url": f"/chokepoints/{e['_slug']}/",
            "variationCount": len(e.get("Variations") or []),
            "tactic": e["_tactic"],
            "tactics": e.get("Tactics", []),
            "mitreIds": e.get("MitreIds", []),
            "detectionPriority": e.get("DetectionPriority", ""),
            "threatPrevalence": e.get("ThreatPrevalence", ""),
            "detectionDifficulty": e.get("DetectionDifficulty", ""),
            "description": (e.get("Description") or "").strip(),
            "prerequisites": e.get("_prerequisites_text", ""),
            "variationNames": e.get("_variation_names", ""),
            "keywords": e.get("_keywords", ""),
            "constant": e.get("TheConstant", ""),
            "techniques": e.get("Techniques", []),
        }
        assessment = practice.get(e["_slug"], {})
        mapping = assessment.get("attack_mapping", {})
        catalog_role = assessment.get("catalog_role", "chokepoint")
        if catalog_role not in {"chokepoint", "infrastructure-research"}:
            raise ValueError(f"Unsupported catalog role for {e['_slug']}: {catalog_role}")
        row["catalogRole"] = catalog_role
        if mapping.get("variant") or catalog_role == "infrastructure-research":
            row.update(
                mitreIds=[],
                techniques=[],
                description=assessment["classification"],
                constant=assessment["boundary"],
                prerequisites="",
                keywords=mapping.get("qualification", ""),
            )
        if catalog_role == "infrastructure-research":
            row.update(tactic="", tactics=[], mitreIds=[], techniques=[], detectionPriority="",
                       threatPrevalence="", detectionDifficulty="")
        index.append(row)
    for slug, profile in sorted(profiles.items()):
        role = practice.get(slug, {}).get("catalog_role")
        if role != "behavioral-research":
            raise ValueError(f"Research profile requires an explicit behavioral catalog role: {slug}")
        index.append({
            "slug": slug, "url": profile["permalink"], "name": profile["title"],
            "description": profile["description"], "catalogRole": role,
            "tactics": [], "techniques": [], "mitreIds": profile["mitre_ids"],
            "detectionPriority": "",
        })
    for out_path in (Path(ASSETS_JS_DIR) / "search-index.json", Path(DATA_DIR) / "catalog_search.json"):
        out_path.write_text(json.dumps(index, indent=2), encoding="utf-8")
        print(f"  Wrote {os.path.relpath(out_path, REPO_ROOT)} ({len(index)} entries)")
    return {row["slug"] for row in index}


def write_collection_stubs(entries):
    """Write _chokepoints/<slug>.md — thin Jekyll collection stubs."""
    os.makedirs(COLLECTION_DIR, exist_ok=True)
    for e in entries:
        stub_path = os.path.join(COLLECTION_DIR, f"{e['_slug']}.md")
        front = {
            "layout": "chokepoint",
            "slug": e["_slug"],
            "title": e.get("Name", e["_slug"]),
            # Date the catalog edition from its source metadata.
            "date": f"{e['LastUpdated']} 00:00:00 +0000",
        }
        content = "---\n" + yaml.dump(front, default_flow_style=False) + "---\n"
        with open(stub_path, "w", encoding="utf-8") as fh:
            fh.write(content)
    print(f"  Wrote {len(entries)} stub files to _chokepoints/")


def write_container_escape_sigma():
    """Publish only the rule cards in the public bundle."""
    metadata = os.path.join(DATA_DIR, "container_escape_sigma.yml")
    if not os.path.isfile(metadata):
        return
    with open(metadata, encoding="utf-8") as handle:
        bundle = yaml.safe_load(handle)
    slug = "container-escape-variations"
    output = os.path.join(REPO_ROOT, "assets", "sigma", slug)
    os.makedirs(output, exist_ok=True)
    rendered = {}
    for record in bundle["rules"]:
        rule_id = record["id"]
        if not re.fullmatch(r"research-[a-z0-9-]+", rule_id) or rule_id in rendered:
            raise ValueError(f"Invalid research Sigma rule ID {rule_id}")
        filename = rule_id + ".yml"
        with open(os.path.join(SIGMA_RULES_DIR, slug, filename), "rb") as handle:
            raw = handle.read()
        rendered[rule_id] = raw.decode("utf-8")
    for filename in os.listdir(output):
        if re.fullmatch(r"research-[a-z0-9-]+\.yml", filename) and filename[:-4] not in rendered:
            os.unlink(os.path.join(output, filename))
    for rule_id, raw in rendered.items():
        with open(os.path.join(output, rule_id + ".yml"), "wb") as handle:
            handle.write(raw.encode("utf-8"))
    with open(os.path.join(DATA_DIR, "container_escape_sigma_generated.json"), "w", encoding="utf-8") as handle:
        json.dump(rendered, handle)
    print(f"  Prepared {len(rendered)} downloadable Research rules")


if __name__ == "__main__":
    print("Aggregating chokepoint data...")
    entries = load_chokepoints()
    print(f"  Loaded {len(entries)} chokepoints")
    catalog_slugs = write_search_index(entries)
    write_collection_stubs(entries)
    write_container_escape_sigma()
    from chokepoint_exercises import write_profiles

    write_profiles()
    from catalog_lenses import write_catalog

    write_catalog(entries)
    from terrain_pilot.model import load_catalog

    terrain = load_catalog()
    from validate_campaign_routes import check_ransomware

    check_ransomware(terrain)
    from validate_attack_chain_editions import validate_editions

    validate_editions(Path(DATA_DIR) / "attack_chains", terrain)
    from validate_catalog_research import validate_catalog_research

    validate_catalog_research(Path(DATA_DIR), terrain)
    if terrain.keys() != catalog_slugs:
        raise ValueError("Terrain inventory differs from catalog permalinks")
    editorial = yaml.safe_load((Path(DATA_DIR) / "practitioner_revisions.yml").read_bytes())
    for entry in entries:
        for key, revision in editorial.get(entry["_slug"], {}).items():
            group, number, *fields = key.split(".")
            records = entry["_example_prerequisites" if group == "Prerequisites" else group]
            index = int(number) - 1
            target, field = (records[index], fields[0]) if fields else (records, index)
            if sha256(target[field].encode()).hexdigest() != revision["source"]:
                raise ValueError(f"Practitioner revision needs review: {entry['_slug']} {key}")
            target[field] = revision["text"]
        # The inventory also contains supplemental downloads with no placement.
        records = entry.get("Detections", []) + entry.get("EarlyDetections", [])
        paths = [r[k] for r in records for k in ("SigmaRule", "IokRule") if r.get(k)]
        paths.extend(item["path"] for item in terrain[entry["_slug"]]["inventory"])
        contents = artifact_contents(paths, Path(REPO_ROOT))
        entry["_artifact_content"] = contents
        for name, content in contents.items():
            download = Path(REPO_ROOT, "assets", "catalog-rules", name)
            download.parent.mkdir(parents=True, exist_ok=True)
            download.write_bytes(content.encode("utf-8"))
    write_data_file(entries)
    with open(os.path.join(DATA_DIR, "catalog_terrain_generated.json"), "w", encoding="utf-8") as handle:
        json.dump(terrain, handle, ensure_ascii=False)
    print(f"  Prepared canonical terrain for {len(terrain)} catalog pages")
    print("Done.")
