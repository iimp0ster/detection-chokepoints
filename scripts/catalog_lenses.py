"""Project catalog evidence into the inline Lens. Exercise v1 is validated independently."""
import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator

from chokepoint_exercises import read_yaml

ROOT = Path(__file__).resolve().parents[1]
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
TYPES = {"process", "file", "module", "task", "network", "application", "identity", "api", "operation", "resource", "outcome", "context"}
KINDS = {"resource_access", "module_load", "artifact_staging", "ordered_execution",
         "scheduled_launch", "network_contact", "api_request", "identity_exchange",
         "session_correlation", "configuration_change"}
ROLES = ("direct", "relationship", "outcome", "context")
CLASSIFICATIONS = {"conceptual", "limited-evidence"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def keyed(rows, label):
    result = {}
    for item in rows:
        ident = item["id"]
        require(ID.fullmatch(ident) and ident not in result, f"{label}: invalid or duplicate ID {ident}")
        result[ident] = item
    return result


def project_profile(profile, entry, root=ROOT):
    slug = entry["_slug"]
    stages = {item["Stage"]: item for item in entry["Chokepoints"]}
    require(len(stages) == len(entry["Chokepoints"]), f"{slug}: ambiguous catalog stage names")
    stage_anchors = {name: "lens-stage-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") for name in stages}
    require(len(set(stage_anchors.values())) == len(stages), f"{slug}: colliding catalog stage anchors")
    classification = profile["classification"]
    require(classification in CLASSIFICATIONS, f"{slug}: invalid evidence classification")
    nodes = keyed(profile["nodes"], slug)
    require(all(item["type"] in TYPES and item["label"].strip() and item["detail"].strip()
                for item in nodes.values()), f"{slug}: invalid entity")
    telemetry = keyed(profile["telemetry"], slug)
    groups = {item["id"]: item["label"] for item in keyed(profile["groups"], slug).values()}
    source_files = {item.get("SigmaRule") for item in entry.get("Detections", [])}
    edges = keyed(profile["edges"], slug)
    traces = []
    used = set()
    for ident, edge in edges.items():
        scope = f"{slug}/{ident}"
        require(edge["from"] in nodes and edge["to"] in nodes and edge["from"] != edge["to"],
                f"{scope}: invalid endpoints")
        require(edge["kind"] in KINDS and edge["state"] in {"contextual", "unresolved"}
                and edge["group"] in groups, f"{scope}: invalid relationship classification")
        stage = stages.get(edge["stage"])
        require(stage is not None, f"{scope}: unknown catalog stage {edge['stage']}")
        evidence = edge.get("evidence", {})
        for role, sources in evidence.items():
            require(role in ROLES and sources and all(
                lens in telemetry and mapping["note"].strip() for lens, mapping in sources.items()
            ), f"{scope}: invalid evidence role or telemetry")
            for lens, mapping in sources.items():
                catalog_stage = stage
                via = mapping.get("via")
                if via:
                    adjacent = edges.get(via)
                    require(adjacent is not None and via != ident and adjacent["group"] == edge["group"],
                            f"{scope}: unknown or disconnected evidence reference {via}")
                    from_match = adjacent["to"] == edge["from"] or adjacent["to"] == edge["to"]
                    to_match = adjacent["from"] == edge["to"]
                    connected = from_match if role == "relationship" else to_match
                    require(role in {"relationship", "outcome"} and connected,
                            f"{scope}: incompatible evidence placement {via}")
                    originals = adjacent.get("evidence", {}).get("direct", {})
                    require(lens in originals and originals[lens]["source"] == mapping["source"],
                            f"{scope}: reference lacks matching original direct evidence ({lens})")
                    catalog_stage = stages.get(adjacent["stage"])
                require(catalog_stage is not None and mapping["source"] in catalog_stage.get("LogSources", []),
                        f"{scope}: source belongs to a different catalog stage ({lens})")
                # Preserve the source as the catalog describes it. This is a mapping, never an observation.
        rule = None
        if edge.get("rule"):
            path = edge["rule"]
            require(path == stage.get("SigmaRef") and path in source_files
                    and path.startswith("sigma-rules/") and (root / path).is_file(),
                    f"{scope}: rule does not support this catalog stage")
            rule = {"href": "https://github.com/iimp0ster/detection-chokepoints/blob/main/" + path, "tier": stage["DetectionTier"]}
        used.update((edge["from"], edge["to"]))
        traces.append({**edge, "evidence": evidence, "stageHref": "#" + stage_anchors[edge["stage"]], "detector": rule})
    require(used == nodes.keys(), f"{slug}: orphaned entity")
    require(set(groups) == {edge["group"] for edge in edges.values()}, f"{slug}: empty evidence group")
    require(set(telemetry) == {source for edge in traces for needs in edge["evidence"].values() for source in needs},
            f"{slug}: unused telemetry")
    require(profile["focus"] in edges and edges[profile["focus"]].get("boundary"),
            f"{slug}: exercise focus requires a boundary")
    return {"classification": classification, "summary": profile["summary"], "scope": profile["scope"],
            "nodes": list(nodes.values()), "edges": traces, "telemetry": telemetry, "groups": groups,
            "focus": profile["focus"], "learning": profile.get("learning"), "slug": slug, "format": "catalog-lens/v1"}


def build_catalog(entries, config, root=ROOT):
    schema = json.loads((ROOT / "schema" / "catalog-lens.v1.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(config)
    by_slug = {entry["_slug"]: entry for entry in entries}
    definitions = config["profiles"]
    limited = config["limited"]
    require(not (definitions.keys() & limited.keys()), "Catalog Lens has overlapping statuses")
    require((definitions.keys() | limited.keys()) == by_slug.keys(), "Catalog Lens inventory does not match the catalog")
    result = {slug: project_profile(overrides, by_slug[slug], root) for slug, overrides in definitions.items()}
    for slug, reason in limited.items():
        require(isinstance(reason, str) and reason.strip(), f"{slug}: limited state requires a reason")
        result[slug] = {"classification": "limited-evidence", "summary": reason}
    return result


def write_catalog(entries, root=ROOT):
    config = read_yaml(root / "_data" / "catalog_lenses.yml")
    models = build_catalog(entries, config, root)
    target = root / "_data" / "catalog_lenses_generated.json"
    target.write_text(json.dumps(models, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
    print(f"  Prepared inline Lens states for {len(models)} catalog entries")
