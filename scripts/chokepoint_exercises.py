"""Project catalog evidence into the reusable chokepoint exercise contract."""

import json
from pathlib import Path
import re
import sys

import yaml


ROOT = Path(__file__).resolve().parents[1]
AUTHORING_DIR = ROOT / "_data" / "chokepoint_exercises"
GENERATED = ROOT / "_data" / "chokepoint_exercises_generated.json"
SCHEMA = ROOT / "schema" / "chokepoint-exercise.v1.schema.json"
FORMAT = "chokepoint-exercise/v1"
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PILOT = "container-escape-variations"


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError(f"Duplicate mapping key at {node.start_mark}")
        return mapping


def read_yaml(path):
    with path.open(encoding="utf-8") as handle:
        return yaml.load(handle, Loader=UniqueKeyLoader)


def index(items, label, key="id"):
    result = {}
    for item in items:
        identifier = item[key]
        if not isinstance(identifier, str) or not ID.fullmatch(identifier):
            raise ValueError(f"{label}: invalid ID {identifier!r}")
        if identifier in result:
            raise ValueError(f"{label}: duplicate ID {identifier}")
        result[identifier] = item
    return result


def check_refs(refs, allowed, label):
    if len(set(refs)) != len(refs):
        raise ValueError(f"{label}: duplicate reference")
    missing = set(refs) - set(allowed)
    if missing:
        raise ValueError(f"{label}: unknown reference(s) {', '.join(sorted(missing))}")


def ordered_graph(procedure):
    """Require the explicitly linked edges to describe a single documented trace."""
    label = procedure["id"]
    nodes = index(procedure["nodes"], f"{label} nodes")
    edges = index(procedure["edges"], f"{label} edges")
    if len(nodes) < 2 or len(edges) != len(nodes) - 1:
        raise ValueError(f"{label}: expected one connected path")
    route = [procedure["edges"][0]["from"]]
    for edge in procedure["edges"]:
        if edge["from"] != route[-1]:
            raise ValueError(f"{label}: disconnected edge {edge['id']}")
        route.append(edge["to"])
    check_refs(route, nodes, f"{label} path endpoints")
    return nodes, edges


def validate_evidence_links(profile, procedure, item, edge_ids, positions):
    context = f"{procedure['id']}/{item['id']}"
    current_step = item["sourceStep"]
    for kind in ("rules", "logs"):
        references = item.get(kind, [])
        check_refs([ref["id"] for ref in references], profile[kind], f"{context} {kind}")
        for ref in references:
            evidence = profile[kind][ref["id"]]
            scope = evidence["scope"]
            role = ref["role"]
            if scope["procedure"] != procedure["id"]:
                raise ValueError(f"{context}: {ref['id']} is scoped to another procedure")
            if kind == "rules" and (role == "downstream" or (role == "direct" and item.get("kind") == "outcome")):
                raise ValueError(f"{context}: a Sigma selector cannot serve as outcome corroboration")
            if role == "direct":
                if "via" in ref or scope["step"] != current_step:
                    raise ValueError(f"{context}: {ref['id']} is not direct evidence for {current_step}")
            elif role in ("upstream", "downstream"):
                via = ref.get("via")
                if via not in edge_ids:
                    raise ValueError(f"{context}: unknown {role} evidence edge {via!r}")
                linked_step = edge_ids[via]["sourceStep"]
                difference = positions[linked_step] - positions[current_step]
                if scope["step"] != linked_step or (role == "upstream" and difference >= 0) or (
                    role == "downstream" and difference <= 0
                ):
                    raise ValueError(f"{context}: {ref['id']} lacks a connected {role} evidence step")
                role_group = "lead" if role == "upstream" else "outcome"
                if role_group not in item["evidenceNeeds"]:
                    raise ValueError(f"{context}: {role} evidence requires a mapped {role_group}")
            else:
                raise ValueError(f"{context}: unknown evidence role {role!r}")
            if kind == "rules":
                check_refs(evidence["requires"], item["evidenceNeeds"]["lead"], f"{context} selector lead")


def validate_graph(profile):
    """Check that published evidence attaches to the part of the trace it supports."""
    procedures = index(profile["procedures"], "procedures")
    trace_indexes = {}
    for label, procedure in procedures.items():
        nodes, edges = ordered_graph(procedure)
        steps = index(procedure["edges"], f"{label} source steps", key="sourceStep")
        positions = {step: index for index, step in enumerate(steps)}
        trace_indexes[label] = (nodes, edges, steps, positions)

    for kind in ("rules", "logs"):
        for ref, evidence in profile[kind].items():
            scope = evidence["scope"]
            check_refs([scope["procedure"]], trace_indexes, f"{ref} procedure scope")
            _, _, steps, positions = trace_indexes[scope["procedure"]]
            step = scope["step"]
            checkpoint_step = scope.get("checkpointStep", step)
            check_refs([step], steps, f"{ref} evidence step")
            check_refs([checkpoint_step], steps, f"{ref} checkpoint step")
            if (steps[checkpoint_step].get("checkpoint") != scope.get("checkpoint")
                    or positions[checkpoint_step] < positions[step]
                    or (checkpoint_step != step and steps[step].get("checkpoint"))):
                raise ValueError(f"{ref}: evidence scope has an incompatible checkpoint")
            if kind == "rules":
                check_refs(evidence["requires"], steps[step]["directTelemetry"], f"{ref} selector scope")

    for label, procedure in procedures.items():
        nodes, edges, steps, positions = trace_indexes[label]
        guide = procedure["guide"]
        check_refs([guide["targetEdge"]], edges, f"{label} guided edge")
        if not edges[guide["targetEdge"]].get("checkpoint"):
            raise ValueError(f"{label}: guided edge needs a candidate chokepoint")
        for node in nodes.values():
            step = steps.get(node["sourceStep"])
            if not step or node["id"] not in (step["from"], step["to"]):
                raise ValueError(f"{label}/{node['id']}: node needs a connected source step")
        for edge in edges.values():
            direct = set(edge["evidenceNeeds"]["lead"]) | set(edge["evidenceNeeds"].get("relationship", {}))
            check_refs(edge["directTelemetry"], direct, f"{label}/{edge['id']} direct telemetry")
        items = [*nodes.values(), *edges.values()]
        direct_lenses = {lens for edge in edges.values() for lens in edge["directTelemetry"]}
        corroborating_lenses = {lens for item in items for role in ("relationship", "outcome")
                               for lens in item["evidenceNeeds"].get(role, {})}
        mapped_lenses = direct_lenses | corroborating_lenses
        for item in items:
            context = f"{label}/{item['id']}"
            if "checkpoint" in item:
                check_refs([item["checkpoint"]], profile["checkpoints"], f"{context} checkpoint")
                if item["checkpoint"] != steps[item["sourceStep"]].get("checkpoint"):
                    raise ValueError(f"{context}: item has an incompatible checkpoint")
            for role, lenses in item["evidenceNeeds"].items():
                check_refs(list(lenses), profile["telemetry"], f"{context} {role} telemetry")
            check_refs(list(item["evidenceNeeds"]["lead"]), mapped_lenses, f"{context} unmapped lead telemetry")
            validate_evidence_links(profile, procedure, item, edges, positions)


def evidence_scope(procedure, steps, step, checkpoint_step=None):
    indexed = index(steps, f"{procedure} documented steps")
    check_refs([step], indexed, f"{procedure} evidence step")
    scope = {"procedure": procedure, "step": step}
    checkpoint_step = checkpoint_step or step
    check_refs([checkpoint_step], indexed, f"{procedure} checkpoint step")
    if "chokepoint" in indexed[checkpoint_step]:
        scope["checkpoint"] = indexed[checkpoint_step]["chokepoint"]
    if checkpoint_step != step:
        scope["checkpointStep"] = checkpoint_step
    return scope


def resolve_catalog_references(root, variations):
    data = root / "_data"
    rules = index(read_yaml(data / "container_escape_sigma.yml")["rules"], "published Sigma rules")
    samples = read_yaml(data / "container_escape_exercises.yml")["RawLogs"]
    logs = index(samples, "published log samples", key="Id")
    rule_refs = {}
    for ref, rule in rules.items():
        published = read_yaml(root / "sigma-rules" / PILOT / (ref + ".yml"))
        maturity = [tag.removeprefix("detection.maturity.").title() for tag in published["tags"]
                    if tag.startswith("detection.maturity.")]
        if len(maturity) != 1 or maturity[0] not in {"Research", "Hunt", "Analyst"}:
            raise ValueError(f"{ref}: missing or ambiguous published Sigma maturity")
        matches = [variation for variation in variations.values() if ref in variation["rules"]]
        if len(matches) != 1:
            raise ValueError(f"{ref}: expected one published procedure for its selector")
        variation = matches[0]
        scope = evidence_scope(variation["id"], variation["steps"], rule["evidence_step"])
        rule_refs[ref] = {"label": rule["title"], "maturity": maturity[0], "href": f"#sigma-{ref}",
                          "requires": rule["requires"], "scope": scope}

    log_refs = {}
    for ref, log in logs.items():
        if not log["EvidenceBasis"].startswith("Synthetic "):
            raise ValueError(f"{ref}: expected a labeled synthetic example")
        check_refs([log["Variation"]], variations, f"{ref} variation")
        variation = variations[log["Variation"]]
        scope = evidence_scope(variation["id"], variation["steps"], log["EvidenceStep"],
                               log.get("EvidenceCheckpointStep"))
        if log["Chokepoint"] != scope.get("checkpoint"):
            raise ValueError(f"{ref}: log sample has an incompatible checkpoint")
        if log.get("Rule"):
            check_refs([log["Rule"]], rule_refs, f"{ref} rule")
            if rule_refs[log["Rule"]]["scope"]["step"] != scope["step"] or log["Rule"] not in variation["rules"]:
                raise ValueError(f"{ref}: sample and selector refer to different evidence steps")
        log_refs[ref] = {"label": log["Description"], "basis": "Synthetic", "href": f"#log-{ref}", "scope": scope}
    return rule_refs, log_refs


def resolve_pilot(authoring, root):
    data = root / "_data"
    guide = read_yaml(data / "container_escape_tradecraft.yml")
    variations = index(guide["variations"], "documented variations")
    drawings = authoring["procedures"]
    if set(variations) != set(drawings):
        raise ValueError("The exercise must map each documented Container Escape procedure exactly once")
    rule_refs, log_refs = resolve_catalog_references(root, variations)

    procedures = []
    for key, variation in variations.items():
        drawing = drawings[key]
        source = guide["sources"][variation["source"]]
        steps = index(variation["steps"], f"{key} documented steps")
        artifacts = index(variation["artifacts"], f"{key} artifacts")
        if [edge["step"] for edge in drawing["edges"]] != list(steps):
            raise ValueError(f"{key}: exercise edges must reference the ordered documented step IDs")
        procedure = {
            "id": key,
            "title": variation["title"],
            "summary": variation["procedure"],
            "reportedStatus": variation["status"],
            "source": {"id": variation["source"], "name": source["name"], "url": source["url"],
                       "published": source["published"], "locator": variation["locator"]},
            "href": f"#intel-{key}",
            "guide": drawing["guide"],
            "nodes": [],
            "edges": [],
        }
        for kind in ("nodes", "edges"):
            for entry in drawing[kind]:
                item = dict(entry)
                context = f"{key}/{item['id']}"
                if "artifact" in item:
                    check_refs([item["artifact"]], artifacts, f"{context} artifact")
                    item["artifact"] = {field: value for field, value in artifacts[item["artifact"]].items()
                                        if field != "id"}
                step_id = item.pop("step")
                step = steps[step_id]
                if "checkpoint" in item:
                    raise ValueError(f"{context}: checkpoints are assigned by documented steps")
                item["sourceStep"] = step_id
                if kind == "edges":
                    if "trace" not in item:
                        raise ValueError(f"{context}: missing trace relationship metadata")
                    item["sourceDetail"] = step["detail"]
                    if "chokepoint" in step:
                        item["checkpoint"] = step["chokepoint"]
                procedure[kind].append(item)
        procedures.append(procedure)

    profile = {
        "format": FORMAT,
        "procedures": procedures,
        "telemetry": guide["telemetry"],
        "checkpoints": guide["chokepoints"],
        "rules": rule_refs,
        "logs": log_refs,
        "replay": {"label": "Offline telemetry replay", "href": "#emulation"},
    }
    for kind in ("rules", "logs"):
        used = {ref["id"] for procedure in procedures for item in procedure["nodes"] + procedure["edges"]
                for ref in item.get(kind, [])}
        if used != set(profile[kind]):
            raise ValueError(f"Container Escape exercise must link every published {kind} reference")
    return profile


def load_profiles():
    profiles = {}
    for source in sorted(AUTHORING_DIR.glob("*.yml")):
        profile = read_yaml(source)
        if source.stem == PILOT:
            if profile["format"] != "chokepoint-exercise-authoring/v1":
                raise ValueError(f"{PILOT}: unsupported authoring format")
            profile = resolve_pilot(profile, ROOT)
        if profile["format"] != FORMAT:
            raise ValueError(f"{source.stem}: unsupported exercise format")
        validate_graph(profile)
        profiles[source.stem] = profile
    if PILOT not in profiles:
        raise ValueError("The Container Escape exercise is missing")
    return profiles


def write_profiles():
    profiles = load_profiles()
    GENERATED.write_text(json.dumps(profiles, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    print(f"  Prepared {len(profiles)} interactive exercise profile(s)")


def validate_profiles():
    from jsonschema import Draft202012Validator

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for slug, profile in load_profiles().items():
        profile = json.loads(json.dumps(profile, default=str))
        for error in validator.iter_errors(profile):
            context = "/".join(map(str, error.absolute_path))
            raise ValueError(f"{slug}/{context}: {error.message}")
    print("Validated interactive exercise data and references.")


if __name__ == "__main__":
    try:
        validate_profiles()
    except (KeyError, ValueError, yaml.YAMLError) as error:
        sys.exit(str(error))
