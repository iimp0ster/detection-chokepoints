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


def validate_graph(profile):
    """Check reference integrity beyond the structural JSON Schema rules."""
    procedures = index(profile["procedures"], "procedures")
    for label, procedure in procedures.items():
        nodes, edges = ordered_graph(procedure)
        guide = procedure["guide"]
        check_refs([guide["targetEdge"]], edges, f"{label} guided edge")
        if not edges[guide["targetEdge"]].get("checkpoint"):
            raise ValueError(f"{label}: guided edge needs a candidate chokepoint")
        index(procedure["edges"], f"{label} source steps", key="sourceStep")
        for item in [*nodes.values(), *edges.values()]:
            context = f"{label}/{item['id']}"
            if "checkpoint" in item:
                check_refs([item["checkpoint"]], profile["checkpoints"], f"{context} checkpoint")
            for role, lenses in item["evidenceNeeds"].items():
                check_refs(list(lenses), profile["telemetry"], f"{context} {role} telemetry")
            for kind in ("rules", "logs"):
                check_refs(item.get(kind, []), profile[kind], f"{context} {kind}")


def resolve_pilot(authoring, root):
    data = root / "_data"
    guide = read_yaml(data / "container_escape_tradecraft.yml")
    rules = index(read_yaml(data / "container_escape_sigma.yml")["rules"], "published Sigma rules")
    exercises = read_yaml(data / "container_escape_exercises.yml")
    logs = index(exercises["RawLogs"], "published log samples", key="Id")
    rule_refs = {}
    for ref, rule in rules.items():
        published = read_yaml(root / "sigma-rules" / PILOT / (ref + ".yml"))
        maturity = [tag.removeprefix("detection.maturity.").title() for tag in published["tags"]
                    if tag.startswith("detection.maturity.")]
        if len(maturity) != 1 or maturity[0] not in {"Research", "Hunt", "Analyst"}:
            raise ValueError(f"{ref}: missing or ambiguous published Sigma maturity")
        rule_refs[ref] = {"label": rule["title"], "maturity": maturity[0], "href": f"#sigma-{ref}"}
    variations = index(guide["variations"], "documented variations")
    drawings = authoring["procedures"]
    if set(variations) != set(drawings):
        raise ValueError("The exercise must map each documented Container Escape procedure exactly once")
    for log in logs.values():
        if not log["EvidenceBasis"].startswith("Synthetic "):
            raise ValueError(f"{log['Id']}: expected a labeled synthetic example")
        check_refs([log["Variation"]], variations, f"{log['Id']} variation")
        check_refs([log["Chokepoint"]], guide["chokepoints"], f"{log['Id']} checkpoint")
        if log.get("Rule"):
            check_refs([log["Rule"]], variations[log["Variation"]]["rules"], f"{log['Id']} rule")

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
            "source": {"name": source["name"], "url": source["url"],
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
                if kind == "edges":
                    step_id = item.pop("step")
                    step = steps[step_id]
                    if "checkpoint" in item:
                        raise ValueError(f"{context}: checkpoints are assigned by documented steps")
                    item.update(sourceStep=step_id, sourceDetail=step["detail"])
                    if "chokepoint" in step:
                        item["checkpoint"] = step["chokepoint"]
                elif "checkpoint" in item:
                    raise ValueError(f"{context}: this pilot maps checkpoints to documented edges")
                check_refs(item.get("rules", []), variation["rules"], f"{context} published Sigma scope")
                check_refs(item.get("logs", []), [ref for ref, log in logs.items() if log["Variation"] == key],
                           f"{context} published log scope")
                procedure[kind].append(item)
        procedures.append(procedure)

    profile = {
        "format": FORMAT,
        "procedures": procedures,
        "telemetry": guide["telemetry"],
        "checkpoints": guide["chokepoints"],
        "rules": rule_refs,
        "logs": {ref: {"label": log["Description"], "basis": "Synthetic", "href": f"#log-{ref}"}
                 for ref, log in logs.items()},
        "replay": {"label": "Offline telemetry replay", "href": "#emulation"},
    }
    for kind in ("rules", "logs"):
        used = {ref for procedure in procedures for item in procedure["nodes"] + procedure["edges"]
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
