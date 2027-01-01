"""Versioned, read-only telemetry views of exact catalog evidence."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent
SCHEMA = json.loads((HERE.parents[1] / "schema/telemetry-projection.v1.schema.json").read_text("utf8"))
FORMAT = "telemetry-projection/v1"
BASIS = {
    "reported": "Reported observation",
    "context": "Context only",
    "unresolved": "Evidence unavailable",
    "schema": "Candidate schema",
    "retained": "Retained lab evidence",
    "authored": "Authored example",
}
TYPES = {
    "spawned": ({"process"}, {"process"}),
    "mapped-image": ({"process"}, {"image"}),
    "registered-service": ({"device"}, {"service"}),
    "submitted-request": ({"principal", "session", "workload"}, {"request"}),
    "returned-result": ({"request", "service"}, {"resource", "principal"}),
    "observed-state": ({"device", "service", "workload", "producer"}, {"resource", "file"}),
    "delivered-observation": ({"producer"}, {"receipt"}),
}
CANONICAL_KINDS = {
    "spawned": {"reported_process_spawn"},
    "mapped-image": {"module_load"},
    "registered-service": {"configuration_change"},
    "submitted-request": {"api_request"},
    "returned-result": {"api_request"},
    "observed-state": {"resource_access", "configuration_change"},
    "delivered-observation": set(),
}
# The accepted report supports the orientation response on this edge alone.
REPORTED_RESULTS = {("sysdig-aws-caller-and-management-requests", "orient", "Caller identity returned")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(rows, key):
    result = {r[key]: r for r in rows}
    require(len(result) == len(rows), f"Duplicate {key} in projection")
    return result


def bindings(case, relationship):
    return [link for link in case["mappings"] if link["relationship"] == relationship]


def check_edge(row, case, model, entities):
    left, right = entities.get(row.get("from")), entities.get(row.get("to"))
    kind = row.get("kind")
    require(left and right and kind, "Observation edge is incomplete")
    left_types, right_types = TYPES[kind]
    require(left["type"] in left_types and right["type"] in right_types and left != right,
            "Wrong entity type for observation edge")
    require(left["scope"] == right["scope"], "Cross-device or cross-tenant observation join")
    relation = row.get("relationship")
    links = bindings(case, relation)
    require(row["basis"] == "reported" and links and all(link["grade"] == "reported" for link in links),
            "Observation edge needs accepted report relationship support")
    require(row.get("source", case["source"]) == case["source"], "Observation edge has another source")
    require(model["relationships"][relation]["kind"] in CANONICAL_KINDS[kind],
            "Observation type does not match canonical operation")
    if kind == "spawned":
        require(left.get("lifetime") and right.get("lifetime") and left["lifetime"] != right["lifetime"],
                "Unsupported ancestry requires separate process lifetimes")
    return links


def validate_rows(profile, case, model):
    entities = unique(profile["entities"], "id")
    seen_incarnations = {}
    for entity in entities.values():
        ident = entity.get("identity")
        incarnation = entity.get("incarnation")
        if ident:
            key = (entity["scope"], entity["type"], ident)
            require(key not in seen_incarnations or seen_incarnations[key] == incarnation,
                    "Conflicting resource incarnation")
            seen_incarnations[key] = incarnation

    sources = model["appliedEvidence"]["sources"]
    native_surfaces = {row.get("surface") for row in case["telemetry"]}
    require(profile.get("schemaDetails", {}).keys() <= native_surfaces,
            "Schema details need a candidate source on the selected case")
    candidates = unique(profile.get("candidateSchemas", []), "id")
    for candidate in candidates.values():
        require(candidate["source"] in sources and candidate["source"] != case["source"],
                "Candidate schema needs a distinct platform source")
    rows = unique(profile["observations"], "id")
    originals = [r["original"] for r in rows.values() if "original" in r]
    require(len(originals) == len(set(originals)), "Duplicate original observation")
    observations = []
    for row in rows.values():
        basis = row["basis"]
        relation = row.get("relationship")
        links = bindings(case, relation)
        source = row.get("source", case["source"])
        require(source in sources and source == case["source"], "Projection source outside admitted case")
        if relation:
            require(links or relation == "investigation-" + case.get("investigation", ""),
                    "Projection relationship outside admitted case")
            if basis == "reported" and links:
                require(all(link["grade"] == "reported" for link in links),
                        "Context cannot establish a reported canonical relationship")
        require(basis != "reported" or case["kind"] == "reported", "Unqualified reported observation")
        require(basis not in ("retained", "authored") or
                case["kind"] == {"retained": "lab", "authored": "synthetic"}[basis],
                "Evidence class cannot be promoted")
        if "kind" in row or "from" in row or "to" in row:
            links = check_edge(row, case, model, entities)
        if "result" in row:
            require(basis in ("reported", "retained", "authored") and
                    (basis != "reported" or (row.get("kind") == "returned-result"
                     and (case["id"], relation, row["result"]) in REPORTED_RESULTS)),
                    "Unsupported outcome")
        require("reportedTime" not in row or basis == "reported", "Time needs report scope")
        if "original" in row or "cutoffs" in row:
            require(basis in ("retained", "authored") and
                    row.get("cutoffs") and
                    all(i < len(case.get("cutoffs", [])) for i in row.get("cutoffs", [])),
                    "Captured or authored receipt needs accepted cutoffs")
        observations.append({**row, "basisLabel": BASIS[basis], "source": source, "bindings": links})
    return {**profile, "observations": observations}


def load_projections(models):
    data = json.loads((HERE / "telemetry-projections.json").read_text("utf8"))
    Draft202012Validator(SCHEMA).validate(data)
    require(data["profiles"].keys() == models.keys(), "Projection must cover all catalog entries")
    specs = unique([{**row, "key": (row["slug"], row["case"])} for row in data["cases"]], "key")
    for key in specs:
        require(key[0] in models, "Unknown catalog projection")
    for slug, model in models.items():
        applied = model["appliedEvidence"]
        results = {}
        for case in applied["cases"]:
            spec = specs.pop((slug, case["id"]), None)
            if spec:
                details = validate_rows({k: v for k, v in spec.items() if k != "key"}, case, model)
            else:
                details = {"scope": case["limit"], "entities": [], "observations": []}
            results[case["id"]] = {**details, "profile": data["profiles"][slug]}
        model["telemetryProjection"] = {"format": FORMAT, "profile": data["profiles"][slug], "cases": results}
    require(not specs, "Unknown case in telemetry projection")
