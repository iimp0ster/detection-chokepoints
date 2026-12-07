"""Validate the public-safe campaign reference against its corpus and catalog."""
from collections import Counter
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
BOUNDARIES = {
    "record-stop": ("ransomware-service-manipulation", "status", "status", "place-status"),
    "service-effect": ("remote-execution-tools", "work", "service-work", "place-service-work"),
    "new-handle-read": ("lsass-credential-dumping", "fresh", "fresh", "place-fresh"),
    "resident-support-session": ("renamed-rmm-tools", "resident-session", "resident-session", "place-resident-session"),
}
REPORT_OPERATIONS = {"T1567.002": "external-transfer"}
KINDS = {"application", "context", "file", "identity", "outcome", "process", "resource", "task"}


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def index(items):
    result = {item["id"]: item for item in items}
    require(len(result) == len(items) and all(re.fullmatch(r"[a-z][a-z0-9-]*", key) for key in result),
            "IDs must be unique and stable")
    return result


def validate_mapping(edge, terrain):
    mapping = edge.get("catalog")
    expected = BOUNDARIES.get(edge["operation"])
    if mapping is None:
        require(expected is None, "Reviewed boundary must be explicit")
        return
    actual = tuple(mapping[key] for key in ("entry", "operation", "relationship", "placement"))
    require(actual == expected, "Incompatible canonical boundary for campaign operation")
    entry, op, relation, place = actual
    canonical = terrain[entry]["relationships"][relation]
    require(canonical["operation"] == op and canonical["placement"]["id"] == place,
            "Canonical operation or placement has changed")
    if "artifact" in mapping:
        require(set(mapping) == {"entry", "operation", "relationship", "placement", "claim", "artifact"},
                "Artifact claim must be explicit")
        key = (relation, place, mapping["claim"], mapping["artifact"])
        registered = {(row["relationship"], row["placement"], row["claim"], row["artifact"])
                      for row in terrain[entry]["reviewedBindings"]}
        require(key in registered, "Artifact has no reviewed binding for this relationship and claim")
    else:
        require(set(mapping) == {"entry", "operation", "relationship", "placement"},
                "Unexpected catalog mapping field")


def validate_corpus(corpus, overlap):
    subjects = index(overlap["groups"])
    sources = corpus["sources"]
    procedures = index(corpus["procedures"])
    owners = Counter(row["subject"] for row in procedures.values())
    require(set(corpus) == {"subjects", "sources", "procedures"} and subjects.keys() == corpus["subjects"].keys(),
            "Corpus subjects or boundary differ from the published matrix")
    require(len(sources) == 36 and len(procedures) == 260,
            "Unexpected extraction population")
    for ident, row in corpus["subjects"].items():
        require(set(row) == {"extractorAttribution", "reports", "procedures"} and row["procedures"] == owners[ident],
                "Invalid extractor attribution registry")
    require(sum(row["reports"] for row in corpus["subjects"].values()) == len(sources), "Invalid report count")
    for row in sources.values():
        require(set(row) in ({"title", "identifier", "published", "kind"},
                             {"title", "identifier", "published", "kind", "url"}),
                "Private or unsupported source fields")
        if row["kind"] == "publisher":
            url = urlsplit(row.get("url",""))
            require(url.scheme == "https" and url.hostname in
                    {"blog.qualys.com", "unit42.paloaltonetworks.com", "www.cisa.gov", "www.kroll.com"}
                    and not (url.username or url.password or url.query or url.fragment),
                    "Unreviewed source publication URL")
        else:
            require(row["kind"] in {"orkl", "local-citation"} and "url" not in row, "Unexpected source kind")
        require(row["published"] is None or re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["published"]),
                "Invalid publication date")
    for row in procedures.values():
        require(set(row) == {"id", "subject", "technique", "sources"},
                "Private or unsupported procedure fields")
        require(row["subject"] in subjects and row["id"].startswith(row["subject"] + "-p")
                and row["sources"] and set(row["sources"]) <= sources.keys(),
                "Unsupported procedure attribution or source")
        require(row["technique"] is None or re.fullmatch(r"T\d{4}(?:\.\d{3})?", row["technique"]),
                "Invalid technique ID")
    for phase in overlap["phases"]:
        for record in phase["techniques"]:
            require(set(record["groups"]) <= subjects.keys(), "Unknown matrix subject")
    return procedures


def validate(model, corpus, overlap, terrain):
    text = json.dumps([model, corpus], ensure_ascii=False)
    require(not re.search(r"(?i)file://|(?:[a-z]:[/\\])users|(?:\d{1,3}\.){3}\d{1,3}|\.env\b|"
                          r"\bcommand_lines\b|\bransomware_recall\b|\b(?:production recall|100% coverage)\b",
                          text), "Private content or unsupported coverage claim")
    require(set(model) == {"format", "id", "corpusCutoff", "overlap", "objectives", "routes", "context",
                           "evidence", "telemetry", "nodes", "operations", "relationships"}
            and model["format"] == "campaign-routes/v1", "Unexpected campaign schema or unsupported claim field")
    require(model["id"] == "ransomware" and model["overlap"] == "ransomware_ttp_overlap",
            "Unexpected reference corpus")
    procedures = validate_corpus(corpus, overlap)
    nodes = index(model["nodes"])
    operations = index(model["operations"])
    objectives = index(model["objectives"])
    routes = index(model["routes"])
    edges = index(model["relationships"])
    context = set(model["context"])
    require(len(context) == len(model["context"]) and context <= edges.keys(), "Invalid contextual relationship set")
    for node in nodes.values():
        require(set(node) == {"id", "name", "type"} and node["type"] in KINDS, "Unexpected entity semantics")
    for op in operations.values():
        require(set(op) == {"id", "platform", "boundary"}, "Unexpected operation fields")
    for observation in model["evidence"].values():
        require(set(observation) == {"procedure", "summary"} and observation["procedure"] in procedures,
                "Observation must cite an extracted procedure")
    for edge in edges.values():
        key = edge["id"]
        fields = {"id", "from", "to", "operation", "label", "direct", "support", "limit", "kind", "state"}
        if "catalog" in edge:
            fields.add("catalog")
        if edge["state"] == "reported":
            fields.update({"subject", "evidence"})
        require(set(edge) == fields, "Unexpected relationship fields")
        require(edge["from"] in nodes and edge["to"] in nodes and edge["from"] != edge["to"]
                and edge["operation"] in operations, "Unknown operation or endpoint")
        require(edge["kind"] in {"resource_access", "resource_effect"} and edge["state"] in {"modeled", "reported"},
                "Unsupported ancestry or causal claim")
        require(set(edge["direct"] + edge["support"]) <= model["telemetry"].keys(),
                "Unknown telemetry surface")
        if edge["state"] == "reported":
            evidence = model["evidence"].get(edge["evidence"])
            require(evidence is not None, "A reported relationship needs procedure evidence")
            record = procedures[evidence["procedure"]]
            require(record["subject"] == edge["subject"] and REPORT_OPERATIONS.get(record["technique"]) == edge["operation"]
                    and key in context, "Unsupported actor attribution or incident route")
        validate_mapping(edge, terrain)
    route_edges = set()
    for route in routes.values():
        require(set(route) == {"id", "objective", "label", "starting", "steps", "handoffs"}
                and route["objective"] in objectives and bool(route["starting"]),
                "Route needs scoped starting conditions and objective")
        steps = route["steps"]
        require(bool(steps) and len(set(steps)) == len(steps) and set(steps) <= edges.keys()
                and context.isdisjoint(steps), "Context cannot be promoted to required interaction")
        route_edges.update(steps)
        require(edges[steps[-1]]["to"] in objectives[route["objective"]]["outcomes"],
                "Route does not reach the specified objective")
        handoffs = [
            {"from": first, "to": second, "resource": edges[first]["to"]}
            for first, second in zip(steps, steps[1:])
            if edges[first]["to"] == edges[second]["from"]
        ]
        require(len(handoffs) == len(steps) - 1 and route["handoffs"] == handoffs,
                "Route handoff lacks a shared resource")
    require(route_edges | context == edges.keys(), "Relationship has no explicit scope")
    for objective in objectives.values():
        require(set(objective) == {"id", "label", "outcomes", "impact"} and objective["outcomes"]
                and set(objective["outcomes"]) <= nodes.keys()
                and any(route["objective"] == objective["id"] for route in routes.values()),
                "Objective must define its modeled outcomes and alternatives")


def check_ransomware(terrain):
    data = ROOT / "_data"
    model = json.loads((data / "ransomware_campaign.json").read_text(encoding="utf-8"))
    corpus = json.loads((data / "ransomware_campaign_corpus.json").read_text(encoding="utf-8"))
    overlap = yaml.safe_load((data / "ransomware_ttp_overlap.yml").read_bytes())
    validate(model, corpus, overlap, terrain)
