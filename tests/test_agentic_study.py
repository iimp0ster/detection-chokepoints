"""Check the scoped, sanitized procedure projection against the public catalog."""
from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from terrain_pilot.model import load_catalog

CASE_KEYS = {"id", "title", "url", "source", "scope", "lineage", "groups", "nodes", "edges"}
EDGE_KEYS = {
    "id", "from", "to", "group", "label", "state", "kind", "role", "surface", "surfaceLabel",
    "limit", "procedure", "operationLabel", "fields", "correlation", "tuning", "sourceAnchor",
}
ROLES = {
    "delivery_context": ("contextual", "context"),
    "api_request": ("reported", "direct"),
    "ordered_execution": ("reported", "relationship"),
    "resource_access": ("reported", "direct"),
    "reported_process_spawn": ("reported", "direct"),
    "artifact_staging": ("reported", "direct"),
    "network_reachability": ("reported", "direct"),
    "confirmed_effect": ("reported", "outcome"),
    "downstream_effect": ("unresolved", "outcome"),
}
CASE_SOURCES = {
    "a01": "securitylabs.datadoghq.com", "a02": "securitylabs.datadoghq.com",
    "a03": "www.microsoft.com", "a04": "www.microsoft.com",
}
ALLOWED_ANCESTRY = {("a03", "shell", "php", "shell")}
ALLOWED_EFFECTS = {("a04", "deletion")}
UNSAFE = re.compile(
    r"\b(?:\d{1,3}\.(?:\d{1,3}|\[\.\])|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})"
    r"|BEGIN [A-Z ]*PRIVATE KEY|private-study:|raw-event:|[a-z]:[\\/](?:Users|Program)"
    r"|<script|file://|https?://",
    re.I,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(cases, catalog):
    require([c["id"] for c in cases] == list(CASE_SOURCES), "Unexpected case inventory")
    for case in cases:
        require(set(case) == CASE_KEYS, "Private or unexpected case fields")
        source = urlsplit(case["url"])
        require(source.scheme == "https" and source.netloc == CASE_SOURCES[case["id"]]
                and not (source.query or source.fragment), "Unapproved source")
        require(not UNSAFE.search(json.dumps({k: v for k, v in case.items() if k != "url"})),
                "Private or executable material")
        nodes = {n["id"] for n in case["nodes"]}
        require(len(nodes) == len(case["nodes"]), "Duplicate node")
        ids = set()
        for edge in case["edges"]:
            require(EDGE_KEYS <= set(edge) <= EDGE_KEYS | {"mapping"}, "Unexpected relationship fields")
            require(edge["state"] in {"reported", "contextual", "unresolved"}, "Unsupported attribution")
            require(ROLES.get(edge["kind"]) == (edge["state"], edge["role"]), "Incompatible evidence role")
            require(edge["id"] not in ids and edge["from"] in nodes and edge["to"] in nodes
                    and edge["group"] in case["groups"], "Invalid relationship reference")
            ids.add(edge["id"])
            if edge["kind"] == "reported_process_spawn":
                require((case["id"], edge["id"], edge["from"], edge["to"]) in ALLOWED_ANCESTRY,
                        "Unsupported process attribution")
            if edge["kind"] == "confirmed_effect":
                require((case["id"], edge["id"]) in ALLOWED_EFFECTS, "Unsupported outcome attribution")
            if "mapping" in edge:
                validate_mapping(edge, catalog)


def validate_mapping(edge, catalog):
    mapping = edge["mapping"]
    entry = catalog[mapping["entry"]]
    relation = entry["relationships"][mapping["relationship"]]
    require(mapping["scope"] == "same-boundary" and edge["state"] == "reported"
            and edge["kind"] == relation["kind"], "Incompatible case and catalog boundaries")
    require((mapping["operation"], mapping["placement"], mapping["claim"])
            == (relation["operation"], relation["placement"]["id"], relation["placement"]["claimId"]),
            "Wrong canonical placement")
    require(mapping["catalogCandidates"] == [], "Incompatible detector binding")
    if excluded := mapping.get("excludedArtifact"):
        artifact = entry["artifacts"][excluded["id"]]
        require(artifact["nativeId"] == excluded["nativeId"] and artifact["path"] == excluded["path"]
                and any(b["artifact"] == excluded["id"] and b["relationship"] == excluded["boundRelationship"]
                        and b["predicate"] == excluded["predicate"] for b in entry["reviewedBindings"]),
                "Excluded detector identity drifted")


class ProjectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT / "_data/agentic_procedures.json").read_text(encoding="utf-8"))
        cls.catalog = load_catalog()

    def test_scoped_projection(self):
        self.assertEqual([len(case["edges"]) for case in self.cases], [2, 4, 12, 6])
        validate(self.cases, self.catalog)

    def test_rejects_unsupported_relationship_or_data(self):
        mutations = (
            ("Unsupported attribution", lambda data: data[0]["edges"][0].update(state="inferred")),
            ("Incompatible evidence role", lambda data: data[0]["edges"][0].update(role="outcome")),
            ("Incompatible detector binding", lambda data: data[0]["edges"][0]["mapping"]["catalogCandidates"].append("aws-orient")),
            ("Private or executable material", lambda data: data[0].update(lineage="raw-event" + ":fixture")),
            ("Wrong canonical placement", lambda data: data[0]["edges"][0]["mapping"].update(claim="claim-orient")),
            ("Unsupported outcome attribution", lambda data: data[0]["edges"][1].update(kind="confirmed_effect", state="reported")),
            ("Unsupported process attribution", lambda data: data[2]["edges"][8].update(kind="reported_process_spawn", role="direct")),
        )
        for message, mutate in mutations:
            with self.subTest(message=message):
                data = deepcopy(self.cases)
                mutate(data)
                with self.assertRaisesRegex(ValueError, message):
                    validate(data, self.catalog)


if __name__ == "__main__":
    unittest.main()
