"""Check the public Trends projection and its canonical catalog references."""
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
from verify_pages_release import site_manifest

SAFE_FIELDS = {"id", "title", "url", "source", "scope", "lineage", "groups", "nodes", "edges"}
EDGE_FIELDS = {"id", "from", "to", "group", "label", "state", "kind", "limit", "surface",
               "surfaceLabel", "role", "mapping"}
ROLES = {
    "delivery_context": "context", "ordered_execution": "relationship",
    "installer_action": "direct", "artifact_staging": "direct", "scheduled_launch": "direct",
    "payload_delivery": "relationship", "module_load": "direct", "injection_target": "direct",
    "downstream_effect": "outcome", "request_observation": "direct",
}
SAFE = re.compile(r"https?://|file://|(?:\d{1,3}\.){3}\d{1,3}|BEGIN [A-Z ]*PRIVATE KEY|private-study:|raw-event:|<script", re.I)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def validate(studies, catalog):
    require(set(studies) == {"clickfix", "masq", "edge"}, "Unexpected publication scope")
    for cases in studies.values():
        ids = [case["id"] for case in cases]
        require(len(ids) == len(set(ids)), "Duplicate case")
        for case in cases:
            require(set(case) == SAFE_FIELDS, "Private or unexpected case fields")
            source = urlsplit(case["url"])
            require(source.netloc in {"www.zscaler.com", "www.esentire.com"} and source.scheme == "https"
                    and source.username is None and not source.query and not source.fragment
                    or case["url"] in {"#latest-export", "https://www.huntress.com/blog/fake-watchguard-vpn-credential-phishing"},
                    "Unapproved source")
            require(not SAFE.search(json.dumps({key: value for key, value in case.items() if key != "url"})),
                    "Private or executable material")
            nodes = {node["id"]: node for node in case["nodes"]}
            require(len(nodes) == len(case["nodes"])
                    and all(set(node) == {"id", "name", "type"} for node in nodes.values()), "Invalid node")
            found = set()
            for edge in case["edges"]:
                require(set(edge) <= EDGE_FIELDS and EDGE_FIELDS - {"mapping"} <= set(edge), "Invalid relationship fields")
                require(edge["id"] not in found and edge["from"] in nodes and edge["to"] in nodes
                        and edge["group"] in case["groups"], "Invalid relationship reference")
                found.add(edge["id"])
                require(edge["state"] in {"reported", "contextual", "unresolved"}, "Unsupported attribution")
                require((edge["kind"] == "downstream_effect") == (edge["state"] == "unresolved"),
                        "An unresolved outcome cannot be promoted")
                require(ROLES.get(edge["kind"]) == edge["role"], "Incompatible evidence role")
                if "mapping" not in edge:
                    continue
                mapping = edge["mapping"]
                require(set(mapping) <= {"entry", "operation", "relationship", "placement", "scope",
                                         "limit", "catalogCandidates"}, "Unexpected mapping fields")
                entry = catalog[mapping["entry"]]
                relation = entry["relationships"][mapping["relationship"]]
                require(mapping["operation"] == relation["operation"]
                        and mapping["placement"] == relation["placement"]["id"], "Wrong canonical placement")
                require(edge["state"] == "reported", "Unsupported attribution in catalog mapping")
                if mapping["scope"] == "related-context":
                    require(edge["kind"] == "delivery_context" and not mapping.get("catalogCandidates"),
                            "Context cannot establish rule applicability")
                else:
                    require(mapping["scope"] == "same-boundary" and edge["kind"] == relation["kind"],
                            "Incompatible case and catalog boundaries")
                for artifact in mapping.get("catalogCandidates", []):
                    require(any(binding["artifact"] == artifact and binding["relationship"] == mapping["relationship"]
                                and binding["placement"] == mapping["placement"]
                                and binding["claim"] == relation["placement"]["claimId"]
                                for binding in entry["reviewedBindings"]), "Incorrect detector binding")


class TrendIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((ROOT / "_data/trend_tradecraft.json").read_text(encoding="utf8"))
        cls.catalog = load_catalog()

    def test_projection(self):
        validate(self.data, self.catalog)

    def test_practitioner_evidence_preserves_report_and_effect_scope(self):
        contract = json.loads((ROOT / "_data/trend_practitioner.json").read_text(encoding="utf8"))
        cases = [case for group in self.data.values() for case in group]
        existing = json.loads((ROOT / "_data/agentic_procedures.json").read_text(encoding="utf8"))
        self.assertEqual(set(contract["cases"]), {case["id"] for case in cases + existing})
        self.assertEqual(set(contract["observations"]), {edge["id"] for case in cases for edge in case["edges"]})
        for entry in contract["observations"].values():
            self.assertEqual(set(entry), {"operation", "result", "fields", "correlation"})
            self.assertTrue(all(entry.values()))
            self.assertIsNone(SAFE.search(json.dumps(entry)))
        watchguard = next(case for case in self.data["masq"] if case["id"] == "watchguard-lookalike")
        visit, effect = watchguard["edges"]
        self.assertEqual((visit["state"], effect["state"], effect["role"]), ("reported", "unresolved", "outcome"))
        self.assertNotEqual(visit["to"], effect["from"])
        self.assertFalse(any("mapping" in edge for edge in watchguard["edges"]))

    def test_invalid_projection(self):
        mutations = (
            ("Incorrect detector binding", lambda case, mapped: mapped["mapping"]["catalogCandidates"].append("web-child")),
            ("Incompatible evidence role", lambda case, mapped: mapped.update(role="outcome")),
            ("Unsupported attribution", lambda case, mapped: mapped.update(state="inferred")),
            ("Private", lambda case, mapped: case.update(raw_payload="fixture")),
            ("Wrong canonical placement", lambda case, mapped: mapped["mapping"].update(operation="resolve")),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                candidate = deepcopy(self.data)
                case = candidate["clickfix"][1]
                mapped = next(edge for edge in case["edges"] if "mapping" in edge)
                mutate(case, mapped)
                with self.assertRaisesRegex(ValueError, label):
                    validate(candidate, self.catalog)

    def test_built_public_routes(self):
        site = ROOT / "_site"
        if not site.exists():
            self.skipTest("Requires Jekyll build")
        site_manifest(site)
        page = site / "trends/agentic-offensive-frameworks/index.html"
        html = page.read_text(encoding="utf8")
        self.assertEqual(html.count(" data-agentic-case"), 4)
        self.assertEqual(html.count("<div data-trend-procedure>"), 24)
        self.assertNotIn('name="robots" content="noindex"', html)
        self.assertIn('/trends/agentic-offensive-frameworks/', (site / "trends/index.html").read_text(encoding="utf8"))
        studies = {"masq-infra": "masq", "clickgrab": "clickfix", "edge-exploits": "edge"}
        questions = {"change", "measurement", "consistency", "procedures", "boundaries", "decision"}
        for slug, study in studies.items():
            with self.subTest(slug=slug):
                html = (site / "trends" / slug / "index.html").read_text(encoding="utf8")
                for anchor in ("research-brief", "downstream-tradecraft", "detection-artifacts"):
                    self.assertEqual(html.count(f'id="{anchor}"'), 1)
                self.assertRegex(html, r'data-trend-static(?:="")? open(?:="")?')
                headings = re.findall(r'data-trend-question="([^"]+)"', html)
                self.assertCountEqual(headings, questions)
                self.assertEqual(html.count(" data-trend-resource-check"), len(self.data[study]))
                edges = [edge for case in self.data[study] for edge in case["edges"]]
                for field in ("Native operation or verification boundary", "Reported result or unresolved effect",
                              "Candidate producer fields", "Correlation and outcome requirements"):
                    self.assertEqual(html.count(f"<dt>{field}</dt>"), len(edges))

                expected_links = []
                for edge in edges:
                    mapping = edge.get("mapping", {})
                    if mapping.get("scope") != "same-boundary":
                        continue
                    entry = self.catalog[mapping["entry"]]
                    for artifact in mapping.get("catalogCandidates", []):
                        path = entry["artifacts"][artifact]["path"]
                        expected_links.append((mapping["entry"], mapping["placement"], path))
                inventory = html.split('id="detection-artifacts"', 1)[1].split("</section>", 1)[0]
                links = re.findall(r'<a href="[^"]*/chokepoints/([^/]+)/#([^"]+)">([^<]+)</a>', inventory)
                self.assertEqual(links, expected_links)
