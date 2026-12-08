"""Check that terrain projections point to accepted records and scoped route operations."""

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "_data"
KEY = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def load(path):
    return json.loads(path.read_bytes())


class StudyTerrainTest(unittest.TestCase):
    def test_projections_bind_existing_terrain_and_evidence(self):
        for slug, study in load(DATA / "attack_chain_terrain.json").items():
            with self.subTest(study=slug):
                self.check_study(slug, study)

    def check_study(self, slug, study):
        series = DATA / "attack_chains" / slug
        manifest = load(series / "manifest.json")
        edition = load(series / "editions" / (manifest["current"] + ".json"))
        evidence = {row["id"]: row for row in edition["records"]}
        campaign = load(DATA / "ransomware_campaign.json") if slug == "ransomware" else None
        model_routes = {route["id"]: route for route in (campaign or edition)["routes"]}
        operation_ids = {row["id"] for row in campaign["relationships"]} if campaign else set(evidence)
        self.assertLessEqual(len(study["opening"].split()), 50)
        self.assertIn(len(study["findings"]), range(3, 6))
        self.assertTrue(all(item[1] in evidence for item in study["findings"]))
        self.assertGreaterEqual(len(study["routes"]), 2)
        route_ids = {row["id"] for row in study["routes"]}
        self.assertEqual(len(route_ids), len(study["routes"]))
        for route in study["routes"]:
            self.assertRegex(route["id"], KEY)
            self.assertTrue(route["objective"] and route["starting"] and route["limitation"])
            self.assertTrue(route["resourceCheck"])
            self.assertLessEqual(len(route["resourceCheck"].split()), 32)
            if "compareWith" in route:
                self.assertIn(route["compareWith"], route_ids - {route["id"]})
            model_route = model_routes.get(route.get("modelRoute", route["id"]))
            if not model_route:
                self.assertTrue(campaign and route["id"] == "preparation")
            nodes = {row["id"] for row in route["nodes"]}
            self.assertEqual(len(nodes), len(route["nodes"]))
            self.assertTrue(all(node["ref"] in operation_ids for node in route["nodes"]))
            self.assertEqual(len({row["id"] for row in route["edges"]}), len(route["edges"]))
            for edge in route["edges"]:
                self.assertRegex(edge["id"], KEY)
                self.assertIn(edge["ref"], operation_ids)
                self.assertTrue({edge["from"], edge["to"]} <= nodes)
                self.assertIn(edge["requirement"], {"required", "optional", "verification", "context"})
                self.assertIn(edge["state"], {"modeled", "reported", "unresolved"})
                self.assertTrue(edge["evidence"] and set(edge["evidence"]) <= set(evidence))
                if campaign:
                    expected = model_route["steps"] if model_route else campaign["context"]
                    self.assertIn(edge["ref"], expected)
                else:
                    self.assertTrue(any(rel["route"] == model_route["id"] for rel in evidence[edge["ref"]]["relationships"]))
                if edge["state"] == "reported":
                    self.assertTrue(any(surface["kind"] == "reported" for ident in edge["evidence"]
                                        for rel in evidence[ident]["relationships"] for surface in rel["surfaces"]))
