"""Negative cases for the campaign reference's interpretation boundaries."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml
from scripts.terrain_pilot.model import load_catalog
from scripts.validate_campaign_routes import validate

ROOT = Path(__file__).resolve().parents[1]


class CampaignRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ROOT / "_data"
        cls.baseline_model = json.loads((data / "ransomware_campaign.json").read_text("utf-8"))
        cls.baseline_corpus = json.loads((data / "ransomware_campaign_corpus.json").read_text("utf-8"))
        cls.overlap = yaml.safe_load((data / "ransomware_ttp_overlap.yml").read_bytes())
        cls.terrain = load_catalog()

    def setUp(self):
        self.model = deepcopy(self.baseline_model)
        self.corpus = deepcopy(self.baseline_corpus)

    def edge(self, key):
        return next(edge for edge in self.model["relationships"] if edge["id"] == key)

    def route(self, key):
        return next(route for route in self.model["routes"] if route["id"] == key)

    def check(self):
        validate(self.model, self.corpus, self.overlap, self.terrain)

    def test_reference(self):
        self.check()

    def test_unsupported_actor_attribution(self):
        self.edge("reported-disclosure")["subject"] = "blackbasta"
        with self.assertRaisesRegex(ValueError, "Unsupported actor attribution"):
            self.check()

    def test_optional_service_state_is_not_required(self):
        self.route("local-encrypt")["steps"].insert(0, "state-stop")
        with self.assertRaisesRegex(ValueError, "Context cannot be promoted"):
            self.check()

    def test_fabricated_causal_link(self):
        self.route("local-encrypt")["handoffs"][0]["resource"] = "outside-copy"
        with self.assertRaisesRegex(ValueError, "handoff lacks a shared resource"):
            self.check()

    def test_process_ancestry_requires_its_own_contract(self):
        self.edge("remote-work")["kind"] = "reported_process_spawn"
        with self.assertRaisesRegex(ValueError, "Unsupported ancestry"):
            self.check()

    def test_catalog_relationships_are_operation_specific(self):
        self.edge("remote-work")["catalog"] = deepcopy(self.edge("memory-access")["catalog"])
        with self.assertRaisesRegex(ValueError, "Incompatible canonical boundary"):
            self.check()

    def test_artifact_for_another_relationship_is_rejected(self):
        self.edge("state-stop")["catalog"]["artifact"] = "service-install"
        with self.assertRaisesRegex(ValueError, "no reviewed binding"):
            self.check()

    def test_unsupported_performance_claim_is_rejected(self):
        self.model["performance"] = {"measuredRecall": 1}
        with self.assertRaisesRegex(ValueError, "unsupported claim field"):
            self.check()

    def test_private_fields_are_rejected(self):
        self.corpus["procedures"][0]["command_lines"] = ["synthetic placeholder"]
        with self.assertRaisesRegex(ValueError, "Private content"):
            self.check()

    def test_procedure_source_url_is_scoped(self):
        source = next(row for row in self.corpus["sources"].values() if row["kind"] == "publisher")
        source["url"] = "https://example.invalid/private-record"
        with self.assertRaisesRegex(ValueError, "Unreviewed source publication URL"):
            self.check()
