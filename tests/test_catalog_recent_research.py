"""Test multi-study annotations and preserve the accepted direct mappings."""

from copy import deepcopy
import json
from pathlib import Path
import unittest

from scripts.terrain_pilot.model import load_catalog
from scripts.validate_catalog_research import validate_annotations, validate_catalog_research


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "_data"
SLUG = "ransomware-service-manipulation"


def read_json(path):
    return json.loads(path.read_bytes())


class CatalogResearchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.terrain = load_catalog()
        cls.fixture = read_json(ROOT / "tests/fixtures/catalog-research-two-studies.json")

    def setUp(self):
        self.projection = deepcopy(self.fixture["projection"])
        self.studies = deepcopy(self.fixture["studies"])
        self.first, self.second = self.projection["pages"][SLUG]

    def validate(self):
        validate_annotations(self.projection, self.studies, self.terrain)

    def test_accepted_projections(self):
        validate_catalog_research(DATA, self.terrain)
        projection = read_json(DATA / "catalog_recent_research.json")
        direct = {(slug, item["evidence"]["id"], item["relationships"][0]["relationship"])
                  for slug, rows in projection["pages"].items()
                  for item in rows if item["assessment"] == "direct"}
        self.assertEqual(direct, {
            (SLUG, "ak-post-01", "status"),
            ("edr-bypass-techniques", "ge-hnt-02", "local-change"),
            ("scheduled-task-job-scheduled-task", "inc-hnt-01", "register"),
            ("aitm-device-prt-enrollment", "aitm-knight-02-device", "record"),
            ("aitm-device-prt-enrollment", "id-replay-02", "record"),
        })

    def test_two_studies_and_cross_edition_support(self):
        self.validate()
        self.assertEqual(self.first["evidence"]["id"], self.second["evidence"]["id"])
        self.assertNotEqual(self.first["evidence"]["study"], self.second["evidence"]["study"])

    def test_rejects_missing_main_or_supporting_evidence(self):
        for ref in (self.first["evidence"], self.first["supportingEvidence"][0]["evidence"]):
            with self.subTest(ref=ref):
                original, ref["id"] = ref["id"], "nonexistent"
                with self.assertRaisesRegex(ValueError, "Missing or ambiguous evidence"):
                    self.validate()
                ref["id"] = original

    def test_rejects_missing_edition(self):
        self.first["evidence"]["edition"] = "nonexistent"
        with self.assertRaisesRegex(ValueError, "Unknown research edition"):
            self.validate()

    def test_rejects_duplicate_identity_across_pages(self):
        self.projection["pages"]["remote-execution-tools"] = [deepcopy(self.first)]
        with self.assertRaisesRegex(ValueError, "Duplicate annotation identity"):
            self.validate()

    def test_rejects_wrong_operation_placement_or_claim(self):
        for key in ("operation", "placement", "claim", "relationship"):
            with self.subTest(key=key):
                mapping = self.first["relationships"][0]
                original, mapping[key] = mapping[key], "unrelated"
                with self.assertRaisesRegex(ValueError, "Incompatible catalog mapping"):
                    self.validate()
                mapping[key] = original

    def test_rejects_unreported_observation_or_wrong_route(self):
        record = self.studies["fixture-authority"]["editions"]["second-edition"]["records"][0]
        record["relationships"][0]["surfaces"][0]["kind"] = "potential"
        with self.assertRaisesRegex(ValueError, "lacks its reported evidence relationship"):
            self.validate()
        record["relationships"][0]["surfaces"][0]["kind"] = "reported"
        self.first["relationships"][0]["observation"]["route"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "lacks its reported evidence relationship"):
            self.validate()

    def test_context_cannot_claim_a_direct_observation(self):
        self.second["relationships"][0]["observation"] = self.first["relationships"][0]["observation"]
        with self.assertRaisesRegex(ValueError, "Investigative reference carries a direct binding"):
            self.validate()
