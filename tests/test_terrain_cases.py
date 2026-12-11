from copy import deepcopy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from terrain_pilot.cases import project_cases


class AppliedEvidenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / "scripts/terrain_pilot"
        cls.entry = json.loads((folder / "entries/edr-bypass-techniques.json").read_text(encoding="utf8"))
        cls.companion = json.loads((folder / "cases/edr-bypass-techniques.json").read_text(encoding="utf8"))

    def setUp(self):
        self.record = deepcopy(self.companion)

    def assertInvalid(self, phrase):
        with self.assertRaisesRegex(ValueError, phrase):
            project_cases(self.record, self.entry)

    def mapped_case(self):
        return next(c for c in self.record["cases"] if c["mappings"])

    def test_projects_without_promoting_report_or_case_telemetry(self):
        projected = project_cases(self.record, self.entry)
        self.assertTrue(any(case.get("investigation") for case in projected["cases"]))
        self.assertTrue(all(case["mappings"] == [] for case in projected["cases"] if case.get("investigation")))
        self.assertNotIn("appliedEvidence", self.entry)

    def test_unknown_source(self):
        self.record["cases"][0]["source"] = "missing-source"
        self.assertInvalid("Missing case source")

    def test_cross_case_admission(self):
        self.record["cases"][0]["mappings"] = deepcopy(self.mapped_case()["mappings"])
        self.assertInvalid("Separate investigation cannot claim")

    def test_grade_promotion(self):
        self.mapped_case()["mappings"][0]["grade"] = "reported"
        self.assertInvalid("evidence class")

    def test_changed_claim_requires_exact_binding(self):
        self.mapped_case()["mappings"][0]["claim"] = "claim-elsewhere"
        self.assertInvalid("Inexact case binding")

    def test_foreign_route(self):
        self.mapped_case()["mappings"][0]["route"] = "unknown-route"
        self.assertInvalid("outside named case route")

    def test_irrelevant_telemetry_cannot_attach(self):
        case = self.mapped_case()
        case["telemetry"][0]["surface"] = "management-policy-assignment"
        self.assertInvalid("outside the selected relationships")

    def test_missing_producer_doc(self):
        self.record["cases"][0]["telemetry"][0]["source"] = "missing-source"
        self.assertInvalid("Missing telemetry documentation source")

    def test_duplicate_delivery_does_not_add_a_source(self):
        sources = self.record["cases"][0]["telemetry"]
        sources.append(deepcopy(sources[0]))
        self.assertInvalid("Duplicate telemetry origin")

    def test_reject_private_source(self):
        next(iter(self.record["sources"].values()))["url"] = "https://github.com/example/detection-research/blob/main/record"
        self.assertInvalid("Invalid public source")

    def test_report_does_not_gain_a_replay_by_adding_a_cutoff(self):
        self.record["cases"][0]["cutoffs"] = [{"at": "At first response", "decision": "Observation available"}]
        self.assertInvalid("Cutoff replay requires retained or authored evidence")
