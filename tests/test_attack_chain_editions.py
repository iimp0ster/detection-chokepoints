"""Validate publication-facing edition metadata against the frozen overlap and evidence links."""

import hashlib
import json
from pathlib import Path
import unittest

import yaml

from scripts.validate_attack_chain_editions import validate_editions, validate_study


ROOT = Path(__file__).resolve().parents[1]
SERIES = ROOT / "_data" / "attack_chains" / "ransomware"


def load(path):
    return json.loads(path.read_text(encoding="utf8"))


class EditionTest(unittest.TestCase):
    def test_frozen_membership_and_current_edition(self):
        manifest = load(SERIES / "manifest.json")
        historical, candidate = [load(SERIES / "editions" / (ident + ".json"))
                                 for ident in manifest["sequence"]]
        self.assertEqual(manifest["current"], candidate["id"])
        self.assertEqual(manifest["published"], candidate["id"])
        self.assertNotIn("researchAcceptance", candidate)
        self.assertEqual(candidate["previous"], historical["id"])
        raw = (ROOT / "_data" / "ransomware_ttp_overlap.yml").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), historical["datasetDigest"])
        master = {row["id"]: row["groups"] for phase in yaml.safe_load(raw)["phases"]
                  for row in phase["techniques"]}
        for key, row in historical["memberships"].items():
            self.assertEqual(row["subjects"], master[key], key)
        self.assertEqual(historical["techniqueInventory"]["rows"], sum(len(p["techniques"]) for p in yaml.safe_load(raw)["phases"]))
        self.assertEqual((historical["procedures"], historical["reportReferences"]), (260, 36))
        self.assertIsNone(historical["independentIncidents"])

    def test_candidate_references_and_denominators(self):
        candidate = load(SERIES / "editions" / "2026-12-06-candidate.json")
        records = candidate["records"]
        ids = {row["id"] for row in records}
        self.assertEqual(len(ids), len(records))
        self.assertEqual(len(records), candidate["procedures"])
        route_ids = {route["id"] for route in candidate["routes"]}
        core = [row for row in records if row["cohortEvidence"]]
        self.assertEqual({row["subject"] for row in core},
                         {row["id"] for row in candidate["population"]})
        self.assertEqual(len({row["case"] for row in core}), candidate["reconstructions"])
        self.assertIsNone(candidate["independentIncidents"])
        for row in records:
            self.assertLessEqual({rel["route"] for rel in row["relationships"] if rel["route"]}, route_ids, row["id"])
            self.assertTrue(row["sourceUrl"].startswith("https://"), row["id"])
        for row in candidate["changes"]:
            self.assertLessEqual(set(row["evidence"]), ids)

    def test_edition_contract_validates_third_edition_and_catalog_mapping(self):
        from scripts.terrain_pilot.model import load_catalog

        validate_editions(SERIES.parent, load_catalog())
        fixture = load(ROOT / "tests/fixtures/attack-chain-three-editions.json")
        validate_study(fixture, {})
        rel = fixture["editions"]["edition-c"]["records"][0]["relationships"][0]
        rel["surfaces"][0]["id"] = "unregistered"
        with self.assertRaisesRegex(ValueError, "Invalid evidence surface"):
            validate_study(fixture, {})

    def test_remote_file_route_and_inconsistent_case_calendar(self):
        candidate = load(SERIES / "editions" / "2026-12-06-candidate.json")
        routes = {route["id"]: route for route in candidate["routes"]}
        by_id = {row["id"]: row for row in candidate["records"]}
        remote = routes["remote-file-encryption"]["description"]
        self.assertIn("Modeled route", remote)
        self.assertIn("responder-attributed", remote)
        for key in ("ak-web-02", "qi-power-01"):
            self.assertIn("independent", by_id[key]["effect"] + by_id[key]["visibility"])
        self.assertIn("conflicting calendar labels", candidate["calendarQualification"])
        self.assertIn("relative order", by_id["qi-power-02"]["operation"])

    def test_report_populations_and_revisions_render(self):
        page = ROOT / "_site" / "attack-chains" / "ransomware" / "index.html"
        if not page.exists():
            self.skipTest("Requires a Jekyll build")
        html = page.read_text(encoding="utf8")
        self.assertNotIn("Synthetic third edition C", html)
        self.assertEqual(html.count("data-overlap-row"), 46)
        self.assertEqual(html.count("data-technique-row="), 7)
        for marker in ("2,122 claims", "2,139 claims", "1,979, 2,051, 2,830",
                       "445/661", "108/217", "Annual eligible counts were unpublished",
                       "ddbbbab3bb2708bd9fbdd1b5142731315f882b24",
                       "conflicting calendar labels", "2026-12-06-candidate"):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)
