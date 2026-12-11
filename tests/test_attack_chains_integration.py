"""Check the integrated reading view, evidence fields and archived content hooks."""

from datetime import date
from html import unescape
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
STUDIES = {
    "ransomware": (21, 46),
    "aitm": (8, 12),
    "infostealers": (11, 28),
    "hypervisor-compromise": (12, 22),
    "identity-domination": (13, 23),
}


class AttackChainsIntegrationTest(unittest.TestCase):
    def test_editorial_links_are_scoped_to_current_evidence(self):
        library = json.loads((ROOT / "_data/attack_chain_editorial.json").read_bytes())
        self.assertEqual(set(library["order"]), set(STUDIES))
        for slug in library["order"]:
            source = ROOT / "_data/attack_chains" / slug
            manifest = json.loads((source / "manifest.json").read_bytes())
            current = manifest["current"]
            evidence = json.loads((source / "editions" / (current + ".json")).read_bytes())["records"]
            ids = {row["id"] for row in evidence}
            for difference in library["studies"][slug].get("differences", []):
                self.assertIn(difference["evidence"], ids)

    def test_publication_metadata_has_no_private_provenance(self):
        for slug in STUDIES:
            with self.subTest(study=slug):
                directory = ROOT / "_data/attack_chains" / slug
                manifest = json.loads((directory / "manifest.json").read_bytes())
                self.assertEqual(manifest["published"], manifest["current"])
                self.assertEqual(len(manifest["sequence"]), 2)
                self.assertNotEqual(manifest["published"], manifest["sequence"][0])
                latest = json.loads((directory / "editions" / (manifest["published"] + ".json")).read_bytes())
                self.assertEqual(latest["status"], "Contemporary edition")
                self.assertNotIn("researchAcceptance", latest)
                self.assertNotIn("refines", latest)
                if latest["publicationDate"] is not None:
                    self.assertGreaterEqual(date.fromisoformat(latest["publicationDate"]),
                                            date.fromisoformat(latest["reviewDate"]))
        data = json.loads((ROOT / "_data/catalog_recent_research.json").read_bytes())
        annotations = [item for rows in data["pages"].values() for item in rows]
        self.assertEqual(len(annotations), 15)
        self.assertTrue(all(item["reviewStatus"] == "research-accepted" for item in annotations))

    def test_compiled_studies_keep_their_archives_and_procedure_counts(self):
        site = ROOT / "_site"
        if not site.exists():
            self.skipTest("Requires Jekyll build")
        index = (site / "attack-chains/index.html").read_text(encoding="utf8")
        self.assertNotIn("Detect the chokepoint, catch any actor.", index)
        terrain = json.loads((ROOT / "_data/attack_chain_terrain.json").read_bytes())
        for slug, (records, technique_rows) in STUDIES.items():
            with self.subTest(study=slug):
                self.assertIn(f"/attack-chains/{slug}/#historical-archive", index)
                page = (site / "attack-chains" / slug / "index.html").read_text(encoding="utf8")
                self.assertEqual(page.count('id="historical-archive"'), 1)
                self.assertEqual(page.count(" data-evidence-id="), records)
                lead = f'<a href="#evidence-{terrain[slug]["findings"][0][1]}">Read the cited evidence</a>'
                self.assertIn(lead, page)
                edges = [edge for route in terrain[slug]["routes"] for edge in route["edges"]]
                outcome_checks = sum(edge["requirement"] == "verification" for edge in edges)
                self.assertEqual(page.count("<dt>Outcome evidence or gap</dt>"), outcome_checks)
                self.assertEqual(page.count("<dt>Operation evidence or gap</dt>"), len(edges) - outcome_checks)
                for route in terrain[slug]["routes"]:
                    self.assertEqual(page.count(f'id="route-{route["id"]}"'), 1)
                    self.assertIn(route["resourceCheck"], unescape(page))
                    if "compareWith" in route:
                        self.assertIn(f'href="#route-{route["compareWith"]}"', page)
                self.assertIn("superseded", page.lower())
                self.assertLess(page.index('id="overview"'), page.index('id="historical-archive"'))
                if slug == "ransomware":
                    self.assertEqual(page.count("<tr data-overlap-row"), technique_rows)
                    self.assertEqual(page.count("<li data-ttp-card"), technique_rows)
                    self.assertIn("data-investigation-context", page)
                    self.assertIn("data-investigation-inspector", page)
                    self.assertIn("Investigation profiles", page)
                    self.assertEqual(page.count(" data-legacy-case-context"), records)
                else:
                    self.assertEqual(page.count('data-actors="'), technique_rows)
                    self.assertEqual(page.count(" data-structured-procedure"), records)
                    self.assertEqual(page.count("<dt>Independent outcome</dt>"), records)
                    self.assertIn("Native telemetry", page)
                    self.assertIn("Original source", page)
                    self.assertIn('aria-label="Actor convergence matrix"', page)
