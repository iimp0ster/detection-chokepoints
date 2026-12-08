import json
from pathlib import Path
import unittest

import yaml

from scripts.terrain_pilot.practitioner_inventory import Document


ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "scripts" / "terrain_pilot" / "entries"
SITE = ROOT / "_site"


class CatalogPractitionerChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.practice = yaml.safe_load((ROOT / "_data" / "catalog_practice.yml").read_bytes())

    def test_every_local_check_binds_to_the_existing_claim_and_source(self):
        expected = {path.stem for path in MODELS.glob("*.json")}
        self.assertEqual(set(self.practice), expected)
        for slug, row in self.practice.items():
            with self.subTest(slug=slug):
                model = json.loads((MODELS / f"{slug}.json").read_bytes())
                check = row["local_check"]
                relationship = model["focus"]
                edge = model["relationships"][relationship]
                placement = edge["placement"]
                self.assertEqual(
                    (check["relationship"], check["placement"], check["claim"], check["source"]),
                    (relationship, placement["id"], placement["claimId"], model["operations"][edge["operation"]]["ref"]),
                )
                self.assertIn(check["source"], model["refs"])
                self.assertTrue(all(check[field] for field in ("affirmative", "comparison", "escalation")))

    def test_c2_infrastructure_research_marks_correlation_boundaries_only(self):
        slug = "c2-service-relationship-correlation"
        model = json.loads((MODELS / f"{slug}.json").read_bytes())
        self.assertEqual(self.practice[slug]["catalog_role"], "infrastructure-research")
        self.assertEqual(model["reviewedBindings"], [])
        for edge in model["relationships"].values():
            self.assertEqual(edge["placement"]["assessment"], "boundary")
            self.assertEqual(edge["placement"]["validation"]["status"], "unverified")

    @unittest.skipUnless((SITE / "chokepoints").is_dir(), "build site to verify the C2 legend")
    def test_c2_rendered_legend_and_placement_use_only_boundary_status(self):
        slug = "c2-service-relationship-correlation"
        path = SITE / "chokepoints" / slug / "index.html"
        page = Document(path.read_text("utf-8")).root
        lens, = [node for node in page.descendants("section") if "data-catalog-lens" in node.attrs]
        model = json.loads(lens.attrs["data-model"])
        label = model["markerLabels"]["boundary"]
        legend, = [node for node in lens.descendants("p") if node.attrs.get("class") == "behavior-graph-note"]
        self.assertEqual(legend.text, label)
        self.assertEqual(model["placementLegend"], label)
        options = {edge["placement"]["id"]: edge["placement"]["bundles"] for edge in model["edges"]}
        placements = [node for node in page.descendants("details") if node.attrs.get("data-placement-id") in options]
        self.assertEqual(len(placements), 3)
        for item in placements:
            summary = next(item.descendants("summary"))
            self.assertTrue(summary.text.endswith(label), summary.text)
            self.assertTrue(options[item.attrs["data-placement-id"]])
            self.assertIn("Validation", item.text)
            self.assertIn("Candidate combination", item.text)

    @unittest.skipUnless((SITE / "chokepoints").is_dir(), "build site to verify rendered assumptions")
    def test_every_page_and_reviewed_binding_renders_its_disclosure(self):
        data = json.loads((ROOT / "_data" / "catalog_assumptions.json").read_bytes())
        models = {path.stem: json.loads(path.read_bytes()) for path in MODELS.glob("*.json")}
        self.assertEqual(set(data), set(models))
        self.assertEqual(sum(len(rows) for rows in data.values()), 30)
        for slug, model in models.items():
            with self.subTest(slug=slug):
                path = SITE / "chokepoints" / slug / "index.html"
                page = Document(path.read_text("utf-8")).root
                lens, = [node for node in page.descendants("section") if "data-assumption-disclosures" in node.attrs]
                self.assertEqual(json.loads(lens.attrs["data-assumption-disclosures"]), data[slug])
                reviewed = {(row["relationship"], row["artifact"]) for row in model["reviewedBindings"]}
                self.assertEqual({(row["relationship"], row["artifact"]) for row in data[slug] if row["artifact"]}, reviewed)
                self.assertIn(model["focus"], {row["relationship"] for row in data[slug] if not row["artifact"]})
                fallback, = [node for node in lens.descendants("div") if "data-catalog-fallback" in node.attrs]
                fallback_links = {node.attrs.get("href") for node in fallback.descendants("a")}
                for row in data[slug]:
                    relationship = model["relationships"][row["relationship"]]
                    self.assertEqual((relationship["operation"], relationship["placement"]["id"],
                                      relationship["placement"]["claimId"]),
                                     (row["operation"], row["placement"], row["claim"]))
                    placement, = [node for node in page.descendants("details")
                                  if node.attrs.get("data-placement-id") == row["placement"]]
                    detail, = [node for node in placement.descendants("details")
                               if node.attrs.get("data-assumption-id") == row["id"]]
                    self.assertEqual(next(detail.descendants("summary")).text, "Assumptions & Blind Spots")
                    self.assertIn(row["limit"], detail.text)
                    self.assertIn("#" + row["id"], fallback_links)
                    if row["status"] == "contradicted":
                        self.assertIn("Stronger inference", detail.text)
                        self.assertNotIn("Assumption status", detail.text)

    @unittest.skipUnless((SITE / "chokepoints").is_dir(), "build site to verify rendered local checks")
    def test_static_and_embedded_local_checks_agree(self):
        for slug, row in self.practice.items():
            with self.subTest(slug=slug):
                path = SITE / "chokepoints" / slug / "index.html"
                page = Document(path.read_text("utf-8")).root
                anchor, = [node for node in page.descendants("section") if "data-local-evidence-check" in node.attrs]
                lens, = [node for node in page.descendants("section") if "data-practice-check" in node.attrs]
                check = row["local_check"]
                self.assertEqual(json.loads(lens.attrs["data-practice-check"]), check)
                self.assertEqual(lens.attrs["data-practice-anchor"], anchor.attrs["id"])
                self.assertIn(check["affirmative"], anchor.text)
                self.assertIn(check["comparison"], anchor.text)
                self.assertIn(check["escalation"], anchor.text)
                fallback, = [node for node in lens.descendants() if "data-catalog-fallback" in node.attrs]
                links = [node for node in fallback.descendants("a") if node.attrs.get("href") == "#" + anchor.attrs["id"]]
                self.assertEqual(len(links), 1)
                self.assertIn("Coverage unassessed", fallback.text)


if __name__ == "__main__":
    unittest.main()
