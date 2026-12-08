from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

import yaml


REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from validate_schema import validate_chokepoint_page_standard, validate_entry  # noqa: E402


SCHEDULED_TASK = REPO / "chokepoints" / "persistence" / "scheduled-task-job-scheduled-task.yml"
LAYOUT = REPO / "_layouts" / "chokepoint.html"


class ChokepointPageStandardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = yaml.safe_load(SCHEDULED_TASK.read_text(encoding="utf-8"))
        cls.layout = LAYOUT.read_text(encoding="utf-8")

    def test_scheduled_task_clears_versioned_page_standard(self) -> None:
        self.assertEqual(self.data["PageStandardVersion"], 1)
        self.assertEqual(validate_entry(SCHEDULED_TASK), [])

    def test_standard_rejects_missing_top_level_constant(self) -> None:
        mutated = copy.deepcopy(self.data)
        mutated.pop("TheConstant")
        errors: list[str] = []
        validate_chokepoint_page_standard(errors, "fixture.yml", mutated)
        self.assertTrue(any("requires TheConstant" in error for error in errors))

    def test_standard_accepts_clickfix_payload_material(self) -> None:
        mutated = copy.deepcopy(self.data)
        mutated["Variations"][0].pop("Command")
        mutated["Variations"][0]["Payloads"] = [{"Command": "source-grounded example"}]
        errors: list[str] = []
        validate_chokepoint_page_standard(errors, "fixture.yml", mutated)
        self.assertFalse(any("Variations[1] requires Command or Payloads" in error for error in errors))

    def test_standard_rejects_one_report_repeated_as_two_variations(self) -> None:
        mutated = copy.deepcopy(self.data)
        for variation in mutated["Variations"]:
            variation["SourceURL"] = "https://example.test/one-report"
        errors: list[str] = []
        validate_chokepoint_page_standard(errors, "fixture.yml", mutated)
        self.assertTrue(any("2 independent variation SourceURL" in error for error in errors))

    def test_standard_ignores_query_and_fragment_source_url_noise(self) -> None:
        mutated = copy.deepcopy(self.data)
        source = "https://example.test/report"
        for index, variation in enumerate(mutated["Variations"]):
            variation["SourceURL"] = f"{source}/?copy={index}#page-{index}"
        errors: list[str] = []
        validate_chokepoint_page_standard(errors, "fixture.yml", mutated)
        self.assertTrue(any("2 independent variation SourceURL" in error for error in errors))

    def test_scheduled_task_receipt_is_explicitly_superseded(self) -> None:
        receipt = yaml.safe_load(
            (REPO / "validation-results" / "scheduled-task-job-scheduled-task.json").read_text(encoding="utf-8")
        )
        self.assertEqual(receipt["status"], "superseded")

    def test_standard_rejects_implicit_detection_validation(self) -> None:
        mutated = copy.deepcopy(self.data)
        mutated["Detections"][0].pop("Validation")
        errors: list[str] = []
        validate_chokepoint_page_standard(errors, "fixture.yml", mutated)
        self.assertTrue(any("Research Detection requires explicit Validation metadata" in error for error in errors))

    def test_emulation_disables_every_registered_task(self) -> None:
        script = (REPO / self.data["EmulationScript"]["File"]).read_text(encoding="utf-8")
        self.assertIn("New-ScheduledTaskSettingsSet -Disable", script)
        self.assertIn("-Settings $DisabledSettings", script)
        self.assertIn("if ($Registered.State -ne 'Disabled')", script)
        self.assertIn("Microsoft\\Windows\\ApplicationData\\DsSvcCleanup-$Suffix", script)
        self.assertNotIn('"Windows\\ApplicationData\\DsSvcCleanup-$Suffix"', script)

    def test_cleanup_reuses_the_original_run_suffix(self) -> None:
        script = (REPO / self.data["EmulationScript"]["File"]).read_text(encoding="utf-8")
        self.assertIn("[string]$RunSuffix", script)
        self.assertIn("-CleanupOnly requires the eight-character RunSuffix", script)

    def test_grouped_renderer_preserves_iok_rule_links(self) -> None:
        page = (REPO / "_site/chokepoints/clickfix-techniques/index.html").read_text("utf8")
        self.assertIn('/raw/main/iok-rules/clickfix/clickfix-lure.yml"', page)

    def test_practitioner_assessment_covers_every_catalog_entry(self) -> None:
        terrain = REPO / "scripts" / "terrain_pilot" / "entries"
        expected = {path.stem for path in terrain.glob("*.json")}
        practice = yaml.safe_load((REPO / "_data" / "catalog_practice.yml").read_bytes())
        self.assertEqual(expected, set(practice))
        required = {"boundary", "join", "conclusion", "next_step", "validation"}
        for slug, record in practice.items():
            self.assertTrue(all(record.get(field) for field in required), slug)

        site = REPO / "_site" / "chokepoints"
        if not site.exists():
            return
        for slug in expected:
            anchor = "terrain-practitioner-assessment" if slug == "container-escape-variations" else "practitioner-assessment"
            with self.subTest(entry=slug):
                page = (site / slug / "index.html").read_text("utf8")
                self.assertEqual(page.count(f'id="{anchor}"'), 1)
                self.assertIn(f'href="#{anchor}"', page)
                for heading in ("Behavioral boundary", "Telemetry and joins", "Supported conclusion", "Validation scope"):
                    self.assertIn(f"<dt>{heading}</dt>", page)

    def test_c2_renders_research_classification_and_variation_scoped_mapping(self) -> None:
        site = REPO / "_site"
        if not site.exists():
            self.skipTest("build site first to check C2 presentation")
        slug = "c2-service-relationship-correlation"
        page = (site / "chokepoints" / slug / "index.html").read_text("utf8")
        hero = page.split('<header class="cp-hero"', 1)[1].split("</header>", 1)[0]
        self.assertIn("Infrastructure Research", hero)
        self.assertNotIn("T1071.001", hero)
        self.assertEqual(page.count("data-variation-technique="), 1)
        self.assertIn('data-variation-technique="countloader-composite-c2-identity"', page)
        self.assertEqual(page.count("Operational false-positive rate unmeasured."), 3)
        self.assertIn("Analyst validation has no recorded result.", page)
        self.assertNotIn("qualitative estimate", page)
        homepage = (site / "index.html").read_text("utf8")
        c2_card = homepage.split('aria-label="View C2 Service Relationship Correlation"', 1)[1].split("</article>", 1)[0]
        self.assertIn("Infrastructure Research", c2_card)
        self.assertNotIn("T1071.001", c2_card)
        search_payload = homepage.split("window.CHOKEPOINTS_DATA = ", 1)[1].splitlines()[0].removesuffix(";")
        search_index = json.loads(search_payload)
        self.assertEqual(search_index, json.loads((site / "assets/js/search-index.json").read_text("utf8")))
        c2_search = next(row for row in search_index if row["slug"] == slug)
        self.assertEqual(c2_search["description"], "Infrastructure Research")
        self.assertEqual(c2_search["mitreIds"], [])
        self.assertNotIn("A remote C2 exchange requires", homepage)
        self.assertNotIn("A remote C2 exchange requires", page)

    def test_framework_graph_links_catalog_entries_without_inferred_attack_edges(self) -> None:
        site = REPO / "_site"
        if not site.exists():
            self.skipTest("build site first to check the relationship map")
        page = (site / "framework/index.html").read_text("utf8")
        self.assertNotIn('id: "cp-c2-service-relationship-correlation"', page)
        self.assertIn('source: "cp-renamed-rmm-tools", target: "tac-" + "command-and-control"', page)
        infrastructure = page.split('id="framework-infrastructure-research"', 1)[1].split("</ul>", 1)[0]
        self.assertIn('href="/detection-chokepoints/chokepoints/c2-service-relationship-correlation/"', infrastructure)
        self.assertIn('id: "cp-container-escape-variations"', page)
        self.assertIn('source: "cp-container-escape-variations", target: "T1611"', page)
        self.assertNotIn('source: "cp-container-escape-variations", target: "tac-"', page)
        self.assertNotRegex(page, r'source: "T\d{4}(?:\.\d+)?", target: "tac-"')
        self.assertNotIn('source: "cp-c2-service-relationship-correlation", target: "T1071.001"', page)

    def test_catalog_roles_and_counts_match_the_search_inventory(self) -> None:
        site = REPO / "_site"
        if not site.exists():
            self.skipTest("build site first to check the catalog and search")
        page = (site / "index.html").read_text("utf8")
        catalog = page.split('id="chokepoints-grid"', 1)[1].split("</section>", 1)[0]
        behavioral = page.split('data-catalog-group="behavioral-research"', 1)[1].split("</section>", 1)[0]
        infrastructure = page.split('data-catalog-group="infrastructure-research"', 1)[1].split("</section>", 1)[0]
        c2 = 'href="/detection-chokepoints/chokepoints/c2-service-relationship-correlation/"'
        container = 'href="/detection-chokepoints/chokepoints/container-escape-variations/"'
        self.assertNotIn(c2, catalog)
        self.assertNotIn(c2, behavioral)
        self.assertNotIn(container, catalog)
        self.assertIn(c2, infrastructure)
        self.assertIn(container, behavioral)
        self.assertIn("17 chokepoints · 1 behavioral research profile · 1 infrastructure research entry", page)
        index = json.loads((site / "assets/js/search-index.json").read_text("utf8"))
        self.assertEqual(len(index), 19)
        self.assertEqual(len({row["slug"] for row in index}), 19)
        self.assertEqual(sum(row["catalogRole"] == "chokepoint" for row in index), 17)
        self.assertCountEqual([row["catalogRole"] for row in index if row["catalogRole"] != "chokepoint"],
                              ["behavioral-research", "infrastructure-research"])
        row = next(row for row in index if row["slug"] == "c2-service-relationship-correlation")
        self.assertEqual(row["catalogRole"], "infrastructure-research")
        self.assertEqual(row["tactics"], [])
        self.assertEqual(row["detectionPriority"], "")
        self.assertNotRegex(infrastructure, r'data-(?:tactic|priority|difficulty)="[^"]+"')
        profile = next(row for row in index if row["slug"] == "container-escape-variations")
        self.assertEqual(profile["catalogRole"], "behavioral-research")
        self.assertEqual(profile["mitreIds"], ["T1611"])
        for entry in index:
            with self.subTest(slug=entry["slug"]):
                self.assertTrue((site / entry["url"].lstrip("/") / "index.html").is_file())

    def test_shared_renderer_uses_current_presentation_contract(self) -> None:
        self.assertIn('class="language-yaml"', (REPO / "_includes/catalog-rule-source.html").read_text("utf8"))
        self.assertIn("if (window.hljs)", self.layout)
        self.assertIn(">Prevention</h2>", self.layout)
        self.assertNotIn("Prevention &amp; Deception", self.layout)
        self.assertNotIn(">Deception opportunities</h3>", self.layout)
        self.assertNotIn(">References</h2>", self.layout)

    def test_donutloader_procedure_remains_source_literal(self) -> None:
        variation = next(row for row in self.data["Variations"] if "DonutLoader" in row["Name"])
        invocation = variation["Command"]["Invocation"]
        self.assertIn("$vxvI4iCwnpqCjEX", invocation)
        self.assertIn("$BBkphUlrU4QvXFb", invocation)
        self.assertIn("Source-literal", variation["Command"]["Context"])


if __name__ == "__main__":
    unittest.main()
