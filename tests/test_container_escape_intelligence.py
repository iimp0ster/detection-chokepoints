import html
import json
import re
from datetime import date
from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load(path, parser):
    return parser((ROOT / path).read_text(encoding="utf-8"))


class ContainerEscapeIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.data = load("_data/container_escape_intelligence.yml", yaml.safe_load)
        self.rules = load("_data/container_escape_sigma.yml", yaml.safe_load)["rules"]

    def test_crosswalk_resolves_existing_ids(self):
        graph = load("assets/data/container-escape-research.v1.json", json.loads)
        coverage = load("assets/data/defensive-coverage/container-escape-variations.v1.json", json.loads)
        value = load("assets/data/telemetry-value/container-escape-variations.v1.json", json.loads)
        routes = {(obj["id"], route["id"]): route for obj in graph["objectives"] for route in obj["routes"]}
        capabilities = {item["id"] for item in value["capabilities"]}
        coverage_ids = ({item["id"] for item in coverage["variations"]}
                        & {item["id"] for item in value["variations"]})
        ids = {item["id"] for item in self.data["variations"]}
        self.assertEqual(self.data["format"], "container-escape-intelligence/v1")
        self.assertEqual(len(ids), len(self.data["variations"]))
        self.assertFalse(ids & {"diagnostic", "synthetic-direct"})

        for item in self.data["variations"]:
            with self.subTest(variation=item["id"]):
                self.assertTrue(item["evidence"])
                self.assertTrue(item["telemetry"])
                self.assertTrue(set(item["telemetry"]) <= capabilities)
                if "coverage" in item:
                    self.assertIn(item["coverage"], coverage_ids)
                for path in item["paths"]:
                    route = routes[path["objective"], path["route"]]
                    self.assertIn(path["stage"], range(1, len(route["requiredBehavioralStages"]) + 1))
                    self.assertIn(path["placement"], route["possibleDetectionPlacements"])
                for evidence in item["evidence"]:
                    ref = self.data["references"][evidence["ref"]]
                    date.fromisoformat(ref["published"])
                    self.assertTrue(evidence["locator"])
                    self.assertTrue(evidence["behavior"])
                for validation in item.get("validation", []):
                    self.assertEqual(set(validation), {"ref", "scope"})
                    self.assertIn(validation["ref"], self.data["validations"])
                for edge in item["edges"]:
                    self.assertEqual(set(edge) - {"id"}, {"relationship", "scope"})
                    if edge.get("id") == "EXPLOIT_CONTAINERD_SOCK":
                        self.assertEqual(edge["relationship"], "Unimplemented upstream capability")

    def test_rule_provenance_and_validation_stay_separate(self):
        matrix = self.data["rule_evidence"]
        ids = {item["id"] for item in self.data["variations"]}
        self.assertEqual(set(matrix), {rule["id"] for rule in self.rules})
        for rule_id, row in matrix.items():
            with self.subTest(rule=rule_id):
                self.assertTrue(row["variations"])
                self.assertTrue(set(row["variations"]) <= ids)
                self.assertIn("selector-fixtures", row["validation"])
                self.assertTrue(set(row["validation"]) <= self.data["validations"].keys())
                self.assertEqual("start-pilot" in row["validation"], rule_id == "research-containerd-task-start")
        task_start = matrix["research-containerd-task-start"]
        self.assertEqual(task_start["relationship"], "Related behavioral observation")

    def test_built_catalog_links_both_directions(self):
        built = ROOT / "_site/chokepoints/container-escape-variations/index.html"
        if not built.exists():
            self.skipTest("Requires a Jekyll build")
        page = built.read_text(encoding="utf-8")
        self.assertIn('id="intelligence-crosswalk" class="variations-list"', page)
        self.assertEqual(
            page.count('class="variant-section-label variant-section-label-command">Procedure</div>'),
            len(self.data["variations"]),
        )
        mapped = {variation_id for row in self.data["rule_evidence"].values()
                  for variation_id in row["variations"]}
        self.assertEqual(
            page.count("Open rule gap for this mechanism. No mapped Sigma selector."),
            len(self.data["variations"]) - len(mapped),
        )
        pinned_edges = self.data["kubehound"]["pinned"].replace("/tree/", "/blob/")
        for item in self.data["variations"]:
            self.assertEqual(page.count(f'id="intel-{item["id"]}"'), 1)
            self.assertIn(f'class="variant-item" id="intel-{item["id"]}"', page)
            for edge in item["edges"]:
                if "id" in edge:
                    self.assertIn(f'href="{pinned_edges}/{edge["id"]}.md"', page)
        for rule_id, row in self.data["rule_evidence"].items():
            self.assertIn(f'href="#sigma-{rule_id}"', page)
            for variation_id in row["variations"]:
                self.assertIn(f'href="#intel-{variation_id}"', page)

    def test_built_sigma_yaml_highlighting(self):
        built = ROOT / "_site/chokepoints/container-escape-variations/index.html"
        if not built.exists():
            self.skipTest("Requires a Jekyll build")
        page = built.read_text(encoding="utf-8")
        for asset in ("styles/atom-one-dark.min.css", "highlight.min.js", "languages/yaml.min.js"):
            self.assertEqual(page.count("cdnjs.cloudflare.com/ajax/libs/highlight.js/11.11.1/" + asset), 1)
        self.assertIn("#container-escape-sigma pre.sigma-code code.language-yaml", page)
        self.assertIn("window.hljs.highlightElement(code)", page)
        blocks = re.findall(
            r'<pre class="sigma-code[^"]*"[^>]*aria-label="Sigma YAML for [^"]*"><code class="language-yaml">(.*?)</code></pre>',
            page, flags=re.DOTALL,
        )
        self.assertEqual(len(blocks), len(self.rules))
        for rule, block in zip(self.rules, blocks):
            raw = (ROOT / "sigma-rules/container-escape-variations" / (rule["id"] + ".yml")).read_bytes()
            self.assertEqual(html.unescape(block).encode("utf-8"), raw)

    def test_procedure_artifacts_preserve_crosswalk_scope(self):
        data = load("_data/container_escape_procedures.json", json.loads)
        ids = {item["id"] for item in self.data["variations"]}
        self.assertEqual(set(data["procedures"]), ids)
        self.assertEqual(data["format"], "container-escape-procedure-artifacts/v1")
        for variation_id, item in data["procedures"].items():
            with self.subTest(variation=variation_id):
                self.assertTrue(item["basis"] and item["artifacts"] and item["note"])
                self.assertIsInstance(item["commands"], list)
                for ref in item.get("sources", []):
                    self.assertIn(ref["ref"], data["references"])
                    self.assertTrue(ref["locator"])
        for candidate in data["candidates"]:
            self.assertNotIn(candidate["id"], ids)
            self.assertIn(candidate["ref"], data["references"])
            self.assertTrue(candidate["locator"] and candidate["artifacts"] and candidate["mapping"])

    def test_built_procedure_artifact_cards(self):
        built = ROOT / "_site/chokepoints/container-escape-variations/index.html"
        if not built.exists():
            self.skipTest("Requires a Jekyll build")
        page = built.read_text(encoding="utf-8")
        for variation in self.data["variations"]:
            self.assertEqual(page.count(f'data-procedure-artifacts="{variation["id"]}"'), 1)
        self.assertIn('id="additional-procedure-candidates"', page)

    def test_catalog_separates_validation_from_tradecraft(self):
        built = ROOT / "_site/chokepoints/container-escape-variations/index.html"
        appendix = ROOT / "_site/research/container-escape/intelligence-traceability/index.html"
        if not built.exists() or not appendix.exists():
            self.skipTest("Requires a Jekyll build")
        page = built.read_text(encoding="utf-8")
        research = appendix.read_text(encoding="utf-8")
        for variation in self.data["variations"]:
            anchor = "research-" + variation["id"]
            self.assertIn("intelligence-traceability/#" + anchor, page)
            self.assertIn(f'id="{anchor}"', research)
        for rule in self.rules:
            anchor = "validation-" + rule["id"]
            self.assertIn("intelligence-traceability/#" + anchor, page)
            self.assertIn(f'id="{anchor}"', research)
            self.assertIn(html.escape(rule["validation"], quote=False), research)
        self.assertNotIn(">Validation</strong>", page)
        self.assertNotIn("Smallest tested sets for all five dispositions", page)
