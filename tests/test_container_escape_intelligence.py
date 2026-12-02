import html
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

from scripts import aggregate

ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = Path("sigma-rules/container-escape-variations")
PUBLIC_RULES = {"research-nsenter-process", "research-protected-host-audit"}
SUBJECT = "/detection-chokepoints/chokepoints/container-escape-variations/"


class ContainerEscapeTradecraftTests(unittest.TestCase):
    def setUp(self):
        self.guide = yaml.safe_load((ROOT / "_data/container_escape_tradecraft.yml").read_text(encoding="utf-8"))
        self.rules = yaml.safe_load((ROOT / "_data/container_escape_sigma.yml").read_text(encoding="utf-8"))["rules"]
        self.build = ROOT / "_site"

    def test_source_and_checkpoint_scope(self):
        self.assertEqual(self.guide["format"], "container-escape-observed/v1")
        self.assertEqual(
            {item["id"]: item["status"] for item in self.guide["variations"]},
            {
                "sysdig-docker-delegation": "Host data returned",
                "sysdig-namespace-fallback": "Invocation reported",
                "aqua-host-mount-scheduler": "Host execution reported",
                "configured-cgroup-helper": "Control-file attempt captured",
            },
        )
        mapped = set()
        placements = set()
        for variation in self.guide["variations"]:
            self.assertIn(variation["source"], self.guide["sources"])
            self.assertTrue(variation["locator"] and variation["artifacts"] and variation["steps"])
            mapped.update(variation["rules"])
            for step in variation["steps"]:
                self.assertTrue(step["telemetry"])
                self.assertTrue(set(step["telemetry"]) <= self.guide["telemetry"].keys())
                if "chokepoint" in step:
                    placements.add(step["chokepoint"])
        self.assertEqual(mapped, PUBLIC_RULES)
        self.assertEqual({rule["id"] for rule in self.rules}, PUBLIC_RULES)
        self.assertEqual(placements, self.guide["chokepoints"].keys())

    def test_aggregation_removes_stale_rule_assets(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            data = work / "_data"
            data.mkdir()
            metadata = (ROOT / "_data/container_escape_sigma.yml").read_bytes()
            (data / "container_escape_sigma.yml").write_bytes(metadata)
            rules = work / RULE_DIR
            rules.mkdir(parents=True)
            for key in PUBLIC_RULES:
                (rules / (key + ".yml")).write_bytes((ROOT / RULE_DIR / (key + ".yml")).read_bytes())
            output = work / "assets/sigma/container-escape-variations"
            output.mkdir(parents=True)
            (output / "research-retired.yml").write_text("stale", encoding="utf-8")
            with patch.multiple(aggregate, REPO_ROOT=str(work), DATA_DIR=str(data), SIGMA_RULES_DIR=str(rules.parent)):
                aggregate.write_container_escape_sigma()
            self.assertEqual({item.stem for item in output.iterdir()}, PUBLIC_RULES)

    def test_site_keeps_variations_navigation_and_rule_downloads(self):
        if not self.build.exists():
            self.skipTest("Requires a Jekyll build")
        catalog = (self.build / "chokepoints/container-escape-variations/index.html").read_text(encoding="utf-8")
        explorer = (self.build / "lens-explorer/container-escape/index.html").read_text(encoding="utf-8")
        variants = self.guide["variations"]
        self.assertEqual(re.findall(r'data-observed-path="([^"]+)"', explorer), [item["id"] for item in variants])
        self.assertIn('data-retired-route hidden', explorer)
        self.assertIn('id="tv-relevance"', catalog)
        self.assertIn('data-retired-catalog-link', catalog)
        self.assertIn("window.hljs.highlightElement(code)", catalog)
        self.assertIn("languages/yaml.min.js", catalog)
        for item in variants:
            self.assertEqual(catalog.count(f'id="intel-{item["id"]}"'), 1)
            self.assertIn(f'?variation={item["id"]}', catalog)
            self.assertIn(f'#intel-{item["id"]}', explorer)
            for rule in item["rules"]:
                self.assertIn(f'href="#sigma-{rule}"', catalog)
                self.assertIn(f'{SUBJECT}#sigma-{rule}', explorer)
        nav = re.search(r'<nav [^>]*id="chokepoint-nav"[^>]*>(.*?)</nav>', catalog, re.S)
        self.assertIsNotNone(nav)
        self.assertEqual(re.findall(r'<a href="#([^"]+)"', nav[1]),
                         ["overview", "attack-chokepoints", "variations", "detection-strategy",
                          "prevention", "raw-logs", "emulation", "related"])
        blocks = re.findall(r'<pre class="sigma-code[^"]*"[^>]*><code class="language-yaml">(.*?)</code></pre>',
                            catalog, flags=re.DOTALL)
        self.assertEqual(len(blocks), len(self.rules))
        downloads = self.build / "assets/sigma/container-escape-variations"
        self.assertEqual({path.stem for path in downloads.iterdir()}, PUBLIC_RULES)
        for rule, block in zip(self.rules, blocks):
            filename = rule["id"] + ".yml"
            source = (ROOT / RULE_DIR / filename).read_bytes()
            self.assertEqual(html.unescape(block).encode("utf-8"), source)
            self.assertEqual((downloads / filename).read_bytes(), source)

    def test_site_replays_exactly_the_displayed_excerpts(self):
        if not self.build.exists():
            self.skipTest("Requires a Jekyll build")
        exercises = yaml.safe_load((ROOT / "_data/container_escape_exercises.yml").read_text(encoding="utf-8"))
        catalog = (self.build / "chokepoints/container-escape-variations/index.html").read_text(encoding="utf-8")
        replay = exercises["EmulationScript"]["File"]
        self.assertIn(f'href="/detection-chokepoints/{replay}" download', catalog)
        command = [sys.executable, str(self.build / replay)]
        listed = subprocess.check_output([*command, "--list"], text=True).splitlines()
        self.assertEqual(listed, [sample["Id"] for sample in exercises["RawLogs"]])
        for sample in exercises["RawLogs"]:
            with self.subTest(sample=sample["Id"]):
                start = catalog.index(f'id="log-{sample["Id"]}"')
                card = catalog[start:catalog.index("</details>", start)]
                anchors = [f'intel-{sample["Variation"]}', f'chokepoint-{sample["Chokepoint"]}']
                if sample.get("Rule"):
                    anchors.append(f'sigma-{sample["Rule"]}')
                for anchor in anchors:
                    self.assertIn(f'href="#{anchor}"', card)
                block = re.search(r'<code class="language-[a-z]+">(.*?)</code>', card, flags=re.S)
                self.assertEqual(html.unescape(block[1]), sample["Sample"])
                self.assertEqual(subprocess.check_output([*command, sample["Id"]], text=True), sample["Sample"])
        invalid = subprocess.run([*command, "unknown"], capture_output=True, check=False)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, b"")

    def test_site_omits_archived_material_and_marks_retired_urls(self):
        if not self.build.exists():
            self.skipTest("Requires a Jekyll build")
        for retired in ("assets/data/container-escape-research.v1.json",
                        "assets/data/defensive-coverage/container-escape-variations.v1.json",
                        "assets/data/telemetry-value/container-escape-variations.v1.json",
                        "assets/js/container-escape-explorer.mjs", "tests"):
            self.assertFalse((self.build / retired).exists(), retired)
        for route in ("", "archive", "explorer", "intelligence-traceability", "source-audit"):
            page = (self.build / "research/container-escape" / route / "index.html").read_text(encoding="utf-8")
            self.assertIn('<meta name="robots" content="noindex"', page)
            self.assertIn("Container escape research moved offline", page)
            self.assertIn(f'href="{SUBJECT}"', page)
            self.assertNotIn("data-container-explorer", page)
            self.assertNotIn('data-ce-sigma', page)
