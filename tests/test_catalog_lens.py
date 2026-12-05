from copy import deepcopy
from pathlib import Path
import sys
import unittest

from jsonschema.exceptions import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from aggregate import load_chokepoints
from catalog_lenses import ROOT, build_catalog, project_profile, read_yaml


class CatalogLensTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = load_chokepoints()
        cls.config = read_yaml(ROOT / "_data/catalog_lenses.yml")
        cls.ssh = next(entry for entry in cls.entries if entry["_slug"] == "ssh-land-and-run")

    def profile(self):
        return deepcopy(self.config["profiles"]["ssh-land-and-run"])

    def test_catalog_inventory_and_built_inline_placement(self):
        result = build_catalog(self.entries, self.config)
        for slug in [*result, "container-escape-variations"]:
            html = (ROOT / "_site/chokepoints" / slug / "index.html").read_text(encoding="utf-8")
            self.assertEqual(html.count('id="interactive-chokepoint-exercise"'), 1, slug)
            self.assertIn('href="#interactive-chokepoint-exercise"', html, slug)
            for edge in result.get(slug, {}).get("edges", []):
                self.assertIn('id="' + edge["stageHref"][1:] + '"', html, edge["stage"])
            self.assertLess(html.index('id="interactive-chokepoint-exercise"'), html.index('id="detection-strategy"'), slug)

    def test_requires_exact_inventory(self):
        config = deepcopy(self.config)
        del config["profiles"]["ssh-land-and-run"]
        with self.assertRaisesRegex(ValueError, "does not match the catalog"):
            build_catalog(self.entries, config)

    def test_rejects_known_rule_on_wrong_interaction(self):
        profile = self.profile()
        write = next(edge for edge in profile["edges"] if edge["id"] == "file-written")
        run = next(edge for edge in profile["edges"] if edge["id"] == "direct-run")
        write["rule"] = run["rule"]
        with self.assertRaisesRegex(ValueError, "rule does not support"):
            project_profile(profile, self.ssh)

    def test_rejects_upstream_direct_promotion(self):
        profile = self.profile()
        run = next(edge for edge in profile["edges"] if edge["id"] == "direct-run")
        run["evidence"]["direct"]["file-audit"] = run["evidence"]["relationship"]["file-audit"]
        with self.assertRaisesRegex(ValueError, "incompatible evidence placement"):
            project_profile(profile, self.ssh)

    def test_rejects_disconnected_and_unknown_evidence(self):
        for ref in ["absent", "scheduled-run"]:
            profile = self.profile()
            run = next(edge for edge in profile["edges"] if edge["id"] == "direct-run")
            run["evidence"]["relationship"]["file-audit"]["via"] = ref
            with self.assertRaisesRegex(ValueError, "disconnected|incompatible"):
                project_profile(profile, self.ssh)

    def test_rejects_stage_only_mapping_without_original_evidence(self):
        profile = self.profile()
        run = next(edge for edge in profile["edges"] if edge["id"] == "direct-run")
        prior = next(edge for edge in profile["edges"] if edge["id"] == "file-written")
        original = prior["evidence"].pop("direct")["file-audit"]
        prior["evidence"]["context"] = {"file-audit": original}
        with self.assertRaisesRegex(ValueError, "matching original direct evidence"):
            project_profile(profile, self.ssh)
        self.assertIn("file-audit", run["evidence"]["relationship"])

    def test_empty_relationship_evidence_is_rejected(self):
        config = deepcopy(self.config)
        config["profiles"]["ssh-land-and-run"]["edges"][0]["evidence"] = {}
        with self.assertRaises(ValidationError):
            build_catalog(self.entries, config)

    def test_learning_judgment_preserves_explanatory_feedback(self):
        result = build_catalog(self.entries, self.config)
        self.assertEqual(len(result["trusted-binary-dll-sideloading"]["learning"]["answers"]), 2)
        config = deepcopy(self.config)
        del config["profiles"]["trusted-binary-dll-sideloading"]["learning"]["answers"][0]["feedback"]
        with self.assertRaises(ValidationError):
            build_catalog(self.entries, config)

    def test_public_profile_disallows_incident_observations(self):
        config = deepcopy(self.config)
        config["profiles"]["ssh-land-and-run"]["observedRecords"] = []
        with self.assertRaises(ValidationError):
            build_catalog(self.entries, config)


if __name__ == "__main__":
    unittest.main()
