"""Regression checks for reviewed projections and built Explorer routes."""
from hashlib import sha256
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "validate_lens_explorer", ROOT / "scripts/validate_lens_explorer.py"
)
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


class LensExplorerTest(unittest.TestCase):
    def test_reviewed_projection(self):
        self.assertEqual(validator.audit(), (2, 2, 0))

    def test_reviewed_public_explorer_dataset(self):
        self.assertEqual(
            sha256(validator.DATA.read_bytes()).hexdigest(),
            "a223984c7e052fc8284dd298e591ff6e8b075f664ed4c8abf24ca4ae1a8b08ca",
        )

    def test_projection_rejects_private_reference(self):
        raw = validator.DATA.read_bytes().replace(b'"pendingMeasuredStudies":',
                b'"sourceLink":"https://example.invalid/private","pendingMeasuredStudies":', 1)
        self.assertNotEqual(raw, validator.DATA.read_bytes())
        with TemporaryDirectory() as directory:
            data = Path(directory) / "invalid.json"
            data.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "prohibited material"):
                validator.audit(data)

    def test_site_build_and_base_path(self):
        destination = ROOT / "_site"
        if not destination.exists():
            self.skipTest("Requires a Jekyll build")
        for route in ("lens-explorer", "research"):
            self.assertFalse((destination / route / "index.html").exists(), route)
        for path in destination.rglob("*.html"):
            html = path.read_text(encoding="utf-8")
            self.assertNotRegex(html, r'href="/detection-chokepoints/(?:lens-explorer|research)/?(?:[?#][^"]*)?"', str(path))

        catalog = sorted((destination / "chokepoints").glob("*/index.html"))
        self.assertEqual(len(catalog), 19)
        for path in catalog:
            self.assertIn("data-catalog-lens", path.read_text(encoding="utf-8"), str(path))
        framework = (destination / "framework/index.html").read_text(encoding="utf-8")
        self.assertIn('href="/detection-chokepoints/chokepoints/web-shells/#interactive-chokepoint-exercise"', framework)
        web_shells = (destination / "chokepoints/web-shells/index.html").read_text(encoding="utf-8")
        self.assertIn('id="interactive-chokepoint-exercise"', web_shells)
        for asset in ("css/style.css", "css/theme-arcade.css", "data/detection-lens-explorer.v1.json"):
            expected = (ROOT / f"assets/{asset}").read_bytes()
            built = (destination / f"assets/{asset}").read_bytes()
            self.assertEqual(sha256(built).digest(), sha256(expected).digest())

    def test_built_relationship_maps_use_pinned_d3(self):
        destination = ROOT / "_site"
        if not destination.exists():
            self.skipTest("Requires a Jekyll build")
        integrity = "sha384-CjloA8y00+1SDAUkjs099PVfnY2KmDC2BZnws9kh8D/lX1s46w6EPhpXdqMfjK6i"
        script = f'src="https://cdn.jsdelivr.net/npm/d3@7.9.0/dist/d3.min.js" integrity="{integrity}"'
        for page in ("framework/index.html", "attack-chains/infostealers/index.html"):
            with self.subTest(page=page):
                self.assertIn(script, (destination / page).read_text(encoding="utf-8"))
        campaign = (destination / "attack-chains/ransomware/index.html").read_text(encoding="utf-8")
        self.assertIn('src="/detection-chokepoints/assets/js/campaign-routes.mjs"', campaign)
        self.assertNotIn(script, campaign)
