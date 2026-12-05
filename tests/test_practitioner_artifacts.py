from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from aggregate import artifact_contents
from terrain_pilot.practitioner_inventory import Document, check_artifact


class ExactArtifactTests(unittest.TestCase):
    def test_same_profile_different_paths_and_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = root / "_site"
            a, b = ("sigma-rules/example/hunt.yml", "sigma-rules/example/hunt-network.yml")
            for name, body in [(a,b"title: local\n"),(b,b"title: egress\n")]:
                for prefix in [root, site/"assets/catalog-rules"]:
                    file = prefix/name
                    file.parent.mkdir(parents=True,exist_ok=True)
                    file.write_bytes(body)
            contents = artifact_contents([a,b],root)
            def block(body, download):
                return next(Document(f'<div data-rule-path="{a}"><code>{body}</code>'
                    f'<button data-copy-rule onclick="copyCode(this)">Copy</button>'
                    f'<a href="/blob/main/{a}">Source</a><a download href="/assets/catalog-rules/{download}">Download</a></div>').root.descendants())
            check_artifact(block(contents[a],a),a,root,site)
            with self.assertRaises(AssertionError):
                check_artifact(block(contents[b],a),a,root,site)
            with self.assertRaises(AssertionError):
                check_artifact(block(contents[a],b),a,root,site)
            with self.assertRaises(ValueError):
                artifact_contents(["sigma-rules/../outside.yml"],root)

