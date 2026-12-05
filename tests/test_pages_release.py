import json
import io
import tarfile
import yaml
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.verify_pages_release import ReleaseError, canonical, site_manifest, verify_approval, verify_artifact


class PagesReleaseTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key().public_bytes_raw().hex()
        self.repo = "example/site"
        self.revision = "a" * 40
        self.digest = "b" * 64
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.statement = {"repository": self.repo, "revision": self.revision, "site_sha256": self.digest,
                          "expires_at": "2030-01-02T00:00:00Z"}

    def sign(self):
        return json.dumps({**self.statement, "signature": self.key.sign(canonical(self.statement)).hex()})

    def verify(self, approval, key=None, now=None):
        verify_approval(approval, key or self.public_key, self.repo, self.revision, self.digest, now or self.now)

    def test_approval_requires_exact_artifact_and_revision(self):
        self.verify(self.sign())
        for field, incorrect in (("repository", "example/other"), ("revision", "c" * 40), ("site_sha256", "c" * 64)):
            with self.subTest(field=field):
                original = self.statement[field]
                self.statement[field] = incorrect
                with self.assertRaisesRegex(ReleaseError, "does not cover"):
                    self.verify(self.sign())
                self.statement[field] = original

    def test_approval_rejects_unsigned_wrong_key_and_expired_statements(self):
        with self.assertRaisesRegex(ReleaseError, "missing or invalid"):
            self.verify("")
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        with self.assertRaisesRegex(ReleaseError, "signature is invalid"):
            self.verify(self.sign(), key=other)
        with self.assertRaisesRegex(ReleaseError, "has expired"):
            self.verify(self.sign(), now=self.now + timedelta(days=1))

    def test_approval_rejects_duplicate_fields(self):
        raw = self.sign()
        with self.assertRaisesRegex(ReleaseError, "repeated fields"):
            self.verify(raw[:-1] + ', "revision": "' + self.revision + '"}')

    def test_site_digest_changes_when_bytes_or_paths_change(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_bytes(b"page")
            first = site_manifest(root)
            self.assertEqual(first, site_manifest(root))
            (root / "about.html").write_bytes(b"page")
            second = site_manifest(root)
            self.assertNotEqual(first["sha256"], second["sha256"])
            (root / "about.html").write_bytes(b"other content")
            self.assertNotEqual(second["sha256"], site_manifest(root)["sha256"])

    def test_site_manifest_rejects_private_projection(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text("site", encoding="utf-8")
            projection = root / "assets/data/agentic-offensive-frameworks.json"
            projection.parent.mkdir(parents=True)
            projection.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ReleaseError, "forbidden path"):
                site_manifest(root)


class OwnerPagesWorkflowTests(unittest.TestCase):
    def test_only_owner_requested_main_revision_can_deploy(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/pages.yml"
        workflow = yaml.load(path.read_text(encoding="utf8"), Loader=yaml.BaseLoader)
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["release_revision"]["required"], "true")
        build, deploy = workflow["jobs"]["build"], workflow["jobs"]["deploy"]
        self.assertEqual(build["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(deploy["if"], "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && github.actor == github.repository_owner && github.triggering_actor == github.repository_owner && inputs.release_revision == github.sha")
        self.assertEqual(deploy["environment"]["name"], "github-pages")
        self.assertEqual(deploy["needs"], "build")
        self.assertNotIn("id-token", build["permissions"])
        steps = deploy["steps"]
        verify = next(i for i, s in enumerate(steps) if s["name"] == "Verify uploaded Pages artifact")
        publish = next(i for i, s in enumerate(steps) if s["name"] == "Deploy to GitHub Pages")
        self.assertLess(verify, publish)
        self.assertIn("verify-artifact", steps[verify]["run"])
        self.assertIn('gh run download "$GITHUB_RUN_ID"', steps[verify]["run"])
        self.assertNotIn("continue-on-error", steps[verify])

    def test_actual_archive_matches_site_and_rejects_tampering(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            site = root / "site"
            site.mkdir()
            (site / "index.html").write_bytes(b"public page")
            (site / "assets").mkdir()
            (site / "assets" / "data.json").write_bytes(b"{}")
            expected = site_manifest(site)["sha256"]
            artifact = root / "artifact.tar"
            with tarfile.open(artifact, "w") as archive:
                archive.add(site, arcname=".")
            self.assertEqual(verify_artifact(artifact, expected), expected)
            with self.assertRaisesRegex(ReleaseError, "does not match"):
                verify_artifact(artifact, "a" * 64)

    def test_archive_rejects_unsafe_and_duplicate_members(self):
        with TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.tar"
            for name, kind in [("../outside", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                               ("link", tarfile.SYMTYPE), ("link", tarfile.LNKTYPE),
                               ("index.html", tarfile.REGTYPE)]:
                with self.subTest(name=name, kind=kind):
                    with tarfile.open(artifact, "w") as archive:
                        first = tarfile.TarInfo("index.html")
                        first.size = 4
                        archive.addfile(first, io.BytesIO(b"page"))
                        member = tarfile.TarInfo(name)
                        member.type = kind
                        archive.addfile(member, io.BytesIO(b""))
                    with self.assertRaisesRegex(ReleaseError, "archive member"):
                        verify_artifact(artifact, "a" * 64)

    def test_archive_rejects_private_projection(self):
        with TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.tar"
            with tarfile.open(artifact, "w") as archive:
                for name in ("index.html", "review/private.json"):
                    member = tarfile.TarInfo(name)
                    member.size = 4
                    archive.addfile(member, io.BytesIO(b"page"))
            with self.assertRaisesRegex(ReleaseError, "forbidden path"):
                verify_artifact(artifact, "a" * 64)


if __name__ == "__main__":
    unittest.main()
