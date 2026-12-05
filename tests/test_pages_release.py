import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.verify_pages_release import ReleaseError, canonical, site_manifest, verify_approval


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


if __name__ == "__main__":
    unittest.main()
