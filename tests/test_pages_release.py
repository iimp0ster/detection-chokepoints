import json
import io
import subprocess
import tarfile
import yaml
from hashlib import sha256
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.verify_pages_release import ReleaseError, canonical, site_manifest, verify_approval, verify_artifact, verify_current_main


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


    def test_agentic_verifier_allows_only_the_pinned_public_pair(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text("public", encoding="utf-8")
            files = {
                "trends/agentic-offensive-frameworks/index.html": b"<main>Approved study</main>",
                "assets/css/agentic-study.css": b".study { color: inherit; }",
            }
            for name, data in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            allowed = {name: sha256(data).hexdigest() for name, data in files.items()}
            with patch("scripts.verify_pages_release.APPROVED_AGENTIC_FILES", allowed):
                manifest = site_manifest(root)["files"]
                self.assertEqual({name: manifest[name] for name in files}, allowed)
                css = root / "assets/css/agentic-study.css"
                css.unlink()
                with self.assertRaisesRegex(ReleaseError, "route is incomplete"):
                    site_manifest(root)
                css.write_bytes(files["assets/css/agentic-study.css"])
                article = root / "trends/agentic-offensive-frameworks/index.html"
                companion = article.parent / "unreviewed.html"
                companion.write_bytes(b"<main>Unapproved output</main>")
                with self.assertRaisesRegex(ReleaseError, "forbidden path"):
                    site_manifest(root)
                companion.unlink()
                article.write_bytes(article.read_bytes() + b" ")
                with self.assertRaisesRegex(ReleaseError, "differ from the approved"):
                    site_manifest(root)

    def test_agentic_digest_does_not_override_the_general_boundary(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text("public", encoding="utf-8")
            name = "trends/agentic-offensive-frameworks/index.html"
            article = root / name
            article.parent.mkdir(parents=True)
            content = b"<main>raw-event" + b":example</main>"
            article.write_bytes(content)
            with patch("scripts.verify_pages_release.APPROVED_AGENTIC_FILES", {name: sha256(content).hexdigest()}):
                with self.assertRaisesRegex(ReleaseError, "unapproved publication content"):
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
        self.assertEqual(steps[publish - 1]["name"], "Verify current main revision")
        self.assertEqual(steps[publish - 1]["run"], "python scripts/verify_pages_release.py verify-current-main")
        self.assertEqual(steps[publish - 1]["env"]["REQUESTED_REVISION"], "${{ inputs.release_revision }}")
        self.assertNotIn("continue-on-error", steps[publish - 1])
        self.assertIn("verify-artifact", steps[verify]["run"])
        self.assertIn('gh run download "$GITHUB_RUN_ID"', steps[verify]["run"])
        self.assertNotIn("continue-on-error", steps[verify])

    @patch("scripts.verify_pages_release.subprocess.run")
    def test_matching_dispatch_and_request_reject_superseded_main(self, run):
        revision = "a" * 40
        run.return_value = subprocess.CompletedProcess([], 0, stdout="b" * 40 + "\n")
        with self.assertRaisesRegex(ReleaseError, "main has advanced"):
            verify_current_main("example/site", revision, revision)
        run.assert_called_once_with(
            ["gh", "api", "--method", "GET", "repos/example/site/git/ref/heads/main", "--jq", ".object.sha"],
            check=True, capture_output=True, text=True, timeout=30,
        )

    @patch("scripts.verify_pages_release.subprocess.run")
    def test_current_main_accepts_exact_revision_and_rejects_lookup_failure(self, run):
        revision = "a" * 40
        run.return_value = subprocess.CompletedProcess([], 0, stdout=revision + "\n")
        self.assertEqual(verify_current_main("example/site", revision, revision), revision)
        for invalid in ("", "null", "bad sha"):
            run.return_value = subprocess.CompletedProcess([], 0, stdout=invalid)
            with self.assertRaisesRegex(ReleaseError, "could not resolve"):
                verify_current_main("example/site", revision, revision)
        for failure in (subprocess.CalledProcessError(1, ["gh"]), subprocess.TimeoutExpired(["gh"], 30), FileNotFoundError()):
            run.side_effect = failure
            with self.assertRaisesRegex(ReleaseError, "could not resolve"):
                verify_current_main("example/site", revision, revision)
        run.reset_mock()
        with self.assertRaisesRegex(ReleaseError, "does not match"):
            verify_current_main("example/site", "b" * 40, revision)
        run.assert_not_called()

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
                               ("C:/absolute", tarfile.REGTYPE), ("dir\\\\..\\\\outside", tarfile.REGTYPE),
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
