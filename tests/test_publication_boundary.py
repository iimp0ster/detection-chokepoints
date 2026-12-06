from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts.check_publication_boundary import file_problem, machine_path_examples, staged_blobs
from scripts.verify_pages_release import ReleaseError, site_manifest


class PublicationBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"source": {}, "artifact": {}}

    def test_sensitive_paths_and_unapproved_material(self):
        for name in (
            ".agents/skills/example/SKILL.md", "docs/AGENTS.md", "notes/.env.work",
            "review/document.md", "research/private/report.md", "_agentic_preview/site/index.html",
            "assets/data/lab-config/receiver.yml", "restricted-rules/candidate.yml", "assets/img/workbench-mobile.png",
            "assets/working-archive.zip",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(file_problem(name, b"example", "source", self.policy))
        self.assertIsNone(file_problem(".env.example", b"API_KEY=replace_me", "source", self.policy))
        self.assertIsNotNone(file_problem(".env.example", b"API_KEY=replace_me", "artifact", self.policy))

    def test_sensitive_content_under_public_filenames(self):
        repository = b"example/private-research"
        with patch("scripts.check_publication_boundary.PRIVATE_REPO_DIGESTS", {sha256(repository).hexdigest()}):
            samples = (
                b"gh" + b"p_" + b"x" * 36,
                b"CI_TOKEN=" + b"Ab3deFg-98760",
                b"/home/" + b"local-user/input.json",
                b"https://github.com/" + repository + b"/tree/main",
                b"raw-event" + b":example",
            )
            for data in samples:
                for surface in ("artifact", "source"):
                    with self.subTest(surface=surface):
                        self.assertIsNotNone(file_problem("assets/data/study.json", data, surface, self.policy))

    def test_exception_is_scoped_to_reviewed_bytes_and_problem(self):
        name = "chokepoints/demo/index.html"
        public_example = b"/home/" + b"example-user/file"
        self.policy["artifact"][name] = {
            "kind": "published path examples", "examples": machine_path_examples(public_example.decode()),
        }
        self.assertIsNone(file_problem(name, public_example, "artifact", self.policy))
        self.assertIsNone(file_problem(name, b"<p>" + public_example + b"</p>", "artifact", self.policy))
        self.assertIsNotNone(file_problem(name, public_example + b"\n" + public_example, "artifact", self.policy))
        self.assertIsNotNone(file_problem(name, public_example, "source", self.policy))
        self.assertIsNotNone(file_problem(name, public_example + b"-elsewhere", "artifact", self.policy))
        credential = b"gh" + b"p_" + b"x" * 36
        self.assertEqual(file_problem(name, public_example + b"\n" + credential, "artifact", self.policy), "credential pattern")

    def test_release_digest_cannot_bypass_content_check(self):
        with TemporaryDirectory() as directory:
            site = Path(directory)
            (site / "index.html").write_text("public", encoding="utf-8")
            site_manifest(site)
            (site / "visible.html").write_bytes(b"gh" + b"p_" + b"x" * 36)
            with self.assertRaisesRegex(ReleaseError, "unapproved publication content"):
                site_manifest(site)

    def test_checks_index_bytes_instead_of_worktree_bytes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "note.txt"
            path.write_bytes(b"staged")
            subprocess.run(["git", "init", "--quiet", directory], check=True)
            subprocess.run(["git", "-C", directory, "add", "note.txt"], check=True)
            path.write_bytes(b"working")
            self.assertEqual(list(staged_blobs(root)), [("note.txt", b"staged")])
