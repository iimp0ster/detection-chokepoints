"""Inspect Pages build bytes and verify release artifacts; retain the legacy signature verifier."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from .check_publication_boundary import file_problem, load_policy, path_problem
else:
    from check_publication_boundary import file_problem, load_policy, path_problem


class ReleaseError(ValueError):
    pass


APPROVAL_FIELDS = {"repository", "revision", "site_sha256", "expires_at", "signature"}
AGENTIC_ROUTE = "trends/agentic-offensive-frameworks"
AGENTIC_PAGE = f"{AGENTIC_ROUTE}/index.html"
AGENTIC_STYLESHEET = "assets/css/agentic-study.css"
# Exact production HTML reviewed for this study. Update only with a reviewed projection.
APPROVED_AGENTIC_FILES = {
    AGENTIC_PAGE: "dadfd250ae26bd6bcce7c9894f14b894c6e3180d90f2dcc6880f2c70e01e56df",
    AGENTIC_STYLESHEET: "90a2ed10ab39cb860114bb9ff7aef960cfd27cacb15b957fc82d7c4486d5b68e",
}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def site_manifest(root):
    root = Path(root)
    if root.is_symlink() or not (root / "index.html").is_file():
        raise ReleaseError("site entry point is missing")
    files = {}
    policy = load_policy()
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        lower_name = name.lower()
        in_agentic_route = lower_name == AGENTIC_ROUTE or lower_name.startswith(AGENTIC_ROUTE + "/")
        if (path.is_symlink() or path_problem(name, "artifact")
                or lower_name.startswith("assets/data/agentic-")
                or (in_agentic_route and name not in {AGENTIC_ROUTE, AGENTIC_PAGE})
                or lower_name.startswith(AGENTIC_STYLESHEET + "/")
                or (lower_name == AGENTIC_STYLESHEET and name != AGENTIC_STYLESHEET)):
            raise ReleaseError("the built site contains a forbidden path or symlink")
        if (name == AGENTIC_ROUTE and not path.is_dir()) or (name in APPROVED_AGENTIC_FILES and not path.is_file()):
            raise ReleaseError("the approved Agentic route is incomplete")
        if path.is_file():
            data = path.read_bytes()
            if problem := file_problem(name, data, "artifact", policy):
                raise ReleaseError(f"the built site contains unapproved publication content ({problem})")
            digest = sha256(data).hexdigest()
            if name in APPROVED_AGENTIC_FILES and digest != APPROVED_AGENTIC_FILES[name]:
                raise ReleaseError("the Agentic files differ from the approved public projection")
            files[name] = digest
        elif not path.is_dir():
            raise ReleaseError("the built site contains a special file")
    required = APPROVED_AGENTIC_FILES.keys()
    present = required & files.keys()
    if ((root / AGENTIC_ROUTE).exists() or present) and present != required:
        raise ReleaseError("the approved Agentic route is incomplete")
    return {"sha256": sha256(canonical(files)).hexdigest(), "files": files}


def verify_artifact(archive_path, expected_digest):
    """Compare the actual Pages tarball contents with the build's site digest."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ReleaseError("invalid expected site digest")
    with TemporaryDirectory() as directory:
        target = Path(directory)
        seen = set()
        with tarfile.open(archive_path, "r:") as archive:
            members = archive.getmembers()
            for member in members:
                path = PurePosixPath(member.name)
                if (path.is_absolute() or ".." in path.parts
                        or "\\" in member.name or ":" in member.name
                        or not (member.isfile() or member.isdir())):
                    raise ReleaseError("unexpected Pages archive member")
                normalized = path.as_posix()
                if normalized in seen:
                    raise ReleaseError("duplicate Pages archive member")
                seen.add(normalized)
            archive.extractall(target, members=members, filter="data")
        actual = site_manifest(target)["sha256"]
        if actual != expected_digest:
            raise ReleaseError("uploaded Pages artifact does not match the build digest")
        return actual


def verify_current_main(repository, requested_revision, dispatch_revision):
    """Reject stale dispatches/reruns using the live main ref, not the event snapshot."""
    if (not re.fullmatch(r"[0-9a-f]{40}", dispatch_revision)
            or requested_revision != dispatch_revision):
        raise ReleaseError("release request does not match the dispatch revision")
    try:
        result = subprocess.run(
            ["gh", "api", "--method", "GET", f"repos/{repository}/git/ref/heads/main",
             "--jq", ".object.sha"],
            check=True, capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ReleaseError("could not resolve current main revision") from error
    current = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", current):
        raise ReleaseError("could not resolve current main revision")
    if current != dispatch_revision:
        raise ReleaseError("main has advanced; request a fresh release of the current revision")
    return current

def unique_fields(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ReleaseError("approval contains repeated fields")
    return values


def verify_approval(raw, public_key, repository, revision, site_sha256, now):
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or not re.fullmatch(r"[0-9a-f]{64}", site_sha256):
        raise ReleaseError("invalid Pages workflow revision or site digest")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", public_key):
        raise ReleaseError("trusted Pages reviewer public key is missing or invalid")
    try:
        approval = json.loads(raw, object_pairs_hook=unique_fields)
    except json.JSONDecodeError:
        raise ReleaseError("detached Pages approval is missing or invalid") from None
    if (not isinstance(approval, dict) or set(approval) != APPROVAL_FIELDS
            or any(not isinstance(value, str) for value in approval.values())):
        raise ReleaseError("detached Pages approval has an invalid format")
    if (approval["repository"], approval["revision"], approval["site_sha256"]) != (repository, revision, site_sha256):
        raise ReleaseError("detached Pages approval does not cover this repository, revision, and site")
    expires = approval["expires_at"]
    if not expires.endswith("Z"):
        raise ReleaseError("approval expiration must be in UTC")
    try:
        deadline = datetime.fromisoformat(expires[:-1] + "+00:00")
    except ValueError:
        raise ReleaseError("approval expiration is invalid") from None
    if now >= deadline:
        raise ReleaseError("detached Pages approval has expired")
    signature = approval.pop("signature")
    if not re.fullmatch(r"[0-9a-fA-F]{128}", signature):
        raise ReleaseError("detached Pages approval signature is invalid")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
            bytes.fromhex(signature), canonical(approval))
    except InvalidSignature:
        raise ReleaseError("detached Pages approval signature is invalid") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("digest", "manifest"):
        commands.add_parser(name).add_argument("site", type=Path)
    commands.add_parser("verify")
    commands.add_parser("verify-current-main")
    artifact = commands.add_parser("verify-artifact")
    artifact.add_argument("archive", type=Path)
    artifact.add_argument("expected_digest")
    args = parser.parse_args()

    try:
        if args.command == "verify":
            verify_approval(os.environ.get("PAGES_RELEASE_APPROVAL", ""),
                            os.environ.get("PAGES_RELEASE_REVIEW_PUBLIC_KEY", ""),
                            os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"],
                            os.environ["PAGES_RELEASE_DIGEST"], datetime.now(timezone.utc))
            print("Verified independent Pages approval for this commit and site digest.")
        elif args.command == "verify-current-main":
            print(verify_current_main(os.environ["GITHUB_REPOSITORY"],
                                      os.environ["REQUESTED_REVISION"], os.environ["GITHUB_SHA"]))
        elif args.command == "verify-artifact":
            print(verify_artifact(args.archive, args.expected_digest))
        else:
            manifest = site_manifest(args.site)
            print(manifest["sha256"] if args.command == "digest" else json.dumps(manifest, indent=2))
    except (ReleaseError, OSError, KeyError, tarfile.TarError) as error:
        parser.exit(1, f"Pages release verification failed: {error}\n")


if __name__ == "__main__":
    main()
