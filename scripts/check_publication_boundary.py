"""Check staged source and Pages assets without reporting matched paths or values."""
import argparse
from collections import Counter
from hashlib import sha256
from html import unescape
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

POLICY_PATH = Path(__file__).with_name("publication-exceptions.json")
BLOCKED_COMPONENTS = {
    ".agents", ".claude", ".codex", ".cursor", ".planning", ".vscode", "_agentic_preview",
    "drafts", "lab-config", "local-config", "mockups", "preview", "previews", "private",
    "private-research", "restricted-rules", "experimental-rules", "review", "scratch", "screenshots",
}
BLOCKED_NAMES = {
    "agents.md", "claude.md", "gemini.md", "pr_description.md", "project-knowledge.md",
    "learned.md", "challenges.md", "secrets.toml", "id_rsa", "id_ed25519",
    "preview.html", "framework-mockup.html", "ludus.yml", "ludus.yaml", "inventory.ini", "terraform.tfstate",
}
ARTIFACT_ROOTS = {
    ".github", ".githooks", ".streamlit", "_data", "app", "scripts", "tests", "validation-results",
}
PUBLIC_RESEARCH = PurePosixPath("research/container-escape")
PUBLIC_MEDIA = "assets/img/"
ARCHIVE = re.compile(r"\.(?:zip|tar|tgz|gz|7z|rar|xz|bz2)$", re.I)
LOCAL_DATA = re.compile(r"\.(?:pem|pfx|p12|key|log|sqlite3?|pcapng?|evtx)$", re.I)
WORKING_IMAGE = re.compile(r"(?:preview|screenshot|workbench)[-_].*\.(?:png|jpe?g|webp|gif)$", re.I)
IMAGE = re.compile(r"\.(?:png|jpe?g|webp|gif)$", re.I)
CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{35,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\bsk-(?:[A-Za-z0-9]{32,}|(?:proj|svcacct)-[A-Za-z0-9_-]{32,})\b"
    r"|https?://[^\s/@:]+:[^\s/@]+@",
)
CREDENTIAL_ASSIGNMENT = re.compile(
    r"""(?im)^[ \t]*(?:export[ \t]+)?["']?(?:[a-z0-9_-]+[_-])?"""
    r"""(?:api[_-]?key|client[_-]?secret|password|token)["']?[ \t]*[:=][ \t]*"""
    r"""["']?([a-z0-9._+/=-]{12,})["']?[ \t]*(?:[,#][^\n]*)?$"""
)
PLACEHOLDER = re.compile(r"(?i)^(?:your|example|replace|dummy|placeholder|redacted|test)[_-]")
MACHINE_PATH = re.compile(
    r"(?i)(?:\b[a-z]:[\\/]+users[\\/]+|(?<![\w.])/(?:home|users)/)([a-z0-9._-]+)"
)
PATH_SUFFIX = re.compile(r"(?:[\\/]+[a-zA-Z0-9._%{}~+=:-]+)*")
PUBLIC_SYSTEM_USERS = {"public", "default", "defaultuser0", "defaultuser1"}
REPOSITORY_REF = re.compile(r"(?i)github\.com[/:]([a-z0-9._-]+/[a-z0-9._-]+)")
# Hashes identify private repository names without embedding them in the public policy.
PRIVATE_REPO_DIGESTS = {
    "675de752cba1bfc3c31b6d096b66c9e711573097f17ae78d1e2f98cf3911bb37",
    "9d4aaeeaf3f53c8649a7997a0cc71ce865c3d5cda85b155ca193fabf6bba8ed3",
    "9b886da833d5710867ce6dbdaab1d94bef28503ea24c4071a52b1757056ed56b",
    "eb49d206291f9a1f4e14d88f2feab887a6533e654c239a7b9ef16414b1c50e7c",
}
PRIVATE_RECORD_MARKER = re.compile(r"\b(?:raw-event|private-study):[a-z0-9]", re.I)
GENERATED_META = re.compile(rb'(<meta property="article:(?:published|modified)_time" content=")[^"]+')
GENERATED_DATE = re.compile(rb'("date(?:Published|Modified)":")[^"]+')


def policy_digest(name, data):
    data = data.replace(b"\r\n", b"\n")
    if name.startswith("chokepoints/") and name.endswith("/index.html"):
        data = GENERATED_META.sub(rb"\g<1>BUILD", data)
        data = GENERATED_DATE.sub(rb"\g<1>BUILD", data)
    return sha256(data).hexdigest()


def exception(policy, surface, name, kind, data):
    entry = policy[surface].get(name, {})
    return entry.get("kind") == kind and entry.get("sha256") == policy_digest(name, data)


def path_problem(name, surface):
    path = PurePosixPath(name.lower())
    parts = path.parts
    if (not parts or path.is_absolute() or "\\" in name or ".." in parts
            or set(parts) & BLOCKED_COMPONENTS or path.name in BLOCKED_NAMES):
        return "working path"
    if path.name.startswith(".env") and not (surface == "source" and name == ".env.example"):
        return "local environment"
    if parts[0] == "research" and path != PUBLIC_RESEARCH.parent and not path.is_relative_to(PUBLIC_RESEARCH):
        return "research path"
    if surface == "artifact" and (parts[0] in ARTIFACT_ROOTS or name.startswith("evidence/land-and-run/lab/")):
        return "source-only path"
    if WORKING_IMAGE.search(path.name) or (IMAGE.search(path.name) and not name.startswith(PUBLIC_MEDIA)):
        return "working image"
    if LOCAL_DATA.search(path.name):
        return "local data"
    return None


def machine_path_examples(value):
    examples = Counter()
    for match in MACHINE_PATH.finditer(value):
        if match[1].lower() in PUBLIC_SYSTEM_USERS:
            continue
        suffix = PATH_SUFFIX.match(value, match.end())
        example = re.sub(r"[\\/]+", "/", value[match.start():suffix.end()]).casefold()
        examples[sha256(example.encode()).hexdigest()] += 1
    return examples


def approved_path_examples(policy, surface, name, data, examples):
    if surface == "source":
        return exception(policy, surface, name, "published path examples", data)
    entry = policy["artifact"].get(name, {})
    return entry.get("kind") == "published path examples" and entry.get("examples") == examples


def file_problem(name, data, surface, policy):
    if problem := path_problem(name, surface):
        return problem
    if ARCHIVE.search(name):
        return None if exception(policy, surface, name, "public evidence archive", data) else "archive"
    value = unescape(data.decode("utf-8", errors="ignore"))
    if CREDENTIAL.search(value) or any(not PLACEHOLDER.match(m[1]) for m in CREDENTIAL_ASSIGNMENT.finditer(value)):
        return "credential pattern"
    for match in REPOSITORY_REF.finditer(value):
        slug = match[1].lower().removesuffix(".git").rstrip(".")
        if sha256(slug.encode()).hexdigest() in PRIVATE_REPO_DIGESTS:
            return "private repository reference"
    if PRIVATE_RECORD_MARKER.search(value):
        return "private record marker"
    examples = machine_path_examples(value)
    if examples and not approved_path_examples(policy, surface, name, data, examples):
        return "machine path"
    return None


def staged_blobs(root=None):
    index = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=root)
    entries = []
    for entry in index.rstrip(b"\0").split(b"\0") if index else ():
        metadata, name = entry.split(b"\t", 1)
        mode, digest, stage = metadata.split()
        entries.append((name.decode("utf-8"), mode, digest, stage))
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=root) as git:
        for name, mode, digest, stage in entries:
            if mode not in {b"100644", b"100755"} or stage != b"0":
                yield name, None
                continue
            git.stdin.write(digest + b"\n")
            git.stdin.flush()
            actual, kind, size = git.stdout.readline().split()
            if actual != digest or kind != b"blob":
                raise ValueError("staged object is unavailable")
            data = git.stdout.read(int(size))
            if len(data) != int(size) or git.stdout.read(1) != b"\n":
                raise ValueError("staged object is incomplete")
            yield name, data
        git.stdin.close()
        if git.wait():
            raise ValueError("staged object scan failed")


def review_source(policy):
    for name, data in staged_blobs():
        problem = "unsupported Git entry" if data is None else file_problem(name, data, "source", policy)
        if problem:
            yield name, problem


def load_policy():
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        policy = json.loads(subprocess.check_output(["git", "show", ":scripts/publication-exceptions.json"]))
        counts = Counter(problem for _, problem in review_source(policy))
    except (OSError, ValueError, subprocess.CalledProcessError):
        parser.exit(1, "Publication source check could not read the index or policy.\n")
    if counts:
        summary = ", ".join(f"{kind} ({count})" for kind, count in sorted(counts.items()))
        parser.exit(1, f"Publication source check failed: {summary}. Review the staged files locally.\n")
    print("Publication source check passed.")


if __name__ == "__main__":
    main()
