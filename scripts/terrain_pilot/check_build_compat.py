"""Compare two release-style site trees and optionally verify exact reviewed rule successors."""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = []
        self.downloads = set()
        self.feed(path.read_text("utf8"))

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            self.ids.append(values["id"])
        href = values.get("href", "")
        if href and ("download" in values or "/raw/" in href):
            self.downloads.add(href)


def verify(base, site, inventory=None, previous=None, artifact_successors=None):
    from practitioner_inventory import verify_content
    verify_content(base, site, inventory, previous, artifact_successors)
    pages = sorted(base.glob("chokepoints/*/index.html"))
    assert len(pages) == 19
    for path in pages:
        target = site / path.relative_to(base)
        old, new = Page(path), Page(target)
        missing = set(old.ids) - set(new.ids)
        assert not missing, (path.parent.name, "missing anchors", sorted(missing))
        assert not old.downloads - new.downloads, (path.parent.name,"missing downloads",old.downloads-new.downloads)
        assert len(new.ids) == len(set(new.ids)), (path.parent.name,"duplicate IDs",{i for i in new.ids if new.ids.count(i)>1})
        names = ["objective","digital-terrain","attack-chokepoints","variations","interactive-chokepoint-exercise","detection-strategy","operational-tuning","validation"]
        if path.parent.name == "container-escape-variations":
            names[2:6] = ["terrain-attack-chokepoints","terrain-variations","terrain-lens","terrain-detection-strategy"]
        indices = [new.ids.index(k) for k in names]
        assert indices == sorted(indices), (path.parent.name,"section order")
    for directory in ["assets/sigma","assets/data"]:
        for path in (base / directory).rglob("*"):
            if path.is_file():
                assert (site / path.relative_to(base)).read_bytes()==path.read_bytes(),path.name
    for rel in ["assets/js/detection-lens-explorer.mjs","assets/css/detection-lens-explorer.css"]:
        assert (site/rel).read_bytes()==(base/rel).read_bytes(),rel
    for route in ("lens-explorer", "research"):
        assert not (site / route / "index.html").exists(), route
    print("19 catalog URLs, baseline anchors and download links, unique IDs, section order, data exports, downloadable Sigma and retired landing pages verified.")
    print("Gate C dataset SHA-256",sha256((site/"assets/data/detection-lens-explorer.v1.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("inventory", nargs="?", type=Path)
    parser.add_argument("previous", nargs="?", type=Path)
    parser.add_argument("--artifact-successors", type=Path)
    args = parser.parse_args()
    successors = json.loads(args.artifact_successors.read_bytes()) if args.artifact_successors else None
    verify(args.baseline, args.candidate, args.inventory, args.previous, successors)
