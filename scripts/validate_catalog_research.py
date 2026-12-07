"""Validate study evidence references and exact canonical annotation coordinates."""

from datetime import date
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

if __package__:
    from .validate_attack_chain_editions import require, unique
else:
    from validate_attack_chain_editions import require, unique


ID = re.compile(r"[a-z0-9]+(?:-+[a-z0-9]+)*")
ASSESSMENTS = {"direct", "contextual", "unresolved"}
STATUSES = {"proposed", "research-accepted", "superseded"}


def resolve_evidence(ref, studies):
    series = studies.get(ref["study"], {})
    manifest = series.get("manifest", {})
    permalink = manifest.get("permalink", "")
    require(manifest.get("study") == ref["study"]
            and re.fullmatch(r"/attack-chains/[a-z0-9-]+/", permalink),
            f"Invalid or missing study permalink for {ref['study']}")
    edition = series["editions"].get(ref["edition"], {})
    require(ref["edition"] in manifest["sequence"] and edition.get("id") == ref["edition"],
            f"Unknown research edition {ref}")
    matches = [row for row in edition.get("records", []) if row["id"] == ref["id"]]
    require(len(matches) == 1, f"Missing or ambiguous evidence {ref}")
    record = matches[0]
    url = urlsplit(record.get("sourceUrl", ""))
    require(ID.fullmatch(record["anchor"]) and url.scheme == "https" and url.hostname
            and record["source"], f"Evidence has no stable source link {ref}")
    return record


def validate_annotations(projection, studies, terrain):
    require(projection["schemaVersion"] == 2, "Invalid catalog research contract version")
    unique((item["id"] for rows in projection["pages"].values() for item in rows), "annotation identity")
    for slug, rows in projection["pages"].items():
        require(slug in terrain, f"Unknown annotated catalog page {slug}")
        canonical = terrain[slug]["relationships"]
        anchors = []
        for item in rows:
            label = item["id"]
            require(ID.fullmatch(label), f"Invalid annotation identity {label}")
            anchors.append(f"research-{label}")
            if "legacyAnchor" in item:
                require(ID.fullmatch(item["legacyAnchor"]), f"Invalid legacy anchor for {label}")
                anchors.append(item["legacyAnchor"])
            require(item["assessment"] in ASSESSMENTS and item["reviewStatus"] in STATUSES,
                    f"Invalid annotation disposition for {label}")
            require(date.fromisoformat(item["reviewDate"]).isoformat() == item["reviewDate"],
                    f"Invalid review date for {label}")
            for key in ("title", "procedure", "locator", "operation", "telemetry", "outcome",
                        "limits", "detector", "significance"):
                require(isinstance(item[key], str) and item[key].strip(), f"Missing {key} for {label}")
            record = resolve_evidence(item["evidence"], studies)
            for citation in item.get("supportingEvidence", []):
                require(citation["locator"].strip(), f"Missing supporting locator for {label}")
                resolve_evidence(citation["evidence"], studies)
            mappings = item["relationships"]
            unique((mapping["relationship"] for mapping in mappings), f"relationship for {label}")
            if item["assessment"] == "direct":
                require(len(mappings) == 1, f"Direct annotation needs one exact mapping for {label}")
            for mapping in mappings:
                relation = canonical.get(mapping["relationship"], {})
                placement = relation.get("placement", {})
                require(placement and mapping["placement"] == placement["id"]
                        and mapping["claim"] == placement["claimId"]
                        and mapping["operation"] == relation["operation"],
                        f"Incompatible catalog mapping for {label}")
                if item["assessment"] != "direct":
                    require("observation" not in mapping, f"Investigative reference carries a direct binding for {label}")
                    continue
                observation = mapping.get("observation", {})
                require("route" in observation and "surface" in observation and any(
                    rel["route"] == observation["route"]
                    and any(surface["id"] == observation["surface"] and surface["kind"] == "reported"
                            for surface in rel["surfaces"])
                    for rel in record["relationships"]
                ), f"Direct mapping lacks its reported evidence relationship for {label}")
        unique(anchors, f"research fragment on {slug}")


def validate_catalog_research(data_dir, terrain):
    def load(path):
        return json.loads(path.read_bytes())

    projection = load(data_dir / "catalog_recent_research.json")
    series = {
        path.parent.name: {
            "manifest": load(path),
            "editions": {edition.stem: load(edition) for edition in (path.parent / "editions").glob("*.json")},
        }
        for path in (data_dir / "attack_chains").glob("*/manifest.json")
    }
    validate_annotations(projection, series, terrain)
