"""Validate the build inputs for the shared Attack Chain edition comparison."""

import json
from pathlib import Path


KINDS = {"reported", "potential", "corroboration", "reviewed-detector"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(values, label):
    items = list(values)
    require(len(items) == len(set(items)), f"Duplicate {label}")
    return set(items)


def validate_study(series, terrain):
    manifest = series["manifest"]
    editions = series["editions"]
    order = manifest["sequence"]
    require(manifest["schemaVersion"] == 2, "Invalid comparison manifest version")
    require(unique(order, "edition") == set(editions), "Edition order disagrees with data")
    require(manifest["current"] in editions and manifest["published"] in editions, "Missing declared edition")
    surfaces = unique((entry["id"] for entry in manifest["surfaces"]), "observation surface")
    comparison = manifest["comparison"]
    techniques = unique(comparison["techniques"], "comparison technique")
    positions = {id_: i for i, id_ in enumerate(order)}
    pairs = unique(((pair["earlier"], pair["later"]) for pair in comparison["pairs"]), "comparison pair")
    default = comparison["defaultPair"]
    require((default["earlier"], default["later"]) in pairs, "Default comparison is not registered")
    default_rule = next(pair for pair in comparison["pairs"]
                        if pair["earlier"] == default["earlier"] and pair["later"] == default["later"])
    require(default_rule["modes"].get("rolling", {}).get("eligibility") == "qualitative",
            "The default comparison requires reviewed rolling evidence for static rendering")
    for pair in comparison["pairs"]:
        first, second = pair["earlier"], pair["later"]
        require(first in positions and second in positions and positions[first] < positions[second],
                "Comparison editions must be in chronological order")
        require(set(pair["modes"]) <= {"fixed", "rolling"}, "Unknown cohort mode")
        for rule in pair["modes"].values():
            require(rule["eligibility"] in {"qualitative", "unavailable"} and rule["note"],
                    "Comparison requires an evidence disposition")
    anchors = []
    for id_, edition in editions.items():
        require(edition["id"] == id_ and edition["schemaVersion"] == 2, "Invalid edition identity or version")
        subjects = unique((person["id"] for person in edition["population"]), f"{id_} population")
        coverage = edition.get("membershipCoverage")
        if coverage is not None:
            assessed = unique(coverage["subjects"], f"{id_} assessed subjects")
            require(assessed <= subjects and coverage["unit"], "Invalid membership denominator")
            for membership in edition.get("memberships", {}).values():
                require(unique(membership["subjects"], "recorded membership") <= assessed,
                        "Membership exceeds assessed subjects")
        else:
            require(not edition.get("memberships"), "Membership needs a documented denominator")
        routes = edition.get("routes", ())
        route_ids = unique((route["id"] for route in routes), f"{id_} route")
        anchors.extend(route["anchor"] for route in routes)
        records = edition.get("records", ())
        unique((record["id"] for record in records), f"{id_} procedure")
        anchors.extend(record["anchor"] for record in records)
        for record in records:
            require(not record["cohortEvidence"] or record["subject"] in subjects,
                    f"Unregistered cohort subject in {record['id']}")
            for rel in record["relationships"]:
                route = rel["route"]
                require(route is None or route in route_ids, f"Unknown evidence route in {record['id']}")
                require(set(rel["techniques"]) <= techniques, f"Unknown evidence technique in {record['id']}")
                for evidence in rel["surfaces"]:
                    require(evidence["id"] in surfaces and evidence["kind"] in KINDS and evidence["note"],
                            f"Invalid evidence surface in {record['id']}")
                    if evidence["kind"] == "reviewed-detector":
                        catalog = terrain.get(evidence["catalog"], {})
                        placements = {item["placement"] for item in catalog.get("reviewedBindings", [])}
                        require(evidence["placement"] in placements,
                                f"Unreviewed detector placement in {record['id']}")
                    else:
                        require("catalog" not in evidence and "placement" not in evidence,
                                f"Detector binding without reviewed status in {record['id']}")
    unique(anchors, "route or procedure anchor")


def validate_editions(directory, terrain):
    for manifest_path in Path(directory).glob("*/manifest.json"):
        manifest = json.loads(manifest_path.read_bytes())
        editions = {
            path.stem: json.loads(path.read_bytes())
            for path in (manifest_path.parent / "editions").glob("*.json")
        }
        validate_study({"manifest": manifest, "editions": editions}, terrain)
