"""Attach independently scoped applied evidence to the existing catalog model."""
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent
SCHEMA = json.loads((HERE.parents[1] / "schema/terrain-cases.v1.schema.json").read_text("utf8"))
EVIDENCE_LABELS = {
    "reported": "Reported observation",
    "sample": "Sample capability",
    "lab": "Lab evidence",
    "synthetic": "Authored evidence",
    "platform": "Platform documentation",
}
GRADES = {"reported": "reported", "lab": "lab", "synthetic": "synthetic", "platform": "documented"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def indexed(rows, key):
    result = {row[key]: row for row in rows}
    require(len(result) == len(rows), f"Duplicate {key}")
    return result


def validate_url(url):
    address = urlsplit(url)
    if not address.netloc:
        require(address.scheme == "" and address.path.startswith(("/chokepoints/", "/attack-chains/", "/trends/", "/framework/"))
                and ".." not in address.path and not address.query, "Invalid public site source")
        return
    require(address.scheme == "https" and address.hostname and "." in address.hostname
            and not address.username and not address.password and not address.port
            and not address.hostname.endswith((".test", ".local", ".internal"))
            and "/detection-research" not in address.path, "Invalid public source")


def project_cases(data, model):
    Draft202012Validator(SCHEMA).validate(data)
    require(data["slug"] == model["slug"], "Applied evidence catalog identity mismatch")
    sources = data["sources"]
    for source in sources.values():
        validate_url(source["url"])
    routes = indexed(model["routes"], "id")
    relationships = model["relationships"]
    cases = indexed(data["cases"], "id")
    investigations = indexed(data.get("investigations", []), "id")
    for variant in data.get("variantScopes", {}).values():
        require("case" not in variant or variant["case"] in cases, "Unknown historical case reference")
    for investigation in investigations.values():
        require(investigation["source"] in sources, "Missing investigation source")
    for case in cases.values():
        require(case["source"] in sources, "Missing case source")
        if "cutoffs" in case:
            require(case["kind"] in ("lab", "synthetic"), "Cutoff replay requires retained or authored evidence")
            indexed(case["cutoffs"], "at")
        investigation = case.get("investigation")
        require(not investigation or (investigation in investigations and not case["mappings"]),
                "Separate investigation cannot claim a modeled route")
        seen = set()
        for link in case["mappings"]:
            route = routes.get(link["route"])
            relationship = relationships.get(link["relationship"])
            identity = link["route"], link["relationship"]
            require(identity not in seen, "Duplicate case relationship binding")
            seen.add(identity)
            require(route and relationship and link["relationship"] in route["required"] + route["optional"],
                    "Relationship outside named case route")
            placement = relationship["placement"]
            require((link["operation"], link["placement"], link["claim"]) ==
                    (relationship["operation"], placement["id"], placement["claimId"]),
                    "Inexact case binding")
            require(link["grade"] == "context" or link["grade"] == GRADES.get(case["kind"]),
                    "Case evidence class cannot establish this mapping")
        allowed = {row["surface"] for link in case["mappings"]
                   for row in relationships[link["relationship"]]["placement"]["roles"]}
        for item in case["telemetry"]:
            require(item["source"] in sources, "Missing telemetry documentation source")
            require(item.get("surface") is None or item["surface"] in allowed,
                    "Case telemetry is outside the selected relationships")
        origins = [(row["producer"].casefold(), row["event"].casefold()) for row in case["telemetry"]]
        require(len(set(origins)) == len(origins), "Duplicate telemetry origin")
        surfaces = [row["surface"] for row in case["telemetry"] if "surface" in row]
        require(len(set(surfaces)) == len(surfaces), "Duplicate case telemetry surface")
    return {**data, "cases": [{**row, "kindLabel": EVIDENCE_LABELS[row["kind"]]} for row in data["cases"]],
            "investigations": list(investigations.values())}


def load_cases(slug, model):
    path = HERE / "cases" / (slug + ".json")
    if not path.is_file():
        return None
    raw = path.read_bytes()
    return {**project_cases(json.loads(raw), model), "digest": sha256(raw).hexdigest()}
