"""Verify both published container escape rules and their selector fixtures."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shlex
from uuid import UUID
from xml.etree import ElementTree

from jsonschema import Draft202012Validator
from sigma.collection import SigmaCollection
import yaml

from validate_defensive_coverage import public_reference

ROOT = Path(__file__).resolve().parents[1]
SLUG = "container-escape-variations"
BUNDLE = ROOT / "sigma-rules" / SLUG


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fixture_match(selection, fields):
    """Check only the equality and literal-suffix expressions used by these fixtures."""
    for expression, expected in selection.items():
        field, *modifiers = expression.split("|")
        actual = fields.get(field)
        if modifiers == ["endswith", "cased"]:
            if not isinstance(actual, str) or not actual.endswith(expected):
                return False
        elif modifiers in ([], ["cased"]):
            if type(actual) is not type(expected) or actual != expected:
                return False
        else:
            raise ValueError(f"Unexpected fixture expression {expression}")
    return True


def sample_records(sample):
    """Read selector fields from the displayed collector excerpts."""
    raw = sample["Sample"]
    if sample["Type"] == "Sysmon for Linux":
        event = ElementTree.fromstring(raw)
        assert event.findtext("System/EventID") == "1"
        assert event.find("System/Provider").get("Name") == "Linux-Sysmon"
        return [{field.attrib["Name"]: field.text for field in event.findall("EventData/Data")}]
    if sample["Type"] == "Linux Audit":
        syscall, path = [dict(token.split("=", 1) for token in shlex.split(line)) for line in raw.splitlines()]
        assert syscall["type"] == "SYSCALL" and path["type"] == "PATH"
        assert syscall["msg"] == path["msg"] and syscall["items"] == "1"
        assert path["name"].startswith("/tmp/catalog-fixture/")
        return [syscall, path]
    if sample["Type"] == "Docker Engine events":
        event = json.loads(raw)
        assert event["Type"] == "container" and event["Action"] == "start"
        assert len(event["Actor"]["ID"]) == 64
        return [event]
    raise ValueError(f"Unknown collector for {sample['Id']}")


def validate_public_samples(guide, selectors):
    samples = yaml.safe_load((ROOT / "_data/container_escape_exercises.yml").read_text(encoding="utf-8"))["RawLogs"]
    variations = {variation["id"]: variation for variation in guide["variations"]}
    assert len(samples) == len({sample["Id"] for sample in samples})
    assert {sample["Variation"] for sample in samples} == variations.keys()
    assert {sample["Chokepoint"] for sample in samples} == guide["chokepoints"].keys()
    for sample in samples:
        variation = variations[sample["Variation"]]
        assert sample["Chokepoint"] in {step.get("chokepoint") for step in variation["steps"]}
        assert sample["EvidenceBasis"].startswith("Synthetic") and public_reference(sample["SourceURL"])
        rule_id = sample.get("Rule")
        records = sample_records(sample)
        hits = [(name, index) for name, selection in selectors.items()
                for index, fields in enumerate(records) if fixture_match(selection, fields)]
        if rule_id:
            assert rule_id in variation["rules"]
            assert sample["MatchedRules"] == ["Research"]
            assert hits == [(rule_id, 0)], (sample["Id"], hits)
        else:
            assert sample["CoverageGap"] and not sample.get("MatchedRules")
            assert not hits, (sample["Id"], hits)
        print(f"public sample {sample['Id']}  {rule_id or 'no selector match'}")
    print(f"{len(samples)} public sample expectations passed")


def validate(schema_path=None, check_site=False):
    bundle = yaml.safe_load((ROOT / "_data/container_escape_sigma.yml").read_text(encoding="utf-8"))
    assert bundle["format"] == "container-escape-sigma/v1" and bundle["backend_note"]
    cards = {item["id"]: item for item in bundle["rules"]}
    assert len(cards) == len(bundle["rules"]) == 2
    assert {p.stem for p in BUNDLE.glob("*.yml")} == cards.keys()
    guide = yaml.safe_load((ROOT / "_data/container_escape_tradecraft.yml").read_text(encoding="utf-8"))
    mapped = {}
    for variation in guide["variations"]:
        telemetry = {source for step in variation["steps"] for source in step["telemetry"]}
        for rule_id in variation["rules"]:
            mapped.setdefault(rule_id, []).append(telemetry)
    assert set(mapped) == cards.keys()
    schema = Draft202012Validator(read_json(schema_path)) if schema_path else None
    parsed = {}
    ids = set()
    for name, card in cards.items():
        source = BUNDLE / (name + ".yml")
        raw = source.read_text(encoding="utf-8")
        rule = yaml.safe_load(raw)
        if schema:
            schema.validate(rule)
        collection = SigmaCollection.from_yaml(raw)
        assert not collection.errors and len(collection.rules) == 1
        assert set(rule) == {
            "title", "id", "status", "description", "references", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"
        }
        assert UUID(rule["id"]).version == 4 and rule["id"] not in ids
        ids.add(rule["id"])
        assert rule["title"] == card["title"] and rule["description"] == card["rationale"]
        assert rule["status"] == "experimental" and "detection.maturity.research" in rule["tags"]
        assert rule["level"] == "low" and rule["falsepositives"] == card["administrative"]
        assert any(tag.startswith("attack.t") for tag in rule["tags"])
        assert set(rule["detection"]) == {"selection", "condition"} and rule["detection"]["condition"] == "selection"
        assert set(rule["references"]) == {ref["url"] for ref in card["sources"]}
        for ref in card["sources"]:
            assert public_reference(ref["url"]) and ref["locator"]
        assert all(card[key] for key in ("fields", "fragment", "origin", "next_evidence", "blind_spots", "basis"))
        assert card["requires"] and all(set(card["requires"]) <= telemetry for telemetry in mapped[name])
        parsed[name] = rule["detection"]["selection"]
        assert card["matches"] == [f"{key}: {value}" for key, value in parsed[name].items()]
        assert card["backend_mapping"]
        if check_site:
            asset = ROOT / "_site/assets/sigma" / SLUG / source.name
            assert asset.read_bytes() == source.read_bytes(), f"rule asset drift {name}"

    cases = read_json(ROOT / "scripts/fixtures/container-escape-public-sigma-cases.json")
    assert len(cases) == len({(item["rule"], item["id"]) for item in cases}) == 9
    assert {item["rule"] for item in cases} == cards.keys()
    assert all(item["basis"] in {"source-derived", "benign-illustrative", "illustrative", "mapping-negative"}
               for item in cases)
    assert sum(item["basis"] == "benign-illustrative" and item["match"] for item in cases) == 2
    results = Counter()
    for sample in cases:
        fields = sample["fields"]
        assert isinstance(fields, dict) and "approved_evidence" not in sample
        assert fixture_match(parsed[sample["rule"]], fields) is sample["match"], sample["id"]
        result = "match" if sample["match"] else "no match"
        results[(sample["rule"], result)] += 1
        print(f"{sample['rule']}  {sample['id']}  {sample['basis']}  {result}")
    assert all(results[(name, outcome)] for name in cards for outcome in ("match", "no match"))
    validate_public_samples(guide, parsed)
    if check_site:
        published = ROOT / "_site/assets/sigma" / SLUG
        assert {path.name for path in published.iterdir()} == {name + ".yml" for name in cards}
        catalog = ROOT / "_site/chokepoints"
        for page in catalog.glob("*/index.html"):
            mounted = 'id="container-escape-sigma"' in page.read_text(encoding="utf-8")
            assert mounted == (page.parent.name == SLUG)
    print(f"{len(cards)} Sigma Research atomics, {len(cases)} scoped cases passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema", type=Path, help="Optional local copy of the official Sigma detection schema")
    parser.add_argument("--check-site", action="store_true")
    args = parser.parse_args()
    validate(args.schema, args.check_site)

