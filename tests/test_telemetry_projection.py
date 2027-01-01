from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from jsonschema import Draft202012Validator, ValidationError
from terrain_pilot.telemetry_projection import SCHEMA, validate_rows


class TelemetryProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / "scripts/terrain_pilot"
        cls.folder = folder
        cls.specs = json.loads((folder / "telemetry-projections.json").read_text("utf8"))

    def load(self, slug):
        model = json.loads((self.folder / "entries" / (slug + ".json")).read_text("utf8"))
        applied = json.loads((self.folder / "cases" / (slug + ".json")).read_text("utf8"))
        model["appliedEvidence"] = applied
        spec = deepcopy(next(obj for obj in self.specs["cases"] if obj["slug"] == slug))
        case = next(case for case in applied["cases"] if case["id"] == spec["case"])
        return spec, case, model

    def hazy(self):
        return self.load("trusted-binary-dll-sideloading")

    def test_exact_module_bindings(self):
        spec, case, model = self.hazy()
        row = validate_rows(spec, case, model)["observations"][0]
        self.assertEqual(row["kind"], "mapped-image")
        self.assertEqual([link["route"] for link in row["bindings"]], ["imports", "dynamic"])
        self.assertEqual({link["placement"] for link in row["bindings"]}, {"place-module-map"})

    def test_wrong_entity_type(self):
        spec, case, model = self.hazy()
        spec["entities"][1]["type"] = "process"
        with self.assertRaisesRegex(ValueError, "Wrong entity type"):
            validate_rows(spec, case, model)

    def test_invented_ancestry(self):
        spec, case, model = self.hazy()
        spec["entities"][1]["type"] = "process"
        spec["observations"][0]["kind"] = "spawned"
        with self.assertRaisesRegex(ValueError, "does not match canonical"):
            validate_rows(spec, case, model)
        model["relationships"]["module-map"]["kind"] = "reported_process_spawn"
        with self.assertRaisesRegex(ValueError, "separate process lifetimes"):
            validate_rows(spec, case, model)

    def test_conflicting_resource_incarnation(self):
        spec, case, model = self.hazy()
        entity = spec["entities"][1]
        entity.update(identity="module", incarnation="first")
        spec["entities"].append({**entity, "id": "conflicting", "incarnation": "second"})
        with self.assertRaisesRegex(ValueError, "Conflicting resource incarnation"):
            validate_rows(spec, case, model)

    def test_cross_device_or_tenant(self):
        for slug in ("trusted-binary-dll-sideloading", "aws-credential-permission-enumeration"):
            spec, case, model = self.load(slug)
            with self.subTest(slug=slug):
                spec["entities"][1]["scope"] = "different-scope"
                with self.assertRaisesRegex(ValueError, "Cross-device or cross-tenant"):
                    validate_rows(spec, case, model)

    def test_reported_result_cannot_transfer_to_management(self):
        spec, case, model = self.load("aws-credential-permission-enumeration")
        spec["observations"][0]["relationship"] = "control-probe"
        with self.assertRaisesRegex(ValueError, "Unsupported outcome"):
            validate_rows(spec, case, model)

    def test_schema_cannot_supply_capture_fields(self):
        raw = deepcopy(self.specs)
        raw["cases"][0]["candidateSchemas"][0]["capturedEvent"] = {"pid": 1}
        with self.assertRaises(ValidationError):
            Draft202012Validator(SCHEMA).validate(raw)

    def test_field_detail_cannot_target_an_unrelated_candidate(self):
        spec, case, model = self.hazy()
        spec["schemaDetails"]["unrelated-source"] = "Fields from another source"
        with self.assertRaisesRegex(ValueError, "candidate source on the selected case"):
            validate_rows(spec, case, model)

    def test_context_cannot_gain_typed_relationship(self):
        spec, case, model = self.hazy()
        case["mappings"][0]["grade"] = "context"
        with self.assertRaisesRegex(ValueError, "Context cannot establish"):
            validate_rows(spec, case, model)

    def test_originals_cannot_be_counted_twice(self):
        spec, case, model = self.load("web-shells")
        case = model["appliedEvidence"]["cases"][1]
        spec["observations"][1]["original"] = spec["observations"][0]["original"]
        with self.assertRaisesRegex(ValueError, "Duplicate original"):
            validate_rows(spec, case, model)

    def test_foreign_relationship_rejected(self):
        spec, case, model = self.hazy()
        spec["observations"][0]["relationship"] = "registration"
        with self.assertRaisesRegex(ValueError, "outside admitted case"):
            validate_rows(spec, case, model)
