"""Contract regressions for the private terrain-first pilot."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from jsonschema import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/terrain_pilot"))
from model import HERE, load_pilots, project
from practitioner_inventory import artifact_sources


def entry(slug):
    return json.loads((HERE / "entries" / (slug + ".json")).read_text("utf8"))


class TerrainPilotTests(unittest.TestCase):
    def test_artifact_successor_requires_both_reviewed_digests(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            baseline = root / "baseline"
            candidate = root / "candidate"
            baseline.mkdir()
            candidate.mkdir()
            rule = "rule.yml"
            (baseline / rule).write_bytes(b"old")
            (candidate / rule).write_bytes(b"new")
            digest = lambda content: sha256(content).hexdigest()
            accepted = {rule: {"baseline_sha256": digest(b"old"), "successor_sha256": digest(b"new")}}
            self.assertEqual(artifact_sources(rule, baseline, candidate, {}), (b"old", b"old"))
            self.assertEqual(artifact_sources(rule, baseline, candidate, accepted), (b"old", b"new"))
            for key in accepted[rule]:
                with self.subTest(digest=key):
                    invalid = {rule: {**accepted[rule], key: digest(b"unknown")}}
                    with self.assertRaises(AssertionError):
                        artifact_sources(rule, baseline, candidate, invalid)

    def test_complete_set_and_scoped_necessity(self):
        models = load_pilots()
        self.assertEqual(set(models), {f.stem for f in (ROOT / "chokepoints").glob("*/*.yml")} | {"container-escape-variations"})
        aws = models["aws-credential-permission-enumeration"]
        orientation = next(e for e in aws["edges"] if e["id"] == "orient")
        self.assertIn("Optional", orientation["scope"])
        self.assertNotIn("Required", orientation["scope"])
        self.assertNotIn("orient", aws["commonOperations"])
        web = models["web-shells"]
        self.assertEqual(web["collectiveCuts"], [["Reads file in process","Reads file in child"]])
        self.assertNotIn("launch", web["commonOperations"])
        self.assertEqual(web["relationships"]["child-read"]["from"], "action")

    def test_route_changes_recompute_necessity(self):
        data = entry("web-shells")
        data["routes"] = data["routes"][1:]
        del data["relationships"]["worker-read"]
        data["lessons"] = [l if l["relationship"] != "worker-read" else {**l, "relationship":"child-read"} for l in data["lessons"]]
        data["focus"] = "child-read"
        self.assertIn("launch", project(data)["commonOperations"])

    def test_invalid_graph_and_route_references(self):
        base = entry("web-shells")
        for field, value in [("operation","missing"),("from","file"),("to","absent"),("to","file")]:
            with self.subTest(field=field,value=value):
                data = deepcopy(base)
                data["relationships"]["worker-activity"][field] = value
                with self.assertRaises(ValueError):
                    project(data)
        for field,value in [("objective","missing"),("optional",["receive"]),("required",[]),("arrival","worker")]:
            data = deepcopy(base)
            data["routes"][0][field] = value
            with self.assertRaises((ValidationError,ValueError)):
                project(data)

    def test_shared_actor_requires_a_resource_handoff(self):
        data = entry("trusted-binary-dll-sideloading")
        data["routes"][0]["handoffs"] = []
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            project(data)
        data = entry("remote-execution-tools")
        data["relationships"]["start"]["inputs"] = []
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            project(data)

    def test_architecture_map_uses_only_canonical_route_steps_and_connections(self):
        for model in load_pilots().values():
            graph = model["architectureMap"]
            self.assertEqual({n["id"] for n in graph["nodes"] if "operation" in n},set(model["relationships"]))
            allowed = set()
            optional = set()
            for route in model["routes"]:
                start = "start:" + route["start"]
                path = [start, *route["required"], "target:" + route["arrival"]]
                allowed.update(zip(path,path[1:]))
                optional.update((start, step) for step in route["optional"])
            self.assertEqual({(e["source"],e["target"]) for e in graph["connections"] if not e["optional"]},allowed)
            self.assertEqual({(e["source"],e["target"]) for e in graph["connections"] if e["optional"]},optional)
            for node in graph["nodes"]:
                if "operation" in node:
                    rel = model["relationships"][node["id"]]
                    self.assertEqual((node["operation"],node["placement"]),(rel["operation"],rel["placement"]["id"]))

    def test_map_rejects_unknown_components_and_optional_emphasis(self):
        data = entry("aws-credential-permission-enumeration")
        data["mapEmphasis"].append("orient")
        with self.assertRaisesRegex(ValueError,"scoped required operation"):
            project(data)
        data = entry("web-shells")
        data["operations"]["launch"]["componentId"] = "unknown-component"
        with self.assertRaisesRegex(ValueError,"Unknown governing component"):
            project(data)

    def test_resource_handoff_consumed_by_recipient(self):
        data = entry("oauth-device-code-phishing")
        route = data["routes"][0]
        self.assertEqual(route["required"], ["same","poll","issue"])
        self.assertEqual(route["handoffs"][0]["actor"], "issuer")
        route["handoffs"][0]["actor"] = "client"
        with self.assertRaisesRegex(ValueError, "Disconnected recipient"):
            project(data)

    def test_shared_components_require_explicit_scoped_ids(self):
        data = entry("ransomware-service-manipulation")
        self.assertNotIn("windows-scm",data["components"])
        self.assertEqual(project(data)["operations"]["status"]["component"],"Service Control Manager")
        data["components"]["windows-scm"] = "Other manager"
        with self.assertRaisesRegex(ValueError, "redefined"):
            project(data)

    def test_catalog_scope_and_download_only_artifacts(self):
        models = load_pilots()
        for model in models.values():
            mapped = {model["artifacts"][b["artifact"]]["path"] for b in model["reviewedBindings"]}
            for item in model.get("inventory",[]):
                self.assertTrue((ROOT / item["path"]).is_file())
                self.assertEqual(item["mapped"],item["path"] in mapped)
        for binding in models["graph-api-recon-burst"]["reviewedBindings"]:
            self.assertEqual(binding["selections"], ["selection_role_discovery"])

    def test_claim_roles_and_duplicate_collector(self):
        data = entry("web-shells")
        original = data["relationships"]["worker-read"]["placement"]["roles"][1]
        original["role"] = "direct"
        with self.assertRaisesRegex(ValueError,"cannot be imported"):
            project(data)
        data = entry("trusted-binary-dll-sideloading")
        data["relationships"]["module-map"]["placement"]["bundles"] = [["sysmon-image","forwarded-image"]]
        with self.assertRaisesRegex(ValueError,"Duplicate origin"):
            project(data)

    def test_artifacts_need_explicit_bindings(self):
        data = entry("trusted-binary-dll-sideloading")
        data["artifacts"]["dll-staging"]["profile"] = "Research"
        result = project(data)
        self.assertEqual({e["id"]:e["placement"]["bindings"] for e in result["edges"]},
                         {"import":[],"runtime":[],"resolve":[],"module-map":["dll-baseline","dll-staging"]})
        binding = data["reviewedBindings"][0]
        binding["relationship"] = "runtime"
        with self.assertRaisesRegex(ValueError,"contradicts"):
            project(data)
        # Even a self-consistent rewrite of the proposed target cannot place an
        # image-load predicate on a request lacking direct image-load evidence.
        rel = data["relationships"]["runtime"]
        binding.update(placement=rel["placement"]["id"], claim=rel["placement"]["claimId"],
                       kind=rel["kind"], operation=rel["operation"])
        with self.assertRaisesRegex(ValueError,"event family"):
            project(data)

    def test_predicate_semantics_and_families(self):
        for field, value in [("predicate","wrong"),("fields",["Image"]),("producer","other"),
                             ("selections",["missing"]),("claim","claim-other")]:
            data = entry("trusted-binary-dll-sideloading")
            data["reviewedBindings"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                project(data)
        result = project(entry("trusted-binary-dll-sideloading"))
        e = next(e for e in result["edges"] if e["id"] == "module-map")
        b = e["placement"]["contracts"][0]
        self.assertEqual(b["matchingSurfaces"], ["sysmon-image","forwarded-image"])
        self.assertEqual(b["alternativeSurfaces"], ["edr-module"])

    def test_route_order_and_input_semantics(self):
        for change in ("skip-resolution", "wrong-handoff-resource", "early-arrival", "ancestry"):
            data = entry("trusted-binary-dll-sideloading")
            r = data["routes"][0]
            if change == "skip-resolution":
                r["required"].remove("resolve")
            elif change == "wrong-handoff-resource":
                r["handoffs"][0]["resource"] = "request"
            elif change == "early-arrival":
                r["required"].pop()
                r["arrival"] = "selected-image"
            else:
                r["handoffs"][0]["kind"] = "process-parent"
            with self.subTest(change=change), self.assertRaises((ValueError,ValidationError)):
                project(data)

    def test_profiles_do_not_change_terrain_or_evidence(self):
        data = entry("web-shells")
        baseline = project(data)
        data["artifacts"]["web-child"]["profile"] = "Hunt"
        changed = project(data)
        for field in ("routes","commonOperations","collectiveCuts","edges","telemetry"):
            self.assertEqual(baseline[field], changed[field])

    def test_unsupported_validation_and_private_inputs(self):
        for field,value in [("validation","validated"),("med","measured-minimum"),("observedRecords",[])]:
            data = entry("web-shells")
            data["relationships"]["worker-read"]["placement"][field] = value
            with self.assertRaises(ValidationError):
                project(data)
        data = entry("web-shells")
        data["terrain"] = "private-study" + ":fixture"
        with self.assertRaisesRegex(ValueError,"Private content"):
            project(data)
        data = entry("web-shells")
        data["refs"]["fs"][1] = "https://example.invalid/private"
        with self.assertRaisesRegex(ValueError,"Unapproved source"):
            project(data)

    def test_validation_needs_claim_scoped_review_and_is_independent_of_placement(self):
        data = entry("trusted-binary-dll-sideloading")
        first = project(data)
        p = data["relationships"]["module-map"]["placement"]
        p["validation"] = {"status":"tested-in-scope","receipt":"unit-test-fixture"}
        with self.assertRaisesRegex(ValueError, "reviewed receipt"):
            project(data)
        receipt = {"slug":data["slug"], "relationship":"module-map", "placement":p["id"],
                   "claim":p["claimId"], "scope":"Synthetic unit fixture", "result":"Fixture-only result"}
        changed = project(data, reviewed_receipts={"unit-test-fixture":receipt})
        after = next(e for e in changed["edges"] if e["id"] == "module-map")
        before = next(e for e in first["edges"] if e["id"] == "module-map")
        self.assertIn("Synthetic unit fixture", after["placement"]["validationLabel"])
        for field in ("assessment","bindings","bundles","med"):
            self.assertEqual(after["placement"][field],before["placement"][field])
        receipt["claim"] = "different-claim"
        with self.assertRaisesRegex(ValueError, "reviewed receipt"):
            project(data, reviewed_receipts={"unit-test-fixture":receipt})

    def test_reviewed_export_bytes(self):
        self.assertEqual(sha256((ROOT / "assets/data/detection-lens-explorer.v1.json").read_bytes()).hexdigest(),
                         "a223984c7e052fc8284dd298e591ff6e8b075f664ed4c8abf24ca4ae1a8b08ca")
