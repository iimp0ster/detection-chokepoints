import copy
import html
import json
import re
import unittest

from scripts import chokepoint_exercises as exercises


class ChokepointExerciseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = exercises.load_profiles()[exercises.PILOT]
        cls.catalog = exercises.ROOT / "_site/chokepoints/container-escape-variations/index.html"
        cls.guide = exercises.read_yaml(exercises.ROOT / "_data/container_escape_tradecraft.yml")
        cls.source = exercises.read_yaml(exercises.AUTHORING_DIR / (exercises.PILOT + ".yml"))

    def test_schema_and_cross_references(self):
        exercises.validate_profiles()
        self.assertEqual([item["id"] for item in self.profile["procedures"]],
                         [item["id"] for item in self.guide["variations"]])
        observed = {}
        for procedure in self.profile["procedures"]:
            for edge in procedure["edges"]:
                if edge.get("checkpoint") == "host-access":
                    observed[procedure["id"]] = (edge["id"], [ref["id"] for ref in edge.get("rules", [])])
        self.assertEqual(observed, {
            "sysdig-docker-delegation": ("host-read", ["research-protected-host-audit"]),
            "aqua-host-mount-scheduler": ("host-write", []),
        })
        self.assertEqual(len(self.profile["rules"]), 2)
        self.assertEqual(len(self.profile["logs"]), 8)

    def test_rejects_unknown_or_duplicate_model_ids(self):
        cases = [
            ("duplicate node", lambda p: p["nodes"][1].update(id=p["nodes"][0]["id"]), "duplicate ID"),
            ("duplicate edge", lambda p: p["edges"][1].update(id=p["edges"][0]["id"]), "duplicate ID"),
            ("disconnected edge", lambda p: p["edges"][1].update({"from": "workload"}), "disconnected"),
            ("checkpoint", lambda p: p["edges"][0].update(checkpoint="hypothetical-route"), "checkpoint: unknown"),
            ("telemetry", lambda p: p["nodes"][0]["evidenceNeeds"]["lead"].update(unknown="Not mapped"), "telemetry: unknown"),
            ("rule", lambda p: p["edges"][0].update(rules=[{"id": "not-published", "role": "direct"}]), "rules: unknown"),
            ("log", lambda p: p["edges"][0].update(logs=[{"id": "not-published", "role": "direct"}]), "logs: unknown"),
            ("guide", lambda p: p["guide"].update(targetEdge="not-an-edge"), "guided edge: unknown"),
        ]
        for name, modify, expected in cases:
            with self.subTest(name=name):
                profile = copy.deepcopy(self.profile)
                modify(profile["procedures"][0])
                with self.assertRaisesRegex(ValueError, expected):
                    exercises.validate_graph(profile)

    def test_resolves_documented_steps_by_id_and_rejects_drift(self):
        authoring = copy.deepcopy(self.source)
        proc = authoring["procedures"]["sysdig-docker-delegation"]
        proc["nodes"].reverse()
        actual = exercises.resolve_pilot(authoring, exercises.ROOT)
        self.assertEqual(actual["procedures"][0]["edges"], self.profile["procedures"][0]["edges"])
        proc["edges"][1]["step"] = proc["edges"][0]["step"]
        with self.assertRaisesRegex(ValueError, "documented step IDs"):
            exercises.resolve_pilot(authoring, exercises.ROOT)

    def test_rejects_cross_procedure_evidence_refs(self):
        for kind, value in (("rules", "research-nsenter-process"), ("logs", "scheduler-input")):
            with self.subTest(kind=kind):
                authoring = copy.deepcopy(self.source)
                authoring["procedures"]["sysdig-docker-delegation"]["edges"][0][kind] = [
                    {"id": value, "role": "direct"}]
                profile = exercises.resolve_pilot(authoring, exercises.ROOT)
                with self.assertRaisesRegex(ValueError, "scoped to another procedure"):
                    exercises.validate_graph(profile)

    def test_rejects_evidence_attached_to_a_different_interaction(self):
        cases = [
            ("rules", "research-protected-host-audit"),
            ("logs", "watched-open"),
        ]
        for kind, ref in cases:
            with self.subTest(kind=kind):
                profile = copy.deepcopy(self.profile)
                runtime_job = profile["procedures"][0]["edges"][1]
                runtime_job[kind] = [{"id": ref, "role": "direct"}]
                with self.assertRaisesRegex(ValueError, "is not direct evidence for runtime-job"):
                    exercises.validate_graph(profile)

    def test_rejects_a_node_bound_to_a_nonadjacent_source_step(self):
        profile = copy.deepcopy(self.profile)
        workload = profile["procedures"][0]["nodes"][0]
        workload["sourceStep"] = "host-read"
        with self.assertRaisesRegex(ValueError, "workload: node needs a connected source step"):
            exercises.validate_graph(profile)

    def test_rejects_incompatible_sample_checkpoint(self):
        profile = copy.deepcopy(self.profile)
        profile["logs"]["watched-open"]["scope"]["checkpoint"] = "runtime-request"
        with self.assertRaisesRegex(ValueError, "watched-open: evidence scope has an incompatible checkpoint"):
            exercises.validate_graph(profile)

    def test_rejects_a_selector_as_outcome_corroboration(self):
        for role in ("direct", "downstream"):
            with self.subTest(role=role):
                profile = copy.deepcopy(self.profile)
                docker = profile["procedures"][0]
                if role == "direct":
                    target = docker["nodes"][-1]
                    ref = {"id": "research-protected-host-audit", "role": role}
                else:
                    target = docker["edges"][1]
                    ref = {"id": "research-protected-host-audit", "role": role, "via": "host-read"}
                target["rules"] = [ref]
                with self.assertRaisesRegex(ValueError, "Sigma selector cannot serve as outcome corroboration"):
                    exercises.validate_graph(profile)

    def test_rejects_unknown_and_disconnected_cross_step_references(self):
        cases = [
            (1, 1, "upstream", "unknown", "unknown upstream evidence edge"),
            (1, 1, "upstream", "target-namespace", "lacks a connected upstream evidence step"),
            (2, 0, "downstream", "unknown", "unknown downstream evidence edge"),
            (2, 0, "downstream", "host-write", "lacks a connected downstream evidence step"),
        ]
        for procedure, edge, role, via, reason in cases:
            with self.subTest(role=role, via=via):
                profile = copy.deepcopy(self.profile)
                item = profile["procedures"][procedure]["edges"][edge]
                next(ref for ref in item["logs"] if ref["role"] == role)["via"] = via
                with self.assertRaisesRegex(ValueError, reason):
                    exercises.validate_graph(profile)

    def test_namespace_evidence_separates_utility_from_operation(self):
        procedure = next(item for item in self.profile["procedures"] if item["id"] == "sysdig-namespace-fallback")
        launch, request = procedure["edges"]
        self.assertEqual(launch["directTelemetry"], ["process"])
        self.assertEqual(set(launch["evidenceNeeds"]), {"lead"})
        self.assertEqual(request["directTelemetry"], ["kernel"])
        self.assertEqual(set(request["evidenceNeeds"]["relationship"]), {"kernel"})
        self.assertEqual(set(request["evidenceNeeds"]["outcome"]), {"outcome"})
        self.assertEqual(launch["rules"], [{"id": "research-nsenter-process", "role": "direct"}])
        self.assertEqual(request["rules"],
                         [{"id": "research-nsenter-process", "role": "upstream", "via": "launch-utility"}])

    def test_shared_comparison_has_scoped_evidence_for_every_role(self):
        items = [edge for procedure in self.profile["procedures"] for edge in procedure["edges"]
                 if edge.get("checkpoint") == "host-access"]
        read, write = items
        self.assertEqual(set(read["evidenceNeeds"]), {"lead", "relationship", "outcome"})
        self.assertEqual(set(write["evidenceNeeds"]), {"lead", "relationship", "outcome"})
        self.assertIn("watched host-file operation", read["evidenceNeeds"]["lead"]["file"])
        self.assertIn("host mount mapping", read["evidenceNeeds"]["relationship"]["runtime"])
        self.assertIn("returned data", read["evidenceNeeds"]["outcome"]["outcome"])
        self.assertIn("originating workload", write["evidenceNeeds"]["relationship"]["process"])
        self.assertIn("consumed the exact modified input", write["evidenceNeeds"]["outcome"]["outcome"])
        self.assertEqual(read["rules"], [{"id": "research-protected-host-audit", "role": "direct"}])
        self.assertEqual(write.get("rules", []), [])
        self.assertIn({"id": "scheduler-child", "role": "downstream", "via": "consume-input"}, write["logs"])

    def test_built_matrix_matches_the_exercise_evidence_roles(self):
        if not self.catalog.exists():
            self.skipTest("Requires a Jekyll build")
        page = self.catalog.read_text(encoding="utf-8")
        for procedure in self.profile["procedures"]:
            row = re.search(r'<tr data-telemetry-procedure="' + procedure["id"] + r'">(.*?)</tr>', page, re.S)
            self.assertIsNotNone(row)
            items = procedure["nodes"] + procedure["edges"]
            for lens in self.profile["telemetry"]:
                with self.subTest(procedure=procedure["id"], telemetry=lens):
                    cell = re.search(r'<td data-telemetry-source="' + lens + r'">(.*?)</td>', row[1], re.S)
                    self.assertIsNotNone(cell)
                    expected = []
                    if any(lens in edge["directTelemetry"] for edge in procedure["edges"]):
                        expected.append("Direct step visibility")
                    if any(lens in item["evidenceNeeds"].get("relationship", {}) for item in items):
                        expected.append("Relationship corroboration")
                    if any(lens in item["evidenceNeeds"].get("outcome", {}) for item in items):
                        expected.append("Later outcome corroboration")
                    if expected:
                        self.assertEqual(re.findall(r'<li>([^<]+)</li>', cell[1]), expected)
                    else:
                        self.assertEqual(cell[1].strip(), "No mapped relevance")

    def test_built_static_fallback_and_evidence_anchors(self):
        if not self.catalog.exists():
            self.skipTest("Requires a Jekyll build")
        page = self.catalog.read_text(encoding="utf-8")
        positions = [page.index(f'id="{section}"') for section in
                     ("variations", "interactive-chokepoint-exercise", "detection-strategy")]
        self.assertEqual(positions, sorted(positions))
        mounted = re.search(r'data-chokepoint-exercise(?:="")?\s+data-model="([^"]+)"', page)
        self.assertIsNotNone(mounted)
        profile = json.loads(html.unescape(mounted[1]))
        exercises.validate_graph(profile)
        for procedure in profile["procedures"]:
            with self.subTest(procedure=procedure["id"]):
                self.assertIn(f'id="exercise-{procedure["id"]}"', page)
                self.assertIn("Telemetry Replay</h2>", page)
                self.assertIn(f'id="{procedure["href"][1:]}"', page)
                for kind in ("rules", "logs"):
                    for item in profile[kind].values():
                        self.assertIn(f'id="{item["href"][1:]}"', page)
        self.assertIn('data-exercise-fallback', page)
        self.assertNotIn('chokepoint-exercise-prototype', page)
