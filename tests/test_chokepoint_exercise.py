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
                    observed[procedure["id"]] = (edge["id"], edge.get("rules", []))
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
            ("rule", lambda p: p["edges"][0].update(rules=["not-published"]), "rules: unknown"),
            ("log", lambda p: p["edges"][0].update(logs=["not-published"]), "logs: unknown"),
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
                authoring["procedures"]["sysdig-docker-delegation"]["edges"][0][kind] = [value]
                with self.assertRaisesRegex(ValueError, "published .* scope"):
                    exercises.resolve_pilot(authoring, exercises.ROOT)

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
