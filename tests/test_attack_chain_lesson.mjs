import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import {lensProjection, observationRoutes, observedRelationship, recordEvidence, reportKey, reportLabel, routeRecords} from "../assets/js/attack-chain-lesson.mjs";

const json = path => JSON.parse(readFileSync(new URL("../_data/" + path, import.meta.url)));
const terrain = json("attack_chain_terrain.json");
const lessons = json("attack_chain_learning.json");

test("lesson surfaces resolve within accepted records and relationships", () => {
  for (const [slug, lesson] of Object.entries(lessons)) {
    const location = "attack_chains/" + slug + "/";
    const manifest = json(location + "manifest.json");
    const edition = json(location + "editions/" + manifest.current + ".json");
    const records = new Map(edition.records.map(record => [record.id, record]));
    for (const route of terrain[slug].routes) {
      assert.ok(route.edges.some(edge => lesson.checks[edge.id]), route.id);
      for (const edge of route.edges) {
        const rows = routeRecords(edge, records, "").flatMap(record => recordEvidence(route, edge, record, lesson).rows);
        assert.ok(Array.isArray(lesson.surfaces[edge.id]), edge.id);
        assert.deepEqual(new Set(rows.map(row => row.id)), new Set(lesson.surfaces[edge.id]), slug + "/" + edge.id);
      }
    }
  }
});

test("report selection includes source as well as case and never pulls an adjacent record", () => {
  const first = {id: "a", source: "publisher-a", case: "same"};
  const second = {id: "b", source: "publisher-b", case: "same"};
  const records = new Map([[first.id, first], [second.id, second]]);
  assert.deepEqual(routeRecords({evidence: ["a", "b"]}, records, reportKey(first)), [first]);
  assert.deepEqual(routeRecords({evidence: ["b"]}, records, reportKey(first)), []);
});

test("an unresolved effect and reviewed detector cannot become direct visibility", () => {
  const effect = lensProjection([
    {id: "storage", kind: "reported", note: "An observation with an unresolved join."},
    {id: "candidate", kind: "reviewed-detector", note: "Scope only."}
  ], {requirement: "verification", state: "unresolved"});
  assert.deepEqual(effect.evidence.direct, {});
  assert.deepEqual(Object.keys(effect.evidence.outcome), ["storage"]);
  assert.ok(!JSON.stringify(effect).includes("candidate"));
});

test("the independently assessed storage surface lives on the outcome check", () => {
  const manifest = json("attack_chains/ransomware/manifest.json");
  const edition = json("attack_chains/ransomware/editions/" + manifest.current + ".json");
  const record = edition.records.find(item => item.id === "qi-power-01");
  const route = terrain.ransomware.routes.find(item => item.id === "share-encrypt");
  for (const [index, id] of ["file-service", "storage"].entries()) {
    const result = recordEvidence(route, route.edges[index], record, lessons.ransomware);
    assert.ok(result.rows.length);
    assert.ok(result.rows.every(row => row.id === id));
    assert.equal(result.relationship.route, "remote-file-encryption");
  }
});


test("a comparator outside the cohort retains its accepted operator name", () => {
  const record = {subject: "silent-ransom", case: "fbi-pattern", source: "FBI-SRG"};
  assert.equal(reportLabel(record, new Map(), lessons.ransomware), "Silent Ransom Group · fbi-pattern (FBI-SRG)");
});

test("same-route authentication and denial records cannot support adjacent reported operations", () => {
  const slug = "hypervisor-compromise";
  const manifest = json("attack_chains/" + slug + "/manifest.json");
  const edition = json("attack_chains/" + slug + "/editions/" + manifest.current + ".json");
  for (const [routeId, edgeId, recordId] of [
    ["proxmox-management", "console-request", "virt-proxmox-01-auth"],
    ["esxi-native", "esxi-exec", "virt-esxi-02"]
  ]) {
    const route = terrain[slug].routes.find(item => item.id === routeId);
    const edge = route.edges.find(item => item.id === edgeId);
    const record = edition.records.find(item => item.id === recordId);
    const evidence = recordEvidence(route, edge, record, lessons[slug]);
    assert.ok(evidence.relationship);
    assert.deepEqual(evidence.rows, [], recordId);
  }
});

test("every accepted record has graph access and supplemental observations never share an inferred path", () => {
  for (const [slug, lesson] of Object.entries(lessons)) {
    const location = "attack_chains/" + slug + "/";
    const manifest = json(location + "manifest.json");
    const edition = json(location + "editions/" + manifest.current + ".json");
    const records = new Map(edition.records.map(record => [record.id, record]));
    const surfaces = new Map(manifest.surfaces.map(surface => [surface.id, surface.label]));
    const main = terrain[slug].routes.flatMap(route => route.edges);
    const routes = observationRoutes(lesson, records, surfaces);
    const supplement = routes.flatMap(route => route.edges);
    assert.deepEqual(new Set([...main, ...supplement].flatMap(edge => edge.evidence)), new Set(records.keys()), slug);
    assert.ok(main.every(edge => lesson.instruction[edge.id]?.type && lesson.instruction[edge.id].why), slug);
    assert.ok(supplement.some(edge => edge.instruction.check), slug);
    for (const route of routes) {
      assert.equal(new Set(route.edges.map(edge => edge.id)).size, route.edges.length, route.id);
      assert.equal(new Set(route.edges.flatMap(edge => [edge.from, edge.to])).size, route.edges.length * 2, route.id);
      for (const edge of route.edges) {
        const [id] = edge.evidence;
        const record = records.get(id);
        assert.equal(routeRecords(edge, records, reportKey(record))[0], record);
        assert.equal(routeRecords(edge, records, JSON.stringify(["other", record.case])).length, 0);
        const binding = observedRelationship(record, edge.relationship);
        assert.ok(binding, id);
        const scoped = recordEvidence(route, edge, record, lesson);
        assert.equal(scoped.relationship, binding, id);
        assert.deepEqual(new Set(scoped.rows.map(row => row.id)), new Set(edge.surfaces), id);
        assert.ok(edge.surfaces.every(surface => surfaces.has(surface)), id);
        assert.ok(edge.instruction.why && edge.instruction.limit && !edge.result.startsWith("undefined"), id);
        assert.equal(edge.state === "sample-capability", route.id === "sample-observations", id);
        assert.equal(edge.id, "observation-" + id + "--" + edge.relationship);
        if (edge.state === "reported") assert.ok(scoped.rows.some(row => row.kind === "reported"), id);
        if (edge.state === "sample-capability") {
          assert.deepEqual(lensProjection(scoped.rows, edge).evidence.direct, {}, id);
        }
      }
    }
  }
});

test("compound ransomware observations keep recovery and external transfer producers separate", () => {
  const manifest = json("attack_chains/ransomware/manifest.json");
  const edition = json("attack_chains/ransomware/editions/" + manifest.current + ".json");
  const records = new Map(edition.records.map(record => [record.id, record]));
  const surfaces = new Map(manifest.surfaces.map(surface => [surface.id, surface.label]));
  const [route] = observationRoutes(lessons.ransomware, records, surfaces);
  const record = records.get("qi-power-02");
  const operations = route.edges.filter(edge => edge.evidence.includes(record.id));
  assert.deepEqual(operations.map(edge => edge.relationship), ["recovery-inhibition", "theft-extortion"]);
  assert.deepEqual(operations.map(edge => [...new Set(recordEvidence(route, edge, record, lessons.ransomware).rows.map(row => row.id))]),
    [["recovery"], ["transfer"]]);
});

test("direct catalog annotations target one evidence record at its exact graph interaction", () => {
  const inventory = Object.values(json("catalog_recent_research.json").pages).flat().filter(note => note.assessment === "direct");
  for (const note of inventory) {
    const {study, edition, id} = note.evidence;
    const location = "attack_chains/" + study + "/";
    const manifest = json(location + "manifest.json");
    assert.equal(edition, manifest.current);
    const lesson = lessons[study];
    const record = json(location + "editions/" + edition + ".json").records.find(item => item.id === id);
    const binding = lesson.annotationEdges[note.id];
    const main = terrain[study].routes.flatMap(route => route.edges.filter(edge =>
      edge.id === binding && edge.evidence.includes(id) && recordEvidence(route, edge, record, lesson).rows.length));
    const supplement = lesson.observations.filter(item => item.record === id && item.relationship === binding);
    assert.equal(main.length + supplement.length, 1, note.id);
  }
});
