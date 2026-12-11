import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {directMappingFits, investigationContexts} from "../assets/js/ransomware-investigation.mjs";

const read = path => JSON.parse(readFileSync(new URL("../_data/" + path, import.meta.url)));
const projected = read("ransomware_investigation.json");
const terrain = read("attack_chain_terrain.json").ransomware;
const lesson = read("attack_chain_learning.json").ransomware;
const edition = read("attack_chains/ransomware/editions/2026-12-06-candidate.json");
const manifest = read("attack_chains/ransomware/manifest.json");
const records = new Map(edition.records.map(record => [record.id, record]));
const surfaces = new Map(manifest.surfaces.map(surface => [surface.id, surface.label]));
const views = investigationContexts(projected, terrain, lesson, records, surfaces);

test("investigation selector preserves modeled routes and all historical evidence records", () => {
  for (const route of terrain.routes) assert.ok(views.has(route.id), route.id);
  assert.equal(new Set(projected.map(profile => profile.id)).size, projected.length);
  for (const observation of lesson.observations) {
    assert.ok(views.has(observation.record + "/" + observation.relationship));
  }
  const references = new Set([...views.values()].flatMap(view => view.rows.flatMap(row => row.records)));
  assert.deepEqual(references, new Set(records.keys()));
});

test("each investigator selection binds a record and exact accepted relationship", () => {
  for (const profile of views.values()) {
    assert.equal(new Set(profile.rows.map(row => row.id)).size, profile.rows.length, profile.id);
    for (const row of profile.rows) {
      for (const id of row.records) {
        assert.ok(records.get(id).relationships.some(item => (item.id || item.route) === profile.relationship),
          [profile.id, row.id, id].join("/"));
      }
      for (const key of ["operation", "attribution", "outcome"]) assert.ok(row[key] && !row[key].includes("undefined"));
    }
  }
});

test("candidate, sample and reported lineage remain distinct", () => {
  const share = views.get("share-encrypt");
  assert.equal(share.basis, "Modeled route");
  assert.deepEqual(share.rows.map(row => row.basis),
    ["Candidate telemetry", "Candidate telemetry", "Required corroboration"]);
  assert.equal(views.get("ak-web-02/remote-file-encryption").view, "session");
  const process = views.get("ak-boot-02/local-encryption");
  assert.deepEqual(process.children.map(child => child.relation), ["Reported spawn relationship"]);
  assert.ok(process.children[0].note.includes("count"));
  assert.equal(views.get("ge-hnt-01/remote-execution").parent.relation, "Reported launch through");
  assert.equal(views.get("ak-post-03/local-encryption").children, undefined);
  assert.equal(views.get("qi-sample-01/protection-state").basis, "Sample capability");
});

test("a registration mapping stays off the action and destination process observation", () => {
  const profile = views.get("inc-hnt-01/remote-execution");
  const [registration, process] = profile.rows;
  const annotation = "scheduled-task-job-scheduled-task--inc-hnt-01";
  assert.ok(directMappingFits(profile, registration, annotation, lesson));
  assert.ok(!directMappingFits(profile, process, annotation, lesson));
  assert.ok(!directMappingFits({...profile, relationship: "local-encryption"}, registration, annotation, lesson));
});
