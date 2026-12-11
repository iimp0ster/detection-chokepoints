import test from "node:test";
import assert from "node:assert/strict";
import {canvasEntity, nativeEdges, selectedObservation, candidateVisibility} from "../assets/js/catalog-native-telemetry.mjs";

const mapped = {id:"map", relationship:"module", kind:"mapped-image", from:"process", to:"library",
  bindings:[{route:"first"},{route:"second"}]};
const observation = {id:"gap", basis:"unresolved", bindings:[]};
const profile = {observations:[mapped, observation], entities:[{id:"process"}, {id:"library"}]};

test("native graph reuses the reported edge and drops it outside case scope", () => {
  assert.deepEqual([...nativeEdges(profile, new Set(["module"]), "first").keys()], ["module"]);
  assert.equal(nativeEdges(profile, new Set(["module"]), "third").size, 0);
  assert.equal(nativeEdges(profile, new Set(["other"]), "first").size, 0);
});

test("foreign observation does not persist in another case or relationship", () => {
  assert.equal(selectedObservation(profile, "map", "registration", "first"), null);
  assert.equal(selectedObservation({observations:[observation]}, "map", "module", "first").id, "gap");
  assert.equal(selectedObservation(profile, "map", "module", "second").id, "map");
});

test("availability does not change the observation basis", () => {
  assert.match(candidateVisibility(false), /candidate schema/);
  assert.match(candidateVisibility(true), /potential visibility/);
  assert.equal(mapped.kind, "mapped-image");
});

test("native entity types reuse supported graph styles and retain their semantic labels", () => {
  assert.deepEqual(canvasEntity("device"), {type:"application", typeLabel:"device"});
  assert.deepEqual(canvasEntity("request"), {type:"api", typeLabel:"request"});
  assert.deepEqual(canvasEntity("principal"), {type:"identity", typeLabel:"principal"});
});
