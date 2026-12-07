import test from "node:test";
import assert from "node:assert/strict";
import {overlapCounts, wantedRelationships} from "../assets/js/campaign-routes.mjs";

test("a filtered corpus count retains the selected denominator and unknown membership", () => {
  assert.deepEqual(overlapCounts(new Set(["a", "b"]), new Set(["a", "c"])), {selected:2, documented:1});
  assert.deepEqual(overlapCounts(new Set(), new Set(["a"])), {selected:0, documented:0});
});

test("selection keeps optional context independent from required edges", () => {
  const model = {context:["stop"]};
  const route = {steps:["write","result"]};
  assert.deepEqual(wantedRelationships(model, route), ["write","result"]);
  assert.deepEqual(wantedRelationships(model), ["stop"]);
});
