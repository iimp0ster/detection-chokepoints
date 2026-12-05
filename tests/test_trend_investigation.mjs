import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import {relationshipsInView, trendPlacement} from "../assets/js/trend-investigation.mjs";

const projection = JSON.parse(readFileSync(new URL("../_data/trend_tradecraft.json", import.meta.url)));

test("ordered execution and injection never appear as parent-child ancestry", () => {
  for (const cases of Object.values(projection)) {
    for (const {edges} of cases) {
      assert.deepEqual(relationshipsInView(edges, "behavior"), edges);
      assert.deepEqual(relationshipsInView(edges, "process"), []);
      assert(relationshipsInView(edges, "placement").every(edge => edge.mapping || edge.state === "unresolved"));
    }
  }
  const spawn = {kind:"reported_process_spawn", state:"reported"};
  assert.deepEqual(relationshipsInView([spawn, {...spawn, state:"contextual"}], "process"), [spawn]);
});

test("case markers distinguish a catalog candidate from an unassigned boundary and an unknown outcome", () => {
  const mapped = projection.clickfix[1].edges.find(edge => edge.mapping);
  assert.equal(trendPlacement(mapped).mark, "C1");
  assert.match(trendPlacement(mapped).label, /Case applicability unverified/);
  const boundary = {...mapped, mapping: {...mapped.mapping, catalogCandidates: []}};
  assert.equal(trendPlacement(boundary).mark, "B1");
  assert.equal(trendPlacement({state:"unresolved"}).mark, "?");
  assert.equal(trendPlacement(projection.clickfix[0].edges.find(edge => edge.mapping)), null);
});
