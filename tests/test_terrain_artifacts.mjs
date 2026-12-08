import assert from "node:assert/strict";
import {test} from "node:test";
import {artifactApplicability, evidenceSourceState, matchesLocalCheck, placementDisclosures, requirementStatus} from "../assets/js/catalog-terrain.mjs";

test("an alternative bundle can cover an observation while the pinned predicate still needs translation", () => {
  const binding = {matchingSurfaces: ["sysmon-image", "forwarded-image"], alternativeSurfaces: ["edr-module"]};
  const placement = {bundles: [["sysmon-image"], ["edr-module"]]};
  const selected = new Set(["edr-module"]);
  assert.deepEqual(requirementStatus(placement, selected).map(row => row.missing), [["sysmon-image"], []]);
  assert.match(artifactApplicability(binding, selected), /Translate the provider schema/);
  assert.match(artifactApplicability(binding, new Set(["unrelated"])), /unavailable/);
  assert.match(artifactApplicability(binding, new Set(["sysmon-image", "forwarded-image"])), /still need verification/);
});

test("a partial join leaves its other evidence requirement open", () => {
  const bundles = [["file", "request"]];
  assert.deepEqual(requirementStatus({bundles}, new Set(["file"]))[0].missing, ["request"]);
  assert.deepEqual(bundles, [["file", "request"]]);
});

test("source selection distinguishes incomplete coverage, documented combinations and unknown requirements", () => {
  const placement = {bundles: [["file", "request"], ["combined"]]};
  const assess = available => evidenceSourceState(requirementStatus(placement, new Set(available))).label;
  assert.equal(assess([]), "Coverage incomplete");
  assert.equal(assess(["file"]), "Coverage incomplete");
  assert.equal(assess(["file", "request"]), "Candidate source set selected");
  assert.equal(assess(["combined"]), "Candidate source set selected");
  assert.equal(evidenceSourceState([]).label, "Evidence requirements unresolved");
});

test("local evidence checks bind to the selected relationship, placement and claim together", () => {
  const edge = {id: "read", placement: {id: "placement", claimId: "result"}};
  const check = {relationship: "read", placement: "placement", claim: "result"};
  assert.equal(matchesLocalCheck(check, edge), true);
  for (const key of Object.keys(check)) {
    assert.equal(matchesLocalCheck({...check, [key]: "other"}, edge), false);
  }
  assert.equal(matchesLocalCheck(null, edge), false);
});

test("assumptions require an exact operation, relationship, placement, claim and artifact match", () => {
  const edge = {id: "read", placement: {id: "place-read", claimId: "claim-read"}};
  const scope = {operation: "read-resource", relationship: "read", placement: "place-read", claim: "claim-read"};
  const focal = {...scope, artifact: null};
  const bound = {...scope, artifact: "artifact"};
  const drift = Object.keys(scope).map(key => ({...scope, [key]: "wrong", artifact: null}));
  const records = [focal, bound, ...drift];
  assert.deepEqual(placementDisclosures(records, "read-resource", edge), [focal]);
  assert.deepEqual(placementDisclosures(records, "read-resource", edge, "artifact"), [bound]);
  assert.deepEqual(placementDisclosures(records, "read-resource", edge, "other"), []);
});
