import assert from "node:assert/strict";
import {test} from "node:test";
import {artifactApplicability, requirementStatus} from "../assets/js/catalog-terrain.mjs";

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
