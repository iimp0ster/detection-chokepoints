import assert from "node:assert/strict";
import test from "node:test";
import {linksFor, relationshipGrade, investigationView} from "../assets/js/catalog-applied-evidence.mjs";

const testCase = {mappings: [
  {route: "a", relationship: "same", grade: "reported"},
  {route: "b", relationship: "same", grade: "context"}
]};

test("case markings cannot travel to another selected relationship or route", () => {
  assert.equal(relationshipGrade(testCase, "same", "a"), "reported");
  assert.equal(relationshipGrade(testCase, "same", "b"), "context");
  assert.equal(relationshipGrade(testCase, "same", "c"), undefined);
  assert.deepEqual(linksFor(testCase, "different", "a"), []);
  assert.equal(relationshipGrade(null, "same", "a"), undefined);
});

test("independent investigation has no canonical membership or artifact placement", () => {
  const applied = {investigations: [{
    id: "health", label: "Inspect health", actor: "Facility", resource: "Sensor state", component: "Collection",
    interface: "Service console", claim: "Compare scoped status", limit: "Cause unresolved"
  }]};
  const view = investigationView(applied, {investigation: "health"});
  assert.equal(view.edge.id, "investigation-health");
  assert.equal(view.edge.kind, "modeled-observation");
  assert.equal(view.edge.placement, undefined);
  assert.deepEqual(view.edge.evidence, {});
  assert.equal(investigationView(applied, {investigation: "different"}), null);
});
