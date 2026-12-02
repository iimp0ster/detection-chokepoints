import test from "node:test";
import assert from "node:assert/strict";
import {evidenceState, requestedExercise} from "../assets/js/chokepoint-exercise.mjs";
import {legacyExerciseDestination} from "../assets/js/container-escape-observed.mjs";

const needs = {
  lead: {process: "Observe a utility invocation."},
  relationship: {kernel: "Check the namespace operation."},
  outcome: {host: "Corroborate an effect."}
};

test("track potential visibility separately from outcome evidence", () => {
  const state = selected => evidenceState(needs, new Set(selected));
  assert.equal(state([]).visibility, "missing");
  assert.equal(state(["other"]).visibility, "missing");
  assert.equal(state(["kernel"]).groups.lead.complete, false);
  assert.equal(state(["process"]).groups.lead.complete, true);
  assert.equal(state(["process", "kernel"]).visibility, "partial");
  assert.equal(state(["process", "kernel", "host"]).visibility, "relevant");
  assert.equal(state(["process", "kernel", "host"]).outcomeUnverified, true);
});

test("choose Learn, Explore and explicit modes by supported catalog URLs", () => {
  const ids = new Set(["docker", "namespace"]);
  const url = route => new URL("https://example.test/catalog/" + route);
  assert.equal(requestedExercise(url(""), ids).mode, "learn");
  assert.deepEqual(requestedExercise(url("?variation=docker"), ids),
    {procedure: "docker", mode: "explore", scrollToExercise: false});
  assert.deepEqual(requestedExercise(url("?mode=learn#exercise-namespace"), ids),
    {procedure: "namespace", mode: "learn", scrollToExercise: true});
  assert.deepEqual(requestedExercise(url("?variation=unknown#exercise-namespace"), ids),
    {procedure: "namespace", mode: "explore", scrollToExercise: true});
});

test("bridge preserves legacy parameters and recognized procedure fragments", () => {
  const ids = new Set(["docker", "namespace"]);
  const legacy = route => new URL("https://example.test/site/lens-explorer/container-escape/" + route);
  const target = "/site/chokepoints/container-escape-variations/";
  const resolve = route => legacyExerciseDestination(legacy(route), target, ids);
  assert.equal(resolve("").destination.pathname, target);
  assert.equal(resolve("").destination.hash, "#interactive-chokepoint-exercise");
  assert.equal(resolve("?variation=namespace&ref=bookmark").destination.href,
    "https://example.test" + target + "?variation=namespace&ref=bookmark&mode=explore#exercise-namespace");
  assert.equal(resolve("#path-docker").destination.searchParams.get("variation"), "docker");
  assert.equal(resolve("?objective=historical&route=retired").notice, "retired");
  assert.equal(resolve("?variation=unknown").notice, "unknown");
});
