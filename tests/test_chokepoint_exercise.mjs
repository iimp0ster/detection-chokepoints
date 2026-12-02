import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {corroborationStage, evidenceState, guideNavigation, guideStages, requestedExercise} from "../assets/js/chokepoint-exercise.mjs";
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

test("guided navigation and announcement count follow stage insertions and removals", () => {
  const inserted = [...guideStages.slice(0, 2), {present: () => ({title: "Review records"})}, ...guideStages.slice(2)];
  const removed = guideStages.filter(stage => !stage.requiresEdge);
  for (const stages of [guideStages, inserted, removed]) {
    const forward = [];
    let index = 0;
    while (index !== null) {
      const nav = guideNavigation(stages, index);
      forward.push(nav.stage);
      assert.equal(nav.progress, "Step " + forward.length + " of " + stages.length);
      assert.equal(nav.previous, index === 0 ? null : index - 1);
      index = nav.next;
    }
    assert.deepEqual(forward, stages);
    const reverse = [];
    index = stages.length - 1;
    while (index !== null) {
      const nav = guideNavigation(stages, index);
      reverse.push(nav.stage);
      index = nav.previous;
    }
    assert.deepEqual(reverse, [...stages].reverse());
  }
});

test("lead-only selected items follow the next mapped interaction", () => {
  const selection = {type: "node", key: "node:utility", evidenceNeeds: {lead: needs.lead}};
  const next = {type: "edge", key: "edge:request", name: "Request host namespace entry", evidenceNeeds: needs};
  const telemetry = {process: {label: "Process execution"}, kernel: {label: "Kernel operations"},
    host: {label: "Host evidence"}};
  const guidance = selected => corroborationStage({selection, sequence: [selection, next], telemetry,
    selectedLenses: new Set(selected)});
  assert.equal(guidance([]).title, "Follow the detection lead");
  assert.equal(guidance([]).follow, next);
  assert.match(guidance([]).copy, /Process execution.*utility invocation/);
  assert.doesNotMatch(guidance([]).feedback, /add a corroborating source/i);
  assert.notEqual(guidance(["process"]).feedback, guidance([]).feedback);
});

test("corroboration feedback changes independently as relationship and outcome sources change", () => {
  const selection = {type: "edge", key: "edge:request", evidenceNeeds: needs};
  const telemetry = {process: {label: "Process execution"}, kernel: {label: "Kernel operations"},
    host: {label: "Host evidence"}};
  const guidance = selected => corroborationStage({selection, sequence: [selection], telemetry,
    selectedLenses: new Set(selected)});
  assert.match(guidance(["process"]).feedback, /Look for Kernel operations/);
  assert.match(guidance(["process", "kernel"]).feedback, /Kernel operations could help check the relationship/);
  assert.match(guidance(["process", "kernel"]).feedback, /Look for Host evidence/);
  assert.match(guidance(["process", "kernel", "host"]).feedback, /Host evidence could help check the outcome/);
  assert.match(guidance(["process", "kernel", "host"]).feedback, /outcome in this exercise stays unverified/);
});

test("the built model supports every item across all 32 telemetry combinations", () => {
  const generated = readFileSync(new URL("../_data/chokepoint_exercises_generated.json", import.meta.url), "utf8");
  const profile = JSON.parse(generated)["container-escape-variations"];
  const telemetry = Object.keys(profile.telemetry);
  const items = profile.procedures.flatMap(procedure => [...procedure.nodes, ...procedure.edges]);
  assert.equal(profile.procedures.length, 4);
  assert.equal(telemetry.length, 5);
  assert.equal(items.length, 22);
  for (let mask = 0; mask < 2 ** telemetry.length; mask += 1) {
    const selected = new Set(telemetry.filter((lens, index) => mask & (1 << index)));
    for (const item of items) {
      const required = new Set(Object.values(item.evidenceNeeds).flatMap(Object.keys));
      const matched = [...selected].filter(lens => required.has(lens)).length;
      const expected = matched === 0 ? "missing" : matched === required.size ? "relevant" : "partial";
      const state = evidenceState(item.evidenceNeeds, selected);
      assert.equal(state.visibility, expected, item.id + " lenses " + mask);
      assert.equal(state.outcomeUnverified, Object.hasOwn(item.evidenceNeeds, "outcome"));
    }
  }
});
