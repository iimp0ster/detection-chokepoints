import {guideLead} from "../assets/js/catalog-lens.mjs";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";

import {graphComponents, layeredPositions, reserveBypassLanes} from "../assets/js/behavior-graph.mjs";
import {projectTrace} from "../assets/js/lens-graph.mjs";
import {describeLens, evidenceMatrix, investigationPlan, placementFor, traceVisibility} from "../assets/js/lens-evidence.mjs";

const profiles = JSON.parse(readFileSync(new URL("../_data/catalog_lenses_generated.json", import.meta.url)));

test("projects branches and isolated evidence groups without inventing process ancestry", () => {
  const profile = profiles["ssh-land-and-run"];
  const nodes = profile.nodes.map(node => ({...node, name: node.label}));
  const extraNodes = [{id: "related-service", type: "application"}, {id: "outside-session", type: "context"}];
  const extraEdge = {id: "other-evidence", from: "related-service", to: "outside-session", group: "separate",
    kind: "session_correlation", state: "unresolved"};
  const trace = projectTrace([...nodes, ...extraNodes], [...profile.edges, extraEdge], profile.groups);
  const components = graphComponents(trace);

  assert.deepEqual(components.map(group => group.edges.length), [4, 1]);
  const file = components[0].nodes.find(node => node.id === "staged-file");
  assert.equal(file.links.filter(edge => edge.from === file).length, 3);
  assert.ok(trace.every(edge => edge.kind !== "reported_process_spawn"));
  const narrow = layeredPositions(components[0], 212, true, false, true);
  assert.equal(narrow.staggered, true);
  assert.equal(new Set([...narrow.positions.values()].map(box => box.y)).size, components[0].nodes.length);
});

test("catalog matrix and lens labels share the role mappings", () => {
  const profile = profiles["ssh-land-and-run"];
  const edge = profile.edges.find(item => item.id === "scheduled-run");
  const matrix = evidenceMatrix(edge, profile.telemetry);
  assert.deepEqual(matrix.map(row => row.roles.map(role => role.role)), [["relationship"], []]);
  assert.equal(describeLens(edge, new Set()).visibility, "missing");
  assert.equal(describeLens(edge, new Set(["exec-audit"])).visibility, "missing");
  assert.equal(describeLens(edge, new Set(["file-audit"])).visibility, "partial");
  assert.equal(edge.state, "unresolved");
});

test("lens availability leaves scenario identities and relationship evidence status intact", () => {
  for (const profile of Object.values(profiles).filter(profile => profile.edges)) {
    const trace = projectTrace(profile.nodes, profile.edges, profile.groups);
    const original = trace.map(edge => [edge.id, edge.kind, edge.state, edge.from.id, edge.to.id]);
    const lenses = Object.keys(profile.telemetry);
    for (let mask = 0; mask < 2 ** lenses.length; mask++) {
      for (const edge of trace) {
        const available = new Set(lenses.filter((_, index) => mask & (1 << index)));
        assert.equal(Object.hasOwn(describeLens(edge, available), "confirmed"), false);
      }
    }
    assert.deepEqual(trace.map(edge => [edge.id, edge.kind, edge.state, edge.from.id, edge.to.id]), original);
  }
});

test("a process export remains one selected source across lead and corroboration roles", () => {
  const profile = profiles["ssh-land-and-run"];
  const edge = profile.edges.find(item => item.id === "direct-run");
  const plan = investigationPlan(evidenceMatrix(edge, profile.telemetry).map(row => ({
    ...row, roles: row.roles.map(role => ({...role, available: row.source === "exec-audit"}))
  })));
  assert.deepEqual(plan.direct.selected.map(entry => entry.id), ["exec-audit"]);
  assert.deepEqual(plan.relationship.selected.map(entry => entry.id), ["exec-audit"]);
  assert.deepEqual(plan.relationship.missing.map(entry => entry.id), ["file-audit"]);
  assert.equal(new Set([...plan.direct.selected, ...plan.relationship.selected].map(entry => entry.id)).size, 1);
  assert.deepEqual(plan.outcome.selected, []);
});

test("placement labels distinguish reviewed detectors, unassigned boundaries and gaps", () => {
  assert.equal(placementFor("contextual", "module-load", true).mark, "C1");
  assert.equal(placementFor("contextual", "module-load", false).mark, "B1");
  assert.equal(placementFor("unresolved", "module-load", true).mark, "?");
  assert.equal(placementFor("contextual", null, true).mark, "C1");
  assert.equal(placementFor("contextual", null, false), null);
});

test("supporting visibility does not promote a direct observation or an outcome", () => {
  assert.deepEqual(traceVisibility(false, true), {
    visibility: "partial", mark: "◐", label: "Supporting source selected"
  });
  assert.equal(traceVisibility(false, false).visibility, "missing");
  assert.equal(traceVisibility(true, false).visibility, "relevant");
});

test("Learn offers alternative direct sources for a lead", () => {
  const dll = profiles["trusted-binary-dll-sideloading"];
  const matrix = evidenceMatrix(dll.edges[0], dll.telemetry);
  assert.equal(guideLead(matrix, dll.telemetry), "For an initial lead, try Sysmon image load or EDR module load.");
  const edrOnly = matrix.map(row => ({
    ...row, roles: row.roles.map(role => ({...role, available: row.source === "edr-module"}))
  }));
  assert.match(guideLead(edrOnly, dll.telemetry), /EDR can record the process–module pair/);
});

test("skipping an optional rank reserves a route and a label slot outside the adjacent trace", () => {
  const [entry, lookup, result] = ["entry", "lookup", "result"].map(id => ({id}));
  const [intoLookup, fromLookup, bypass] = [[entry, lookup], [lookup, result], [entry, result]]
    .map(([from, to]) => ({from, to}));
  const component = {nodes: [entry, lookup, result], edges: [intoLookup, fromLookup, bypass]};
  for (const [width, vertical] of [[208, true], [810, false]]) {
    const geometry = layeredPositions(component, width, vertical, false, false, true);
    const nodeStackHeight = geometry.height;
    const targetY = geometry.positions.get(result).y;
    const layout = reserveBypassLanes(component, geometry, width, vertical);
    assert.deepEqual([...layout.keys()], [bypass]);
    assert.ok(geometry.height > nodeStackHeight);
    if (vertical) {
      assert.ok(geometry.positions.get(result).y > targetY);
      assert.ok(geometry.positions.get(result).bypassLabelsAbove > 0);
      for (const box of geometry.positions.values()) assert.ok(box.x + box.w + 10 < layout.get(bypass).rail);
    } else {
      assert.equal(geometry.positions.get(result).y, targetY);
      assert.ok(layout.get(bypass).rail > nodeStackHeight);
    }
  }
});
