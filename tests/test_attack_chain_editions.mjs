import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { selectComparison } from '../assets/js/attack-chain-editions.mjs';

const load = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const fixture = load('./fixtures/attack-chain-three-editions.json');
const real = {
  manifest: load('../_data/attack_chains/ransomware/manifest.json'),
  editions: Object.fromEntries(['2026-04-12', '2026-12-06-candidate'].map((id) => [
    id, load(`../_data/attack_chains/ransomware/editions/${id}.json`),
  ])),
};
const evaluate = (study, filters = {}) => selectComparison(study, {
  ...study.manifest.comparison.defaultPair, mode: 'rolling', ...filters,
});
const ids = (result) => result.records.map(({ record }) => record.id);

test('a third authored edition drives labels, subjects and independent denominators', () => {
  const rolling = evaluate(fixture);
  assert.equal(rolling.selected[1].title, 'Synthetic third edition C');
  assert.deepEqual(rolling.rows[0].cells.map((cell) => cell.membership.denominator), [2, 3]);
  assert(rolling.subjects.has('otter'));
  assert(rolling.subjects.has('rook'));
  const fixed = evaluate(fixture, { mode: 'fixed' });
  assert.deepEqual([...fixed.subjects.keys()], ['lark', 'ibis']);
  assert.deepEqual(fixed.rows[0].cells.map((cell) => cell.membership.denominator), [1, 2]);
  assert.deepEqual(ids(fixed), ['fixture-record']);
  assert(!evaluate(fixture, { earlier: 'edition-b' }).active);
  assert.match(evaluate(fixture, { earlier: 'edition-b' }).message, /incompatible windows/);
  assert(!evaluate(fixture, { earlier: 'edition-c', later: 'edition-a' }).active);
});

test('rolling context cannot become quantified membership and fixed scope excludes comparators', () => {
  const comparison = evaluate(real, { technique: 'T1486' });
  assert.equal(comparison.rows[0].cells[0].membership.denominator, 5);
  assert.equal(comparison.rows[0].cells[1].membership, null);
  assert(ids(comparison).includes('ak-web-02'));
  assert(!ids(evaluate(real, { mode: 'fixed', technique: 'T1486' })).includes('ak-web-02'));
  const unsupported = evaluate(fixture, { technique: 'T1001' });
  assert.equal(unsupported.rows[0].cells[0].membership, null);
});

test('surface and evidence type must match the same relationship and entry', () => {
  assert.deepEqual(ids(evaluate(fixture, { route: 'via-a', technique: 'T1000', surface: 'endpoint',
    evidenceKind: 'reported', subject: 'lark' })), ['fixture-record']);
  assert.deepEqual(ids(evaluate(fixture, { route: 'via-a', surface: 'storage' })), []);
  assert.deepEqual(ids(evaluate(fixture, { route: 'via-a', technique: 'T1001' })), []);
  assert.deepEqual(ids(evaluate(fixture, { surface: 'storage', evidenceKind: 'reported' })), []);
  assert.deepEqual(ids(evaluate(fixture, { surface: 'unsupported' })), []);
  assert.deepEqual(ids(evaluate(fixture, { route: 'via-a', subject: 'rook' })), []);
});

test('Qilin local endpoint observations cannot leak into attributed file-service route', () => {
  const context = { subject: 'qilin', technique: 'T1486', route: 'remote-file-encryption' };
  assert.deepEqual(ids(evaluate(real, { ...context, route: 'local-encryption',
    surface: 'endpoint', evidenceKind: 'potential' })), ['qi-power-01']);
  assert.deepEqual(ids(evaluate(real, { ...context, surface: 'endpoint', evidenceKind: 'potential' })), []);
  const matches = evaluate(real, { ...context, surface: 'file-service', evidenceKind: 'corroboration' });
  assert.deepEqual(ids(matches), ['qi-power-01']);
  assert.deepEqual(matches.rows[0].cells[1].evidence.map((entry) => entry.record.id), ids(matches));
  assert.deepEqual(matches.records[0].relations.map(({ relationship }) => relationship.route), [context.route]);
  assert.deepEqual(ids(evaluate(real, { ...context, surface: 'file-service', evidenceKind: 'reported' })), []);
});

test('reviewed detector filtering retrieves the exact state predicate only', () => {
  const result = evaluate(real, { route: 'protection-state', surface: 'service',
    evidenceKind: 'reviewed-detector', technique: 'T1489' });
  assert.deepEqual(ids(result), ['ak-post-01']);
  assert.deepEqual(result.rows[0].cells[1].evidence.map((item) => item.record.id), ['ak-post-01']);
  assert.equal(result.rows[0].cells[0].membership, null);
  assert.deepEqual(ids(evaluate(real, { route: 'theft-extortion', technique: 'T1486' })), []);
});
