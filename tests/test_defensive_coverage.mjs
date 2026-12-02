import test from 'node:test';
import assert from 'node:assert/strict';
import {missingEvidence} from '../assets/js/defensive-coverage.mjs';

test('evidence alternatives are OR between complete groups and AND within one group', () => {
  const alternatives = [['job', 'dest'], ['proc', 'file', 'dest']];
  assert.deepEqual(missingEvidence(alternatives,new Set(['job'])), ['dest']);
  assert.deepEqual(missingEvidence(alternatives,new Set(['dest','proc','file'])), []);
  assert.deepEqual(missingEvidence(alternatives,new Set(['proc','dest'])), ['job']);
  assert.equal(missingEvidence([],new Set(['job','dest'])), null);
});
