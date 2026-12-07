import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { selectComparison } from '../assets/js/attack-chain-editions.mjs';

const load = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8'));
const study = (name) => {
  const data = `../_data/attack_chains/${name}/`;
  const manifest = load(`${data}manifest.json`);
  const editions = Object.fromEntries(manifest.sequence.map((id) => [id, load(`${data}editions/${id}.json`)]));
  return { manifest, editions };
};
const selection = (series, filter) => selectComparison(series, {
  ...series.manifest.comparison.defaultPair, mode: 'rolling', ...filter,
});
const ids = (series, filter) => selection(series, filter).records.map(({ record }) => record.id);
const reported = { evidenceKind: 'reported' };

test('Vidar targeting and archive staging cannot confirm transfer or actual secret retrieval', () => {
  const series = study('infostealers');
  const vidar = { subject: 'vidar', route: 'windows-collection' };
  assert.deepEqual(ids(series, { ...vidar, surface: 'browser-targeting', ...reported }), ['steal-vidar-02']);
  assert.deepEqual(ids(series, { ...vidar, surface: 'archive-staging', ...reported }), ['steal-vidar-02-archive']);
  assert.deepEqual(ids(series, { ...vidar, surface: 'transfer', ...reported }), []);
  assert.deepEqual(ids(series, { ...vidar, surface: 'secret-result', ...reported }), []);
  assert.deepEqual(ids(series, { ...vidar, technique: 'T1041', surface: 'archive-staging', ...reported }), []);
  assert.deepEqual(ids(series, { ...vidar, surface: 'transfer', evidenceKind: 'corroboration' }),
    ['steal-vidar-02-archive', 'steal-vidar-02-transfer']);
});

test('host admission, execution, and impact reporting cannot confirm encryption effects', () => {
  const series = study('hypervisor-compromise');
  assert.deepEqual(ids(series, { surface: 'host-admission', ...reported }), ['virt-esxi-02']);
  assert.deepEqual(ids(series, { surface: 'host-execution', ...reported }),
    ['virt-esxi-02-exec', 'virt-proxmox-01-exec']);
  assert.deepEqual(ids(series, { surface: 'host-execution', technique: 'T1486', ...reported }), []);
  assert.deepEqual(ids(series, { surface: 'encryption-effect', ...reported }), []);
  assert.deepEqual(ids(series, { surface: 'datastore-overwrite', ...reported }), ['virt-esxi-effect-01']);
  assert.deepEqual(ids(series, { surface: 'impact-report', ...reported }), ['virt-proxmox-01-effect']);
});

test('device registration, MFA methods, and mailbox activity cannot substitute for each other', () => {
  const identity = study('identity-domination');
  assert.deepEqual(ids(identity, { technique: 'T1098.005', surface: 'device-registration', ...reported }),
    ['id-replay-02']);
  assert.deepEqual(ids(identity, { technique: 'T1098.005', surface: 'key-state', ...reported }), []);
  assert.deepEqual(ids(identity, { technique: 'T1098.005', surface: 'workload-action', ...reported }), []);
  assert.deepEqual(ids(identity, { surface: 'key-state', ...reported }), ['id-replay-02-mfa']);
  assert.deepEqual(ids(identity, { surface: 'authenticator-registration', ...reported }), ['id-replay-02-mfa-add']);
  assert.deepEqual(ids(identity, { surface: 'mailbox-rule', ...reported }), ['id-replay-02-inbox']);
  assert.deepEqual(ids(identity, { surface: 'workload-action', ...reported }), ['id-replay-02-send']);
  assert.deepEqual(ids(identity, { surface: 'policy-definition', ...reported }), ['id-payload-02']);
  assert.deepEqual(ids(identity, { surface: 'policy-linkage', ...reported }), ['id-payload-02-link']);
  assert.deepEqual(ids(identity, { surface: 'policy-application', ...reported }), ['id-payload-02-apply']);
  assert.deepEqual(ids(identity, { surface: 'endpoint-state', ...reported }), ['id-payload-02-effect']);
});

test('relay attribution and denied replay attempts cannot confirm grant issuance or token acceptance', () => {
  const series = study('aitm');
  assert.deepEqual(ids(series, { route: 'relay-session', surface: 'relay-attribution', ...reported }), ['aitm-knight-01']);
  assert.deepEqual(ids(series, { surface: 'grant-issuance', ...reported }), []);
  assert.deepEqual(ids(series, { surface: 'token-request', ...reported }), ['aitm-knight-02']);
  assert.deepEqual(ids(series, { surface: 'token-acceptance', ...reported }),
    ['aitm-knight-02-signin', 'aitm-device-01']);
});

test('four contemporary editions keep qualitative comparisons and unknown contemporary coverage', () => {
  for (const slug of ['aitm', 'infostealers', 'hypervisor-compromise', 'identity-domination']) {
    const series = study(slug);
    const rolling = selection(series, {});
    const candidate = series.editions[series.manifest.current];
    assert.equal(candidate.membershipCoverage, null);
    assert.equal(series.manifest.current, series.manifest.published);
    assert.ok(rolling.active && rolling.records.length);
    assert.ok(rolling.rows.every((row) => row.cells[1].membership === null));
    assert.equal(selection(series, { mode: 'fixed' }).active, false);
    for (const record of candidate.records) {
      assert.equal(record.relationships.length, 1, record.id);
      assert.ok(record.procedure.principalOrProcess && record.procedure.nativeTelemetry.length, record.id);
      assert.ok(record.locator && record.procedure.independentOutcome, record.id);
    }
  }
});
