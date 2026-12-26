import test from 'node:test';
import assert from 'node:assert/strict';
import { isUbuntuEvidenceRecord, mergeUbuntuEvidence, ubuntuEvidenceKey } from '../src/services/ubuntuEvidence.ts';
import { validateGrypeFile, buildUnverifiedRowsFromGrype } from '../src/services/fileValidation.ts';
import { lookupUbuntuEvidence } from '../../publishers/ubuntu/js/ubuntu-evidence.js';

const args = { cve: 'CVE-2023-0286', packageName: 'libssl3', packageVersion: '3.0.2-0ubuntu1.7', release: 'jammy' };
const fixture = overrides => ({ ...lookupUbuntuEvidence(args), ...overrides });
const row = overrides => ({
  id: 'finding', cveId: args.cve, packageName: args.packageName, packageVersion: args.packageVersion,
  packageType: 'deb', distribution: { name: 'ubuntu', version: '22.04' }, severity: 'High',
  publisherEvidence: { publisherLabel: 'Pending discovery', formatLabel: 'Not queried', statementSummary: 'pending', isConnected: false },
  integrityStatus: 'not_verified', applicabilityStatus: 'pending', explanation: 'local finding', isPreviewMock: false,
  ...overrides,
});

test('validates both actual fixture hits and misses without claiming verification or applicability', () => {
  const hit = fixture();
  const miss = lookupUbuntuEvidence({ ...args, release: 'noble' });
  assert.equal(isUbuntuEvidenceRecord(hit), true);
  assert.equal(isUbuntuEvidenceRecord(miss), true);
  const results = mergeUbuntuEvidence([], [miss]);
  assert.equal(results[0].integrityStatus, 'not_verified');
  assert.equal(results[0].applicabilityStatus, 'pending');
  assert.match(results[0].publisherEvidence.statementSummary, /not a not_affected verdict/);
});

test('every required field is required', () => {
  for (const key of Object.keys(fixture()).filter(k => !['sourcePackage', 'affectedPackages'].includes(k))) {
    const record = fixture(); delete record[key];
    assert.equal(isUbuntuEvidenceRecord(record), false, `missing ${key}`);
  }
});

test('rejects malformed values, inconsistent hits/misses, unsafe provenance and additional properties', () => {
  const invalid = {
    schema: 'other', publisherId: 'supplier', publisherName: '', dataSource: 'live', dataSourceNote: '',
    cryptographicallyVerified: true, found: 'true', evidenceStatus: 'not_found_in_fixture',
    cve: 'CVE-invalid', packageName: '<script>', packageVersion: 'bad version', ubuntuRelease: 'unknown',
    fixedVersion: null, advisoryId: null, sourceUrl: 'javascript:alert(1)', retrievedAt: '2026-02-30T00:00:00.000Z',
    summary: {}, sourcePackage: 'bad name', affectedPackages: ['libssl3', 9], extra: true,
  };
  for (const [key, value] of Object.entries(invalid)) {
    assert.equal(isUbuntuEvidenceRecord(fixture({ [key]: value })), false, key);
  }
  for (const affectedPackages of [[], ['openssl'], ['libssl3', 'libssl3']]) {
    assert.equal(isUbuntuEvidenceRecord(fixture({ affectedPackages })), false);
  }
  assert.equal(isUbuntuEvidenceRecord(fixture({ sourceUrl: 'https://ubuntu.com.evil/security/notices/USN-5844-1' })), false);
  const miss = lookupUbuntuEvidence({ ...args, release: 'noble' });
  for (const [key, value] of [['fixedVersion', '1.0'], ['sourcePackage', 'openssl'], ['advisoryId', 'USN-1-1'], ['sourceUrl', 'https://ubuntu.com'], ['affectedPackages', ['libssl3']]]) {
    assert.equal(isUbuntuEvidenceRecord({ ...miss, [key]: value }), false, `miss with ${key}`);
  }
});

test('identity separates requested version, release, CVE and package; release aliases normalize', () => {
  const a = fixture();
  for (const variant of [fixture({ packageVersion: null }), fixture({ packageVersion: '3.0.2-0ubuntu1.8' }),
    fixture({ ubuntuRelease: '24.04 LTS (noble)' }), fixture({ cve: 'CVE-2023-38545' }), fixture({ packageName: 'openssl' })]) {
    assert.notEqual(ubuntuEvidenceKey(a), ubuntuEvidenceKey(variant));
  }
  assert.equal(ubuntuEvidenceKey(a), ubuntuEvidenceKey(fixture({ ubuntuRelease: 'jammy' })));
  assert.deepEqual(JSON.parse(ubuntuEvidenceKey(a)).slice(0, 3), ['ubuntu', 'deb', 'ubuntu']);
});

test('only exact package context merges and the security verdict stays pending', () => {
  const original = row(); const record = fixture();
  const results = mergeUbuntuEvidence([original], [record]);
  assert.equal(results.length, 1);
  assert.equal(results[0].publisherEvidence.isConnected, true);
  assert.equal(results[0].integrityStatus, 'not_verified');
  assert.equal(results[0].applicabilityStatus, 'pending');
  assert.equal(original.publisherEvidence.isConnected, false);
  assert.equal(mergeUbuntuEvidence([row({ distribution: { name: 'Ubuntu', version: 'jammy' } })], [record]).length, 1);
});

for (const [name, override] of Object.entries({
  'different CVE': { cveId: 'CVE-2023-38545' },
  'sibling binary': { packageName: 'openssl' },
  'different version': { packageVersion: '3.0.2-0ubuntu1.8' },
  'different ecosystem': { packageType: 'npm' },
  'unknown ecosystem': { packageType: null },
  'different distro': { distribution: { name: 'debian', version: '22.04' } },
  'different release': { distribution: { name: 'ubuntu', version: '24.04' } },
  'unknown release': { distribution: { name: 'ubuntu', version: '' } },
  'missing distro': { distribution: null },
})) {
  test(`does not merge ${name}; retains evidence separately`, () => {
    const original = row(override); const result = mergeUbuntuEvidence([original], [fixture()]);
    assert.equal(result.length, 2); assert.equal(result[0], original);
    assert.equal(result[1].packageType, 'deb'); assert.equal(result[1].applicabilityStatus, 'pending');
  });
}

test('unspecified requested version never merges into a versioned scanner finding', () => {
  const results = mergeUbuntuEvidence([row()], [fixture({ packageVersion: null })]);
  assert.equal(results.length, 2); assert.equal(results[0].publisherEvidence.isConnected, false);
});

test('different requested versions remain distinct rows with distinct identities', () => {
  const records = [fixture(), fixture({ packageVersion: '3.0.2-0ubuntu1.8' })];
  const result = mergeUbuntuEvidence([], records);
  assert.equal(result.length, 2); assert.notEqual(result[0].id, result[1].id);
  const merged = mergeUbuntuEvidence([row(), row({ id: 'second', packageVersion: '3.0.2-0ubuntu1.8' })], records);
  assert.equal(merged.length, 2); assert.ok(merged.every(r => r.publisherEvidence.isConnected));
});

test('never replaces another source even when its evidence is unverified', () => {
  for (const isConnected of [true, false]) {
    const original = row({ publisherEvidence: { publisherLabel: 'Another source', formatLabel: 'unverified', statementSummary: 'original', isConnected } });
    const results = mergeUbuntuEvidence([original], [fixture()]);
    assert.equal(results[0], original); assert.equal(results.length, 2);
  }
});

test('Grype intake carries report distro context through to matching; missing context stays unknown', async () => {
  for (const distro of [{ name: 'ubuntu', version: '22.04' }, undefined]) {
    const document = { distro, matches: [{ vulnerability: { id: args.cve, severity: 'High' }, artifact: { name: args.packageName, version: args.packageVersion, type: 'deb' } }] };
    const file = new File([JSON.stringify(document)], 'grype.json', { type: 'application/json' });
    const artifact = await validateGrypeFile(file);
    assert.notEqual(artifact.validationState, 'invalid');
    const rows = buildUnverifiedRowsFromGrype(artifact.summary);
    assert.deepEqual(rows[0].distribution, distro ?? null);
    assert.equal(mergeUbuntuEvidence(rows, [fixture()]).length, distro ? 1 : 2);
  }
});
