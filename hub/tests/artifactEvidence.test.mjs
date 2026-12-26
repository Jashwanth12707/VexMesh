import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { validateSbomFile, validateGrypeFile, buildUnverifiedRowsFromGrype } from '../src/services/fileValidation.ts';
import { prepareArtifactEvidence, buildUbuntuLookupPrompt, requestMatchesEvidence } from '../src/services/artifactEvidence.ts';
import { mergeUbuntuEvidence } from '../src/services/ubuntuEvidence.ts';
import { lookupUbuntuEvidence } from '../../publishers/ubuntu/js/ubuntu-evidence.js';

const read = async name => JSON.parse(await fs.readFile(new URL(`./fixtures/intake/${name}`, import.meta.url), 'utf8'));
const file = (data, name) => new File([JSON.stringify(data)], name, { type: 'application/json' });
async function uploads(change = () => {}, format = 'cdx') {
  const sbom = await read(`ubuntu-libssl3.${format}.json`);
  const grype = await read('ubuntu-libssl3.grype.json');
  change(sbom, grype);
  return { sbom: await validateSbomFile(file(sbom, `sbom.${format}.json`)), grype: await validateGrypeFile(file(grype, 'grype.json')) };
}

for (const format of ['cdx', 'spdx']) {
  test(`${format} upload and Grype prepare one exact Ubuntu request and preserve the original scanner row`, async () => {
    const u = await uploads(() => {}, format);
    const plan = prepareArtifactEvidence(u.sbom, u.grype);
    assert.deepEqual(plan.issues, []); assert.equal(plan.requests.length, 1);
    const request = plan.requests[0];
    assert.equal(buildUbuntuLookupPrompt(request), 'Lookup Ubuntu evidence for CVE-2023-0286 libssl3 3.0.2-0ubuntu1.7 jammy');
    assert.deepEqual(request.findingIndexes, [0]);
    const record = lookupUbuntuEvidence(request); // In-process only; browser tests must use the bridge.
    assert.equal(requestMatchesEvidence(request, record), true);
    const rows = buildUnverifiedRowsFromGrype(u.grype.summary);
    const result = mergeUbuntuEvidence(rows, [record]);
    assert.equal(result.length, 1); assert.equal(result[0].id, rows[0].id);
    assert.equal(result[0].cveId, rows[0].cveId); assert.equal(result[0].packageVersion, rows[0].packageVersion);
    assert.equal(result[0].severity, rows[0].severity); assert.deepEqual(result[0].distribution, rows[0].distribution);
    assert.equal(result[0].publisherEvidence.isConnected, true);
    assert.equal(result[0].integrityStatus, 'not_verified'); assert.equal(result[0].applicabilityStatus, 'pending');
  });
}

test('missing SBOM prevents requests', async () => {
  const u = await uploads(); const plan = prepareArtifactEvidence(null, u.grype);
  assert.equal(plan.requests.length, 0); assert.match(plan.issues[0], /SBOM/);
});
test('missing Grype prevents requests', async () => {
  const u = await uploads(); const plan = prepareArtifactEvidence(u.sbom, null);
  assert.equal(plan.requests.length, 0); assert.match(plan.issues[0], /Grype/);
});

for (const [name, change, reason] of [
  ['unsupported scanner ecosystem', (_, g) => { g.matches[0].artifact.type = 'npm'; }, /ecosystem/],
  ['unsupported SBOM ecosystem', s => { s.components[0].purl = 'pkg:npm/libssl3@3.0.2-0ubuntu1.7'; }, /purl/],
  ['different Grype distro', (_, g) => { g.distro.name = 'debian'; }, /Ubuntu/],
  ['Ubuntu release mismatch', s => { s.components[0].purl = s.components[0].purl.replace('22.04', '24.04'); }, /release mismatch/],
  ['package mismatch', s => { s.components[0].name = 'openssl'; s.components[0].purl = s.components[0].purl.replace('libssl3', 'openssl'); }, /Package mismatch/],
  ['version mismatch', (_, g) => { g.matches[0].artifact.version = '3.0.2-0ubuntu1.8'; }, /Version mismatch/],
  ['inconsistent SBOM fields', s => { s.components[0].version = '3.0.2-0ubuntu1.8'; }, /unambiguous/],
  ['missing SBOM release', s => { s.components[0].purl = s.components[0].purl.split('?')[0]; }, /distro qualifier/],
  ['unknown scanner release', (_, g) => { g.distro.version = 'unknown'; }, /missing or unsupported/],
  ['missing scanner distribution', (_, g) => { delete g.distro; }, /Ubuntu/],
  ['missing scanner version', (_, g) => { delete g.matches[0].artifact.version; }, /Version mismatch/],
  ['non-CVE finding', (_, g) => { g.matches[0].vulnerability.id = 'GHSA-example'; }, /unsupported or incomplete/],
  ['missing SBOM purl', s => { delete s.components[0].purl; }, /purl/],
]) {
  test(`${name} is skipped without generating a request`, async () => {
    const u = await uploads(change); const plan = prepareArtifactEvidence(u.sbom, u.grype);
    assert.equal(plan.requests.length, 0); assert.ok(plan.issues.some(i => reason.test(i)), plan.issues.join('\n'));
    assert.equal(buildUnverifiedRowsFromGrype(u.grype.summary)[0].publisherEvidence.isConnected, false);
  });
}

test('duplicate findings and duplicate SBOM entries produce one request while retaining scanner rows', async () => {
  const u = await uploads((s, g) => { s.components.push(structuredClone(s.components[0])); g.matches.push(structuredClone(g.matches[0])); });
  const plan = prepareArtifactEvidence(u.sbom, u.grype);
  assert.equal(plan.requests.length, 1); assert.deepEqual(plan.requests[0].findingIndexes, [0, 1]);
  const rows = buildUnverifiedRowsFromGrype(u.grype.summary);
  const merged = mergeUbuntuEvidence(rows, [lookupUbuntuEvidence(plan.requests[0])]);
  assert.equal(merged.length, 2); assert.notEqual(merged[0].id, merged[1].id);
  assert.ok(merged.every(r => r.publisherEvidence.isConnected));
});

test('product metadata cannot substitute for a missing package component', async () => {
  const u = await uploads(s => { s.metadata.component = s.components[0]; s.components = []; });
  assert.equal(prepareArtifactEvidence(u.sbom, u.grype).requests.length, 0);
});

test('nested CycloneDX package components are extracted, excluding the enclosing product', async () => {
  const u = await uploads(s => { s.components = [{ type: 'application', name: 'product-wrapper', components: s.components }]; });
  assert.equal(prepareArtifactEvidence(u.sbom, u.grype).requests.length, 1);
});

test('conflicting SPDX package URLs are rejected as ambiguous', async () => {
  const u = await uploads(s => { s.packages[0].externalRefs.push({ referenceType: 'purl', referenceLocator: 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.8?distro=ubuntu-22.04' }); }, 'spdx');
  assert.equal(prepareArtifactEvidence(u.sbom, u.grype).requests.length, 0);
});

test('invalid PURL encoding and duplicate distro qualifiers fail closed', async () => {
  for (const purl of ['pkg:deb/ubuntu/libssl3@%ZZ?distro=ubuntu-22.04', 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.7?distro=ubuntu-22.04&distro=ubuntu-24.04']) {
    const u = await uploads(s => { s.components[0].purl = purl; });
    assert.equal(prepareArtifactEvidence(u.sbom, u.grype).requests.length, 0);
  }
});

test('XML and unrecognized JSON remain inspection-only', async () => {
  const u = await uploads();
  for (const sbom of [await validateSbomFile(new File(['<bom/>'], 'sbom.xml')), await validateSbomFile(file({}, 'unknown.json'))]) {
    assert.equal(prepareArtifactEvidence(sbom, u.grype).requests.length, 0);
  }
});

test('a non-fixture CVE is not pre-labelled safe or supplied fabricated evidence', async () => {
  const u = await uploads((_, g) => { g.matches[0].vulnerability.id = 'CVE-2099-9999'; });
  const request = prepareArtifactEvidence(u.sbom, u.grype).requests[0];
  const row = buildUnverifiedRowsFromGrype(u.grype.summary)[0];
  assert.equal(row.publisherEvidence.isConnected, false);
  const record = lookupUbuntuEvidence(request);
  assert.equal(record.found, false); assert.equal(record.cryptographicallyVerified, false);
  const result = mergeUbuntuEvidence([row], [record]);
  assert.equal(result[0].applicabilityStatus, 'pending');
});

test('a returned record must match the selected package, version, release and CVE', async () => {
  const u = await uploads(); const request = prepareArtifactEvidence(u.sbom, u.grype).requests[0];
  const record = lookupUbuntuEvidence(request);
  for (const override of [{ cve: 'CVE-2023-38545' }, { packageName: 'openssl' }, { packageVersion: null },
    { packageVersion: '3.0.2-0ubuntu1.8' }, { ubuntuRelease: '24.04 LTS (noble)' }]) {
    assert.equal(requestMatchesEvidence(request, { ...record, ...override }), false);
  }
});

test('long identities are rejected instead of silently truncating a request', async () => {
  const u = await uploads(); const request = prepareArtifactEvidence(u.sbom, u.grype).requests[0];
  assert.throws(() => buildUbuntuLookupPrompt({ ...request, packageVersion: '1'.repeat(128) }), /140/);
});
