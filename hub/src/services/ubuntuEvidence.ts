import type { UbuntuEvidenceRecord } from '../types/agenticWeb';
import type { VerificationResultRow } from '../types/evidence';

const packagePattern = /^[a-z0-9][a-z0-9+.:_-]{0,99}$/;
const versionPattern = /^[a-z0-9][a-z0-9+.~:_-]{0,127}$/i;
const releases: Record<string, string> = {
  jammy: 'jammy', '22.04': 'jammy', '22.04 lts': 'jammy', '22.04 lts (jammy)': 'jammy',
  focal: 'focal', '20.04': 'focal', '20.04 lts (focal)': 'focal',
  noble: 'noble', '24.04': 'noble', '24.04 lts (noble)': 'noble',
};

export function normalizeUbuntuRelease(value: unknown): string | null {
  return typeof value === 'string' ? releases[value.trim().toLowerCase()] ?? null : null;
}

/** Validates the entire v1 fixture contract before anything reaches React. */
export function isUbuntuEvidenceRecord(value: unknown): value is UbuntuEvidenceRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  const required = ['schema', 'publisherId', 'publisherName', 'dataSource', 'dataSourceNote',
    'cryptographicallyVerified', 'found', 'evidenceStatus', 'cve', 'packageName',
    'packageVersion', 'ubuntuRelease', 'fixedVersion', 'advisoryId', 'sourceUrl', 'retrievedAt', 'summary'];
  const allowed = new Set([...required, 'sourcePackage', 'affectedPackages']);
  if (required.some(key => !Object.hasOwn(r, key)) || Object.keys(r).some(key => !allowed.has(key))) return false;
  const text = (v: unknown, max = 4096): v is string =>
    typeof v === 'string' && v.trim().length > 0 && v.length <= max;
  if (r.schema !== 'vexmesh-ubuntu-evidence/v1' || r.publisherId !== 'ubuntu' ||
      r.dataSource !== 'local_fixture' || r.cryptographicallyVerified !== false ||
      !text(r.publisherName, 200) || !text(r.dataSourceNote) || !text(r.summary) ||
      typeof r.found !== 'boolean' || !text(r.cve, 32) || !/^CVE-\d{4}-\d{4,}$/.test(r.cve) ||
      !text(r.packageName, 100) || !packagePattern.test(r.packageName) ||
      !(r.packageVersion === null || (text(r.packageVersion, 128) && versionPattern.test(r.packageVersion))) ||
      !['22.04 LTS (jammy)', '20.04 LTS (focal)', '24.04 LTS (noble)'].includes(String(r.ubuntuRelease)) ||
      !text(r.retrievedAt, 24) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(r.retrievedAt) ||
      !Number.isFinite(Date.parse(r.retrievedAt)) || new Date(r.retrievedAt).toISOString() !== r.retrievedAt) return false;
  if (r.sourcePackage !== undefined && (!text(r.sourcePackage, 100) || !packagePattern.test(r.sourcePackage))) return false;
  if (r.affectedPackages !== undefined && (!Array.isArray(r.affectedPackages) ||
      r.affectedPackages.length === 0 || r.affectedPackages.length > 100 ||
      r.affectedPackages.some(p => !text(p, 100) || !packagePattern.test(p)) ||
      new Set(r.affectedPackages).size !== r.affectedPackages.length)) return false;
  if (!r.found) return r.evidenceStatus === 'not_found_in_fixture' && r.fixedVersion === null &&
    r.advisoryId === null && r.sourceUrl === null && r.sourcePackage === undefined && r.affectedPackages === undefined;
  if (r.evidenceStatus !== 'fixture_advisory_found' || !text(r.fixedVersion, 128) ||
      !versionPattern.test(r.fixedVersion) || !text(r.advisoryId, 64) || !/^USN-\d+-\d+$/.test(r.advisoryId) ||
      !text(r.sourcePackage, 100) || !Array.isArray(r.affectedPackages) ||
      !r.affectedPackages.includes(r.packageName) || !text(r.sourceUrl, 512)) return false;
  return r.sourceUrl === `https://ubuntu.com/security/notices/${r.advisoryId}`;
}

// The v1 contract is Ubuntu package evidence in the Debian ecosystem, never product VEX.
export function ubuntuEvidenceKey(record: UbuntuEvidenceRecord): string {
  return JSON.stringify([record.publisherId, 'deb', 'ubuntu', record.cve.toUpperCase(),
    record.packageName, normalizeUbuntuRelease(record.ubuntuRelease), record.packageVersion]);
}

export function evidenceMatchesLookup(record: UbuntuEvidenceRecord, args: Record<string, unknown>): boolean {
  return typeof args.cve === 'string' && record.cve === args.cve.trim().toUpperCase() &&
    typeof args.packageName === 'string' && record.packageName === args.packageName.trim().toLowerCase() &&
    record.packageVersion === (typeof args.packageVersion === 'string' ? args.packageVersion.trim() : null) &&
    normalizeUbuntuRelease(record.ubuntuRelease) === normalizeUbuntuRelease(args.release ?? 'jammy');
}

export function mergeUbuntuEvidence(rows: VerificationResultRow[], records: UbuntuEvidenceRecord[]): VerificationResultRow[] {
  const used = new Set<string>();
  const summary = (r: UbuntuEvidenceRecord) => ({
    publisherLabel: 'Ubuntu Security Publisher',
    formatLabel: `${r.dataSource} (${r.advisoryId ?? 'no advisory'})`,
    statementSummary: r.found ? `Fixture advisory fixed version: ${r.fixedVersion} (${r.ubuntuRelease})`
      : `Not found in local fixture (${r.ubuntuRelease}); this is not a not_affected verdict.`,
    isConnected: true,
  });
  const explanation = (r: UbuntuEvidenceRecord) => `${r.summary} Package-level local fixture evidence received via Agentic Web sly_data. Not cryptographically verified. Applicability and version comparison remain pending.`;
  const merged = rows.map(row => {
    // Never replace another source's evidence, or infer identity from sibling package aliases.
    if (row.publisherEvidence.isConnected || row.publisherEvidence.publisherLabel !== 'Pending discovery' ||
        row.publisherEvidence.formatLabel !== 'Not queried') return row;
    const record = records.find(r => row.packageType === 'deb' &&
      row.distribution?.name.toLowerCase() === 'ubuntu' &&
      normalizeUbuntuRelease(row.distribution.version) !== null &&
      normalizeUbuntuRelease(row.distribution.version) === normalizeUbuntuRelease(r.ubuntuRelease) &&
      row.cveId.toUpperCase() === r.cve && row.packageName === r.packageName &&
      r.packageVersion !== null && row.packageVersion === r.packageVersion);
    if (!record) return row;
    used.add(ubuntuEvidenceKey(record));
    return { ...row, publisherEvidence: summary(record), integrityStatus: 'not_verified' as const,
      applicabilityStatus: 'pending' as const, explanation: explanation(record) };
  });
  const standalone: VerificationResultRow[] = records.filter(r => !used.has(ubuntuEvidenceKey(r))).map(r => ({
    id: `ubuntu-sly-${ubuntuEvidenceKey(r)}`, cveId: r.cve, packageName: r.packageName,
    packageVersion: r.packageVersion ?? 'not specified', packageType: 'deb',
    distribution: { name: 'ubuntu', version: r.ubuntuRelease }, severity: null,
    publisherEvidence: summary(r), integrityStatus: 'not_verified', applicabilityStatus: 'pending',
    explanation: explanation(r), isPreviewMock: false,
  }));
  return [...merged, ...standalone];
}
