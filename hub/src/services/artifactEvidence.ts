import type { GrypeSummary, SbomSummary, UploadedArtifact } from '../types/artifacts';
import type { UbuntuEvidenceRecord } from '../types/agenticWeb';
import { evidenceMatchesLookup, normalizeUbuntuRelease } from './ubuntuEvidence.ts';

export interface UbuntuFindingRequest {
  cve: string;
  ecosystem: 'deb';
  distribution: 'ubuntu';
  packageName: string;
  packageVersion: string;
  release: 'jammy' | 'focal' | 'noble';
}

export interface PreparedUbuntuRequest extends UbuntuFindingRequest {
  key: string;
  findingIndexes: number[];
}

export interface ArtifactEvidencePlan {
  requests: PreparedUbuntuRequest[];
  issues: string[];
}

export function buildUbuntuLookupPrompt(request: UbuntuFindingRequest): string {
  if (request.ecosystem !== 'deb' || request.distribution !== 'ubuntu' ||
      !/^CVE-\d{4}-\d{4,}$/.test(request.cve) || request.cve.length > 32 ||
      !/^[a-z0-9][a-z0-9+.:_-]{0,99}$/.test(request.packageName) ||
      !/^[a-z0-9][a-z0-9+.~:_-]{0,127}$/i.test(request.packageVersion) ||
      ['unknown', 'noassertion', 'none'].includes(request.packageVersion.toLowerCase()) ||
      !['jammy', 'focal', 'noble'].includes(request.release)) {
    throw new Error('The selected finding has an unsupported or incomplete Ubuntu package identity.');
  }
  const prompt = `Lookup Ubuntu evidence for ${request.cve} ${request.packageName} ${request.packageVersion} ${request.release}`;
  if (prompt.length > 140) throw new Error('The exact lookup exceeds the 140-character request limit; identity fields will not be truncated.');
  return prompt;
}

export function requestMatchesEvidence(request: UbuntuFindingRequest, record: UbuntuEvidenceRecord): boolean {
  return request.ecosystem === 'deb' && request.distribution === 'ubuntu' &&
    evidenceMatchesLookup(record, { ...request });
}

/** Local reconciliation only: never contacts a publisher or predicts a security verdict. */
export function prepareArtifactEvidence(
  sbom: UploadedArtifact<SbomSummary> | null,
  grype: UploadedArtifact<GrypeSummary> | null,
): ArtifactEvidencePlan {
  const issues: string[] = [];
  if (!sbom || sbom.validationState === 'invalid' || !sbom.summary) issues.push('Upload a valid SBOM to identify the component.');
  if (!grype || grype.validationState === 'invalid' || !grype.summary) issues.push('Upload a valid Grype JSON report to identify the finding.');
  if (issues.length || !sbom?.summary || !grype?.summary) return { requests: [], issues };
  if (!['cyclonedx-json', 'spdx-json'].includes(sbom.summary.format)) {
    return { requests: [], issues: ['This workflow requires CycloneDX JSON or SPDX JSON package identities; XML and unrecognized JSON remain inspection-only.'] };
  }
  const requests = new Map<string, PreparedUbuntuRequest>();
  grype.summary.matches.forEach((finding, index) => {
    const skip = (reason: string) => issues.push(`Finding ${index + 1} (${finding.cveId}, ${finding.packageName}): ${reason}`);
    if (finding.packageType !== 'deb') return skip('Unsupported ecosystem; an Ubuntu Debian package is required.');
    if (finding.distribution?.name.toLowerCase() !== 'ubuntu') return skip('Grype does not identify this package as Ubuntu.');
    const release = normalizeUbuntuRelease(finding.distribution.version);
    if (!release) return skip('The Grype Ubuntu release is missing or unsupported.');
    const named = sbom.summary!.packages.filter(p => p.name === finding.packageName);
    if (!named.length) return skip('Package mismatch: the exact package name is absent from the SBOM.');
    const ubuntu = named.filter(p => !p.identityIssue && p.ecosystem === 'deb' && p.distribution?.name === 'ubuntu');
    if (!ubuntu.length) return skip('The SBOM package needs an unambiguous Ubuntu Debian purl with a distro qualifier.');
    const versioned = ubuntu.filter(p => p.version === finding.packageVersion);
    if (!versioned.length) return skip('Version mismatch between the SBOM and scanner finding.');
    if (!versioned.some(p => normalizeUbuntuRelease(p.distribution?.version) === release)) {
      return skip('Ubuntu release mismatch between the SBOM and scanner finding.');
    }
    const request: UbuntuFindingRequest = { cve: finding.cveId.toUpperCase(), ecosystem: 'deb', distribution: 'ubuntu',
      packageName: finding.packageName, packageVersion: finding.packageVersion, release: release as UbuntuFindingRequest['release'] };
    try { buildUbuntuLookupPrompt(request); }
    catch (error) { return skip(error instanceof Error ? error.message : String(error)); }
    const key = JSON.stringify([request.cve, request.ecosystem, request.distribution, request.packageName, request.packageVersion, request.release]);
    const existing = requests.get(key);
    if (existing) existing.findingIndexes.push(index);
    else requests.set(key, { ...request, key, findingIndexes: [index] });
  });
  if (!grype.summary.matches.length) issues.push('The Grype report contains no findings.');
  return { requests: [...requests.values()], issues };
}
