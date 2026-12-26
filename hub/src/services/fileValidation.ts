import type {
  GrypeSeverityBreakdown,
  GrypeSummary,
  ParsedGrypeMatch,
  SbomFormat,
  SbomSummary,
  UploadedArtifact,
} from '../types/artifacts';
import type { VerificationResultRow } from '../types/evidence';
import { extractCycloneDxPackages, extractSpdxPackages } from './sbomPackages.ts';

const MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB client-side guard

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(2)} MB`;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

/**
 * Validates and summarizes an uploaded SBOM file locally in the browser.
 * Performs structural intake only — does NOT perform cryptographic verification
 * or transmit file contents anywhere.
 */
export async function validateSbomFile(file: File): Promise<UploadedArtifact<SbomSummary>> {
  const base = {
    kind: 'sbom' as const,
    fileName: file.name,
    fileSizeBytes: file.size,
    lastModified: file.lastModified,
  };

  if (file.size === 0) {
    return {
      ...base,
      validationState: 'invalid',
      message: 'File is empty.',
      issues: ['Upload a non-empty CycloneDX or SPDX SBOM file.'],
      summary: null,
    };
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      ...base,
      validationState: 'invalid',
      message: `File exceeds the ${formatBytes(MAX_FILE_SIZE_BYTES)} client-side intake limit.`,
      issues: ['Split or filter the SBOM before loading it in the browser.'],
      summary: null,
    };
  }

  const lowerName = file.name.toLowerCase();

  if (lowerName.endsWith('.xml')) {
    return {
      ...base,
      validationState: 'warning',
      message: 'XML SBOM detected (structural parsing not yet enabled in Milestone 1).',
      issues: [
        'Use CycloneDX JSON or SPDX JSON for automatic component counting in this milestone.',
      ],
      summary: {
        format: 'xml-unparsed',
        formatLabel: 'XML SBOM (unparsed)',
        specVersion: null,
        componentCount: null,
        documentName: null,
        packages: [],
      },
    };
  }

  let parsed: unknown;
  try {
    const raw = await file.text();
    parsed = JSON.parse(raw);
  } catch {
    return {
      ...base,
      validationState: 'invalid',
      message: 'Could not parse file as valid JSON.',
      issues: ['Verify the file is valid CycloneDX JSON or SPDX JSON.'],
      summary: null,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ...base,
      validationState: 'invalid',
      message: 'Expected a JSON object at the root of the SBOM document.',
      issues: ['Root JSON value must be an object containing CycloneDX or SPDX fields.'],
      summary: null,
    };
  }

  // CycloneDX JSON detection
  if (parsed.bomFormat === 'CycloneDX') {
    const components = Array.isArray(parsed.components) ? parsed.components : [];
    const metadata = isPlainObject(parsed.metadata) ? parsed.metadata : null;
    const rootComp = metadata && isPlainObject(metadata.component) ? metadata.component : null;
    const issues: string[] = [];

    if (!Array.isArray(parsed.components)) {
      issues.push('No top-level "components" array was found; component count is reported as 0.');
    }

    return {
      ...base,
      validationState: issues.length > 0 ? 'warning' : 'valid',
      message:
        issues.length > 0
          ? 'CycloneDX JSON recognized with minor structural warnings.'
          : 'Valid CycloneDX JSON structure detected.',
      issues,
      summary: {
        format: 'cyclonedx-json',
        formatLabel: 'CycloneDX JSON',
        specVersion: getString(parsed.specVersion),
        componentCount: components.length,
        documentName: rootComp ? getString(rootComp.name) : null,
        packages: extractCycloneDxPackages(components),
      },
    };
  }

  // SPDX JSON detection
  if (typeof parsed.spdxVersion === 'string') {
    const packages = Array.isArray(parsed.packages) ? parsed.packages : [];
    const issues: string[] = [];

    if (!Array.isArray(parsed.packages)) {
      issues.push('No top-level "packages" array was found; package count is reported as 0.');
    }

    return {
      ...base,
      validationState: issues.length > 0 ? 'warning' : 'valid',
      message:
        issues.length > 0
          ? 'SPDX JSON recognized with minor structural warnings.'
          : 'Valid SPDX JSON structure detected.',
      issues,
      summary: {
        format: 'spdx-json',
        formatLabel: 'SPDX JSON',
        specVersion: getString(parsed.spdxVersion),
        componentCount: packages.length,
        documentName: getString(parsed.name),
        packages: extractSpdxPackages(packages),
      },
    };
  }

  const format: SbomFormat = 'unknown';
  return {
    ...base,
    validationState: 'warning',
    message: 'JSON parsed, but neither CycloneDX nor SPDX markers were detected.',
    issues: [
      'Expected "bomFormat": "CycloneDX" or a string "spdxVersion" field.',
      'This file is accepted for inspection only and may not parse in later verification stages.',
    ],
    summary: {
      format,
      formatLabel: 'Unrecognized JSON',
      specVersion: null,
      componentCount: null,
      documentName: null,
      packages: [],
    },
  };
}

function emptySeverityBreakdown(): GrypeSeverityBreakdown {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    negligible: 0,
    unknown: 0,
  };
}

function tallySeverity(breakdown: GrypeSeverityBreakdown, severity: string): void {
  switch (severity.toLowerCase()) {
    case 'critical':
      breakdown.critical += 1;
      break;
    case 'high':
      breakdown.high += 1;
      break;
    case 'medium':
      breakdown.medium += 1;
      break;
    case 'low':
      breakdown.low += 1;
      break;
    case 'negligible':
      breakdown.negligible += 1;
      break;
    default:
      breakdown.unknown += 1;
  }
}

/**
 * Validates and extracts vulnerability match records from a Grype JSON report.
 * Leaves all publisher evidence, integrity, and applicability fields strictly pending.
 */
export async function validateGrypeFile(file: File): Promise<UploadedArtifact<GrypeSummary>> {
  const base = {
    kind: 'grype' as const,
    fileName: file.name,
    fileSizeBytes: file.size,
    lastModified: file.lastModified,
  };

  if (file.size === 0) {
    return {
      ...base,
      validationState: 'invalid',
      message: 'File is empty.',
      issues: ['Upload a non-empty Grype JSON report.'],
      summary: null,
    };
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      ...base,
      validationState: 'invalid',
      message: `File exceeds the ${formatBytes(MAX_FILE_SIZE_BYTES)} client-side intake limit.`,
      issues: ['Provide a smaller Grype JSON report for browser-based analysis.'],
      summary: null,
    };
  }

  let parsed: unknown;
  try {
    const raw = await file.text();
    parsed = JSON.parse(raw);
  } catch {
    return {
      ...base,
      validationState: 'invalid',
      message: 'Could not parse file as valid JSON.',
      issues: ['Export the Grype scan with `-o json` and try again.'],
      summary: null,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ...base,
      validationState: 'invalid',
      message: 'Expected a JSON object at the root of the Grype report.',
      issues: ['A Grype JSON report must be an object with a "matches" array.'],
      summary: null,
    };
  }

  if (!Array.isArray(parsed.matches)) {
    return {
      ...base,
      validationState: 'invalid',
      message: 'Missing required "matches" array for a Grype JSON report.',
      issues: [
        'Ensure this file was generated by Grype using JSON output format (`grype <target> -o json`).',
      ],
      summary: null,
    };
  }

  const descriptor = isPlainObject(parsed.descriptor) ? parsed.descriptor : null;
  const distro = isPlainObject(parsed.distro) ? parsed.distro : null;
  const distroName = distro ? getString(distro.name) : null;
  const distroVersion = distro ? getString(distro.version) : null;
  const source = isPlainObject(parsed.source) ? parsed.source : null;
  const sourceTarget = source
    ? getString(source.target) ??
      (isPlainObject(source.target) ? getString(source.target.userInput) : null)
    : null;

  const breakdown = emptySeverityBreakdown();
  const cveSet = new Set<string>();
  const matches: ParsedGrypeMatch[] = [];
  let malformedCount = 0;

  for (const entry of parsed.matches) {
    if (!isPlainObject(entry)) {
      malformedCount += 1;
      continue;
    }

    const vuln = isPlainObject(entry.vulnerability) ? entry.vulnerability : null;
    const artifact = isPlainObject(entry.artifact) ? entry.artifact : null;
    const cveId = vuln ? getString(vuln.id) : null;
    const packageName = artifact ? getString(artifact.name) : null;
    const packageVersion = artifact ? getString(artifact.version) : null;

    if (!cveId || !packageName) {
      malformedCount += 1;
      continue;
    }

    const severity = (vuln ? getString(vuln.severity) : null) ?? 'Unknown';
    const fix = vuln && isPlainObject(vuln.fix) ? vuln.fix : null;
    const fixVersions =
      fix && Array.isArray(fix.versions)
        ? fix.versions.filter((v): v is string => typeof v === 'string')
        : [];

    cveSet.add(cveId);
    tallySeverity(breakdown, severity);

    matches.push({
      cveId,
      packageName,
      packageVersion: packageVersion ?? 'unknown',
      packageType: artifact ? getString(artifact.type) : null,
      distribution: distroName && distroVersion ? { name: distroName, version: distroVersion } : null,
      severity,
      fixState: fix ? getString(fix.state) : null,
      fixVersions,
    });
  }

  const issues: string[] = [];
  if (malformedCount > 0) {
    issues.push(
      `${malformedCount} match entr${malformedCount === 1 ? 'y was' : 'ies were'} skipped due to missing vulnerability.id or artifact.name.`,
    );
  }
  if (matches.length === 0) {
    issues.push('No vulnerability match entries were present in this report.');
  }

  return {
    ...base,
    validationState: issues.length > 0 ? 'warning' : 'valid',
    message:
      matches.length === 0
        ? 'Valid Grype JSON structure, but 0 matches were found.'
        : `Parsed ${matches.length} match${matches.length === 1 ? '' : 'es'} (${cveSet.size} unique ID${cveSet.size === 1 ? '' : 's'}).`,
    issues,
    summary: {
      matchCount: matches.length,
      uniqueCveCount: cveSet.size,
      scannerVersion: descriptor ? getString(descriptor.version) : null,
      sourceTarget,
      severityBreakdown: breakdown,
      matches,
    },
  };
}

/**
 * Converts locally parsed Grype matches into unverified results table rows.
 * Never fabricates publisher evidence, integrity status, or applicability verdicts.
 */
export function buildUnverifiedRowsFromGrype(summary: GrypeSummary): VerificationResultRow[] {
  return summary.matches.map((match, index) => ({
    id: `grype-${match.cveId}-${match.packageName}-${index}`,
    cveId: match.cveId,
    packageName: match.packageName,
    packageVersion: match.packageVersion,
    packageType: match.packageType,
    distribution: match.distribution ?? null,
    severity: match.severity,
    publisherEvidence: {
      publisherLabel: 'Pending discovery',
      formatLabel: 'Not queried',
      statementSummary: 'No publisher has been queried through Agentic Web yet.',
      isConnected: false,
    },
    integrityStatus: 'not_verified',
    applicabilityStatus: 'pending',
    explanation:
      'Original scanner finding parsed locally from Grype. No associated publisher evidence for this request. Integrity and applicability remain unverified.',
    isPreviewMock: false,
  }));
}
