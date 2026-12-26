export type ArtifactKind = 'sbom' | 'grype';

export type ValidationState = 'idle' | 'validating' | 'valid' | 'warning' | 'invalid';

export type SbomFormat = 'cyclonedx-json' | 'spdx-json' | 'xml-unparsed' | 'unknown';

export interface SbomPackage {
  name: string;
  version: string | null;
  ecosystem: string | null;
  distribution: { name: string; version: string } | null;
  identityIssue: string | null;
}

export interface SbomSummary {
  format: SbomFormat;
  formatLabel: string;
  specVersion: string | null;
  componentCount: number | null;
  documentName: string | null;
  packages: SbomPackage[];
}

export interface GrypeSeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  negligible: number;
  unknown: number;
}

export interface ParsedGrypeMatch {
  cveId: string;
  packageName: string;
  packageVersion: string;
  packageType: string | null;
  distribution?: { name: string; version: string } | null;
  severity: string;
  fixState: string | null;
  fixVersions: string[];
}

export interface GrypeSummary {
  matchCount: number;
  uniqueCveCount: number;
  scannerVersion: string | null;
  sourceTarget: string | null;
  severityBreakdown: GrypeSeverityBreakdown;
  matches: ParsedGrypeMatch[];
}

export interface UploadedArtifact<TSummary> {
  kind: ArtifactKind;
  fileName: string;
  fileSizeBytes: number;
  lastModified: number;
  validationState: ValidationState;
  message: string;
  issues: string[];
  summary: TSummary | null;
}
