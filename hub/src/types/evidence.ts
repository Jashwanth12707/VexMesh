export type PublisherId = 'ubuntu' | 'redhat' | 'supplier';

export type ConnectionState = 'not_connected' | 'pending' | 'connected' | 'error';

export type IntegrityStatus =
  | 'not_verified'
  | 'pending'
  | 'verified'
  | 'hash_mismatch'
  | 'unsigned';

export type ApplicabilityStatus =
  | 'pending'
  | 'not_evaluated'
  | 'affected'
  | 'not_affected'
  | 'fixed'
  | 'under_investigation';

export interface EvidenceCardItem {
  id: PublisherId | 'verification';
  title: string;
  subtitle: string;
  evidenceFormat: string;
  state: ConnectionState;
  stateLabel: string;
  description: string;
  plannedRole: string;
  originNote: string;
}

export interface PublisherEvidenceSummary {
  publisherLabel: string;
  formatLabel: string;
  statementSummary: string;
  isConnected: boolean;
}

export interface VerificationResultRow {
  id: string;
  cveId: string;
  packageName: string;
  packageVersion: string;
  packageType?: string | null;
  distribution?: { name: string; version: string } | null;
  severity?: string | null;
  publisherEvidence: PublisherEvidenceSummary;
  integrityStatus: IntegrityStatus;
  applicabilityStatus: ApplicabilityStatus;
  explanation: string;
  isPreviewMock: boolean;
}

export interface AnalysisIntakeReport {
  triggeredAt: string;
  sbomFileName: string | null;
  sbomComponentCount: number | null;
  grypeFileName: string | null;
  grypeMatchCount: number;
  uniqueCveCount: number;
  publisherDiscoveryStatus: string;
  consentStatus: string;
  verificationStatus: 'not_implemented';
  note: string;
}
