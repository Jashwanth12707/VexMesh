import type { VerificationResultRow } from '../types/evidence';

/**
 * SYNTHETIC MOCK DATA — STRICTLY FOR OPT-IN UI LAYOUT PREVIEW ONLY.
 *
 * These rows do NOT represent real CVEs, real publisher statements, real
 * cryptographic hashes, or real vulnerability verdicts. They are only shown
 * when the user explicitly enables "UI Preview Mode" in the Results section.
 */
export const UI_PREVIEW_MOCK_ROWS: VerificationResultRow[] = [
  {
    id: 'preview-mock-1',
    cveId: 'CVE-0000-0001 (MOCK)',
    packageName: 'example-libssl',
    packageVersion: '3.0.2-0ubuntu1.12',
    packageType: 'deb',
    severity: 'High',
    publisherEvidence: {
      publisherLabel: 'Ubuntu Publisher (Preview)',
      formatLabel: 'OpenVEX (mock)',
      statementSummary: 'Placeholder statement illustrating a fixed backport layout.',
      isConnected: false,
    },
    integrityStatus: 'verified',
    applicabilityStatus: 'fixed',
    explanation:
      '[UI PREVIEW ONLY] Demonstrates how a deterministic verifier will explain a matched publisher hash and version comparison once real publishers and shared/verification/ are connected.',
    isPreviewMock: true,
  },
  {
    id: 'preview-mock-2',
    cveId: 'CVE-0000-0002 (MOCK)',
    packageName: 'example-curl',
    packageVersion: '7.76.1-26.el9',
    packageType: 'rpm',
    severity: 'Critical',
    publisherEvidence: {
      publisherLabel: 'Red Hat Publisher (Preview)',
      formatLabel: 'CSAF/VEX (mock)',
      statementSummary: 'Placeholder statement illustrating a not_affected justification layout.',
      isConnected: false,
    },
    integrityStatus: 'unsigned',
    applicabilityStatus: 'under_investigation',
    explanation:
      '[UI PREVIEW ONLY] Demonstrates how unverified or unsigned publisher evidence stays flagged rather than producing a trusted verdict.',
    isPreviewMock: true,
  },
  {
    id: 'preview-mock-3',
    cveId: 'CVE-0000-0003 (MOCK)',
    packageName: 'example-app-core',
    packageVersion: '1.4.0',
    packageType: 'npm',
    severity: 'Medium',
    publisherEvidence: {
      publisherLabel: 'Supplier Publisher (Preview)',
      formatLabel: 'Supplier VEX (mock)',
      statementSummary: 'Placeholder statement illustrating a hash mismatch warning layout.',
      isConnected: false,
    },
    integrityStatus: 'hash_mismatch',
    applicabilityStatus: 'not_evaluated',
    explanation:
      '[UI PREVIEW ONLY] Demonstrates how a document failing hash-index integrity verification is rejected from applicability evaluation.',
    isPreviewMock: true,
  },
];
