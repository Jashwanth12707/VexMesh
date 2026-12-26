import type { VerificationEngineState } from '../types/agenticWeb';
import type { GrypeSummary, SbomSummary, UploadedArtifact } from '../types/artifacts';
import type { AnalysisIntakeReport } from '../types/evidence';

/**
 * Boundary stub for the future deterministic verification engine (`shared/verification/`).
 *
 * Milestone 2 performs local artifact intake and stores untouched structured
 * evidence records returned over the Agentic Web bridge (`sly_data`). It does
 * NOT evaluate hashes, signatures, OpenVEX/CSAF applicability rules, or emit
 * final vulnerability verdicts yet.
 */
export function getVerificationEngineState(): VerificationEngineState {
  return {
    status: 'not_implemented',
    hashIndexLoaded: false,
    deterministicRulesReady: false,
    reason:
      'Deterministic hash-index verification and VEX/CSAF applicability evaluation are planned under shared/verification/ for Milestone 3+.',
  };
}

export function createIntakeReport(
  sbom: UploadedArtifact<SbomSummary> | null,
  grype: UploadedArtifact<GrypeSummary> | null,
  discoveryStatus: string,
  consentStatus: string,
): AnalysisIntakeReport {
  return {
    triggeredAt: new Date().toISOString(),
    sbomFileName: sbom?.fileName ?? null,
    sbomComponentCount: sbom?.summary?.componentCount ?? null,
    grypeFileName: grype?.fileName ?? null,
    grypeMatchCount: grype?.summary?.matchCount ?? 0,
    uniqueCveCount: grype?.summary?.uniqueCveCount ?? 0,
    publisherDiscoveryStatus: discoveryStatus,
    consentStatus,
    verificationStatus: 'not_implemented',
    note:
      'Select a matching Ubuntu package finding and request evidence through Agentic Web. This preparation step does not contact a publisher or compute a security verdict.',
  };
}
