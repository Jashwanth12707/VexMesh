import { AlertTriangle, Play, RotateCcw } from 'lucide-react';
import type { AnalysisIntakeReport } from '../types/evidence';
import type { ArtifactEvidencePlan, PreparedUbuntuRequest } from '../services/artifactEvidence';

interface AnalysisPanelProps {
  canAnalyze: boolean;
  hasAnyFile: boolean;
  isBusy: boolean;
  intakeReport: AnalysisIntakeReport | null;
  onInitiateAnalysis: () => void;
  onReset: () => void;
  evidencePlan: ArtifactEvidencePlan;
  selectedRequest?: PreparedUbuntuRequest;
  onSelectRequest: (key: string) => void;
  onRequestEvidence: () => void;
  runtimeInitialized: boolean;
  isRequestRunning: boolean;
  requestMessage: string | null;
}

export function AnalysisPanel({
  canAnalyze,
  hasAnyFile,
  isBusy,
  intakeReport,
  onInitiateAnalysis,
  onReset,
  evidencePlan, selectedRequest, onSelectRequest, onRequestEvidence,
  runtimeInitialized, isRequestRunning, requestMessage,
}: AnalysisPanelProps) {
  return (
    <div className="card analysis-panel">
      <div className="analysis-bar">
        <div className="analysis-info">
          <div className="analysis-title">Analysis &amp; Federated Verification</div>
          <div className="analysis-hint">
            {canAnalyze
              ? 'Prepare a request by matching the scanner finding to an exact SBOM package. Publisher contact requires your consent.'
              : 'Upload both a valid SBOM and a Grype JSON report to prepare an evidence request.'}
          </div>
        </div>

        <div className="analysis-actions">
          {hasAnyFile && (
            <button type="button" className="btn btn-secondary" onClick={onReset}>
              <RotateCcw size={14} aria-hidden="true" />
              Clear files
            </button>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canAnalyze || isBusy || isRequestRunning}
            onClick={onInitiateAnalysis}
          >
            <Play size={14} aria-hidden="true" />
            {isBusy ? 'Processing intake…' : 'Prepare evidence request'}
          </button>
        </div>
      </div>

      {intakeReport && (
        <div className="intake-banner" role="status" aria-live="polite">
          <AlertTriangle size={18} className="intake-banner-icon" aria-hidden="true" />
          <div>
            <strong>Local package reconciliation completed.</strong>{' '}
            {intakeReport.note}
            <div className="intake-banner-details">
              <span>
                SBOM: {intakeReport.sbomFileName ?? 'not provided'}
                {intakeReport.sbomComponentCount !== null
                  ? ` (${intakeReport.sbomComponentCount} components)`
                  : ''}
              </span>
              <span>
                Grype: {intakeReport.grypeFileName ?? 'not provided'} ({intakeReport.grypeMatchCount}{' '}
                matches, {intakeReport.uniqueCveCount} unique IDs)
              </span>
              <span>Discovery: {intakeReport.publisherDiscoveryStatus}</span>
              <span>Consent: {intakeReport.consentStatus}</span>
              <span>Verifier: {intakeReport.verificationStatus}</span>
            </div>
          </div>
        </div>
      )}

      {evidencePlan.issues.length > 0 && (
        <div className="file-summary-box">
          <strong>Findings not ready for an Ubuntu request</strong>
          <ul className="file-issues">
            {evidencePlan.issues.slice(0, 10).map((issue, index) => <li key={index}>{issue}</li>)}
          </ul>
          {evidencePlan.issues.length > 10 && <p>{evidencePlan.issues.length - 10} more findings were skipped.</p>}
        </div>
      )}

      {intakeReport && selectedRequest && (
        <div className="file-summary-box">
          <label htmlFor="artifact-evidence-finding">Choose a matching Ubuntu finding</label>
          <select id="artifact-evidence-finding" className="search-input"
            value={selectedRequest.key} disabled={isBusy || isRequestRunning}
            onChange={event => onSelectRequest(event.target.value)}>
            {evidencePlan.requests.map(request => (
              <option key={request.key} value={request.key}>
                {request.cve} · {request.packageName} {request.packageVersion} · Ubuntu {request.release}
                {request.findingIndexes.length > 1 ? ` (${request.findingIndexes.length} duplicate scanner rows)` : ''}
              </option>
            ))}
          </select>
          <p className="analysis-hint">
            Request one finding at a time. The current publisher serves local fixture data; integrity and applicability remain unverified.
          </p>
          {!runtimeInitialized && <p className="analysis-hint">Initialize the runtime in the <a href="#agentic-web">Agentic Web console</a> before requesting evidence.</p>}
          <button type="button" className="btn btn-primary"
            disabled={!runtimeInitialized || isBusy || isRequestRunning} onClick={onRequestEvidence}>
            {isRequestRunning ? 'Request in progress…' : 'Request Ubuntu evidence'}
          </button>
        </div>
      )}
      {requestMessage && <p className="file-summary-box" role="status" aria-live="polite">{requestMessage}</p>}
    </div>
  );
}
