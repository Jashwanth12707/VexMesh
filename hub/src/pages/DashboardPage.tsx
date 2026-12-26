import { useEffect, useMemo, useRef, useState } from 'react';
import { FileJson2, Layers, ShieldAlert } from 'lucide-react';
import type { GrypeSummary, SbomSummary, UploadedArtifact } from '../types/artifacts';
import type {
  AgenticWebBridgeState,
} from '../types/agenticWeb';
import type {
  AnalysisIntakeReport,
  EvidenceCardItem,
  VerificationResultRow,
} from '../types/evidence';
import { EVIDENCE_OVERVIEW_ITEMS } from '../data/publishers';
import { UI_PREVIEW_MOCK_ROWS } from '../data/previewMockData';
import {
  buildUnverifiedRowsFromGrype,
  validateGrypeFile,
  validateSbomFile,
} from '../services/fileValidation';
import {
  UBUNTU_PUBLISHER_PAGE,
  UBUNTU_PUBLISHER_URL,
  agenticWebAdapter,
  publisherTransportLabel,
} from '../services/agenticWebAdapter';
import { createIntakeReport, getVerificationEngineState } from '../services/verificationEngine';
import { mergeUbuntuEvidence } from '../services/ubuntuEvidence.ts';
import { prepareArtifactEvidence, requestMatchesEvidence } from '../services/artifactEvidence.ts';
import { Header } from '../components/Header';
import { UploadCard } from '../components/UploadCard';
import { AnalysisPanel } from '../components/AnalysisPanel';
import { AgenticWebPanel } from '../components/AgenticWebPanel';
import { PublisherOverview } from '../components/PublisherOverview';
import { ResultsTable } from '../components/ResultsTable';
import { StatusBadge, type BadgeTone } from '../components/StatusBadge';

export function DashboardPage() {
  const [sbomArtifact, setSbomArtifact] = useState<UploadedArtifact<SbomSummary> | null>(null);
  const [grypeArtifact, setGrypeArtifact] = useState<UploadedArtifact<GrypeSummary> | null>(null);
  const [isValidatingSbom, setIsValidatingSbom] = useState(false);
  const [isValidatingGrype, setIsValidatingGrype] = useState(false);
  const [isRunningIntake, setIsRunningIntake] = useState(false);
  const [isInitializingRuntime, setIsInitializingRuntime] = useState(false);
  const [intakeReport, setIntakeReport] = useState<AnalysisIntakeReport | null>(null);
  const [selectedRequestKey, setSelectedRequestKey] = useState('');
  const [artifactRequestMessage, setArtifactRequestMessage] = useState<string | null>(null);
  const artifactRevision = useRef(0);
  const parseSequence = useRef({ sbom: 0, grype: 0 });
  const [bridgeState, setBridgeState] = useState<AgenticWebBridgeState>(() =>
    agenticWebAdapter.getState(),
  );

  const verifierState = getVerificationEngineState();

  useEffect(() => {
    const unsubscribe = agenticWebAdapter.subscribe((next) => {
      setBridgeState(next);
    });
    return () => {
      unsubscribe();
    };
  }, []);

  const hasValidSbom = sbomArtifact !== null && sbomArtifact.validationState !== 'invalid';
  const hasValidGrype = grypeArtifact !== null && grypeArtifact.validationState !== 'invalid';
  const canAnalyze = hasValidSbom && hasValidGrype;
  const hasAnyFile = sbomArtifact !== null || grypeArtifact !== null;
  const evidencePlan = useMemo(() => prepareArtifactEvidence(sbomArtifact, grypeArtifact), [sbomArtifact, grypeArtifact]);
  const selectedRequest = evidencePlan.requests.find(request => request.key === selectedRequestKey) ?? evidencePlan.requests[0];

  useEffect(() => {
    // A manual chat turn also replaces current-turn evidence; remove the old intake success message.
    if (bridgeState.isRunningTurn) setArtifactRequestMessage(null);
  }, [bridgeState.isRunningTurn]);

  // Keep minimal, sanitized metadata synchronized for website_get_hub_state (never full SBOMs).
  useEffect(() => {
    window.__vexmeshHubState = {
      getReadOnlyState: () => ({
        hub: 'VEXMesh Hub',
        milestone: 2,
        sbom:
          hasValidSbom && sbomArtifact
            ? {
                fileName: sbomArtifact.fileName,
                formatLabel: sbomArtifact.summary?.formatLabel ?? 'unknown',
                componentCount: sbomArtifact.summary?.componentCount ?? null,
              }
            : null,
        grype:
          hasValidGrype && grypeArtifact?.summary
            ? {
                fileName: grypeArtifact.fileName,
                matchCount: grypeArtifact.summary.matchCount,
                uniqueCveCount: grypeArtifact.summary.uniqueCveCount,
              }
            : null,
        findingsPreview:
          hasValidGrype && grypeArtifact?.summary
            ? grypeArtifact.summary.matches.slice(0, 25).map((m) => ({
                cveId: m.cveId,
                packageName: m.packageName,
                packageVersion: m.packageVersion,
                severity: m.severity,
              }))
            : [],
        publishers: [
          {
            id: 'ubuntu',
            name: 'Ubuntu Security Publisher',
            networkUrl: UBUNTU_PUBLISHER_URL,
            pageUrl: UBUNTU_PUBLISHER_PAGE,
            configured: true,
            status: publisherTransportLabel(bridgeState),
          },
          {
            id: 'redhat',
            name: 'Red Hat Publisher',
            configured: false,
            status: 'not_connected',
          },
          {
            id: 'supplier',
            name: 'Synthetic Supplier Publisher',
            configured: false,
            status: 'not_connected',
          },
        ],
      }),
    };
  }, [hasValidSbom, sbomArtifact, hasValidGrype, grypeArtifact, bridgeState.publisherTransport]);

  const evidenceOverviewItems: EvidenceCardItem[] = useMemo(() => {
    return EVIDENCE_OVERVIEW_ITEMS.map((item) => {
      if (item.id !== 'ubuntu') return item;
      const mappedState: EvidenceCardItem['state'] = bridgeState.publisherTransport === 'succeeded'
        ? 'connected' : bridgeState.publisherTransport === 'failed' ? 'error' : 'not_connected';
      return {
        ...item,
        state: mappedState,
        stateLabel: publisherTransportLabel(bridgeState),
        evidenceFormat: 'ubuntu-usn-fixture/v1',
        originNote: UBUNTU_PUBLISHER_URL,
      };
    });
  }, [bridgeState.publisherTransport]);

  // Combine locally parsed Grype rows with untouched structured Ubuntu sly_data records.
  // Never marks evidence cryptographically verified or emits final affected/not_affected verdicts.
  const realRows: VerificationResultRow[] = useMemo(() => {
    const grypeRows =
      grypeArtifact?.summary && grypeArtifact.validationState !== 'invalid'
        ? buildUnverifiedRowsFromGrype(grypeArtifact.summary)
        : [];

    return mergeUbuntuEvidence(grypeRows, bridgeState.evidenceRecords);
  }, [grypeArtifact, bridgeState.evidenceRecords]);

  async function handleSbomSelect(file: File) {
    const sequence = ++parseSequence.current.sbom;
    invalidateArtifactSelection();
    setSbomArtifact(null);
    setIsValidatingSbom(true);
    const result = await validateSbomFile(file);
    if (sequence !== parseSequence.current.sbom) return;
    setSbomArtifact(result);
    setIsValidatingSbom(false);
  }

  async function handleGrypeSelect(file: File) {
    const sequence = ++parseSequence.current.grype;
    invalidateArtifactSelection();
    setGrypeArtifact(null);
    setIsValidatingGrype(true);
    const result = await validateGrypeFile(file);
    if (sequence !== parseSequence.current.grype) return;
    setGrypeArtifact(result);
    setIsValidatingGrype(false);
  }

  function handleInitiateAnalysis() {
    if (!canAnalyze) return;
    setIsRunningIntake(true);
    const report = createIntakeReport(
      hasValidSbom ? sbomArtifact : null,
      hasValidGrype ? grypeArtifact : null,
      bridgeState.lifecycleState,
      bridgeState.consentHandlerAttached ? 'hook_attached_via_agentic_web' : 'not_initialized',
    );
    setIntakeReport(report);
    setIsRunningIntake(false);
  }

  function invalidateArtifactSelection() {
    artifactRevision.current++;
    setIntakeReport(null);
    setSelectedRequestKey('');
    setArtifactRequestMessage(null);
    agenticWebAdapter.invalidateArtifactEvidence();
  }

  async function handleRequestArtifactEvidence() {
    if (!selectedRequest || !intakeReport || bridgeState.isRunningTurn || isValidatingSbom || isValidatingGrype) return;
    const revision = artifactRevision.current;
    setArtifactRequestMessage('Request started. Review the official consent card in the Agentic Web console.');
    document.getElementById('agentic-web')?.scrollIntoView({ behavior: 'smooth' });
    try {
      await agenticWebAdapter.requestEvidenceForFinding(selectedRequest);
      if (revision !== artifactRevision.current) return;
      const state = agenticWebAdapter.getState();
      const record = state.lastRetrievedEvidence;
      setArtifactRequestMessage(!state.isRunningTurn && record && requestMatchesEvidence(selectedRequest, record)
        ? `Associated local fixture evidence with ${selectedRequest.cve} / ${selectedRequest.packageName} ${selectedRequest.packageVersion} on ${selectedRequest.release}. Integrity is unverified; applicability is pending.${state.providerError ? ` AI provider/model response failed: ${state.providerError}` : ''}`
        : state.lastError ?? state.reason);
    } catch (error) {
      if (revision === artifactRevision.current) setArtifactRequestMessage(error instanceof Error ? error.message : String(error));
    }
  }

  async function handleInitializeRuntime(mountEl: HTMLElement) {
    setIsInitializingRuntime(true);
    await agenticWebAdapter.initialize(mountEl);
    setIsInitializingRuntime(false);
  }

  async function handleSendLookup(promptText: string) {
    setArtifactRequestMessage(null);
    await agenticWebAdapter.requestEvidenceViaAgent(promptText);
  }

  function handleResetFiles() {
    parseSequence.current.sbom++;
    parseSequence.current.grype++;
    invalidateArtifactSelection();
    setIsValidatingSbom(false);
    setIsValidatingGrype(false);
    setSbomArtifact(null);
    setGrypeArtifact(null);
    setIntakeReport(null);
  }

  const tone: BadgeTone = bridgeState.publisherTransport === 'succeeded' ? 'valid' : bridgeState.publisherTransport === 'failed' ? 'danger' : 'neutral';

  return (
    <div className="app-shell">
      <Header lifecycleLabel={publisherTransportLabel(bridgeState)} lifecycleTone={tone} />

      <main className="container dashboard-main">
        <section className="hero-section" aria-labelledby="hero-heading">
          <div className="hero-copy">
            <div className="hero-eyebrow">
              <Layers size={13} aria-hidden="true" />
              Federated Vulnerability-Evidence Verification
            </div>
            <h1 id="hero-heading" className="hero-title">
              Verify vulnerability claims with independent, consent-gated publisher evidence.
            </h1>
            <p className="hero-description">
              Upload an SBOM and a Grype vulnerability scan report, then use the official Cognizant
              Agentic Web runtime to discover the independent Ubuntu Security Publisher, approve
              consent, and retrieve structured advisory evidence through the browser bridge.
            </p>
          </div>

          <aside className="hero-status-strip" aria-label="Platform runtime status">
            <div className="status-strip-row">
              <span className="status-strip-label">Agentic Web Runtime</span>
              <StatusBadge tone={bridgeState.runtimeInitialized ? 'valid' : 'neutral'} withDot>
                {bridgeState.runtimeInitialized ? 'Initialized' : 'Not initialized'}
              </StatusBadge>
            </div>
            <div className="status-strip-row">
              <span className="status-strip-label">Ubuntu Publisher</span>
              <StatusBadge tone={tone} withDot>
                {publisherTransportLabel(bridgeState)}
              </StatusBadge>
            </div>
            <div className="status-strip-row">
              <span className="status-strip-label">Publishers last contacted successfully</span>
              <span className="mono" style={{ fontSize: 12, color: 'var(--text-primary)' }}>
                {bridgeState.activePeers} / {bridgeState.totalPlannedPeers}
              </span>
            </div>
            <div className="status-strip-row">
              <span className="status-strip-label">Deterministic Verifier</span>
              <StatusBadge tone="neutral">
                {verifierState.status === 'not_implemented' ? 'Not active' : 'Ready'}
              </StatusBadge>
            </div>
          </aside>
        </section>

        <section id="intake" className="section-block" aria-labelledby="intake-heading">
          <div className="section-header">
            <div>
              <h2 id="intake-heading" className="section-title">
                Artifact Intake
              </h2>
              <p className="section-subtitle">
                Files stay strictly in your browser memory — only minimal CVE/package summaries are
                ever shared with the Hub&apos;s read-only <code className="mono">website_get_hub_state</code>{' '}
                tool.
              </p>
            </div>
          </div>

          <div className="upload-grid">
            <UploadCard<SbomSummary>
              id="sbom-upload"
              title="SBOM Document"
              subtitle="Software Bill of Materials (CycloneDX or SPDX)"
              accept=".json,.xml,.spdx,.cdx"
              formatHint="Accepts CycloneDX JSON, SPDX JSON, or XML"
              icon={<FileJson2 size={17} />}
              artifact={sbomArtifact}
              isValidating={isValidatingSbom}
              onFileSelected={handleSbomSelect}
              onClear={() => {
                parseSequence.current.sbom++;
                invalidateArtifactSelection();
                setIsValidatingSbom(false);
                setSbomArtifact(null);
              }}
              renderSummary={(summary) => (
                <>
                  <span className="file-stat-item">
                    Format: <strong>{summary.formatLabel}</strong>
                  </span>
                  {summary.specVersion && (
                    <span className="file-stat-item">
                      Spec: <strong>{summary.specVersion}</strong>
                    </span>
                  )}
                  {summary.componentCount !== null && (
                    <span className="file-stat-item">
                      Components: <strong>{summary.componentCount}</strong>
                    </span>
                  )}
                  {summary.documentName && (
                    <span className="file-stat-item">
                      Target: <strong>{summary.documentName}</strong>
                    </span>
                  )}
                </>
              )}
            />

            <UploadCard<GrypeSummary>
              id="grype-upload"
              title="Grype Vulnerability Report"
              subtitle="Scanner output generated with grype -o json"
              accept=".json"
              formatHint="Accepts Grype JSON containing a matches array"
              icon={<ShieldAlert size={17} />}
              artifact={grypeArtifact}
              isValidating={isValidatingGrype}
              onFileSelected={handleGrypeSelect}
              onClear={() => {
                parseSequence.current.grype++;
                invalidateArtifactSelection();
                setIsValidatingGrype(false);
                setGrypeArtifact(null);
              }}
              renderSummary={(summary) => (
                <>
                  <span className="file-stat-item">
                    Matches: <strong>{summary.matchCount}</strong>
                  </span>
                  <span className="file-stat-item">
                    Unique IDs: <strong>{summary.uniqueCveCount}</strong>
                  </span>
                  {summary.scannerVersion && (
                    <span className="file-stat-item">
                      Grype: <strong>v{summary.scannerVersion}</strong>
                    </span>
                  )}
                  <span className="file-stat-item">
                    Crit/High:{' '}
                    <strong>
                      {summary.severityBreakdown.critical}/{summary.severityBreakdown.high}
                    </strong>
                  </span>
                </>
              )}
            />
          </div>

          <AnalysisPanel
            canAnalyze={canAnalyze}
            hasAnyFile={hasAnyFile}
            isBusy={isRunningIntake || isValidatingSbom || isValidatingGrype}
            intakeReport={intakeReport}
            onInitiateAnalysis={handleInitiateAnalysis}
            onReset={handleResetFiles}
            evidencePlan={evidencePlan}
            selectedRequest={selectedRequest}
            onSelectRequest={(key) => {
              artifactRevision.current++;
              setSelectedRequestKey(key);
              setArtifactRequestMessage(null);
              agenticWebAdapter.invalidateArtifactEvidence();
            }}
            onRequestEvidence={handleRequestArtifactEvidence}
            runtimeInitialized={bridgeState.runtimeInitialized}
            isRequestRunning={bridgeState.isRunningTurn}
            requestMessage={artifactRequestMessage}
          />
        </section>

        <AgenticWebPanel
          bridgeState={bridgeState}
          onInitialize={handleInitializeRuntime}
          onSendLookup={handleSendLookup}
          isInitializing={isInitializingRuntime}
        />

        <PublisherOverview
          items={evidenceOverviewItems}
          activeConnectedCount={bridgeState.activePeers}
        />

        <ResultsTable
          realRows={realRows}
          previewMockRows={UI_PREVIEW_MOCK_ROWS}
          analysisTriggered={intakeReport !== null}
        />
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <span>VEXMesh Hub · Milestone 2 Agentic Web Integration (MIT License)</span>
          <span>
            Cognizant Agentic Web browser runtime vendored verbatim under Apache License 2.0.
          </span>
        </div>
      </footer>
    </div>
  );
}
