import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  PlugZap,
  Send,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type {
  AgenticWebBridgeState,
  UbuntuRuntimeLifecycleState,
} from '../types/agenticWeb';
import { agenticWebAdapter, publisherTransportLabel } from '../services/agenticWebAdapter';
import { StatusBadge, type BadgeTone } from './StatusBadge';

interface AgenticWebPanelProps {
  bridgeState: AgenticWebBridgeState;
  onInitialize: (mountEl: HTMLElement) => void;
  onSendLookup: (promptText: string) => void;
  isInitializing: boolean;
}

function lifecycleTone(state: UbuntuRuntimeLifecycleState): BadgeTone {
  switch (state) {
    case 'connected':
    case 'evidence_received':
      return 'valid';
    case 'awaiting_consent':
    case 'retrieving_evidence':
      return 'pending';
    case 'connection_failed':
    case 'provider_failed':
    case 'turn_failed':
    case 'request_declined':
    case 'turn_cancelled':
      return 'danger';
    case 'publisher_not_discovered':
      return 'info';
    default:
      return 'neutral';
  }
}

export function AgenticWebPanel({
  bridgeState,
  onInitialize,
  onSendLookup,
  isInitializing,
}: AgenticWebPanelProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [customQuery, setCustomQuery] = useState(
    'Lookup Ubuntu evidence for CVE-2023-0286 libssl3 3.0.2-0ubuntu1.7 jammy',
  );

  useEffect(() => {
    if (mountRef.current) {
      agenticWebAdapter.attachMount(mountRef.current);
    }
    return () => agenticWebAdapter.detachMount();
  }, []);

  function handleInitClick() {
    if (mountRef.current) {
      onInitialize(mountRef.current);
    }
  }

  return (
    <section id="agentic-web" className="section-block" aria-labelledby="agentic-web-heading">
      <div className="section-header">
        <div>
          <h2 id="agentic-web-heading" className="section-title">
            Agentic Web Console — Ubuntu Security Publisher
          </h2>
          <p className="section-subtitle">
            Runs the official Cognizant Agentic Web runtime (<code className="mono">/runtime/index.js</code>).
            Partner discovery, consent, hidden iframe, and <code className="mono">MessageChannel</code>{' '}
            bridge execution happen strictly through the framework — zero direct HTTP fallback.
          </p>
        </div>
        <StatusBadge tone={lifecycleTone(bridgeState.lifecycleState)} withDot>
          {bridgeState.lifecycleLabel}
        </StatusBadge>
      </div>

      <div className="card agentic-panel">
        <div className="agentic-top-bar">
          <div className="agentic-status-copy">
            <div className="agentic-status-title">
              Current request: <span className="mono">{bridgeState.lifecycleLabel}</span>
            </div>
            <div className="agentic-status-reason">{bridgeState.reason}</div>
          </div>

          <div className="analysis-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={bridgeState.runtimeInitialized || isInitializing}
              onClick={handleInitClick}
            >
              <PlugZap size={14} aria-hidden="true" />
              {bridgeState.runtimeInitialized
                ? 'Runtime Initialized'
                : isInitializing
                  ? 'Initializing…'
                  : 'Initialize Agentic Web Runtime'}
            </button>
          </div>
        </div>

        <div className="agentic-state-grid">
          <div className="agentic-state-item">
            <span className="agentic-state-label">Hub Manifest</span>
            <span className="mono">{bridgeState.manifestLoaded ? 'Loaded' : 'Not loaded'}</span>
          </div>
          <div className="agentic-state-item">
            <span className="agentic-state-label">Consent Hook</span>
            <span className="mono">
              {bridgeState.consentHandlerAttached ? 'Attached (official)' : 'Not attached'}
            </span>
          </div>
          <div className="agentic-state-item">
            <span className="agentic-state-label">Ubuntu last contact</span>
            <span className="mono">
              {publisherTransportLabel(bridgeState)}
            </span>
            {bridgeState.publisherLastSuccessAt && <small>Last success: {bridgeState.publisherLastSuccessAt}</small>}
          </div>
          <div className="agentic-state-item">
            <span className="agentic-state-label">Structured Records</span>
            <span className="mono">{bridgeState.evidenceRecords.length} received this turn</span>
          </div>
          <div className="agentic-state-item">
            <span className="agentic-state-label">AI provider/model response</span>
            <span className="mono">{bridgeState.providerStatus}{bridgeState.providerHttpStatus ? ` (HTTP ${bridgeState.providerHttpStatus})` : ''}</span>
          </div>
          <div className="agentic-state-item">
            <span className="agentic-state-label">Current evidence acceptance</span>
            <span>{bridgeState.evidenceAcceptance === 'validated' ? 'Fixture schema and request matched'
              : bridgeState.evidenceAcceptance === 'unvalidated' ? 'Runtime accepted; validation not established'
              : bridgeState.evidenceAcceptance === 'runtime_accepted' ? 'Runtime accepted; checking payload' : 'No evidence established'}</span>
          </div>
        </div>

        {bridgeState.evidenceNotice && <p className="file-summary-box" role="status">{bridgeState.evidenceNotice}</p>}

        {bridgeState.lastError && (
          <div className="intake-banner is-error" role="alert">
            <AlertTriangle size={16} className="intake-banner-icon-error" aria-hidden="true" />
            <div>
              <strong>{bridgeState.providerError ? 'AI provider/model failure:' : 'Current request notice:'}</strong> {bridgeState.lastError}
            </div>
          </div>
        )}

        {bridgeState.lastConsent && (
          <div className="consent-status-bar">
            <span>
              <strong>Last consent prompt:</strong> {bridgeState.lastConsent.peerLabel} (
              <code className="mono">{bridgeState.lastConsent.peerOrigin}</code>) — decision:{' '}
              <code className="mono">{bridgeState.lastConsent.decision}</code>
            </span>
          </div>
        )}

        {bridgeState.runtimeInitialized && (
          <div className="agentic-lookup-controls">
            <label htmlFor="ubuntu-lookup-input" className="agentic-state-label">
              Concise lookup request (&lt; 140 chars shown on consent card; never sends full SBOM)
            </label>
            <div className="agentic-lookup-row">
              <input
                id="ubuntu-lookup-input"
                type="text"
                maxLength={140}
                className="search-input agentic-lookup-input"
                value={customQuery}
                onChange={(e) => setCustomQuery(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={bridgeState.isRunningTurn || !customQuery.trim()}
                onClick={() => onSendLookup(customQuery)}
              >
                <Send size={13} aria-hidden="true" />
                Send via Agent
              </button>
            </div>
            <div className="agentic-quick-buttons">
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={bridgeState.isRunningTurn}
                onClick={() => {
                  const q =
                    'Lookup Ubuntu evidence for CVE-2023-0286 libssl3 3.0.2-0ubuntu1.7 jammy';
                  setCustomQuery(q);
                  onSendLookup(q);
                }}
              >
                Preset: CVE-2023-0286 (libssl3)
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={bridgeState.isRunningTurn}
                onClick={() => {
                  const q =
                    'Lookup Ubuntu evidence for CVE-2023-38545 curl 7.81.0-1ubuntu1.13 jammy';
                  setCustomQuery(q);
                  onSendLookup(q);
                }}
              >
                Preset: CVE-2023-38545 (curl)
              </button>
            </div>
          </div>
        )}

        <div className="agentic-mount-wrap">
          {!bridgeState.runtimeInitialized && (
            <div className="agentic-mount-placeholder">
              The official Agentic Web widget (chat, ⚙ AI model settings, and consent card) will
              mount here after you click <strong>Initialize Agentic Web Runtime</strong>.
            </div>
          )}
          <div
            ref={mountRef}
            id="agent-app"
            className="agentic-mount"
            aria-label="Official Agentic Web runtime interface"
            hidden={!bridgeState.runtimeInitialized}
          />
        </div>

        {bridgeState.evidenceRecords.length > 0 && (
          <div className="structured-evidence-wrap">
            <div className="structured-evidence-head">
              <ShieldAlert size={15} color="#fbbf24" aria-hidden="true" />
              <span>
                Structured Evidence Received via Bridge (<code className="mono">sly_data</code>) —
                Not LLM Prose, Not Cryptographically Verified
              </span>
            </div>
            <div className="structured-evidence-grid">
              {bridgeState.evidenceRecords.map((record) => (
                <article
                  key={JSON.stringify([record.cve, record.packageName, record.ubuntuRelease, record.packageVersion, record.retrievedAt])}
                  className="structured-evidence-card"
                >
                  <div className="evidence-card-top">
                    <span className="mono" style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
                      {record.cve} · {record.packageName}
                    </span>
                    <StatusBadge tone="pending" withDot>
                      local_fixture · unverified
                    </StatusBadge>
                  </div>
                  <div className="evidence-card-foot">
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Advisory</span>
                      <span className="evidence-meta-value">{record.advisoryId ?? 'None'}</span>
                    </div>
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Release</span>
                      <span className="evidence-meta-value">{record.ubuntuRelease}</span>
                    </div>
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Requested Version</span>
                      <span className="evidence-meta-value">{record.packageVersion ?? 'not specified'}</span>
                    </div>
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Fixed Version</span>
                      <span className="evidence-meta-value">{record.fixedVersion ?? 'unknown'}</span>
                    </div>
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Retrieved At</span>
                      <span className="evidence-meta-value">{record.retrievedAt}</span>
                    </div>
                    {record.sourceUrl && (
                      <div className="evidence-meta-row">
                        <span className="evidence-meta-label">Source</span>
                        <a
                          href={record.sourceUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="evidence-meta-value"
                          style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
                        >
                          {record.advisoryId ?? 'Advisory'} <ExternalLink size={11} aria-hidden="true" />
                        </a>
                      </div>
                    )}
                    <div className="evidence-meta-row">
                      <span className="evidence-meta-label">Crypto Verified</span>
                      <span className="evidence-meta-value">false (pending Milestone 3)</span>
                    </div>
                  </div>
                </article>
              ))}
            </div>
          </div>
        )}

        <details className="trace-details">
          <summary>
            <Terminal size={13} aria-hidden="true" />
            Live Agentic Web TraceBus Log ({bridgeState.traceLog.length} events)
          </summary>
          {bridgeState.traceLog.length === 0 ? (
            <p className="trace-empty">No runtime events recorded yet.</p>
          ) : (
            <ul className="trace-list">
              {bridgeState.traceLog.map((ev, idx) => (
                <li
                  key={`${ev.seq}-${idx}`}
                  className={ev.status === 'error' ? 'trace-item is-error' : 'trace-item'}
                >
                  <span className="mono trace-time">#{ev.seq}</span>
                  <span>{ev.summary}</span>
                </li>
              ))}
            </ul>
          )}
        </details>
      </div>
    </section>
  );
}
