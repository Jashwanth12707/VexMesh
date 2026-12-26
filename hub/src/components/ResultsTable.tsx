import { useMemo, useState } from 'react';
import { AlertTriangle, Eye, EyeOff, FileSearch, Search } from 'lucide-react';
import type {
  ApplicabilityStatus,
  IntegrityStatus,
  VerificationResultRow,
} from '../types/evidence';
import { StatusBadge, type BadgeTone } from './StatusBadge';

interface ResultsTableProps {
  realRows: VerificationResultRow[];
  previewMockRows: VerificationResultRow[];
  analysisTriggered: boolean;
}

function integrityBadgeMeta(status: IntegrityStatus): { tone: BadgeTone; label: string } {
  switch (status) {
    case 'verified':
      return { tone: 'valid', label: 'Verified' };
    case 'hash_mismatch':
      return { tone: 'danger', label: 'Hash Mismatch' };
    case 'unsigned':
      return { tone: 'pending', label: 'Unsigned' };
    case 'pending':
      return { tone: 'pending', label: 'Pending' };
    default:
      return { tone: 'neutral', label: 'Not Verified' };
  }
}

function applicabilityBadgeMeta(status: ApplicabilityStatus): { tone: BadgeTone; label: string } {
  switch (status) {
    case 'fixed':
      return { tone: 'valid', label: 'Fixed' };
    case 'not_affected':
      return { tone: 'valid', label: 'Not Affected' };
    case 'affected':
      return { tone: 'danger', label: 'Affected' };
    case 'under_investigation':
      return { tone: 'pending', label: 'Under Investigation' };
    case 'not_evaluated':
      return { tone: 'neutral', label: 'Not Evaluated' };
    default:
      return { tone: 'pending', label: 'Pending' };
  }
}

export function ResultsTable({
  realRows,
  previewMockRows,
  analysisTriggered,
}: ResultsTableProps) {
  const [showPreviewMock, setShowPreviewMock] = useState(false);
  const [query, setQuery] = useState('');

  const activeRows = showPreviewMock ? previewMockRows : realRows;

  const filteredRows = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return activeRows;
    return activeRows.filter(
      (row) =>
        row.cveId.toLowerCase().includes(trimmed) ||
        row.packageName.toLowerCase().includes(trimmed) ||
        row.packageVersion.toLowerCase().includes(trimmed) ||
        row.publisherEvidence.publisherLabel.toLowerCase().includes(trimmed) ||
        row.explanation.toLowerCase().includes(trimmed),
    );
  }, [activeRows, query]);

  return (
    <section id="results" className="section-block" aria-labelledby="results-heading">
      <div className="section-header">
        <div>
          <h2 id="results-heading" className="section-title">
            Evidence Verification Results
          </h2>
          <p className="section-subtitle">
            Displays CVE findings alongside publisher statements, cryptographic integrity status,
            applicability evaluation, and deterministic verification explanations.
          </p>
        </div>
        <button
          type="button"
          className={`btn btn-sm ${showPreviewMock ? 'btn-preview-active' : 'btn-secondary'}`}
          onClick={() => setShowPreviewMock((prev) => !prev)}
          aria-pressed={showPreviewMock}
        >
          {showPreviewMock ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
          {showPreviewMock ? 'Exit UI Preview (Mock Data)' : 'Preview Layout (Mock Data)'}
        </button>
      </div>

      <div className="card results-card">
        <div className="results-toolbar">
          <div className="search-input-wrap">
            <Search size={14} className="search-icon" aria-hidden="true" />
            <label htmlFor="results-search" className="sr-only">
              Filter results by CVE, package, version, or publisher
            </label>
            <input
              id="results-search"
              type="search"
              className="search-input"
              placeholder="Filter by CVE, package, version, or publisher…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {showPreviewMock ? (
              <StatusBadge tone="pending" withDot>
                UI Preview — Mock Data Only
              </StatusBadge>
            ) : (
              <StatusBadge tone="neutral">
                {realRows.length === 0
                  ? 'Awaiting input report'
                  : `${realRows.length} local Grype match${realRows.length === 1 ? '' : 'es'} · unverified`}
              </StatusBadge>
            )}
          </div>
        </div>

        {showPreviewMock && (
          <div className="preview-warning-banner" role="alert">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>
              UI PREVIEW MODE ACTIVE — The rows below are synthetic mock examples showing column
              formatting only. They are NOT real security evidence or verified verdicts.
            </span>
          </div>
        )}

        <div className="table-scroll">
          <table className="results-table">
            <thead>
              <tr>
                <th scope="col">CVE Identifier</th>
                <th scope="col">Scanner Package</th>
                <th scope="col">Detected Version</th>
                <th scope="col">Publisher Evidence</th>
                <th scope="col">Evidence Integrity</th>
                <th scope="col">Applicability</th>
                <th scope="col">Verification Explanation</th>
              </tr>
            </thead>
            <tbody>
              {filteredRows.length > 0 &&
                filteredRows.map((row) => {
                  const integrity = integrityBadgeMeta(row.integrityStatus);
                  const applicability = applicabilityBadgeMeta(row.applicabilityStatus);

                  return (
                    <tr key={row.id}>
                      <td>
                        <div className="cell-cve">{row.cveId}</div>
                        <div className="cell-sub">
                          {row.severity ? `Severity: ${row.severity}` : 'Severity: unknown'}
                        </div>
                      </td>
                      <td>
                        <div className="cell-pkg">{row.packageName}</div>
                        {row.packageType && <div className="cell-sub">type: {row.packageType}</div>}
                        {row.distribution && <div className="cell-sub">{row.distribution.name} {row.distribution.version}</div>}
                      </td>
                      <td>
                        <span className="cell-pkg">{row.packageVersion}</span>
                      </td>
                      <td>
                        <div style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                          {row.publisherEvidence.publisherLabel}
                        </div>
                        <div className="cell-sub">{row.publisherEvidence.formatLabel}</div>
                        <div className="cell-sub">{row.publisherEvidence.statementSummary}</div>
                      </td>
                      <td>
                        <StatusBadge tone={integrity.tone} withDot>
                          {row.isPreviewMock ? `${integrity.label} (mock)` : integrity.label}
                        </StatusBadge>
                      </td>
                      <td>
                        <StatusBadge tone={applicability.tone} withDot>
                          {row.isPreviewMock
                            ? `${applicability.label} (mock)`
                            : applicability.label}
                        </StatusBadge>
                      </td>
                      <td className="cell-explanation">{row.explanation}</td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>

        {filteredRows.length === 0 && (
          <div className="results-empty">
            <FileSearch size={28} color="#6f829c" aria-hidden="true" />
            <h3 className="results-empty-title">
              {activeRows.length > 0
                ? 'No rows match your filter'
                : analysisTriggered
                  ? 'Local intake complete — no Grype findings loaded'
                  : 'No vulnerability records loaded yet'}
            </h3>
            <p className="results-empty-text">
              {activeRows.length > 0
                ? 'Clear or adjust the search text to view all loaded entries.'
                : 'Upload a Grype JSON report above to populate detected CVEs and packages locally with pending verification status, or toggle “Preview Layout (Mock Data)” to inspect the target table states.'}
            </p>
          </div>
        )}

        <div className="results-footer">
          <span>
            Showing {filteredRows.length} of {activeRows.length} row
            {activeRows.length === 1 ? '' : 's'}
            {showPreviewMock ? ' (synthetic UI preview only)' : ''}
          </span>
          <span>Deterministic verification rules: pending (shared/verification/)</span>
        </div>
      </div>
    </section>
  );
}
