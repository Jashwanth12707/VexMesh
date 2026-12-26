import { Building2, Server, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { EvidenceCardItem } from '../types/evidence';
import { StatusBadge, type BadgeTone } from './StatusBadge';

interface PublisherOverviewProps {
  items: EvidenceCardItem[];
  activeConnectedCount: number;
}

function cardIcon(id: EvidenceCardItem['id']) {
  switch (id) {
    case 'ubuntu':
      return <Server size={16} aria-hidden="true" />;
    case 'redhat':
      return <Server size={16} aria-hidden="true" />;
    case 'supplier':
      return <Building2 size={16} aria-hidden="true" />;
    case 'verification':
      return <ShieldCheck size={16} aria-hidden="true" />;
  }
}

function cardTone(state: EvidenceCardItem['state']): BadgeTone {
  switch (state) {
    case 'connected':
      return 'valid';
    case 'pending':
      return 'pending';
    case 'error':
      return 'danger';
    default:
      return 'neutral';
  }
}

export function PublisherOverview({ items, activeConnectedCount }: PublisherOverviewProps) {
  return (
    <section id="evidence" className="section-block" aria-labelledby="evidence-heading">
      <div className="section-header">
        <div>
          <h2 id="evidence-heading" className="section-title">
            Evidence &amp; Verification Overview
          </h2>
          <p className="section-subtitle">
            Ubuntu Security Publisher is configured via Agentic Web (local fixture prototype). Red
            Hat, Synthetic Supplier, and deterministic verification remain pending.
          </p>
        </div>
        <StatusBadge tone={activeConnectedCount > 0 ? 'valid' : 'neutral'}>
          {activeConnectedCount} of 3 publishers — last contact succeeded
        </StatusBadge>
      </div>

      <div className="evidence-grid">
        {items.map((item) => (
          <article key={item.id} className="card evidence-card">
            <div className="evidence-card-top">
              <div className="upload-card-title-group">
                <div className="icon-box" aria-hidden="true">
                  {cardIcon(item.id)}
                </div>
                <div>
                  <h3 className="evidence-card-title">{item.title}</h3>
                  <div className="evidence-card-subtitle">{item.subtitle}</div>
                </div>
              </div>
              <StatusBadge tone={cardTone(item.state)} withDot>
                {item.stateLabel}
              </StatusBadge>
            </div>

            <p className="evidence-card-desc">{item.description}</p>

            <div className="evidence-card-foot">
              <div className="evidence-meta-row">
                <span className="evidence-meta-label">Evidence format</span>
                <span className="evidence-meta-value">{item.evidenceFormat}</span>
              </div>
              <div className="evidence-meta-row">
                <span className="evidence-meta-label">Role</span>
                <span className="evidence-meta-value">{item.plannedRole}</span>
              </div>
              <div className="evidence-meta-row">
                <span className="evidence-meta-label">Status note</span>
                <span className="evidence-meta-value">{item.originNote}</span>
              </div>
            </div>
          </article>
        ))}
      </div>

      <div
        className="intake-banner"
        role="note"
        style={{ borderColor: 'var(--border-default)', background: 'var(--bg-surface)' }}
      >
        <ShieldQuestion
          size={17}
          color="#9fb0c7"
          style={{ flexShrink: 0, marginTop: 2 }}
          aria-hidden="true"
        />
        <div>
          <strong style={{ color: 'var(--text-primary)' }}>No direct HTTP fallback.</strong>{' '}
          VEXMesh communicates with the Ubuntu Security Publisher exclusively through the official
          Cognizant Agentic Web consent &amp; <code className="mono">MessageChannel</code> bridge
          path. Received evidence remains unverified until deterministic checks run in Milestone 3+.
        </div>
      </div>
    </section>
  );
}
