import type { EvidenceCardItem } from '../types/evidence';

export const EVIDENCE_OVERVIEW_ITEMS: EvidenceCardItem[] = [
  {
    id: 'ubuntu',
    title: 'Ubuntu Evidence',
    subtitle: 'Ubuntu Publisher',
    evidenceFormat: 'OpenVEX / USN',
    state: 'not_connected',
    stateLabel: 'Not Connected',
    description:
      'Independent publisher site planned to expose Ubuntu Security Notices and OpenVEX status statements over an Agentic Web bridge.',
    plannedRole: 'OS package advisory & backport evidence',
    originNote: 'Awaiting publisher deployment',
  },
  {
    id: 'redhat',
    title: 'Red Hat Evidence',
    subtitle: 'Red Hat Publisher',
    evidenceFormat: 'CSAF / VEX',
    state: 'not_connected',
    stateLabel: 'Not Connected',
    description:
      'Independent publisher site planned to expose Red Hat security advisories and CSAF/VEX documents through the Agentic Web runtime.',
    plannedRole: 'RPM / enterprise distro VEX evidence',
    originNote: 'Awaiting publisher deployment',
  },
  {
    id: 'supplier',
    title: 'Supplier Evidence',
    subtitle: 'Synthetic Supplier Publisher',
    evidenceFormat: 'App VEX / Mitigation',
    state: 'not_connected',
    stateLabel: 'Not Connected',
    description:
      'Independent synthetic supplier site planned to provide application-specific reachability notes and documented mitigation statements.',
    plannedRole: 'First-party & supplier mitigations',
    originNote: 'Awaiting publisher deployment',
  },
  {
    id: 'verification',
    title: 'Verification Status',
    subtitle: 'Deterministic Verifier',
    evidenceFormat: 'Hash Index + Rules',
    state: 'pending',
    stateLabel: 'Pending',
    description:
      'Deterministic code will verify document hashes, provenance, and package/version applicability before any final status is shown.',
    plannedRole: 'Non-LLM verdict enforcement',
    originNote: 'Planned in shared/verification/',
  },
];
