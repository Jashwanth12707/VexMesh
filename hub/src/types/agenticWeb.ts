/**
 * Types for the real Cognizant Agentic Web runtime integration (Milestone 2).
 *
 * All publisher connection states are driven strictly by genuine runtime
 * lifecycle events (TraceBus + Engine hooks), never simulated.
 */

export type UbuntuRuntimeLifecycleState =
  | 'runtime_not_initialized'
  | 'publisher_not_discovered'
  | 'awaiting_consent'
  | 'connected'
  | 'retrieving_evidence'
  | 'evidence_received'
  | 'request_declined'
  | 'turn_cancelled'
  | 'no_evidence'
  | 'evidence_unvalidated'
  | 'provider_failed'
  | 'turn_failed'
  | 'connection_failed';

export interface PlannedPeerConfig {
  id: 'ubuntu' | 'redhat' | 'supplier';
  displayName: string;
  plannedNetworkName: string;
  evidenceProtocol: string;
  status: 'configured_prototype' | 'not_connected';
  networkUrl?: string;
  pageUrl?: string;
  originRequirement: string;
}

export interface UbuntuEvidenceRecord {
  schema: 'vexmesh-ubuntu-evidence/v1';
  publisherId: 'ubuntu';
  publisherName: string;
  dataSource: 'local_fixture';
  dataSourceNote: string;
  cryptographicallyVerified: false;
  found: boolean;
  evidenceStatus: 'fixture_advisory_found' | 'not_found_in_fixture';
  cve: string;
  packageName: string;
  packageVersion: string | null;
  sourcePackage?: string;
  affectedPackages?: string[];
  ubuntuRelease: string;
  fixedVersion: string | null;
  advisoryId: string | null;
  sourceUrl: string | null;
  retrievedAt: string;
  summary: string;
}

export interface AgenticTraceEntry {
  seq: number;
  phase: string;
  kind: string;
  status?: string;
  summary: string;
  timestamp: string;
}

export interface ConsentPromptInfo {
  peerLabel: string;
  peerOrigin: string;
  requestText: string;
  decision: 'pending' | 'allow' | 'always' | 'decline';
}

export interface AgenticWebBridgeState {
  lifecycleState: UbuntuRuntimeLifecycleState;
  lifecycleLabel: string;
  runtimeInitialized: boolean;
  manifestLoaded: boolean;
  consentHandlerAttached: boolean;
  hasApiKeyConfigured: boolean;
  isRunningTurn: boolean;
  ubuntuConnected: boolean;
  activePeers: number;
  publisherTransport: 'not_contacted' | 'succeeded' | 'failed';
  publisherLastSuccessAt: string | null;
  publisherLastError: string | null;
  providerStatus: 'idle' | 'running' | 'succeeded' | 'failed';
  providerError: string | null;
  providerHttpStatus: number | null;
  evidenceAcceptance: 'none' | 'runtime_accepted' | 'validated' | 'unvalidated';
  evidenceNotice: string | null;
  totalPlannedPeers: number;
  lastConsent: ConsentPromptInfo | null;
  lastError: string | null;
  lastRetrievedEvidence: UbuntuEvidenceRecord | null;
  evidenceRecords: UbuntuEvidenceRecord[];
  traceLog: AgenticTraceEntry[];
  reason: string;
}

export interface HubReadOnlySnapshot {
  hub: 'VEXMesh Hub';
  milestone: 2;
  sbom: {
    fileName: string;
    formatLabel: string;
    componentCount: number | null;
  } | null;
  grype: {
    fileName: string;
    matchCount: number;
    uniqueCveCount: number;
  } | null;
  findingsPreview: Array<{
    cveId: string;
    packageName: string;
    packageVersion: string;
    severity: string;
  }>;
  publishers: Array<{
    id: string;
    name: string;
    networkUrl?: string;
    pageUrl?: string;
    configured: boolean;
    status: string;
  }>;
}

export interface VerificationEngineState {
  status: 'not_implemented';
  hashIndexLoaded: boolean;
  deterministicRulesReady: boolean;
  reason: string;
}
