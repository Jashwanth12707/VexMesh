import { observeRemoteEvidence, type RemoteResolver } from './remoteEvidenceObserver.ts';
import { ubuntuEvidenceKey } from './ubuntuEvidence.ts';
import { TurnEvidenceTracker, type NsTraceEventDetail, type NsTurnOptions } from './runtimeTurn.ts';
import { buildUbuntuLookupPrompt, requestMatchesEvidence, type UbuntuFindingRequest } from './artifactEvidence.ts';
import type {
  AgenticTraceEntry,
  AgenticWebBridgeState,
  HubReadOnlySnapshot,
  PlannedPeerConfig,
  UbuntuEvidenceRecord,
  UbuntuRuntimeLifecycleState,
} from '../types/agenticWeb';

/**
 * Planned publisher peers. Only Ubuntu Security Publisher is configured as a
 * prototype in Milestone 2; Red Hat and Supplier remain disconnected.
 *
 * All partner communication happens exclusively through the official Cognizant
 * Agentic Web runtime (loaded dynamically from /runtime/index.js).
 * No direct HTTP fetches to publisher endpoints exist in this adapter.
 */
export const UBUNTU_PUBLISHER_URL = 'http://localhost:8091/ubuntu_security_publisher';
export const UBUNTU_PUBLISHER_PAGE = 'http://localhost:8091/';

export const PLANNED_AGENTIC_PEERS: PlannedPeerConfig[] = [
  {
    id: 'ubuntu',
    displayName: 'Ubuntu Security Publisher',
    plannedNetworkName: 'ubuntu_security_publisher',
    evidenceProtocol: 'ubuntu-usn-fixture/v1 (local fixture)',
    status: 'configured_prototype',
    networkUrl: UBUNTU_PUBLISHER_URL,
    pageUrl: UBUNTU_PUBLISHER_PAGE,
    originRequirement: 'Separate origin: http://localhost:8091 (Hub on http://127.0.0.1:5173)',
  },
  {
    id: 'redhat',
    displayName: 'Red Hat Publisher',
    plannedNetworkName: 'redhat_security_publisher',
    evidenceProtocol: 'CSAF / VEX',
    status: 'not_connected',
    originRequirement: 'Distinct origin required (planned Milestone 3+).',
  },
  {
    id: 'supplier',
    displayName: 'Synthetic Supplier Publisher',
    plannedNetworkName: 'supplier_evidence_publisher',
    evidenceProtocol: 'Application VEX & Mitigation',
    status: 'not_connected',
    originRequirement: 'Distinct origin required (planned Milestone 3+).',
  },
];

export const LIFECYCLE_LABELS: Record<UbuntuRuntimeLifecycleState, string> = {
  runtime_not_initialized: 'Runtime not initialized',
  publisher_not_discovered: 'Publisher not discovered',
  awaiting_consent: 'Awaiting consent',
  connected: 'Connected',
  retrieving_evidence: 'Retrieving evidence',
  evidence_received: 'Evidence received',
  connection_failed: 'Connection failed',
  request_declined: 'Request declined',
  turn_cancelled: 'Turn cancelled',
  no_evidence: 'No fresh evidence',
  evidence_unvalidated: 'Runtime acceptance — evidence not validated',
  provider_failed: 'AI provider/model response failed',
  turn_failed: 'Agent turn failed',
};

// Minimal structural interfaces for the official Agentic Web JS runtime loaded at runtime.
interface NsConsentInfo {
  kind?: string;
  peerLabel?: string;
  peerOrigin?: string;
  requestText?: string;
}

export interface NsEngine extends RemoteResolver {
  mockLLM?: boolean;
  publisherFundedLLM?: boolean;
  byokKey?: string;
  slyData?: Record<string, unknown>;
  onConsent?: ((info: NsConsentInfo) => Promise<'allow' | 'always' | 'decline'>) | null;
  runTurn: (text: string, options?: NsTurnOptions) => Promise<NsTurnResult>;
}

export interface NsTurnResult {
  text: string;
  turnId?: string;
  slyData?: Record<string, unknown>;
  [key: string]: unknown;
}

interface NsTraceBus extends EventTarget {
  addEventListener: (
    type: 'event',
    listener: (ev: Event) => void,
  ) => void;
  removeEventListener: (
    type: 'event',
    listener: (ev: Event) => void,
  ) => void;
}

export interface NsBootResult {
  engine: NsEngine;
  trace: NsTraceBus;
}

type RuntimeLoader = (url: string) => Promise<{
  boot: (root: HTMLElement, opts: { originUrl: string; sandboxWorkerUrl: string }) => Promise<NsBootResult>;
}>;
const loadOfficialRuntime: RuntimeLoader = async url => import(/* @vite-ignore */ url);

declare global {
  interface Window {
    __vexmeshHubState?: {
      getReadOnlyState: () => HubReadOnlySnapshot;
    };
  }
}

type StateListener = (state: AgenticWebBridgeState) => void;

const MAX_TRACE_ENTRIES = 60;

function summarizeTraceEvent(detail: NsTraceEventDetail): string {
  const kind = detail.kind || 'event';
  const phase = detail.phase || 'note';
  if (kind === 'consent') {
    return `Consent ${detail.decision ?? 'updated'} for ${detail.peerOrigin ?? 'peer'}`;
  }
  if (kind === 'remote_fetch') {
    if (detail.status === 'error') {
      return `Remote discovery failed (${detail.peerOrigin ?? 'peer'}): ${detail.error ?? 'error'}`;
    }
    if (phase === 'end') {
      return `Discovered & bridged ${detail.network ?? 'remote network'} (${detail.peerOrigin ?? 'peer'})`;
    }
    return `Discovering ${detail.peerOrigin ?? 'peer'} manifest & bridge…`;
  }
  if (kind === 'remote_call') {
    if (detail.status === 'error') {
      return `Remote call failed (${detail.peerOrigin ?? 'peer'}): ${detail.error ?? 'error'}`;
    }
    return phase === 'end'
      ? `Remote call finished (${detail.peerOrigin ?? 'peer'})`
      : `Invoking remote network ${detail.network ?? ''} (${detail.peerOrigin ?? 'peer'})…`;
  }
  if (kind === 'tool') {
    if (detail.status === 'error') {
      return `Tool ${detail.tool ?? ''} failed: ${detail.error ?? 'error'}`;
    }
    return phase === 'end'
      ? `Tool ${detail.tool ?? ''} completed`
      : `Calling tool ${detail.tool ?? ''}…`;
  }
  if (kind === 'sly_data_accepted') {
    return `Structured sly_data accepted from ${detail.peerOrigin ?? 'peer'}: ${(detail.keys || []).join(', ')}`;
  }
  if (kind === 'compile' && phase === 'end') {
    return detail.status === 'error'
      ? `Hub network compile failed: ${detail.error ?? 'error'}`
      : `Compiled Hub network "${detail.network ?? 'vexmesh_hub'}"`;
  }
  if (kind === 'composition_limit') {
    return `Skipped peer call: ${detail.reason ?? 'limit reached'}`;
  }
  return `${phase} ${kind}${detail.status === 'error' ? `: ${detail.error ?? 'error'}` : ''}`;
}

export function createInitialBridgeState(): AgenticWebBridgeState {
  return {
    lifecycleState: 'runtime_not_initialized',
    lifecycleLabel: LIFECYCLE_LABELS.runtime_not_initialized,
    runtimeInitialized: false,
    manifestLoaded: false,
    consentHandlerAttached: false,
    hasApiKeyConfigured: false,
    isRunningTurn: false,
    ubuntuConnected: false,
    activePeers: 0,
    publisherTransport: 'not_contacted',
    publisherLastSuccessAt: null,
    publisherLastError: null,
    providerStatus: 'idle',
    providerError: null,
    providerHttpStatus: null,
    evidenceAcceptance: 'none',
    evidenceNotice: null,
    totalPlannedPeers: PLANNED_AGENTIC_PEERS.length,
    lastConsent: null,
    lastError: null,
    lastRetrievedEvidence: null,
    evidenceRecords: [],
    traceLog: [],
    reason:
      'Click "Initialize Agentic Web Runtime" to boot /runtime/index.js from this Hub origin. Initializing does NOT contact Ubuntu until you request evidence and approve the consent card.',
  };
}

/**
 * Publishes ONLY minimal, sanitized read-only metadata to window.__vexmeshHubState
 * so /site-actions.js (`website_get_hub_state`) never reads raw SBOMs or API keys.
 */
export function publishReadOnlyHubSnapshot(snapshot: HubReadOnlySnapshot): void {
  if (typeof window === 'undefined') return;
  window.__vexmeshHubState = {
    getReadOnlyState: () => snapshot,
  };
}

/**
 * Manages the single live Agentic Web Engine instance behind the Hub adapter boundary.
 */
export class AgenticWebAdapter {
  private engine: NsEngine | null = null;
  private trace: NsTraceBus | null = null;
  private traceListener: ((ev: Event) => void) | null = null;
  private state: AgenticWebBridgeState = createInitialBridgeState();
  private listeners = new Set<StateListener>();
  private bootPromise: Promise<AgenticWebBridgeState> | null = null;
  private runtimeRoot: HTMLElement | null = null;
  private mountAttached = false;
  private activeTurn: TurnEvidenceTracker | null = null;
  private turns = new Set<TurnEvidenceTracker>();
  private invalidatedTurns = new WeakSet<TurnEvidenceTracker>();
  private expectedRequests = new WeakMap<NsTurnOptions, UbuntuFindingRequest>();
  private turnRequests = new WeakMap<TurnEvidenceTracker, UbuntuFindingRequest>();
  private lastEvidenceFingerprint?: string;

  private loadRuntime: RuntimeLoader;

  constructor(loadRuntime: RuntimeLoader = loadOfficialRuntime) {
    this.loadRuntime = loadRuntime;
  }

  public getState(): AgenticWebBridgeState {
    return this.state;
  }

  public subscribe(listener: StateListener): () => void {
    this.listeners.add(listener);
    listener(this.state);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private setState(patch: Partial<AgenticWebBridgeState>): void {
    const nextLifecycle = patch.lifecycleState ?? this.state.lifecycleState;
    const transport = patch.publisherTransport ?? this.state.publisherTransport;
    this.state = {
      ...this.state,
      ...patch,
      lifecycleState: nextLifecycle,
      lifecycleLabel: LIFECYCLE_LABELS[nextLifecycle],
      ubuntuConnected: transport === 'succeeded',
      activePeers: transport === 'succeeded' ? 1 : 0,
    };
    for (const listener of this.listeners) {
      listener(this.state);
    }
  }

  private appendTrace(detail: NsTraceEventDetail): void {
    const entry: AgenticTraceEntry = {
      seq: detail.seq ?? this.state.traceLog.length,
      phase: detail.phase ?? 'note',
      kind: detail.kind ?? 'event',
      status: detail.status,
      summary: summarizeTraceEvent(detail),
      timestamp: new Date().toISOString(),
    };
    const nextLog = [...this.state.traceLog, entry].slice(-MAX_TRACE_ENTRIES);
    this.setState({ traceLog: nextLog });
  }

  private recordStructuredEvidence(record: UbuntuEvidenceRecord): void {
    const fingerprint = JSON.stringify(record);
    if (this.state.lastRetrievedEvidence && JSON.stringify(this.state.lastRetrievedEvidence) === fingerprint) return;
    this.lastEvidenceFingerprint = fingerprint;
    const key = ubuntuEvidenceKey(record);
    const existing = this.state.evidenceRecords.filter(
      (item) => ubuntuEvidenceKey(item) !== key,
    );
    const updated = [record, ...existing];
    this.setState({
      lifecycleState: 'evidence_received',
      evidenceAcceptance: 'validated',
      evidenceNotice: 'Current-request fixture schema and correlation checked. Cryptographic verification and applicability remain pending.',
      lastRetrievedEvidence: record,
      evidenceRecords: updated,
      reason: record.found
        ? `Received structured local fixture advisory ${record.advisoryId ?? ''} for ${record.cve} via Agentic Web bridge (sly_data). Not cryptographically verified.`
        : `Ubuntu Security Publisher responded via bridge: no local fixture advisory matched ${record.cve} / ${record.packageName}.`,
    });
  }

  private hasUsableKey(engine: NsEngine | null): boolean {
    if (!engine) return false;
    return Boolean(
      !engine.mockLLM && (engine.publisherFundedLLM ||
        (engine.byokKey && engine.byokKey !== 'demo')),
    );
  }

  private handleTraceEvent(ev: Event): void {
    const detail = (ev as CustomEvent<NsTraceEventDetail>).detail;
    if (!detail) return;
    this.appendTrace(detail);

    const hasKey = this.hasUsableKey(this.engine);
    if (hasKey !== this.state.hasApiKeyConfigured) {
      this.setState({ hasApiKeyConfigured: hasKey });
    }

  }

  private clearTurnResult(patch: Partial<AgenticWebBridgeState>): void {
    this.setState({ evidenceRecords: [], lastRetrievedEvidence: null,
      evidenceAcceptance: 'none', evidenceNotice: null, ...patch });
  }

  private observeTurn(turn: TurnEvidenceTracker, detail: NsTraceEventDetail): void {
    if (!turn.observe(detail)) return;
    // Transport history is independent of artifact selection and final model output.
    if (detail.peerOrigin === 'localhost:8091' && detail.phase === 'end' &&
        (detail.kind === 'remote_fetch' || detail.kind === 'remote_call')) {
      if (detail.status === 'ok') this.setState({ publisherTransport: 'succeeded',
        publisherLastSuccessAt: new Date().toISOString(), publisherLastError: null });
      else if (detail.status === 'error' && !turn.providerFailure) this.setState({
        publisherTransport: 'failed', publisherLastError: detail.error || 'Ubuntu publisher contact failed.' });
    }
    if (this.activeTurn !== turn || !this.mountAttached || this.invalidatedTurns.has(turn)) return;
    if (detail.kind === 'model_call' && detail.status !== 'error') return;
    this.updateTurnOutcome(turn);
  }

  private updateTurnOutcome(turn: TurnEvidenceTracker, result?: NsTurnResult, finished = false): void {
    const expected = this.turnRequests.get(turn);
    const candidate = turn.boundaryRecord() ?? (result ? turn.freshRecord(result) : null);
    const record = candidate && (!expected || requestMatchesEvidence(expected, candidate)) ? candidate : null;
    const notice = candidate && expected && !requestMatchesEvidence(expected, candidate)
      ? 'Returned evidence does not match the selected artifact finding. It was not associated.'
      : 'Runtime accepted ubuntu_evidence, but a payload with a valid fixture schema, current request, action arguments and trace ancestry could not be independently established.';
    if (record) this.recordStructuredEvidence(structuredClone(record));
    else this.clearTurnResult({
      evidenceAcceptance: turn.runtimeAccepted ? (finished ? 'unvalidated' : 'runtime_accepted') : 'none',
      evidenceNotice: turn.runtimeAccepted ? notice : null,
    });
    if (turn.providerFailure) this.setState({ providerStatus: 'failed', providerError: turn.providerFailure.message,
      providerHttpStatus: turn.providerFailure.httpStatus });
    else if (finished) this.setState({ providerStatus: result ? 'succeeded' : 'idle' });

    const lifecycleState: UbuntuRuntimeLifecycleState = turn.providerFailure ? 'provider_failed'
      : turn.publisherFailure ? 'connection_failed' : turn.declined ? 'request_declined'
      : turn.failure ? 'turn_failed' : record ? 'evidence_received'
      : finished ? (turn.runtimeAccepted ? 'evidence_unvalidated' : 'no_evidence') : 'retrieving_evidence';
    this.setState({ lifecycleState,
      lastError: turn.providerFailure?.message ?? turn.publisherFailure ?? turn.failure ??
        (turn.declined ? 'Consent declined. No evidence was received for this turn.' : finished && turn.runtimeAccepted && !record ? notice : null),
      reason: turn.providerFailure
        ? record ? 'Valid current-request fixture evidence is retained. The AI provider/model failed to complete its response.'
          : 'The AI provider/model response failed. No validated current-request evidence is displayed.'
        : turn.publisherFailure ? 'The Ubuntu publisher request failed. No direct HTTP fallback was used.'
        : turn.declined ? 'Publisher contact was blocked by your consent decision.'
        : turn.failure ? 'The agent turn failed; publisher contact and evidence delivery are recorded separately.'
        : record ? 'Current-request local fixture evidence received and structurally validated. Integrity is unverified; applicability is pending.'
        : finished ? turn.runtimeAccepted ? notice : 'No fresh Ubuntu fixture evidence was established for this turn.'
        : 'The current request is running; awaiting independently validated evidence.',
    });
  }

  private wrapTurns(engine: NsEngine, trace: NsTraceBus): void {
    const originalRunTurn = engine.runTurn.bind(engine);
    engine.runTurn = async (...args: Parameters<NsEngine['runTurn']>) => {
      const expected = args[1] ? this.expectedRequests.get(args[1]) : undefined;
      if (args[1]) this.expectedRequests.delete(args[1]);
      // Fingerprints only, to reject replay. Cache contents are never used as evidence payloads.
      const previous = [this.lastEvidenceFingerprint, JSON.stringify(engine.slyData?.ubuntu_evidence)]
        .filter((value): value is string => value !== undefined);
      const turn = new TurnEvidenceTracker(args[1], previous);
      if (expected) this.turnRequests.set(turn, expected);
      this.activeTurn = turn;
      this.turns.add(turn);
      this.clearTurnResult({ isRunningTurn: true, lastConsent: null, lastError: null,
        providerStatus: 'running', providerError: null, providerHttpStatus: null,
        lifecycleState: 'retrieving_evidence', reason: 'Running a new agent turn. Awaiting fresh structured evidence.' });
      const listener = (event: Event) => this.observeTurn(turn, (event as CustomEvent<NsTraceEventDetail>).detail);
      trace.addEventListener('event', listener);
      try {
        const pending = originalRunTurn(...args); // Original options, streaming and turn control are unchanged.
        turn.starting = false;
        const result = await pending;
        if (this.activeTurn === turn && this.mountAttached && !this.invalidatedTurns.has(turn)) {
          if (args[1]?.signal?.aborted) this.clearTurnResult({ lifecycleState: 'turn_cancelled',
            lastError: 'The current turn was cancelled.', reason: 'No evidence from this cancelled turn is displayed.' });
          else this.updateTurnOutcome(turn, result, true);
        }
        return result;
      } catch (error) {
        if (this.activeTurn === turn && this.mountAttached && !this.invalidatedTurns.has(turn)) {
          const cancelled = args[1]?.signal?.aborted || (error instanceof Error && error.name === 'AbortError');
          if (cancelled) this.clearTurnResult({ lifecycleState: 'turn_cancelled',
            lastError: error instanceof Error ? error.message : String(error), reason: 'The current turn was cancelled. No evidence is displayed.' });
          else {
            const failure = error as { code?: string; name?: string; status?: number; message?: string } | null;
            if (failure?.code === 'LLM_HTTP_ERROR' || failure?.name === 'ProviderHttpError') {
              turn.providerFailure = { message: failure.message || 'AI provider failed.', httpStatus: failure.status ?? null };
            }
            turn.failure ??= error instanceof Error ? error.message : String(error);
            this.updateTurnOutcome(turn, undefined, true);
          }
        }
        throw error;
      } finally {
        turn.starting = false;
        trace.removeEventListener('event', listener);
        this.turns.delete(turn);
        if (this.activeTurn === turn) {
          this.activeTurn = null;
          this.setState({ isRunningTurn: false, hasApiKeyConfigured: this.hasUsableKey(engine),
            ...(this.state.providerStatus === 'running' ? { providerStatus: 'idle' as const } : {}) });
        }
      }
    };
  }

  private attachTraceListener(): void {
    if (!this.mountAttached || !this.trace || this.traceListener) return;
    this.traceListener = (ev: Event) => this.handleTraceEvent(ev);
    this.trace.addEventListener('event', this.traceListener);
  }

  public attachMount(mountEl: HTMLElement): void {
    this.mountAttached = true;
    if (!this.runtimeRoot) {
      this.runtimeRoot = document.createElement('div');
    }
    if (this.runtimeRoot.parentElement !== mountEl) {
      mountEl.appendChild(this.runtimeRoot);
    }
    this.attachTraceListener();
  }

  public detachMount(): void {
    this.mountAttached = false;
    if (this.activeTurn) {
      // The vendored runtime has no public turn-cancel API. Let it settle, but invalidate its UI result.
      this.activeTurn = null;
      this.clearTurnResult({ isRunningTurn: false, lifecycleState: 'turn_cancelled',
        lastConsent: null, lastError: 'The panel detached during a turn.',
        reason: 'The detached turn cannot publish a result after remount.' });
    }
    if (this.trace && this.traceListener) {
      this.trace.removeEventListener('event', this.traceListener);
    }
    this.traceListener = null;
    this.runtimeRoot?.remove();
  }

  /**
   * Boots the official Cognizant Agentic Web browser runtime from /runtime/index.js
   * and mounts its UI under an adapter-owned child of React's `mountEl` slot.
   */
  public async initialize(mountEl: HTMLElement): Promise<AgenticWebBridgeState> {
    this.attachMount(mountEl);
    if (this.engine) return this.state;
    if (this.bootPromise) return this.bootPromise;

    this.bootPromise = (async () => {
      try {
        const runtimeRoot = this.runtimeRoot;
        if (!runtimeRoot) throw new Error('Agentic Web mount root is unavailable.');
        runtimeRoot.replaceChildren();
        const originUrl = `${window.location.origin}/`;
        const runtimeEntryUrl = new URL('runtime/index.js', originUrl).href;
        const sandboxWorkerUrl = new URL('runtime/sandbox-worker.js', originUrl).href;

        const runtimeModule = await this.loadRuntime(runtimeEntryUrl);

        const booted = await runtimeModule.boot(runtimeRoot, {
          originUrl,
          sandboxWorkerUrl,
        });

        this.engine = booted.engine;
        this.trace = booted.trace;

        this.attachTraceListener();

        // Wrap (do NOT replace or bypass) the runtime's real consent dialog.
        const defaultConsent = booted.engine.onConsent;
        booted.engine.onConsent = async (info: NsConsentInfo) => {
          const matches = [...this.turns].filter(turn => turn.matchesConsent(info.requestText));
          const owner = matches.length === 1 ? matches[0] : null;
          const visible = () => owner !== null && this.activeTurn === owner && this.mountAttached && !this.invalidatedTurns.has(owner);
          if (visible()) this.setState({
            lifecycleState: 'awaiting_consent',
            lastConsent: {
              peerLabel: info.peerLabel ?? 'Partner publisher',
              peerOrigin: info.peerOrigin ?? 'unknown origin',
              requestText: info.requestText ?? '',
              decision: 'pending',
            },
            reason: `Waiting for your explicit consent before contacting ${info.peerOrigin ?? 'partner publisher'}.`,
          });

          if (typeof defaultConsent !== 'function') {
            if (visible()) this.setState({
              lifecycleState: 'connection_failed',
              lastError: 'Official consent dialog hook was missing; failing closed.',
              reason: 'Consent UI unavailable; refusing remote contact.',
            });
            return 'decline';
          }

          const decision = await defaultConsent.call(booted.engine, info);
          if (visible()) this.setState({
            lastConsent: {
              peerLabel: info.peerLabel ?? 'Partner publisher',
              peerOrigin: info.peerOrigin ?? 'unknown origin',
              requestText: info.requestText ?? '',
              decision,
            },
          });
          return decision;
        };

        observeRemoteEvidence(booted.engine, snapshot => {
          for (const turn of this.turns) turn.captureRemoteReturn(snapshot);
        });
        this.wrapTurns(booted.engine, booted.trace);

        this.setState({
          lifecycleState: 'publisher_not_discovered',
          runtimeInitialized: true,
          manifestLoaded: true,
          consentHandlerAttached: true,
          hasApiKeyConfigured: this.hasUsableKey(booted.engine),
          ubuntuConnected: false,
          activePeers: 0,
          lastError: null,
          reason:
            'Official Agentic Web runtime booted and loaded /agent-manifest.json + /vexmesh_hub.network.json. Ubuntu Security Publisher has NOT been contacted yet (consent gates discovery).',
        });

        return this.state;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        this.setState({
          lifecycleState: 'connection_failed',
          runtimeInitialized: false,
          manifestLoaded: false,
          consentHandlerAttached: false,
          ubuntuConnected: false,
          activePeers: 0,
          lastError: message,
          reason: 'Could not initialize the Agentic Web runtime from /runtime/index.js.',
        });
        return this.state;
      } finally {
        this.bootPromise = null;
      }
    })();

    return this.bootPromise;
  }

  /**
   * Sends a concise lookup prompt through the official Agentic Web engine turn loop.
   * Requires the runtime to be initialized AND a real API key configured in AI model settings.
   * Returns an error status if either precondition is missing — never simulates a response.
   */
  public async requestEvidenceViaAgent(promptText: string, expected?: UbuntuFindingRequest): Promise<void> {
    if (!this.engine) {
      this.setState({
        lifecycleState: 'runtime_not_initialized',
        lastError: 'Initialize the Agentic Web runtime first.',
      });
      return;
    }

    if (this.state.isRunningTurn) return;
    const hasKey = this.hasUsableKey(this.engine);
    this.setState({ hasApiKeyConfigured: hasKey });
    if (!hasKey) {
      this.clearTurnResult({
        lifecycleState: 'provider_failed',
        providerStatus: 'failed', providerError: 'A real AI provider key is required.', providerHttpStatus: null,
        reason: 'A real provider key is required before starting this request.',
        lastError:
          'Enter your AI provider API key inside "⚙ AI model settings" in the Agentic Web panel below before running an agent turn. VEXMesh never uses a fake mock model.',
      });
      return;
    }

    this.setState({ lastError: null });
    try {
      const options = expected ? {} : undefined;
      if (options && expected) this.expectedRequests.set(options, structuredClone(expected));
      await this.engine.runTurn(promptText, options);
    } catch {
      // wrapTurns records the failure and rethrows it for the official chat/stream consumers.
      // This button handler consumes it so React does not create an unhandled rejection.
    }
  }

  /** One selected package finding; routing and consent remain inside the official runtime. */
  public async requestEvidenceForFinding(request: UbuntuFindingRequest): Promise<void> {
    const prompt = buildUbuntuLookupPrompt(request);
    await this.requestEvidenceViaAgent(prompt, request);
  }

  /** A replaced/removed upload must not inherit a result from the previous file pair. */
  public invalidateArtifactEvidence(): void {
    if (this.activeTurn) this.invalidatedTurns.add(this.activeTurn);
    this.clearTurnResult({
      lifecycleState: this.engine ? 'no_evidence' : 'runtime_not_initialized',
      lastConsent: null, lastError: null,
      reason: 'Artifact selection changed. Prepare a new request; previous evidence is not associated with these files.',
    });
    // Do not cancel runtime work or clear isRunningTurn: the original turn still has to settle.
  }

}

export const agenticWebAdapter = new AgenticWebAdapter();

/** Kept for compatibility with Milestone 1 imports. */
export function getAgenticWebBridgeState(): AgenticWebBridgeState {
  return agenticWebAdapter.getState();
}

export function publisherTransportLabel(state: Pick<AgenticWebBridgeState, 'publisherTransport'>): string {
  return state.publisherTransport === 'succeeded' ? 'Last contact succeeded'
    : state.publisherTransport === 'failed' ? 'Last contact failed' : 'Not contacted';
}
