import { evidenceMatchesLookup, isUbuntuEvidenceRecord } from './ubuntuEvidence.ts';
import type { UbuntuEvidenceRecord } from '../types/agenticWeb';
import type { RemoteEvidenceSnapshot } from './remoteEvidenceObserver.ts';

export interface NsTurnOptions {
  _streamToken?: string;
  signal?: AbortSignal;
  [key: string]: unknown;
}

export interface NsTraceEventDetail {
  id?: string;
  parent?: string | null;
  seq?: number;
  phase?: string;
  kind?: string;
  status?: string;
  error?: string;
  peerOrigin?: string;
  origin?: string;
  tool?: string;
  toolKind?: string;
  action?: string;
  args?: Record<string, unknown>;
  decision?: string;
  network?: string;
  keys?: string[];
  reason?: string;
  streamToken?: string;
  httpStatus?: number;
}

const ubuntuHost = 'localhost:8091'; // Official traces use URL.host, not URL.origin.

/** Observes one trace subtree without changing runtime state, arguments, or return values. */
export class TurnEvidenceTracker {
  root: string | null = null;
  starting = true;
  readonly startedAt = Date.now();
  readonly spans = new Map<string, NsTraceEventDetail>();
  failure: string | null = null;
  providerFailure: { message: string; httpStatus: number | null } | null = null;
  publisherFailure: string | null = null;
  declined = false;
  private writes: Array<{ tool: string; remote: string; args: Record<string, unknown> }> = [];
  private accepted = new Set<string>();
  private snapshots = new Map<string, RemoteEvidenceSnapshot[]>();

  private options?: NsTurnOptions;
  private previousEvidence: Set<string>;

  constructor(options?: NsTurnOptions, previousEvidence?: string | readonly string[]) {
    this.options = options;
    this.previousEvidence = new Set(typeof previousEvidence === 'string' ? [previousEvidence] : previousEvidence);
  }

  observe(ev: NsTraceEventDetail): boolean {
    if (!this.root && ev.kind === 'run' && ev.phase === 'start' && ev.id &&
        (this.options?._streamToken ? ev.streamToken === this.options._streamToken : this.starting)) {
      this.root = ev.id;
    }
    if (!this.root || !(ev.id === this.root || (ev.id && this.spans.has(ev.id)) ||
        (ev.parent && this.spans.has(ev.parent)))) return false;
    if (ev.id) this.spans.set(ev.id, { ...this.spans.get(ev.id), ...ev });
    if (ev.status === 'error') this.failure = ev.error || `${ev.kind ?? 'Runtime'} failed.`;
    if (ev.kind === 'model_call' && ev.status === 'error') {
      this.providerFailure = { message: ev.error || 'AI provider/model call failed.', httpStatus: ev.httpStatus ?? null };
    }
    if ((ev.kind === 'remote_fetch' || ev.kind === 'remote_call') && ev.status === 'error' &&
        ev.peerOrigin === ubuntuHost && !this.providerFailure) this.publisherFailure = ev.error || 'Ubuntu publisher contact failed.';
    if (ev.kind === 'consent' && ev.decision === 'declined') this.declined = true;
    if (ev.kind === 'sly_data_accepted' && ev.peerOrigin === ubuntuHost &&
        ev.keys?.includes('ubuntu_evidence') && ev.parent) this.accepted.add(ev.parent);
    if (ev.kind === 'sly_data_written' && ev.origin === ubuntuHost &&
        ev.action === 'lookup_ubuntu_evidence' && ev.keys?.includes('ubuntu_evidence') && ev.parent) {
      const tool = this.spans.get(ev.parent);
      const remote = this.ancestor(ev.parent, 'remote_call');
      if (tool?.tool === 'website_lookup_ubuntu_evidence' && tool.args && remote?.id &&
          remote.peerOrigin === ubuntuHost && remote.network === 'ubuntu_security_publisher') {
        this.writes.push({ tool: ev.parent, remote: remote.id, args: tool.args });
      }
    }
    return true;
  }

  private ancestor(id: string, kind: string): NsTraceEventDetail | undefined {
    let span = this.spans.get(id);
    while (span) {
      if (span.kind === kind) return span;
      span = span.parent ? this.spans.get(span.parent) : undefined;
    }
    return undefined;
  }

  matchesConsent(request: string | undefined): boolean {
    return [...this.spans.values()].some(s => s.kind === 'tool' && s.toolKind === 'remote' &&
      s.phase === 'start' && s.args?.request === request);
  }

  get runtimeAccepted(): boolean { return this.accepted.size > 0; }

  captureRemoteReturn(snapshot: RemoteEvidenceSnapshot): void {
    const outer = this.spans.get(snapshot.parentSpan);
    if (!this.root || outer?.kind !== 'tool' || outer.toolKind !== 'remote' ||
        outer.args?.request !== snapshot.requestText) return;
    const captures = this.snapshots.get(snapshot.parentSpan) ?? [];
    this.snapshots.set(snapshot.parentSpan, [...captures, snapshot]);
  }

  boundaryRecord(): UbuntuEvidenceRecord | null {
    if (this.declined || this.options?.signal?.aborted) return null;
    const valid = [...this.snapshots.entries()].flatMap(([parent, captures]) => {
      // Ambiguous multiple invocations cannot be paired with an acceptance event safely.
      if (captures.length !== 1) return [];
      const capture = captures[0];
      return this.validRecord(capture.value, parent, capture.receivedAt) ? [capture.value as UbuntuEvidenceRecord] : [];
    });
    return valid.length === 1 ? valid[0] : null;
  }

  private validRecord(value: unknown, parent: string, receivedAt: number): value is UbuntuEvidenceRecord {
    if (!isUbuntuEvidenceRecord(value) || this.previousEvidence.has(JSON.stringify(value)) ||
        Date.parse(value.retrievedAt) < this.startedAt || Date.parse(value.retrievedAt) > receivedAt ||
        !this.accepted.has(parent)) return false;
    const outer = this.spans.get(parent);
    if (outer?.kind !== 'tool' || outer.toolKind !== 'remote' || outer.status !== 'ok') return false;
    const writes = this.writes.filter(w => this.spans.get(w.remote)?.parent === parent);
    return writes.length === 1 && writes.every(w => {
      const remote = this.spans.get(w.remote);
      return remote?.status === 'ok' && remote.peerOrigin === ubuntuHost &&
        remote.network === 'ubuntu_security_publisher' && this.spans.get(w.tool)?.status === 'ok' &&
        evidenceMatchesLookup(value, w.args);
    });
  }

  freshRecord(result: { turnId?: string; slyData?: Record<string, unknown> }): UbuntuEvidenceRecord | null {
    if (this.declined || !this.root || result.turnId !== this.root || this.options?.signal?.aborted) return null;
    // Only the completed turn's result is read. Engine.slyData is a conversation cache.
    const record = result.slyData?.ubuntu_evidence;
    // A captured return is authoritative for this call; a final model result cannot replace it.
    if (this.snapshots.size) return this.boundaryRecord();
    return [...this.accepted].some(parent => this.validRecord(record, parent, Date.now()))
      ? record as UbuntuEvidenceRecord : null;
  }
}
