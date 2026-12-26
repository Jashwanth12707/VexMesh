import test from 'node:test';
import assert from 'node:assert/strict';
import { AgenticWebAdapter } from '../src/services/agenticWebAdapter.ts';
import { TraceBus } from '../public/runtime/trace.js';
import { Engine } from '../public/runtime/engine.js';
import { lookupUbuntuEvidence } from '../../publishers/ubuntu/js/ubuntu-evidence.js';
import { prepareArtifactEvidence, buildUbuntuLookupPrompt } from '../src/services/artifactEvidence.ts';
import { validateSbomFile, validateGrypeFile, buildUnverifiedRowsFromGrype } from '../src/services/fileValidation.ts';
import { mergeUbuntuEvidence } from '../src/services/ubuntuEvidence.ts';
import fs from 'node:fs/promises';
import { dispatchToolCall } from '../public/runtime/runner.js';
import { ProviderHttpError } from '../public/runtime/provider-http-error.js';

// Test doubles are limited to boot/DOM/provider boundaries. No simulated router ships in the app.
class Element {
  parentElement = null;
  children = [];
  appendChild(child) { child.remove(); this.children.push(child); child.parentElement = this; }
  remove() {
    if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(c => c !== this);
    this.parentElement = null;
  }
  replaceChildren() { for (const child of [...this.children]) child.remove(); }
}
const args = { cve: 'CVE-2023-0286', packageName: 'libssl3', packageVersion: '3.0.2-0ubuntu1.7', release: 'jammy' };
const fixture = () => lookupUbuntuEvidence(args);
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };

function bridgeEvents(ctx, record = fixture(), overrides = {}, lookupArgs = args) {
  const { trace, root } = ctx;
  const outer = trace.start('tool', { parent: root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
  const remote = trace.start('remote_call', { parent: outer, peerOrigin: 'localhost:8091', network: 'ubuntu_security_publisher', ...overrides });
  const agent = trace.start('agent', { parent: remote });
  const lookup = trace.start('tool', { parent: agent, tool: 'website_lookup_ubuntu_evidence', args: lookupArgs });
  trace.note('sly_data_written', { parent: lookup, origin: overrides.peerOrigin ?? 'localhost:8091', action: 'lookup_ubuntu_evidence', keys: ['ubuntu_evidence'] });
  trace.end(lookup);
  trace.end(agent);
  trace.end(remote);
  trace.note('sly_data_accepted', { parent: outer, peerOrigin: overrides.peerOrigin ?? 'localhost:8091', keys: ['ubuntu_evidence'] });
  trace.end(outer);
  return { text: 'Fixture response', turnId: root, slyData: { ubuntu_evidence: record }, extra: { untouched: true } };
}

async function harness({ consent = 'allow', bootGate, onBoot } = {}) {
  globalThis.document = { createElement: () => new Element() };
  globalThis.window = { location: { origin: 'http://127.0.0.1:5173' } };
  const trace = new TraceBus();
  let behavior = ctx => bridgeEvents(ctx);
  let received;
  const engine = {
    trace,
    byokKey: 'unit-test-only', mockLLM: false, slyData: {}, streamSequence: 0,
    resolveRemote() { return Promise.resolve(this.testSession); },
    onConsent: async function () { assert.equal(this, engine); return consent; },
    async runTurn(...callArgs) {
      received = callArgs;
      assert.equal(this, engine);
      const [text, options] = callArgs;
      const root = trace.start('run', { streamToken: options?._streamToken });
      options?._turnControl?.attach?.(trace, root);
      try {
        const result = await behavior({ trace, root, text, options, engine });
        if (result.slyData) engine.slyData = structuredClone(result.slyData);
        trace.end(root);
        return result;
      } catch (error) { trace.fail(root, error); throw error; }
      finally { options?._turnControl?.close?.(); }
    },
    streamTurn: Engine.prototype.streamTurn,
  };
  let boots = 0;
  const adapter = new AgenticWebAdapter(async url => {
    assert.equal(url, 'http://127.0.0.1:5173/runtime/index.js');
    return { boot: async (root, opts) => {
      boots++;
      assert.equal(opts.originUrl, 'http://127.0.0.1:5173/');
      onBoot?.(root);
      await bootGate?.promise;
      return { engine, trace };
    } };
  });
  const mount = new Element();
  return { adapter, engine, trace, mount, initialize: () => adapter.initialize(mount),
    setBehavior: fn => { behavior = fn; }, received: () => received, boots: () => boots };
}

function assertEmpty(adapter, state) {
  assert.equal(adapter.getState().lifecycleState, state);
  assert.deepEqual(adapter.getState().evidenceRecords, []);
  assert.equal(adapter.getState().lastRetrievedEvidence, null);
  assert.notEqual(adapter.getState().evidenceAcceptance, 'validated');
  assert.equal(adapter.getState().ubuntuConnected, adapter.getState().publisherTransport === 'succeeded');
  assert.equal(adapter.getState().activePeers, adapter.getState().publisherTransport === 'succeeded' ? 1 : 0);
  assert.equal(adapter.getState().isRunningTurn, false);
}

test('concurrent initialization and StrictMode-style detach/remount reuse one boot and child', async () => {
  const gate = deferred();
  const h = await harness({ bootGate: gate });
  h.adapter.attachMount(h.mount); h.adapter.detachMount(); h.adapter.attachMount(h.mount);
  const first = h.initialize(); const second = h.initialize();
  h.adapter.detachMount(); h.adapter.attachMount(h.mount);
  gate.resolve(); await Promise.all([first, second]);
  await h.initialize();
  assert.equal(h.boots(), 1); assert.equal(h.mount.children.length, 1);
  assert.equal(h.adapter.getState().runtimeInitialized, true);
  h.trace.note('probe');
  assert.equal(h.adapter.getState().traceLog.filter(e => e.kind === 'probe').length, 1);
  h.adapter.detachMount(); h.trace.note('detached');
  assert.equal(h.adapter.getState().traceLog.some(e => e.kind === 'detached'), false);
});

test('forwards the exact options, this binding, result and errors without mutation', async () => {
  const h = await harness(); await h.initialize();
  let originalResult;
  const options = { interaction: { componentId: 'fixture' }, _streamToken: 'preserve',
    _turnControl: { opaque: true }, slyData: { custom: 'value' }, signal: new AbortController().signal, futureOption: Symbol('future') };
  h.setBehavior(ctx => (originalResult = bridgeEvents(ctx)));
  const result = await h.engine.runTurn('lookup', options);
  assert.equal(h.received()[1], options); assert.equal(result, originalResult);
  assert.equal(h.adapter.getState().lifecycleState, 'evidence_received');
  result.slyData.ubuntu_evidence.summary = 'changed after completion';
  assert.notEqual(h.adapter.getState().lastRetrievedEvidence.summary, 'changed after completion');
  const failure = new Error('Provider rejected request');
  h.setBehavior(() => { throw failure; });
  await assert.rejects(h.engine.runTurn('fail'), error => error === failure);
  assertEmpty(h.adapter, 'turn_failed');
});

test('the official stream retains deltas, steering, interaction and completion', async () => {
  const h = await harness(); await h.initialize();
  const gate = deferred(); const entered = deferred(); let control;
  h.setBehavior(async ctx => {
    assert.deepEqual(ctx.options.interaction, { kind: 'button' });
    control = ctx.options._turnControl;
    const agent = ctx.trace.start('agent', { parent: ctx.root, isTopFrontMan: true });
    const model = ctx.trace.start('model_call', { parent: agent });
    ctx.trace.update(model, { streamChunk: 'live delta' });
    entered.resolve(); await gate.promise;
    ctx.trace.end(model); ctx.trace.end(agent);
    return bridgeEvents(ctx);
  });
  const stream = h.engine.streamTurn('lookup', { interaction: { kind: 'button' } });
  const collecting = (async () => { const events = []; for await (const e of stream) events.push(e); return events; })();
  await entered.promise;
  assert.equal(stream.steer('use jammy'), true);
  assert.equal(control.pending[0].text, 'use jammy');
  gate.resolve(); const events = await collecting;
  assert.ok(events.some(e => e.type === 'turn.started'));
  assert.ok(events.some(e => e.type === 'agent.output.delta' && e.delta === 'live delta'));
  assert.ok(events.some(e => e.type === 'turn.steering.received'));
  assert.ok(events.some(e => e.type === 'turn.completed'));
  assert.equal(stream.steer('too late'), false);
  assert.equal(h.adapter.getState().lifecycleState, 'evidence_received');
});

test('a new turn clears success immediately and cannot reuse retained slyData', async () => {
  const h = await harness(); await h.initialize(); await h.engine.runTurn('first');
  const gate = deferred();
  h.setBehavior(async ctx => { await gate.promise; return { text: 'unrelated', turnId: ctx.root, slyData: ctx.engine.slyData }; });
  const pending = h.engine.runTurn('unrelated');
  assert.equal(h.adapter.getState().evidenceRecords.length, 0);
  assert.equal(h.adapter.getState().isRunningTurn, true);
  gate.resolve(); await pending;
  assertEmpty(h.adapter, 'no_evidence');
});

test('decline after success preserves official consent and clears stale evidence', async () => {
  const h = await harness({ consent: 'decline' }); await h.initialize(); await h.engine.runTurn('first');
  h.setBehavior(async ctx => {
    const tool = ctx.trace.start('tool', { parent: ctx.root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
    const decision = await ctx.engine.onConsent({ peerLabel: 'Ubuntu', peerOrigin: 'localhost:8091', requestText: 'lookup' });
    assert.equal(decision, 'decline');
    ctx.trace.note('consent', { parent: tool, peerOrigin: 'localhost:8091', decision: 'declined' });
    ctx.trace.end(tool);
    return { text: 'declined', turnId: ctx.root, slyData: ctx.engine.slyData };
  });
  await h.engine.runTurn('decline');
  assertEmpty(h.adapter, 'request_declined');
  assert.equal(h.adapter.getState().lastConsent.decision, 'decline');
});

for (const kind of ['model_call', 'remote_fetch', 'remote_call', 'tool']) {
  test(`${kind} failure cannot be hidden by a successful final model response`, async () => {
    const h = await harness(); await h.initialize(); await h.engine.runTurn('first');
    h.setBehavior(ctx => {
      const span = ctx.trace.start(kind, { parent: ctx.root, peerOrigin: 'localhost:8091' }); ctx.trace.fail(span, new Error(`${kind} failed`));
      return { text: 'model continued', turnId: ctx.root, slyData: ctx.engine.slyData };
    });
    await h.engine.runTurn('failure'); assertEmpty(h.adapter, kind === 'model_call' ? 'provider_failed' : kind === 'tool' ? 'turn_failed' : 'connection_failed');
    assert.match(h.adapter.getState().lastError, /failed/);
  });
}

test('AbortError propagates through the official stream and clears success', async () => {
  const h = await harness(); await h.initialize(); await h.engine.runTurn('first');
  const abort = new DOMException('Turn cancelled', 'AbortError');
  h.setBehavior(() => { throw abort; });
  const events = [];
  await assert.rejects((async () => { for await (const e of h.engine.streamTurn('cancel')) events.push(e); })(), e => e === abort);
  assert.ok(events.some(e => e.type === 'turn.failed'));
  assertEmpty(h.adapter, 'turn_cancelled');
});

test('an aborted signal prevents even a completed result from becoming success', async () => {
  const h = await harness(); await h.initialize(); const controller = new AbortController();
  h.setBehavior(ctx => { const result = bridgeEvents(ctx); controller.abort(); return result; });
  await h.engine.runTurn('cancel', { signal: controller.signal });
  assertEmpty(h.adapter, 'turn_cancelled');
});

test('late completion after detach/remount cannot restore stale success', async () => {
  const h = await harness(); await h.initialize(); const gate = deferred();
  h.setBehavior(async ctx => { await gate.promise; return bridgeEvents(ctx); });
  const pending = h.engine.runTurn('late'); h.adapter.detachMount(); h.adapter.attachMount(h.mount);
  gate.resolve(); await pending; assertEmpty(h.adapter, 'turn_cancelled');
});

test('overlapping turns are isolated; the older result cannot change the latest request', async () => {
  const h = await harness(); await h.initialize(); const gate = deferred();
  h.setBehavior(async ctx => {
    if (ctx.text === 'older') { await gate.promise; return bridgeEvents(ctx); }
    return { text: 'no data', turnId: ctx.root };
  });
  const older = h.engine.runTurn('older'); await h.engine.runTurn('newer');
  gate.resolve(); await older; assertEmpty(h.adapter, 'no_evidence');
});

for (const mode of ['wrong peer', 'old timestamp', 'mismatched arguments', 'replayed record', 'acceptance only', 'wrong turn', 'no returned slyData', 'invalid schema']) {
  test(`freshness rejects ${mode}`, async () => {
    const h = await harness(); await h.initialize();
    const old = fixture(); if (mode === 'replayed record') h.engine.slyData = { ubuntu_evidence: old };
    h.setBehavior(ctx => {
      const record = mode === 'replayed record' ? old : fixture();
      if (mode === 'old timestamp') record.retrievedAt = '2020-01-01T00:00:00.000Z';
      if (mode === 'mismatched arguments') record.packageVersion = '3.0.2-0ubuntu1.8';
      if (mode === 'invalid schema') record.cryptographicallyVerified = true;
      let result;
      if (mode === 'acceptance only') {
        ctx.trace.note('sly_data_accepted', { parent: ctx.root, peerOrigin: 'localhost:8091', keys: ['ubuntu_evidence'] });
        result = { text: 'cached', turnId: ctx.root, slyData: { ubuntu_evidence: record } };
      } else result = bridgeEvents(ctx, record, mode === 'wrong peer' ? { peerOrigin: 'other:8091' } : {});
      if (mode === 'wrong turn') result.turnId = 'another-turn';
      if (mode === 'no returned slyData') { ctx.engine.slyData = result.slyData; delete result.slyData; }
      return result;
    });
    await h.engine.runTurn(mode); assertEmpty(h.adapter, mode === 'wrong peer' ? 'no_evidence' : 'evidence_unvalidated');
    if (mode === 'invalid schema') assert.match(h.adapter.getState().lastError, /schema/);
  });
}

test('missing key and mock configuration are rejected by the dedicated lookup button', async () => {
  const h = await harness(); await h.initialize(); await h.engine.runTurn('first');
  h.engine.byokKey = ''; await h.adapter.requestEvidenceViaAgent('missing key'); assertEmpty(h.adapter, 'provider_failed');
  h.engine.mockLLM = true; h.engine.byokKey = 'test'; await h.adapter.requestEvidenceViaAgent('mock'); assertEmpty(h.adapter, 'provider_failed');
});

test('dedicated button does not start duplicate turns while one is running', async () => {
  const h = await harness(); await h.initialize(); const gate = deferred(); let calls = 0;
  h.setBehavior(async ctx => { calls++; await gate.promise; return bridgeEvents(ctx); });
  const first = h.adapter.requestEvidenceViaAgent('first'); await h.adapter.requestEvidenceViaAgent('duplicate');
  assert.equal(calls, 1); gate.resolve(); await first;
});

for (const decision of ['allow', 'always']) {
  test(`the official ${decision} consent decision is returned unchanged`, async () => {
    const h = await harness({ consent: decision }); await h.initialize();
    h.setBehavior(async ctx => {
      const tool = ctx.trace.start('tool', { parent: ctx.root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
      assert.equal(await ctx.engine.onConsent({ peerLabel: 'Ubuntu', peerOrigin: 'localhost:8091', requestText: 'lookup' }), decision);
      ctx.trace.end(tool);
      return bridgeEvents(ctx);
    });
    await h.engine.runTurn('lookup');
    assert.equal(h.adapter.getState().lastConsent.decision, decision);
    assert.equal(h.adapter.getState().lifecycleState, 'evidence_received');
  });
}

test('missing consent UI fails closed, without contacting a publisher', async () => {
  const h = await harness(); h.engine.onConsent = null; await h.initialize();
  h.setBehavior(async ctx => {
    const tool = ctx.trace.start('tool', { parent: ctx.root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
    const decision = await ctx.engine.onConsent({ peerOrigin: 'localhost:8091', requestText: 'lookup' });
    assert.equal(decision, 'decline');
    ctx.trace.note('consent', { parent: tool, peerOrigin: 'localhost:8091', decision: 'declined' });
    ctx.trace.end(tool);
    return { text: 'declined', turnId: ctx.root };
  });
  await h.engine.runTurn('lookup'); assertEmpty(h.adapter, 'request_declined');
  assert.equal(h.adapter.getState().traceLog.some(e => e.kind === 'remote_fetch'), false);
});

test('boot failure is reported and initialization can retry', async () => {
  let fail = true;
  const h = await harness({ onBoot: () => { if (fail) throw new Error('Manifest unavailable'); } });
  await h.initialize(); assertEmpty(h.adapter, 'connection_failed');
  assert.equal(h.adapter.getState().runtimeInitialized, false);
  assert.match(h.adapter.getState().lastError, /Manifest unavailable/);
  fail = false; await h.initialize();
  assert.equal(h.adapter.getState().runtimeInitialized, true);
  assert.equal(h.boots(), 2);
});

async function uploadedRequest() {
  const read = async name => new File([await fs.readFile(new URL(`./fixtures/intake/${name}`, import.meta.url))], name);
  const sbom = await validateSbomFile(await read('ubuntu-libssl3.cdx.json'));
  const grype = await validateGrypeFile(await read('ubuntu-libssl3.grype.json'));
  return prepareArtifactEvidence(sbom, grype).requests[0];
}

test('an uploaded finding uses the existing runtime turn with the exact concise request', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  await h.adapter.requestEvidenceForFinding(request);
  assert.equal(h.received()[0], buildUbuntuLookupPrompt(request));
  assert.deepEqual(h.received()[1], {}); // No change to official runtime option semantics.
  assert.equal(h.adapter.getState().lifecycleState, 'evidence_received');
});

test('artifact request rejects valid fresh evidence for a different selected finding', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  const different = { cve: 'CVE-2023-38545', packageName: 'curl', packageVersion: '7.81.0-1ubuntu1.13', release: 'jammy' };
  h.setBehavior(ctx => bridgeEvents(ctx, lookupUbuntuEvidence(different), {}, different));
  await h.adapter.requestEvidenceForFinding(request);
  assertEmpty(h.adapter, 'evidence_unvalidated'); assert.match(h.adapter.getState().lastError, /selected artifact finding/);
});

test('replacing either upload clears prior evidence and invalidates an in-flight artifact result', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  await h.adapter.requestEvidenceForFinding(request);
  h.adapter.invalidateArtifactEvidence(); assertEmpty(h.adapter, 'no_evidence');
  const gate = deferred();
  h.setBehavior(async ctx => { await gate.promise; return bridgeEvents(ctx); });
  const pending = h.adapter.requestEvidenceForFinding(request);
  h.adapter.invalidateArtifactEvidence();
  assert.equal(h.adapter.getState().evidenceRecords.length, 0);
  assert.equal(h.adapter.getState().isRunningTurn, true); // Original runtime work is not cancelled or bypassed.
  gate.resolve(); await pending; assertEmpty(h.adapter, 'no_evidence');
});

test('artifact lookup cannot associate stale evidence retained from an earlier turn', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  await h.engine.runTurn('manual lookup');
  h.setBehavior(ctx => ({ text: 'cached answer', turnId: ctx.root, slyData: ctx.engine.slyData }));
  await h.adapter.requestEvidenceForFinding(request); assertEmpty(h.adapter, 'no_evidence');
});

test('declined consent for an uploaded finding returns no associated evidence', async () => {
  const h = await harness({ consent: 'decline' }); await h.initialize(); const request = await uploadedRequest();
  h.setBehavior(async ctx => {
    const outer = ctx.trace.start('tool', { parent: ctx.root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
    assert.equal(await ctx.engine.onConsent({ peerOrigin: 'localhost:8091', requestText: 'lookup' }), 'decline');
    ctx.trace.note('consent', { parent: outer, peerOrigin: 'localhost:8091', decision: 'declined' });
    ctx.trace.end(outer);
    return { text: 'declined', turnId: ctx.root, slyData: ctx.engine.slyData };
  });
  await h.adapter.requestEvidenceForFinding(request); assertEmpty(h.adapter, 'request_declined');
  assert.equal(h.adapter.getState().traceLog.some(e => e.kind === 'remote_fetch'), false);
});

test('unreachable publisher for an uploaded finding reports failure without a fallback', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  h.setBehavior(ctx => {
    const remote = ctx.trace.start('remote_fetch', { parent: ctx.root, peerOrigin: 'localhost:8091' });
    ctx.trace.fail(remote, new Error('Publisher unreachable'));
    return { text: 'No publisher response', turnId: ctx.root };
  });
  await h.adapter.requestEvidenceForFinding(request); assertEmpty(h.adapter, 'connection_failed');
  assert.match(h.adapter.getState().lastError, /unreachable/);
});

test('artifact selection invalidation cannot break the manual lookup that follows it', async () => {
  const h = await harness(); await h.initialize();
  h.adapter.invalidateArtifactEvidence();
  await h.adapter.requestEvidenceViaAgent('Lookup Ubuntu evidence for CVE-2023-0286 libssl3 3.0.2-0ubuntu1.7 jammy');
  assert.equal(h.adapter.getState().lifecycleState, 'evidence_received');
});

// The official dispatch performs consent, awaits the observed session, filters sly_data,
// emits acceptance and returns its original result. No model router or HTTP server is used.
async function sessionDelivery(ctx, { record = fixture(), lookupArgs = args, payload = true, afterAcceptance } = {}) {
  const outer = ctx.trace.start('tool', { parent: ctx.root, tool: 'ubuntu_security_publisher', toolKind: 'remote', args: { request: 'lookup' } });
  const session = {
    base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' },
    invoke(request, options) {
      assert.equal(this, session); assert.equal(options.parentSpan, outer);
      assert.equal(request.user_message.text, 'lookup');
      const remote = ctx.trace.start('remote_call', { parent: outer, peerOrigin: 'localhost:8091', network: 'ubuntu_security_publisher' });
      const agent = ctx.trace.start('agent', { parent: remote });
      const action = ctx.trace.start('tool', { parent: agent, tool: 'website_lookup_ubuntu_evidence', args: lookupArgs });
      ctx.trace.note('sly_data_written', { parent: action, origin: 'localhost:8091', action: 'lookup_ubuntu_evidence', keys: ['ubuntu_evidence'] });
      ctx.trace.end(action); ctx.trace.end(agent); ctx.trace.end(remote);
      return Promise.resolve({ result: { text: 'Actual dispatch fixture result' }, slyData: { ubuntu_evidence: payload ? record : undefined } });
    },
  };
  ctx.engine.testSession = session;
  const rules = { allow: { from_downstream: { sly_data: ['ubuntu_evidence'] }, to_downstream: { sly_data: [] } } };
  const local = { trace: ctx.trace, baseOrigin: 'http://127.0.0.1:5173', displayOrigin: '127.0.0.1:5173', slyData: {},
    frontMan: 'hub', network: { getAgentSpec: () => rules }, requestConsent: info => ctx.engine.onConsent(info),
    resolveRemote: (...values) => ctx.engine.resolveRemote(...values) };
  await dispatchToolCall(local, { kind: 'remote', url: 'http://localhost:8091/ubuntu_security_publisher', callerSpec: rules }, { request: 'lookup' }, outer, []);
  afterAcceptance?.(local); ctx.trace.end(outer);
  return { text: 'Final model reply', turnId: ctx.root, slyData: local.slyData };
}

function rateLimit(ctx) {
  const error = new ProviderHttpError('Groq TPM rate limit (HTTP 429)', 429, 'TPM limit');
  const model = ctx.trace.start('model_call', { parent: ctx.root });
  ctx.trace.update(model, { httpStatus: 429 }); ctx.trace.fail(model, error);
  return error;
}

test('valid current evidence survives a later provider 429 even though runTurn returns no result', async () => {
  const h = await harness(); await h.initialize(); let delivered; let error;
  h.setBehavior(async ctx => {
    delivered = fixture();
    await sessionDelivery(ctx, { record: delivered });
    assert.equal(h.adapter.getState().evidenceAcceptance, 'validated');
    assert.notEqual(h.adapter.getState().lastRetrievedEvidence, delivered);
    assert.equal(h.engine.slyData.ubuntu_evidence, undefined); // Not committed by a final turn result.
    error = rateLimit(ctx); throw error;
  });
  const events = [];
  await assert.rejects((async () => { for await (const event of h.engine.streamTurn('lookup')) events.push(event); })(), e => e === error);
  const state = h.adapter.getState();
  assert.equal(state.lifecycleState, 'provider_failed'); assert.equal(state.providerHttpStatus, 429);
  assert.equal(state.providerStatus, 'failed'); assert.match(state.providerError, /Groq/);
  assert.equal(state.publisherTransport, 'succeeded'); assert.equal(state.publisherLastError, null);
  assert.equal(state.activePeers, 1); assert.ok(state.publisherLastSuccessAt);
  assert.deepEqual(state.lastRetrievedEvidence, delivered); assert.equal(state.evidenceAcceptance, 'validated');
  assert.equal(state.lastRetrievedEvidence.dataSource, 'local_fixture');
  assert.equal(state.lastRetrievedEvidence.cryptographicallyVerified, false);
  const sample = await fs.readFile(new URL('./fixtures/intake/ubuntu-libssl3.grype.json', import.meta.url));
  const grype = await validateGrypeFile(new File([sample], 'sample.grype.json'));
  const rows = mergeUbuntuEvidence(buildUnverifiedRowsFromGrype(grype.summary), state.evidenceRecords);
  assert.equal(rows.length, 1); assert.equal(rows[0].integrityStatus, 'not_verified');
  assert.equal(rows[0].applicabilityStatus, 'pending'); assert.equal(rows[0].publisherEvidence.isConnected, true);
  assert.ok(events.some(e => e.type === 'turn.failed')); assert.ok(!events.some(e => e.type === 'turn.completed'));
  assert.deepEqual(h.engine.slyData, {});
});

test('provider 429 before any publisher contact establishes neither transport nor evidence', async () => {
  const h = await harness(); await h.initialize(); h.setBehavior(ctx => { throw rateLimit(ctx); });
  await assert.rejects(h.engine.runTurn('lookup'));
  assertEmpty(h.adapter, 'provider_failed');
  assert.equal(h.adapter.getState().publisherTransport, 'not_contacted');
  assert.equal(h.adapter.getState().publisherLastSuccessAt, null);
  assert.equal(h.adapter.getState().providerHttpStatus, 429);
});

test('genuine publisher failure is separate from provider failure and retains its previous success timestamp', async () => {
  const h = await harness(); await h.initialize(); h.setBehavior(ctx => sessionDelivery(ctx)); await h.engine.runTurn('first');
  const lastSuccess = h.adapter.getState().publisherLastSuccessAt;
  h.setBehavior(ctx => {
    const fetch = ctx.trace.start('remote_fetch', { parent: ctx.root, peerOrigin: 'localhost:8091' });
    const error = new Error('Ubuntu bridge unreachable'); ctx.trace.fail(fetch, error); throw error;
  });
  await assert.rejects(h.engine.runTurn('unreachable'));
  assertEmpty(h.adapter, 'connection_failed');
  const state = h.adapter.getState();
  assert.equal(state.publisherTransport, 'failed'); assert.equal(state.activePeers, 0);
  assert.equal(state.publisherLastSuccessAt, lastSuccess); assert.match(state.publisherLastError, /unreachable/);
  assert.equal(state.providerError, null); assert.notEqual(state.providerStatus, 'failed');
});

test('wrong-target boundary evidence remains unvalidated when the final provider response also fails', async () => {
  const h = await harness(); await h.initialize(); const request = await uploadedRequest();
  const other = { cve: 'CVE-2023-38545', packageName: 'curl', packageVersion: '7.81.0-1ubuntu1.13', release: 'jammy' };
  h.setBehavior(async ctx => { await sessionDelivery(ctx, { record: lookupUbuntuEvidence(other), lookupArgs: other }); throw rateLimit(ctx); });
  await h.adapter.requestEvidenceForFinding(request);
  assertEmpty(h.adapter, 'provider_failed');
  assert.equal(h.adapter.getState().evidenceAcceptance, 'unvalidated');
  assert.match(h.adapter.getState().evidenceNotice, /selected artifact finding/);
  assert.equal(h.adapter.getState().activePeers, 1);
});

test('a later failing turn never restores evidence from either a prior boundary snapshot or engine cache', async () => {
  const h = await harness(); await h.initialize(); h.setBehavior(ctx => sessionDelivery(ctx)); await h.engine.runTurn('success');
  assert.equal(h.adapter.getState().evidenceAcceptance, 'validated'); assert.ok(h.engine.slyData.ubuntu_evidence);
  const lastSuccess = h.adapter.getState().publisherLastSuccessAt;
  h.setBehavior(ctx => { throw rateLimit(ctx); }); await assert.rejects(h.engine.runTurn('later turn'));
  assertEmpty(h.adapter, 'provider_failed'); assert.equal(h.adapter.getState().evidenceAcceptance, 'none');
  assert.equal(h.adapter.getState().publisherLastSuccessAt, lastSuccess); assert.equal(h.adapter.getState().activePeers, 1);
});

for (const mode of ['invalid schema', 'argument mismatch', 'stale timestamp', 'unobservable payload']) {
  test(`429 after runtime acceptance cannot promote ${mode} into evidence`, async () => {
    const h = await harness(); await h.initialize();
    h.setBehavior(async ctx => {
      const record = fixture();
      if (mode === 'invalid schema') record.cryptographicallyVerified = true;
      if (mode === 'argument mismatch') record.packageVersion = '3.0.2-0ubuntu1.8';
      if (mode === 'stale timestamp') record.retrievedAt = '2020-01-01T00:00:00.000Z';
      if (mode === 'unobservable payload') {
        const delivered = bridgeEvents(ctx); // Runtime reports acceptance, but no session snapshot is available.
        assert.ok(delivered.slyData.ubuntu_evidence);
      } else await sessionDelivery(ctx, { record });
      throw rateLimit(ctx);
    });
    await assert.rejects(h.engine.runTurn('lookup')); assertEmpty(h.adapter, 'provider_failed');
    const state = h.adapter.getState(); assert.equal(state.evidenceAcceptance, 'unvalidated');
    assert.match(state.evidenceNotice, /could not be independently established/);
    assert.equal(state.publisherTransport, 'succeeded');
  });
}

test('boundary payload cannot publish after artifact invalidation or cancellation', async () => {
  for (const cancel of [false, true]) {
    const h = await harness(); await h.initialize(); const controller = new AbortController();
    h.setBehavior(async ctx => {
      await sessionDelivery(ctx);
      if (cancel) { controller.abort(); throw new DOMException('Cancelled', 'AbortError'); }
      h.adapter.invalidateArtifactEvidence(); throw rateLimit(ctx);
    });
    await assert.rejects(h.engine.runTurn('lookup', { signal: controller.signal }));
    assertEmpty(h.adapter, cancel ? 'turn_cancelled' : 'no_evidence');
    assert.equal(h.adapter.getState().publisherTransport, 'succeeded');
  }
});
