import test from 'node:test';
import assert from 'node:assert/strict';
import { observeRemoteEvidence } from '../src/services/remoteEvidenceObserver.ts';
import { dispatchToolCall } from '../public/runtime/runner.js';
import { TraceBus } from '../public/runtime/trace.js';
import { TurnEvidenceTracker } from '../src/services/runtimeTurn.ts';
import { lookupUbuntuEvidence } from '../../publishers/ubuntu/js/ubuntu-evidence.js';

const args = { cve: 'CVE-2023-0286', packageName: 'libssl3', packageVersion: '3.0.2-0ubuntu1.7', release: 'jammy' };
const record = () => lookupUbuntuEvidence(args);

test('observer preserves promise/result identity, receiver and exact arguments; cached sessions are wrapped once', async () => {
  const payload = { result: { text: 'response' }, slyData: { ubuntu_evidence: record() } };
  const invocation = Promise.resolve(payload); const request = { user_message: { text: 'lookup' } }; const options = { parentSpan: 'outer', opaque: Symbol('opaque') };
  let calls = 0; const snapshots = [];
  const session = { base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' }, invoke(...values) {
    assert.equal(this, session); assert.equal(values[0], request); assert.equal(values[1], options); calls++; return invocation;
  } };
  const resolution = Promise.resolve(session); const resolveArgs = ['url', [], 'outer', {}];
  const engine = { resolveRemote(...values) { assert.equal(this, engine); assert.deepEqual(values, resolveArgs); return resolution; } };
  observeRemoteEvidence(engine, snapshot => snapshots.push(snapshot));
  assert.equal(engine.resolveRemote(...resolveArgs), resolution); await resolution;
  const wrapped = session.invoke;
  await engine.resolveRemote(...resolveArgs); assert.equal(session.invoke, wrapped);
  assert.equal(session.invoke(request, options), invocation); assert.equal(await invocation, payload);
  assert.equal(calls, 1); assert.equal(snapshots.length, 1);
  assert.notEqual(snapshots[0].value, payload.slyData.ubuntu_evidence);
  payload.slyData.ubuntu_evidence.summary = 'mutated afterward';
  assert.notEqual(snapshots[0].value.summary, 'mutated afterward');
  assert.equal(options.opaque.description, 'opaque');
});

test('original resolution and invocation rejections remain unchanged; observer failures do not escape', async () => {
  const error = new Error('original'); const reject = Promise.reject(error);
  const engine = { resolveRemote: () => reject }; observeRemoteEvidence(engine, () => {});
  assert.equal(engine.resolveRemote(), reject); await assert.rejects(reject, e => e === error);
  const session = { base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' }, invoke: () => Promise.reject(error) };
  const other = { resolveRemote: () => Promise.resolve(session) };
  observeRemoteEvidence(other, () => { throw new Error('observer'); }); await other.resolveRemote();
  await assert.rejects(session.invoke({ user_message: { text: 'lookup' } }, { parentSpan: 'outer' }), e => e === error);
  session.invoke = () => Promise.resolve({ slyData: { ubuntu_evidence: record() } });
  const another = { ...session }; const source = { resolveRemote: () => Promise.resolve(another) };
  observeRemoteEvidence(source, () => { throw new Error('observer'); }); await source.resolveRemote();
  const result = await another.invoke({ user_message: { text: 'lookup' } }, { parentSpan: 'outer' });
  assert.equal(result.slyData.ubuntu_evidence.dataSource, 'local_fixture');
});

test('official dispatch accepts the original sly_data after observation and consent still precedes resolution', async () => {
  const trace = new TraceBus(); const order = []; const value = { result: { text: 'original' }, slyData: { ubuntu_evidence: record() } };
  const session = { base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' }, invoke: () => Promise.resolve(value) };
  const engine = { resolveRemote: () => { order.push('resolve'); return Promise.resolve(session); } };
  observeRemoteEvidence(engine, () => order.push('snapshot'));
  trace.addEventListener('event', e => { if (e.detail.kind === 'sly_data_accepted') order.push('accepted'); });
  const spec = { allow: { from_downstream: { sly_data: ['ubuntu_evidence'] }, to_downstream: { sly_data: [] } } };
  const ctx = { trace, baseOrigin: 'http://127.0.0.1:5173', slyData: {}, requestConsent: async () => { order.push('consent'); return 'allow'; },
    resolveRemote: (...a) => engine.resolveRemote(...a), network: { getAgentSpec: () => spec }, frontMan: 'hub' };
  const result = await dispatchToolCall(ctx, { kind: 'remote', url: 'http://localhost:8091/ubuntu_security_publisher', callerSpec: spec }, { request: 'lookup' }, 'outer', []);
  assert.equal(result, value.result); assert.equal(ctx.slyData.ubuntu_evidence, value.slyData.ubuntu_evidence);
  assert.deepEqual(order, ['consent', 'resolve', 'snapshot', 'accepted']);
  ctx.requestConsent = async () => 'decline'; order.length = 0;
  await dispatchToolCall(ctx, { kind: 'remote', url: 'http://localhost:8091/ubuntu_security_publisher', callerSpec: spec }, { request: 'lookup' }, 'outer', []);
  assert.deepEqual(order, []);
});

test('unrelated or immutable sessions are left untouched; uncloneable payloads fail closed', async () => {
  const snapshots = [];
  for (const session of [Object.freeze({ base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' }, invoke: () => Promise.resolve({}) }),
    { base: 'http://example.test', network: { name: 'ubuntu_security_publisher' }, invoke: () => Promise.resolve({}) }]) {
    const original = session.invoke; const engine = { resolveRemote: () => Promise.resolve(session) };
    observeRemoteEvidence(engine, s => snapshots.push(s)); await engine.resolveRemote(); assert.equal(session.invoke, original);
  }
  const session = { base: 'http://localhost:8091', network: { name: 'ubuntu_security_publisher' }, invoke: () => Promise.resolve({ slyData: { ubuntu_evidence: () => {} } }) };
  const engine = { resolveRemote: () => Promise.resolve(session) }; observeRemoteEvidence(engine, s => snapshots.push(s)); await engine.resolveRemote();
  await session.invoke({ user_message: { text: 'lookup' } }, { parentSpan: 'outer' });
  assert.equal(snapshots.length, 1); assert.equal(snapshots[0].value, undefined);
});

test('tracker requires matching request, ancestry, successful action, acceptance, and an unambiguous snapshot', () => {
  for (const mode of ['valid', 'wrong root', 'wrong request', 'missing acceptance', 'failed action', 'ambiguous', 'wrong args']) {
    const tracker = new TurnEvidenceTracker();
    const emit = fields => tracker.observe(fields);
    emit({ id: 'run', phase: 'start', kind: 'run' }); tracker.starting = false;
    emit({ id: 'outer', parent: 'run', kind: 'tool', toolKind: 'remote', args: { request: 'lookup' } });
    emit({ id: 'remote', parent: 'outer', kind: 'remote_call', peerOrigin: 'localhost:8091', network: 'ubuntu_security_publisher' });
    emit({ id: 'action', parent: 'remote', kind: 'tool', tool: 'website_lookup_ubuntu_evidence', args: mode === 'wrong args' ? { ...args, packageVersion: 'other' } : args });
    emit({ kind: 'sly_data_written', parent: 'action', origin: 'localhost:8091', action: 'lookup_ubuntu_evidence', keys: ['ubuntu_evidence'] });
    emit({ id: 'action', phase: 'end', status: mode === 'failed action' ? 'error' : 'ok' });
    emit({ id: 'remote', phase: 'end', status: 'ok' });
    const snapshot = { parentSpan: mode === 'wrong root' ? 'other' : 'outer', requestText: mode === 'wrong request' ? 'other' : 'lookup', receivedAt: Date.now(), value: record() };
    snapshot.receivedAt = Date.now(); tracker.captureRemoteReturn(snapshot);
    if (mode === 'ambiguous') tracker.captureRemoteReturn(snapshot);
    if (mode !== 'missing acceptance') emit({ kind: 'sly_data_accepted', parent: 'outer', peerOrigin: 'localhost:8091', keys: ['ubuntu_evidence'] });
    emit({ id: 'outer', phase: 'end', status: 'ok' });
    assert.equal(tracker.boundaryRecord() !== null, mode === 'valid', mode);
  }
});
