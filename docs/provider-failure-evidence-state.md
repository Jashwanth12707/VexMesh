# Publisher contact, evidence delivery, and provider response

The Hub now records these as separate outcomes. A failed final LLM explanation does
not mean a publisher was unreachable, and runtime acceptance of a key alone does
not establish valid evidence.

## Remote-boundary verification

Before implementing the observer, an in-process check used the actual official
`dispatchToolCall` to verify that a side observer on the existing session's
`invoke()` promise can snapshot `slyData` before the caller emits
`sly_data_accepted`. It confirmed unchanged promise/result identity, receiver,
arguments, and rejection behavior. This check made no provider or network calls.

`remoteEvidenceObserver.ts` implements that approach in Hub code. It observes
`engine.resolveRemote()` and the returned Ubuntu session's `invoke()` with side
`.then()` handlers. Both wrappers return the original promise. They do not await a
new operation, change requests, edit returned objects, catch/replace original
errors, or initiate their own network calls. Observation failures are isolated.
Each cached session is wrapped once.

The observer operates only on sessions for the Ubuntu origin and published Ubuntu
network. It copies the payload and calling tool span into private Hub tracking;
it does not put private evidence into trace events, model prompts, or prose.

If the runtime does not expose an observable resolver/session, the session is
immutable, or the payload cannot be cloned, the observer leaves runtime behavior
intact. A failed turn with only an acceptance event is reported as runtime
acceptance without independently established validation. It does not restore data
from the engine's conversation cache. The existing completed-result validation
path remains available for successful turns, with the same strict proof requirements.

## Evidence requirements

A captured record is displayed only when:

- It belongs to the current run's trace subtree and the exact calling tool span.
- The invocation request matches that tool's request arguments.
- Exactly one successful Ubuntu remote invocation and lookup action can be paired
  with it; the action emitted the expected `sly_data_written` key.
- The matching outer tool emitted `sly_data_accepted` and completed successfully.
- The complete fixture schema is valid, including `dataSource: local_fixture` and
  `cryptographicallyVerified: false`.
- CVE, exact package, requested version, and Ubuntu release match the lookup action
  arguments and, for artifact requests, the selected finding.
- Its timestamp is inside the current turn and no later than its observed return.
  Payload fingerprints from previous displayed/cached records are rejected.
- The turn has not been declined, cancelled, detached, superseded, or invalidated
  by an artifact-selection change.

Neither an acceptance event nor a final model answer can substitute for these
checks. Cached values are used only for anti-replay fingerprint comparison; they
are never recovered as evidence payloads. A new turn clears current-request
evidence and acceptance state. Previous boundary snapshots are held by that
turn's tracker and cannot supply the next turn's evidence.

## State and display

| Outcome | Meaning |
| --- | --- |
| Publisher transport | Last observed Ubuntu discovery/bridge or remote contact outcome, with a retained last-success timestamp and separate publisher error |
| Evidence acceptance | None, runtime accepted while checking, structurally validated and correlated, or runtime accepted but validation not established |
| Provider response | Idle, running, succeeded, or failed, with a separate provider/model message and HTTP status |
| Request lifecycle | The current request's overall outcome, which may report provider failure while current evidence remains available |

Publisher badges/counts use transport state. They are labelled as last-contact
outcomes, not continuous online monitoring. A new turn, decline, cancellation,
artifact replacement, or provider error does not erase an actual successful
contact. A genuine later publisher-contact failure records that failure while
retaining the earlier last-success timestamp. Provider errors inside remote
execution are distinguished from propagated remote-call failures when the model
trace identifies the provider as the source.

For delivery followed by HTTP 429, the intended display is:

- Ubuntu: **Last contact succeeded**.
- Provider/model: **failed (HTTP 429)**, with the provider's error.
- Evidence: the current correlated fixture record remains visible.
- Integrity: **not verified**. Applicability: **pending**.

If runtime acceptance occurred but payload validation/correlation cannot be
established, the UI explicitly reports that distinction and displays no evidence
record. Structurally validated fixture evidence is never labelled cryptographically
verified or applicable. The official runtime's own final chat response can still
fail; the Hub does not fabricate an explanation or modify that chat behavior.

## Regression coverage

Validation result: **93 tests passed**, including the prior regression suite, and
the production TypeScript/Vite build passed. All 39 vendored runtime files match
the official reference and the publisher copy.

The five audit scenarios have dedicated tests:

1. Valid current-request evidence delivered before a later provider HTTP 429.
2. Provider HTTP 429 before any publisher contact.
3. Genuine publisher-contact failure.
4. Wrong-target evidence, including when the final provider response also fails.
5. A later failing turn trying to reuse earlier boundary or cached evidence.

Additional tests cover malformed schema, action-argument mismatch, stale timestamps,
unobservable payloads, wrong ancestry/request, ambiguous returns, missing acceptance,
failed actions, invalidation/cancellation, cached session wrapping, immutable
sessions, observer failures, promise identity, unchanged rejections, and consent
ordering through the actual official dispatch code.

From `hub/`, run `npm test` and `npm run build`. These controlled regression tests
do not claim a new live browser/provider reproduction of the 429. No vendored
runtime, consent implementation, bridge, publisher, routing configuration, or
evidence-fetch fallback was changed.

Exact files changed:

- `hub/src/services/agenticWebAdapter.ts`
- `hub/src/services/runtimeTurn.ts`
- `hub/src/services/remoteEvidenceObserver.ts` (new)
- `hub/src/types/agenticWeb.ts`
- `hub/src/components/AgenticWebPanel.tsx`
- `hub/src/pages/DashboardPage.tsx`
- `hub/src/components/PublisherOverview.tsx`
- `hub/tests/adapter.test.mjs`
- `hub/tests/remoteEvidenceObserver.test.mjs` (new)
- `docs/provider-failure-evidence-state.md` (new)
