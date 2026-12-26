# Hub adapter corrections and verification

The Hub continues to use the official Agentic Web browser runtime. No vendored
runtime or publisher files were changed for this patch. No HTTP evidence fallback
or mock model router was added.

## Why the adapter needed correction

The runtime keeps `engine.slyData` across conversation turns. That is useful for
the runtime's conversation context, but it is not proof that the latest request
received evidence. Previously, reading that cache could make an unrelated or
declined request appear successful.

The adapter also wrapped `runTurn(text)` without forwarding its second argument.
The official widget uses that argument to connect its stream, interactions, and
turn-control channel. The new wrapper forwards the original arguments unchanged,
returns the original result, and rethrows the original errors. It does not replace
the runtime's streaming or consent machinery.

## Current-turn evidence

Each new turn clears the Hub's displayed records, last evidence, and success state.
This deliberately makes the evidence panel show the current turn only; it is not
an evidence-history archive. The runtime's own conversation cache is untouched.

`runtimeTurn.ts` follows one run's trace subtree. To display a record, the Hub needs:

1. A successful `website_lookup_ubuntu_evidence` action under that turn's Ubuntu
   `remote_call`, with a `sly_data_written` event for `ubuntu_evidence`.
2. A matching `sly_data_accepted` event on the calling tool's span.
3. The same run ID in the completed turn result.
4. A complete, valid v1 Ubuntu fixture record in that result's `slyData`.
5. A record matching the observed action arguments, with a current-turn timestamp
   and a payload different from the previous cached record.

It never falls back to `engine.slyData` for a displayed result. Failure, declined
consent, AbortError, or an aborted supplied signal prevents success. An earlier
overlapping turn cannot overwrite the current request. A trace error is treated
conservatively as a failed evidence turn even if the model subsequently produces
text; model prose does not establish evidence delivery.

Detaching the React panel invalidates an unfinished turn's display result. The
vendored runtime has no public whole-turn cancel API: detaching does **not** stop
provider work or dismiss its pending consent dialog. The adapter leaves runtime
behavior intact and refuses to publish that detached turn's late result. The
runtime's existing streaming and cooperative steering continue to work.

## Validation and scanner association

`ubuntuEvidence.ts` validates all required fields, optional package fields, types,
patterns, timestamp, found/not-found consistency, advisory URL, and the exact
`local_fixture` / `cryptographicallyVerified: false` labels. Unknown fields are
rejected. This is structural validation, not cryptographic verification or a check
against live Ubuntu data.

The v1 fixture contract represents Ubuntu **package-level** evidence in the Debian
ecosystem. Identity includes publisher, ecosystem, distribution, CVE, exact package,
normalized Ubuntu release, and requested version (including null when unspecified).

Grype's top-level `distro.name` and `distro.version` are retained during intake.
Evidence merges into a scanner row only for an exact CVE/package/version match,
`packageType: deb`, and a known matching Ubuntu release. The Hub does not infer a
release from a package version, treat sibling binary packages as the same package,
or replace another source's evidence. Missing context leaves a separate evidence
row. Integrity stays `not_verified`; applicability stays `pending`. A fixture miss
is never a `not_affected` verdict.

## Tests and build

From `D:\projects\VexMesh\hub`:

```powershell
npm test
npm run build
```

The tests use Node's built-in test runner and TypeScript stripping (Node 22.18+
or a newer supported version; this session used Node 26.15.1). No test dependency
was added. Test-only boot/DOM/provider doubles exercise the adapter, while the
streaming tests use the actual vendored `Engine.streamTurn`, execution stream,
TraceBus, and turn control. The fixture module is the real publisher module.
These are regression tests, not browser E2E tests.

## Local browser verification status

The restricted sandbox's loopback servers were inaccessible. Running the existing
Vite and official publisher server commands outside that sandbox restored access.
No firewall, browser security settings, or application origins were changed.

Observed in local Chrome:

- Hub loaded at `http://127.0.0.1:5173/`.
- Clicking Initialize mounted the official widget and produced `Publisher not discovered`,
  with the Hub manifest loaded and the consent hook attached.
- The widget showed one Hub website action and an uncontacted Ubuntu partner.
- The runtime showed `API key required` / `In use: no key yet`.
- Requesting the CVE preset without a key produced an explicit provider-key notice,
  zero evidence, and no success state.

The official `check_partner.mjs` passed for Ubuntu using the Hub origin. It fetched
the manifest, network, links, bridge page, runtime bridge, bridge manifest, and
action module successfully. That validates HTTP discovery/configuration, not an
actual browser bridge execution.

**Pending:** a real provider must be configured directly in the runtime's settings
UI before the LLM-selected action, consent decline/allow, iframe/MessageChannel
execution, and `sly_data` rendering can be observed. Do not paste keys into chat,
source, URLs, or Git. No live Hub-to-Ubuntu evidence success has been claimed.

After configuring the provider:

1. Send `Lookup Ubuntu evidence for CVE-2023-0286 libssl3 3.0.2-0ubuntu1.7 jammy`.
2. Decline the official consent card. Confirm `Request declined` and zero records.
3. Send again and choose Allow. Confirm the real lookup, `sly_data_written`,
   `sly_data_accepted`, and the structured record for USN-5844-1, fixed version
   `3.0.2-0ubuntu1.8`, local fixture, and unverified labels.
4. Send an unrelated request and verify the prior record is cleared for that turn.
5. Reload before testing an unreachable publisher, because the runtime caches
   discovered partner sessions. Stop the publisher, request again, approve, and
   verify a failure and zero records. Restart the publisher afterward.
6. Exercise provider failure and available interaction/cancellation paths, checking
   that no old evidence becomes a new success.
