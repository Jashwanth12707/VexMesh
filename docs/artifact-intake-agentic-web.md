# Artifact intake to Ubuntu evidence

This milestone connects local SBOM/Grype reconciliation to the existing official
Agentic Web runtime. One selected finding is requested at a time. Manual lookup
remains available. No publisher runtime, manifest, HOCON, bridge, database, or
backend was changed or added.

## What happens

1. The existing upload parsers read one SBOM and one Grype JSON report locally.
2. The SBOM summary now retains normalized package identities. CycloneDX `components`
   (including nested components) and SPDX `packages` are supported.
3. The Hub matches the scanner finding to an exact SBOM package name, version,
   Debian ecosystem, Ubuntu distribution, and normalized Ubuntu release.
4. Preparing a request performs no publisher contact. Duplicate scanner findings
   with the same identity share one prepared request; original scanner rows remain.
5. The selected structured request becomes a concise prompt sent through the
   existing adapter. The official runtime and real model choose the remote action,
   display consent, discover the publisher, and execute its bridge action.
6. The adapter's existing current-turn trace tracking and full fixture schema
   validation remain in effect. An additional check requires the returned record
   to match the selected finding, not merely whichever action the model chose.
7. The results table retains the original scanner CVE, package, detected version,
   severity, and distro context beside the publisher's labelled fixture evidence.
   Integrity remains **not verified** and applicability remains **pending**.

The runtime's `sly_data` contract holds one Ubuntu record. Selecting and requesting
another finding replaces the current turn's evidence; this is not a batch/history
workflow. No automatic retries occur after decline or failure.

Replacing/removing either upload or changing the selected finding clears the old
association. A late response from an invalidated request cannot attach to the new
file pair. The original runtime turn still settles normally, including any pending
official consent dialog; invalidation does not cancel provider work or bypass consent.
Out-of-order file parsing cannot overwrite a newer selection.

## Supported SBOM identity

For this narrow slice, an eligible package needs an unambiguous Ubuntu Debian
package URL, for example:

```text
pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.7?arch=amd64&distro=ubuntu-22.04
```

CycloneDX uses `name`, optional `version`, and `purl`. SPDX uses `name`, optional
`versionInfo`, and an `externalRefs` entry with `referenceType: purl`. Missing
explicit versions can be read from the purl; conflicting versions/names or multiple
different purls are rejected for request preparation. The Ubuntu release comes
from the purl's `distro` qualifier. Grype's distro name/version must agree.

The parser does not infer missing ecosystems or releases from package names,
version suffixes, product names, or the model. CycloneDX's enclosing
`metadata.component` is not used as package evidence. XML and unknown JSON remain
inspection-only. This is local structural reconciliation, not SBOM authenticity
verification or a general implementation of every SBOM/PURL extension.

## Regression checks

Current result: **78 tests passed**, including all 45 previous adapter/validation
regressions; the production TypeScript/Vite build passed. The 39 vendored runtime
files still match both the official reference and the publisher copy.

From `D:\projects\VexMesh\hub`:

```powershell
npm test
npm run build
```

The suite covers missing SBOM/Grype, unsupported ecosystems/distributions, release,
package and version mismatches, duplicate findings, malformed/ambiguous package
URLs, product/package separation, stale and wrong-target evidence, declined consent,
unreachable publishers, and preservation of manual lookup. Test provider/DOM
doubles stay in tests. They do not establish live browser success.

## Exact manual browser steps

Start the publisher and Hub in separate PowerShell terminals if not already running:

```powershell
node 'D:\projects\agentic-web\skills\agentify-website\scripts\serve_site.mjs' 'D:\projects\VexMesh\publishers\ubuntu' --port 8091 --open-as localhost
```

```powershell
Set-Location 'D:\projects\VexMesh\hub'
npm run dev
```

1. Open `http://127.0.0.1:5173/` and reload so the new intake panel is loaded.
2. In Artifact Intake, select this SBOM:
   `D:\projects\VexMesh\hub\tests\fixtures\intake\ubuntu-libssl3.cdx.json`.
3. Select this Grype report:
   `D:\projects\VexMesh\hub\tests\fixtures\intake\ubuntu-libssl3.grype.json`.
   These are small synthetic local demonstration inputs, not an actual scan of a
   product. The publisher's advisory response is also local fixture data.
4. Confirm both uploads parse, then click **Prepare evidence request**. The selector
   should show `CVE-2023-0286 · libssl3 3.0.2-0ubuntu1.7 · Ubuntu jammy`.
5. In the Agentic Web console click **Initialize Agentic Web Runtime** if needed.
   Configure the real provider directly in its AI settings if not already saved.
   Keep API keys out of source, URLs, logs, chat, and Git.
6. Return to Intake and click **Request Ubuntu evidence**. The page scrolls to the
   official console, where the model runs and the official consent card appears.
7. First choose **Decline**. Confirm `Request declined`, zero structured records,
   and the original scanner row still has no publisher evidence. The request must
   not be retried automatically.
8. Click **Request Ubuntu evidence** again and choose **Allow**. Confirm a real
   remote lookup, `sly_data_written` / `sly_data_accepted`, and a structured record
   for `USN-5844-1`, requested version `3.0.2-0ubuntu1.7`, fixed version
   `3.0.2-0ubuntu1.8`, `local_fixture`, and `cryptographicallyVerified: false`.
9. Open Verification Results. Confirm the **same original scanner row**, including
   High severity and Ubuntu 22.04 context, now displays the publisher statement.
   Integrity must remain not verified and applicability pending.
10. Remove or replace either upload. Confirm the old evidence and preparation are
    cleared. Repeat a request and replace an upload while it is pending: its late
    result must not attach to the replacement. Resolve any existing official consent
    card to let the original runtime turn finish.
11. For mismatch checks, edit a copy of the sample's package name, version, release,
    or ecosystem. Upload the copy and verify a specific skip reason with no prepared
    request. Adding a duplicate Grype match should still prepare one request and
    retain two original scanner rows.
12. To test an unreachable publisher, stop its server, reload/reupload/reinitialize
    to avoid a cached partner session, then request and approve. Confirm a failure
    and zero evidence. Restart the publisher afterward.
13. Manual CVE lookup presets remain available in the Agentic Web console. A new
    manual turn clears the prior current-turn evidence as before.

The alternative SPDX sample is
`hub/tests/fixtures/intake/ubuntu-libssl3.spdx.json` and can replace the CycloneDX
file in the same workflow.

## Browser verification record

The updated screen and official runtime initialization were observed in local
Chrome. The automation tool could open Chrome's native file picker but could not
target its filename controls. Manual selection of the two sample uploads was
requested. The complete upload-to-remote-evidence workflow has not yet been
verified for this milestone; tests/build and earlier manual lookup success do not
establish it.

## Not implemented

- Batch requests, accumulation of evidence across turns, or multi-publisher queries.
- Red Hat or supplier integration.
- Live Canonical feeds, cryptographic verification, deterministic version comparison,
  product-level applicability, or final affected/not_affected verdicts.
- XML package extraction, inference of missing distribution identity, and broader
  SBOM identity formats beyond the supported purl subset.

## Exact files changed for this milestone

- `hub/src/types/artifacts.ts`
- `hub/src/services/fileValidation.ts`
- `hub/src/services/sbomPackages.ts` (new)
- `hub/src/services/artifactEvidence.ts` (new)
- `hub/src/services/agenticWebAdapter.ts`
- `hub/src/services/verificationEngine.ts`
- `hub/src/pages/DashboardPage.tsx`
- `hub/src/components/AnalysisPanel.tsx`
- `hub/src/components/ResultsTable.tsx`
- `hub/tests/adapter.test.mjs`
- `hub/tests/artifactEvidence.test.mjs` (new)
- `hub/tests/fixtures/intake/ubuntu-libssl3.cdx.json` (new)
- `hub/tests/fixtures/intake/ubuntu-libssl3.grype.json` (new)
- `hub/tests/fixtures/intake/ubuntu-libssl3.spdx.json` (new)
- `docs/artifact-intake-agentic-web.md` (new)
