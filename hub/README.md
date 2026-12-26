# VEXMesh Hub

Milestone 1 React + TypeScript + Vite web application for VEXMesh.

## Implemented in Milestone 1

- Modern responsive cybersecurity dashboard shell (`src/pages/DashboardPage.tsx`).
- Local browser-side **SBOM** upload & structural validation (CycloneDX JSON, SPDX JSON, XML detection).
- Local browser-side **Grype JSON** upload, structural validation, match extraction, and severity breakdown.
- Selected filename display, file size, validation status badges, and clear/replace controls.
- Prominent **Initiate Analysis** action producing an honest local-intake summary (no fake network or verdict calls).
- Evidence overview cards for **Ubuntu Evidence**, **Red Hat Evidence**, **Supplier Evidence**, and **Verification Status**, explicitly marked **Not Connected / Pending**.
- Results table supporting CVE identifier, affected package, detected version, publisher evidence, integrity status, applicability status, and verification explanation, with client-side search filtering.
- Opt-in **Preview Layout (Mock Data)** toggle, clearly labelled with a warning banner so synthetic preview rows are never mistaken for real security evidence.
- Clean separation between UI (`components/`, `pages/`), local parsing (`services/fileValidation.ts`), Agentic Web boundary (`services/agenticWebAdapter.ts`), and verification boundary (`services/verificationEngine.ts`).

## Commands

```powershell
npm install
npm run dev
npm run typecheck
npm run build
npm run preview
```

## Pending (Milestone 2+)

- Integrating Cognizant Agentic Web runtime, `agent-manifest.json`, `.hocon` network, and generated `.network.json`.
- Implementing `site-actions.js` and `bridge/bridge-actions.js` for the Hub and each publisher site.
- User consent flow and cross-origin bridge communication with Ubuntu, Red Hat, and Synthetic Supplier publishers.
- Deterministic hash-index verification and OpenVEX/CSAF applicability evaluation.
- LLM-assisted discovery, routing, and explanation (user-supplied API key / publisher-funded router).
