# VEXMesh

**VEXMesh** is a browser-based federated vulnerability-evidence verification platform.

Users upload an SBOM and a vulnerability scanner report (initially Grype JSON). VEXMesh will discover independent security evidence publishers, request evidence through the **Cognizant Agentic Web** framework with explicit user consent, and run deterministic code to verify evidence integrity and applicability.

- **LLM role:** discovery, routing, and human-readable explanations.
- **Deterministic code role:** evidence integrity checks, package/version applicability, and final verdicts.

> **Current status: Milestone 2 — Hub + Ubuntu Security Publisher Agentic Web integration (prototype).**
> Red Hat Publisher, Synthetic Supplier Publisher, and deterministic hash-index verification are **not** connected yet. See [docs/milestone-2-agentic-web.md](docs/milestone-2-agentic-web.md) for the full architecture and learning guide.

## Repository Structure

```text
VexMesh/
├── hub/                      # Milestone 1: React + TypeScript + Vite Hub foundation
├── publishers/
│   ├── ubuntu/               # Planned: Ubuntu OpenVEX / USN publisher site
│   ├── redhat/               # Planned: Red Hat CSAF / VEX publisher site
│   └── supplier/             # Planned: Synthetic supplier evidence publisher site
├── shared/
│   ├── schemas/              # Planned: Shared VEX/evidence/intake schemas
│   └── verification/         # Planned: Deterministic integrity & applicability engine
├── hash-index/               # Planned: Evidence digest index for integrity checks
├── docs/
│   └── agentic-web-integration.md
├── .gitignore
├── LICENSE                   # MIT License
└── README.md
```

## Quick Start (Hub)

```powershell
cd D:\Projects\VexMesh\hub
npm install
npm run dev
```

For production type-checking and build:

```powershell
npm run build
npm run preview
```

## License Note

VEXMesh is licensed under the **MIT License** ([LICENSE](LICENSE)).

The reference **Cognizant Agentic Web** framework (`agentic-web`) and its copied browser runtime (`nsdeploy`) are licensed under the **Apache License 2.0**. When runtime files are reused or adapted in later milestones, keep Apache 2.0 license text, attribution notices, and modification headers intact. See [docs/agentic-web-integration.md](docs/agentic-web-integration.md).
