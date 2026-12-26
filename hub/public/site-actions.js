// Page-local actions for VEXMesh Hub, loaded directly by the Agentic Web runtime.
// Reads ONLY a minimal, sanitized snapshot exposed by agenticWebAdapter.ts through
// window.__vexmeshHubState — never full SBOM files, raw uploads, or API keys.

export function registerActions(actions) {
  actions.register({
    name: "get_hub_state",
    description:
      "Read minimal VEXMesh Hub metadata: loaded SBOM filename/component count, Grype filename and concise CVE/package summaries (never full SBOM contents or secrets), and configured publisher links.",
    effect: "read",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => {
      const bridge = typeof window !== "undefined" ? window.__vexmeshHubState : null;
      if (bridge && typeof bridge.getReadOnlyState === "function") {
        return bridge.getReadOnlyState();
      }
      return {
        hub: "VEXMesh Hub",
        milestone: 2,
        sbom: null,
        grype: null,
        findingsPreview: [],
        publishers: [
          {
            id: "ubuntu",
            name: "Ubuntu Security Publisher",
            networkUrl: "http://localhost:8091/ubuntu_security_publisher",
            pageUrl: "http://localhost:8091/",
            configured: true,
          },
          {
            id: "redhat",
            name: "Red Hat Publisher",
            configured: false,
            status: "not_connected",
          },
          {
            id: "supplier",
            name: "Synthetic Supplier Publisher",
            configured: false,
            status: "not_connected",
          },
        ],
      };
    },
  });
}
