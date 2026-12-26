// Cross-origin Agentic Web bridge actions for the Ubuntu Security Publisher.
// Loaded inside bridge/action-bridge.html on this publisher's origin (http://localhost:8091).
// Exposes ONLY read-only evidence lookup actions to explicitly allowlisted VEXMesh Hub origins.
import { getPublisherInfo, lookupUbuntuEvidence } from "../js/ubuntu-evidence.js";

/**
 * Exact caller origins allowed to invoke these read-only bridge actions.
 * Never use "*" for security-evidence publishers unless explicitly reviewed as public-only.
 */
const ALLOWED_CALLERS = [
  "http://127.0.0.1:5173", // VEXMesh Hub (Vite dev server)
  "http://127.0.0.1:4173", // VEXMesh Hub (Vite preview server)
];

export function registerActions(actions) {
  actions.register({
    name: "get_ubuntu_publisher_info",
    description:
      "Read Ubuntu Security Publisher prototype metadata, fixture disclaimer, supported releases, and the list of local fixture advisories available.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ALLOWED_CALLERS,
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => getPublisherInfo(),
  });

  actions.register({
    name: "lookup_ubuntu_evidence",
    description:
      "Look up local Ubuntu security advisory fixture evidence for a CVE identifier and package name, optionally with detected package version and Ubuntu release. Returns provenance metadata; does not compute a final vulnerability verdict.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ALLOWED_CALLERS,
    // Passes the structured evidence record directly to the Hub via private sly_data
    // so deterministic Hub code receives untouched bridge output rather than LLM prose.
    slyData: { reads: [], writes: ["ubuntu_evidence"] },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["cve", "packageName"],
      properties: {
        cve: {
          type: "string",
          minLength: 9,
          maxLength: 32,
          description: "CVE identifier such as CVE-2023-0286 or CVE-2023-38545.",
        },
        packageName: {
          type: "string",
          minLength: 1,
          maxLength: 100,
          description: "Ubuntu binary or source package name, such as openssl, libssl3, curl, or libcurl4.",
        },
        packageVersion: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Optional detected package version string to echo back for deterministic Hub comparison.",
        },
        release: {
          type: "string",
          enum: ["22.04", "jammy", "24.04", "noble", "20.04", "focal"],
          description: "Optional Ubuntu release codename or version. Defaults to 22.04/jammy.",
        },
      },
    },
    execute: (args) => {
      const record = lookupUbuntuEvidence(args);
      return {
        ...record,
        sly_data: {
          ubuntu_evidence: record,
        },
      };
    },
  });
}
