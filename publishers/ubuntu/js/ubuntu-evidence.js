// Pure Ubuntu security evidence fixture & lookup module.
// Intentionally independent from Agentic Web bridge/runtime code so evidence
// retrieval, validation, and provenance stay cleanly separated.
//
// IMPORTANT: Data in FIXTURES is a clearly labelled local prototype fixture
// based on published Ubuntu Security Notices (USN-5844-1, USN-6429-1). It is
// NOT fetched live from Ubuntu/Canonical and is NOT cryptographically verified.

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;
const PACKAGE_PATTERN = /^[a-z0-9][a-z0-9+.:_-]{0,99}$/i;
const VERSION_PATTERN = /^[a-z0-9][a-z0-9+.~:_-]{0,127}$/i;

const RELEASE_ALIASES = {
  "22.04": "22.04 LTS (jammy)",
  "jammy": "22.04 LTS (jammy)",
  "22.04 lts": "22.04 LTS (jammy)",
  "22.04 lts (jammy)": "22.04 LTS (jammy)",
  "24.04": "24.04 LTS (noble)",
  "noble": "24.04 LTS (noble)",
  "20.04": "20.04 LTS (focal)",
  "focal": "20.04 LTS (focal)",
};

const FIXTURES = [
  {
    cve: "CVE-2023-0286",
    sourcePackage: "openssl",
    packages: ["openssl", "libssl3"],
    ubuntuReleaseKey: "jammy",
    ubuntuRelease: "22.04 LTS (jammy)",
    fixedVersion: "3.0.2-0ubuntu1.8",
    advisoryId: "USN-5844-1",
    sourceUrl: "https://ubuntu.com/security/notices/USN-5844-1",
    summary:
      "OpenSSL X.400 address processing type-confusion issue (memory disclosure / denial of service). Ubuntu 22.04 LTS backported the fix into openssl/libssl3 3.0.2-0ubuntu1.8.",
  },
  {
    cve: "CVE-2023-38545",
    sourcePackage: "curl",
    packages: ["curl", "libcurl4", "libcurl3-gnutls", "libcurl3-nss"],
    ubuntuReleaseKey: "jammy",
    ubuntuRelease: "22.04 LTS (jammy)",
    fixedVersion: "7.81.0-1ubuntu1.14",
    advisoryId: "USN-6429-1",
    sourceUrl: "https://ubuntu.com/security/notices/USN-6429-1",
    summary:
      "curl SOCKS5 heap-based buffer overflow vulnerability. Ubuntu 22.04 LTS backported the fix into curl and libcurl packages 7.81.0-1ubuntu1.14.",
  },
];

export const PUBLISHER_METADATA = {
  publisherId: "ubuntu",
  publisherName: "Ubuntu Security Publisher (Prototype)",
  evidenceFormat: "ubuntu-usn-fixture/v1",
  dataSource: "local_fixture",
  dataSourceNote:
    "Prototype fixture data based on published Ubuntu Security Notices (USN-5844-1, USN-6429-1). Not live official Ubuntu/Canonical feed data.",
  cryptographicallyVerified: false,
  supportedReleases: ["22.04 LTS (jammy)"],
  supportedFixtures: FIXTURES.map((entry) => ({
    cve: entry.cve,
    packages: [...entry.packages],
    ubuntuRelease: entry.ubuntuRelease,
    advisoryId: entry.advisoryId,
    fixedVersion: entry.fixedVersion,
    sourceUrl: entry.sourceUrl,
  })),
};

export function getPublisherInfo() {
  return {
    ...PUBLISHER_METADATA,
    publisherUrl: new URL("../index.html", import.meta.url).href,
    checkedAt: new Date().toISOString(),
  };
}

function normalizeRelease(release) {
  if (release === undefined || release === null || String(release).trim() === "") {
    return { key: "jammy", label: "22.04 LTS (jammy)" };
  }
  const raw = String(release).trim().toLowerCase();
  const label = RELEASE_ALIASES[raw];
  if (!label) {
    throw new Error(
      `Unsupported Ubuntu release "${release}". Use 22.04/jammy, 24.04/noble, or 20.04/focal.`,
    );
  }
  if (label.includes("jammy")) return { key: "jammy", label };
  if (label.includes("noble")) return { key: "noble", label };
  return { key: "focal", label };
}

/**
 * Looks up Ubuntu advisory fixture evidence for a CVE + package (+ optional version/release).
 * Validates all fields strictly and returns structured provenance metadata.
 * Does NOT compute a final security verdict (deterministic comparison belongs in Hub/shared verifier).
 */
export function lookupUbuntuEvidence(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    throw new Error("lookup_ubuntu_evidence requires an object argument.");
  }

  const rawCve = typeof args.cve === "string" ? args.cve.trim() : "";
  if (!CVE_PATTERN.test(rawCve)) {
    throw new Error(
      `Invalid CVE identifier "${rawCve}". Expected format CVE-YYYY-NNNN (e.g. CVE-2023-0286).`,
    );
  }

  const rawPackage = typeof args.packageName === "string" ? args.packageName.trim() : "";
  if (!PACKAGE_PATTERN.test(rawPackage)) {
    throw new Error(
      `Invalid packageName "${rawPackage}". Provide a valid Debian/Ubuntu package name.`,
    );
  }

  let packageVersion = null;
  if (args.packageVersion !== undefined && args.packageVersion !== null && String(args.packageVersion).trim() !== "") {
    const rawVersion = String(args.packageVersion).trim();
    if (!VERSION_PATTERN.test(rawVersion)) {
      throw new Error(`Invalid packageVersion "${rawVersion}".`);
    }
    packageVersion = rawVersion;
  }

  const release = normalizeRelease(args.release);
  const cve = rawCve.toUpperCase();
  const pkg = rawPackage.toLowerCase();
  const retrievedAt = new Date().toISOString();

  const match = FIXTURES.find(
    (item) =>
      item.cve === cve &&
      item.ubuntuReleaseKey === release.key &&
      (item.sourcePackage === pkg || item.packages.includes(pkg)),
  );

  if (!match) {
    return {
      schema: "vexmesh-ubuntu-evidence/v1",
      publisherId: "ubuntu",
      publisherName: PUBLISHER_METADATA.publisherName,
      dataSource: "local_fixture",
      dataSourceNote: PUBLISHER_METADATA.dataSourceNote,
      cryptographicallyVerified: false,
      found: false,
      evidenceStatus: "not_found_in_fixture",
      cve,
      packageName: pkg,
      packageVersion,
      ubuntuRelease: release.label,
      fixedVersion: null,
      advisoryId: null,
      sourceUrl: null,
      retrievedAt,
      summary: `No local fixture advisory matched ${cve} for package "${pkg}" on ${release.label}. This prototype only includes USN-5844-1 (CVE-2023-0286) and USN-6429-1 (CVE-2023-38545).`,
    };
  }

  return {
    schema: "vexmesh-ubuntu-evidence/v1",
    publisherId: "ubuntu",
    publisherName: PUBLISHER_METADATA.publisherName,
    dataSource: "local_fixture",
    dataSourceNote: PUBLISHER_METADATA.dataSourceNote,
    cryptographicallyVerified: false,
    found: true,
    evidenceStatus: "fixture_advisory_found",
    cve: match.cve,
    packageName: pkg,
    packageVersion,
    sourcePackage: match.sourcePackage,
    affectedPackages: [...match.packages],
    ubuntuRelease: match.ubuntuRelease,
    fixedVersion: match.fixedVersion,
    advisoryId: match.advisoryId,
    sourceUrl: match.sourceUrl,
    retrievedAt,
    summary: match.summary,
  };
}
