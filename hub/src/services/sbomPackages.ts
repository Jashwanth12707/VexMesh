import type { SbomPackage } from '../types/artifacts';

const object = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);
const text = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.trim() : null;

/** Bounded package-url extraction for package identity, not a general PURL resolver. */
function readPackage(name: string | null, version: string | null, purls: string[]): SbomPackage {
  const result: SbomPackage = { name: name ?? '', version, ecosystem: null, distribution: null, identityIssue: null };
  const reject = (reason: string) => ({ ...result, identityIssue: reason });
  const unique = [...new Set(purls)];
  if (!name) return reject('SBOM package name is missing.');
  if (unique.length !== 1) return reject('One unambiguous package URL (purl) is required in the SBOM.');
  try {
    const match = /^pkg:([a-z][a-z0-9.+-]*)\/([^?#]+)(?:\?([^#]*))?(?:#.*)?$/.exec(unique[0]);
    if (!match) return reject('SBOM package URL is malformed.');
    result.ecosystem = match[1];
    const at = match[2].lastIndexOf('@');
    const path = at >= 0 ? match[2].slice(0, at) : match[2];
    const purlVersion = at >= 0 ? decodeURIComponent(match[2].slice(at + 1)) : null;
    const segments = path.split('/').map(decodeURIComponent);
    if (segments.at(-1) !== name) return reject('SBOM name and package URL name disagree.');
    if (version && purlVersion && version !== purlVersion) return reject('SBOM version and package URL version disagree.');
    result.version = version ?? purlVersion;
    const qualifiers = new URLSearchParams(match[3]);
    const distro = qualifiers.getAll('distro');
    if (distro.length > 1) return reject('SBOM package URL has ambiguous distribution qualifiers.');
    if (result.ecosystem === 'deb' && segments.length === 2 && segments[0] === 'ubuntu' && distro.length === 1) {
      // Syft-style distro=ubuntu-22.04; also accept Ubuntu codenames under the Ubuntu namespace.
      result.distribution = { name: 'ubuntu', version: distro[0].replace(/^ubuntu-/, '') };
    }
    return result;
  } catch {
    return reject('SBOM package URL contains invalid encoding.');
  }
}

export function extractCycloneDxPackages(components: unknown[]): SbomPackage[] {
  const packages: SbomPackage[] = [];
  const queue = [...components];
  for (let index = 0; index < queue.length; index++) {
    const item = queue[index];
    if (!object(item)) continue;
    packages.push(readPackage(text(item.name), text(item.version), text(item.purl) ? [text(item.purl)!] : []));
    if (Array.isArray(item.components)) for (const child of item.components) queue.push(child);
  }
  // metadata.component is deliberately excluded: it describes the enclosing product.
  return packages;
}

export function extractSpdxPackages(items: unknown[]): SbomPackage[] {
  return items.filter(object).map(item => {
    const refs = Array.isArray(item.externalRefs) ? item.externalRefs : [];
    const purls = refs.filter(object).filter(ref => ref.referenceType === 'purl')
      .map(ref => text(ref.referenceLocator)).filter((p): p is string => p !== null);
    return readPackage(text(item.name), text(item.versionInfo), purls);
  });
}
