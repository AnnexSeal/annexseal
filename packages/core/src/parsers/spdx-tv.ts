import type {
  CanonicalComponent,
  CanonicalContact,
  CanonicalDependency,
  CanonicalSbom,
  CanonicalTool,
} from '../types.js';

function parseTvActor(raw: string): CanonicalContact | undefined {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toUpperCase() === 'NOASSERTION' || trimmed.toUpperCase() === 'NONE') {
    return undefined;
  }
  const stripped = trimmed.replace(/^(Organization|Person):\s*/i, '').trim();
  const email = stripped.match(/\(([^)\s]+@[^)\s]+)\)|<([^>\s]+@[^>\s]+)>/)?.slice(1).find(Boolean);
  const url = stripped.match(/https?:\/\/[^\s)]+/)?.[0];
  const name = stripped
    .replace(/\([^)]*\)/g, '')
    .replace(/<[^>]*>/g, '')
    .trim();
  return {
    ...(name ? { name } : {}),
    ...(email ? { email } : {}),
    ...(url ? { url } : {}),
  };
}

function normAlg(alg: string): string {
  const u = alg.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (u === 'SHA512') return 'SHA-512';
  if (u === 'SHA384') return 'SHA-384';
  if (u === 'SHA256') return 'SHA-256';
  if (u === 'SHA1') return 'SHA-1';
  if (u === 'MD5') return 'MD5';
  return alg.trim().toUpperCase();
}

/**
 * Parses SPDX 2.2 / 2.3 Tag-Value (.spdx) documents commonly emitted by
 * Yocto Project (Kirkstone/Scarthgap), Buildroot, and legacy compliance pipelines.
 */
export function parseSpdxTagValue(content: string): CanonicalSbom {
  let specVersion = 'SPDX-2.3';
  let serialNumber: string | undefined;
  let timestamp: string | undefined;
  let creator: CanonicalContact | undefined;
  const tools: CanonicalTool[] = [];

  const packages: CanonicalComponent[] = [];
  let currentPkg: CanonicalComponent | null = null;
  const describesIds = new Set<string>();
  const depMap = new Map<string, Set<string>>();

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim();
    const val = line.slice(colonIdx + 1).trim();

    if (key === 'SPDXVersion') {
      specVersion = val;
    } else if (key === 'DocumentNamespace') {
      serialNumber = val;
    } else if (key === 'Created') {
      timestamp = val;
    } else if (key === 'Creator') {
      if (/^Tool:/i.test(val)) {
        const tBody = val.replace(/^Tool:\s*/i, '').trim();
        const dash = tBody.lastIndexOf('-');
        if (dash > 0 && /\d/.test(tBody.slice(dash + 1))) {
          tools.push({ name: tBody.slice(0, dash), version: tBody.slice(dash + 1) });
        } else {
          tools.push({ name: tBody });
        }
      } else if (!creator) {
        creator = parseTvActor(val);
      }
    } else if (key === 'PackageName') {
      if (currentPkg) packages.push(currentPkg);
      currentPkg = {
        bomRef: `SPDXRef-Package-${packages.length + 1}`,
        type: 'library',
        name: val,
        version: '',
        licenses: [],
        hashes: [],
        externalReferences: [],
        properties: [],
      };
    } else if (currentPkg && key === 'SPDXID') {
      currentPkg.bomRef = val;
    } else if (currentPkg && key === 'PackageVersion') {
      currentPkg.version = val;
    } else if (currentPkg && key === 'PackageFileName') {
      currentPkg.properties.push({ name: 'bsi:component:filename', value: val });
    } else if (currentPkg && (key === 'PackageSupplier' || key === 'PackageOriginator')) {
      if (!currentPkg.supplier) {
        const actor = parseTvActor(val);
        if (actor) currentPkg.supplier = actor;
      }
    } else if (currentPkg && key === 'PackageDownloadLocation') {
      if (val.toUpperCase() !== 'NOASSERTION' && val.toUpperCase() !== 'NONE') {
        currentPkg.externalReferences.push({ type: 'distribution', url: val });
      }
    } else if (currentPkg && key === 'PackageHomePage') {
      if (val.toUpperCase() !== 'NOASSERTION' && val.toUpperCase() !== 'NONE') {
        currentPkg.externalReferences.push({ type: 'website', url: val });
      }
    } else if (currentPkg && (key === 'PackageLicenseConcluded' || key === 'PackageLicenseDeclared')) {
      if (val && val.toUpperCase() !== 'NOASSERTION' && val.toUpperCase() !== 'NONE') {
        if (!currentPkg.licenses.includes(val)) currentPkg.licenses.push(val);
      }
    } else if (currentPkg && key === 'PrimaryPackagePurpose') {
      currentPkg.type = val.toLowerCase();
    } else if (currentPkg && key === 'PackageChecksum') {
      const m = val.match(/^([A-Za-z0-9-]+):\s*([A-Fa-f0-9]+)$/);
      if (m?.[1] && m[2]) {
        currentPkg.hashes.push({ alg: normAlg(m[1]), content: m[2].toLowerCase() });
      }
    } else if (currentPkg && key === 'ExternalRef') {
      const parts = val.split(/\s+/);
      if (parts.length >= 3) {
        const refType = parts[1]!.toLowerCase();
        const locator = parts[2]!;
        if (refType === 'purl') currentPkg.purl = locator;
        else if (refType.startsWith('cpe')) currentPkg.cpe = locator;
      }
    } else if (key === 'Relationship') {
      const parts = val.split(/\s+/);
      if (parts.length >= 3) {
        const left = parts[0]!;
        const relType = parts[1]!.toUpperCase();
        const right = parts[2]!;
        if (left === 'SPDXRef-DOCUMENT' && relType === 'DESCRIBES') {
          describesIds.add(right);
        } else if (relType === 'DEPENDS_ON' || relType === 'CONTAINS') {
          const s = depMap.get(left) ?? new Set<string>();
          s.add(right);
          depMap.set(left, s);
        } else if (relType === 'DEPENDENCY_OF') {
          const s = depMap.get(right) ?? new Set<string>();
          s.add(left);
          depMap.set(right, s);
        }
      }
    }
  }

  if (currentPkg) packages.push(currentPkg);

  let rootComponent: CanonicalComponent | undefined;
  const components: CanonicalComponent[] = [];
  for (const pkg of packages) {
    if (!rootComponent && describesIds.has(pkg.bomRef)) {
      rootComponent = pkg;
    } else {
      components.push(pkg);
    }
  }

  const dependencies: CanonicalDependency[] = [...depMap.entries()].map(([ref, set]) => ({
    ref,
    dependsOn: [...set],
  }));

  return {
    sourceFormat: 'spdx-2.3',
    specVersion,
    ...(serialNumber ? { serialNumber } : {}),
    ...(timestamp ? { timestamp } : {}),
    ...(creator ? { creator } : {}),
    tools,
    ...(rootComponent ? { rootComponent } : {}),
    components,
    dependencies,
  };
}
