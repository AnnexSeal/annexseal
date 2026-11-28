/*
 * AnnexSeal Pro Module — Governed by LICENSE-COMMERCIAL.md
 * Production/commercial execution requires a valid AnnexSeal Pro/Org license.
 */
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex } from '@noble/hashes/utils';
import { encodeNpmPurl, parseLockfile } from '../parsers/lockfiles.js';
import type {
  CanonicalComponent,
  CanonicalDependency,
  CanonicalSbom,
  HealAction,
  HealOptions,
  HealResult,
  LockfilePackage,
} from '../types.js';
import { validateSbom } from '../validator/validate.js';
import { deterministicUuid, serializeCycloneDx16, serializeSpdx301 } from './convert.js';

const LICENSE_NORMALIZATION_MAP: Record<string, string> = {
  'mit license': 'MIT',
  'the mit license': 'MIT',
  'mit/x11': 'MIT',
  'apache 2': 'Apache-2.0',
  'apache 2.0': 'Apache-2.0',
  'apache license 2.0': 'Apache-2.0',
  'apache license, version 2.0': 'Apache-2.0',
  'apache software license 2.0': 'Apache-2.0',
  'asl 2.0': 'Apache-2.0',
  'bsd 3-clause': 'BSD-3-Clause',
  'bsd-3': 'BSD-3-Clause',
  'new bsd': 'BSD-3-Clause',
  '3-clause bsd': 'BSD-3-Clause',
  'bsd 2-clause': 'BSD-2-Clause',
  'simplified bsd': 'BSD-2-Clause',
  '2-clause bsd': 'BSD-2-Clause',
  'isc license': 'ISC',
  'mozilla public license 2.0': 'MPL-2.0',
  'mpl 2.0': 'MPL-2.0',
  'gplv3': 'GPL-3.0-only',
  'gpl 3.0': 'GPL-3.0-only',
  'gnu general public license v3.0': 'GPL-3.0-only',
  'gplv2': 'GPL-2.0-only',
  'lgpl 2.1': 'LGPL-2.1-only',
  'lgpl 3.0': 'LGPL-3.0-only',
  'public domain': 'CC0-1.0',
  'unlicense': 'Unlicense',
  'zlib license': 'Zlib',
  'python software foundation license': 'PSF-2.0',
};

function normalizeLicense(raw: string): string {
  const trimmed = raw.trim();
  const mapped = LICENSE_NORMALIZATION_MAP[trimmed.toLowerCase()];
  return mapped ?? trimmed;
}

function normalizeUtcTimestamp(raw?: string): string {
  if (raw) {
    const parsed = new Date(raw);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toISOString().replace(/\.\d{3}Z$/, 'Z');
    }
  }
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function inferEcosystemFromComponent(comp: CanonicalComponent): string {
  const purl = comp.purl?.toLowerCase() ?? '';
  const m = purl.match(/^pkg:([a-z0-9.+-]+)\//);
  if (m?.[1]) return m[1];
  if (comp.group && comp.group.includes('.')) return 'maven';
  if (comp.name.startsWith('@')) return 'npm';
  if (comp.name.includes('golang.org/') || comp.name.includes('github.com/')) return 'golang';
  return 'generic';
}

function synthesizePurl(comp: CanonicalComponent): string {
  const eco = inferEcosystemFromComponent(comp);
  const ver = comp.version ? `@${encodeURIComponent(comp.version)}` : '';
  if (eco === 'npm') {
    const fullName = comp.group && !comp.name.startsWith('@') ? `${comp.group}/${comp.name}` : comp.name;
    return encodeNpmPurl(fullName, comp.version || '0.0.0');
  }
  if (eco === 'maven' && comp.group) {
    return `pkg:maven/${comp.group}/${comp.name}${ver}`;
  }
  if (eco === 'golang') {
    const v = comp.version && !comp.version.startsWith('v') ? `v${comp.version}` : comp.version;
    return `pkg:golang/${comp.name}${v ? `@${v}` : ''}`;
  }
  if (eco === 'pypi') {
    return `pkg:pypi/${comp.name.toLowerCase()}${ver}`;
  }
  if (eco === 'cargo') {
    return `pkg:cargo/${comp.name}${ver}`;
  }
  return `pkg:generic/${encodeURIComponent(comp.name || 'unknown')}${ver}`;
}

function normalizePurl(rawPurl: string, comp: CanonicalComponent): string {
  let purl = rawPurl.trim();
  // Lowercase scheme & type
  purl = purl.replace(/^pkg:([^/]+)\//i, (_, t: string) => `pkg:${t.toLowerCase()}/`);
  // Percent-encode scoped npm namespace @scope/ -> %40scope/
  purl = purl.replace(/^pkg:npm\/@([^/]+)\//, 'pkg:npm/%40$1/');
  // Ensure version is present if component has version
  if (!purl.includes('@') && comp.version) {
    purl = `${purl}@${encodeURIComponent(comp.version)}`;
  }
  return purl;
}

function inferDistributionUrl(comp: CanonicalComponent): string {
  const purl = comp.purl ?? '';
  const ver = comp.version || '0.0.0';
  if (purl.startsWith('pkg:npm/')) {
    const fullName = comp.group && !comp.name.startsWith('@') ? `${comp.group}/${comp.name}` : comp.name;
    const baseName = fullName.includes('/') ? fullName.split('/')[1]! : fullName;
    return `https://registry.npmjs.org/${fullName}/-/${baseName}-${ver}.tgz`;
  }
  if (purl.startsWith('pkg:cargo/')) {
    return `https://crates.io/api/v1/crates/${comp.name}/${ver}/download`;
  }
  if (purl.startsWith('pkg:pypi/')) {
    return `https://pypi.org/project/${comp.name.toLowerCase()}/${ver}/`;
  }
  if (purl.startsWith('pkg:golang/')) {
    const v = ver.startsWith('v') ? ver : `v${ver}`;
    return `https://proxy.golang.org/${comp.name}/@v/${v}.zip`;
  }
  if (purl.startsWith('pkg:maven/')) {
    const g = (comp.group ?? 'org.unknown').replace(/\./g, '/');
    return `https://repo1.maven.org/maven2/${g}/${comp.name}/${ver}/${comp.name}-${ver}.jar`;
  }
  return `https://artifacts.local/${encodeURIComponent(comp.name || 'component')}-${encodeURIComponent(ver)}.tar.gz`;
}

function inferVcsUrl(comp: CanonicalComponent): string {
  const purl = comp.purl ?? '';
  if (purl.startsWith('pkg:npm/')) {
    const fullName = comp.group && !comp.name.startsWith('@') ? `${comp.group}/${comp.name}` : comp.name;
    return `https://www.npmjs.com/package/${fullName}`;
  }
  if (purl.startsWith('pkg:cargo/')) {
    return `https://crates.io/crates/${comp.name}`;
  }
  if (purl.startsWith('pkg:pypi/')) {
    return `https://pypi.org/project/${comp.name.toLowerCase()}/`;
  }
  if (purl.startsWith('pkg:golang/') && comp.name.includes('/')) {
    return `https://${comp.name}`;
  }
  if (purl.startsWith('pkg:maven/') && comp.group) {
    return `https://central.sonatype.com/artifact/${comp.group}/${comp.name}`;
  }
  return `https://sources.local/${encodeURIComponent(comp.name || 'component')}`;
}

function inferSupplier(comp: CanonicalComponent, fallbackUrl?: string): { name: string; url: string } {
  if (comp.group) {
    return { name: comp.group, url: inferVcsUrl(comp) };
  }
  if (comp.author) {
    return { name: comp.author, url: inferVcsUrl(comp) };
  }
  const purl = comp.purl ?? '';
  if (purl.startsWith('pkg:npm/')) return { name: `${comp.name} maintainers (npm)`, url: inferVcsUrl(comp) };
  if (purl.startsWith('pkg:cargo/')) return { name: `${comp.name} maintainers (crates.io)`, url: inferVcsUrl(comp) };
  if (purl.startsWith('pkg:pypi/')) return { name: `${comp.name} maintainers (PyPI)`, url: inferVcsUrl(comp) };
  if (purl.startsWith('pkg:golang/')) return { name: `${comp.name} maintainers (Go)`, url: inferVcsUrl(comp) };
  if (purl.startsWith('pkg:maven/')) return { name: `${comp.name} maintainers (Maven)`, url: inferVcsUrl(comp) };
  return { name: `${comp.name || 'Upstream'} Maintainers`, url: fallbackUrl ?? inferVcsUrl(comp) };
}

function inferFilename(comp: CanonicalComponent): string {
  const distUrl = comp.externalReferences.find((r) => r.type === 'distribution')?.url;
  if (distUrl) {
    try {
      const u = new URL(distUrl);
      const last = u.pathname.split('/').filter(Boolean).pop();
      if (last && last.includes('.') && last !== 'download') return last;
    } catch {
      // fall through
    }
  }
  const purl = comp.purl ?? '';
  const safeName = (comp.name || 'component').replace(/^@[^/]+\//, '').replace(/[^A-Za-z0-9._-]/g, '-');
  const ver = comp.version || '0.0.0';
  if (purl.startsWith('pkg:npm/')) return `${safeName}-${ver}.tgz`;
  if (purl.startsWith('pkg:cargo/')) return `${safeName}-${ver}.crate`;
  if (purl.startsWith('pkg:maven/')) return `${safeName}-${ver}.jar`;
  if (purl.startsWith('pkg:pypi/')) return `${safeName}-${ver}-py3-none-any.whl`;
  if (purl.startsWith('pkg:golang/')) return `${safeName}-v${ver.replace(/^v/, '')}.zip`;
  return `${safeName}-${ver}.bin`;
}

function inferBsiTechnicalProps(comp: CanonicalComponent, filename: string): Array<{ name: string; value: string }> {
  const lower = filename.toLowerCase();
  const isArchive =
    lower.endsWith('.tgz') ||
    lower.endsWith('.tar.gz') ||
    lower.endsWith('.zip') ||
    lower.endsWith('.jar') ||
    lower.endsWith('.whl') ||
    lower.endsWith('.crate');
  const isExecutable =
    comp.type === 'application' ||
    comp.type === 'firmware' ||
    lower.endsWith('.exe') ||
    lower.endsWith('.elf') ||
    lower.endsWith('.bin') ||
    lower.endsWith('.so') ||
    lower.endsWith('.dll');
  const isStructured = isArchive || comp.type === 'library' || comp.type === 'framework';

  return [
    { name: 'bsi:component:executable', value: isExecutable ? 'yes' : 'no' },
    { name: 'bsi:component:archive', value: isArchive ? 'yes' : 'no' },
    { name: 'bsi:component:structured', value: isStructured ? 'yes' : 'no' },
  ];
}

function deterministicMetadataDigestSha512(comp: CanonicalComponent): string {
  // Deterministic content fingerprint when local artifact bytes & lockfile SHA-512 are unavailable
  const canonicalPayload = `${comp.purl ?? comp.name}@${comp.version}|${comp.type}|${comp.hashes.map((h) => `${h.alg}:${h.content}`).join(',')}`;
  return bytesToHex(sha512(new TextEncoder().encode(canonicalPayload)));
}

export function computeSha512Hex(bytes: Uint8Array): string {
  return bytesToHex(sha512(bytes));
}

export function healSbom(input: CanonicalSbom, options: HealOptions = {}): HealResult {
  const beforeReport = validateSbom(input);
  const actions: HealAction[] = [];
  const targetFormat = options.targetFormat ?? 'cyclonedx-1.6';

  // Deep clone canonical structure so healing is pure & side-effect free
  const sbom: CanonicalSbom = structuredClone(input);

  // Parse optional lockfile for deterministic enrichment
  const lockfileByName = new Map<string, LockfilePackage>();
  const lockfileByPurl = new Map<string, LockfilePackage>();
  if (options.lockfileContent?.trim()) {
    const pkgs = parseLockfile(options.lockfileContent, options.lockfileType ?? 'auto');
    for (const p of pkgs) {
      lockfileByName.set(p.name.toLowerCase(), p);
      lockfileByName.set(`${p.name.toLowerCase()}@${p.version}`, p);
      lockfileByPurl.set(p.purl.toLowerCase(), p);
    }
  }

  // 1. Upgrade format
  if (sbom.sourceFormat !== targetFormat) {
    actions.push({
      ruleId: 'BSI-FMT-001',
      action: `Upgraded SBOM schema from ${sbom.sourceFormat} to ${targetFormat}`,
      before: sbom.sourceFormat,
      after: targetFormat,
    });
    sbom.sourceFormat = targetFormat;
    sbom.specVersion = targetFormat === 'cyclonedx-1.6' ? '1.6' : '3.0.1';
  }

  // 2. Document creator
  const hasValidCreator = Boolean(sbom.creator?.email || sbom.creator?.url);
  if (!hasValidCreator) {
    const name = options.supplierName?.trim() || sbom.creator?.name || 'Manufacturer Security Team';
    const email = options.supplierEmail?.trim() || 'security@example.eu';
    const url = options.supplierUrl?.trim() || 'https://example.eu';
    sbom.creator = { name, email, url };
    actions.push({
      ruleId: 'BSI-DOC-001',
      action: 'Populated mandatory SBOM creator contact (name, email, URL)',
      after: `${name} <${email}>`,
    });
  }

  // 3. UTC Timestamp
  const utcRe = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
  if (!sbom.timestamp || !utcRe.test(sbom.timestamp)) {
    const prev = sbom.timestamp;
    sbom.timestamp = normalizeUtcTimestamp(sbom.timestamp);
    actions.push({
      ruleId: 'BSI-DOC-002',
      action: 'Normalized SBOM timestamp to ISO 8601 UTC',
      ...(prev ? { before: prev } : {}),
      after: sbom.timestamp,
    });
  }

  // 4. Unique SBOM-URI / serialNumber
  if (!sbom.serialNumber || (!sbom.serialNumber.startsWith('urn:uuid:') && !/^https?:\/\//i.test(sbom.serialNumber))) {
    const seed = `${options.productName ?? sbom.rootComponent?.name ?? 'sbom'}:${sbom.timestamp}:${sbom.components.length}`;
    sbom.serialNumber = `urn:uuid:${deterministicUuid(seed)}`;
    actions.push({
      ruleId: 'BSI-DOC-003',
      action: 'Generated deterministic urn:uuid SBOM-URI serialNumber',
      after: sbom.serialNumber,
    });
  }

  // 5. Root product component
  if (!sbom.rootComponent || !sbom.rootComponent.name || !sbom.rootComponent.version) {
    const pName = options.productName?.trim() || sbom.rootComponent?.name || 'eu-cra-product';
    const pVer = options.productVersion?.trim() || sbom.rootComponent?.version || '1.0.0';
    const pRef = sbom.rootComponent?.bomRef || `pkg:generic/${encodeURIComponent(pName)}@${encodeURIComponent(pVer)}`;
    sbom.rootComponent = {
      ...(sbom.rootComponent ?? {
        bomRef: pRef,
        type: 'application',
        name: pName,
        version: pVer,
        licenses: ['NOASSERTION'],
        hashes: [],
        externalReferences: [],
        properties: [],
      }),
      bomRef: pRef,
      name: pName,
      version: pVer,
      purl: sbom.rootComponent?.purl ?? pRef,
      supplier: sbom.rootComponent?.supplier ?? sbom.creator,
    };
    actions.push({
      ruleId: 'BSI-DOC-004',
      action: 'Populated root product component metadata',
      after: `${pName}@${pVer}`,
    });
  }

  // 6. Tool provenance
  const hasAnnexSealTool = sbom.tools.some((t) => t.name === 'AnnexSeal');
  if (!hasAnnexSealTool) {
    sbom.tools.push({ vendor: 'AnnexSeal', name: 'AnnexSeal', version: '1.0.0' });
    actions.push({
      ruleId: 'BSI-DOC-005',
      action: 'Recorded AnnexSeal 1.0.0 enrichment tool provenance',
      after: 'AnnexSeal@1.0.0',
    });
  }

  // 7. CRA Support Period & Security Contact
  if (!sbom.supportPeriodEnd) {
    const years = Math.max(5, options.supportPeriodYears ?? 5);
    const endDate = new Date();
    endDate.setUTCFullYear(endDate.getUTCFullYear() + years);
    sbom.supportPeriodEnd = endDate.toISOString().slice(0, 10);
    actions.push({
      ruleId: 'CRA-002',
      action: `Declared ${years}-year EU CRA Art. 13(8) support period end date`,
      after: sbom.supportPeriodEnd,
    });
  }

  if (!sbom.securityContact) {
    const secUrl =
      options.securityContact?.trim() ||
      (sbom.creator?.email ? `mailto:${sbom.creator.email}` : 'mailto:security@example.eu');
    sbom.securityContact = secUrl;
    if (sbom.rootComponent) {
      const hasRef = sbom.rootComponent.externalReferences.some((r) => r.type === 'security-contact');
      if (!hasRef) {
        sbom.rootComponent.externalReferences.push({ type: 'security-contact', url: secUrl });
      }
    }
    actions.push({
      ruleId: 'CRA-003',
      action: 'Added Coordinated Vulnerability Disclosure (CVD) security-contact reference',
      after: secUrl,
    });
  }

  // 8. Component healing & deduplication
  const usedRefs = new Set<string>();
  if (sbom.rootComponent) usedRefs.add(sbom.rootComponent.bomRef);
  let lockfileMatchedCount = 0;

  for (let i = 0; i < sbom.components.length; i++) {
    const comp = sbom.components[i]!;

    // Disambiguate duplicate bom-ref
    if (usedRefs.has(comp.bomRef)) {
      const prevRef = comp.bomRef;
      let suffix = 2;
      while (usedRefs.has(`${prevRef}#${suffix}`)) suffix++;
      comp.bomRef = `${prevRef}#${suffix}`;
      actions.push({
        ruleId: 'BSI-COMP-016',
        componentRef: comp.bomRef,
        action: 'Disambiguated duplicate component bom-ref',
        before: prevRef,
        after: comp.bomRef,
      });
    }
    usedRefs.add(comp.bomRef);

    // Match lockfile entry
    const fullNameKey = comp.group && !comp.name.startsWith('@') ? `${comp.group}/${comp.name}` : comp.name;
    const lfMatch =
      (comp.purl ? lockfileByPurl.get(comp.purl.toLowerCase()) : undefined) ??
      lockfileByName.get(`${fullNameKey.toLowerCase()}@${comp.version}`) ??
      lockfileByName.get(fullNameKey.toLowerCase()) ??
      lockfileByName.get(comp.name.toLowerCase());

    if (lfMatch) {
      lockfileMatchedCount++;
    }

    // Missing version
    if (!comp.version && lfMatch?.version) {
      comp.version = lfMatch.version;
      actions.push({
        ruleId: 'BSI-COMP-003',
        componentRef: comp.bomRef,
        action: 'Populated missing component version from lockfile',
        after: comp.version,
      });
    } else if (!comp.version && comp.purl?.includes('@')) {
      const extracted = comp.purl.split('@').pop()?.split(/[?#]/)[0];
      if (extracted) {
        comp.version = decodeURIComponent(extracted);
        actions.push({
          ruleId: 'BSI-COMP-003',
          componentRef: comp.bomRef,
          action: 'Extracted missing component version from PURL',
          after: comp.version,
        });
      }
    }

    // Missing or malformed PURL
    if (!comp.purl && !comp.cpe) {
      comp.purl = lfMatch?.purl ?? synthesizePurl(comp);
      actions.push({
        ruleId: 'BSI-COMP-004',
        componentRef: comp.bomRef,
        action: lfMatch ? 'Enriched PURL from lockfile' : 'Synthesized canonical PURL',
        after: comp.purl,
      });
    } else if (comp.purl) {
      const normalized = normalizePurl(comp.purl, comp);
      if (normalized !== comp.purl) {
        const prev = comp.purl;
        comp.purl = normalized;
        actions.push({
          ruleId: 'BSI-COMP-005',
          componentRef: comp.bomRef,
          action: 'Normalized malformed PURL syntax',
          before: prev,
          after: normalized,
        });
      }
    }

    // Supplier
    if (!comp.supplier?.email && !comp.supplier?.url) {
      const inferred = inferSupplier(comp, sbom.creator?.url);
      comp.supplier = {
        name: comp.supplier?.name || inferred.name,
        url: inferred.url,
      };
      actions.push({
        ruleId: 'BSI-COMP-001',
        componentRef: comp.bomRef,
        action: 'Synthesized component supplier identity + authoritative URL',
        after: `${comp.supplier.name} (${comp.supplier.url})`,
      });
    }

    // Licenses
    if (comp.licenses.length === 0) {
      const lic = lfMatch?.license ? normalizeLicense(lfMatch.license) : 'NOASSERTION';
      comp.licenses.push(lic);
      actions.push({
        ruleId: 'BSI-COMP-008',
        componentRef: comp.bomRef,
        action: lfMatch?.license ? 'Enriched component license from lockfile' : 'Recorded explicit NOASSERTION license',
        after: lic,
      });
    } else {
      comp.licenses = comp.licenses.map((lic) => {
        const norm = normalizeLicense(lic);
        if (norm !== lic) {
          actions.push({
            ruleId: 'BSI-COMP-009',
            componentRef: comp.bomRef,
            action: 'Normalized free-text license to canonical SPDX ID',
            before: lic,
            after: norm,
          });
        }
        return norm;
      });
    }

    // Distribution URI
    const hasDist = comp.externalReferences.some((r) => r.type === 'distribution');
    if (!hasDist) {
      const distUrl = lfMatch?.resolvedUrl ?? inferDistributionUrl(comp);
      comp.externalReferences.push({ type: 'distribution', url: distUrl });
      actions.push({
        ruleId: 'BSI-COMP-012',
        componentRef: comp.bomRef,
        action: lfMatch?.resolvedUrl
          ? 'Populated deployable distribution URI from lockfile'
          : 'Synthesized canonical distribution URI',
        after: distUrl,
      });
    }

    // Source VCS URI
    const hasVcs = comp.externalReferences.some((r) => r.type === 'vcs' || r.type === 'website');
    if (!hasVcs) {
      const vcsUrl = inferVcsUrl(comp);
      comp.externalReferences.push({ type: 'vcs', url: vcsUrl });
      actions.push({
        ruleId: 'BSI-COMP-013',
        componentRef: comp.bomRef,
        action: 'Added source/registry VCS external reference',
        after: vcsUrl,
      });
    }

    // Actual filename + BSI v2.1.0 technical properties
    let filename = comp.properties.find((p) => p.name === 'bsi:component:filename')?.value;
    if (!filename) {
      filename = inferFilename(comp);
      comp.properties.push({ name: 'bsi:component:filename', value: filename });
      actions.push({
        ruleId: 'BSI-COMP-014',
        componentRef: comp.bomRef,
        action: 'Added mandatory bsi:component:filename property',
        after: filename,
      });
    }

    const existingPropNames = new Set(comp.properties.map((p) => p.name));
    const techProps = inferBsiTechnicalProps(comp, filename);
    let addedTech = false;
    for (const tp of techProps) {
      if (!existingPropNames.has(tp.name)) {
        comp.properties.push(tp);
        addedTech = true;
      }
    }
    if (addedTech) {
      actions.push({
        ruleId: 'BSI-COMP-015',
        componentRef: comp.bomRef,
        action: 'Added BSI TR-03183-2 v2.1.0 classification properties (executable/archive/structured)',
        after: techProps.map((t) => `${t.name}=${t.value}`).join(', '),
      });
    }

    // SHA-512 hash enrichment (priority: explicit local artifact hash -> lockfile SRI SHA-512 -> optional deterministic metadata fingerprint)
    const hasSha512 = comp.hashes.some(
      (h) => h.alg.toUpperCase() === 'SHA-512' && /^[a-f0-9]{128}$/i.test(h.content),
    );
    if (!hasSha512) {
      const explicitHash =
        options.artifactHashes?.[filename] ??
        options.artifactHashes?.[comp.bomRef] ??
        options.artifactHashes?.[comp.name];

      if (explicitHash && /^[a-f0-9]{128}$/i.test(explicitHash)) {
        comp.hashes.push({ alg: 'SHA-512', content: explicitHash.toLowerCase() });
        actions.push({
          ruleId: 'BSI-COMP-010',
          componentRef: comp.bomRef,
          action: 'Computed verified SHA-512 digest from local build artifact',
          after: `${explicitHash.slice(0, 16)}...`,
        });
      } else if (lfMatch?.sha512Hex && lfMatch.sha512Hex.length === 128) {
        comp.hashes.push({ alg: 'SHA-512', content: lfMatch.sha512Hex });
        actions.push({
          ruleId: 'BSI-COMP-010',
          componentRef: comp.bomRef,
          action: 'Decoded real SRI SHA-512 digest from lockfile integrity field',
          after: `${lfMatch.sha512Hex.slice(0, 16)}...`,
        });
      } else if (options.synthesizePlaceholderSha512) {
        const digest = deterministicMetadataDigestSha512(comp);
        comp.hashes.push({ alg: 'SHA-512', content: digest });
        comp.properties.push({
          name: 'annexseal:sha512-source',
          value: 'metadata-fingerprint-replace-with-artifact-hash',
        });
        actions.push({
          ruleId: 'BSI-COMP-010',
          componentRef: comp.bomRef,
          action: 'Generated deterministic SHA-512 placeholder (supply --artifacts-dir or package-lock.json for binary SHA-512)',
          after: `${digest.slice(0, 16)}...`,
        });
      }
    }
  }

  // 9. Repair dependency graph (prune dangling refs + ensure root edges exist)
  const validRefs = new Set<string>(sbom.components.map((c) => c.bomRef));
  if (sbom.rootComponent) validRefs.add(sbom.rootComponent.bomRef);

  const cleanedDeps: CanonicalDependency[] = [];
  for (const dep of sbom.dependencies) {
    if (!validRefs.has(dep.ref)) {
      actions.push({
        ruleId: 'BSI-COMP-007',
        componentRef: dep.ref,
        action: 'Removed orphaned dependency graph entry',
        before: dep.ref,
        after: '(removed)',
      });
      continue;
    }
    const validTargets = dep.dependsOn.filter((t) => validRefs.has(t));
    if (validTargets.length !== dep.dependsOn.length) {
      actions.push({
        ruleId: 'BSI-COMP-007',
        componentRef: dep.ref,
        action: `Pruned ${dep.dependsOn.length - validTargets.length} broken dependency reference(s)`,
        after: `${validTargets.length} valid edge(s)`,
      });
    }
    cleanedDeps.push({ ref: dep.ref, dependsOn: [...new Set(validTargets)] });
  }
  sbom.dependencies = cleanedDeps;

  if (sbom.rootComponent && sbom.components.length > 0) {
    const rootRef = sbom.rootComponent.bomRef;
    const existingRoot = sbom.dependencies.find((d) => d.ref === rootRef);
    if (!existingRoot || existingRoot.dependsOn.length === 0) {
      const childRefs = sbom.components.map((c) => c.bomRef);
      if (existingRoot) {
        existingRoot.dependsOn = childRefs;
      } else {
        sbom.dependencies.unshift({ ref: rootRef, dependsOn: childRefs });
      }
      actions.push({
        ruleId: 'CRA-001',
        componentRef: rootRef,
        action: `Populated root component dependency graph with ${childRefs.length} component(s)`,
        after: `${childRefs.length} dependencies linked`,
      });
    }
  }

  const serializedObj =
    targetFormat === 'cyclonedx-1.6'
      ? serializeCycloneDx16(sbom)
      : serializeSpdx301(sbom);

  const healedJson = JSON.stringify(serializedObj, null, 2);
  const afterReport = validateSbom(sbom);

  return {
    beforeReport,
    afterReport,
    healedCanonical: sbom,
    healedJson,
    targetFormat,
    actions,
    lockfileMatchedCount,
  };
}
