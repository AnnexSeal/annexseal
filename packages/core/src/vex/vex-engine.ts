import type {
  CanonicalComponent,
  CanonicalSbom,
  KevEntry,
  KevMatch,
  VexStatementInput,
} from '../types.js';
import {
  CISA_KEV_CATALOG,
  CISA_KEV_CATALOG_DATE,
  CISA_KEV_CATALOG_VERSION,
  CISA_KEV_TOTAL_COUNT,
} from './cisa-kev-catalog.js';
import { BUILTIN_KEV_INDEX, satisfiesRange } from './kev-index.js';

export { CISA_KEV_CATALOG_VERSION, CISA_KEV_CATALOG_DATE, CISA_KEV_TOTAL_COUNT };

function inferEcosystem(comp: CanonicalComponent): string {
  const purl = comp.purl?.toLowerCase() ?? '';
  if (purl.startsWith('pkg:npm/')) return 'npm';
  if (purl.startsWith('pkg:cargo/')) return 'cargo';
  if (purl.startsWith('pkg:golang/')) return 'golang';
  if (purl.startsWith('pkg:pypi/')) return 'pypi';
  if (purl.startsWith('pkg:maven/')) return 'maven';
  if (
    purl.startsWith('pkg:apk/') ||
    purl.startsWith('pkg:deb/') ||
    purl.startsWith('pkg:rpm/') ||
    purl.startsWith('pkg:generic/') ||
    purl.startsWith('pkg:conan/')
  ) {
    return 'c-cpp';
  }
  return 'generic';
}

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/^lib/, '');
}

// Lazily index the full 1,800+ entry official CISA KEV catalog by normalized product token
// for O(1) air-gapped lookup (strictly matching unambiguous product names >= 5 chars)
let cachedCisaProductMap: ReadonlyMap<string, Array<(typeof CISA_KEV_CATALOG)[number]>> | null = null;

function getCisaProductMap(): ReadonlyMap<string, Array<(typeof CISA_KEV_CATALOG)[number]>> {
  if (cachedCisaProductMap) return cachedCisaProductMap;
  const map = new Map<string, Array<(typeof CISA_KEV_CATALOG)[number]>>();
  const genericStopwords = new Set([
    'server',
    'client',
    'linux',
    'kernel',
    'windows',
    'android',
    'macos',
    'chrome',
    'safari',
    'firmware',
    'software',
    'system',
    'runtime',
    'library',
    'framework',
    'plugin',
    'core',
    'cloud',
    'engine',
    'tools',
    'utils',
    'common',
    'router',
    'switch',
  ]);
  for (const row of CISA_KEV_CATALOG) {
    const prodNorm = row[2].trim().toLowerCase();
    const compact = prodNorm.replace(/[^a-z0-9._-]+/g, '');
    for (const key of new Set([prodNorm, compact])) {
      if (key.length < 5 || genericStopwords.has(key)) continue;
      const list = map.get(key) ?? [];
      list.push(row);
      map.set(key, list);
    }
  }
  cachedCisaProductMap = map;
  return map;
}

export function scanOfflineKev(
  sbom: CanonicalSbom,
  extraEntries: readonly KevEntry[] = [],
  existingVex: readonly VexStatementInput[] = [],
): KevMatch[] {
  const db = extraEntries.length > 0 ? [...BUILTIN_KEV_INDEX, ...extraEntries] : BUILTIN_KEV_INDEX;
  const vexByKey = new Map<string, VexStatementInput>();
  for (const stmt of existingVex) {
    vexByKey.set(`${stmt.cveId.toUpperCase()}::${stmt.componentRef ?? ''}`, stmt);
    if (stmt.purl) vexByKey.set(`${stmt.cveId.toUpperCase()}::${stmt.purl}`, stmt);
    vexByKey.set(stmt.cveId.toUpperCase(), stmt);
  }

  const allComponents = sbom.rootComponent
    ? [sbom.rootComponent, ...sbom.components]
    : sbom.components;

  const matches: KevMatch[] = [];
  const seenMatchKeys = new Set<string>();

  for (const comp of allComponents) {
    if (!comp.name || !comp.version) continue;
    const compEco = inferEcosystem(comp);
    const compLower = comp.name.trim().toLowerCase();
    const compNoLib = normalizeName(comp.name);

    // 1. Exact semver-range matching against curated high-impact OSS/embedded KEV index
    for (const entry of db) {
      const entryLower = entry.packageName.toLowerCase();
      const entryNoLib = normalizeName(entry.packageName);

      const nameMatches =
        compLower === entryLower ||
        compLower.endsWith(`/${entryLower}`) ||
        compLower.endsWith(`:${entryLower}`) ||
        (entry.ecosystem === 'c-cpp' && compNoLib === entryNoLib);

      if (!nameMatches) continue;

      const ecoMatches =
        compEco === 'generic' ||
        entry.ecosystem === 'generic' ||
        compEco === entry.ecosystem ||
        (entry.ecosystem === 'c-cpp' && (compEco === 'c-cpp' || compEco === 'generic'));

      if (!ecoMatches) continue;
      if (!satisfiesRange(comp.version, entry.affectedRange)) continue;

      const dedupeKey = `${entry.cveId}::${comp.bomRef}`;
      if (seenMatchKeys.has(dedupeKey)) continue;
      seenMatchKeys.add(dedupeKey);

      const vex =
        vexByKey.get(`${entry.cveId.toUpperCase()}::${comp.bomRef}`) ??
        (comp.purl ? vexByKey.get(`${entry.cveId.toUpperCase()}::${comp.purl}`) : undefined) ??
        vexByKey.get(entry.cveId.toUpperCase());

      matches.push({
        entry,
        componentRef: comp.bomRef,
        componentName: comp.name,
        componentVersion: comp.version,
        ...(comp.purl ? { purl: comp.purl } : {}),
        ...(vex ? { vexStatus: vex.status } : {}),
        matchConfidence: 'exact-semver',
      });
    }

    // 2. Full 1,800+ entry official CISA KEV catalog exact product-name cross-check
    const cisaHits = getCisaProductMap().get(compLower);
    if (cisaHits) {
      // Cap advisory product-name matches per component to top 3 most recent CISA KEVs
      const sorted = [...cisaHits].sort((a, b) => b[3].localeCompare(a[3])).slice(0, 3);
      for (const row of sorted) {
        const [cveId, vendor, product, dateAdded, ransomware, title] = row;
        const dedupeKey = `${cveId}::${comp.bomRef}`;
        if (seenMatchKeys.has(dedupeKey)) continue;
        // Skip if this CVE is already handled with exact semver rules in BUILTIN_KEV_INDEX
        if (db.some((e) => e.cveId.toUpperCase() === cveId.toUpperCase())) continue;
        seenMatchKeys.add(dedupeKey);

        const vex =
          vexByKey.get(`${cveId.toUpperCase()}::${comp.bomRef}`) ??
          (comp.purl ? vexByKey.get(`${cveId.toUpperCase()}::${comp.purl}`) : undefined) ??
          vexByKey.get(cveId.toUpperCase());

        matches.push({
          entry: {
            cveId,
            ecosystem: 'generic',
            packageName: product,
            affectedRange: 'verify-version',
            severity: ransomware ? 'CRITICAL' : 'HIGH',
            cvss: ransomware ? 9.1 : 8.2,
            cisaKev: true,
            knownRansomware: Boolean(ransomware),
            dateAdded,
            summary: `[CISA KEV ${vendor} ${product}] ${title}`,
            recommendedAction: `Verify ${comp.name}@${comp.version} against vendor advisory for ${cveId} and record VEX status.`,
          },
          componentRef: comp.bomRef,
          componentName: comp.name,
          componentVersion: comp.version,
          ...(comp.purl ? { purl: comp.purl } : {}),
          ...(vex ? { vexStatus: vex.status } : {}),
          matchConfidence: 'cisa-catalog-product',
        });
      }
    }
  }

  return matches;
}

export interface OpenVexDocument {
  '@context': 'https://openvex.dev/ns/v0.2.0';
  '@id': string;
  author: string;
  timestamp: string;
  version: number;
  tooling: string;
  statements: Array<{
    vulnerability: { '@id': string; name: string; description?: string };
    timestamp: string;
    products: Array<{
      '@id': string;
      subcomponents?: Array<{ '@id': string }>;
    }>;
    status: string;
    justification?: string;
    impact_statement?: string;
    action_statement?: string;
  }>;
}

export function generateOpenVex(
  sbom: CanonicalSbom,
  statements: readonly VexStatementInput[],
  author = 'AnnexSeal Offline VEX Engine',
  timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
): OpenVexDocument {
  const productId =
    sbom.rootComponent?.purl ??
    `pkg:generic/${encodeURIComponent(sbom.rootComponent?.name ?? 'product')}@${encodeURIComponent(sbom.rootComponent?.version ?? '1.0.0')}`;

  const docId = `https://annexseal.pages.dev/openvex/${(sbom.serialNumber ?? 'doc').replace(/[^A-Za-z0-9._-]/g, '-')}`;

  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': docId,
    author,
    timestamp,
    version: 1,
    tooling: 'AnnexSeal/1.1.0',
    statements: statements.map((s) => ({
      vulnerability: {
        '@id': `https://nvd.nist.gov/vuln/detail/${s.cveId}`,
        name: s.cveId,
      },
      timestamp,
      products: [
        {
          '@id': productId,
          ...(s.purl ? { subcomponents: [{ '@id': s.purl }] } : {}),
        },
      ],
      status: s.status,
      ...(s.status === 'not_affected' && s.justification ? { justification: s.justification } : {}),
      ...(s.impactStatement ? { impact_statement: s.impactStatement } : {}),
      ...(s.actionStatement ? { action_statement: s.actionStatement } : {}),
    })),
  };
}

export function generateCsaf20Vex(
  sbom: CanonicalSbom,
  statements: readonly VexStatementInput[],
  publisherName = sbom.creator?.name ?? 'Manufacturer',
  publisherNamespace = sbom.creator?.url ?? 'https://example.eu',
  timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
): Record<string, unknown> {
  const productId = 'CSAFPID-ROOT';
  const productName = sbom.rootComponent
    ? `${sbom.rootComponent.name} ${sbom.rootComponent.version}`
    : 'Product';

  const vulnerabilities = statements.map((s) => {
    const productStatus: Record<string, string[]> = {};
    if (s.status === 'not_affected') productStatus.known_not_affected = [productId];
    else if (s.status === 'fixed') productStatus.fixed = [productId];
    else if (s.status === 'affected') productStatus.known_affected = [productId];
    else productStatus.under_investigation = [productId];

    return {
      cve: s.cveId,
      product_status: productStatus,
      ...(s.status === 'not_affected' && s.justification
        ? {
            flags: [
              {
                label: s.justification,
                product_ids: [productId],
              },
            ],
          }
        : {}),
      ...(s.impactStatement || s.actionStatement
        ? {
            threats: [
              {
                category: 'impact',
                details: s.impactStatement ?? s.actionStatement,
                product_ids: [productId],
              },
            ],
          }
        : {}),
    };
  });

  return {
    document: {
      category: 'csaf_vex',
      csaf_version: '2.0',
      title: `EU CRA VEX Advisory — ${productName}`,
      publisher: {
        category: 'vendor',
        name: publisherName,
        namespace: publisherNamespace,
      },
      tracking: {
        id: `ANNEXSEAL-VEX-${timestamp.slice(0, 10).replace(/-/g, '')}`,
        status: 'final',
        version: '1',
        initial_release_date: timestamp,
        current_release_date: timestamp,
        generator: {
          engine: {
            name: 'AnnexSeal',
            version: '1.1.0',
          },
        },
      },
    },
    product_tree: {
      full_product_names: [
        {
          product_id: productId,
          name: productName,
          ...(sbom.rootComponent?.purl
            ? {
                product_identification_helper: {
                  purl: sbom.rootComponent.purl,
                },
              }
            : {}),
        },
      ],
    },
    vulnerabilities,
  };
}
