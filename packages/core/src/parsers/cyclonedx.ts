import type {
  CanonicalComponent,
  CanonicalContact,
  CanonicalDependency,
  CanonicalSbom,
  CanonicalTool,
  ExternalRef,
  HashEntry,
  PropertyEntry,
  SbomFormat,
} from '../types.js';

interface RawCdxContact {
  name?: string;
  email?: string;
  phone?: string;
}

interface RawCdxOrg {
  name?: string;
  url?: string[];
  contact?: RawCdxContact[];
}

interface RawCdxLicenseChoice {
  license?: {
    id?: string;
    name?: string;
  };
  expression?: string;
}

interface RawCdxComponent {
  'bom-ref'?: string;
  type?: string;
  name?: string;
  version?: string;
  group?: string;
  purl?: string;
  cpe?: string;
  supplier?: RawCdxOrg;
  author?: string;
  publisher?: string;
  description?: string;
  scope?: 'required' | 'optional' | 'excluded';
  licenses?: RawCdxLicenseChoice[];
  hashes?: Array<{ alg?: string; content?: string }>;
  externalReferences?: Array<{ type?: string; url?: string; comment?: string }>;
  properties?: Array<{ name?: string; value?: string }>;
}

interface RawCdxDocument {
  bomFormat?: string;
  specVersion?: string;
  serialNumber?: string;
  version?: number;
  metadata?: {
    timestamp?: string;
    supplier?: RawCdxOrg;
    authors?: RawCdxContact[];
    manufacture?: RawCdxOrg;
    tools?:
      | Array<{ vendor?: string; name?: string; version?: string }>
      | {
          components?: Array<{
            name?: string;
            version?: string;
            group?: string;
            publisher?: string;
            supplier?: RawCdxOrg;
          }>;
          services?: Array<{ name?: string; version?: string }>;
        };
    component?: RawCdxComponent;
    properties?: Array<{ name?: string; value?: string }>;
  };
  components?: RawCdxComponent[];
  dependencies?: Array<{ ref?: string; dependsOn?: string[] }>;
}

function parseOrgContact(org?: RawCdxOrg, authors?: RawCdxContact[]): CanonicalContact | undefined {
  const email = org?.contact?.find((c) => c.email)?.email ?? authors?.find((a) => a.email)?.email;
  const url = org?.url?.find((u) => typeof u === 'string' && u.trim().length > 0);
  const name = org?.name ?? authors?.find((a) => a.name)?.name;
  if (!name && !email && !url) return undefined;
  return { name, email, url };
}

function parseLicenses(raw?: RawCdxLicenseChoice[]): string[] {
  if (!Array.isArray(raw)) return [];
  const result: string[] = [];
  for (const item of raw) {
    if (typeof item.expression === 'string' && item.expression.trim()) {
      result.push(item.expression.trim());
    } else if (item.license?.id?.trim()) {
      result.push(item.license.id.trim());
    } else if (item.license?.name?.trim()) {
      result.push(item.license.name.trim());
    }
  }
  return result;
}

function parseHashes(raw?: Array<{ alg?: string; content?: string }>): HashEntry[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((h) => typeof h.alg === 'string' && typeof h.content === 'string' && h.alg.trim() && h.content.trim())
    .map((h) => ({ alg: h.alg!.trim(), content: h.content!.trim() }));
}

function parseExternalRefs(
  raw?: Array<{ type?: string; url?: string; comment?: string }>,
): ExternalRef[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((e) => typeof e.type === 'string' && typeof e.url === 'string' && e.url.trim())
    .map((e) => ({
      type: e.type!.trim(),
      url: e.url!.trim(),
      ...(e.comment ? { comment: e.comment } : {}),
    }));
}

function parseProperties(raw?: Array<{ name?: string; value?: string }>): PropertyEntry[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((p) => typeof p.name === 'string' && p.name.trim())
    .map((p) => ({ name: p.name!.trim(), value: String(p.value ?? '').trim() }));
}

function parseComponent(raw: RawCdxComponent, index: number): CanonicalComponent {
  const name = (raw.name ?? '').trim();
  const version = (raw.version ?? '').trim();
  const bomRef =
    (raw['bom-ref'] ?? '').trim() ||
    (raw.purl ?? '').trim() ||
    (name ? `${name}${version ? `@${version}` : ''}` : `component-${index + 1}`);

  const supplier = parseOrgContact(raw.supplier);
  const author = (raw.author ?? raw.publisher ?? '').trim() || undefined;

  return {
    bomRef,
    type: (raw.type ?? 'library').trim(),
    name,
    version,
    ...(raw.group ? { group: raw.group.trim() } : {}),
    ...(raw.purl ? { purl: raw.purl.trim() } : {}),
    ...(raw.cpe ? { cpe: raw.cpe.trim() } : {}),
    ...(supplier ? { supplier } : {}),
    ...(author ? { author } : {}),
    licenses: parseLicenses(raw.licenses),
    hashes: parseHashes(raw.hashes),
    externalReferences: parseExternalRefs(raw.externalReferences),
    properties: parseProperties(raw.properties),
    ...(raw.description ? { description: raw.description } : {}),
    ...(raw.scope ? { scope: raw.scope } : {}),
  };
}

function parseTools(rawTools: NonNullable<RawCdxDocument['metadata']>['tools']): CanonicalTool[] {
  if (!rawTools) return [];
  if (Array.isArray(rawTools)) {
    return rawTools
      .filter((t) => t && typeof t.name === 'string' && t.name.trim())
      .map((t) => ({
        ...(t.vendor ? { vendor: t.vendor.trim() } : {}),
        name: t.name!.trim(),
        ...(t.version ? { version: t.version.trim() } : {}),
      }));
  }
  const tools: CanonicalTool[] = [];
  if (Array.isArray(rawTools.components)) {
    for (const c of rawTools.components) {
      if (c?.name?.trim()) {
        tools.push({
          ...(c.supplier?.name || c.publisher || c.group
            ? { vendor: (c.supplier?.name ?? c.publisher ?? c.group)!.trim() }
            : {}),
          name: c.name.trim(),
          ...(c.version ? { version: c.version.trim() } : {}),
        });
      }
    }
  }
  if (Array.isArray(rawTools.services)) {
    for (const s of rawTools.services) {
      if (s?.name?.trim()) {
        tools.push({
          name: s.name.trim(),
          ...(s.version ? { version: s.version.trim() } : {}),
        });
      }
    }
  }
  return tools;
}

export function detectCycloneDxFormat(doc: RawCdxDocument): SbomFormat {
  const v = (doc.specVersion ?? '').trim();
  if (v.startsWith('1.6')) return 'cyclonedx-1.6';
  if (v.startsWith('1.5')) return 'cyclonedx-1.5';
  if (v.startsWith('1.4')) return 'cyclonedx-1.4';
  if (v.startsWith('1.7')) return 'cyclonedx-1.6';
  return 'unknown';
}

export function parseCycloneDxJson(doc: RawCdxDocument): CanonicalSbom {
  const sourceFormat = detectCycloneDxFormat(doc);
  const metadata = doc.metadata ?? {};
  const creator = parseOrgContact(metadata.supplier ?? metadata.manufacture, metadata.authors);
  const tools = parseTools(metadata.tools);
  const rootComponent = metadata.component ? parseComponent(metadata.component, 0) : undefined;
  const components = Array.isArray(doc.components)
    ? doc.components.map((c, idx) => parseComponent(c, idx))
    : [];

  const dependencies: CanonicalDependency[] = Array.isArray(doc.dependencies)
    ? doc.dependencies
        .filter((d) => typeof d.ref === 'string' && d.ref.trim().length > 0)
        .map((d) => ({
          ref: d.ref!.trim(),
          dependsOn: Array.isArray(d.dependsOn)
            ? d.dependsOn.filter((dep): dep is string => typeof dep === 'string' && dep.trim().length > 0)
            : [],
        }))
    : [];

  const metaProps = parseProperties(metadata.properties);
  const supportPeriodEnd =
    metaProps.find((p) => p.name === 'cra:support-period-end')?.value ??
    rootComponent?.properties.find((p) => p.name === 'cra:support-period-end')?.value;

  const securityContact =
    rootComponent?.externalReferences.find(
      (r) => r.type === 'security-contact' || r.type === 'vulnerability-disclosure',
    )?.url ??
    metaProps.find((p) => p.name === 'cra:security-contact')?.value;

  return {
    sourceFormat,
    specVersion: (doc.specVersion ?? '').trim() || 'unknown',
    ...(doc.serialNumber ? { serialNumber: doc.serialNumber.trim() } : {}),
    version: typeof doc.version === 'number' ? doc.version : 1,
    ...(metadata.timestamp ? { timestamp: metadata.timestamp.trim() } : {}),
    ...(creator ? { creator } : {}),
    tools,
    ...(rootComponent ? { rootComponent } : {}),
    components,
    dependencies,
    ...(supportPeriodEnd ? { supportPeriodEnd } : {}),
    ...(securityContact ? { securityContact } : {}),
    raw: doc,
  };
}
