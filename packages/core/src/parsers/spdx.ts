import type {
  CanonicalComponent,
  CanonicalContact,
  CanonicalDependency,
  CanonicalSbom,
  CanonicalTool,
  ExternalRef,
  HashEntry,
  PropertyEntry,
} from '../types.js';

interface RawSpdx23Package {
  SPDXID?: string;
  name?: string;
  versionInfo?: string;
  supplier?: string;
  originator?: string;
  downloadLocation?: string;
  homepage?: string;
  packageFileName?: string;
  licenseConcluded?: string;
  licenseDeclared?: string;
  primaryPackagePurpose?: string;
  description?: string;
  checksums?: Array<{ algorithm?: string; checksumValue?: string }>;
  externalRefs?: Array<{
    referenceCategory?: string;
    referenceType?: string;
    referenceLocator?: string;
  }>;
}

interface RawSpdx23Doc {
  spdxVersion?: string;
  SPDXID?: string;
  name?: string;
  documentNamespace?: string;
  documentDescribes?: string[];
  creationInfo?: {
    created?: string;
    creators?: string[];
  };
  packages?: RawSpdx23Package[];
  relationships?: Array<{
    spdxElementId?: string;
    relationshipType?: string;
    relatedSpdxElement?: string;
  }>;
}

interface RawSpdx3Node {
  type?: string;
  '@type'?: string;
  spdxId?: string;
  '@id'?: string;
  name?: string;
  specVersion?: string;
  created?: string;
  createdBy?: string[];
  createdUsing?: string[];
  rootElement?: string[];
  software_packageVersion?: string;
  software_packageUrl?: string;
  software_downloadLocation?: string;
  software_homePage?: string;
  software_primaryPurpose?: string;
  suppliedBy?: string;
  originatedBy?: string[];
  description?: string;
  verifiedUsing?: Array<{ algorithm?: string; hashValue?: string; type?: string }>;
  externalIdentifier?: Array<{ externalIdentifierType?: string; identifier?: string }>;
  externalRef?: Array<{ externalRefType?: string; locator?: string[]; comment?: string }>;
  from?: string;
  to?: string[];
  relationshipType?: string;
  simplelicensing_licenseExpression?: string;
  comment?: string;
  validUntilTime?: string;
  extension?: Array<{ type?: string; [k: string]: unknown }>;
}

interface RawSpdx3Doc {
  '@context'?: string | string[] | Record<string, unknown>;
  '@graph'?: RawSpdx3Node[];
}

function parseSpdxActor(raw?: string): CanonicalContact | undefined {
  if (!raw || raw.trim().toUpperCase() === 'NOASSERTION' || raw.trim().toUpperCase() === 'NONE') {
    return undefined;
  }
  const stripped = raw.replace(/^(Organization|Person|Tool):\s*/i, '').trim();
  const emailMatch = stripped.match(/<([^>\s]+@[^>\s]+)>/);
  const urlMatch = stripped.match(/https?:\/\/[^\s)]+/);
  const name = stripped
    .replace(/<[^>]+>/g, '')
    .replace(/\([^)]*\)/g, '')
    .trim();
  return {
    ...(name ? { name } : {}),
    ...(emailMatch?.[1] ? { email: emailMatch[1] } : {}),
    ...(urlMatch?.[0] ? { url: urlMatch[0] } : {}),
  };
}

function normalizeSpdxAlg(alg: string): string {
  const upper = alg.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (upper === 'SHA512') return 'SHA-512';
  if (upper === 'SHA384') return 'SHA-384';
  if (upper === 'SHA256') return 'SHA-256';
  if (upper === 'SHA1') return 'SHA-1';
  if (upper === 'MD5') return 'MD5';
  return alg.trim().toUpperCase();
}

export function parseSpdx23Json(doc: RawSpdx23Doc): CanonicalSbom {
  const creators = doc.creationInfo?.creators ?? [];
  let creator: CanonicalContact | undefined;
  const tools: CanonicalTool[] = [];

  for (const c of creators) {
    if (/^Tool:/i.test(c)) {
      const body = c.replace(/^Tool:\s*/i, '').trim();
      const lastDash = body.lastIndexOf('-');
      if (lastDash > 0 && /\d/.test(body.slice(lastDash + 1))) {
        tools.push({ name: body.slice(0, lastDash).trim(), version: body.slice(lastDash + 1).trim() });
      } else {
        tools.push({ name: body });
      }
    } else if (/^(Organization|Person):/i.test(c) && !creator) {
      creator = parseSpdxActor(c);
    }
  }

  const allComponents: CanonicalComponent[] = (doc.packages ?? []).map((pkg, idx) => {
    const bomRef = (pkg.SPDXID ?? '').trim() || `SPDXRef-Package-${idx + 1}`;
    const purl = pkg.externalRefs?.find((r) => r.referenceType === 'purl')?.referenceLocator?.trim();
    const cpe = pkg.externalRefs?.find((r) => r.referenceType?.startsWith('cpe'))?.referenceLocator?.trim();

    const licenses: string[] = [];
    for (const lic of [pkg.licenseConcluded, pkg.licenseDeclared]) {
      if (lic && lic.trim() && lic.trim().toUpperCase() !== 'NOASSERTION' && lic.trim().toUpperCase() !== 'NONE') {
        if (!licenses.includes(lic.trim())) licenses.push(lic.trim());
      }
    }

    const hashes: HashEntry[] = (pkg.checksums ?? [])
      .filter((h) => h.algorithm && h.checksumValue)
      .map((h) => ({ alg: normalizeSpdxAlg(h.algorithm!), content: h.checksumValue!.trim() }));

    const externalReferences: ExternalRef[] = [];
    if (
      pkg.downloadLocation &&
      pkg.downloadLocation.toUpperCase() !== 'NOASSERTION' &&
      pkg.downloadLocation.toUpperCase() !== 'NONE'
    ) {
      externalReferences.push({ type: 'distribution', url: pkg.downloadLocation.trim() });
    }
    if (
      pkg.homepage &&
      pkg.homepage.toUpperCase() !== 'NOASSERTION' &&
      pkg.homepage.toUpperCase() !== 'NONE'
    ) {
      externalReferences.push({ type: 'website', url: pkg.homepage.trim() });
    }

    const properties: PropertyEntry[] = [];
    if (pkg.packageFileName?.trim()) {
      properties.push({ name: 'bsi:component:filename', value: pkg.packageFileName.trim() });
    }

    const supplier = parseSpdxActor(pkg.supplier ?? pkg.originator);

    return {
      bomRef,
      type: (pkg.primaryPackagePurpose ?? 'library').toLowerCase(),
      name: (pkg.name ?? '').trim(),
      version: (pkg.versionInfo ?? '').trim(),
      ...(purl ? { purl } : {}),
      ...(cpe ? { cpe } : {}),
      ...(supplier ? { supplier } : {}),
      licenses,
      hashes,
      externalReferences,
      properties,
      ...(pkg.description ? { description: pkg.description } : {}),
    };
  });

  const describesIds = new Set<string>(doc.documentDescribes ?? []);
  for (const rel of doc.relationships ?? []) {
    if (rel.spdxElementId === (doc.SPDXID ?? 'SPDXRef-DOCUMENT') && rel.relationshipType === 'DESCRIBES' && rel.relatedSpdxElement) {
      describesIds.add(rel.relatedSpdxElement);
    }
  }

  let rootComponent: CanonicalComponent | undefined;
  const components: CanonicalComponent[] = [];
  for (const comp of allComponents) {
    if (!rootComponent && describesIds.has(comp.bomRef)) {
      rootComponent = comp;
    } else {
      components.push(comp);
    }
  }

  const depMap = new Map<string, Set<string>>();
  for (const rel of doc.relationships ?? []) {
    if (!rel.spdxElementId || !rel.relatedSpdxElement) continue;
    if (rel.relationshipType === 'DEPENDS_ON' || rel.relationshipType === 'CONTAINS') {
      const set = depMap.get(rel.spdxElementId) ?? new Set<string>();
      set.add(rel.relatedSpdxElement);
      depMap.set(rel.spdxElementId, set);
    } else if (rel.relationshipType === 'DEPENDENCY_OF') {
      const set = depMap.get(rel.relatedSpdxElement) ?? new Set<string>();
      set.add(rel.spdxElementId);
      depMap.set(rel.relatedSpdxElement, set);
    }
  }

  const dependencies: CanonicalDependency[] = [...depMap.entries()].map(([ref, set]) => ({
    ref,
    dependsOn: [...set],
  }));

  return {
    sourceFormat: 'spdx-2.3',
    specVersion: doc.spdxVersion ?? 'SPDX-2.3',
    ...(doc.documentNamespace ? { serialNumber: doc.documentNamespace.trim() } : {}),
    ...(doc.creationInfo?.created ? { timestamp: doc.creationInfo.created.trim() } : {}),
    ...(creator ? { creator } : {}),
    tools,
    ...(rootComponent ? { rootComponent } : {}),
    components,
    dependencies,
    raw: doc,
  };
}

export function parseSpdx301JsonLd(doc: RawSpdx3Doc): CanonicalSbom {
  const graph = Array.isArray(doc['@graph']) ? doc['@graph'] : [];
  const byId = new Map<string, RawSpdx3Node>();
  for (const node of graph) {
    const id = node.spdxId ?? node['@id'];
    if (id) byId.set(id, node);
  }

  const nodeType = (n: RawSpdx3Node): string => String(n.type ?? n['@type'] ?? '');

  const spdxDocNode = graph.find((n) => nodeType(n).endsWith('SpdxDocument'));
  const creationInfoNode = graph.find((n) => nodeType(n).endsWith('CreationInfo'));

  let creator: CanonicalContact | undefined;
  for (const creatorId of creationInfoNode?.createdBy ?? []) {
    const agent = byId.get(creatorId);
    if (agent) {
      const email = agent.externalIdentifier?.find((e) => e.externalIdentifierType === 'email')?.identifier;
      const url = agent.externalIdentifier?.find(
        (e) => e.externalIdentifierType === 'urlScheme' || e.externalIdentifierType === 'other',
      )?.identifier;
      creator = {
        ...(agent.name ? { name: agent.name } : {}),
        ...(email ? { email } : {}),
        ...(url ? { url } : {}),
      };
      break;
    }
  }

  const tools: CanonicalTool[] = [];
  for (const toolId of creationInfoNode?.createdUsing ?? []) {
    const toolNode = byId.get(toolId);
    if (toolNode?.name) {
      tools.push({
        name: toolNode.name,
        ...(toolNode.software_packageVersion ? { version: toolNode.software_packageVersion } : {}),
      });
    }
  }

  const licenseByPkg = new Map<string, string[]>();
  const depMap = new Map<string, Set<string>>();

  for (const node of graph) {
    if (!nodeType(node).endsWith('Relationship')) continue;
    const fromId = node.from;
    const toIds = node.to ?? [];
    if (!fromId) continue;

    if (node.relationshipType === 'hasDeclaredLicense' || node.relationshipType === 'hasConcludedLicense') {
      for (const targetId of toIds) {
        const licNode = byId.get(targetId);
        const expr = licNode?.simplelicensing_licenseExpression ?? licNode?.name;
        if (expr) {
          const list = licenseByPkg.get(fromId) ?? [];
          if (!list.includes(expr)) list.push(expr);
          licenseByPkg.set(fromId, list);
        }
      }
    } else if (node.relationshipType === 'dependsOn' || node.relationshipType === 'contains') {
      const set = depMap.get(fromId) ?? new Set<string>();
      for (const t of toIds) set.add(t);
      depMap.set(fromId, set);
    }
  }

  const rootIds = new Set<string>(spdxDocNode?.rootElement ?? []);
  const packageNodes = graph.filter((n) => nodeType(n).endsWith('Package'));

  let rootComponent: CanonicalComponent | undefined;
  const components: CanonicalComponent[] = [];
  let supportPeriodEnd: string | undefined;
  let securityContact: string | undefined;

  for (let i = 0; i < packageNodes.length; i++) {
    const pkg = packageNodes[i]!;
    const id = pkg.spdxId ?? pkg['@id'] ?? `urn:spdx:pkg-${i + 1}`;
    const hashes: HashEntry[] = (pkg.verifiedUsing ?? [])
      .filter((h) => h.algorithm && h.hashValue)
      .map((h) => ({ alg: normalizeSpdxAlg(h.algorithm!), content: h.hashValue!.trim() }));

    const externalReferences: ExternalRef[] = [];
    if (pkg.software_downloadLocation) {
      externalReferences.push({ type: 'distribution', url: pkg.software_downloadLocation.trim() });
    }
    if (pkg.software_homePage) {
      externalReferences.push({ type: 'vcs', url: pkg.software_homePage.trim() });
    }
    for (const ref of pkg.externalRef ?? []) {
      const loc = ref.locator?.[0];
      if (!loc) continue;
      if (ref.externalRefType === 'securityOther' || ref.externalRefType === 'securityAdvisory') {
        externalReferences.push({ type: 'security-contact', url: loc });
        if (rootIds.has(id)) securityContact = loc;
      } else if (ref.externalRefType === 'vcs') {
        externalReferences.push({ type: 'vcs', url: loc });
      }
    }

    const properties: PropertyEntry[] = [];
    for (const ext of pkg.extension ?? []) {
      if (typeof ext['bsi:component:filename'] === 'string') {
        properties.push({ name: 'bsi:component:filename', value: ext['bsi:component:filename'] });
      }
      if (typeof ext['bsi:component:executable'] === 'string') {
        properties.push({ name: 'bsi:component:executable', value: ext['bsi:component:executable'] });
      }
      if (typeof ext['bsi:component:archive'] === 'string') {
        properties.push({ name: 'bsi:component:archive', value: ext['bsi:component:archive'] });
      }
      if (typeof ext['bsi:component:structured'] === 'string') {
        properties.push({ name: 'bsi:component:structured', value: ext['bsi:component:structured'] });
      }
    }

    const supplierAgent = pkg.suppliedBy ? byId.get(pkg.suppliedBy) : undefined;
    const supplier: CanonicalContact | undefined = supplierAgent
      ? {
          ...(supplierAgent.name ? { name: supplierAgent.name } : {}),
          ...(supplierAgent.externalIdentifier?.find((e) => e.externalIdentifierType === 'email')?.identifier
            ? { email: supplierAgent.externalIdentifier.find((e) => e.externalIdentifierType === 'email')!.identifier }
            : {}),
          ...(supplierAgent.externalIdentifier?.find((e) => e.externalIdentifierType === 'urlScheme')?.identifier
            ? { url: supplierAgent.externalIdentifier.find((e) => e.externalIdentifierType === 'urlScheme')!.identifier }
            : {}),
        }
      : undefined;

    const cpe = pkg.externalIdentifier?.find(
      (e) => e.externalIdentifierType === 'cpe23' || e.externalIdentifierType === 'cpe22',
    )?.identifier;

    const comp: CanonicalComponent = {
      bomRef: id,
      type: (pkg.software_primaryPurpose ?? 'library').toLowerCase(),
      name: (pkg.name ?? '').trim(),
      version: (pkg.software_packageVersion ?? '').trim(),
      ...(pkg.software_packageUrl ? { purl: pkg.software_packageUrl.trim() } : {}),
      ...(cpe ? { cpe } : {}),
      ...(supplier ? { supplier } : {}),
      licenses: licenseByPkg.get(id) ?? [],
      hashes,
      externalReferences,
      properties,
      ...(pkg.description ? { description: pkg.description } : {}),
    };

    if (rootIds.has(id) && !rootComponent) {
      rootComponent = comp;
      if (pkg.validUntilTime) supportPeriodEnd = pkg.validUntilTime;
    } else {
      components.push(comp);
    }
  }

  const dependencies: CanonicalDependency[] = [...depMap.entries()].map(([ref, set]) => ({
    ref,
    dependsOn: [...set],
  }));

  return {
    sourceFormat: 'spdx-3.0.1',
    specVersion: creationInfoNode?.specVersion ?? '3.0.1',
    ...(spdxDocNode?.spdxId ? { serialNumber: spdxDocNode.spdxId } : {}),
    ...(creationInfoNode?.created ? { timestamp: creationInfoNode.created } : {}),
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
