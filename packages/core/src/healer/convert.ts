/*
 * AnnexSeal Pro Module — Governed by LICENSE-COMMERCIAL.md
 * Production/commercial execution requires a valid AnnexSeal Pro/Org license.
 */
import type { CanonicalComponent, CanonicalContact, CanonicalSbom } from '../types.js';

function serializeCdxOrg(contact?: CanonicalContact): Record<string, unknown> | undefined {
  if (!contact || (!contact.name && !contact.email && !contact.url)) return undefined;
  return {
    ...(contact.name ? { name: contact.name } : {}),
    ...(contact.url ? { url: [contact.url] } : {}),
    ...(contact.email ? { contact: [{ email: contact.email }] } : {}),
  };
}

function serializeCdxComponent(comp: CanonicalComponent): Record<string, unknown> {
  const supplier = serializeCdxOrg(comp.supplier);
  return {
    type: comp.type || 'library',
    'bom-ref': comp.bomRef,
    ...(comp.group ? { group: comp.group } : {}),
    name: comp.name,
    version: comp.version,
    ...(comp.description ? { description: comp.description } : {}),
    ...(comp.scope ? { scope: comp.scope } : {}),
    ...(supplier ? { supplier } : {}),
    ...(comp.author ? { author: comp.author } : {}),
    ...(comp.purl ? { purl: comp.purl } : {}),
    ...(comp.cpe ? { cpe: comp.cpe } : {}),
    ...(comp.hashes.length > 0
      ? { hashes: comp.hashes.map((h) => ({ alg: h.alg, content: h.content })) }
      : {}),
    ...(comp.licenses.length > 0
      ? {
          licenses: comp.licenses.map((lic) =>
            /\s+(?:AND|OR|WITH)\s+/.test(lic)
              ? { expression: lic }
              : { license: { id: lic } },
          ),
        }
      : {}),
    ...(comp.externalReferences.length > 0
      ? {
          externalReferences: comp.externalReferences.map((r) => ({
            type: r.type,
            url: r.url,
            ...(r.comment ? { comment: r.comment } : {}),
          })),
        }
      : {}),
    ...(comp.properties.length > 0
      ? { properties: comp.properties.map((p) => ({ name: p.name, value: p.value })) }
      : {}),
  };
}

export function serializeCycloneDx16(sbom: CanonicalSbom): Record<string, unknown> {
  const supplier = serializeCdxOrg(sbom.creator);
  const metadataProps: Array<{ name: string; value: string }> = [];
  if (sbom.supportPeriodEnd) {
    metadataProps.push({ name: 'cra:support-period-end', value: sbom.supportPeriodEnd });
  }
  metadataProps.push({ name: 'bsi:tr-03183-2:version', value: '2.1.0' });

  const rootComp = sbom.rootComponent ? serializeCdxComponent(sbom.rootComponent) : undefined;

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: sbom.serialNumber ?? `urn:uuid:${deterministicUuid(sbom.rootComponent?.name ?? 'annexseal')}`,
    version: sbom.version ?? 1,
    metadata: {
      timestamp: sbom.timestamp ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      tools: {
        components: (sbom.tools.length > 0
          ? sbom.tools
          : [{ vendor: 'AnnexSeal', name: 'AnnexSeal', version: '1.0.0' }]
        ).map((t) => ({
          type: 'application',
          name: t.name,
          ...(t.version ? { version: t.version } : {}),
          ...(t.vendor ? { publisher: t.vendor } : {}),
        })),
      },
      ...(supplier ? { supplier } : {}),
      ...(rootComp ? { component: rootComp } : {}),
      properties: metadataProps,
    },
    components: sbom.components.map(serializeCdxComponent),
    dependencies: sbom.dependencies.map((d) => ({
      ref: d.ref,
      dependsOn: d.dependsOn,
    })),
  };
}

function spdxSafeId(prefix: string, seed: string): string {
  const clean = seed.replace(/[^A-Za-z0-9._-]/g, '-').replace(/-+/g, '-').slice(0, 80);
  return `https://annexseal.dev/spdx3/${prefix}/${clean || 'item'}`;
}

function toSpdx3Alg(alg: string): string {
  const upper = alg.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (upper === 'SHA512') return 'sha512';
  if (upper === 'SHA384') return 'sha384';
  if (upper === 'SHA256') return 'sha256';
  if (upper === 'SHA1') return 'sha1';
  if (upper === 'MD5') return 'md5';
  return alg.toLowerCase();
}

export function serializeSpdx301(sbom: CanonicalSbom): Record<string, unknown> {
  const timestamp = sbom.timestamp ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const docUri =
    sbom.serialNumber?.startsWith('http')
      ? sbom.serialNumber
      : `https://annexseal.dev/spdx3/doc/${(sbom.serialNumber ?? 'bom').replace(/^urn:uuid:/, '')}`;

  const creationInfoId = '_:creationInfo_1';
  const creatorAgentId = spdxSafeId('agent', sbom.creator?.name ?? 'manufacturer');
  const toolIds: string[] = [];
  const graph: Array<Record<string, unknown>> = [];

  const tools = sbom.tools.length > 0 ? sbom.tools : [{ name: 'AnnexSeal', version: '1.0.0' }];
  tools.forEach((t, idx) => {
    const tid = spdxSafeId('tool', `${t.name}-${t.version ?? idx}`);
    toolIds.push(tid);
    graph.push({
      type: 'Tool',
      spdxId: tid,
      creationInfo: creationInfoId,
      name: t.name,
      ...(t.version ? { comment: `version ${t.version}` } : {}),
    });
  });

  graph.push({
    type: 'CreationInfo',
    '@id': creationInfoId,
    specVersion: '3.0.1',
    created: timestamp,
    createdBy: [creatorAgentId],
    createdUsing: toolIds,
  });

  const creatorExtIds: Array<{ externalIdentifierType: string; identifier: string }> = [];
  if (sbom.creator?.email) {
    creatorExtIds.push({ externalIdentifierType: 'email', identifier: sbom.creator.email });
  }
  if (sbom.creator?.url) {
    creatorExtIds.push({ externalIdentifierType: 'urlScheme', identifier: sbom.creator.url });
  }

  graph.push({
    type: 'Organization',
    spdxId: creatorAgentId,
    creationInfo: creationInfoId,
    name: sbom.creator?.name ?? 'Manufacturer',
    ...(creatorExtIds.length > 0 ? { externalIdentifier: creatorExtIds } : {}),
  });

  const refToSpdxId = new Map<string, string>();
  const addedAgents = new Set<string>([creatorAgentId]);
  const addedLicenses = new Map<string, string>();

  const emitPackage = (comp: CanonicalComponent, isRoot: boolean): string => {
    const pkgId = spdxSafeId(isRoot ? 'root' : 'pkg', comp.bomRef);
    refToSpdxId.set(comp.bomRef, pkgId);

    let supplierId: string | undefined;
    if (comp.supplier?.name || comp.supplier?.email || comp.supplier?.url) {
      supplierId = spdxSafeId('supplier', comp.supplier.name ?? comp.supplier.url ?? comp.bomRef);
      if (!addedAgents.has(supplierId)) {
        addedAgents.add(supplierId);
        const extIds: Array<{ externalIdentifierType: string; identifier: string }> = [];
        if (comp.supplier.email) extIds.push({ externalIdentifierType: 'email', identifier: comp.supplier.email });
        if (comp.supplier.url) extIds.push({ externalIdentifierType: 'urlScheme', identifier: comp.supplier.url });
        graph.push({
          type: 'Organization',
          spdxId: supplierId,
          creationInfo: creationInfoId,
          name: comp.supplier.name ?? 'Upstream Supplier',
          ...(extIds.length > 0 ? { externalIdentifier: extIds } : {}),
        });
      }
    }

    const distUrl = comp.externalReferences.find((r) => r.type === 'distribution')?.url;
    const vcsUrl = comp.externalReferences.find((r) => r.type === 'vcs' || r.type === 'website')?.url;
    const secUrl = comp.externalReferences.find((r) => r.type === 'security-contact')?.url;

    const extRefs: Array<Record<string, unknown>> = [];
    if (vcsUrl) extRefs.push({ type: 'ExternalRef', externalRefType: 'vcs', locator: [vcsUrl] });
    if (secUrl) extRefs.push({ type: 'ExternalRef', externalRefType: 'securityOther', locator: [secUrl] });

    const bsiExt: Record<string, unknown> = { type: 'extension_Extension' };
    let hasBsiExt = false;
    for (const p of comp.properties) {
      if (p.name.startsWith('bsi:')) {
        bsiExt[p.name] = p.value;
        hasBsiExt = true;
      }
    }

    graph.push({
      type: 'software_Package',
      spdxId: pkgId,
      creationInfo: creationInfoId,
      name: comp.name,
      software_packageVersion: comp.version,
      software_primaryPurpose: comp.type || 'library',
      ...(comp.purl ? { software_packageUrl: comp.purl } : {}),
      ...(distUrl ? { software_downloadLocation: distUrl } : {}),
      ...(vcsUrl ? { software_homePage: vcsUrl } : {}),
      ...(supplierId ? { suppliedBy: supplierId } : {}),
      ...(isRoot && sbom.supportPeriodEnd ? { validUntilTime: sbom.supportPeriodEnd } : {}),
      ...(comp.cpe
        ? {
            externalIdentifier: [{ type: 'ExternalIdentifier', externalIdentifierType: 'cpe23', identifier: comp.cpe }],
          }
        : {}),
      ...(comp.hashes.length > 0
        ? {
            verifiedUsing: comp.hashes.map((h) => ({
              type: 'Hash',
              algorithm: toSpdx3Alg(h.alg),
              hashValue: h.content,
            })),
          }
        : {}),
      ...(extRefs.length > 0 ? { externalRef: extRefs } : {}),
      ...(hasBsiExt ? { extension: [bsiExt] } : {}),
    });

    for (const lic of comp.licenses) {
      let licId = addedLicenses.get(lic);
      if (!licId) {
        licId = spdxSafeId('license', lic);
        addedLicenses.set(lic, licId);
        graph.push({
          type: 'simplelicensing_LicenseExpression',
          spdxId: licId,
          creationInfo: creationInfoId,
          simplelicensing_licenseExpression: lic,
        });
      }
      graph.push({
        type: 'Relationship',
        spdxId: spdxSafeId('rel-lic', `${comp.bomRef}-${lic}`),
        creationInfo: creationInfoId,
        relationshipType: 'hasDeclaredLicense',
        from: pkgId,
        to: [licId],
      });
    }

    return pkgId;
  };

  const rootSpdxId = sbom.rootComponent ? emitPackage(sbom.rootComponent, true) : undefined;
  const compSpdxIds = sbom.components.map((c) => emitPackage(c, false));

  sbom.dependencies.forEach((dep, idx) => {
    const fromId = refToSpdxId.get(dep.ref);
    const toIds = dep.dependsOn
      .map((t) => refToSpdxId.get(t))
      .filter((x): x is string => Boolean(x));
    if (fromId && toIds.length > 0) {
      graph.push({
        type: 'Relationship',
        spdxId: spdxSafeId('rel-dep', `${idx}-${dep.ref}`),
        creationInfo: creationInfoId,
        relationshipType: 'dependsOn',
        from: fromId,
        to: toIds,
      });
    }
  });

  graph.unshift({
    type: 'SpdxDocument',
    spdxId: docUri,
    creationInfo: creationInfoId,
    name: sbom.rootComponent ? `${sbom.rootComponent.name}-${sbom.rootComponent.version}-SBOM` : 'AnnexSeal-SBOM',
    profileConformance: ['core', 'software', 'simpleLicensing'],
    ...(rootSpdxId ? { rootElement: [rootSpdxId] } : {}),
    element: [...(rootSpdxId ? [rootSpdxId] : []), ...compSpdxIds],
  });

  return {
    '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
    '@graph': graph,
  };
}

export function deterministicUuid(seed: string): string {
  // Deterministic RFC-4122 v5-like hex layout from seed (reproducible across runs)
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
  }
  const hex =
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    ((h1 ^ 0xa5a5a5a5) >>> 0).toString(16).padStart(8, '0') +
    ((h2 ^ 0x5a5a5a5a) >>> 0).toString(16).padStart(8, '0');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
