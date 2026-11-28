/*
 * AnnexSeal Pro Module — Governed by LICENSE-COMMERCIAL.md
 * Production/commercial execution requires a valid AnnexSeal Pro/Org license.
 */
import { deterministicUuid, serializeCycloneDx16, serializeSpdx301 } from '../healer/convert.js';
import type {
  CanonicalComponent,
  CanonicalDependency,
  CanonicalSbom,
  SbomMergeOptions,
  SbomMergeResult,
} from '../types.js';
import { validateSbom } from '../validator/validate.js';

function dedupeKey(comp: CanonicalComponent): string {
  if (comp.purl) return comp.purl.toLowerCase();
  return `${(comp.group ?? '').toLowerCase()}|${comp.name.toLowerCase()}|${comp.version.toLowerCase()}`;
}

function mergeTwoComponents(base: CanonicalComponent, incoming: CanonicalComponent): CanonicalComponent {
  const hashes = [...base.hashes];
  for (const h of incoming.hashes) {
    if (!hashes.some((x) => x.alg.toUpperCase() === h.alg.toUpperCase() && x.content === h.content)) {
      hashes.push(h);
    }
  }
  const licenses = [...new Set([...base.licenses, ...incoming.licenses].filter((l) => l !== 'NOASSERTION'))];
  if (licenses.length === 0 && (base.licenses.includes('NOASSERTION') || incoming.licenses.includes('NOASSERTION'))) {
    licenses.push('NOASSERTION');
  }
  const externalReferences = [...base.externalReferences];
  for (const r of incoming.externalReferences) {
    if (!externalReferences.some((x) => x.type === r.type && x.url === r.url)) {
      externalReferences.push(r);
    }
  }
  const properties = [...base.properties];
  for (const p of incoming.properties) {
    if (!properties.some((x) => x.name === p.name)) {
      properties.push(p);
    }
  }

  return {
    ...base,
    ...(base.purl || incoming.purl ? { purl: base.purl ?? incoming.purl } : {}),
    ...(base.cpe || incoming.cpe ? { cpe: base.cpe ?? incoming.cpe } : {}),
    ...(base.supplier || incoming.supplier ? { supplier: base.supplier ?? incoming.supplier } : {}),
    hashes,
    licenses,
    externalReferences,
    properties,
  };
}

/**
 * Deterministically merges 2..N heterogeneous SBOMs (e.g., firmware + backend + mobile)
 * into a single commercial-product CycloneDX 1.6 or SPDX 3.0.1 SBOM with full
 * PURL deduplication, hash preservation, and rewritten dependency graphs.
 */
export function mergeSboms(
  inputs: readonly CanonicalSbom[],
  options: SbomMergeOptions,
): SbomMergeResult {
  if (inputs.length === 0) {
    throw new Error('At least one SBOM is required for merging.');
  }

  const targetFormat = options.targetFormat ?? 'cyclonedx-1.6';
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const rootRef = `pkg:generic/${encodeURIComponent(options.productName)}@${encodeURIComponent(options.productVersion)}`;

  const creator = {
    name: options.supplierName ?? inputs.find((s) => s.creator?.name)?.creator?.name ?? 'Manufacturer',
    email: options.supplierEmail ?? inputs.find((s) => s.creator?.email)?.creator?.email ?? 'security@example.eu',
    url: options.supplierUrl ?? inputs.find((s) => s.creator?.url)?.creator?.url ?? 'https://example.eu',
  };

  const rootComponent: CanonicalComponent = {
    bomRef: rootRef,
    type: 'application',
    name: options.productName,
    version: options.productVersion,
    purl: rootRef,
    supplier: creator,
    licenses: ['NOASSERTION'],
    hashes: [],
    externalReferences: [{ type: 'security-contact', url: `mailto:${creator.email}` }],
    properties: [],
  };

  const mergedByKey = new Map<string, CanonicalComponent>();
  const depEdges = new Map<string, Set<string>>();
  const rootDirectDeps = new Set<string>();

  let totalInputComponents = 0;
  let duplicatesMerged = 0;

  inputs.forEach((sbom, sbomIdx) => {
    const localRefRemap = new Map<string, string>();

    // Include each sub-SBOM's root component as a sub-component of the unified product
    if (sbom.rootComponent && sbom.rootComponent.name) {
      const subRoot: CanonicalComponent = {
        ...structuredClone(sbom.rootComponent),
        bomRef: `sub-${sbomIdx + 1}-${sbom.rootComponent.bomRef}`,
      };
      const k = dedupeKey(subRoot);
      const existing = mergedByKey.get(k);
      if (existing) {
        mergedByKey.set(k, mergeTwoComponents(existing, subRoot));
        localRefRemap.set(sbom.rootComponent.bomRef, existing.bomRef);
        rootDirectDeps.add(existing.bomRef);
        duplicatesMerged++;
      } else {
        mergedByKey.set(k, subRoot);
        localRefRemap.set(sbom.rootComponent.bomRef, subRoot.bomRef);
        rootDirectDeps.add(subRoot.bomRef);
      }
      totalInputComponents++;
    }

    for (const rawComp of sbom.components) {
      totalInputComponents++;
      const comp = structuredClone(rawComp);
      const k = dedupeKey(comp);
      const existing = mergedByKey.get(k);
      if (existing) {
        mergedByKey.set(k, mergeTwoComponents(existing, comp));
        localRefRemap.set(rawComp.bomRef, existing.bomRef);
        duplicatesMerged++;
      } else {
        // Guarantee globally unique bom-ref across inputs
        const existingRefs = new Set([...mergedByKey.values()].map((c) => c.bomRef));
        if (existingRefs.has(comp.bomRef) || comp.bomRef === rootRef) {
          comp.bomRef = `sbom${sbomIdx + 1}-${comp.bomRef}`;
        }
        mergedByKey.set(k, comp);
        localRefRemap.set(rawComp.bomRef, comp.bomRef);
        if (!sbom.rootComponent) {
          rootDirectDeps.add(comp.bomRef);
        }
      }
    }

    for (const dep of sbom.dependencies) {
      const mappedFrom = localRefRemap.get(dep.ref);
      if (!mappedFrom) continue;
      const set = depEdges.get(mappedFrom) ?? new Set<string>();
      for (const t of dep.dependsOn) {
        const mappedTo = localRefRemap.get(t);
        if (mappedTo && mappedTo !== mappedFrom) set.add(mappedTo);
      }
      depEdges.set(mappedFrom, set);
    }
  });

  const mergedComponents = [...mergedByKey.values()];
  const dependencies: CanonicalDependency[] = [
    { ref: rootRef, dependsOn: [...rootDirectDeps] },
    ...[...depEdges.entries()].map(([ref, set]) => ({ ref, dependsOn: [...set] })),
  ];

  const mergedCanonical: CanonicalSbom = {
    sourceFormat: targetFormat,
    specVersion: targetFormat === 'cyclonedx-1.6' ? '1.6' : '3.0.1',
    serialNumber: `urn:uuid:${deterministicUuid(`merge:${options.productName}:${options.productVersion}:${mergedComponents.length}`)}`,
    version: 1,
    timestamp: nowIso,
    creator,
    tools: [{ vendor: 'AnnexSeal', name: 'AnnexSeal Merger', version: '1.1.0' }],
    rootComponent,
    components: mergedComponents,
    dependencies,
    securityContact: `mailto:${creator.email}`,
    supportPeriodEnd: `${new Date().getUTCFullYear() + 5}-${nowIso.slice(5, 10)}`,
  };

  const serialized =
    targetFormat === 'cyclonedx-1.6'
      ? serializeCycloneDx16(mergedCanonical)
      : serializeSpdx301(mergedCanonical);

  return {
    mergedCanonical,
    mergedJson: JSON.stringify(serialized, null, 2),
    targetFormat,
    inputCount: inputs.length,
    totalInputComponents,
    deduplicatedComponents: mergedComponents.length,
    duplicatesMerged,
    report: validateSbom(mergedCanonical),
  };
}
