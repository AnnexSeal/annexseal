import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  analyzeLicensePolicy,
  CISA_KEV_TOTAL_COUNT,
  classifyCraProduct,
  createAnnexViiBundle,
  diffSboms,
  generateCsaf20Vex,
  generateEd25519Keypair,
  generateEnisaSrpDossier,
  generateOpenVex,
  healSbom,
  mergeSboms,
  mintSignedLicenseKey,
  parseLockfile,
  parseSbomString,
  reportToSarif,
  scanOfflineKev,
  serializeSpdx301,
  validateSbom,
  verifyAnnexViiBundle,
  verifyOfflineLicenseKey,
} from './index.js';

const fixturesDir = resolve(process.cwd(), '../../fixtures');
const dirtyCdx = readFileSync(resolve(fixturesDir, 'dirty-cdx-1.4.json'), 'utf8');
const sampleLock = readFileSync(resolve(fixturesDir, 'sample-package-lock.json'), 'utf8');
const dirtySpdx = readFileSync(resolve(fixturesDir, 'dirty-spdx-2.3.json'), 'utf8');

describe('@annexseal/core', () => {
  it('detects legacy CycloneDX 1.4 failures & CISA KEV xz backdoor', () => {
    const sbom = parseSbomString(dirtyCdx);
    const report = validateSbom(sbom);

    expect(report.sourceFormat).toBe('cyclonedx-1.4');
    expect(report.compliant).toBe(false);
    expect(report.score).toBeLessThan(50);

    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has('BSI-FMT-001')).toBe(true);
    expect(ruleIds.has('BSI-DOC-001')).toBe(true);
    expect(ruleIds.has('BSI-DOC-002')).toBe(true);
    expect(ruleIds.has('BSI-COMP-010')).toBe(true);
    expect(ruleIds.has('BSI-COMP-014')).toBe(true);
    expect(ruleIds.has('BSI-COMP-016')).toBe(true);
    expect(ruleIds.has('BSI-COMP-007')).toBe(true);
    expect(ruleIds.has('CRA-004')).toBe(true);

    const xzMatch = report.kevMatches.find((m) => m.entry.cveId === 'CVE-2024-3094');
    expect(xzMatch).toBeDefined();
    expect(xzMatch?.entry.cisaKev).toBe(true);
  });

  it('decodes real SRI SHA-512 hashes from package-lock.json', () => {
    const pkgs = parseLockfile(sampleLock, 'package-lock');
    const lodash = pkgs.find((p) => p.name === 'lodash');
    expect(lodash).toBeDefined();
    expect(lodash?.sha512Hex).toMatch(/^[a-f0-9]{128}$/);
    expect(lodash?.purl).toBe('pkg:npm/lodash@4.17.20');
  });

  it('deterministically heals CycloneDX 1.4 -> strict BSI TR-03183-2 v2.1.0 CycloneDX 1.6', () => {
    const sbom = parseSbomString(dirtyCdx);
    const healed = healSbom(sbom, {
      supplierName: 'EuroEdge GmbH',
      supplierEmail: 'psirt@euroedge.eu',
      supplierUrl: 'https://euroedge.eu',
      lockfileContent: sampleLock,
      lockfileType: 'package-lock',
      synthesizePlaceholderSha512: true,
      supportPeriodYears: 5,
    });

    expect(healed.targetFormat).toBe('cyclonedx-1.6');
    expect(healed.lockfileMatchedCount).toBeGreaterThanOrEqual(3);
    expect(healed.afterReport.score).toBeGreaterThan(healed.beforeReport.score);

    // Re-parse the emitted CycloneDX 1.6 JSON to prove round-trip fidelity
    const reparsed = parseSbomString(healed.healedJson);
    expect(reparsed.sourceFormat).toBe('cyclonedx-1.6');
    const revalidated = validateSbom(reparsed, {
      vexStatements: [
        {
          cveId: 'CVE-2024-3094',
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    });
    expect(revalidated.compliant).toBe(true);
    expect(revalidated.score).toBe(100);
  });

  it('converts SPDX 2.3 -> BSI TR-03183-2 v2.1.0 SPDX 3.0.1 JSON-LD losslessly', () => {
    const sbom = parseSbomString(dirtySpdx);
    expect(sbom.sourceFormat).toBe('spdx-2.3');
    expect(sbom.components.length).toBe(2);

    const healed = healSbom(sbom, {
      targetFormat: 'spdx-3.0.1',
      synthesizePlaceholderSha512: true,
    });
    expect(healed.targetFormat).toBe('spdx-3.0.1');

    const spdx3Obj = JSON.parse(healed.healedJson) as Record<string, unknown>;
    expect(spdx3Obj['@context']).toBe('https://spdx.org/rdf/3.0.1/spdx-context.jsonld');
    expect(Array.isArray(spdx3Obj['@graph'])).toBe(true);

    const reparsed = parseSbomString(healed.healedJson);
    expect(reparsed.sourceFormat).toBe('spdx-3.0.1');
    expect(reparsed.components.length).toBe(2);
    expect(reparsed.rootComponent?.name).toBe('plc-controller');

    const spdxRoundtrip = serializeSpdx301(reparsed);
    expect(Array.isArray(spdxRoundtrip['@graph'])).toBe(true);
  });

  it('generates OpenVEX v0.2.0, CSAF 2.0 VEX, SARIF 2.1.0, and ENISA SRP 24h dossier', () => {
    const sbom = parseSbomString(dirtyCdx);
    const kev = scanOfflineKev(sbom);
    expect(kev.length).toBeGreaterThanOrEqual(2);

    const openVex = generateOpenVex(sbom, [
      {
        cveId: 'CVE-2024-3094',
        purl: 'pkg:generic/xz@5.6.1',
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
      },
    ]);
    expect(openVex['@context']).toBe('https://openvex.dev/ns/v0.2.0');
    expect(openVex.statements.length).toBe(1);

    const csaf = generateCsaf20Vex(sbom, [
      { cveId: 'CVE-2024-3094', status: 'affected', actionStatement: 'Patch immediately' },
    ]);
    expect((csaf.document as Record<string, unknown>).csaf_version).toBe('2.0');

    const sarif = reportToSarif(validateSbom(sbom), 'dirty-cdx-1.4.json');
    expect(sarif.version).toBe('2.1.0');

    const dossier = generateEnisaSrpDossier({
      stage: '24h-early-warning',
      notificationType: 'actively-exploited-vulnerability',
      manufacturerName: 'EuroEdge GmbH',
      manufacturerAddress: 'Alexanderplatz 1, 10178 Berlin, Germany',
      assignedRepresentativeName: 'Security Lead',
      assignedRepresentativeEmail: 'psirt@euroedge.eu',
      euMemberState: 'Germany',
      coordinatorCsirt: 'CERT-Bund (BSI)',
      productName: 'edge-gateway-firmware',
      productVersion: '2.4.1',
      productCategory: 'important-class-i',
      awarenessTimestampIso: '2026-11-24T08:00:00Z',
      cveIds: ['CVE-2024-3094'],
      affectedComponents: ['pkg:generic/xz@5.6.1'],
      exploitationEvidence: 'Confirmed active exploitation in field telemetry.',
      affectedMemberStates: ['Germany', 'France', 'Netherlands'],
      mitigationOrPatchStatus: 'Firmware 2.4.2 patch built and undergoing QA.',
    });
    expect(dossier.deadlineIso).toBe('2026-11-25T08:00:00Z');
    expect(dossier.sections.length).toBe(5);
    expect(dossier.markdown).toContain('portal.cra-srp.enisa.europa.eu');
  });

  it('builds and verifies an Ed25519-signed immutable 10-year Annex VII ZIP bundle (and detects tampering)', () => {
    const sbom = healSbom(parseSbomString(dirtyCdx), {
      supplierName: 'EuroEdge GmbH',
      supplierEmail: 'psirt@euroedge.eu',
      lockfileContent: sampleLock,
      synthesizePlaceholderSha512: true,
    }).healedCanonical;

    const kp = generateEd25519Keypair();
    const bundle = createAnnexViiBundle(sbom, {
      manufacturerName: 'EuroEdge GmbH',
      manufacturerAddress: 'Berlin, Germany',
      manufacturerEmail: 'psirt@euroedge.eu',
      productName: 'edge-gateway-firmware',
      productVersion: '2.4.1',
      productCategory: 'important-class-i',
      intendedPurpose: 'Industrial IoT gateway',
      supportPeriodMonths: 60,
      cvdPolicyUrl: 'https://euroedge.eu/.well-known/security.txt',
      securityContactEmail: 'psirt@euroedge.eu',
      signingPrivateKeyHex: kp.privateKeyHex,
    });

    expect(bundle.files.length).toBe(10);
    expect(bundle.publicKeyHex).toBe(kp.publicKeyHex);

    const verified = verifyAnnexViiBundle(bundle.zipBytes, kp.publicKeyHex);
    expect(verified.valid).toBe(true);
    expect(verified.signatureValid).toBe(true);
    expect(verified.filesChecked).toBe(10);

    // Flip 1 byte in the ZIP payload and prove tamper detection catches it!
    const tampered = new Uint8Array(bundle.zipBytes);
    const mid = Math.floor(tampered.length / 2);
    tampered[mid] = (tampered[mid]! ^ 0xff) & 0xff;
    const tamperedResult = verifyAnnexViiBundle(tampered, kp.publicKeyHex);
    expect(tamperedResult.valid).toBe(false);
  });

  it('mints and verifies 100% offline Ed25519 license keys and rejects expired/forged keys', () => {
    const kp = generateEd25519Keypair();
    const now = 1_800_000_000;

    const validKey = mintSignedLicenseKey(
      {
        v: 1,
        kid: 'k1',
        tier: 'org-airgapped',
        sub: 'cto@euroedge.eu',
        org: 'EuroEdge GmbH',
        iat: now - 100,
        exp: now + 86400 * 365,
        orderId: 'dodo_ord_123',
      },
      kp.privateKeyHex,
    );

    const ok = verifyOfflineLicenseKey(validKey, { publicKeyHex: kp.publicKeyHex, nowSeconds: now });
    expect(ok.valid).toBe(true);
    expect(ok.tier).toBe('org-airgapped');
    expect(ok.payload?.org).toBe('EuroEdge GmbH');

    // Expired
    const expired = verifyOfflineLicenseKey(validKey, {
      publicKeyHex: kp.publicKeyHex,
      nowSeconds: now + 86400 * 400,
    });
    expect(expired.valid).toBe(false);
    expect(expired.expired).toBe(true);
    expect(expired.tier).toBe('free');

    // Forged signature
    const forged = `${validKey.slice(0, -4)}AAAA`;
    const bad = verifyOfflineLicenseKey(forged, { publicKeyHex: kp.publicKeyHex, nowSeconds: now });
    expect(bad.valid).toBe(false);
    expect(bad.tier).toBe('free');

    // Revoked orderId (e.g., chargeback / refund revocation list)
    const revoked = verifyOfflineLicenseKey(validKey, {
      publicKeyHex: kp.publicKeyHex,
      nowSeconds: now,
      revokedOrderIds: new Set(['dodo_ord_123']),
    });
    expect(revoked.valid).toBe(false);
    expect(revoked.revoked).toBe(true);
    expect(revoked.tier).toBe('free');
  });

  it('parses CycloneDX XML (1.4) and SPDX Tag-Value (.spdx) and heals both to BSI v2.1.0', () => {
    const cdxXml = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <metadata>
    <timestamp>2026-10-01T10:00:00Z</timestamp>
    <component type="application" bom-ref="app-1"><name>med-pump</name><version>3.0.0</version></component>
  </metadata>
  <components>
    <component type="library" bom-ref="c-log4j">
      <group>org.apache.logging.log4j</group>
      <name>log4j-core</name>
      <version>2.14.1</version>
      <purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</purl>
      <licenses><license><id>Apache-2.0</id></license></licenses>
    </component>
  </components>
</bom>`;
    const xmlSbom = parseSbomString(cdxXml);
    expect(xmlSbom.sourceFormat).toBe('cyclonedx-1.4');
    expect(xmlSbom.components[0]?.name).toBe('log4j-core');
    expect(scanOfflineKev(xmlSbom).some((m) => m.entry.cveId === 'CVE-2021-44228')).toBe(true);

    const spdxTv = `SPDXVersion: SPDX-2.3
DocumentNamespace: https://yocto.example.eu/spdx/image
Creator: Organization: Yocto OEM (psirt@yocto.example.eu)
Created: 2026-10-05T12:00:00Z
PackageName: root-image
SPDXID: SPDXRef-Root
PackageVersion: 1.0.0
PackageName: busybox
SPDXID: SPDXRef-Busybox
PackageVersion: 1.35.0
PackageLicenseDeclared: GPL-2.0-only
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Root
Relationship: SPDXRef-Root DEPENDS_ON SPDXRef-Busybox`;
    const tvSbom = parseSbomString(spdxTv);
    expect(tvSbom.sourceFormat).toBe('spdx-2.3');
    expect(tvSbom.rootComponent?.name).toBe('root-image');
    expect(tvSbom.components[0]?.name).toBe('busybox');
    expect(tvSbom.dependencies[0]?.dependsOn).toContain('SPDXRef-Busybox');
  });

  it('parses pnpm-lock.yaml and yarn.lock SRI SHA-512 digests and bundles 1,000+ CISA KEV entries', () => {
    expect(CISA_KEV_TOTAL_COUNT).toBeGreaterThan(1000);
    const pnpmLock = `lockfileVersion: '9.0'
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==}
`;
    const pnpmPkgs = parseLockfile(pnpmLock, 'pnpm-lock');
    expect(pnpmPkgs[0]?.name).toBe('lodash');
    expect(pnpmPkgs[0]?.sha512Hex).toMatch(/^[a-f0-9]{128}$/);

    const yarnLock = `# yarn lockfile v1

axios@^1.6.0:
  version "1.7.2"
  resolved "https://registry.yarnpkg.com/axios/-/axios-1.7.2.tgz"
  integrity sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==
`;
    const yarnPkgs = parseLockfile(yarnLock, 'yarn-lock');
    expect(yarnPkgs[0]?.name).toBe('axios');
    expect(yarnPkgs[0]?.version).toBe('1.7.2');
    expect(yarnPkgs[0]?.sha512Hex).toMatch(/^[a-f0-9]{128}$/);
  });

  it('diffs two SBOMs for version bumps, copyleft escalations, and KEV drift + merges heterogeneous SBOMs', () => {
    const sbomA = parseSbomString(dirtyCdx);
    const sbomB = structuredClone(sbomA);
    // Upgrade lodash to fixed 4.17.21, escalate chalk license to AGPL-3.0-only, add a new package
    sbomB.components[0]!.version = '4.17.21';
    sbomB.components[4]!.licenses = ['AGPL-3.0-only'];
    sbomB.components.push({
      bomRef: 'pkg-express',
      type: 'library',
      name: 'express',
      version: '4.18.0',
      purl: 'pkg:npm/express@4.18.0',
      licenses: ['MIT'],
      hashes: [],
      externalReferences: [],
      properties: [],
    });

    const diff = diffSboms(sbomA, sbomB, 'v2.4.1', 'v2.4.2');
    expect(diff.added.length).toBe(1);
    expect(diff.versionChanges.some((v) => v.name === 'lodash' && v.direction === 'upgraded')).toBe(true);
    expect(diff.copyleftEscalations.length).toBe(1);
    expect(diff.resolvedKevs.some((k) => k.entry.cveId === 'CVE-2021-23337')).toBe(true);

    // Copyleft policy gate catches AGPL-3.0-only
    const licReport = analyzeLicensePolicy(sbomB, { blockStrongCopyleft: true });
    expect(licReport.passed).toBe(false);
    expect(licReport.summary['strong-copyleft']).toBe(1);

    // Multi-SBOM merger combines CDX + SPDX cleanly and deduplicates shared refs
    const spdxSbom = parseSbomString(dirtySpdx);
    const merged = mergeSboms([sbomA, spdxSbom], {
      productName: 'unified-edge-suite',
      productVersion: '3.0.0',
      supplierName: 'EuroEdge GmbH',
      supplierEmail: 'psirt@euroedge.eu',
    });
    expect(merged.inputCount).toBe(2);
    expect(merged.deduplicatedComponents).toBeGreaterThanOrEqual(7);
    expect(merged.mergedCanonical.rootComponent?.name).toBe('unified-edge-suite');

    // CRA classifier + FDA 510(k) / CISA 2025 profiles
    const cls = classifyCraProduct('annex-iii-c2-firewalls-ids');
    expect(cls.productCategory).toBe('important-class-ii');
    expect(cls.selected.notifiedBodyRequired).toBe('yes');

    const fdaReport = validateSbom(sbomA, { profile: 'us-fda-510k' });
    expect(fdaReport.profile).toBe('us-fda-510k');
    expect(fdaReport.findings.some((f) => f.ruleId === 'CRA-002' && f.severity === 'error')).toBe(true);

    const cisaReport = validateSbom(sbomA, { profile: 'cisa-2025-min' });
    expect(cisaReport.profile).toBe('cisa-2025-min');
  });
});
