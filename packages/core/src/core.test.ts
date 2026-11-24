import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  createAnnexViiBundle,
  generateCsaf20Vex,
  generateEd25519Keypair,
  generateEnisaSrpDossier,
  generateOpenVex,
  healSbom,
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
  });
});
