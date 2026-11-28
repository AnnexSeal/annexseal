import { BSI_CRA_RULES, RULE_BY_ID } from '../rules/bsi-tr03183-2.js';
import type {
  CanonicalComponent,
  CanonicalSbom,
  ComplianceProfile,
  KevEntry,
  ValidationFinding,
  ValidationReport,
  VexStatementInput,
} from '../types.js';
import { scanOfflineKev } from '../vex/vex-engine.js';

const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const PURL_RE = /^pkg:[a-z0-9.+-]+\/[^\s#?]+(?:@[^\s#?]+)?(?:\?[^\s#]+)?(?:#[^\s]+)?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const URL_RE = /^https?:\/\/\S+$/i;

export const COMMON_SPDX_LICENSES = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  'MPL-2.0',
  'GPL-2.0-only',
  'GPL-2.0-or-later',
  'GPL-3.0-only',
  'GPL-3.0-or-later',
  'LGPL-2.1-only',
  'LGPL-2.1-or-later',
  'LGPL-3.0-only',
  'LGPL-3.0-or-later',
  'AGPL-3.0-only',
  'AGPL-3.0-or-later',
  'Unlicense',
  'CC0-1.0',
  'CC-BY-4.0',
  '0BSD',
  'Zlib',
  'BSL-1.0',
  'EPL-2.0',
  'BlueOak-1.0.0',
  'Python-2.0',
  'PSF-2.0',
  'PostgreSQL',
  'OpenSSL',
  'WTFPL',
  'Artistic-2.0',
  'NOASSERTION',
  'NONE',
]);

function isValidSpdxExpression(expr: string): boolean {
  const trimmed = expr.trim();
  if (!trimmed) return false;
  if (COMMON_SPDX_LICENSES.has(trimmed)) return true;
  const tokens = trimmed
    .replace(/[()]/g, ' ')
    .split(/\s+(?:AND|OR|WITH)\s+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length > 1) {
    return tokens.every((t) => COMMON_SPDX_LICENSES.has(t) || /^[A-Za-z0-9.-]+$/.test(t));
  }
  if (/\s/.test(trimmed)) return false;
  return /^[A-Za-z0-9][A-Za-z0-9.+-]*$/.test(trimmed);
}

function hasContactInfo(c?: { name?: string; email?: string; url?: string }): boolean {
  if (!c) return false;
  return Boolean((c.email && EMAIL_RE.test(c.email)) || (c.url && URL_RE.test(c.url)));
}

function pushFinding(
  findings: ValidationFinding[],
  ruleId: string,
  message: string,
  extra?: {
    componentRef?: string;
    componentName?: string;
    fieldPath?: string;
    severityOverride?: 'error' | 'warning' | 'info';
    specRefOverride?: string;
  },
): void {
  const rule = RULE_BY_ID.get(ruleId);
  if (!rule) return;
  findings.push({
    ruleId: rule.id,
    severity: extra?.severityOverride ?? rule.severity,
    category: rule.category,
    specRef: extra?.specRefOverride ?? rule.specRef,
    message,
    autoFixable: rule.autoFixable,
    remediation: rule.remediation,
    ...(extra?.componentRef ? { componentRef: extra.componentRef } : {}),
    ...(extra?.componentName ? { componentName: extra.componentName } : {}),
    ...(extra?.fieldPath ? { fieldPath: extra.fieldPath } : {}),
  });
}

export interface ValidateOptions {
  profile?: ComplianceProfile;
  extraKevEntries?: readonly KevEntry[];
  vexStatements?: readonly VexStatementInput[];
}

export function validateSbom(
  sbom: CanonicalSbom,
  options: ValidateOptions = {},
): ValidationReport {
  const profile: ComplianceProfile = options.profile ?? 'bsi-tr-03183-2-v2.1';
  const findings: ValidationFinding[] = [];
  const isStrictBsi = profile === 'bsi-tr-03183-2-v2.1' || profile === 'eu-cra';
  const isFda = profile === 'us-fda-510k';
  const isCisa2025 = profile === 'cisa-2025-min';

  // 1. Format version check
  if (isStrictBsi && sbom.sourceFormat !== 'cyclonedx-1.6' && sbom.sourceFormat !== 'spdx-3.0.1') {
    pushFinding(
      findings,
      'BSI-FMT-001',
      `Detected format "${sbom.sourceFormat}" (specVersion: ${sbom.specVersion}). BSI TR-03183-2 v2.1.0 requires CycloneDX >= 1.6 or SPDX >= 3.0.1.`,
      { fieldPath: '$.specVersion' },
    );
  } else if ((isFda || isCisa2025) && sbom.sourceFormat === 'unknown') {
    pushFinding(
      findings,
      'BSI-FMT-001',
      `Unrecognized SBOM schema version "${sbom.specVersion}". ${isFda ? 'FDA 510(k)' : 'CISA 2025'} expects machine-readable CycloneDX or SPDX.`,
      {
        fieldPath: '$.specVersion',
        specRefOverride: isFda ? 'US FDA Premarket Cybersecurity §V.B' : 'CISA 2025 Minimum Elements §3',
      },
    );
  }

  // 2. Document-level metadata checks
  if (!hasContactInfo(sbom.creator)) {
    pushFinding(
      findings,
      'BSI-DOC-001',
      'SBOM creator/author lacks a valid email address or authoritative URL contact.',
      {
        fieldPath: '$.metadata.supplier',
        ...(isFda ? { specRefOverride: 'US FDA 510(k) SBOM Author' } : {}),
        ...(isCisa2025 ? { specRefOverride: 'CISA 2025 SBOM Author' } : {}),
      },
    );
  }

  if (!sbom.timestamp || !UTC_ISO_RE.test(sbom.timestamp)) {
    pushFinding(
      findings,
      'BSI-DOC-002',
      sbom.timestamp
        ? `Document timestamp "${sbom.timestamp}" is not ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ).`
        : 'Missing SBOM creation timestamp.',
      { fieldPath: '$.metadata.timestamp' },
    );
  }

  if (!sbom.serialNumber || (!sbom.serialNumber.startsWith('urn:uuid:') && !URL_RE.test(sbom.serialNumber))) {
    pushFinding(
      findings,
      'BSI-DOC-003',
      'Missing globally unique SBOM-URI / serialNumber (expected urn:uuid:... or https://... URI).',
      { fieldPath: '$.serialNumber' },
    );
  }

  if (!sbom.rootComponent || !sbom.rootComponent.name || !sbom.rootComponent.version) {
    pushFinding(
      findings,
      'BSI-DOC-004',
      'Missing root product component (name and version required for device/product identification).',
      { fieldPath: '$.metadata.component' },
    );
  }

  if (sbom.tools.length === 0) {
    pushFinding(
      findings,
      'BSI-DOC-005',
      'No SBOM generation tool provenance recorded in metadata.tools.',
      {
        fieldPath: '$.metadata.tools',
        ...(isCisa2025
          ? { severityOverride: 'error', specRefOverride: 'CISA 2025 Minimum Elements (Tool Name)' }
          : {}),
      },
    );
  }

  // 3. Component-level checks
  const seenRefs = new Set<string>();
  const validRefs = new Set<string>();
  if (sbom.rootComponent?.bomRef) {
    validRefs.add(sbom.rootComponent.bomRef);
  }

  const checkComponent = (comp: CanonicalComponent, idx: number): void => {
    const pathBase = `$.components[${idx}]`;

    if (seenRefs.has(comp.bomRef)) {
      pushFinding(
        findings,
        'BSI-COMP-016',
        `Duplicate bom-ref "${comp.bomRef}" breaks deterministic dependency and VEX resolution.`,
        { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.bom-ref` },
      );
    } else {
      seenRefs.add(comp.bomRef);
      validRefs.add(comp.bomRef);
    }

    if (!comp.name) {
      pushFinding(findings, 'BSI-COMP-002', `Component at index ${idx} is missing a name.`, {
        componentRef: comp.bomRef,
        fieldPath: `${pathBase}.name`,
      });
    }

    if (!comp.version) {
      pushFinding(
        findings,
        'BSI-COMP-003',
        `Component "${comp.name || comp.bomRef}" is missing a version identifier.`,
        { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.version` },
      );
    }

    if (!hasContactInfo(comp.supplier)) {
      pushFinding(
        findings,
        'BSI-COMP-001',
        `Component "${comp.name || comp.bomRef}" is missing supplier/creator contact (email or URL).`,
        { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.supplier` },
      );
    }

    if (!comp.purl && !comp.cpe) {
      pushFinding(
        findings,
        'BSI-COMP-004',
        `Component "${comp.name || comp.bomRef}" lacks both a PURL and CPE unique identifier.`,
        { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.purl` },
      );
    } else if (comp.purl && !PURL_RE.test(comp.purl)) {
      pushFinding(
        findings,
        'BSI-COMP-005',
        `Component "${comp.name}" has malformed PURL "${comp.purl}".`,
        { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.purl` },
      );
    }

    if (comp.licenses.length === 0) {
      pushFinding(
        findings,
        'BSI-COMP-008',
        `Component "${comp.name || comp.bomRef}" is missing a declared license expression.`,
        {
          componentRef: comp.bomRef,
          componentName: comp.name,
          fieldPath: `${pathBase}.licenses`,
          ...(isCisa2025 ? { specRefOverride: 'CISA 2025 Minimum Elements (License)' } : {}),
        },
      );
    } else {
      for (const lic of comp.licenses) {
        if (!isValidSpdxExpression(lic)) {
          pushFinding(
            findings,
            'BSI-COMP-009',
            `Component "${comp.name}" uses non-canonical license string "${lic}".`,
            { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.licenses` },
          );
        }
      }
    }

    const hasSha512 = comp.hashes.some(
      (h) => h.alg.toUpperCase() === 'SHA-512' && /^[a-f0-9]{128}$/i.test(h.content),
    );
    const hasSha256OrBetter =
      hasSha512 ||
      comp.hashes.some(
        (h) =>
          (h.alg.toUpperCase() === 'SHA-256' || h.alg.toUpperCase() === 'SHA-384') &&
          /^[a-f0-9]{64,96}$/i.test(h.content),
      );
    const hasWeak = comp.hashes.some((h) => {
      const a = h.alg.toUpperCase();
      return a === 'MD5' || a === 'SHA-1' || a === 'SHA1';
    });

    if (isStrictBsi) {
      if (!hasSha512) {
        pushFinding(
          findings,
          'BSI-COMP-010',
          `Component "${comp.name || comp.bomRef}" is missing a valid 128-hex SHA-512 digest required by BSI TR-03183-2 v2.1.0 §5.3.2.`,
          { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.hashes` },
        );
      }
      if (hasWeak && !hasSha512) {
        pushFinding(
          findings,
          'BSI-COMP-011',
          `Component "${comp.name}" uses weak MD5/SHA-1 hash without a strong SHA-512 digest.`,
          { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.hashes` },
        );
      }

      const hasDistUri = comp.externalReferences.some(
        (r) => (r.type === 'distribution' || r.type === 'distribution-intake') && URL_RE.test(r.url),
      );
      if (!hasDistUri) {
        pushFinding(
          findings,
          'BSI-COMP-012',
          `Component "${comp.name || comp.bomRef}" is missing a deployable distribution URI.`,
          {
            componentRef: comp.bomRef,
            componentName: comp.name,
            fieldPath: `${pathBase}.externalReferences`,
          },
        );
      }

      const hasVcsUri = comp.externalReferences.some(
        (r) => (r.type === 'vcs' || r.type === 'website') && URL_RE.test(r.url),
      );
      if (!hasVcsUri) {
        pushFinding(
          findings,
          'BSI-COMP-013',
          `Component "${comp.name || comp.bomRef}" lacks a source code (vcs/website) URI.`,
          {
            componentRef: comp.bomRef,
            componentName: comp.name,
            fieldPath: `${pathBase}.externalReferences`,
          },
        );
      }

      const propNames = new Set(comp.properties.map((p) => p.name));
      if (!propNames.has('bsi:component:filename')) {
        pushFinding(
          findings,
          'BSI-COMP-014',
          `Component "${comp.name || comp.bomRef}" is missing actual filename property (bsi:component:filename).`,
          { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.properties` },
        );
      }

      if (
        !propNames.has('bsi:component:executable') ||
        !propNames.has('bsi:component:archive') ||
        !propNames.has('bsi:component:structured')
      ) {
        pushFinding(
          findings,
          'BSI-COMP-015',
          `Component "${comp.name || comp.bomRef}" is missing BSI v2.1.0 classification properties (executable/archive/structured).`,
          { componentRef: comp.bomRef, componentName: comp.name, fieldPath: `${pathBase}.properties` },
        );
      }
    } else if (isCisa2025 || isFda) {
      if (!hasSha256OrBetter) {
        pushFinding(
          findings,
          'BSI-COMP-010',
          `Component "${comp.name || comp.bomRef}" lacks a SHA-256 or SHA-512 cryptographic hash required by ${isFda ? 'US FDA 510(k)' : 'CISA 2025 Minimum Elements'}.`,
          {
            componentRef: comp.bomRef,
            componentName: comp.name,
            fieldPath: `${pathBase}.hashes`,
            specRefOverride: isFda
              ? 'US FDA Premarket Cybersecurity §V.B (Component Integrity)'
              : 'CISA 2025 Minimum Elements (Component Hash)',
          },
        );
      }
    }
  };

  sbom.components.forEach((comp, idx) => checkComponent(comp, idx));

  // 4. Dependency graph checks
  let dependencyEdgeCount = 0;
  if (sbom.components.length > 0 && sbom.dependencies.length === 0) {
    pushFinding(
      findings,
      'BSI-COMP-006',
      'Document contains components but has no recursive dependencies[] graph.',
      { fieldPath: '$.dependencies' },
    );
  } else {
    for (const dep of sbom.dependencies) {
      dependencyEdgeCount += dep.dependsOn.length;
      if (!validRefs.has(dep.ref)) {
        pushFinding(
          findings,
          'BSI-COMP-007',
          `Dependency entry ref "${dep.ref}" does not match any declared component or root bom-ref.`,
          { componentRef: dep.ref, fieldPath: '$.dependencies' },
        );
      }
      for (const target of dep.dependsOn) {
        if (!validRefs.has(target)) {
          pushFinding(
            findings,
            'BSI-COMP-007',
            `Dependency target "${target}" referenced by "${dep.ref}" is orphaned (not in components[]).`,
            { componentRef: target, fieldPath: '$.dependencies' },
          );
        }
      }
    }
  }

  // 5. Regulatory lifecycle & CVD checks (CRA + US FDA 510(k) End-of-Support requirement)
  if (sbom.rootComponent && sbom.components.length > 0) {
    const rootDep = sbom.dependencies.find((d) => d.ref === sbom.rootComponent!.bomRef);
    if (!rootDep || rootDep.dependsOn.length === 0) {
      pushFinding(
        findings,
        'CRA-001',
        `Root component "${sbom.rootComponent.name}" has zero direct dependencies mapped in dependencies[].`,
        { componentRef: sbom.rootComponent.bomRef, fieldPath: '$.dependencies' },
      );
    }
  }

  if (!sbom.supportPeriodEnd) {
    pushFinding(
      findings,
      'CRA-002',
      isFda
        ? 'No End-of-Support (EoS) date declared (required by US FDA 510(k) Premarket Cybersecurity Guidance).'
        : 'No EU CRA product support period end date declared (cra:support-period-end; min 5 years under Art. 13(8)).',
      {
        fieldPath: '$.metadata.properties',
        ...(isFda
          ? {
              severityOverride: 'error',
              specRefOverride: 'US FDA Premarket Cybersecurity §V.B (End-of-Support)',
            }
          : {}),
      },
    );
  }

  if (!sbom.securityContact) {
    pushFinding(
      findings,
      'CRA-003',
      'Missing Coordinated Vulnerability Disclosure (CVD) security-contact reference on root product.',
      {
        fieldPath: '$.metadata.component.externalReferences',
        ...(isFda ? { specRefOverride: 'US FDA 510(k) Coordinated Vulnerability Disclosure' } : {}),
      },
    );
  }

  // 6. Offline CISA KEV / CVE check
  const kevMatches = scanOfflineKev(sbom, options.extraKevEntries, options.vexStatements);
  for (const match of kevMatches) {
    const mitigated = match.vexStatus === 'not_affected' || match.vexStatus === 'fixed';
    if (!mitigated && (match.entry.cisaKev || match.entry.severity === 'CRITICAL')) {
      const isCatalogAdvisory = match.matchConfidence === 'cisa-catalog-product';
      pushFinding(
        findings,
        'CRA-004',
        isCatalogAdvisory
          ? `[CISA KEV Catalog Advisory] ${match.entry.cveId} lists product "${match.entry.packageName}" (version range not in CISA JSON). Verify ${match.componentName}@${match.componentVersion} and record VEX status.`
          : `${match.entry.cisaKev ? '[CISA KEV] ' : ''}${match.entry.cveId} (CVSS ${match.entry.cvss}) affects ${match.componentName}@${match.componentVersion} with no VEX mitigation. ${match.entry.recommendedAction}`,
        {
          componentRef: match.componentRef,
          componentName: match.componentName,
          fieldPath: '$.vulnerabilities',
          ...(isCatalogAdvisory ? { severityOverride: 'info' } : {}),
          ...(isFda ? { specRefOverride: 'US FDA 510(k) Known Exploited Vulnerability Assessment' } : {}),
        },
      );
    }
  }

  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.filter((f) => f.severity === 'warning').length;
  const infos = findings.filter((f) => f.severity === 'info').length;
  const autoFixableCount = findings.filter((f) => f.autoFixable).length;

  const failedRuleIds = new Set(findings.filter((f) => f.severity !== 'info').map((f) => f.ruleId));
  const totalRulesEvaluated = BSI_CRA_RULES.length;
  const passedRules = totalRulesEvaluated - failedRuleIds.size;

  let deductions = 0;
  for (const id of failedRuleIds) {
    const ruleFindings = findings.filter((f) => f.ruleId === id);
    const hasError = ruleFindings.some((f) => f.severity === 'error');
    const hasWarning = ruleFindings.some((f) => f.severity === 'warning');
    if (hasError) deductions += 6;
    else if (hasWarning) deductions += 2;
  }
  const score = Math.max(0, Math.min(100, 100 - deductions));

  return {
    sourceFormat: sbom.sourceFormat,
    profile,
    compliant: errors === 0,
    score,
    componentCount: sbom.components.length,
    dependencyEdgeCount,
    summary: {
      errors,
      warnings,
      infos,
      autoFixableCount,
      passedRules,
      totalRulesEvaluated,
    },
    findings,
    kevMatches,
    evaluatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  };
}

export function reportToSarif(report: ValidationReport, artifactUri = 'sbom.json'): Record<string, unknown> {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AnnexSeal',
            version: '1.1.0',
            informationUri: 'https://annexseal.pages.dev',
            rules: BSI_CRA_RULES.map((r) => ({
              id: r.id,
              name: r.slug,
              shortDescription: { text: r.title },
              fullDescription: { text: r.summary },
              helpUri: `https://annexseal.pages.dev/rules/${r.slug}/`,
              defaultConfiguration: {
                level: r.severity === 'error' ? 'error' : r.severity === 'warning' ? 'warning' : 'note',
              },
              properties: {
                specRef: r.specRef,
                autoFixable: r.autoFixable,
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'error' ? 'error' : f.severity === 'warning' ? 'warning' : 'note',
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
              },
              logicalLocations: [
                {
                  name: f.componentName ?? f.componentRef ?? 'document',
                  fullyQualifiedName: f.fieldPath ?? '$',
                },
              ],
            },
          ],
        })),
      },
    ],
  };
}
