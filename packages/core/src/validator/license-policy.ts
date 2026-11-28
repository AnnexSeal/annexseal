import type {
  CanonicalSbom,
  LicensePolicyEntry,
  LicensePolicyOptions,
  LicensePolicyReport,
  LicenseRiskClass,
} from '../types.js';

const STRONG_COPYLEFT_RE = /\b(A?GPL-[123]\.0|GPLv[23]|AGPLv3|EUPL-1\.[12]|OSL-3\.0|CPAL-1\.0|Sleepycat)\b/i;
const WEAK_COPYLEFT_RE = /\b(LGPL-[23]\.[01]|MPL-[12]\.0|EPL-[12]\.0|CDDL-1\.[01]|CPL-1\.0|CC-BY-SA)\b/i;
const SOURCE_AVAILABLE_RE = /\b(SSPL|BSL-1\.1|BUSL-1\.1|Elastic-2\.0|Commons-Clause|FSL-1\.1)\b/i;
const PERMISSIVE_RE =
  /\b(MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|0BSD|ISC|Unlicense|CC0-1\.0|Zlib|BSL-1\.0|PSF-2\.0|Python-2\.0|PostgreSQL|OpenSSL|WTFPL|Artistic-2\.0|BlueOak-1\.0\.0)\b/i;

const RISK_RANK: Record<LicenseRiskClass, number> = {
  permissive: 0,
  unknown: 1,
  'weak-copyleft': 2,
  'source-available': 3,
  'strong-copyleft': 4,
};

export function classifyLicenseExpression(licenses: readonly string[]): LicenseRiskClass {
  const joined = licenses
    .map((l) => l.trim())
    .filter((l) => l && l.toUpperCase() !== 'NOASSERTION' && l.toUpperCase() !== 'NONE')
    .join(' ');
  if (!joined) return 'unknown';

  // Dual-licensed with permissive OR choice (e.g. "MIT OR GPL-3.0-only") resolves to permissive
  if (/\bOR\b/.test(joined) && PERMISSIVE_RE.test(joined)) {
    return 'permissive';
  }
  if (STRONG_COPYLEFT_RE.test(joined)) return 'strong-copyleft';
  if (SOURCE_AVAILABLE_RE.test(joined)) return 'source-available';
  if (WEAK_COPYLEFT_RE.test(joined)) return 'weak-copyleft';
  if (PERMISSIVE_RE.test(joined)) return 'permissive';
  return 'unknown';
}

export function isCopyleftEscalation(before: LicenseRiskClass, after: LicenseRiskClass): boolean {
  return RISK_RANK[after] > RISK_RANK[before] && RISK_RANK[after] >= RISK_RANK['weak-copyleft'];
}

export function analyzeLicensePolicy(
  sbom: CanonicalSbom,
  options: LicensePolicyOptions = {},
): LicensePolicyReport {
  const denySet = new Set((options.denyLicenses ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean));
  const allowSet = new Set((options.allowLicenses ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean));

  const summary: Record<LicenseRiskClass, number> = {
    permissive: 0,
    'weak-copyleft': 0,
    'strong-copyleft': 0,
    'source-available': 0,
    unknown: 0,
  };

  const entries: LicensePolicyEntry[] = [];

  for (const comp of sbom.components) {
    const riskClass = classifyLicenseExpression(comp.licenses);
    summary[riskClass]++;

    let blocked = false;
    let reason: string | undefined;

    const lowerLics = comp.licenses.map((l) => l.trim().toLowerCase());
    const explicitDenied = lowerLics.find((l) => denySet.has(l));
    const explicitAllowed = allowSet.size > 0 && lowerLics.some((l) => allowSet.has(l));

    if (explicitDenied) {
      blocked = true;
      reason = `License "${explicitDenied}" is on the configured deny-list.`;
    } else if (!explicitAllowed) {
      if (options.blockStrongCopyleft && riskClass === 'strong-copyleft') {
        blocked = true;
        reason = 'Strong copyleft (GPL/AGPL/EUPL) blocked by policy.';
      } else if (options.blockWeakCopyleft && riskClass === 'weak-copyleft') {
        blocked = true;
        reason = 'Weak copyleft (LGPL/MPL/EPL) blocked by policy.';
      } else if (options.blockSourceAvailable && riskClass === 'source-available') {
        blocked = true;
        reason = 'Source-available / non-OSI license (SSPL/BUSL) blocked by policy.';
      } else if (options.blockUnknown && riskClass === 'unknown') {
        blocked = true;
        reason = 'Unknown / NOASSERTION license blocked by policy.';
      }
    }

    entries.push({
      componentRef: comp.bomRef,
      componentName: comp.name || comp.bomRef,
      componentVersion: comp.version || 'unknown',
      licenses: comp.licenses.length > 0 ? comp.licenses : ['NOASSERTION'],
      riskClass,
      blocked,
      ...(reason ? { reason } : {}),
    });
  }

  const blockedCount = entries.filter((e) => e.blocked).length;
  return {
    passed: blockedCount === 0,
    summary,
    blockedCount,
    entries,
  };
}
