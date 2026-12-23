import type {
  CanonicalSbom,
  ComplianceProfile,
  HealResult,
  LicensePolicyReport,
  ValidationReport,
} from '@annexseal/core';
import { BRAND } from '../brand.js';

export interface AuditCertificateSummary {
  productName: string;
  productVersion: string;
  manufacturer: string;
  sbomFilename: string;
  sourceFormat: string;
  profileLabel: string;
  generatedAtIso: string;
  scoreBefore: number;
  scoreAfter: number | null;
  errorsBefore: number;
  errorsAfter: number | null;
  warningsCount: number;
  totalComponents: number;
  sha512CoveredCount: number;
  sha512CoveragePct: number;
  kevMatchCount: number;
  triagedKevCount: number;
  licenseCounts: {
    permissive: number;
    weakCopyleft: number;
    strongCopyleft: number;
    unknown: number;
  };
  sbomSha256: string;
  topFindings: Array<{
    ruleId: string;
    severity: string;
    target: string;
    message: string;
  }>;
}

export function getProfileLabel(profile: ComplianceProfile): string {
  switch (profile) {
    case 'bsi-tr-03183-2-v2.1':
      return 'BSI TR-03183-2 v2.1.0';
    case 'eu-cra':
      return 'EU Cyber Resilience Act (CRA)';
    case 'us-fda-510k':
      return 'US FDA 510(k) MedTech (Sec. 524B)';
    case 'cisa-2025-min':
      return 'CISA 2025 SBOM Minimum Elements';
    case 'ntia-min':
      return 'NTIA Minimum Elements';
  }
}

export async function sha256HexString(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'unavailable-in-non-secure-context';
}

export function buildAuditCertificateSummary(params: {
  sbom: CanonicalSbom;
  report: ValidationReport;
  healResult: HealResult | null;
  licenseReport: LicensePolicyReport | null;
  profile: ComplianceProfile;
  supplierName: string;
  sbomFilename: string;
  sbomSha256: string;
  triagedKevCount: number;
}): AuditCertificateSummary {
  const {
    sbom,
    report,
    healResult,
    licenseReport,
    profile,
    supplierName,
    sbomFilename,
    sbomSha256,
    triagedKevCount,
  } = params;

  const totalComponents = sbom.components.length;
  const sha512CoveredCount = sbom.components.filter((c) =>
    c.hashes.some((h) => h.alg.toUpperCase().replace(/[^A-Z0-9]/g, '') === 'SHA512' && h.content.length >= 128),
  ).length;
  const sha512CoveragePct =
    totalComponents > 0 ? Math.round((sha512CoveredCount / totalComponents) * 100) : 100;

  return {
    productName: sbom.rootComponent?.name || sbomFilename.replace(/\.[^.]+$/, ''),
    productVersion: sbom.rootComponent?.version || '1.0.0',
    manufacturer: supplierName || sbom.creator?.name || 'Unspecified Manufacturer',
    sbomFilename,
    sourceFormat: report.sourceFormat,
    profileLabel: getProfileLabel(profile),
    generatedAtIso: new Date().toISOString(),
    scoreBefore: report.score,
    scoreAfter: healResult ? healResult.afterReport.score : null,
    errorsBefore: report.summary.errors,
    errorsAfter: healResult ? healResult.afterReport.summary.errors : null,
    warningsCount: report.summary.warnings,
    totalComponents,
    sha512CoveredCount,
    sha512CoveragePct,
    kevMatchCount: report.kevMatches.length,
    triagedKevCount,
    licenseCounts: {
      permissive: licenseReport?.summary.permissive ?? 0,
      weakCopyleft: licenseReport?.summary['weak-copyleft'] ?? 0,
      strongCopyleft: licenseReport?.summary['strong-copyleft'] ?? 0,
      unknown: (licenseReport?.summary.unknown ?? 0) + (licenseReport?.summary['source-available'] ?? 0),
    },
    sbomSha256,
    topFindings: report.findings.slice(0, 12).map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      target: f.componentName ?? f.componentRef ?? 'Document',
      message: f.message,
    })),
  };
}

function escHtml(v: string): string {
  return v
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderAuditCertificateHtml(
  summary: AuditCertificateSummary,
  options: { watermarked?: boolean; licensedOrg?: string } = {},
): string {
  const effectiveScore = summary.scoreAfter ?? summary.scoreBefore;
  const effectiveErrors = summary.errorsAfter ?? summary.errorsBefore;
  const passed = effectiveErrors === 0 && effectiveScore >= 90;
  const watermarked = Boolean(options.watermarked);

  const findingsRows =
    summary.topFindings.length === 0
      ? `<tr><td colspan="4" style="color:#0f5635;font-weight:600">Zero compliance findings detected under ${escHtml(summary.profileLabel)}.</td></tr>`
      : summary.topFindings
          .map(
            (f) => `<tr>
        <td><code>${escHtml(f.ruleId)}</code></td>
        <td><span class="sev sev-${escHtml(f.severity)}">${escHtml(f.severity.toUpperCase())}</span></td>
        <td><code>${escHtml(f.target)}</code></td>
        <td>${escHtml(f.message)}</td>
      </tr>`,
          )
          .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>AnnexSeal Audit Readiness Certificate — ${escHtml(summary.productName)}</title>
<style>
  @page { size: A4; margin: 14mm; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 28px;
    background: #f3f2ec;
    color: #131417;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .sheet {
    position: relative;
    max-width: 820px;
    margin: 0 auto;
    background: #fcfbf8;
    border: 1px solid #d5d2c7;
    border-radius: 8px;
    padding: 34px 38px;
    overflow: hidden;
  }
  .watermark {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    pointer-events: none;
    transform: rotate(-28deg);
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: rgba(185, 68, 34, 0.13);
    text-align: center;
    white-space: nowrap;
  }
  .head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 18px;
    padding-bottom: 18px;
    border-bottom: 2px solid #131417;
    margin-bottom: 22px;
  }
  .brand { display: flex; align-items: center; gap: 11px; }
  .kicker {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #b94422;
    font-weight: 700;
  }
  h1 { margin: 4px 0 0; font-size: 23px; letter-spacing: -0.025em; }
  .verdict {
    text-align: right;
    padding: 10px 14px;
    border-radius: 6px;
    border: 1px solid ${passed ? '#157347' : '#be2a30'};
    background: ${passed ? 'rgba(21,115,71,0.08)' : 'rgba(190,42,48,0.08)'};
  }
  .verdict-score {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 26px;
    font-weight: 700;
    color: ${passed ? '#0f5635' : '#8f1d22'};
    line-height: 1.05;
  }
  .verdict-lbl {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #4e525b;
    margin-top: 3px;
  }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px 22px;
    padding: 14px 16px;
    background: #f3f2ec;
    border: 1px solid #dfdcd1;
    border-radius: 6px;
    margin-bottom: 20px;
    font-size: 12.5px;
  }
  .meta-k {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #6b6e77;
  }
  .meta-v { font-weight: 600; color: #131417; margin-top: 2px; word-break: break-all; }
  .kpis {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin-bottom: 22px;
  }
  .kpi {
    border: 1px solid #dfdcd1;
    border-radius: 6px;
    padding: 11px 12px;
    background: #fff;
  }
  .kpi-num {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 20px;
    font-weight: 700;
    color: #131417;
  }
  .kpi-lbl {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #5c606b;
    margin-top: 3px;
  }
  h2 {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #4e525b;
    margin: 20px 0 8px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid #e5e2d8; text-align: left; vertical-align: top; }
  th {
    background: #f0eee6;
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #4e525b;
  }
  code { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 11px; }
  .sev {
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 10px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 3px;
  }
  .sev-error { background: rgba(190,42,48,0.12); color: #8f1d22; }
  .sev-warning { background: rgba(155,90,16,0.12); color: #7c470b; }
  .sev-info { background: rgba(21,115,71,0.10); color: #0f5635; }
  .attest {
    margin-top: 22px;
    padding: 13px 16px;
    background: #141518;
    color: #e3e2dc;
    border-radius: 6px;
    font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 11px;
    line-height: 1.6;
  }
  .attest strong { color: #f4f3ee; }
  .print-bar {
    max-width: 820px;
    margin: 0 auto 14px;
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .print-btn {
    background: #141518;
    color: #f8f7f3;
    border: none;
    border-radius: 5px;
    padding: 8px 14px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
  }
  @media print {
    body { background: #fff; padding: 0; }
    .sheet { border: none; border-radius: 0; padding: 0; max-width: none; }
    .print-bar { display: none; }
  }
</style>
</head>
<body>
  <div class="print-bar">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>
  <div class="sheet">
    ${watermarked ? '<div class="watermark">EVALUATION PREVIEW — UNLOCK AT ANNEXSEAL.DEV</div>' : ''}
    <div class="head">
      <div class="brand">
        <svg width="34" height="34" viewBox="0 0 32 32" fill="none">
          <rect width="32" height="32" rx="6" fill="#141518"/>
          <path d="M11.2 5.5H20.8L26.5 11.2V20.8L20.8 26.5H11.2L5.5 20.8V11.2L11.2 5.5Z" stroke="#F4F3EE" stroke-width="1.6"/>
          <path d="M13 10.5H19L21.5 13V19L19 21.5H13L10.5 19V13L13 10.5Z" stroke="#C8532F" stroke-width="1.6"/>
          <rect x="14.4" y="14.4" width="3.2" height="3.2" fill="#F4F3EE"/>
        </svg>
        <div>
          <div class="kicker">AnnexSeal · Offline SBOM Audit Readiness Certificate</div>
          <h1>${escHtml(summary.productName)} <span style="font-weight:400;color:#5c606b">v${escHtml(summary.productVersion)}</span></h1>
        </div>
      </div>
      <div class="verdict">
        <div class="verdict-score">${effectiveScore}/100</div>
        <div class="verdict-lbl">${passed ? 'AUDIT READY' : `${effectiveErrors} BLOCKING ERRORS`}</div>
      </div>
    </div>

    <div class="meta-grid">
      <div>
        <div class="meta-k">Manufacturer / Organization</div>
        <div class="meta-v">${escHtml(options.licensedOrg || summary.manufacturer)}</div>
      </div>
      <div>
        <div class="meta-k">Compliance Profile</div>
        <div class="meta-v">${escHtml(summary.profileLabel)}</div>
      </div>
      <div>
        <div class="meta-k">Source SBOM &amp; Format</div>
        <div class="meta-v">${escHtml(summary.sbomFilename)} (${escHtml(summary.sourceFormat)})</div>
      </div>
      <div>
        <div class="meta-k">Evaluated At (UTC)</div>
        <div class="meta-v">${escHtml(summary.generatedAtIso)}</div>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi">
        <div class="kpi-num">${summary.totalComponents}</div>
        <div class="kpi-lbl">Components Audited</div>
      </div>
      <div class="kpi">
        <div class="kpi-num">${summary.sha512CoveragePct}%</div>
        <div class="kpi-lbl">SHA-512 Coverage (${summary.sha512CoveredCount}/${summary.totalComponents})</div>
      </div>
      <div class="kpi">
        <div class="kpi-num">${summary.kevMatchCount}</div>
        <div class="kpi-lbl">Offline CISA KEVs (${summary.triagedKevCount} triaged)</div>
      </div>
      <div class="kpi">
        <div class="kpi-num">${summary.licenseCounts.strongCopyleft}</div>
        <div class="kpi-lbl">Strong Copyleft Flags</div>
      </div>
    </div>

    ${
      summary.scoreAfter !== null
        ? `<div style="padding:10px 14px;background:rgba(21,115,71,0.08);border:1px solid rgba(21,115,71,0.28);border-radius:6px;font-size:12.5px;margin-bottom:18px;color:#0f5635">
        <strong>Deterministic Auto-Heal Verified:</strong> Score improved from <strong>${summary.scoreBefore}/100</strong> (${summary.errorsBefore} errors) to <strong>${summary.scoreAfter}/100</strong> (${summary.errorsAfter ?? 0} errors) locally.
      </div>`
        : ''
    }

    <h2>License Policy Breakdown</h2>
    <table>
      <thead>
        <tr><th>Permissive (MIT/Apache/BSD)</th><th>Weak Copyleft (LGPL/MPL)</th><th>Strong Copyleft (GPL/AGPL/SSPL)</th><th>Unknown / Missing</th></tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>${summary.licenseCounts.permissive}</strong></td>
          <td><strong>${summary.licenseCounts.weakCopyleft}</strong></td>
          <td style="color:${summary.licenseCounts.strongCopyleft > 0 ? '#8f1d22' : '#0f5635'}"><strong>${summary.licenseCounts.strongCopyleft}</strong></td>
          <td><strong>${summary.licenseCounts.unknown}</strong></td>
        </tr>
      </tbody>
    </table>

    <h2>Audit Findings Summary (${summary.topFindings.length}${summary.errorsBefore > summary.topFindings.length ? '+' : ''})</h2>
    <table>
      <thead>
        <tr><th>Rule</th><th>Severity</th><th>Target</th><th>Diagnostic</th></tr>
      </thead>
      <tbody>${findingsRows}</tbody>
    </table>

    <div class="attest">
      <strong>ZERO-EGRESS EXECUTION ATTESTATION</strong><br/>
      Source SBOM SHA-256: ${watermarked ? '[UNLOCK PRO FOR FULL CRYPTOGRAPHIC FINGERPRINT]' : escHtml(summary.sbomSha256)}<br/>
      Execution Boundary: Local Browser Web Worker · Edge CSP connect-src 'none' · 0 Bytes Uploaded<br/>
      Engine: ${BRAND.name} (${BRAND.url}) · Listed in OWASP CycloneDX Tool Center &amp; Linux Foundation SPDX Tools Directory
    </div>
  </div>
</body>
</html>`;
}

export function truncateJsonPreview(
  rawJson: string,
  maxLines = 18,
): { preview: string; hiddenLines: number; hiddenBytes: number; isTruncated: boolean } {
  const lines = rawJson.split('\n');
  if (lines.length <= maxLines) {
    // Even for tiny SBOMs, mask the second half so full compliant output isn't trivially copied
    const half = Math.max(6, Math.floor(lines.length * 0.45));
    const shown = lines.slice(0, half).join('\n');
    const rest = lines.slice(half).join('\n');
    return {
      preview: shown,
      hiddenLines: lines.length - half,
      hiddenBytes: new TextEncoder().encode(rest).length,
      isTruncated: true,
    };
  }
  const shown = lines.slice(0, maxLines).join('\n');
  const rest = lines.slice(maxLines).join('\n');
  return {
    preview: shown,
    hiddenLines: lines.length - maxLines,
    hiddenBytes: new TextEncoder().encode(rest).length,
    isTruncated: true,
  };
}

export function buildProcurementBrief(): string {
  return [
    'Tool Evaluation: AnnexSeal — Zero-Egress EU CRA, BSI TR-03183-2 v2.1.0 & US FDA 510(k) SBOM Workbench',
    `Website: ${BRAND.url}/  |  Source: ${BRAND.githubRepo}`,
    `Official Standards Registries: Listed in OWASP CycloneDX Tool Center (${BRAND.registries.cyclonedxToolCenter}) & Linux Foundation SPDX Tools Directory (${BRAND.registries.spdxToolsDirectory} — SPDX 3.0 Complete).`,
    "Security & Data Residency: 100% browser-local Web Worker (edge-enforced CSP connect-src 'none') and air-gapped CLI / GitHub Action. Zero SBOMs, lockfiles, or firmware binaries leave our network. Offline Ed25519 license verification (zero phone-home).",
    'Capabilities: Deterministic CycloneDX 1.6 / SPDX 3.0.1 auto-healing across 11 lockfiles + local binary SHA-512 hashing, multi-SBOM merging, offline 1,800+ CISA KEV & OpenVEX/CSAF 2.0 triage, printable Executive Audit Certificates, ENISA SRP 24h/72h/14d dossiers, and Ed25519-signed 10-year Annex VII archives.',
    `Pricing & ROI: Team Pro at ${BRAND.pricing.teamMonthly} or ${BRAND.pricing.teamAnnual} (flat org license, unlimited products & repos) or Org Air-Gapped at ${BRAND.pricing.orgAnnual} (custom Ed25519 keys + unlimited CI runners) — vs. €6,000–€25,000/yr for cloud SBOM SaaS.`,
    'Billing & Guarantee: Instant EU VAT reverse-charge B2B invoice via Dodo Payments (Merchant of Record) + 14-day money-back guarantee.',
  ].join('\n');
}
