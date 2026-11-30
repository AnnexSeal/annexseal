import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BSI_CRA_RULES,
  BUILTIN_KEV_INDEX,
  CISA_KEV_TOTAL_COUNT,
} from '../../../packages/core/dist/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const distDir = resolve(__dirname, '../dist');
const SITE = 'https://annexseal.pages.dev';
const TODAY = '2026-11-30';

function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function writePage(relPath, html) {
  const full = resolve(distDir, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, html, 'utf8');
}

function renderShell({ title, description, canonicalPath, bodyHtml, jsonLd, hideCta = false }) {
  const canonicalUrl = `${SITE}${canonicalPath}`;
  return `<!doctype html>
<html lang="en" data-theme="paper">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)} | AnnexSeal</title>
  <meta name="description" content="${esc(description)}" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:type" content="article" />
  <script>(function(){try{var s=localStorage.getItem('annexseal_theme_v1');if(s==='carbon'||s==='paper'){document.documentElement.setAttribute('data-theme',s);}}catch(e){}})();</script>
  ${jsonLd ? `<script type="application/ld+json">${JSON.stringify(jsonLd)}</script>` : ''}
  <style>
    @font-face{font-family:'IBM Plex Sans';font-weight:400;font-display:swap;src:url('/fonts/ibm-plex-sans-latin-400-normal.woff2') format('woff2');}
    @font-face{font-family:'IBM Plex Sans';font-weight:600;font-display:swap;src:url('/fonts/ibm-plex-sans-latin-600-normal.woff2') format('woff2');}
    @font-face{font-family:'IBM Plex Sans';font-weight:700;font-display:swap;src:url('/fonts/ibm-plex-sans-latin-700-normal.woff2') format('woff2');}
    @font-face{font-family:'IBM Plex Mono';font-weight:400;font-display:swap;src:url('/fonts/ibm-plex-mono-latin-400-normal.woff2') format('woff2');}
    @font-face{font-family:'IBM Plex Mono';font-weight:600;font-display:swap;src:url('/fonts/ibm-plex-mono-latin-600-normal.woff2') format('woff2');}
    :root,[data-theme='paper']{--bg:#f3f2ec;--surface:#fcfbf8;--surface2:#eae8e0;--input:#ffffff;--border:rgba(19,20,23,0.12);--border-strong:rgba(19,20,23,0.22);--ink:#131417;--text:#1c1e22;--muted:#525660;--seal:#b94422;--seal-hover:#9c3618;--seal-soft:rgba(185,68,34,0.085);--seal-border:rgba(185,68,34,0.28);--ok:#157347;--ok-soft:rgba(21,115,71,0.09);--red:#be2a30;--red-soft:rgba(190,42,48,0.09);--amber:#9b5a10;--amber-soft:rgba(155,90,16,0.1);--console:#121316;--console-text:#f0efe9;--btn-bg:#141518;--btn-fg:#f8f7f3;--nav-bg:rgba(243,242,236,0.92);}
    [data-theme='carbon']{--bg:#0b0c0e;--surface:#131519;--surface2:#1a1d23;--input:#0c0d10;--border:rgba(255,255,255,0.09);--border-strong:rgba(255,255,255,0.18);--ink:#f4f3ee;--text:#e3e2dc;--muted:#9a9ca4;--seal:#e0724b;--seal-hover:#ea8662;--seal-soft:rgba(224,114,75,0.12);--seal-border:rgba(224,114,75,0.34);--ok:#3fb984;--ok-soft:rgba(63,185,132,0.12);--red:#ea6166;--red-soft:rgba(234,97,102,0.12);--amber:#e0a03b;--amber-soft:rgba(224,160,59,0.12);--console:#08090b;--console-text:#f0efe9;--btn-bg:#f3f2ec;--btn-fg:#0c0d0f;--nav-bg:rgba(11,12,14,0.92);}
    *{box-sizing:border-box;}
    body{margin:0;background:var(--bg);color:var(--text);font-family:'IBM Plex Sans',system-ui,-apple-system,Segoe UI,sans-serif;line-height:1.62;-webkit-font-smoothing:antialiased;}
    a{color:var(--seal);text-decoration:none;}
    a:hover{color:var(--seal-hover);text-decoration:underline;text-underline-offset:3px;}
    .wrap{max-width:980px;margin:0 auto;padding:28px 24px 68px;border-left:1px solid var(--border);border-right:1px solid var(--border);min-height:calc(100vh - 58px);}
    header{position:sticky;top:0;z-index:40;border-bottom:1px solid var(--border);padding:0 24px;background:var(--nav-bg);backdrop-filter:blur(10px);}
    .nav{max-width:980px;margin:0 auto;min-height:56px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;font-size:13.5px;}
    .brand{display:inline-flex;align-items:center;gap:9px;font-weight:700;color:var(--ink);font-size:15.5px;letter-spacing:-0.02em;}
    .brand:hover{text-decoration:none;color:var(--ink);}
    .nav-links{display:flex;align-items:center;gap:16px;flex-wrap:wrap;}
    .nav-links a{color:var(--muted);font-weight:500;}
    .nav-links a:hover{color:var(--ink);text-decoration:none;}
    .cta-box{background:var(--seal-soft);border:1px solid var(--seal-border);border-left:3px solid var(--seal);border-radius:6px;padding:18px 22px;margin:28px 0;}
    .cta-box strong{color:var(--ink);}
    .btn{display:inline-flex;align-items:center;gap:6px;background:var(--btn-bg);color:var(--btn-fg);font-weight:600;font-size:13.5px;padding:9px 16px;border-radius:5px;margin-top:8px;text-decoration:none;border:1px solid transparent;cursor:pointer;}
    .btn:hover{opacity:0.9;color:var(--btn-fg);text-decoration:none;}
    .btn-seal{background:var(--seal);color:#fcfbf8;}
    .btn-seal:hover{background:var(--seal-hover);color:#ffffff;}
    .card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:20px 22px;margin:18px 0;}
    code,pre{font-family:'IBM Plex Mono',ui-monospace,Consolas,monospace;font-size:0.9em;}
    pre{background:var(--console);border:1px solid var(--border);border-radius:6px;padding:15px 16px;overflow-x:auto;font-size:12.5px;color:var(--console-text);line-height:1.6;}
    .pill{display:inline-block;font-size:10.5px;font-weight:600;padding:2px 7px;border-radius:3px;font-family:'IBM Plex Mono',monospace;margin-right:6px;text-transform:uppercase;letter-spacing:0.04em;border:1px solid var(--border);}
    .pill.error{background:var(--red-soft);color:var(--red);border-color:var(--red);}
    .pill.warning{background:var(--amber-soft);color:var(--amber);border-color:var(--amber);}
    .pill.auto{background:var(--ok-soft);color:var(--ok);border-color:var(--ok);}
    .pill.neutral{background:var(--surface2);color:var(--muted);}
    table{width:100%;border-collapse:collapse;font-size:13.5px;background:var(--surface);border:1px solid var(--border);}
    th,td{border-bottom:1px solid var(--border);padding:10px 12px;text-align:left;}
    th{background:var(--surface2);font-family:'IBM Plex Mono',monospace;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted);}
    h1{font-size:clamp(24px,3.2vw,34px);line-height:1.15;letter-spacing:-0.025em;color:var(--ink);margin:14px 0 12px;}
    h2{font-size:18.5px;letter-spacing:-0.015em;color:var(--ink);margin-top:28px;border-bottom:1px solid var(--border);padding-bottom:7px;}
    .input{width:100%;padding:9px 11px;border-radius:5px;border:1px solid var(--border-strong);background:var(--input);color:var(--ink);font-size:13.5px;}
    .input-mono{font-family:'IBM Plex Mono',monospace;}
    @media(max-width:860px){.wrap{border-left:none;border-right:none;padding:20px 16px 52px;}}
  </style>
</head>
<body>
  <header>
    <div class="nav">
      <a class="brand" href="/">
        <svg width="22" height="22" viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <rect width="32" height="32" rx="6" fill="#141518"/>
          <path d="M11.1 5.6H20.9L26.4 11.1V20.9L20.9 26.4H11.1L5.6 20.9V11.1L11.1 5.6Z" stroke="#F4F3EE" stroke-width="1.6"/>
          <path d="M13.1 10.6H18.9L21.4 13.1V18.9L18.9 21.4H13.1L10.6 18.9V13.1L13.1 10.6Z" stroke="#D45D39" stroke-width="1.6"/>
          <rect x="14.5" y="14.5" width="3" height="3" fill="#F4F3EE"/>
        </svg>
        AnnexSeal
      </a>
      <div class="nav-links">
        <a href="/#workbench">Workbench</a>
        <a href="/rules/">26 BSI Rules</a>
        <a href="/guides/">CRA &amp; ENISA Guides</a>
        <a href="/kev/">KEV Playbooks</a>
        <a href="/#pricing">Pricing</a>
      </div>
    </div>
  </header>
  <main class="wrap">
    ${bodyHtml}
    ${
      hideCta
        ? ''
        : `<div class="cta-box">
      <strong>Fix this offline with 0 bytes uploaded to any cloud SaaS</strong>
      <p style="margin:6px 0 10px;color:var(--muted);font-size:14px">Drop your CycloneDX or SPDX SBOM into AnnexSeal&apos;s CSP-locked browser workbench or run <code>npx annexseal heal</code> locally inside air-gapped CI/CD.</p>
      <a class="btn btn-seal" href="/#workbench">Launch Zero-Egress Auto-Healer →</a>
    </div>`
    }
    <footer style="margin-top:40px;padding-top:18px;border-top:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;font-size:12.5px;color:var(--muted);font-family:'IBM Plex Mono',monospace">
      <span>AnnexSeal · Zero-Egress EU CRA &amp; BSI v2.1.0 Workbench</span>
      <span style="display:flex;gap:14px;flex-wrap:wrap">
        <a href="/claim/">Claim License</a>
        <a href="/terms/">Terms</a>
        <a href="/privacy/">Privacy</a>
        <a href="/refund/">Refunds</a>
        <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a>
      </span>
    </footer>
  </main>
</body>
</html>`;
}

const sitemapUrls = [`${SITE}/`, `${SITE}/rules/`, `${SITE}/guides/`, `${SITE}/kev/`];

// 1. Master Rules Hub + 26 Individual Rule Pages (+ short rule-ID canonical aliases)
const ruleRows = BSI_CRA_RULES.map(
  (r) => `<tr>
    <td><a href="/rules/${r.slug}/"><code>${esc(r.id)}</code></a></td>
    <td><span class="pill ${r.severity}">${esc(r.severity.toUpperCase())}</span></td>
    <td>${esc(r.specRef)}</td>
    <td><a href="/rules/${r.slug}/">${esc(r.title)}</a></td>
    <td>${r.autoFixable ? '<span class="pill auto">Auto-Healable</span>' : 'VEX / Manual'}</td>
  </tr>`,
).join('\n');

writePage(
  'rules/index.html',
  renderShell({
    title: 'All 26 BSI TR-03183-2 v2.1.0 & EU CRA SBOM Validation Rules',
    description:
      'Complete engineering catalog of BSI TR-03183-2 v2.1.0 and EU Cyber Resilience Act (CRA) SBOM validation rules with CycloneDX 1.6 and SPDX 3.0.1 JSON paths and deterministic CLI auto-healing commands.',
    canonicalPath: '/rules/',
    bodyHtml: `
      <h1>BSI TR-03183-2 v2.1.0 &amp; EU CRA Validation Rule Reference</h1>
      <p style="color:var(--muted)">Every rule enforced offline by AnnexSeal&apos;s browser workbench, CLI, and GitHub Action — mapped to exact CycloneDX 1.6 and SPDX 3.0.1 paths.</p>
      <table>
        <thead><tr><th>Rule ID</th><th>Severity</th><th>Spec Section</th><th>Title</th><th>Fix Mode</th></tr></thead>
        <tbody>${ruleRows}</tbody>
      </table>
    `,
    jsonLd: {
      '@context': 'https://schema.org',
      '@type': 'TechArticle',
      headline: 'All 26 BSI TR-03183-2 v2.1.0 & EU CRA SBOM Validation Rules',
      dateModified: TODAY,
    },
  }),
);

for (const rule of BSI_CRA_RULES) {
  const canonicalPath = `/rules/${rule.slug}/`;
  sitemapUrls.push(`${SITE}${canonicalPath}`);

  const ruleHtml = renderShell({
    title: `${rule.id}: ${rule.title}`,
    description: `${rule.summary} Fix ${rule.id} (${rule.specRef}) deterministically offline in CycloneDX 1.6 and SPDX 3.0.1 with AnnexSeal.`,
    canonicalPath,
    bodyHtml: `
      <div style="margin-bottom:8px">
        <a href="/rules/">← All 26 BSI &amp; CRA Rules</a>
      </div>
      <div>
        <span class="pill ${rule.severity}">${esc(rule.severity.toUpperCase())}</span>
        ${rule.autoFixable ? '<span class="pill auto">Deterministic Auto-Heal Supported</span>' : ''}
        <span class="pill neutral">${esc(rule.specRef)}</span>
      </div>
      <h1><code>${esc(rule.id)}</code> — ${esc(rule.title)}</h1>
      <div class="card">
        <h2 style="margin-top:0">Why This Fails EU CRA / BSI Audits</h2>
        <p>${esc(rule.summary)}</p>
        <h2>Schema Field Locations</h2>
        <table>
          <tr><th>Standard</th><th>Target Path</th></tr>
          <tr><td>CycloneDX 1.6 JSON</td><td><code>${esc(rule.cyclonedxPath)}</code></td></tr>
          <tr><td>SPDX 3.0.1 JSON-LD</td><td><code>${esc(rule.spdx3Path)}</code></td></tr>
        </table>
        <h2>Deterministic Remediation</h2>
        <p>${esc(rule.remediation)}</p>
        <h2>Fix Offline in 1 Command (Zero Uploads)</h2>
        <pre>npx annexseal validate sbom.json --fail-on-error
npx annexseal heal sbom.json --lockfile package-lock.json --supplier "Your Corp GmbH" --email psirt@example.eu -o sbom-bsi-1.6.json</pre>
      </div>
    `,
    jsonLd: {
      '@context': 'https://schema.org',
      '@type': 'TechArticle',
      headline: `${rule.id}: ${rule.title}`,
      description: rule.summary,
      dateModified: TODAY,
    },
  });

  writePage(`rules/${rule.slug}/index.html`, ruleHtml);
  // Also serve short /rules/bsi-comp-010/ URL with canonical pointing to full slug
  writePage(`rules/${rule.id.toLowerCase()}/index.html`, ruleHtml);
}

// 2. 14 Deep Programmatic Technical Guides
const GUIDES = [
  {
    slug: 'bsi-tr-03183-2-v2-1-0-checklist',
    title: 'BSI TR-03183-2 v2.1.0 SBOM Compliance Checklist (CycloneDX 1.6 & SPDX 3.0.1)',
    description:
      'Complete field-by-field engineering checklist for BSI TR-03183-2 v2.1.0: mandatory SHA-512 digests, bsi:component:filename, deployable distribution URIs, and recursive dependency graphs.',
    h2: 'What Changed in BSI TR-03183-2 v2.1.0',
    bullets: [
      'Minimum supported schemas tightened to CycloneDX >= 1.6 and SPDX >= 3.0.1 (SPDX 2.3 and CycloneDX 1.4/1.5 fail).',
      'Mandatory SHA-512 hash value of the deployable component (SHA-256 alone no longer passes strict v2.1.0 checks).',
      'Mandatory actual deployed filename (bsi:component:filename) plus executable, archive, and structured classification properties.',
      'Elevated deployable distribution URI and original declared license identifiers to mandatory checks.',
      'Recursive dependency graph required through the scope of delivery down to the first external component.',
    ],
    cli: 'npx annexseal validate sbom.json --profile bsi-tr-03183-2-v2.1 --format sarif -o bsi.sarif',
  },
  {
    slug: 'cyclonedx-1-4-1-5-to-1-6-upgrade',
    title: 'Upgrade CycloneDX 1.4 / 1.5 SBOMs to Strict BSI v2.1.0 CycloneDX 1.6 Offline',
    description:
      'How to upgrade legacy Syft, Trivy, or cdxgen CycloneDX 1.4 and 1.5 SBOMs to CycloneDX 1.6 without uploading proprietary component inventories to cloud platforms.',
    h2: 'Breaking Schema Differences Between CycloneDX 1.4/1.5 and 1.6',
    bullets: [
      'Replaces deprecated metadata.tools legacy array with CycloneDX 1.6 metadata.tools.components[].',
      'Enforces valid urn:uuid:<v4> serialNumber and UTC RFC 3339 timestamps.',
      'Normalizes free-text licenses (e.g. "Apache 2.0", "MIT License") into strict SPDX IDs.',
      'Disambiguates colliding bom-ref IDs and prunes orphaned dependencies[].dependsOn targets.',
    ],
    cli: 'npx annexseal heal legacy-1.4.json --to cyclonedx-1.6 --lockfile package-lock.json -o healed-1.6.json',
  },
  {
    slug: 'spdx-2-3-to-spdx-3-0-1-migration',
    title: 'Migrate Deprecated SPDX 2.3 JSON to SPDX 3.0.1 JSON-LD for EU CRA',
    description:
      'BSI TR-03183-2 v2.1.0 deprecates SPDX 2.x. Convert Yocto, Buildroot, and legacy SPDX 2.3 JSON documents into valid SPDX 3.0.1 JSON-LD @graph bundles offline.',
    h2: 'SPDX 2.3 to SPDX 3.0.1 JSON-LD Mapping',
    bullets: [
      'Wraps document entities inside @context (spdx-context.jsonld) and @graph.',
      'Maps packages[] to software_Package nodes with software_packageVersion, software_packageUrl, and verifiedUsing SHA-512 Hash nodes.',
      'Converts licenseDeclared strings into simplelicensing_LicenseExpression nodes linked via hasDeclaredLicense Relationship edges.',
      'Maps DEPENDS_ON relationships into SPDX 3.0.1 Relationship nodes anchored to SpdxDocument.rootElement.',
    ],
    cli: 'npx annexseal heal legacy-spdx-2.3.json --to spdx-3.0.1 -o sbom-spdx-3.0.1.jsonld',
  },
  {
    slug: 'cyclonedx-1-6-to-spdx-3-0-1-converter',
    title: 'Lossless Bidirectional CycloneDX 1.6 ↔ SPDX 3.0.1 Converter (Air-Gapped)',
    description:
      'Convert enterprise SBOMs deterministically between CycloneDX 1.6 JSON and SPDX 3.0.1 JSON-LD while preserving PURLs, SHA-512 hashes, suppliers, and BSI properties.',
    h2: 'Why Enterprise OEMs Need Dual-Format SBOM Delivery',
    bullets: [
      'Security pipelines prefer CycloneDX 1.6 for VEX integration; European automotive and industrial buyers frequently mandate SPDX 3.0.1 JSON-LD.',
      'AnnexSeal parses both into one canonical graph and emits both formats simultaneously inside every signed 10-year Annex VII archive.',
    ],
    cli: 'npx annexseal convert sbom-1.6.json --to spdx-3.0.1 -o sbom-3.0.1.jsonld',
  },
  {
    slug: 'bsi-sha512-hash-from-package-lock',
    title: 'Populate Mandatory BSI TR-03183-2 SHA-512 Hashes From package-lock.json',
    description:
      'Decode real npm SRI sha512-... integrity fields directly from package-lock.json into 128-character hex SHA-512 CycloneDX 1.6 / SPDX 3.0.1 component hashes offline.',
    h2: 'Zero-Network Real SHA-512 Enrichment',
    bullets: [
      'Standard npm package-lock.json (v2 & v3) already embeds verified base64 SRI sha512-... hashes for every installed tarball.',
      'AnnexSeal decodes each base64 digest into exact 128-char hex SHA-512 and pairs it with the resolved distribution tarball URI and filename.',
      'For native binaries, C/C++ firmware, and JARs, pass --artifacts-dir ./dist to hash actual build artifacts with SHA-512 locally.',
    ],
    cli: 'npx annexseal heal sbom.json --lockfile package-lock.json --artifacts-dir ./dist -o sbom-bsi.json',
  },
  {
    slug: 'eu-cra-annex-vii-technical-file',
    title: 'EU CRA Annex VII Technical Documentation: 8 Mandatory Sections & 10-Year Seal',
    description:
      'Complete engineering guide to compiling and cryptographically sealing the 10-year EU Cyber Resilience Act Annex VII Technical Documentation archive before Dec 11, 2027.',
    h2: 'All 8 Statutory Annex VII Contents',
    bullets: [
      '§1 General product description, intended purpose, software/firmware versions, and Annex II user instructions.',
      '§2 Design, production, and Coordinated Vulnerability Disclosure (CVD) + secure update processes.',
      '§3 Cybersecurity risk assessment under Art. 13(2) mapped to Annex I Part I.',
      '§4 Support period rationale (minimum 5 years / 60 months under Art. 13(8)).',
      '§5 Applied harmonised standards and technical specifications (BSI TR-03183-2 v2.1.0).',
      '§6 Automated conformity test reports (JSON, SARIF 2.1.0, and Auditor HTML/PDF).',
      '§7 Formal EU Declaration of Conformity (CRA Annex V).',
      '§8 Machine-readable SBOM (CycloneDX 1.6 + SPDX 3.0.1) + VEX statements sealed with Ed25519 MANIFEST.sig for 10-year tamper-evident retention.',
    ],
    cli: 'npx annexseal pack sbom.json --manufacturer "Your Corp GmbH" --address "Berlin, DE" --email psirt@example.eu -o annex-vii.zip',
  },
  {
    slug: 'enisa-srp-24h-early-warning-guide',
    title: 'ENISA CRA Single Reporting Platform (SRP) 24-Hour Early Warning Guide (No API)',
    description:
      'ENISA SRP (portal.cra-srp.enisa.europa.eu) launched Sep 11, 2026 with manual EU Login web forms only. Prepare copy-paste 24-hour Early Warning dossiers directly from your SBOM.',
    h2: 'Surviving the 24-Hour Clock Without a Submission API',
    bullets: [
      'Article 14(2)(a) requires submitting an Early Warning within 24 hours of awareness of an actively exploited vulnerability.',
      'Because ENISA SRP currently provides no REST/CSAF upload API, PSIRT teams must copy structured data into the EU Login MFA portal manually.',
      'AnnexSeal computes exact UTC statutory deadlines and pre-fills all SRP header, product, CVE, PURL, and CSIRT routing fields offline.',
    ],
    cli: 'npx annexseal enisa-dossier --stage 24h-early-warning --manufacturer "Your Corp" --product gateway --version 2.4.1 --cve CVE-2024-3094 -o enisa-24h.md',
  },
  {
    slug: 'enisa-srp-72h-14d-reporting-workflow',
    title: 'ENISA SRP 72-Hour Notification & 14-Day Final Report Workflow',
    description:
      'Map CVSS severity, exploitation indicators, user mitigation guidance, and patch release timestamps across Stage 2 (72h) and Stage 3 (14d) CRA Art. 14 filings.',
    h2: 'Multi-Stage CRA Art. 14 Escalation Cadence',
    bullets: [
      'Stage 1 (24h): Establish awareness timestamp, affected Member States, and coordinator CSIRT routing.',
      'Stage 2 (72h): Add CVSS severity score, affected SBOM component PURLs, and initial technical exploitation assessment.',
      'Stage 3 (14d post-patch / 1mo post-incident): Deliver root-cause analysis, patch distribution URL, and corrective action closure.',
    ],
    cli: 'npx annexseal enisa-dossier --stage 72h-notification --manufacturer "Your Corp" --product gateway --version 2.4.1 --cve CVE-2024-3094 -o enisa-72h.md',
  },
  {
    slug: 'air-gapped-openvex-csaf-2-0-triage',
    title: 'Air-Gapped OpenVEX v0.2.0 & CSAF 2.0 VEX Triage for Embedded & OT OEMs',
    description:
      'Document why flagged CISA KEV or critical CVEs are not reachable in shipped firmware using deterministic OpenVEX v0.2.0 and CSAF 2.0 VEX files with zero cloud SaaS exposure.',
    h2: 'Proving Non-Exploitability to EU Market Surveillance',
    bullets: [
      'Eliminates false-positive CI/CD build blocks with standard VEX justifications (vulnerable_code_not_in_execute_path, component_not_present, inline_mitigations_already_exist).',
      'Runs against an offline CISA KEV + curated OSV index (extendable via --kev-db) with zero outbound network queries.',
    ],
    cli: 'npx annexseal vex sbom.json --format openvex -o vex-openvex.json',
  },
  {
    slug: 'cra-sbom-github-actions-ci-gate',
    title: 'Enforce BSI TR-03183-2 v2.1.0 & SARIF Code Scanning Gates in GitHub Actions',
    description:
      'Drop-in GitHub Action workflow to fail non-compliant PRs, upload SARIF 2.1.0 findings to GitHub Security, auto-heal release SBOMs, and archive signed Annex VII ZIPs.',
    h2: 'Zero-Egress CI/CD Integration',
    bullets: [
      'Runs completely inside your GitHub Runner using offline Ed25519 license verification.',
      'Outputs SARIF 2.1.0 directly compatible with github/codeql-action/upload-sarif@v3.',
      'Publishes tamper-evident 10-year Annex VII release bundles on every tagged release.',
    ],
    cli: 'npx annexseal validate dist/sbom.json --format sarif -o annexseal.sarif --fail-on-error',
  },
  {
    slug: 'yocto-buildroot-firmware-cra-sbom',
    title: 'Fix Yocto & Buildroot Embedded Linux SBOMs for EU CRA & BSI v2.1.0',
    description:
      'Remediate Yocto Project SPDX 2.3 and Buildroot CycloneDX exports missing SHA-512 digests, supplier URLs, and BusyBox/OpenSSL/zlib VEX justifications.',
    h2: 'Bridging Embedded Firmware Builds to CRA Compliance',
    bullets: [
      'Auto-upgrades Yocto SPDX 2.3 exports to SPDX 3.0.1 JSON-LD or CycloneDX 1.6.',
      'Hashes local rootfs/binary outputs via --artifacts-dir to satisfy BSI §5.3.2 SHA-512.',
      'Flags embedded C/C++ KEVs (BusyBox, OpenSSL, zlib, curl, expat, xz, glibc, OpenSSH) completely offline.',
    ],
    cli: 'npx annexseal heal yocto-spdx-2.3.json --to spdx-3.0.1 --artifacts-dir ./deploy/images -o firmware-spdx-3.0.1.jsonld',
  },
  {
    slug: 'rust-cargo-lock-eu-cra-sbom',
    title: 'Enrich Rust Cargo.lock SBOMs for BSI TR-03183-2 v2.1.0 & EU CRA',
    description:
      'Extract exact crate versions, crates.io download URIs, and pkg:cargo/ PURLs from Cargo.lock to heal Rust SBOMs offline.',
    h2: 'Deterministic Rust Supply-Chain Enrichment',
    bullets: [
      'Parses Cargo.lock [[package]] blocks deterministically without invoking cargo or touching crates.io.',
      'Synthesizes canonical pkg:cargo/<name>@<version> PURLs, .crate filenames, and crates.io distribution URIs.',
    ],
    cli: 'npx annexseal heal rust-sbom.json --lockfile Cargo.lock -o rust-bsi-1.6.json',
  },
  {
    slug: 'golang-go-sum-eu-cra-sbom',
    title: 'Enrich Go Module (go.sum) SBOMs for EU CRA & BSI TR-03183-2 v2.1.0',
    description:
      'Cross-reference go.sum modules against CycloneDX or SPDX SBOMs to populate proxy.golang.org distribution URIs, PURLs, and flag Go KEVs like HTTP/2 Rapid Reset.',
    h2: 'Air-Gapped Go Compliance Pipelines',
    bullets: [
      'Parses go.sum entries into pkg:golang/<module>@v<version> and proxy.golang.org download locators.',
      'Detects high-impact Go CVEs (CVE-2023-44487 golang.org/x/net, CVE-2024-45337 golang.org/x/crypto) offline.',
    ],
    cli: 'npx annexseal heal go-sbom.json --lockfile go.sum -o go-bsi-1.6.json',
  },
  {
    slug: 'python-requirements-maven-pom-cra-sbom',
    title: 'Enrich Python (requirements.txt) & Java (pom.xml) SBOMs for BSI v2.1.0',
    description:
      'Extract pip --hash=sha512 digests and Maven Central JAR coordinates from requirements.txt and pom.xml to auto-heal Python & JVM SBOMs offline.',
    h2: 'Multi-Ecosystem Lockfile SHA-512 & URI Recovery',
    bullets: [
      'Extracts native --hash=sha512:... lines directly from hashed requirements.txt files.',
      'Resolves Maven groupId:artifactId:version coordinates into canonical pkg:maven/ PURLs and repo1.maven.org JAR URIs.',
    ],
    cli: 'npx annexseal heal app-sbom.json --lockfile requirements.txt -o app-bsi-1.6.json',
  },
  {
    slug: 'offline-sbom-diff-copyleft-kev-drift',
    title: 'Offline SBOM Release Diff: Catch Version Bumps, Copyleft Escalations & New CISA KEVs',
    description:
      'Compare v1 vs v2 CycloneDX or SPDX SBOMs completely offline in CI/CD or browser to detect MIT-to-AGPL license escalations, newly introduced KEVs, and BSI score drift.',
    h2: 'Why Every Release Pipeline Needs a Deterministic SBOM Diff Gate',
    bullets: [
      'Detects added, removed, upgraded, and downgraded components even across heterogeneous formats (CycloneDX JSON/XML vs SPDX 2.3/3.0.1/Tag-Value).',
      'Automatically flags copyleft license escalations (e.g., MIT → AGPL-3.0-only or Apache-2.0 → SSPL-1.0) before shipping proprietary firmware.',
      'Outputs PR-ready Markdown diff summaries and non-zero CI exit codes via --fail-on-new-kev and --fail-on-copyleft.',
    ],
    cli: 'npx annexseal diff release-v1.json release-v2.json --format markdown --fail-on-new-kev --fail-on-copyleft',
  },
  {
    slug: 'merge-multiple-sboms-deduplicate-purl',
    title: 'Merge Multiple SBOMs (Firmware + Backend + Mobile) With PURL Deduplication Offline',
    description:
      'Combine 2 to N CycloneDX JSON/XML and SPDX 2.3/3.0.1/Tag-Value SBOMs into one unified commercial product SBOM with deduplicated PURLs and rewritten dependency graphs.',
    h2: 'Unified EU CRA Product SBOM Assembly Without Cloud SaaS',
    bullets: [
      'Ingests heterogeneous subsystem SBOMs (Yocto firmware SPDX, Go backend CycloneDX XML, web UI npm CycloneDX JSON) in one command.',
      'Deduplicates shared components by canonical PURL while preserving and unioning SHA-512 hashes, licenses, and external references.',
      'Rewrites colliding bom-ref IDs and preserves full recursive dependency graphs under a single commercial product root.',
    ],
    cli: 'npx annexseal merge firmware.spdx backend.xml ui.json --product "EdgeSuite" --version 3.0.0 -o unified-cdx-1.6.json',
  },
  {
    slug: 'eu-cra-annex-iii-annex-iv-product-classifier',
    title: 'EU CRA Annex III (Class I & II) & Annex IV Critical Product Classifier Guide',
    description:
      'Interactive guide and CLI classifier for Regulation (EU) 2024/2847 Annex III & IV: determine if your product uses Module A self-assessment or requires a Notified Body.',
    h2: 'Mapping Products to EU CRA Conformity Assessment Modules (Art. 32)',
    bullets: [
      'Default products (~90% of software/hardware): Eligible for internal control self-assessment (Module A) with full Annex VII archive.',
      'Important Class I (IAM, browsers, password managers, SIEM, OS, routers, industrial controllers): Module A permitted only when harmonised standards are applied in full.',
      'Important Class II (hypervisors, container runtimes, firewalls, IDS/IPS, tamper-resistant MCUs) & Critical Annex IV (HSMs, smartcards): Mandatory third-party Notified Body or EUCC certification.',
    ],
    cli: 'npx annexseal classify --category annex-iii-c2-firewalls-ids',
  },
  {
    slug: 'us-fda-510k-medtech-sbom-validator',
    title: 'US FDA 510(k) Premarket Cybersecurity SBOM Validator & End-of-Support Gate',
    description:
      'Validate medical device SBOMs offline against US FDA Premarket Cybersecurity Guidance: mandatory End-of-Support (EoS) dates, SHA-256/512 integrity hashes, and CISA KEV assessment.',
    h2: 'Single Air-Gapped Tool for Dual EU CRA + US FDA 510(k) MedTech Submissions',
    bullets: [
      'Enforces mandatory End-of-Support (EoS) declaration as a hard error under the us-fda-510k validation profile.',
      'Verifies component cryptographic integrity hashes (SHA-256 or SHA-512), PURL/CPE identifiers, and Coordinated Vulnerability Disclosure contacts.',
      'Cross-checks shipped software components against all official offline CISA KEV entries with zero cloud exposure of regulated device BOMs.',
    ],
    cli: 'npx annexseal validate medtech-sbom.json --profile us-fda-510k --format sarif -o fda-510k.sarif --fail-on-error',
  },
  {
    slug: 'cisa-2025-sbom-minimum-elements-validator',
    title: 'CISA 2025 SBOM Minimum Elements Offline Validator & Auto-Healer',
    description:
      'Verify US federal and enterprise software supply-chain SBOMs against CISA 2025 Minimum Elements (component hashes, licenses, dependency relationships, tooling, and timestamps).',
    h2: 'Enforcing CISA 2025 Minimum Elements Locally in CI/CD',
    bullets: [
      'Validates author/creator contact, ISO 8601 UTC timestamp, component supplier, version, PURL/CPE, SHA-256/512 hashes, licenses, and dependency edges.',
      'Auto-heals missing fields from 11 ecosystem lockfiles and emits compliant CycloneDX 1.6 or SPDX 3.0.1 JSON-LD.',
    ],
    cli: 'npx annexseal validate sbom.json --profile cisa-2025-min --fail-on-error',
  },
  {
    slug: 'cyclonedx-xml-to-1-6-json-converter',
    title: 'Convert Legacy CycloneDX XML (1.4 / 1.5) to Strict BSI v2.1.0 CycloneDX 1.6 JSON',
    description:
      'Zero-dependency CycloneDX XML parser and offline upgrader for Maven, Gradle, .NET, and C/C++ SBOM pipelines migrating to BSI TR-03183-2 v2.1.0.',
    h2: 'Upgrading Enterprise Maven & .NET XML SBOMs Offline',
    bullets: [
      'Parses CycloneDX 1.4, 1.5, and 1.6 XML documents including nested components, hashes, licenses, externalReferences, and dependency graphs.',
      'Auto-heals missing BSI v2.1.0 metadata and emits strict CycloneDX 1.6 JSON or SPDX 3.0.1 JSON-LD with zero external cloud calls.',
    ],
    cli: 'npx annexseal heal bom.xml --to cyclonedx-1.6 --lockfile pom.xml -o bom-bsi-1.6.json',
  },
  {
    slug: 'spdx-tag-value-to-spdx-3-0-1-converter',
    title: 'Convert SPDX 2.2 / 2.3 Tag-Value (.spdx) Files to SPDX 3.0.1 JSON-LD & CycloneDX 1.6',
    description:
      'Parse Yocto, BitBake, and C/C++ SPDX Tag-Value (.spdx) text files completely offline and convert them to strict BSI TR-03183-2 v2.1.0 SPDX 3.0.1 JSON-LD.',
    h2: 'Modernizing Legacy .spdx Tag-Value Firmware Exports',
    bullets: [
      'Extracts PackageName, SPDXID, PackageVersion, PackageChecksum, PackageLicenseDeclared, ExternalRef PURLs, and Relationship DEPENDS_ON edges.',
      'Losslessly converts deprecated .spdx files into BSI-compliant SPDX 3.0.1 JSON-LD or CycloneDX 1.6 JSON.',
    ],
    cli: 'npx annexseal convert yocto-image.spdx --to spdx-3.0.1 -o yocto-spdx-3.0.1.jsonld',
  },
  {
    slug: 'pnpm-lock-yarn-lock-sha512-sbom-enrichment',
    title: 'Decode Real SHA-512 Hashes From pnpm-lock.yaml & yarn.lock for BSI TR-03183-2',
    description:
      'Automatically extract verified SRI sha512 integrity digests from pnpm-lock.yaml (v6/v9) and yarn.lock (v1/Berry) into CycloneDX 1.6 and SPDX 3.0.1 SBOMs offline.',
    h2: 'Monorepo JavaScript & TypeScript BSI §5.3.2 SHA-512 Compliance',
    bullets: [
      'Parses pnpm-lock.yaml resolution integrity fields and yarn.lock integrity lines with zero registry fetches.',
      'Converts base64 SRI hashes into canonical 128-character hex SHA-512 digests paired with npm tarball distribution URIs.',
    ],
    cli: 'npx annexseal heal sbom.json --lockfile pnpm-lock.yaml -o sbom-bsi-1.6.json',
  },
  {
    slug: 'python-poetry-uv-php-composer-dotnet-sbom-lockfiles',
    title: 'Enrich Poetry (poetry.lock), uv (uv.lock), Composer, Ruby & .NET Lockfiles Into CRA SBOMs',
    description:
      'Auto-heal Python, PHP, Ruby, and .NET SBOMs using native lockfiles (poetry.lock, uv.lock, composer.lock, Gemfile.lock, packages.lock.json) completely offline.',
    h2: '11 Supported Ecosystems in One Deterministic Lockfile Engine',
    bullets: [
      'Auto-detects package-lock.json, pnpm-lock.yaml, yarn.lock, Cargo.lock, go.sum, requirements.txt, poetry.lock, uv.lock, pom.xml, composer.lock, Gemfile.lock, and NuGet packages.lock.json.',
      'Extracts SHA-512 hashes, canonical PURLs, and upstream distribution URIs with zero network calls.',
    ],
    cli: 'npx annexseal heal sbom.json --lockfile uv.lock -o sbom-bsi-1.6.json',
  },
  {
    slug: 'copyleft-license-policy-gate-gpl-agpl-sspl',
    title: 'Offline Copyleft & Restricted License CI Gate (GPL, AGPL, LGPL, SSPL & BUSL)',
    description:
      'Block strong copyleft (AGPL-3.0, GPL-3.0), weak copyleft (LGPL, MPL), source-available (SSPL, BUSL), and unknown NOASSERTION dependencies offline in CI/CD.',
    h2: 'Prevent Viral License Contamination Before Shipping Proprietary Firmware',
    bullets: [
      'Classifies every SBOM component into permissive, weak-copyleft, strong-copyleft, source-available, or unknown (with dual-license OR resolution).',
      'Supports custom --deny and --allow SPDX lists alongside boolean --block-strong-copyleft and --block-source-available CI flags.',
    ],
    cli: 'npx annexseal licenses sbom.json --block-strong-copyleft --block-source-available --block-unknown',
  },
  {
    slug: 'browser-local-binary-sha512-sbom-hasher',
    title: 'Browser-Local Binary Artifact SHA-512 Hasher for BSI TR-03183-2 §5.3.2 (Zero Uploads)',
    description:
      'Compute real SHA-512 hashes for firmware .bin, .elf, .jar, .tgz, and .whl artifacts inside an isolated CSP connect-src none Web Worker with 0 bytes uploaded.',
    h2: 'Cryptographically Verifiable Component Digests Without Touching Cloud Servers',
    bullets: [
      'Drop compiled release binaries directly into AnnexSeal Workbench or pass --artifacts-dir ./dist in the CLI.',
      'Replaces metadata placeholders with real 128-hex SHA-512 binary digests required by BSI TR-03183-2 v2.1.0 §5.3.2.',
    ],
    cli: 'npx annexseal heal firmware-sbom.json --artifacts-dir ./build/deploy -o firmware-bsi-1.6.json',
  },
  {
    slug: 'full-offline-cisa-kev-catalog-air-gapped-scanner',
    title: 'Air-Gapped 1,800+ CVE Official CISA KEV Scanner for EU CRA Article 14 Compliance',
    description:
      'Scan SBOMs against the entire bundled official CISA Known Exploited Vulnerabilities catalog plus curated exact-semver rules with zero internet connectivity.',
    h2: 'Complete Offline KEV Coverage for Defense, OT & Air-Gapped Environments',
    bullets: [
      `Bundles all ${CISA_KEV_TOTAL_COUNT.toLocaleString()} official CISA KEV entries directly inside @annexseal/core alongside curated exact-semver OSS/embedded rules.`,
      'Separates exact-semver CI blockers from catalog product advisories so modern patched versions never suffer false-positive pipeline breaks.',
      'Refreshed weekly via automated GitHub Actions and extendable with custom --kev-db JSON snapshots.',
    ],
    cli: 'npx annexseal validate sbom.json --profile bsi-tr-03183-2-v2.1 --fail-on-error',
  },
  {
    slug: 'sbom-converter-spdx-2-3-xml-to-cyclonedx-1-6',
    title: 'Universal Offline SBOM Converter: CycloneDX XML/1.4/1.5 & SPDX 2.3/TV ↔ 1.6 / 3.0.1',
    description:
      'Convert any enterprise SBOM format (CycloneDX JSON/XML, SPDX 2.3 JSON, SPDX Tag-Value, SPDX 3.0.1 JSON-LD) cleanly offline without losing PURLs, hashes, or dependencies.',
    h2: 'One Canonical Graph Across All Major SBOM Formats',
    bullets: [
      'Eliminates brittle bash/jq scripts when OEM customers demand SPDX 3.0.1 JSON-LD while internal scanners emit CycloneDX 1.4 XML or SPDX Tag-Value.',
      'Preserves component hashes, supplier metadata, declared licenses, and recursive dependency relationships losslessly.',
    ],
    cli: 'npx annexseal convert legacy-bom.xml --to spdx-3.0.1 -o customer-spdx-3.0.1.jsonld',
  },
  {
    slug: 'eu-cra-notified-body-vs-self-assessment-module-a',
    title: 'EU CRA Module A Self-Assessment vs Notified Body (Module B+C / H): Engineering Checklist',
    description:
      'Practical engineering guide to EU CRA Article 32 conformity routes: when Module A self-assessment applies, when harmonised standards unlock Class I self-assessment, and how Annex VII fits.',
    h2: 'Preparing Audit-Ready Technical Documentation for Both Routes',
    bullets: [
      'Every product under the EU CRA — whether Module A self-assessed or Class II/Critical Notified Body audited — requires a compliant Annex VII technical file retained for 10 years.',
      'AnnexSeal links product risk classification directly into the Ed25519-signed Annex VII bundle, Declaration of Conformity (Annex V), and Auditor HTML report.',
    ],
    cli: 'npx annexseal classify --category annex-iii-c1-iot-industrial',
  },
];

const guideLinks = GUIDES.map(
  (g) => `<li><a href="/guides/${g.slug}/"><strong>${esc(g.title)}</strong></a><br/><span style="color:var(--muted);font-size:13px">${esc(g.description)}</span></li>`,
).join('\n');

writePage(
  'guides/index.html',
  renderShell({
    title: 'EU CRA, BSI TR-03183-2 v2.1.0 & ENISA SRP Engineering Guides',
    description:
      'Practical air-gapped DevSecOps guides for EU Cyber Resilience Act SBOM auto-healing, SPDX 3.0.1 conversion, ENISA SRP 24h/72h/14d reporting, and 10-year Annex VII sealing.',
    canonicalPath: '/guides/',
    bodyHtml: `<h1>EU CRA &amp; BSI TR-03183-2 v2.1.0 Engineering Guides</h1><ul style="line-height:1.9">${guideLinks}</ul>`,
  }),
);

for (const g of GUIDES) {
  const canonicalPath = `/guides/${g.slug}/`;
  sitemapUrls.push(`${SITE}${canonicalPath}`);
  writePage(
    `guides/${g.slug}/index.html`,
    renderShell({
      title: g.title,
      description: g.description,
      canonicalPath,
      bodyHtml: `
        <div><a href="/guides/">← All CRA Engineering Guides</a></div>
        <h1>${esc(g.title)}</h1>
        <p style="color:var(--muted)">${esc(g.description)}</p>
        <div class="card">
          <h2 style="margin-top:0">${esc(g.h2)}</h2>
          <ul>${g.bullets.map((b) => `<li>${esc(b)}</li>`).join('')}</ul>
          <h2>Air-Gapped CLI Command</h2>
          <pre>${esc(g.cli)}</pre>
        </div>
      `,
      jsonLd: {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: g.title,
        description: g.description,
        dateModified: TODAY,
      },
    }),
  );
}

// 3. Offline CISA KEV & Critical CVE Triage Playbooks (all 28 built-in CVEs!)
const kevRows = BUILTIN_KEV_INDEX.map(
  (k) => `<tr>
    <td><a href="/kev/${k.cveId.toLowerCase()}/"><code>${esc(k.cveId)}</code></a></td>
    <td><code>${esc(k.packageName)}</code> (${esc(k.ecosystem)})</td>
    <td>${esc(k.affectedRange)}</td>
    <td><strong>${k.cvss}</strong> ${k.cisaKev ? '<span class="pill error">CISA KEV</span>' : ''}</td>
    <td>${esc(k.recommendedAction)}</td>
  </tr>`,
).join('\n');

writePage(
  'kev/index.html',
  renderShell({
    title: 'EU CRA Art. 14 Offline CISA KEV & Critical CVE VEX Playbooks',
    description:
      'Air-gapped vulnerability triage playbooks for EU Cyber Resilience Act Article 14: generate OpenVEX, CSAF 2.0, and ENISA SRP 24-hour Early Warnings for high-impact CVEs.',
    canonicalPath: '/kev/',
    bodyHtml: `
      <h1>Offline CISA KEV &amp; Critical CVE — EU CRA VEX Playbooks</h1>
      <p style="color:var(--muted)">Every vulnerability below is matched 100% offline inside AnnexSeal with zero network calls.</p>
      <table>
        <thead><tr><th>CVE</th><th>Package</th><th>Affected Range</th><th>CVSS</th><th>Recommended Action</th></tr></thead>
        <tbody>${kevRows}</tbody>
      </table>
    `,
  }),
);

for (const k of BUILTIN_KEV_INDEX) {
  const slug = k.cveId.toLowerCase();
  const canonicalPath = `/kev/${slug}/`;
  sitemapUrls.push(`${SITE}${canonicalPath}`);
  writePage(
    `kev/${slug}/index.html`,
    renderShell({
      title: `${k.cveId} (${k.packageName}) — EU CRA Art. 14 VEX & ENISA SRP Playbook`,
      description: `Check SBOMs offline for ${k.cveId} affecting ${k.packageName} (${k.affectedRange}), generate OpenVEX/CSAF 2.0 justification, or build an ENISA SRP 24h Early Warning.`,
      canonicalPath,
      bodyHtml: `
        <div><a href="/kev/">← All KEV &amp; CVE Playbooks</a></div>
        <div>
          <span class="pill error">CVSS ${k.cvss} (${esc(k.severity)})</span>
          ${k.cisaKev ? '<span class="pill error">CISA KEV — Actively Exploited</span>' : ''}
          <span class="pill auto">Offline Detection Built-In</span>
        </div>
        <h1><code>${esc(k.cveId)}</code> in <code>${esc(k.packageName)}</code> — EU CRA Triage</h1>
        <div class="card">
          <h2 style="margin-top:0">Vulnerability Summary</h2>
          <p>${esc(k.summary)}</p>
          <table>
            <tr><th>Ecosystem</th><td><code>${esc(k.ecosystem)}</code></td></tr>
            <tr><th>Affected Versions</th><td><code>${esc(k.affectedRange)}</code></td></tr>
            <tr><th>Fixed Version</th><td><code>${esc(k.fixedVersion ?? 'See vendor advisory')}</code></td></tr>
            <tr><th>Recommended Action</th><td>${esc(k.recommendedAction)}</td></tr>
          </table>
          <h2>Offline Detection, VEX Triage &amp; ENISA 24h Filing</h2>
          <pre>npx annexseal validate sbom.json --fail-on-error
npx annexseal vex sbom.json --format openvex -o ${esc(slug)}-vex.json
npx annexseal enisa-dossier --stage 24h-early-warning --cve ${esc(k.cveId)} -o enisa-${esc(slug)}-24h.md</pre>
        </div>
      `,
      jsonLd: {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: `${k.cveId} (${k.packageName}) EU CRA VEX & ENISA Playbook`,
        description: k.summary,
        dateModified: TODAY,
      },
    }),
  );
}

// 4. Legal & Post-Checkout Pages (Required for Dodo Payments MoR Review + Buyer Key Recovery)
const LEGAL_PAGES = [
  {
    slug: 'terms',
    title: 'Terms of Service',
    description:
      'AnnexSeal Terms of Service governing Free Inspector, Team Pro, and Org Air-Gapped offline software licenses, Merchant of Record billing, and compliance disclaimers.',
    bodyHtml: `
      <h1>Terms of Service</h1>
      <p style="color:var(--muted)">Effective Date: November 24, 2026 • Product: <strong>AnnexSeal</strong></p>
      <div class="card">
        <h2 style="margin-top:0">1. Software License Grant</h2>
        <p>AnnexSeal provides deterministic, offline software tooling (browser-local Web Worker workbench, npm/Node CLI, and GitHub Action) for Software Bill of Materials (SBOM) inspection, auto-healing, VEX triage, ENISA SRP dossier preparation, and EU Cyber Resilience Act (CRA) Annex VII packaging.</p>
        <ul>
          <li><strong>Free Inspector Tier ($0):</strong> Licensed for unlimited commercial and non-commercial local SBOM validation, SARIF export, and Annex VII archive signature verification.</li>
          <li><strong>Team Pro ($49/mo or $399/yr):</strong> Grants a non-exclusive, non-transferable license for one engineering organization to use Pro auto-healing, conversion, VEX export, ENISA dossier generation, and Annex VII packaging across unlimited internal repositories and products during the active subscription term.</li>
          <li><strong>Org Air-Gapped ($799/yr):</strong> Grants organization-wide CI/CD runner rights, custom Ed25519 signing keys, custom offline vulnerability feeds, and multi-client consultancy packaging rights during the active subscription term.</li>
        </ul>

        <h2>2. Merchant of Record Billing &amp; Taxes</h2>
        <p>All paid orders, subscriptions, global VAT/GST/sales tax collection, EU B2B reverse-charge invoices, and payment processing are handled by our Merchant of Record, <strong>Dodo Payments</strong>. Upon successful payment, an offline cryptographic <code>Ed25519</code> license key (<code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code>) is generated for your order.</p>

        <h2>3. Compliance &amp; Legal Disclaimer</h2>
        <p>AnnexSeal is an engineering automation tool designed to assist manufacturers with Regulation (EU) 2024/2847 (Cyber Resilience Act) and BSI TR-03183-2 v2.1.0 technical workflows. <strong>AnnexSeal does not constitute legal advice, regulatory certification, or a Notified Body conformity assessment.</strong> Manufacturers remain solely responsible for reviewing generated SBOMs, VEX justifications, EU Declarations of Conformity, and ENISA SRP filings before statutory submission.</p>

        <h2>4. Restrictions &amp; Acceptable Use</h2>
        <p>You may not redistribute, resell, share publicly, or attempt to forge paid offline license keys outside your licensed organization.</p>

        <h2>5. Limitation of Liability</h2>
        <p>The software is provided &ldquo;as is&rdquo; without warranties of merchantability or fitness for a particular purpose. To the maximum extent permitted by applicable law, total aggregate liability for any claim arising out of or relating to AnnexSeal shall not exceed the subscription fees paid by you in the twelve (12) months preceding the claim.</p>

        <h2>6. Contact</h2>
        <p>Questions about these Terms or enterprise licensing: <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a>.</p>
      </div>
    `,
  },
  {
    slug: 'privacy',
    title: 'Privacy Policy (Zero-Egress Guarantee)',
    description:
      'AnnexSeal Privacy Policy: zero customer SBOM/code uploads enforced by Content-Security-Policy connect-src none, zero analytics/cookies, and minimal Merchant of Record billing metadata.',
    bodyHtml: `
      <h1>Privacy Policy &amp; Zero-Egress Architecture</h1>
      <p style="color:var(--muted)">Effective Date: November 24, 2026 • Contact: <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a></p>
      <div class="card">
        <h2 style="margin-top:0">1. Zero-Egress Processing of Your SBOMs &amp; Lockfiles</h2>
        <p><strong>0 bytes of your SBOMs, lockfiles, VEX files, source code, or Annex VII bundles ever leave your machine.</strong></p>
        <ul>
          <li>The AnnexSeal web workbench runs 100% client-side inside an isolated browser Web Worker.</li>
          <li>Our Cloudflare Pages edge headers enforce <code>Content-Security-Policy: connect-src 'none'</code> across the entire workbench, making outbound network transmission technically impossible inside the browser.</li>
          <li>The <code>annexseal</code> CLI and GitHub Action verify <code>Ed25519</code> license keys completely offline with zero telemetry, zero phone-home checks, and zero analytics.</li>
          <li>We set <strong>zero advertising cookies, zero third-party trackers, and zero analytics scripts</strong>.</li>
        </ul>

        <h2>2. Minimal Billing &amp; License Fulfillment Data</h2>
        <p>When you purchase a paid Pro or Org license:</p>
        <ul>
          <li>Payment card, VAT ID, billing address, and tax invoicing data are collected and processed exclusively by our Merchant of Record, <strong>Dodo Payments</strong>, under Dodo Payments&apos; privacy policy. We never see or store your card numbers.</li>
          <li>Our license-issuance Cloudflare Worker receives only your order/subscription ID, customer email, customer/organization name, and purchased tier from Dodo&apos;s verified webhook to mint and store your offline <code>ANX1...</code> license key so you can retrieve it at <a href="/claim/">/claim/</a>.</li>
        </ul>

        <h2>3. Data Retention &amp; GDPR Rights</h2>
        <p>License issuance records (order ID, email, and key metadata) are retained strictly for customer support, license recovery, and statutory tax recordkeeping. We never sell, rent, or share personal data with third parties. To request access, correction, or erasure of your license lookup record under GDPR/applicable privacy law, email <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a>.</p>
      </div>
    `,
  },
  {
    slug: 'refund',
    title: 'Refund & Cancellation Policy',
    description:
      'AnnexSeal 14-day refund policy and anytime subscription cancellation policy processed via Dodo Payments Merchant of Record.',
    bodyHtml: `
      <h1>Refund &amp; Cancellation Policy</h1>
      <p style="color:var(--muted)">Effective Date: November 24, 2026 • Support: <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a></p>
      <div class="card">
        <h2 style="margin-top:0">1. Try Before You Buy (Free Tier + Live Preview)</h2>
        <p>AnnexSeal offers an unlimited <strong>Free Inspector Tier</strong> plus live interactive previews of Auto-Heal diffs, Annex VII manifests, and ENISA SRP dossiers in the browser workbench (and <code>--demo</code> in the CLI) so you can verify compatibility with your SBOMs before purchasing.</p>

        <h2>2. 14-Day Refund Window</h2>
        <p>If AnnexSeal fails to function as documented on your valid CycloneDX or SPDX SBOMs, or if you purchased by mistake and are not satisfied, email <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a> within <strong>14 calendar days</strong> of your initial purchase with your Dodo Payments Order / Payment ID. Approved refunds are processed back to your original payment method via our Merchant of Record (Dodo Payments) within 5&ndash;10 business days.</p>

        <h2>3. Anytime Subscription Cancellation</h2>
        <p>You may cancel a monthly or annual subscription at any time before your next renewal date using the self-serve billing link in your Dodo Payments receipt email, or by emailing <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a>. Cancellation immediately stops future renewals while your existing offline license key remains valid through the end of the current paid period.</p>

        <h2>4. Need Help First?</h2>
        <p>If you encounter a schema edge case, billing question, or VAT invoice request, contact <a href="mailto:annexseal@gmail.com">annexseal@gmail.com</a> — we respond within 1 business day.</p>
      </div>
    `,
  },
];

for (const page of LEGAL_PAGES) {
  const canonicalPath = `/${page.slug}/`;
  sitemapUrls.push(`${SITE}${canonicalPath}`);
  writePage(
    `${page.slug}/index.html`,
    renderShell({
      title: page.title,
      description: page.description,
      canonicalPath,
      bodyHtml: page.bodyHtml,
      hideCta: true,
    }),
  );
}

// 5. Post-Checkout Offline License Key Claim Page (/claim/)
sitemapUrls.push(`${SITE}/claim/`);
writePage(
  'claim/index.html',
  renderShell({
    title: 'Claim Your Offline Ed25519 License Key',
    description:
      'Retrieve your AnnexSeal offline Ed25519 license key (ANX1) using your Dodo Payments Order/Payment ID and checkout email.',
    canonicalPath: '/claim/',
    hideCta: true,
    bodyHtml: `
      <h1>Claim Your Offline Ed25519 License Key</h1>
      <p style="color:var(--muted)">Enter the <strong>Order / Payment ID</strong> and <strong>email address</strong> from your Dodo Payments receipt to retrieve your air-gapped <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key.</p>
      <div class="card">
        <form id="claimForm" style="display:grid;gap:12px;max-width:560px">
          <div>
            <label for="orderId" style="display:block;font-size:12px;font-family:'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);margin-bottom:5px">Dodo Payment / Subscription ID</label>
            <input id="orderId" required placeholder="pay_... or sub_..." class="input input-mono" />
          </div>
          <div>
            <label for="email" style="display:block;font-size:12px;font-family:'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);margin-bottom:5px">Checkout Email Address</label>
            <input id="email" type="email" required placeholder="security@yourcompany.eu" class="input" />
          </div>
          <div>
            <button type="submit" class="btn btn-seal">Retrieve Offline License Key</button>
          </div>
        </form>
        <div id="claimResult" style="margin-top:16px"></div>
      </div>
      <script>
        (function () {
          var params = new URLSearchParams(window.location.search);
          var preOrder = params.get('payment_id') || params.get('subscription_id') || params.get('order_id') || '';
          var preEmail = params.get('email') || '';
          if (preOrder) document.getElementById('orderId').value = preOrder;
          if (preEmail) document.getElementById('email').value = preEmail;

          var endpoint = 'https://annexseal-license-issuer.ledgrik-3pl-audit.workers.dev/lookup';
          async function lookupKey(attempt) {
            var orderId = document.getElementById('orderId').value.trim();
            var email = document.getElementById('email').value.trim();
            var out = document.getElementById('claimResult');
            out.textContent = '';
            var loading = document.createElement('p');
            loading.style.color = 'var(--muted)';
            loading.textContent = attempt > 0 ? 'Waiting for payment webhook (' + attempt + '/3)...' : 'Checking license record...';
            out.appendChild(loading);
            try {
              var res = await fetch(endpoint, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ orderId: orderId, email: email })
              });
              var data = await res.json();
              if ((!res.ok || !data.record) && attempt < 3 && preOrder) {
                setTimeout(function () { lookupKey(attempt + 1); }, 2500);
                return;
              }
              out.textContent = '';
              if (!res.ok || !data.record) {
                var errP = document.createElement('p');
                errP.style.color = 'var(--red)';
                errP.textContent = data.error || 'License not found yet. If you just paid, wait 10 seconds and retry, or contact annexseal@gmail.com.';
                out.appendChild(errP);
                return;
              }
              var key = data.record.licenseKey;
              var okP = document.createElement('p');
              okP.style.color = 'var(--ok)';
              okP.style.fontWeight = '700';
              okP.textContent = 'Offline License Key Ready (' + data.record.tier + ')';
              var pre = document.createElement('pre');
              pre.style.wordBreak = 'break-all';
              pre.style.whiteSpace = 'pre-wrap';
              pre.textContent = key;

              var actions = document.createElement('div');
              actions.style.display = 'flex';
              actions.style.gap = '10px';
              actions.style.flexWrap = 'wrap';
              actions.style.marginTop = '10px';

              var activateBtn = document.createElement('button');
              activateBtn.type = 'button';
              activateBtn.className = 'btn btn-seal';
              activateBtn.textContent = 'Activate in Browser & Open Workbench';
              activateBtn.addEventListener('click', function () {
                try { localStorage.setItem('annexseal_offline_license_v1', key); } catch (e) {}
                window.location.href = '/#workbench';
              });

              var copyBtn = document.createElement('button');
              copyBtn.type = 'button';
              copyBtn.className = 'btn';
              copyBtn.textContent = 'Copy Key for CLI / CI';
              copyBtn.addEventListener('click', function () {
                if (navigator.clipboard) navigator.clipboard.writeText(key);
                copyBtn.textContent = 'Copied!';
                setTimeout(function () { copyBtn.textContent = 'Copy Key for CLI / CI'; }, 1500);
              });

              actions.appendChild(activateBtn);
              actions.appendChild(copyBtn);

              var hint = document.createElement('p');
              hint.style.fontSize = '13px';
              hint.style.color = 'var(--muted)';
              hint.textContent = 'Save this key securely — export ANNEXSEAL_LICENSE_KEY in GitHub Actions or CI/CD for 100% air-gapped operation.';
              out.appendChild(okP);
              out.appendChild(pre);
              out.appendChild(actions);
              out.appendChild(hint);
            } catch (err) {
              out.textContent = '';
              var netP = document.createElement('p');
              netP.style.color = 'var(--red)';
              netP.textContent = 'Network error contacting license lookup. Please contact annexseal@gmail.com with your payment ID.';
              out.appendChild(netP);
            }
          }

          document.getElementById('claimForm').addEventListener('submit', function (e) {
            e.preventDefault();
            lookupKey(0);
          });
          if (preOrder && preEmail) {
            setTimeout(function () { lookupKey(1); }, 1000);
          }
        })();
      </script>
    `,
  }),
);

// 6. Write HTML Sitemap Directory (/sitemap/), sitemap.xml, sitemap.txt, and Atom feed.xml
const htmlSitemapGroups = [
  {
    title: 'Core Application & Compliance Hubs',
    urls: [`${SITE}/`, `${SITE}/rules/`, `${SITE}/guides/`, `${SITE}/kev/`, `${SITE}/claim/`, `${SITE}/terms/`, `${SITE}/privacy/`, `${SITE}/refund/`],
  },
  {
    title: `All ${BSI_CRA_RULES.length} BSI TR-03183-2 v2.1.0 & EU CRA Rules`,
    urls: BSI_CRA_RULES.map((r) => `${SITE}/rules/${r.slug}/`),
  },
  {
    title: `${GUIDES.length} Engineering Compliance Guides`,
    urls: GUIDES.map((g) => `${SITE}/guides/${g.slug}/`),
  },
  {
    title: `${BUILTIN_KEV_INDEX.length} Offline CISA KEV & CVE Playbooks`,
    urls: BUILTIN_KEV_INDEX.map((k) => `${SITE}/kev/${k.cveId.toLowerCase()}/`),
  },
];

sitemapUrls.push(`${SITE}/sitemap/`);
writePage(
  'sitemap/index.html',
  renderShell({
    title: 'Complete Sitemap — BSI Rules, EU CRA Guides & KEV Playbooks',
    description:
      'Complete directory of all AnnexSeal zero-egress EU CRA, BSI TR-03183-2 v2.1.0 rules, technical guides, and offline CISA KEV playbooks.',
    canonicalPath: '/sitemap/',
    hideCta: true,
    bodyHtml: `
      <h1>AnnexSeal Sitemap (${sitemapUrls.length} Pages)</h1>
      <p style="color:var(--muted)">Direct HTML index of all BSI TR-03183-2 v2.1.0 rules, EU CRA / ENISA SRP guides, offline CISA KEV playbooks, and legal documentation. Machine-readable feeds: <a href="/sitemap.xml">sitemap.xml</a> · <a href="/sitemap.txt">sitemap.txt</a> · <a href="/feed.xml">feed.xml</a>.</p>
      ${htmlSitemapGroups
        .map(
          (g) => `<div class="card">
        <h2 style="margin-top:0">${esc(g.title)}</h2>
        <ul style="columns:2;gap:24px;padding-left:18px;font-size:13px;line-height:1.8">
          ${g.urls.map((u) => `<li><a href="${esc(u.replace(SITE, ''))}">${esc(u.replace(SITE, ''))}</a></li>`).join('\n')}
        </ul>
      </div>`,
        )
        .join('\n')}
    `,
  }),
);

const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapUrls
  .map(
    (u) => `  <url>
    <loc>${u}</loc>
    <lastmod>${TODAY}</lastmod>
    <changefreq>weekly</changefreq>
  </url>`,
  )
  .join('\n')}
</urlset>
`;

writePage('sitemap.xml', sitemapXml);
writePage('sitemap.txt', `${sitemapUrls.join('\n')}\n`);

const atomEntries = [
  ...GUIDES.map((g) => ({
    title: g.title,
    url: `${SITE}/guides/${g.slug}/`,
    summary: g.description,
  })),
  ...BSI_CRA_RULES.map((r) => ({
    title: `${r.id}: ${r.title}`,
    url: `${SITE}/rules/${r.slug}/`,
    summary: r.summary,
  })),
];

const atomFeed = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>AnnexSeal — EU CRA &amp; BSI TR-03183-2 Compliance Hub</title>
  <id>${SITE}/</id>
  <link href="${SITE}/" />
  <link href="${SITE}/feed.xml" rel="self" />
  <updated>${TODAY}T00:00:00Z</updated>
  <author><name>AnnexSeal Engineering</name></author>
${atomEntries
  .map(
    (e) => `  <entry>
    <title>${esc(e.title)}</title>
    <id>${esc(e.url)}</id>
    <link href="${esc(e.url)}" />
    <updated>${TODAY}T00:00:00Z</updated>
    <summary>${esc(e.summary)}</summary>
  </entry>`,
  )
  .join('\n')}
</feed>
`;

writePage('feed.xml', atomFeed);
console.log(`AnnexSeal SEO Generator: wrote ${sitemapUrls.length} canonical URLs + sitemap.xml + sitemap.txt + feed.xml + /sitemap/ into ${distDir}`);
