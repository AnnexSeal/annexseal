/*
 * AnnexSeal Pro Module — Governed by LICENSE-COMMERCIAL.md
 * Production/commercial execution requires a valid AnnexSeal Pro/Org license.
 */
import type { EnisaSrpDossier, EnisaSrpInput } from '../types.js';

export const ENISA_SRP_PORTAL_URL = 'https://portal.cra-srp.enisa.europa.eu';

function computeDeadlineIso(awarenessIso: string, stage: EnisaSrpInput['stage'], patchIso?: string): string {
  const base = new Date(stage === '14d-final-report' && patchIso ? patchIso : awarenessIso);
  const safeBase = Number.isNaN(base.getTime()) ? new Date() : base;
  const ms =
    stage === '24h-early-warning'
      ? 24 * 3600 * 1000
      : stage === '72h-notification'
        ? 72 * 3600 * 1000
        : 14 * 24 * 3600 * 1000;
  return new Date(safeBase.getTime() + ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function generateEnisaSrpDossier(input: EnisaSrpInput): EnisaSrpDossier {
  const generatedAtIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const deadlineIso = computeDeadlineIso(
    input.awarenessTimestampIso,
    input.stage,
    input.patchReleaseTimestampIso,
  );

  const stageLabel =
    input.stage === '24h-early-warning'
      ? 'Stage 1 — Early Warning (24 Hours, CRA Art. 14(2)(a))'
      : input.stage === '72h-notification'
        ? 'Stage 2 — Vulnerability / Incident Notification (72 Hours, CRA Art. 14(2)(b))'
        : 'Stage 3 — Final Report (14 Days Post-Patch / 1 Month Post-Incident, CRA Art. 14(2)(c))';

  const sections: EnisaSrpDossier['sections'] = [
    {
      sectionNumber: 1,
      sectionTitle: 'Routing & Notification Metadata (ENISA SRP Header)',
      fields: [
        {
          fieldCode: 'SRP-01',
          label: 'Notification Type',
          value:
            input.notificationType === 'actively-exploited-vulnerability'
              ? 'Actively Exploited Vulnerability (Art. 14(1))'
              : 'Severe Incident Impacting Security of Product (Art. 14(3))',
          required: true,
          portalHint: 'Select on the ENISA SRP "New Notification" radio selector.',
        },
        {
          fieldCode: 'SRP-02',
          label: 'Notification Stage',
          value: stageLabel,
          required: true,
          portalHint: 'Match the active statutory stage in EU Login SRP.',
        },
        {
          fieldCode: 'SRP-03',
          label: 'Designated Coordinator CSIRT (Art. 14(7) Cascade)',
          value: `${input.coordinatorCsirt} (${input.euMemberState})`,
          required: true,
          portalHint: 'Auto-routed via Main Establishment Member State; verify against Art. 14(7).',
        },
        {
          fieldCode: 'SRP-04',
          label: 'Timestamp of Manufacturer Awareness (UTC)',
          value: input.awarenessTimestampIso,
          required: true,
          portalHint: 'Enter in UTC — starts the legally binding 24h / 72h clock.',
        },
        {
          fieldCode: 'SRP-05',
          label: 'Statutory Filing Deadline (UTC)',
          value: deadlineIso,
          required: true,
          portalHint: 'Submit via manual EU Login web form before this UTC cutoff.',
        },
      ],
    },
    {
      sectionNumber: 2,
      sectionTitle: 'Manufacturer & Assigned Representative (EU Login AR)',
      fields: [
        {
          fieldCode: 'SRP-10',
          label: 'Manufacturer Legal Name',
          value: input.manufacturerName,
          required: true,
          portalHint: 'Must match the organization registered under EU Login.',
        },
        {
          fieldCode: 'SRP-11',
          label: 'Registered Union / Legal Address',
          value: input.manufacturerAddress,
          required: true,
          portalHint: 'Full street address, city, postal code, and country.',
        },
        {
          fieldCode: 'SRP-12',
          label: 'Primary Assigned Representative (AR)',
          value: `${input.assignedRepresentativeName} <${input.assignedRepresentativeEmail}>${input.assignedRepresentativePhone ? ` | ${input.assignedRepresentativePhone}` : ''}`,
          required: true,
          portalHint: 'Individual authenticating via EU Login MFA on portal.cra-srp.enisa.europa.eu.',
        },
      ],
    },
    {
      sectionNumber: 3,
      sectionTitle: 'Affected Product with Digital Elements',
      fields: [
        {
          fieldCode: 'SRP-20',
          label: 'Commercial Product Name',
          value: input.productName,
          required: true,
          portalHint: 'Exact commercial product name matching EU Declaration of Conformity.',
        },
        {
          fieldCode: 'SRP-21',
          label: 'Affected Software / Firmware Versions',
          value: input.productVersion,
          required: true,
          portalHint: 'List exact SemVer or firmware build range affected.',
        },
        {
          fieldCode: 'SRP-22',
          label: 'CRA Risk Classification',
          value: input.productCategory,
          required: true,
          portalHint: 'Default, Important Class I, Important Class II (Annex III), or Critical (Annex IV).',
        },
        {
          fieldCode: 'SRP-23',
          label: 'Affected EU Member States (Where Product Is Made Available)',
          value: input.affectedMemberStates.length > 0 ? input.affectedMemberStates.join(', ') : 'EU-wide (all 27 Member States)',
          required: true,
          portalHint: 'Multi-select Member States for CSIRT simultaneous dissemination.',
        },
      ],
    },
    {
      sectionNumber: 4,
      sectionTitle: 'Technical Vulnerability / Exploitation Details',
      fields: [
        {
          fieldCode: 'SRP-30',
          label: 'CVE / Advisory Identifiers',
          value: input.cveIds.length > 0 ? input.cveIds.join(', ') : 'Pending CVE assignment',
          required: true,
          portalHint: 'Enter comma-separated CVE IDs (e.g. CVE-2024-3094).',
        },
        {
          fieldCode: 'SRP-31',
          label: 'Affected SBOM Component PURLs',
          value: input.affectedComponents.length > 0 ? input.affectedComponents.join('\n') : 'See attached CycloneDX 1.6 SBOM',
          required: true,
          portalHint: 'Cross-referenced directly from AnnexSeal offline SBOM/VEX scan.',
        },
        {
          fieldCode: 'SRP-32',
          label: 'CVSS v3.1 / v4.0 Severity Score',
          value: input.cvssScore !== undefined ? String(input.cvssScore) : 'Under assessment',
          required: input.stage !== '24h-early-warning',
          portalHint: 'Required by 72h notification stage.',
        },
        {
          fieldCode: 'SRP-33',
          label: 'Evidence of Active Exploitation & Technical Impact',
          value: input.exploitationEvidence,
          required: true,
          portalHint: 'Summarize IOCs, attack vector, and impact without exposing exploit PoC unnecessarily.',
        },
      ],
    },
    {
      sectionNumber: 5,
      sectionTitle: 'Corrective Measures, User Guidance & Final Closure',
      fields: [
        {
          fieldCode: 'SRP-40',
          label: 'Mitigation / Security Update Status',
          value: input.mitigationOrPatchStatus,
          required: true,
          portalHint: 'State workaround, compensating control, or patched release version.',
        },
        {
          fieldCode: 'SRP-41',
          label: 'User Advisory / Patch Distribution URL',
          value: input.userGuidanceUrl ?? 'Pending publication upon patch release',
          required: input.stage === '14d-final-report',
          portalHint: 'Link to customer security bulletin / OTA update release notes.',
        },
        {
          fieldCode: 'SRP-42',
          label: 'Patch Availability Timestamp (UTC)',
          value: input.patchReleaseTimestampIso ?? 'Not yet released',
          required: input.stage === '14d-final-report',
          portalHint: 'Triggers the 14-day Final Report clock under Art. 14(2)(c).',
        },
        {
          fieldCode: 'SRP-43',
          label: 'Root Cause & Threat Actor Summary (Final Report)',
          value: input.rootCauseSummary ?? 'To be finalized in 14-day Final Report stage.',
          required: input.stage === '14d-final-report',
          portalHint: 'Required in Final Report; include known threat actor TTPs if available.',
        },
      ],
    },
  ];

  const mdLines: string[] = [
    `# ENISA CRA Single Reporting Platform (SRP) — Manual Portal Dossier`,
    ``,
    `> **Important (Live Sep 11, 2026+):** ENISA SRP (\`${ENISA_SRP_PORTAL_URL}\`) accepts **manual EU Login web-form submissions only** (no programmatic submission API). Copy each field below directly into the corresponding SRP section.`,
    ``,
    `- **Stage:** ${stageLabel}`,
    `- **Statutory Deadline (UTC):** \`${deadlineIso}\``,
    `- **Generated Locally (Zero-Egress):** \`${generatedAtIso}\``,
    ``,
  ];

  for (const sec of sections) {
    mdLines.push(`## Section ${sec.sectionNumber}: ${sec.sectionTitle}`, '');
    for (const f of sec.fields) {
      mdLines.push(
        `### [${f.fieldCode}] ${f.label}${f.required ? ' *(Required)*' : ' *(Conditional)*'}`,
        `\`\`\``,
        f.value,
        `\`\`\``,
        `*Portal Hint:* ${f.portalHint}`,
        '',
      );
    }
  }

  const markdown = mdLines.join('\n');
  const json = JSON.stringify(
    {
      schema: 'annexseal.enisa-srp-dossier/v1',
      portalUrl: ENISA_SRP_PORTAL_URL,
      stage: input.stage,
      deadlineIso,
      generatedAtIso,
      sections,
    },
    null,
    2,
  );

  return {
    stage: input.stage,
    deadlineIso,
    generatedAtIso,
    portalUrl: ENISA_SRP_PORTAL_URL,
    sections,
    markdown,
    json,
  };
}
