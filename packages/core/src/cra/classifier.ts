import type { CraClassificationResult, CraProductCategoryDef } from '../types.js';

/**
 * Complete statutory EU Cyber Resilience Act (Regulation (EU) 2024/2847)
 * Annex III (Important Class I & II) & Annex IV (Critical) Product Risk Catalog.
 */
export const CRA_PRODUCT_CATEGORIES: readonly CraProductCategoryDef[] = [
  {
    id: 'default-software-hardware',
    annex: 'default',
    productCategory: 'default',
    title: 'Default Product with Digital Elements (Not Listed in Annex III or IV)',
    examples: 'Standard B2B SaaS clients, mobile apps, consumer smart sensors, desktop utilities, non-security embedded devices (~90% of products)',
    conformityModules: 'Module A (Internal Control — Manufacturer Self-Assessment)',
    notifiedBodyRequired: 'no',
    summary:
      'Eligible for self-assessment (Module A) with full Annex I essential cybersecurity requirements, BSI TR-03183-2 SBOM, Annex VII technical documentation, and 24h/72h/14d ENISA SRP vulnerability reporting.',
  },
  {
    id: 'annex-iii-c1-iam',
    annex: 'annex-iii-class-i',
    productCategory: 'important-class-i',
    title: 'Class I — Identity Management Systems & Privileged Access Management (IAM / PAM)',
    examples: 'SSO/OIDC identity providers, PAM vaults, authentication & access control software/hardware, biometric readers',
    conformityModules: 'Module A (if harmonised standards applied in full) OR Module B+C / Module H (Notified Body)',
    notifiedBodyRequired: 'conditional',
    summary:
      'Important Product Class I (Annex III). Self-assessment is permitted ONLY when applicable EU harmonised standards or common specifications are fully applied; otherwise a Notified Body assessment is required.',
  },
  {
    id: 'annex-iii-c1-browsers-pw',
    annex: 'annex-iii-class-i',
    productCategory: 'important-class-i',
    title: 'Class I — Standalone & Embedded Browsers, Password Managers',
    examples: 'Web browsers, embedded Chromium/WebKit runtimes, enterprise password managers',
    conformityModules: 'Module A (with harmonised standards) OR Module B+C / Module H',
    notifiedBodyRequired: 'conditional',
    summary: 'Important Product Class I under Annex III requiring harmonised standards for self-assessment.',
  },
  {
    id: 'annex-iii-c1-antivirus-siem',
    annex: 'annex-iii-class-i',
    productCategory: 'important-class-i',
    title: 'Class I — Antivirus / EDR, SIEM, Network Management & VPN Software',
    examples: 'Endpoint detection, malware scanners, SIEM log platforms, VPN clients/gateways, boot managers, PKI / CA software',
    conformityModules: 'Module A (with harmonised standards) OR Module B+C / Module H',
    notifiedBodyRequired: 'conditional',
    summary: 'Security-critical Class I software under Annex III.',
  },
  {
    id: 'annex-iii-c1-routers-os',
    annex: 'annex-iii-class-i',
    productCategory: 'important-class-i',
    title: 'Class I — Operating Systems, Routers, Modems & Network Switches',
    examples: 'Embedded Linux/RTOS distributions, consumer/SOHO routers, switches, cellular/fiber modems, microcontrollers with security features',
    conformityModules: 'Module A (with harmonised standards) OR Module B+C / Module H',
    notifiedBodyRequired: 'conditional',
    summary: 'Core networking & OS infrastructure listed under CRA Annex III Class I.',
  },
  {
    id: 'annex-iii-c1-iot-industrial',
    annex: 'annex-iii-class-i',
    productCategory: 'important-class-i',
    title: 'Class I — Smart Home Security, Wearables & Industrial Automation / PLC Controllers',
    examples: 'Smart locks, security cameras, baby monitors, connected health wearables, industrial controllers not in Class II',
    conformityModules: 'Module A (with harmonised standards) OR Module B+C / Module H',
    notifiedBodyRequired: 'conditional',
    summary: 'Connected physical/industrial controllers classified as Important Class I under Annex III.',
  },
  {
    id: 'annex-iii-c2-hypervisors',
    annex: 'annex-iii-class-ii',
    productCategory: 'important-class-ii',
    title: 'Class II — Hypervisors & Container Runtime Systems',
    examples: 'Type-1/Type-2 hypervisors, containerd/CRI-O runtimes, hardware virtualization engines',
    conformityModules: 'Mandatory Third-Party Assessment: Module B+C (EU-Type Exam) OR Module H (Full QA) OR EUCC Certification',
    notifiedBodyRequired: 'yes',
    summary:
      'Important Product Class II (Annex III). Manufacturer self-assessment (Module A) is NOT permitted — mandatory third-party Notified Body conformity assessment or European Cybersecurity Certification Scheme is required.',
  },
  {
    id: 'annex-iii-c2-firewalls-ids',
    annex: 'annex-iii-class-ii',
    productCategory: 'important-class-ii',
    title: 'Class II — Firewalls, Intrusion Detection & Prevention Systems (IDS / IPS)',
    examples: 'Next-gen enterprise firewalls, OT/ICS network intrusion prevention appliances, WAF hardware/software',
    conformityModules: 'Mandatory Third-Party Assessment: Module B+C OR Module H OR EUCC',
    notifiedBodyRequired: 'yes',
    summary: 'Mandatory third-party conformity assessment under CRA Art. 32(3).',
  },
  {
    id: 'annex-iii-c2-tamper-mcu',
    annex: 'annex-iii-class-ii',
    productCategory: 'important-class-ii',
    title: 'Class II — Tamper-Resistant Microprocessors & Microcontrollers',
    examples: 'Secure elements, hardware-isolated cryptographic MCUs, TPM modules',
    conformityModules: 'Mandatory Third-Party Assessment: Module B+C OR Module H OR EUCC',
    notifiedBodyRequired: 'yes',
    summary: 'Tamper-resistant silicon classified as Annex III Class II requiring Notified Body review.',
  },
  {
    id: 'annex-iv-hsm-smartcards',
    annex: 'annex-iv-critical',
    productCategory: 'critical',
    title: 'Critical (Annex IV) — Hardware Security Modules (HSMs), Smartcards & Secure Gateways',
    examples: 'Hardware devices with security boxes (HSMs), smart meter gateways, smartcards / eIDAS secure signature creation devices',
    conformityModules: 'European Cybersecurity Certification Scheme (EUCC / CSA — Substantial or High Assurance Level)',
    notifiedBodyRequired: 'yes',
    summary:
      'Critical Product with Digital Elements (Annex IV). Subject to mandatory European Cybersecurity Certification under the EU Cybersecurity Act (or Class II third-party conformity where delegated act is pending).',
  },
];

export function classifyCraProduct(categoryId: string): CraClassificationResult {
  const selected =
    CRA_PRODUCT_CATEGORIES.find((c) => c.id === categoryId) ?? CRA_PRODUCT_CATEGORIES[0]!;

  const notifiedBodyGuidance =
    selected.notifiedBodyRequired === 'no'
      ? 'Not required — Manufacturer Self-Assessment (Module A) is sufficient.'
      : selected.notifiedBodyRequired === 'conditional'
        ? 'Avoidable if you apply EU harmonised standards in full; otherwise Notified Body (Module B+C or H) is required.'
        : 'MANDATORY — Third-party Notified Body conformity assessment (Module B+C / H) or EUCC certification is legally required before CE marking.';

  return {
    selected,
    productCategory: selected.productCategory,
    notifiedBodyGuidance,
    minimumSupportMonths: 60,
    mandatoryDeadlines: {
      enisaArt14Reporting: 'September 11, 2026 (ALREADY IN FORCE — 24h / 72h / 14d ENISA SRP)',
      fullCeMarkAndAnnexVii: 'December 11, 2027 (Full CE Mark, SBOM & 10-Year Annex VII Archive)',
    },
    requiredArtifacts: [
      'Machine-readable SBOM (CycloneDX 1.6+ or SPDX 3.0.1+ per BSI TR-03183-2 v2.1.0)',
      'Vulnerability Handling & Coordinated Vulnerability Disclosure (CVD) Policy',
      'Cybersecurity Risk Assessment mapped to CRA Annex I Part I',
      'Minimum 5-Year (60-Month) Support Period Rationale (Art. 13(8))',
      'EU Declaration of Conformity (Annex V) + 10-Year Ed25519-Signed Annex VII Technical File',
      ...(selected.notifiedBodyRequired !== 'no'
        ? ['Harmonised Standards Compliance Matrix or Notified Body EU-Type Examination Certificate']
        : []),
    ],
  };
}
