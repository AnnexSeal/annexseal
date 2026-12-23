export const BRAND = {
  name: 'AnnexSeal',
  tagline: 'Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer & Annex VII Packager',
  domain: 'annexseal.dev',
  url: 'https://annexseal.dev',
  supportEmail: 'support@annexseal.dev',
  npmPackage: 'annexseal',
  githubRepo: 'https://github.com/AnnexSeal/annexseal',
  registries: {
    cyclonedxToolCenter: 'https://cyclonedx.org/tool-center/',
    spdxToolsDirectory: 'https://spdx.dev/use/spdx-tools/',
    githubMarketplace: 'https://github.com/marketplace/actions/annexseal-eu-cra-bsi-sbom-compliance-gate',
  },
  // Live Mode Dodo Payments checkout URLs (Merchant of Record -> Wise Business)
  checkout: {
    teamMonthly:
      'https://checkout.dodopayments.com/buy/pdt_0NsvE3juaCkUmlTJ6OIkB?quantity=1&redirect_url=https%3A%2F%2Fannexseal.dev%2Fclaim%2F',
    teamAnnual:
      'https://checkout.dodopayments.com/buy/pdt_0NsvEV90xSlfxLXu0FJpb?quantity=1&redirect_url=https%3A%2F%2Fannexseal.dev%2Fclaim%2F',
    orgAnnual:
      'https://checkout.dodopayments.com/buy/pdt_0NsvEcvbMtkCZHXkx1eKs?quantity=1&redirect_url=https%3A%2F%2Fannexseal.dev%2Fclaim%2F',
  },
  pricing: {
    teamMonthly: '$49/mo',
    teamAnnual: '$399/yr',
    orgAnnual: '$799/yr',
  },
} as const;
