export const BRAND = {
  name: 'AnnexSeal',
  tagline: 'Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer & Annex VII Packager',
  domain: 'annexseal.pages.dev',
  url: 'https://annexseal.pages.dev',
  supportEmail: 'annexseal@gmail.com',
  npmPackage: 'annexseal',
  githubRepo: 'https://github.com/AnnexSeal/annexseal',
  // Live Mode Dodo Payments checkout URLs (Merchant of Record -> Wise Business)
  checkout: {
    teamMonthly:
      'https://checkout.dodopayments.com/buy/pdt_0NsvE3juaCkUmlTJ6OIkB?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
    teamAnnual:
      'https://checkout.dodopayments.com/buy/pdt_0NsvEV90xSlfxLXu0FJpb?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
    orgAnnual:
      'https://checkout.dodopayments.com/buy/pdt_0NsvEcvbMtkCZHXkx1eKs?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
  },
  pricing: {
    teamMonthly: '$49/mo',
    teamAnnual: '$399/yr',
    orgAnnual: '$799/yr',
  },
} as const;
