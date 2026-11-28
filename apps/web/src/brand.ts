export const BRAND = {
  name: 'AnnexSeal',
  tagline: 'Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer & Annex VII Packager',
  domain: 'annexseal.pages.dev',
  url: 'https://annexseal.pages.dev',
  supportEmail: 'support@annexseal.dev',
  npmPackage: 'annexseal',
  githubRepo: 'https://github.com/annexseal/annexseal',
  // Currently wired to Dodo Payments Test Mode — swap to https://checkout.dodopayments.com + Live Product IDs upon approval
  checkout: {
    teamMonthly:
      'https://test.checkout.dodopayments.com/buy/pdt_0NsuukExIHfWaYqQqnOhD?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
    teamAnnual:
      'https://test.checkout.dodopayments.com/buy/pdt_0NsuusNoj8GaADoJkWib0?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
    orgAnnual:
      'https://test.checkout.dodopayments.com/buy/pdt_0NsuuzXMaW26SQQlGqk6G?quantity=1&redirect_url=https%3A%2F%2Fannexseal.pages.dev%2Fclaim%2F',
  },
  pricing: {
    teamMonthly: '$49/mo',
    teamAnnual: '$399/yr',
    orgAnnual: '$799/yr',
  },
} as const;
