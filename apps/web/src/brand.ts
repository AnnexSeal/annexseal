export const BRAND = {
  name: 'AnnexSeal',
  tagline: 'Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer & Annex VII Packager',
  domain: 'annexseal.dev',
  url: 'https://annexseal.dev',
  supportEmail: 'support@annexseal.dev',
  npmPackage: 'annexseal',
  githubRepo: 'https://github.com/annexseal/annexseal',
  // Replace with your live Dodo Payments checkout URLs after 1-time KYC onboarding
  checkout: {
    teamMonthly: 'https://checkout.dodopayments.com/buy/annexseal-team-pro-monthly',
    teamAnnual: 'https://checkout.dodopayments.com/buy/annexseal-team-pro-annual',
    orgAnnual: 'https://checkout.dodopayments.com/buy/annexseal-org-airgapped-annual',
  },
  pricing: {
    teamMonthly: '$49/mo',
    teamAnnual: '$399/yr',
    orgAnnual: '$799/yr',
  },
} as const;
