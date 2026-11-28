# annexseal

**Zero-Egress EU Cyber Resilience Act (CRA) & BSI TR-03183-2 v2.1.0 SBOM Validator, Deterministic Auto-Healer, Offline CISA KEV/VEX Triage & Ed25519-Signed 10-Year Annex VII Packager.**

- **0 bytes leave your machine** — works 100% air-gapped in CI/CD, Docker, and local terminals.
- **Browser Workbench (CSP `connect-src 'none'`):** https://annexseal.pages.dev/
- **Source & GitHub Action:** https://github.com/AnnexSeal/annexseal

## Quickstart

```bash
# Free: validate against all 26 BSI TR-03183-2 v2.1.0 & EU CRA rules + emit SARIF 2.1.0
npx annexseal validate sbom.json --format sarif -o cra.sarif --fail-on-error

# Free: verify an Ed25519-signed Annex VII archive offline
npx annexseal verify release-annex-vii.zip

# Pro (offline Ed25519 key via ANNEXSEAL_LICENSE_KEY — or add --demo for preview):
# Auto-heal CycloneDX 1.4/1.5 -> strict 1.6 (or SPDX 3.0.1) with real lockfile SHA-512 digests
npx annexseal heal sbom.json --lockfile package-lock.json --artifacts-dir ./dist -o sbom-bsi-1.6.json

# Seal an immutable Ed25519-signed 10-year CRA Annex VII ZIP bundle
npx annexseal pack sbom-bsi-1.6.json --manufacturer "Your Corp GmbH" --address "Berlin, DE" --email psirt@example.eu -o annex-vii.zip
```

## License & Support

Core CLI validation & bundle verification are free forever (MIT). Pro deterministic auto-healing, SPDX 3.0.1 conversion, OpenVEX/CSAF 2.0 export, ENISA SRP 24h/72h/14d dossiers, and signed Annex VII bundling unlock via offline `Ed25519` keys at https://annexseal.pages.dev/#pricing.
