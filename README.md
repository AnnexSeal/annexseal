# AnnexSeal

**Zero-Egress EU Cyber Resilience Act (CRA) & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer, Offline VEX Triage & Ed25519-Signed 10-Year Annex VII Packager.**

0 bytes ever leave your browser or CI runner.

## Why AnnexSeal?

Free SBOM linters only tell you your CycloneDX or SPDX file failed **BSI TR-03183-2 v2.1.0**. Cloud compliance platforms charge per product and force you to upload sensitive firmware inventories. **AnnexSeal** fixes the hard parts locally and deterministically:

1. **BSI TR-03183-2 v2.1.0 & EU CRA Inspector (Free, 26 Rules + SARIF 2.1.0):** Checks CycloneDX 1.4–1.6 and SPDX 2.3/3.0.1 against every mandatory document, component, SHA-512, `bsi:component:filename`, dependency-graph, and offline CISA KEV rule.
2. **Deterministic Auto-Healer & Bidirectional Converter (Pro):**
   - Upgrades legacy CycloneDX 1.4/1.5 → strict **CycloneDX 1.6** or converts losslessly **CycloneDX 1.6 ↔ SPDX 3.0.1 JSON-LD**.
   - Decodes **real SHA-512 digests** directly from `package-lock.json` SRI hashes, enriches `Cargo.lock` / `go.sum` / `requirements.txt` / `pom.xml`, and hashes local build outputs via `--artifacts-dir`.
   - Normalizes free-text licenses to canonical SPDX IDs, disambiguates duplicate `bom-ref`s, and prunes orphaned dependency edges.
3. **Air-Gapped CISA KEV & OpenVEX / CSAF 2.0 Triage (Pro):** Match known exploited vulnerabilities offline (zero outbound requests) and emit signed `OpenVEX v0.2.0` + `CSAF 2.0 VEX` files.
4. **Ed25519-Signed 10-Year CRA Annex VII Bundle Packager (Pro) + Free Tamper Verifier:** Seals CycloneDX 1.6, SPDX 3.0.1, OpenVEX, CSAF 2.0, SARIF 2.1.0, Auditor HTML/PDF Report, EU Declaration of Conformity (Annex V), and Annex VII Checklist into one reproducible `.zip` signed with `Ed25519` (`MANIFEST.sig`). Anyone can verify bundles offline for free via `annexseal verify`.
5. **ENISA SRP Manual Web-Portal Dossier (`24h` / `72h` / `14d`) (Pro):** Pre-fills every statutory field for `portal.cra-srp.enisa.europa.eu` (manual EU Login web form only — no submission API) with exact UTC deadlines.

## Quickstart (CLI)

```bash
# Free: validate & emit SARIF 2.1.0 for GitHub Code Scanning
npx annexseal validate sbom.json --format sarif -o cra.sarif --fail-on-error

# Pro: auto-heal CycloneDX 1.4 -> strict BSI TR-03183-2 v2.1.0 CycloneDX 1.6
export ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<ed25519-sig>"
npx annexseal heal sbom.json \
  --lockfile package-lock.json \
  --artifacts-dir ./dist \
  --supplier "EuroEdge GmbH" \
  --email psirt@euroedge.eu \
  -o sbom-bsi-1.6.json

# Pro: seal Ed25519-signed 10-Year Annex VII Archive
npx annexseal pack sbom-bsi-1.6.json \
  --manufacturer "EuroEdge GmbH" \
  --address "Berlin, Germany" \
  --email psirt@euroedge.eu \
  -o release-annex-vii.zip

# Free: verify archive tamper-resistance offline
npx annexseal verify release-annex-vii.zip
```

## GitHub Action

```yaml
- name: EU CRA & BSI TR-03183-2 Gate
  uses: annexseal/annexseal/action@v1
  with:
    sbom-path: dist/sbom.json
    lockfile-path: package-lock.json
    mode: pack
    manufacturer: "EuroEdge GmbH"
    manufacturer-email: "psirt@euroedge.eu"
    license-key: ${{ secrets.ANNEXSEAL_LICENSE_KEY }}
    sarif-output: annexseal.sarif
    fail-on-error: "true"
```

## Monorepo Layout

- `packages/core` — Pure TypeScript zero-egress engine (runs in Browser Web Workers, Node.js, and Cloudflare Workers)
- `packages/cli` — `annexseal` CLI binary
- `action/` — Publishable GitHub Action
- `apps/web` — `$0/mo` Cloudflare Pages 100% browser-local workbench (`CSP connect-src 'none'`) + 72-page programmatic SEO generator
- `workers/license-issuer` — `$0/mo` Cloudflare Worker for Dodo Payments webhook → offline Ed25519 license key minting
