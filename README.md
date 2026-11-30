# AnnexSeal

**Zero-Egress EU Cyber Resilience Act (CRA), BSI TR-03183-2 v2.1.0 & US FDA 510(k) SBOM Auto-Healer, Release Diff, Multi-SBOM Merger, Offline CISA KEV Triage & Ed25519-Signed 10-Year Annex VII Packager.**

[![npm version](https://img.shields.io/npm/v/annexseal?color=b94422&label=npm%20annexseal)](https://www.npmjs.com/package/annexseal)
[![Zero Egress](https://img.shields.io/badge/CSP-connect--src%20'none'-157347)](https://annexseal.pages.dev/)
[![Offline CISA KEV](https://img.shields.io/badge/Offline%20CISA%20KEV-1%2C808%20CVEs-141518)](https://annexseal.pages.dev/kev/)
[![License](https://img.shields.io/badge/License-MIT%20Core%20%2B%20Commercial%20Pro-525660)](./LICENSE)

**0 bytes ever leave your browser or CI runner.** Live Zero-Egress Workbench: **[https://annexseal.pages.dev](https://annexseal.pages.dev/)**

<p align="center">
  <a href="https://annexseal.pages.dev/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/hero-carbon.png" />
      <source media="(prefers-color-scheme: light)" srcset="./docs/assets/hero-paper.png" />
      <img alt="AnnexSeal Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 Workbench" src="./docs/assets/hero-paper.png" width="100%" />
    </picture>
  </a>
</p>

<details>
<summary><strong>Preview: 7-Tab Browser-Local Workbench (Inspector · Auto-Heal · KEV/VEX · Annex VII · ENISA SRP · Diff &amp; Merge · Licenses &amp; CRA)</strong></summary>

<br />

![AnnexSeal Workbench Inspector — Braun Carbon Theme](./docs/assets/workbench-carbon.png)

</details>

---

## Why AnnexSeal?

Free SBOM linters only tell you your CycloneDX or SPDX file failed **BSI TR-03183-2 v2.1.0**. Cloud compliance platforms charge per product and force you to upload sensitive firmware inventories. **AnnexSeal v1.1.1** fixes the hard parts locally and deterministically:

1. **Multi-Regulation Offline Inspector (Free, 5 Profiles + SARIF 2.1.0):** Validates **CycloneDX JSON/XML (1.4–1.6)** and **SPDX JSON/Tag-Value (2.2/2.3/3.0.1)** against **BSI TR-03183-2 v2.1.0**, **EU CRA**, **US FDA 510(k) MedTech**, **CISA 2025 Minimum Elements**, and **NTIA**.
2. **Full Official Offline CISA KEV Catalog (`1,808+` CVEs) + OpenVEX / CSAF 2.0 Triage:** Scans SBOMs completely offline against the bundled official CISA KEV catalog plus curated exact-semver OSS/embedded rules (extendable via `--kev-db`). Export `OpenVEX v0.2.0` + `CSAF 2.0 VEX` (Pro).
3. **Multi-SBOM Release Diff & Heterogeneous Merger:**
   - **Release Diff (Free):** Compare `v1` vs `v2` SBOMs for added/removed components, version upgrades/downgrades, **copyleft license escalations (MIT → AGPL/GPL/SSPL)**, and new/resolved KEVs with PR-ready Markdown and CI exit gates.
   - **Multi-SBOM Merger (Pro):** Merge `2..N` heterogeneous SBOMs (e.g., Yocto firmware `.spdx` + backend XML + web JSON) with full PURL deduplication, hash/license unioning, and rewritten dependency graphs.
4. **Copyleft License Gate & EU CRA Annex III / IV Risk Classifier (Free):** Enforce GPL/AGPL/LGPL/SSPL/unknown license policy gates in CI and classify products against statutory CRA Annex III (Class I/II) & Annex IV rules (Module A vs Notified Body).
5. **Deterministic Auto-Healer Across 11 Lockfile Ecosystems + Local Binary SHA-512 (Pro):**
   - Upgrades CycloneDX JSON/XML & SPDX 2.3/Tag-Value → strict **CycloneDX 1.6** or **SPDX 3.0.1 JSON-LD**.
   - Decodes real `SHA-512` hashes & enriches PURLs across **11 lockfile ecosystems** (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, `requirements.txt`, `poetry.lock`, `uv.lock`, `pom.xml`, `composer.lock`, `Gemfile.lock`, `.NET packages.lock.json`) plus local binary hashing (`--artifacts-dir` or browser-local Web Worker dropper).
6. **Ed25519-Signed 10-Year CRA Annex VII Bundle Packager (Pro) + ENISA SRP Dossier (Pro) + Free Verifier:** Seals all 10 statutory files into one reproducible `.zip` signed with `Ed25519` (`MANIFEST.sig`) and prepares copy-ready ENISA SRP `24h` / `72h` / `14d` manual web-portal dossiers.

## Quickstart (CLI)

```bash
# Free: validate BSI v2.1.0 or US FDA 510(k) & emit SARIF 2.1.0
npx annexseal validate sbom.xml --profile bsi-tr-03183-2-v2.1 --format sarif -o cra.sarif --fail-on-error
npx annexseal validate medtech.json --profile us-fda-510k --fail-on-error

# Free: diff two releases for copyleft escalations & new KEVs
npx annexseal diff v1.json v2.json --format markdown --fail-on-new-kev --fail-on-copyleft

# Free: copyleft policy gate & EU CRA Annex III/IV classifier
npx annexseal licenses sbom.json --block-strong-copyleft --block-source-available
npx annexseal classify --category annex-iii-c2-firewalls-ids

# Pro: merge subsystem SBOMs & auto-heal with real lockfile + binary SHA-512 digests
export ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<ed25519-sig>"
npx annexseal merge firmware.spdx backend.xml ui.json --product "EdgeSuite" --version 3.0.0 -o unified.json
npx annexseal heal unified.json --lockfile pnpm-lock.yaml --artifacts-dir ./dist -o sbom-bsi-1.6.json

# Pro: seal Ed25519-signed 10-Year Annex VII Archive & Free Auditor Verify
npx annexseal pack sbom-bsi-1.6.json --manufacturer "EuroEdge GmbH" --address "Berlin, DE" --email psirt@euroedge.eu -o release-annex-vii.zip
npx annexseal verify release-annex-vii.zip
```

## GitHub Action

```yaml
- name: EU CRA & BSI TR-03183-2 Gate
  uses: AnnexSeal/annexseal@v1.1.1
  with:
    sbom-path: dist/sbom.json
    lockfile-path: pnpm-lock.yaml
    artifacts-dir: dist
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
- `action/` — Publishable GitHub Action (`AnnexSeal/annexseal`)
- `apps/web` — `$0/mo` Cloudflare Pages 100% browser-local workbench (`CSP connect-src 'none'`) + 91-page programmatic compliance hub
- `workers/license-issuer` — `$0/mo` Cloudflare Worker for Dodo Payments webhook → offline Ed25519 license key minting & optional Resend auto-email delivery

## Licensing

AnnexSeal uses a dual license (see [`LICENSE`](./LICENSE) and [`LICENSE-COMMERCIAL.md`](./LICENSE-COMMERCIAL.md)):
- **Free / Community Modules (MIT):** SBOM & lockfile parsers, BSI/CRA/FDA/CISA validator, offline KEV matcher, Release Diff, Copyleft License Gate, EU CRA Classifier, and Annex VII tamper verifier (`validate`, `diff`, `licenses`, `classify`, `verify`).
- **Pro / Commercial Modules (AnnexSeal Commercial Source-Available License):** Auto-Healer, Multi-SBOM Merger, OpenVEX/CSAF 2.0 exporters, Ed25519 10-Year Annex VII Packager, and ENISA SRP Dossier generator (`heal`, `merge`, `convert`, `vex`, `pack`, `enisa-dossier`). Source is visible for air-gapped security auditing; production/commercial execution requires a valid offline `ANX1` key.
