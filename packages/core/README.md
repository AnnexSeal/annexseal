# @annexseal/core

Pure TypeScript, zero-egress EU Cyber Resilience Act (CRA) & BSI TR-03183-2 v2.1.0 SBOM engine powering the [`annexseal`](https://www.npmjs.com/package/annexseal) CLI, GitHub Action, and browser-local workbench (https://annexseal.pages.dev/).

Runs identically in Node.js, Browser Web Workers, and Cloudflare Workers:
- Parses CycloneDX `1.4–1.6` JSON, SPDX `2.3` JSON, and SPDX `3.0.1` JSON-LD
- Decodes real SRI `SHA-512` hashes from `package-lock.json` + parses `Cargo.lock`, `go.sum`, `requirements.txt`, `pom.xml`
- Validates 26 BSI TR-03183-2 v2.1.0 & EU CRA rules + emits `SARIF 2.1.0`
- Deterministically auto-heals & converts losslessly `CycloneDX 1.6 <-> SPDX 3.0.1`
- Offline CISA KEV matching + `OpenVEX v0.2.0` / `CSAF 2.0` VEX generation
- Zero-dependency deterministic ZIP + `Ed25519`-signed 10-year CRA Annex VII bundler & tamper verifier
- ENISA SRP `24h` / `72h` / `14d` manual portal dossier generator
