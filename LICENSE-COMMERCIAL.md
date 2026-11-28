# AnnexSeal Commercial Source-Available License (Pro Modules)

Copyright (c) 2026 AnnexSeal (<annexseal@gmail.com>). All rights reserved.

This license governs the **Pro / Commercial Modules** of AnnexSeal, including:
- Deterministic SBOM Auto-Healer & Converter (`packages/core/src/healer/*`)
- Multi-SBOM Merger & Deduplicator (`packages/core/src/merge/*`)
- OpenVEX v0.2.0 & CSAF 2.0 VEX Exporters (`generateOpenVex`, `generateCsaf20Vex`)
- Ed25519-Signed 10-Year EU CRA Annex VII Bundle Packager (`createAnnexViiBundle`)
- ENISA SRP 24h / 72h / 14d Dossier Generator (`packages/core/src/packager/enisa-srp.ts`)
- Pro CLI commands (`heal`, `merge`, `convert`, `vex`, `pack`, `enisa-dossier`) and Pro Web Workbench export actions.

## 1. Permitted Use Without a Paid License (Audit & Evaluation)
You may inspect, audit, and review the source code of the Pro Modules for security assurance, air-gapped procurement approval, and vulnerability verification, and run built-in `--demo` / browser live preview modes for internal evaluation.

## 2. Commercial & Production Use Requires a Paid License
Any commercial, internal organizational, CI/CD pipeline, or production execution of the Pro Modules requires a valid, unexpired, non-revoked **AnnexSeal Team Pro** or **Org Air-Gapped** offline cryptographic license key (`ANX1.<payload>.<sig>`) purchased from AnnexSeal (https://annexseal.pages.dev/#pricing).

- **Team Pro:** Licensed for one legal organization across unlimited internal repositories, products, and CI runners during the active subscription period.
- **Org Air-Gapped:** Includes Team Pro rights plus organization-owned signing keys, custom offline KEV databases, and multi-client compliance consultancy packaging rights.

## 3. Prohibited Actions
Without prior written permission from AnnexSeal, you may NOT:
1. Remove, disable, patch out, or circumvent `verifyOfflineLicenseKey`, `hasProEntitlement`, or license enforcement checks to use Pro Modules without a valid paid license.
2. Redistribute, resell, host as a competing SaaS/API service, or publish modified/unlocked builds of the Pro Modules.
3. Share or transfer your organization's `ANX1` license key outside your licensed legal organization (except Org Air-Gapped consultancy delivery of generated output artifacts to clients).

## 4. Warranty & Liability Disclaimer
THE PRO MODULES ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. ANNEXSEAL DOES NOT PROVIDE LEGAL ADVICE OR NOTIFIED BODY CERTIFICATION. MANUFACTURERS REMAIN SOLELY RESPONSIBLE FOR STATUTORY EU CRA, BSI, AND US FDA FILINGS.
