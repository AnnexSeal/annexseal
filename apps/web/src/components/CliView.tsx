import { useState } from 'react';
import { BRAND } from '../brand.js';
import { IconArrowRight, IconArrowUpRight, IconCheck, IconCopy } from './Icons.js';

type SnippetTab = 'npx' | 'action' | 'airgap';

const SNIPPETS: Record<SnippetTab, { title: string; subtitle: string; code: string }> = {
  npx: {
    title: 'Zero-Install CLI (npm / npx)',
    subtitle: 'Runs 100% locally on Linux, macOS, and Windows — zero telemetry or phone-home.',
    code: `# 1. Free BSI TR-03183-2 v2.1.0, US FDA 510(k), or CISA 2025 Gate (JSON/XML/SPDX-TV)
npx annexseal validate sbom.xml --profile bsi-tr-03183-2-v2.1 --format sarif -o cra.sarif --fail-on-error
npx annexseal validate medtech-sbom.json --profile us-fda-510k --fail-on-error

# 2. Free Release Diff (version drift, copyleft escalations & KEV regressions)
npx annexseal diff release-v1.json release-v2.json --format markdown --fail-on-new-kev --fail-on-copyleft

# 3. Free Copyleft License Gate & EU CRA Annex III/IV Risk Classifier
npx annexseal licenses sbom.json --block-strong-copyleft --block-source-available
npx annexseal classify --category annex-iii-c2-firewalls-ids

# 4. Pro: Merge heterogeneous SBOMs (firmware + backend + mobile) & Auto-Heal with 11 lockfiles
export ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<ed25519-sig>"
npx annexseal merge firmware.spdx backend.xml mobile.json --product "EdgeSuite" --version 3.0.0 -o unified.json
npx annexseal heal unified.json --lockfile pnpm-lock.yaml --artifacts-dir ./dist -o sbom-bsi-1.6.json

# 5. Pro: Seal Ed25519-signed 10-Year CRA Annex VII Archive & Free Auditor Verify
npx annexseal pack sbom-bsi-1.6.json --manufacturer "EuroEdge GmbH" --address "Berlin, DE" --email psirt@euroedge.eu -o annex-vii.zip
npx annexseal verify annex-vii.zip`,
  },
  action: {
    title: 'GitHub Actions Marketplace Gate & Release Packager',
    subtitle: 'Drop into .github/workflows/cra-gate.yml — writes PR summary markdown + SARIF.',
    code: `name: EU CRA & BSI TR-03183-2 Gate
on: [push, pull_request]

jobs:
  cra-compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: AnnexSeal BSI v2.1.0 Gate & Annex VII Seal
        uses: AnnexSeal/annexseal@v1.1.0
        with:
          sbom-path: dist/sbom.json
          lockfile-path: package-lock.json
          artifacts-dir: dist
          mode: pack # validate (Free) | heal (Pro) | pack (Pro)
          manufacturer: "EuroEdge GmbH"
          manufacturer-email: "psirt@euroedge.eu"
          license-key: \${{ secrets.ANNEXSEAL_LICENSE_KEY }}
          sarif-output: annexseal.sarif
          fail-on-error: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: annexseal.sarif`,
  },
  airgap: {
    title: 'Air-Gapped Defense / OT Runner Setup',
    subtitle: 'Verify offline Ed25519 keys, inject custom KEV JSON snapshots, and use org signing keys.',
    code: `# Generate an organization-owned Ed25519 signing keypair once (keep .priv.hex in HSM/Vault)
npx annexseal keygen -o ./keys/org-annex-vii

# Verify your offline license key with zero internet connectivity
npx annexseal license --key "$ANNEXSEAL_LICENSE_KEY"

# Validate with a custom offline vulnerability snapshot
npx annexseal validate firmware-sbom.json --kev-db ./offline/cisa-kev-latest.json --fail-on-error

# Seal 10-year Annex VII archive with your org's Ed25519 private key
npx annexseal pack firmware-sbom.json \\
  --signing-key "$(cat ./keys/org-annex-vii.priv.hex)" \\
  --manufacturer "Alpine Controls GmbH" \\
  --address "Munich, Germany" \\
  --email psirt@controls.example.eu \\
  -o firmware-v2.4-annex-vii.zip

# Verify archive against your pinned org public key
npx annexseal verify firmware-v2.4-annex-vii.zip --pubkey "$(cat ./keys/org-annex-vii.pub.hex)"`,
  },
};

export function CliView({ onOpenPricing }: { onOpenPricing: () => void }) {
  const [tab, setTab] = useState<SnippetTab>('npx');
  const [copied, setCopied] = useState(false);
  const active = SNIPPETS[tab];

  return (
    <section className="band" style={{ borderBottom: 'none' }}>
      <div className="container">
        <div className="arch-frame band-pad">
          <div className="band-header">
            <div className="band-kicker">
              MIT Free Core · Commercial Pro · Node.js 20+ · GitHub Actions Marketplace
            </div>
            <h2 className="band-title">CLI &amp; CI/CD Automation (Zero Cloud Dependencies)</h2>
            <p className="band-sub">
              Run the exact same deterministic TypeScript engine in local terminals, air-gapped
              Docker containers, or GitHub Actions with exit-code gating and SARIF 2.1.0 Code
              Scanning output.
            </p>
          </div>

          <div className="card" style={{ marginBottom: 24 }}>
            <div className="toolbar">
              <div className="seg-group">
                <button
                  type="button"
                  className={`seg-btn ${tab === 'npx' ? 'active' : ''}`}
                  onClick={() => setTab('npx')}
                >
                  npm / npx CLI
                </button>
                <button
                  type="button"
                  className={`seg-btn ${tab === 'action' ? 'active' : ''}`}
                  onClick={() => setTab('action')}
                >
                  GitHub Action
                </button>
                <button
                  type="button"
                  className={`seg-btn ${tab === 'airgap' ? 'active' : ''}`}
                  onClick={() => setTab('airgap')}
                >
                  Air-Gapped / Custom Keys
                </button>
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    void navigator.clipboard?.writeText(active.code);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1500);
                  }}
                >
                  {copied ? <IconCheck size={13} /> : <IconCopy size={13} />}
                  {copied ? 'Copied Snippet' : 'Copy Snippet'}
                </button>
                <a
                  href={`https://www.npmjs.com/package/${BRAND.npmPackage}`}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-sm"
                >
                  npm
                  <IconArrowUpRight size={13} />
                </a>
                <a
                  href={`${BRAND.githubRepo}/releases`}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-sm"
                >
                  GitHub Action
                  <IconArrowUpRight size={13} />
                </a>
              </div>
            </div>

            <div style={{ marginBottom: 12 }}>
              <strong style={{ color: 'var(--ink)', fontSize: 15 }}>{active.title}</strong>
              <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{active.subtitle}</div>
            </div>

            <div className="code-box" style={{ maxHeight: 'none' }}>
              {active.code}
            </div>
          </div>

          <div className="card">
            <div className="toolbar" style={{ marginBottom: 12 }}>
              <h3 className="section-heading" style={{ margin: 0 }}>
                CLI Command &amp; Exit-Code Reference
              </h3>
              <button type="button" className="btn btn-sm btn-seal" onClick={onOpenPricing}>
                Get Pro Offline CI Key
                <IconArrowRight size={13} />
              </button>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Command</th>
                    <th>Tier</th>
                    <th>Description</th>
                    <th>Exit Codes</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><code>annexseal validate &lt;sbom&gt;</code></td>
                    <td><span className="stamp stamp-free">Free</span></td>
                    <td>
                      Validate BSI v2.1.0, EU CRA, US FDA 510(k), CISA 2025, or NTIA (JSON, XML,{' '}
                      <code>.spdx</code>)
                    </td>
                    <td><code>0</code> pass · <code>1</code> error with <code>--fail-on-error</code></td>
                  </tr>
                  <tr>
                    <td><code>annexseal diff &lt;a&gt; &lt;b&gt;</code></td>
                    <td><span className="stamp stamp-free">Free</span></td>
                    <td>
                      Release diff: added/removed components, copyleft escalations, new/resolved
                      KEVs, Markdown
                    </td>
                    <td><code>0</code> clean · <code>1</code> drift on <code>--fail-on-*</code></td>
                  </tr>
                  <tr>
                    <td><code>annexseal licenses &lt;sbom&gt;</code></td>
                    <td><span className="stamp stamp-free">Free</span></td>
                    <td>
                      Offline copyleft &amp; restricted license CI gate (GPL/AGPL/LGPL/SSPL/unknown
                      allow/deny)
                    </td>
                    <td><code>0</code> pass · <code>1</code> policy violation</td>
                  </tr>
                  <tr>
                    <td><code>annexseal classify</code></td>
                    <td><span className="stamp stamp-free">Free</span></td>
                    <td>
                      EU CRA Annex III (Class I/II) &amp; Annex IV statutory product risk &amp;
                      Notified Body classifier
                    </td>
                    <td><code>0</code> classified</td>
                  </tr>
                  <tr>
                    <td><code>annexseal verify &lt;bundle.zip&gt;</code></td>
                    <td><span className="stamp stamp-free">Free</span></td>
                    <td>
                      Verify Ed25519 <code>MANIFEST.sig</code> + SHA-256 of every archived Annex VII
                      file
                    </td>
                    <td><code>0</code> valid · <code>1</code> tampered/invalid</td>
                  </tr>
                  <tr>
                    <td><code>annexseal merge &lt;a&gt; &lt;b&gt;... -o &lt;out&gt;</code></td>
                    <td><span className="stamp stamp-pro">Pro</span></td>
                    <td>
                      Merge 2..N heterogeneous SBOMs with PURL dedupe, hash union &amp; dependency
                      rewrite
                    </td>
                    <td><code>0</code> merged · <code>2</code> license required</td>
                  </tr>
                  <tr>
                    <td><code>annexseal heal &lt;sbom&gt; -o &lt;out&gt;</code></td>
                    <td><span className="stamp stamp-pro">Pro</span></td>
                    <td>
                      Upgrade to CDX 1.6 / SPDX 3.0.1, decode SHA-512 across 11 lockfiles + local
                      artifacts
                    </td>
                    <td><code>0</code> healed · <code>2</code> license required</td>
                  </tr>
                  <tr>
                    <td><code>annexseal pack &lt;sbom&gt; -o &lt;zip&gt;</code></td>
                    <td><span className="stamp stamp-pro">Pro</span></td>
                    <td>
                      Build Ed25519-signed 10-year CRA Annex VII archive (10 files + DoC + Auditor
                      HTML)
                    </td>
                    <td><code>0</code> sealed · <code>2</code> license required</td>
                  </tr>
                  <tr>
                    <td><code>annexseal enisa-dossier</code></td>
                    <td><span className="stamp stamp-pro">Pro</span></td>
                    <td>
                      Generate copy-ready ENISA SRP 24h / 72h / 14d manual web-portal submission
                      dossier
                    </td>
                    <td><code>0</code> emitted · <code>2</code> license required</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
