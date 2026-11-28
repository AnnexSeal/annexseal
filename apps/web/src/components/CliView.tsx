import { useState } from 'react';
import { BRAND } from '../brand.js';

type SnippetTab = 'npx' | 'action' | 'airgap';

const SNIPPETS: Record<SnippetTab, { title: string; subtitle: string; code: string }> = {
  npx: {
    title: 'Zero-Install CLI (npm / npx)',
    subtitle: 'Runs 100% locally on Linux, macOS, and Windows — zero telemetry or phone-home.',
    code: `# 1. Free BSI TR-03183-2 v2.1.0 & Offline KEV Gate (outputs SARIF 2.1.0)
npx annexseal validate sbom.json --format sarif -o cra.sarif --fail-on-error

# 2. Pro: Auto-heal CycloneDX 1.4/1.5 -> 1.6 with real lockfile + dist SHA-512 digests
export ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<ed25519-sig>"
npx annexseal heal sbom.json \\
  --lockfile package-lock.json \\
  --artifacts-dir ./dist \\
  --supplier "EuroEdge GmbH" --email psirt@euroedge.eu \\
  -o sbom-bsi-1.6.json

# 3. Pro: Lossless conversion to SPDX 3.0.1 JSON-LD
npx annexseal convert sbom-bsi-1.6.json --to spdx-3.0.1 -o sbom-spdx-3.0.1.jsonld

# 4. Pro: Seal Ed25519-signed 10-Year CRA Annex VII Archive
npx annexseal pack sbom-bsi-1.6.json \\
  --manufacturer "EuroEdge GmbH" \\
  --address "Berlin, Germany" \\
  --email psirt@euroedge.eu \\
  -o release-annex-vii.zip

# 5. Free: Independent Auditor Tamper Verification (0 network calls)
npx annexseal verify release-annex-vii.zip`,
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
        uses: AnnexSeal/annexseal@v1.0.1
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
        <div className="band-header">
          <div className="eyebrow" style={{ marginBottom: 12 }}>
            MIT Core Engine • Node.js 20+ • GitHub Actions Marketplace
          </div>
          <h2 className="band-title">CLI &amp; CI/CD Automation (Zero Cloud Dependencies)</h2>
          <p className="band-sub">
            Run the exact same deterministic TypeScript engine in local terminals, air-gapped Docker
            containers, or GitHub Actions with exit-code gating and SARIF 2.1.0 Code Scanning output.
          </p>
        </div>

        <div className="card" style={{ marginBottom: 24 }}>
          <div className="toolbar">
            <div className="nav-pills">
              <button
                type="button"
                className={`nav-pill ${tab === 'npx' ? 'active' : ''}`}
                onClick={() => setTab('npx')}
              >
                npm / npx CLI
              </button>
              <button
                type="button"
                className={`nav-pill ${tab === 'action' ? 'active' : ''}`}
                onClick={() => setTab('action')}
              >
                GitHub Action
              </button>
              <button
                type="button"
                className={`nav-pill ${tab === 'airgap' ? 'active' : ''}`}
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
                {copied ? '✓ Copied Snippet' : 'Copy Snippet'}
              </button>
              <a
                href={`https://www.npmjs.com/package/${BRAND.npmPackage}`}
                target="_blank"
                rel="noreferrer"
                className="btn btn-sm"
              >
                View on npm ↗
              </a>
              <a
                href={`${BRAND.githubRepo}/releases/tag/v1.0.1`}
                target="_blank"
                rel="noreferrer"
                className="btn btn-sm"
              >
                GitHub Action ↗
              </a>
            </div>
          </div>

          <div style={{ marginBottom: 12 }}>
            <strong style={{ color: '#fff', fontSize: 15 }}>{active.title}</strong>
            <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{active.subtitle}</div>
          </div>

          <div className="code-box" style={{ maxHeight: 'none' }}>
            {active.code}
          </div>
        </div>

        <div className="card">
          <div className="toolbar" style={{ marginBottom: 12 }}>
            <h3 style={{ margin: 0, fontSize: 16 }}>CLI Command &amp; Exit-Code Reference</h3>
            <button type="button" className="btn btn-sm btn-emerald" onClick={onOpenPricing}>
              Get Pro Offline CI Key →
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
                  <td><span className="free-tag">Free</span></td>
                  <td>Validate 26 BSI v2.1.0 &amp; CRA rules; output table, JSON, Markdown, or SARIF 2.1.0</td>
                  <td><code>0</code> pass • <code>1</code> error with <code>--fail-on-error</code></td>
                </tr>
                <tr>
                  <td><code>annexseal verify &lt;bundle.zip&gt;</code></td>
                  <td><span className="free-tag">Free</span></td>
                  <td>Verify Ed25519 <code>MANIFEST.sig</code> + SHA-256 of every archived Annex VII file</td>
                  <td><code>0</code> valid • <code>1</code> tampered/invalid</td>
                </tr>
                <tr>
                  <td><code>annexseal heal &lt;sbom&gt; -o &lt;out&gt;</code></td>
                  <td><span className="pro-tag">Pro</span></td>
                  <td>Upgrade CDX 1.4/1.5 → 1.6 or SPDX 3.0.1, decode lockfile SHA-512, fix graph (or <code>--demo</code>)</td>
                  <td><code>0</code> healed • <code>2</code> license required</td>
                </tr>
                <tr>
                  <td><code>annexseal pack &lt;sbom&gt; -o &lt;zip&gt;</code></td>
                  <td><span className="pro-tag">Pro</span></td>
                  <td>Build Ed25519-signed 10-year CRA Annex VII archive (10 files + DoC + Auditor HTML)</td>
                  <td><code>0</code> sealed • <code>2</code> license required</td>
                </tr>
                <tr>
                  <td><code>annexseal enisa-dossier</code></td>
                  <td><span className="pro-tag">Pro</span></td>
                  <td>Generate copy-ready ENISA SRP 24h / 72h / 14d manual web-portal submission dossier</td>
                  <td><code>0</code> emitted • <code>2</code> license required</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
