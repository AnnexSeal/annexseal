import { useState } from 'react';
import { BUILTIN_KEV_FEED_VERSION } from '@annexseal/core';
import { PricingView } from './PricingView.js';

interface OverviewViewProps {
  onOpenWorkbench: (tab?: 'inspect' | 'heal' | 'vex' | 'pack' | 'enisa') => void;
  onOpenCli: () => void;
  onOpenPricing: () => void;
  onOpenLicenseModal: () => void;
}

export function OverviewView({
  onOpenWorkbench,
  onOpenCli,
  onOpenPricing,
  onOpenLicenseModal,
}: OverviewViewProps) {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const npxCmd = 'npx annexseal validate sbom.json --fail-on-error';

  return (
    <div>
      {/* Hero */}
      <section className="landing-hero">
        <div className="container hero-grid">
          <div>
            <div className="eyebrow">
              ● EU CRA Art. 14 Live (Sep 2026) • Full CE-Mark Mandate Dec 2027
            </div>
            <h1 className="hero-title">
              Auto-Heal EU CRA SBOMs &amp; Seal{' '}
              <span className="hero-title-accent">10-Year Annex VII Archives</span> Offline.
            </h1>
            <p className="hero-lead">
              Free linters only tell you your SBOM failed <strong>BSI TR-03183-2 v2.1.0</strong>.
              AnnexSeal deterministically upgrades CycloneDX 1.4/1.5 &amp; SPDX 2.3 into compliant{' '}
              <strong>CycloneDX 1.6 / SPDX 3.0.1</strong> with real lockfile <code>SHA-512</code>{' '}
              digests, offline CISA KEV VEX triage, and <code>Ed25519</code>-signed release bundles
              — with <strong>0 bytes leaving your machine</strong>.
            </p>

            <div className="hero-cta-row">
              <button
                type="button"
                className="btn btn-primary btn-lg"
                onClick={() => onOpenWorkbench('inspect')}
              >
                Launch Zero-Egress Workbench →
              </button>
              <button type="button" className="btn btn-lg" onClick={onOpenPricing}>
                See Pricing ($49/mo)
              </button>
            </div>

            <div className="npx-copy-bar">
              <span style={{ color: 'var(--emerald-soft)' }}>$</span>
              <span>{npxCmd}</span>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ padding: '3px 8px', fontSize: 11 }}
                onClick={() => {
                  void navigator.clipboard?.writeText(npxCmd);
                  setCopiedCmd(true);
                  setTimeout(() => setCopiedCmd(false), 1500);
                }}
              >
                {copiedCmd ? 'Copied' : 'Copy'}
              </button>
            </div>

            <div className="hero-stats">
              <div>
                <div className="hero-stat-num">26 Rules</div>
                <div className="hero-stat-label">BSI TR-03183-2 v2.1.0</div>
              </div>
              <div>
                <div className="hero-stat-num">0 Bytes</div>
                <div className="hero-stat-label">CSP connect-src &apos;none&apos;</div>
              </div>
              <div>
                <div className="hero-stat-num">Ed25519</div>
                <div className="hero-stat-label">10-Yr Tamper-Proof Seal</div>
              </div>
            </div>
          </div>

          {/* Interactive Live Proof Card */}
          <div className="proof-card">
            <div className="proof-card-bar">
              <div className="proof-dots">
                <span />
                <span />
                <span />
              </div>
              <span>edge-gateway-dirty-cdx-1.4.json</span>
              <span className="free-tag">Air-Gapped</span>
            </div>
            <div className="proof-body">
              <div className="proof-score-row">
                <div className="score-pill-box">
                  <div className="kpi-label">Before Heal</div>
                  <div className="kpi-val bad" style={{ fontSize: 28 }}>
                    4 / 100
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-dim)' }}>
                    32 errors • Legacy CDX 1.4
                  </div>
                </div>
                <div style={{ fontFamily: 'var(--mono)', color: 'var(--emerald)', fontWeight: 900, fontSize: 18 }}>
                  ──▶
                </div>
                <div className="score-pill-box after">
                  <div className="kpi-label" style={{ color: 'var(--emerald-soft)' }}>
                    After AnnexSeal
                  </div>
                  <div className="kpi-val good" style={{ fontSize: 28 }}>
                    100 / 100
                  </div>
                  <div style={{ fontSize: 11.5, color: '#a7f3d0' }}>
                    BSI v2.1.0 + VEX + Signed
                  </div>
                </div>
              </div>

              <ul className="proof-checklist">
                <li>
                  <span>Schema upgraded CDX 1.4 → CycloneDX 1.6 &amp; SPDX 3.0.1</span>
                  <span className="free-tag">Fixed</span>
                </li>
                <li>
                  <span>Real SRI SHA-512 digests decoded from package-lock.json</span>
                  <span className="free-tag">3 Hashes</span>
                </li>
                <li>
                  <span>Offline CISA KEV caught: CVE-2024-3094 (xz@5.6.1)</span>
                  <span className="sev error">CVSS 10</span>
                </li>
                <li>
                  <span>10-File Annex VII ZIP sealed with Ed25519 until 2036</span>
                  <span className="pro-tag">Sealed</span>
                </li>
              </ul>

              <div style={{ display: 'flex', gap: 10 }}>
                <button
                  type="button"
                  className="btn btn-emerald"
                  style={{ flex: 1 }}
                  onClick={() => onOpenWorkbench('heal')}
                >
                  Try This Live Auto-Heal →
                </button>
                <button type="button" className="btn" onClick={onOpenCli}>
                  CI / Action
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4 Core Pillars */}
      <section className="band">
        <div className="container">
          <div className="band-header">
            <h2 className="band-title">Built for Embedded, OT &amp; Enterprise Security Teams</h2>
            <p className="band-sub">
              Everything required to move from raw Syft/Trivy/Yocto SBOM exports to audit-ready EU
              CRA releases without uploading sensitive firmware inventories to third-party clouds.
            </p>
          </div>

          <div className="feature-grid">
            <div className="feature-card">
              <div className="feature-icon">01</div>
              <h3>Deterministic SBOM Auto-Healer &amp; Converter</h3>
              <p>
                Automatically upgrades legacy CycloneDX 1.4/1.5 &amp; deprecated SPDX 2.3 into
                strict <strong>CycloneDX 1.6</strong> or <strong>SPDX 3.0.1 JSON-LD</strong>.
                Decodes real <code>SHA-512</code> hashes from <code>package-lock.json</code>,
                enriches <code>Cargo.lock</code> / <code>go.sum</code> / <code>requirements.txt</code>{' '}
                / <code>pom.xml</code>, normalizes SPDX licenses, and repairs broken dependency edges.
              </p>
              <div className="feature-meta">Fixes 46+ BSI §5.2 / §5.3 errors in &lt;50ms locally</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">02</div>
              <h3>Air-Gapped CISA KEV &amp; OpenVEX / CSAF 2.0</h3>
              <p>
                Matches shipped components against an offline CISA KEV &amp; critical CVE snapshot (
                <code>{BUILTIN_KEV_FEED_VERSION}</code>, extendable via <code>--kev-db</code>).
                Document unreachable firmware flaws with standard <code>not_affected</code> VEX
                justifications and export <strong>OpenVEX v0.2.0</strong> + <strong>CSAF 2.0</strong>.
              </p>
              <div className="feature-meta">Zero outbound API calls • Weekly KEV index refresh</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">03</div>
              <h3>Ed25519-Signed 10-Year Annex VII Archive</h3>
              <p>
                Compiles all 8 statutory EU CRA Annex VII components into a reproducible{' '}
                <code>.zip</code>: both SBOM formats, VEX, SARIF 2.1.0, print-ready Auditor HTML/PDF
                Report, EU Declaration of Conformity (Annex V), and SHA-256 <code>MANIFEST.json</code>{' '}
                signed with <code>Ed25519</code>. Auditors verify bundles for free offline.
              </p>
              <div className="feature-meta">Tamper-evident 10-year retention per CRA Art. 13(13)</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">04</div>
              <h3>ENISA SRP 24h / 72h / 14d Manual Portal Dossier</h3>
              <p>
                ENISA&apos;s Single Reporting Platform (<code>portal.cra-srp.enisa.europa.eu</code>)
                launched Sep 11, 2026 with <strong>manual EU Login web forms only (no API)</strong>.
                AnnexSeal computes statutory UTC deadlines and generates copy-ready dossiers mapped
                field-for-field to all 5 SRP portal sections.
              </p>
              <div className="feature-meta">Pre-filled directly from active unmitigated SBOM CVEs</div>
            </div>
          </div>
        </div>
      </section>

      {/* Why AnnexSeal Comparison */}
      <section className="band band-alt">
        <div className="container">
          <div className="band-header">
            <h2 className="band-title">Why Teams Switch From Free Linters &amp; Cloud SaaS</h2>
            <p className="band-sub">
              No per-product SaaS caps, no cloud uploads of proprietary firmware BOMs, and no manual
              JSON patching before every release.
            </p>
          </div>
          <div className="compare-wrap">
            <table className="compare-table">
              <thead>
                <tr>
                  <th>Capability</th>
                  <th>Free OSS Linters</th>
                  <th>Cloud CRA SaaS (€99–€2k/mo)</th>
                  <th className="hl" style={{ color: '#fff' }}>
                    AnnexSeal ($399/yr)
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>BSI TR-03183-2 v2.1.0 validation + SARIF 2.1.0</td>
                  <td>✓ Reports errors</td>
                  <td>✓ Cloud hosted</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ Free Forever (Offline)
                  </td>
                </tr>
                <tr>
                  <td>Deterministic CDX 1.4/1.5 → 1.6 &amp; SPDX 3.0.1 Auto-Heal</td>
                  <td style={{ color: 'var(--text-dim)' }}>✕ Manual JSON fixes</td>
                  <td>Partial</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ 1-Click + Lockfile SHA-512
                  </td>
                </tr>
                <tr>
                  <td>Zero-Egress / Air-Gapped (0 bytes uploaded)</td>
                  <td>✓ Local CLI only</td>
                  <td style={{ color: 'var(--red)' }}>✕ Cloud upload required</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ CSP Locked Web + Offline CLI
                  </td>
                </tr>
                <tr>
                  <td>Ed25519-Signed 10-Year Annex VII ZIP + Free Verifier</td>
                  <td style={{ color: 'var(--text-dim)' }}>✕</td>
                  <td>Vendor lock-in</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ Portable Open Archive
                  </td>
                </tr>
                <tr>
                  <td>Unlimited Products &amp; Repositories</td>
                  <td>✓</td>
                  <td style={{ color: 'var(--amber)' }}>10–50 product caps</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ Unlimited Products
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Prominent Pricing right inside Overview */}
      <PricingView
        compact
        onOpenWorkbench={() => onOpenWorkbench('inspect')}
        onOpenLicenseModal={onOpenLicenseModal}
      />
    </div>
  );
}
