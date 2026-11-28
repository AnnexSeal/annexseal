import { useState } from 'react';
import { CISA_KEV_CATALOG_VERSION, CISA_KEV_TOTAL_COUNT } from '@annexseal/core';
import { PricingView } from './PricingView.js';
import type { WorkbenchTab } from './WorkbenchView.js';

interface OverviewViewProps {
  onOpenWorkbench: (tab?: WorkbenchTab) => void;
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
              AnnexSeal deterministically upgrades CycloneDX JSON/XML &amp; SPDX 2.3/Tag-Value into
              strict <strong>CycloneDX 1.6 / SPDX 3.0.1</strong> across <strong>11 lockfile
              ecosystems</strong>, scans all <strong>{CISA_KEV_TOTAL_COUNT.toLocaleString()} official
              CISA KEVs</strong> offline, enforces copyleft/FDA/CISA gates, and seals{' '}
              <code>Ed25519</code>-signed release bundles — with <strong>0 bytes egress</strong>.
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
                <div className="hero-stat-num">{CISA_KEV_TOTAL_COUNT.toLocaleString()} KEVs</div>
                <div className="hero-stat-label">Official Offline CISA Catalog</div>
              </div>
              <div>
                <div className="hero-stat-num">11 Lockfiles</div>
                <div className="hero-stat-label">CDX JSON/XML + SPDX TV/3.0.1</div>
              </div>
              <div>
                <div className="hero-stat-num">5 Profiles</div>
                <div className="hero-stat-label">BSI • CRA • FDA 510(k) • CISA</div>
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
              <h3>Auto-Healer, XML/SPDX-TV &amp; 11 Lockfile Ecosystems</h3>
              <p>
                Parses <strong>CycloneDX JSON/XML</strong> &amp; <strong>SPDX JSON/Tag-Value</strong>{' '}
                and upgrades them to strict <strong>CycloneDX 1.6</strong> or{' '}
                <strong>SPDX 3.0.1 JSON-LD</strong>. Decodes real <code>SHA-512</code> digests from{' '}
                <code>package-lock.json</code>, <code>pnpm-lock.yaml</code>, <code>yarn.lock</code>,{' '}
                <code>Cargo.lock</code>, <code>go.sum</code>, <code>poetry.lock</code>,{' '}
                <code>uv.lock</code>, <code>pom.xml</code>, <code>composer.lock</code>,{' '}
                <code>Gemfile.lock</code>, <code>packages.lock.json</code>, or browser-local binaries.
              </p>
              <div className="feature-meta">Real binary + lockfile SHA-512 in &lt;50ms locally</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">02</div>
              <h3>{CISA_KEV_TOTAL_COUNT.toLocaleString()}-CVE Offline CISA KEV + OpenVEX / CSAF 2.0</h3>
              <p>
                Ships the entire official CISA Known Exploited Vulnerabilities catalog (
                <code>v{CISA_KEV_CATALOG_VERSION}</code>) plus curated exact-semver OSS/embedded
                rules — extendable via <code>--kev-db</code>. Clear unreachable CVEs with{' '}
                <code>not_affected</code> justifications and export <strong>OpenVEX v0.2.0</strong>{' '}
                &amp; <strong>CSAF 2.0</strong>.
              </p>
              <div className="feature-meta">Zero outbound API calls • Weekly KEV catalog sync</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">03</div>
              <h3>Multi-SBOM Release Diff &amp; Heterogeneous Merger</h3>
              <p>
                Compare <code>v1</code> vs <code>v2</code> SBOMs to surface added/removed packages,
                upgraded/downgraded versions, <strong>copyleft license escalations</strong> (MIT →
                AGPL/GPL), and newly introduced KEVs. Merge firmware + backend + mobile SBOMs with
                full PURL deduplication and rewritten dependency graphs.
              </p>
              <div className="feature-meta">PR-ready Markdown diff + unified commercial product BOM</div>
            </div>

            <div className="feature-card">
              <div className="feature-icon">04</div>
              <h3>EU CRA Classifier, Copyleft Gate &amp; US FDA 510(k)</h3>
              <p>
                Classify products against statutory <strong>EU CRA Annex III (Class I / II)</strong>{' '}
                &amp; <strong>Annex IV</strong> to check Module A vs Notified Body rules. Enforce{' '}
                <strong>AGPL/GPL/SSPL copyleft policy gates</strong> and validate against{' '}
                <strong>US FDA 510(k) MedTech</strong> &amp; <strong>CISA 2025</strong> profiles
                alongside BSI v2.1.0, 10-Yr Annex VII ZIP seals, and ENISA SRP 24h/72h/14d dossiers.
              </p>
              <div className="feature-meta">One air-gapped workbench for EU + US regulatory audits</div>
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
                  <td>Multi-Regulation (BSI v2.1.0 + EU CRA + US FDA 510(k) + CISA 2025)</td>
                  <td>Partial / single format</td>
                  <td>Enterprise add-on</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ All 5 Profiles Free Offline
                  </td>
                </tr>
                <tr>
                  <td>Deterministic Auto-Heal (CDX JSON/XML &amp; SPDX TV → 1.6 / 3.0.1)</td>
                  <td style={{ color: 'var(--text-dim)' }}>✕ Manual JSON fixes</td>
                  <td>Partial</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ 1-Click + 11 Lockfiles &amp; Binaries
                  </td>
                </tr>
                <tr>
                  <td>Multi-SBOM Diff, Merger &amp; Copyleft License Gate (AGPL/GPL/SSPL)</td>
                  <td style={{ color: 'var(--text-dim)' }}>✕ Separate tools</td>
                  <td>€300+/mo add-on</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ Built-In Air-Gapped
                  </td>
                </tr>
                <tr>
                  <td>Full 1,800+ Offline CISA KEV + OpenVEX/CSAF + CRA Classifier</td>
                  <td style={{ color: 'var(--text-dim)' }}>Requires internet API</td>
                  <td style={{ color: 'var(--red)' }}>✕ Cloud upload required</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ CSP Locked Web + Offline CLI
                  </td>
                </tr>
                <tr>
                  <td>Ed25519-Signed 10-Year Annex VII ZIP + Unlimited Products</td>
                  <td style={{ color: 'var(--text-dim)' }}>✕</td>
                  <td style={{ color: 'var(--amber)' }}>10–50 product caps</td>
                  <td className="hl" style={{ color: 'var(--emerald-soft)', fontWeight: 700 }}>
                    ✓ Portable Archive • Unlimited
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
