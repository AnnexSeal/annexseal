import { useState } from 'react';
import { CISA_KEV_CATALOG_VERSION, CISA_KEV_TOTAL_COUNT } from '@annexseal/core';
import { BRAND } from '../brand.js';
import {
  IconArrowRight,
  IconCheck,
  IconCopy,
  IconCross,
  IconDiffMerge,
  IconRadarVex,
  IconStampArchive,
  IconWrenchHeal,
} from './Icons.js';
import { PricingView } from './PricingView.js';
import type { WorkbenchTab } from './WorkbenchView.js';

interface OverviewViewProps {
  onOpenWorkbench: (tab?: WorkbenchTab) => void;
  onOpenCli: () => void;
  onOpenPricing: () => void;
  onOpenLicenseModal: () => void;
}

const RING_RADIUS = 30;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

export function OverviewView({
  onOpenWorkbench,
  onOpenCli,
  onOpenPricing,
  onOpenLicenseModal,
}: OverviewViewProps) {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [proofMode, setProofMode] = useState<'healed' | 'broken'>('healed');
  const npxCmd = 'npx annexseal validate sbom.json --fail-on-error';

  const score = proofMode === 'healed' ? 100 : 4;
  const displayPct = proofMode === 'healed' ? 100 : 12;
  const strokeDashoffset = RING_CIRCUMFERENCE * (1 - displayPct / 100);
  const ringStroke = proofMode === 'healed' ? '#3fb984' : '#e85d61';

  return (
    <div>
      {/* Editorial Hero with Architectural Rails */}
      <section className="landing-hero">
        <div className="container">
          <div className="arch-frame hero-inner">
            <div className="hero-grid">
              <div>
                <div className="spec-kicker">
                  <span className="spec-kicker-rule" />
                  <span>EU CRA Art. 14 Active (Sep 2026) · CE Mandate Dec 2027</span>
                </div>

                <h1 className="hero-title">
                  Auto-heal EU CRA SBOMs &amp; seal{' '}
                  <span className="hero-serif">10-year Annex VII archives</span> offline.
                </h1>

                <p className="hero-lead">
                  Linters only tell you your SBOM failed <strong>BSI TR-03183-2 v2.1.0</strong>.
                  AnnexSeal deterministically upgrades CycloneDX JSON/XML &amp; SPDX 2.3/Tag-Value
                  into strict <strong>CycloneDX 1.6 / SPDX 3.0.1</strong> across{' '}
                  <strong>11 lockfile ecosystems</strong>, audits all{' '}
                  <strong>{CISA_KEV_TOTAL_COUNT.toLocaleString()} official CISA KEVs</strong>{' '}
                  offline, enforces FDA 510(k) &amp; copyleft gates, and signs{' '}
                  <code>Ed25519</code> release dossiers — with <strong>0 bytes egress</strong>.
                </p>

                <div className="hero-cta-row">
                  <button
                    type="button"
                    className="btn btn-primary btn-lg"
                    onClick={() => onOpenWorkbench('inspect')}
                  >
                    Launch Zero-Egress Workbench
                    <IconArrowRight size={15} />
                  </button>
                  <button type="button" className="btn btn-lg" onClick={onOpenPricing}>
                    Commercial Licensing ($49/mo)
                  </button>
                </div>

                <div className="cli-install-bar">
                  <span className="cli-prompt">$</span>
                  <span>{npxCmd}</span>
                  <button
                    type="button"
                    className="cli-copy-btn"
                    onClick={() => {
                      void navigator.clipboard?.writeText(npxCmd);
                      setCopiedCmd(true);
                      setTimeout(() => setCopiedCmd(false), 1500);
                    }}
                  >
                    {copiedCmd ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    {copiedCmd ? 'Copied' : 'Copy'}
                  </button>
                </div>

                <div className="hero-spec-strip">
                  <div className="hero-spec-cell">
                    <div className="hero-spec-val">{CISA_KEV_TOTAL_COUNT.toLocaleString()}</div>
                    <div className="hero-spec-label">Offline CISA KEV Catalog</div>
                  </div>
                  <div className="hero-spec-cell">
                    <div className="hero-spec-val">11 Ecosystems</div>
                    <div className="hero-spec-label">Lockfiles &amp; Binary SHA-512</div>
                  </div>
                  <div className="hero-spec-cell">
                    <div className="hero-spec-val">5 Profiles</div>
                    <div className="hero-spec-label">BSI · CRA · FDA · CISA</div>
                  </div>
                </div>
              </div>

              {/* Recessed Hardware Telemetry Proof Instrument */}
              <div className="instrument-bezel">
                <div className="instrument-header">
                  <div className="instrument-id">
                    <span className={`instrument-led ${proofMode === 'broken' ? 'warn' : ''}`} />
                    <span>edge-gateway-v2.4.cdx.json</span>
                  </div>
                  <div className="instrument-mode-toggle" role="tablist" aria-label="Fixture state">
                    <button
                      type="button"
                      className={`instrument-mode-btn ${proofMode === 'broken' ? 'active' : ''}`}
                      onClick={() => setProofMode('broken')}
                    >
                      Before (4)
                    </button>
                    <button
                      type="button"
                      className={`instrument-mode-btn ${proofMode === 'healed' ? 'active' : ''}`}
                      onClick={() => setProofMode('healed')}
                    >
                      Healed (100)
                    </button>
                  </div>
                </div>

                <div className="instrument-body">
                  <div className="gauge-panel">
                    <div className="score-ring-wrap">
                      <svg width="74" height="74" viewBox="0 0 74 74" className="score-ring-svg">
                        <circle cx="37" cy="37" r={RING_RADIUS} className="score-ring-track" />
                        <circle
                          cx="37"
                          cy="37"
                          r={RING_RADIUS}
                          className="score-ring-arc"
                          strokeDasharray={RING_CIRCUMFERENCE}
                          style={{ stroke: ringStroke, strokeDashoffset }}
                        />
                      </svg>
                      <span className="score-ring-num">{score}</span>
                    </div>

                    <div>
                      <div className="gauge-meta-title">BSI TR-03183-2 v2.1.0 AUDIT</div>
                      <div className="gauge-meta-state">
                        {proofMode === 'healed'
                          ? 'Compliant · Ready for CE Technical File'
                          : 'Non-Compliant · Blocked Release Gate'}
                      </div>
                      <div className="gauge-meta-sub">
                        {proofMode === 'healed'
                          ? '0 errors · CDX 1.6 + SPDX 3.0.1 · 46 patches'
                          : '32 errors · 15 warnings · Legacy CDX 1.4'}
                      </div>
                    </div>
                  </div>

                  <ul className="ledger-list">
                    <li>
                      <span>
                        {proofMode === 'healed'
                          ? 'Upgraded legacy CDX 1.4 → CycloneDX 1.6 & SPDX 3.0.1'
                          : 'Deprecated CycloneDX 1.4 schema (BSI-DOC-001)'}
                      </span>
                      <span className={`ledger-code ${proofMode === 'healed' ? 'ok' : 'bad'}`}>
                        {proofMode === 'healed' ? 'HEALED' : 'ERROR'}
                      </span>
                    </li>
                    <li>
                      <span>
                        {proofMode === 'healed'
                          ? 'Real SRI SHA-512 hashes decoded from lockfile & binaries'
                          : 'Missing mandatory SHA-512 component digests (BSI §5.3.2)'}
                      </span>
                      <span className={`ledger-code ${proofMode === 'healed' ? 'ok' : 'bad'}`}>
                        {proofMode === 'healed' ? 'SHA-512' : 'MISSING'}
                      </span>
                    </li>
                    <li>
                      <span>
                        {proofMode === 'healed'
                          ? 'Offline CISA KEV triaged: CVE-2024-3094 (xz@5.6.1)'
                          : 'Unmitigated CISA KEV active: CVE-2024-3094 (CVSS 10.0)'}
                      </span>
                      <span className={`ledger-code ${proofMode === 'healed' ? 'ok' : 'bad'}`}>
                        {proofMode === 'healed' ? 'OPENVEX' : 'CVSS 10'}
                      </span>
                    </li>
                    <li>
                      <span>
                        {proofMode === 'healed'
                          ? '10-file Annex VII ZIP sealed with Ed25519 through 2036'
                          : 'No signed 10-year Annex VII retention bundle'}
                      </span>
                      <span className={`ledger-code ${proofMode === 'healed' ? 'seal' : 'bad'}`}>
                        {proofMode === 'healed' ? 'ED25519' : 'UNSEALED'}
                      </span>
                    </li>
                  </ul>

                  <div className="instrument-digest">
                    {proofMode === 'healed' ? (
                      <>
                        <strong>MANIFEST.sig</strong> ed25519:8a1c7f4b90e2d1... ·{' '}
                        <strong>RETAIN</strong> 2036-11-29
                      </>
                    ) : (
                      <>
                        <strong>EXIT_CODE</strong> 1 · <strong>GATE</strong> FAILED ·{' '}
                        <strong>EGRESS</strong> 0 bytes
                      </>
                    )}
                  </div>

                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-seal"
                      style={{ flex: 1 }}
                      onClick={() => onOpenWorkbench('heal')}
                    >
                      Run Live Auto-Heal
                      <IconArrowRight size={14} />
                    </button>
                    <button type="button" className="btn btn-console" onClick={onOpenCli}>
                      CI / Action
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Verified Official Standards & Registry Trust Strip */}
      <section className="registry-band" aria-label="Official standards registries">
        <div className="container">
          <div className="arch-frame registry-inner">
            <span className="registry-label">Verified Standards Listings</span>
            <div className="registry-items">
              <a
                href={BRAND.registries.cyclonedxToolCenter}
                target="_blank"
                rel="noreferrer"
                className="registry-pill"
              >
                <span className="registry-dot" />
                <strong>OWASP CycloneDX</strong> Tool Center
              </a>
              <a
                href={BRAND.registries.spdxToolsDirectory}
                target="_blank"
                rel="noreferrer"
                className="registry-pill"
              >
                <span className="registry-dot" />
                <strong>Linux Foundation SPDX</strong> Tools (SPDX 3.0)
              </a>
              <a
                href={BRAND.registries.githubMarketplace}
                target="_blank"
                rel="noreferrer"
                className="registry-pill"
              >
                <span className="registry-dot" />
                <strong>GitHub Marketplace</strong> Action
              </a>
              <span className="registry-pill static">
                <span className="registry-dot ok" />
                <strong>0 Bytes Egress</strong> · CSP connect-src &apos;none&apos;
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Zero-Egress Architectural Schematic */}
      <section className="band band-alt">
        <div className="container">
          <div className="arch-frame band-pad" style={{ paddingTop: 44, paddingBottom: 44 }}>
            <div className="band-header" style={{ marginBottom: 24 }}>
              <div className="band-kicker">Architecture · Provable Zero-Egress Boundary</div>
              <h2 className="band-title">Air-Gapped Execution From Raw Export to Signed Dossier</h2>
            </div>

            <div className="pipeline-schematic">
              <div className="pipe-node">
                <div>
                  <div className="pipe-stage">01 · Untrusted Inputs</div>
                  <div className="pipe-title">Raw CI / Firmware Exports</div>
                </div>
                <div className="pipe-chips">
                  <span className="pipe-chip">CycloneDX JSON/XML</span>
                  <span className="pipe-chip">SPDX 2.3 / .spdx</span>
                  <span className="pipe-chip">11 Lockfiles</span>
                  <span className="pipe-chip">Local Binaries</span>
                </div>
              </div>

              <div className="pipeline-connector" aria-hidden="true">
                ──▶
              </div>

              <div className="pipe-node boundary">
                <div>
                  <div className="pipe-stage">02 · CSP connect-src &apos;none&apos; Boundary</div>
                  <div className="pipe-title">Local Web Worker &amp; Offline CLI Engine</div>
                </div>
                <div className="pipe-chips">
                  <span className="pipe-chip">0 Bytes Uploaded</span>
                  <span className="pipe-chip">{CISA_KEV_TOTAL_COUNT.toLocaleString()} KEVs Bundled</span>
                  <span className="pipe-chip">Offline Ed25519</span>
                  <span className="pipe-chip">WebCrypto SHA-512</span>
                </div>
              </div>

              <div className="pipeline-connector" aria-hidden="true">
                ──▶
              </div>

              <div className="pipe-node">
                <div>
                  <div className="pipe-stage">03 · Auditable Deliverables</div>
                  <div className="pipe-title">CRA &amp; FDA Release Artifacts</div>
                </div>
                <div className="pipe-chips">
                  <span className="pipe-chip">BSI CDX 1.6</span>
                  <span className="pipe-chip">SPDX 3.0.1</span>
                  <span className="pipe-chip">OpenVEX / CSAF</span>
                  <span className="pipe-chip">10-Yr Annex VII</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4 Core Engineering Pillars (Swiss Divided Ledger Grid) */}
      <section className="band">
        <div className="container">
          <div className="arch-frame band-pad">
            <div className="band-header">
              <div className="band-kicker">Specifications · Deterministic Engine</div>
              <h2 className="band-title">Built for Embedded, OT &amp; Enterprise Security Teams</h2>
              <p className="band-sub">
                Move from raw Syft, Trivy, or Yocto SBOM exports to audit-ready EU CRA and US FDA
                510(k) releases without uploading proprietary firmware inventories to third-party
                SaaS clouds.
              </p>
            </div>

            <div className="spec-matrix">
              <div className="spec-cell">
                <div>
                  <div className="spec-cell-head">
                    <span className="spec-index">SPEC 01 · AUTO-HEAL ENGINE</span>
                    <span className="spec-icon-box">
                      <IconWrenchHeal size={17} />
                    </span>
                  </div>
                  <h3>Auto-Healer, XML/SPDX-TV &amp; 11 Lockfile Ecosystems</h3>
                  <p>
                    Parses <strong>CycloneDX JSON/XML</strong> &amp;{' '}
                    <strong>SPDX JSON/Tag-Value</strong> and upgrades them to strict{' '}
                    <strong>CycloneDX 1.6</strong> or <strong>SPDX 3.0.1 JSON-LD</strong>. Decodes
                    real <code>SHA-512</code> digests from <code>package-lock.json</code>,{' '}
                    <code>pnpm-lock.yaml</code>, <code>yarn.lock</code>, <code>Cargo.lock</code>,{' '}
                    <code>go.sum</code>, <code>poetry.lock</code>, <code>uv.lock</code>,{' '}
                    <code>pom.xml</code>, <code>composer.lock</code>, <code>Gemfile.lock</code>,{' '}
                    <code>packages.lock.json</code>, or browser-local binaries.
                  </p>
                </div>
                <div className="spec-cell-foot">
                  <span>Real binary + lockfile SHA-512 in &lt;50ms locally</span>
                  <span>BSI §5.3.2</span>
                </div>
              </div>

              <div className="spec-cell">
                <div>
                  <div className="spec-cell-head">
                    <span className="spec-index">SPEC 02 · VULNERABILITY TRIAGE</span>
                    <span className="spec-icon-box">
                      <IconRadarVex size={17} />
                    </span>
                  </div>
                  <h3>
                    {CISA_KEV_TOTAL_COUNT.toLocaleString()}-CVE Offline CISA KEV + OpenVEX / CSAF 2.0
                  </h3>
                  <p>
                    Ships the complete official CISA Known Exploited Vulnerabilities catalog (
                    <code>v{CISA_KEV_CATALOG_VERSION}</code>) plus curated exact-semver
                    OSS/embedded rules — extendable via <code>--kev-db</code>. Clear unreachable
                    CVEs with <code>not_affected</code> justifications and export{' '}
                    <strong>OpenVEX v0.2.0</strong> &amp; <strong>CSAF 2.0</strong>.
                  </p>
                </div>
                <div className="spec-cell-foot">
                  <span>Zero outbound API calls · Weekly KEV sync</span>
                  <span>CRA Art. 14</span>
                </div>
              </div>

              <div className="spec-cell">
                <div>
                  <div className="spec-cell-head">
                    <span className="spec-index">SPEC 03 · DRIFT &amp; CONSOLIDATION</span>
                    <span className="spec-icon-box">
                      <IconDiffMerge size={17} />
                    </span>
                  </div>
                  <h3>Multi-SBOM Release Diff &amp; Heterogeneous Merger</h3>
                  <p>
                    Compare <code>v1</code> vs <code>v2</code> SBOMs to surface added/removed
                    packages, upgraded/downgraded versions,{' '}
                    <strong>copyleft license escalations</strong> (MIT → AGPL/GPL), and newly
                    introduced KEVs. Merge firmware + backend + mobile SBOMs with full PURL
                    deduplication and rewritten dependency graphs.
                  </p>
                </div>
                <div className="spec-cell-foot">
                  <span>PR-ready Markdown diff + unified commercial BOM</span>
                  <span>CI GATE</span>
                </div>
              </div>

              <div className="spec-cell">
                <div>
                  <div className="spec-cell-head">
                    <span className="spec-index">SPEC 04 · STATUTORY ARCHIVING</span>
                    <span className="spec-icon-box">
                      <IconStampArchive size={17} />
                    </span>
                  </div>
                  <h3>EU CRA Classifier, Copyleft Gate &amp; US FDA 510(k)</h3>
                  <p>
                    Classify products against statutory <strong>EU CRA Annex III (Class I/II)</strong>{' '}
                    &amp; <strong>Annex IV</strong> to verify Module A vs Notified Body rules.
                    Enforce <strong>AGPL/GPL/SSPL copyleft policy gates</strong> and validate
                    against <strong>US FDA 510(k) MedTech</strong> &amp; <strong>CISA 2025</strong>{' '}
                    profiles alongside BSI v2.1.0, 10-Yr Annex VII ZIP seals, and ENISA SRP
                    24h/72h/14d dossiers.
                  </p>
                </div>
                <div className="spec-cell-foot">
                  <span>One air-gapped workbench for EU + US audits</span>
                  <span>ANNEX VII</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Editorial Comparison Ledger */}
      <section className="band band-alt">
        <div className="container">
          <div className="arch-frame band-pad">
            <div className="band-header">
              <div className="band-kicker">Trade-Off Analysis</div>
              <h2 className="band-title">Why Teams Switch From Free Linters &amp; Cloud SaaS</h2>
              <p className="band-sub">
                No per-product SaaS caps, no cloud uploads of proprietary firmware inventories, and
                no manual JSON patching before every release.
              </p>
            </div>

            <div className="compare-wrap">
              <table className="compare-table">
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Free OSS Linters</th>
                    <th>Cloud CRA SaaS (€99–€2k/mo)</th>
                    <th className="hl">AnnexSeal ($399/yr)</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Multi-Regulation (BSI v2.1.0 + EU CRA + US FDA 510(k) + CISA 2025)</td>
                    <td className="muted-text">Partial / single format</td>
                    <td className="muted-text">Enterprise add-on</td>
                    <td className="hl">
                      <span className="cell-status ok">
                        <IconCheck size={14} /> All 5 Profiles Free Offline
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td>Deterministic Auto-Heal (CDX JSON/XML &amp; SPDX TV → 1.6 / 3.0.1)</td>
                    <td>
                      <span className="cell-status no">
                        <IconCross size={13} /> Manual JSON fixes
                      </span>
                    </td>
                    <td className="muted-text">Partial</td>
                    <td className="hl">
                      <span className="cell-status ok">
                        <IconCheck size={14} /> 1-Click + 11 Lockfiles &amp; Binaries
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td>Multi-SBOM Diff, Merger &amp; Copyleft License Gate (AGPL/GPL/SSPL)</td>
                    <td>
                      <span className="cell-status no">
                        <IconCross size={13} /> Separate tools
                      </span>
                    </td>
                    <td className="muted-text">€300+/mo add-on</td>
                    <td className="hl">
                      <span className="cell-status ok">
                        <IconCheck size={14} /> Built-In Air-Gapped
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td>Full 1,800+ Offline CISA KEV + OpenVEX/CSAF + CRA Classifier</td>
                    <td className="muted-text">Requires internet API</td>
                    <td>
                      <span className="cell-status danger">
                        <IconCross size={13} /> Cloud upload required
                      </span>
                    </td>
                    <td className="hl">
                      <span className="cell-status ok">
                        <IconCheck size={14} /> CSP Locked Web + Offline CLI
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td>Ed25519-Signed 10-Year Annex VII ZIP + Unlimited Products</td>
                    <td>
                      <span className="cell-status no">
                        <IconCross size={13} /> Not supported
                      </span>
                    </td>
                    <td>
                      <span className="cell-status warn">10–50 product caps</span>
                    </td>
                    <td className="hl">
                      <span className="cell-status ok">
                        <IconCheck size={14} /> Portable Archive · Unlimited
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* Commercial Licensing */}
      <PricingView
        compact
        onOpenWorkbench={() => onOpenWorkbench('inspect')}
        onOpenLicenseModal={onOpenLicenseModal}
      />
    </div>
  );
}
