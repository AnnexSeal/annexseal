import { useState } from 'react';
import { BRAND } from '../brand.js';
import { IconArrowRight, IconCheck, IconKey } from './Icons.js';

interface PricingViewProps {
  compact?: boolean;
  onOpenWorkbench: () => void;
  onOpenLicenseModal: () => void;
}

export function PricingView({
  compact = false,
  onOpenWorkbench,
  onOpenLicenseModal,
}: PricingViewProps) {
  const [billing, setBilling] = useState<'annual' | 'monthly'>('annual');

  return (
    <section className="band" style={compact ? { borderBottom: 'none' } : { borderBottom: 'none' }}>
      <div className="container">
        <div className="arch-frame band-pad">
          <div className="band-header centered">
            <div className="band-kicker">Commercial Licensing · EU B2B VAT Reverse-Charge</div>
            <h2 className="band-title">Air-Gapped Licensing Built for Real Engineering Teams</h2>
            <p className="band-sub">
              One offline <code>Ed25519</code> license key unlocks unlimited repositories, unlimited
              products, and air-gapped CI runners — zero phone-home telemetry, zero seat tax.
            </p>
          </div>

          <div className="billing-toggle-wrap">
            <div className="seg-group" role="tablist" aria-label="Billing interval">
              <button
                type="button"
                className={`seg-btn ${billing === 'annual' ? 'active' : ''}`}
                onClick={() => setBilling('annual')}
              >
                Annual Billing <span className="stamp stamp-free">Save 32%</span>
              </button>
              <button
                type="button"
                className={`seg-btn ${billing === 'monthly' ? 'active' : ''}`}
                onClick={() => setBilling('monthly')}
              >
                Monthly Billing
              </button>
            </div>
          </div>

          <div className="pricing-grid">
            {/* Free Tier */}
            <div className="price-card">
              <div>
                <span className="stamp stamp-free">Free Forever · MIT Core</span>
                <div className="price-name">Inspector &amp; Verifier</div>
                <div className="price-num">
                  $0 <span>/ forever</span>
                </div>
                <div className="price-desc">
                  Unlimited offline validation, SARIF CI gates, and auditor bundle verification.
                </div>
                <ul className="price-list">
                  <li>
                    <IconCheck size={14} />
                    <span>BSI v2.1.0, EU CRA, US FDA 510(k) &amp; CISA 2025 profiles</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Full 1,800+ official offline CISA KEV scanner &amp; SARIF 2.1.0</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>SBOM Release Diff + Copyleft License Policy Gate</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>EU CRA Annex III / IV Product Risk Classifier Wizard</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Free offline Annex VII ZIP Ed25519 tamper verifier</span>
                  </li>
                </ul>
              </div>
              <button type="button" className="btn" onClick={onOpenWorkbench}>
                Open Free Workbench
                <IconArrowRight size={14} />
              </button>
            </div>

            {/* Team Pro */}
            <div className="price-card featured">
              <div>
                <span className="stamp stamp-seal">Most Popular · Unlimited Products</span>
                <div className="price-name">Team Pro</div>
                {billing === 'annual' ? (
                  <div className="price-num">
                    $399 <span>/ year (~$33/mo)</span>
                  </div>
                ) : (
                  <div className="price-num">
                    $49 <span>/ month</span>
                  </div>
                )}
                <div className="price-desc">
                  For SaaS, IoT &amp; embedded engineering teams shipping CRA-compliant releases.
                </div>
                <ul className="price-list">
                  <li>
                    <IconCheck size={14} />
                    <span>Auto-Healer (CDX JSON/XML &amp; SPDX TV → 1.6 / 3.0.1)</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Multi-SBOM Merger &amp; PURL deduplicator (firmware + app)</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>11 lockfile ecosystems + browser/CLI binary SHA-512</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Offline OpenVEX v0.2.0 &amp; CSAF 2.0 VEX export</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Ed25519-signed 10-Year Annex VII ZIP packager</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>ENISA SRP 24h / 72h / 14d manual portal dossiers</span>
                  </li>
                </ul>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <a
                  href={billing === 'annual' ? BRAND.checkout.teamAnnual : BRAND.checkout.teamMonthly}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-seal"
                >
                  {billing === 'annual'
                    ? 'Get Team Pro Annual ($399/yr)'
                    : 'Start Team Pro Monthly ($49/mo)'}
                  <IconArrowRight size={14} />
                </a>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={onOpenLicenseModal}
                >
                  <IconKey size={13} />
                  Already have an ANX1 key? Activate
                </button>
              </div>
            </div>

            {/* Org Air-Gapped */}
            <div className="price-card">
              <div>
                <span className="stamp stamp-pro">Enterprise · OT / Defense</span>
                <div className="price-name">Org Air-Gapped</div>
                <div className="price-num">
                  $799 <span>/ year</span>
                </div>
                <div className="price-desc">
                  Organization-wide air-gapped CI runners, custom keys &amp; multi-client
                  consultancy rights.
                </div>
                <ul className="price-list">
                  <li>
                    <IconCheck size={14} />
                    <span>Everything in Team Pro for unlimited engineers &amp; runners</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Custom organization Ed25519 signing keys</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Custom offline OSV / KEV JSON database injection</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Multi-client consultancy batch packaging rights</span>
                  </li>
                  <li>
                    <IconCheck size={14} />
                    <span>Instant EU VAT invoice + priority support ({BRAND.supportEmail})</span>
                  </li>
                </ul>
              </div>
              <a
                href={BRAND.checkout.orgAnnual}
                target="_blank"
                rel="noreferrer"
                className="btn btn-primary"
              >
                Get Org Air-Gapped ($799/yr)
                <IconArrowRight size={14} />
              </a>
            </div>
          </div>

          {!compact && (
            <div className="faq-grid">
              <div className="faq-item">
                <h4>Does license validation phone home in air-gapped networks?</h4>
                <p>
                  Never. Every paid plan issues a cryptographically signed{' '}
                  <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key verified locally via embedded{' '}
                  <code>Ed25519</code> cryptography inside the browser, CLI, and GitHub Action.
                </p>
              </div>
              <div className="faq-item">
                <h4>Do EU companies get a VAT reverse-charge invoice?</h4>
                <p>
                  Yes. Checkout is processed by Merchant of Record (Dodo Payments). Enter your EU
                  VAT ID at checkout for automatic 0% reverse-charge B2B invoicing.
                </p>
              </div>
              <div className="faq-item">
                <h4>How do we receive our key after checkout?</h4>
                <p>
                  Immediately after payment, Dodo redirects to <a href="/claim/">/claim/</a> where
                  your offline key is auto-retrieved with 1-click browser activation and CLI copy.
                </p>
              </div>
              <div className="faq-item">
                <h4>What is your refund &amp; cancellation policy?</h4>
                <p>
                  Cancel any subscription anytime before renewal, plus a{' '}
                  <a href="/refund/">14-day satisfaction refund policy</a> if AnnexSeal doesn&apos;t
                  work on your SBOMs.
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
