import { useEffect, useState } from 'react';
import type { LicenseVerificationResult } from '@annexseal/core';
import { BRAND } from '../brand.js';
import { buildProcurementBrief } from '../utils/auditCertificate.js';
import { IconArrowRight, IconCheck, IconCopy, IconCross, IconKey } from './Icons.js';

interface LicenseModalProps {
  open: boolean;
  promptFeature: string | null;
  licenseKeyInput: string;
  licenseStatus: LicenseVerificationResult;
  isPro: boolean;
  onChangeInput: (val: string) => void;
  onActivate: () => void;
  onClear: () => void;
  onClose: () => void;
}

export function LicenseModal({
  open,
  promptFeature,
  licenseKeyInput,
  licenseStatus,
  isPro,
  onChangeInput,
  onActivate,
  onClear,
  onClose,
}: LicenseModalProps) {
  const [showKeyEntry, setShowKeyEntry] = useState(!promptFeature);
  const [copiedBrief, setCopiedBrief] = useState(false);

  useEffect(() => {
    if (open) {
      setShowKeyEntry(!promptFeature || isPro);
      setCopiedBrief(false);
    }
  }, [open, promptFeature, isPro]);

  if (!open) return null;

  const isUpgradePrompt = Boolean(promptFeature) && !isPro;

  const handleCopyBrief = () => {
    void navigator.clipboard?.writeText(buildProcurementBrief());
    setCopiedBrief(true);
    setTimeout(() => setCopiedBrief(false), 2200);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className={`modal ${isUpgradePrompt ? 'modal-wide' : ''}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h3 className="modal-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <IconKey size={16} />
            {promptFeature ? `Unlock ${promptFeature}` : 'Offline Ed25519 License Key'}
          </h3>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            aria-label="Close modal"
            onClick={onClose}
            style={{ padding: '4px 6px' }}
          >
            <IconCross size={14} />
          </button>
        </div>

        {isUpgradePrompt && (
          <>
            <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 14 }}>
              One offline <code>Ed25519</code> key unlocks unlimited Auto-Heal exports (CycloneDX 1.6
              &amp; SPDX 3.0.1), Multi-SBOM Merging, OpenVEX / CSAF 2.0, clean Audit Certificates,
              ENISA SRP dossiers, and signed 10-year Annex VII archives across unlimited products.
            </p>

            <div className="upgrade-plan-grid">
              <div className="upgrade-plan-card featured">
                <div className="upgrade-plan-top">
                  <span className="stamp stamp-seal">Best Value · Save 32%</span>
                  <div className="upgrade-plan-name">Team Pro Annual</div>
                  <div className="upgrade-plan-price">
                    $399 <span>/ year (~$33/mo)</span>
                  </div>
                  <div className="upgrade-plan-desc">
                    Flat org license · Unlimited products, repos &amp; local CLI builds.
                  </div>
                </div>
                <a
                  href={BRAND.checkout.teamAnnual}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-seal"
                  style={{ width: '100%' }}
                >
                  Get Annual Key ($399/yr)
                  <IconArrowRight size={14} />
                </a>
              </div>

              <div className="upgrade-plan-card">
                <div className="upgrade-plan-top">
                  <span className="stamp stamp-free">Instant Card Expense</span>
                  <div className="upgrade-plan-name">Team Pro Monthly</div>
                  <div className="upgrade-plan-price">
                    $49 <span>/ month</span>
                  </div>
                  <div className="upgrade-plan-desc">
                    Zero procurement friction · Cancel anytime before renewal.
                  </div>
                </div>
                <a
                  href={BRAND.checkout.teamMonthly}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-primary"
                  style={{ width: '100%' }}
                >
                  Start Monthly ($49/mo)
                  <IconArrowRight size={14} />
                </a>
              </div>
            </div>

            <div className="upgrade-org-bar">
              <span>
                Need custom org Ed25519 keys, offline OSV feeds &amp; unlimited air-gapped CI
                runners?
              </span>
              <a
                href={BRAND.checkout.orgAnnual}
                target="_blank"
                rel="noreferrer"
                className="upgrade-org-link"
              >
                Org Air-Gapped ($799/yr) →
              </a>
            </div>

            <div className="upgrade-trust-row">
              <span>
                <IconCheck size={12} /> Instant ANX1 key via /claim/ &amp; email
              </span>
              <span>
                <IconCheck size={12} /> EU VAT reverse-charge B2B invoice
              </span>
              <span>
                <IconCheck size={12} /> 14-day money-back guarantee
              </span>
              <span>
                <IconCheck size={12} /> OWASP CycloneDX &amp; SPDX 3.0 listed
              </span>
            </div>

            <div className="upgrade-utility-row">
              <button type="button" className="btn btn-sm" onClick={handleCopyBrief}>
                {copiedBrief ? <IconCheck size={12} /> : <IconCopy size={12} />}
                {copiedBrief
                  ? 'Copied for Jira / Confluence / Email'
                  : 'Copy Manager / Procurement Brief'}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setShowKeyEntry((prev) => !prev)}
              >
                <IconKey size={12} />
                {showKeyEntry ? 'Hide Key Activation' : 'Already have an ANX1 key? Activate'}
              </button>
            </div>
          </>
        )}

        {(!isUpgradePrompt || showKeyEntry) && (
          <div className={isUpgradePrompt ? 'key-drawer' : ''}>
            {!isUpgradePrompt && (
              <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 14 }}>
                AnnexSeal verifies your <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key locally via
                embedded Ed25519 cryptography — zero license server calls, works 100% air-gapped.
              </p>
            )}

            <div className="field" style={{ marginBottom: 12 }}>
              <label>Paste Offline License Key</label>
              <textarea
                placeholder="ANX1.eyJ2IjoxLCJ0aWVyIjoidGVhbS1wcm8i..."
                value={licenseKeyInput}
                onChange={(e) => onChangeInput(e.target.value)}
              />
            </div>

            {licenseKeyInput.trim() && !licenseStatus.valid && (
              <div className="error-banner" style={{ marginBottom: 12 }}>
                {licenseStatus.reason}
              </div>
            )}

            {licenseStatus.valid && licenseStatus.payload && (
              <div className="uplift-banner" style={{ marginBottom: 14 }}>
                <div>
                  <strong>Active Tier: {licenseStatus.tier}</strong>
                  <div className="uplift-sub">
                    Licensed to {licenseStatus.payload.org ?? licenseStatus.payload.sub} · Expires{' '}
                    {new Date(licenseStatus.payload.exp * 1000).toISOString().slice(0, 10)}
                  </div>
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', gap: 8 }}>
                <button type="button" className="btn btn-primary" onClick={onActivate}>
                  Verify &amp; Activate
                </button>
                {isPro && (
                  <button type="button" className="btn" onClick={onClear}>
                    Remove Key
                  </button>
                )}
              </div>
              {!isUpgradePrompt && !isPro && (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <a
                    href={BRAND.checkout.teamMonthly}
                    target="_blank"
                    rel="noreferrer"
                    className="btn btn-sm"
                  >
                    Monthly ({BRAND.pricing.teamMonthly})
                  </a>
                  <a
                    href={BRAND.checkout.teamAnnual}
                    target="_blank"
                    rel="noreferrer"
                    className="btn btn-sm btn-seal"
                  >
                    Annual ({BRAND.pricing.teamAnnual})
                    <IconArrowRight size={13} />
                  </a>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
