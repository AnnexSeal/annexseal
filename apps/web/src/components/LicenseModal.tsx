import type { LicenseVerificationResult } from '@annexseal/core';
import { BRAND } from '../brand.js';
import { IconArrowRight, IconCross, IconKey } from './Icons.js';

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
  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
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

        <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 16 }}>
          AnnexSeal verifies your <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key locally via
          embedded Ed25519 cryptography — zero license server calls, works 100% air-gapped.
        </p>

        <div className="field" style={{ marginBottom: 14 }}>
          <label>Paste Offline License Key</label>
          <textarea
            placeholder="ANX1.eyJ2IjoxLCJ0aWVyIjoidGVhbS1wcm8i..."
            value={licenseKeyInput}
            onChange={(e) => onChangeInput(e.target.value)}
          />
        </div>

        {licenseKeyInput.trim() && !licenseStatus.valid && (
          <div className="error-banner" style={{ marginBottom: 14 }}>
            {licenseStatus.reason}
          </div>
        )}

        {licenseStatus.valid && licenseStatus.payload && (
          <div className="uplift-banner" style={{ marginBottom: 16 }}>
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
          <div style={{ display: 'flex', gap: 8 }}>
            <a
              href={BRAND.checkout.teamAnnual}
              target="_blank"
              rel="noreferrer"
              className="btn btn-seal"
            >
              Get Pro Key ({BRAND.pricing.teamAnnual})
              <IconArrowRight size={14} />
            </a>
          </div>
        </div>
      </div>
    </div>
  );
}
