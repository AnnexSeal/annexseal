import type { LicenseVerificationResult } from '@annexseal/core';
import { BRAND } from '../brand.js';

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
        <h3 style={{ margin: '0 0 6px', color: '#fff', fontSize: 18 }}>
          {promptFeature ? `Unlock ${promptFeature}` : 'Offline Ed25519 License Key'}
        </h3>
        <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', marginTop: 0 }}>
          AnnexSeal verifies your <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key locally via
          embedded Ed25519 cryptography — zero license server calls, works 100% air-gapped.
        </p>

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
              <div style={{ fontSize: 12, color: '#a7f3d0' }}>
                Licensed to {licenseStatus.payload.org ?? licenseStatus.payload.sub} • Expires{' '}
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
              className="btn btn-emerald"
            >
              Get Pro Key ({BRAND.pricing.teamAnnual})
            </a>
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
