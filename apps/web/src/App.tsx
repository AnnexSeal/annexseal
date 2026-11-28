import { useEffect, useState } from 'react';
import {
  hasProEntitlement,
  verifyOfflineLicenseKey,
  type LicenseVerificationResult,
} from '@annexseal/core';
import { BRAND } from './brand.js';
import { CliView } from './components/CliView.js';
import { LicenseModal } from './components/LicenseModal.js';
import { OverviewView } from './components/OverviewView.js';
import { PricingView } from './components/PricingView.js';
import { WorkbenchView, type WorkbenchTab } from './components/WorkbenchView.js';

type ActiveView = 'overview' | 'workbench' | 'cli' | 'pricing';

const LICENSE_STORAGE_KEY = 'annexseal_offline_license_v1';

function parseHashToView(): ActiveView {
  if (typeof window === 'undefined') return 'overview';
  const h = window.location.hash.replace(/^#/, '').toLowerCase();
  if (h === 'workbench') return 'workbench';
  if (h === 'cli') return 'cli';
  if (h === 'pricing') return 'pricing';
  return 'overview';
}

export function App() {
  const [view, setView] = useState<ActiveView>(parseHashToView);
  const [workbenchTab, setWorkbenchTab] = useState<WorkbenchTab>('inspect');

  const [licenseKeyInput, setLicenseKeyInput] = useState<string>(() => {
    try {
      return localStorage.getItem(LICENSE_STORAGE_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [licenseStatus, setLicenseStatus] = useState<LicenseVerificationResult>(() =>
    verifyOfflineLicenseKey(
      typeof window !== 'undefined' ? (localStorage.getItem(LICENSE_STORAGE_KEY) ?? '') : '',
    ),
  );
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [modalPromptFeature, setModalPromptFeature] = useState<string | null>(null);

  const isPro = hasProEntitlement(licenseStatus.tier);

  useEffect(() => {
    const onHash = () => setView(parseHashToView());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = (next: ActiveView, tab?: WorkbenchTab) => {
    setView(next);
    if (tab) setWorkbenchTab(tab);
    const targetHash = next === 'overview' ? '' : `#${next}`;
    if (window.location.hash !== targetHash) {
      window.history.pushState(null, '', targetHash || window.location.pathname);
    }
    window.scrollTo(0, 0);
  };

  const requireProOrOpenModal = (featureName: string): boolean => {
    if (isPro) return true;
    setModalPromptFeature(featureName);
    setShowLicenseModal(true);
    return false;
  };

  const handleActivateLicense = () => {
    const verified = verifyOfflineLicenseKey(licenseKeyInput);
    setLicenseStatus(verified);
    if (verified.valid) {
      try {
        localStorage.setItem(LICENSE_STORAGE_KEY, licenseKeyInput.trim());
      } catch {
        // ignore storage restrictions
      }
      setShowLicenseModal(false);
      setModalPromptFeature(null);
    }
  };

  const handleClearLicense = () => {
    setLicenseKeyInput('');
    setLicenseStatus(verifyOfflineLicenseKey(''));
    try {
      localStorage.removeItem(LICENSE_STORAGE_KEY);
    } catch {
      // ignore
    }
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Clean Top Navigation */}
      <header className="topbar">
        <div className="container-wide topbar-inner">
          <div className="brand-group">
            <button
              type="button"
              className="brand-lockup"
              onClick={() => navigate('overview')}
            >
              <span className="brand-mark">AS</span>
              <span>{BRAND.name}</span>
            </button>
            <span
              className="egress-pill"
              title="Strict edge Content-Security-Policy connect-src 'none' prevents any data from leaving your browser"
            >
              <span className="egress-dot" /> 0 Bytes Egress
            </span>
          </div>

          <nav className="nav-pills" aria-label="Primary navigation">
            <button
              type="button"
              className={`nav-pill ${view === 'overview' ? 'active' : ''}`}
              onClick={() => navigate('overview')}
            >
              Overview
            </button>
            <button
              type="button"
              className={`nav-pill ${view === 'workbench' ? 'active' : ''}`}
              onClick={() => navigate('workbench')}
            >
              Workbench
            </button>
            <button
              type="button"
              className={`nav-pill ${view === 'cli' ? 'active' : ''}`}
              onClick={() => navigate('cli')}
            >
              CLI &amp; Action
            </button>
            <button
              type="button"
              className={`nav-pill ${view === 'pricing' ? 'active' : ''}`}
              onClick={() => navigate('pricing')}
            >
              Pricing
            </button>
          </nav>

          <div className="nav-actions">
            <a href="/rules/" className="nav-doc-link">
              Docs
            </a>
            <button
              type="button"
              className={`btn btn-sm ${isPro ? 'btn-emerald' : 'btn-ghost'}`}
              onClick={() => {
                setModalPromptFeature(null);
                setShowLicenseModal(true);
              }}
            >
              {isPro ? `✓ ${licenseStatus.tier.toUpperCase()}` : 'Activate Key'}
            </button>
            {view !== 'workbench' && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => navigate('workbench', 'inspect')}
              >
                Open Workbench →
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Active View */}
      <div style={{ flex: 1 }}>
        {view === 'overview' && (
          <OverviewView
            onOpenWorkbench={(tab) => navigate('workbench', tab ?? 'inspect')}
            onOpenCli={() => navigate('cli')}
            onOpenPricing={() => navigate('pricing')}
            onOpenLicenseModal={() => {
              setModalPromptFeature(null);
              setShowLicenseModal(true);
            }}
          />
        )}
        {view === 'workbench' && (
          <WorkbenchView
            initialTab={workbenchTab}
            isPro={isPro}
            licensePayload={licenseStatus.valid ? licenseStatus.payload : undefined}
            onRequirePro={requireProOrOpenModal}
          />
        )}
        {view === 'cli' && <CliView onOpenPricing={() => navigate('pricing')} />}
        {view === 'pricing' && (
          <PricingView
            onOpenWorkbench={() => navigate('workbench', 'inspect')}
            onOpenLicenseModal={() => {
              setModalPromptFeature(null);
              setShowLicenseModal(true);
            }}
          />
        )}
      </div>

      {/* Structured 4-Column Footer */}
      <footer className="footer">
        <div className="container">
          <div className="footer-grid">
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                <span className="brand-mark" style={{ width: 24, height: 24, fontSize: 10 }}>
                  AS
                </span>
                <strong style={{ color: '#fff', fontSize: 15 }}>{BRAND.name}</strong>
              </div>
              <p style={{ margin: 0, maxWidth: 300, color: 'var(--text-secondary)', fontSize: 13 }}>
                Zero-egress EU Cyber Resilience Act &amp; BSI TR-03183-2 v2.1.0 engineering
                workbench. Zero telemetry, zero cookies, zero cloud SBOM uploads.
              </p>
            </div>

            <div>
              <h4>Product</h4>
              <ul>
                <li><a href="#workbench" onClick={(e) => { e.preventDefault(); navigate('workbench'); }}>Browser Workbench</a></li>
                <li><a href="#cli" onClick={(e) => { e.preventDefault(); navigate('cli'); }}>CLI &amp; GitHub Action</a></li>
                <li><a href="#pricing" onClick={(e) => { e.preventDefault(); navigate('pricing'); }}>Pricing</a></li>
                <li><a href="/claim/">Claim License Key</a></li>
              </ul>
            </div>

            <div>
              <h4>Compliance Hub</h4>
              <ul>
                <li><a href="/rules/">All 26 BSI &amp; CRA Rules</a></li>
                <li><a href="/guides/bsi-tr-03183-2-v2-1-0-checklist/">BSI v2.1.0 Checklist</a></li>
                <li><a href="/guides/enisa-srp-24h-early-warning-guide/">ENISA SRP 24h Guide</a></li>
                <li><a href="/guides/eu-cra-annex-vii-technical-file/">Annex VII Technical File</a></li>
                <li><a href="/kev/">Offline CISA KEV Playbooks</a></li>
              </ul>
            </div>

            <div>
              <h4>Legal &amp; Support</h4>
              <ul>
                <li><a href="/terms/">Terms of Service</a></li>
                <li><a href="/privacy/">Privacy Policy</a></li>
                <li><a href="/refund/">Refund Policy</a></li>
                <li><a href={BRAND.githubRepo} target="_blank" rel="noreferrer">GitHub Repository</a></li>
                <li><a href={`mailto:${BRAND.supportEmail}`}>{BRAND.supportEmail}</a></li>
              </ul>
            </div>
          </div>

          <div className="footer-bottom">
            <span>© 2026 {BRAND.name}. All rights reserved.</span>
            <span>Enforced by edge CSP: connect-src &apos;none&apos;</span>
          </div>
        </div>
      </footer>

      <LicenseModal
        open={showLicenseModal}
        promptFeature={modalPromptFeature}
        licenseKeyInput={licenseKeyInput}
        licenseStatus={licenseStatus}
        isPro={isPro}
        onChangeInput={setLicenseKeyInput}
        onActivate={handleActivateLicense}
        onClear={handleClearLicense}
        onClose={() => setShowLicenseModal(false)}
      />
    </div>
  );
}
