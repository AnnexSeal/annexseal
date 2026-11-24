import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BUILTIN_KEV_FEED_VERSION,
  ENISA_SRP_PORTAL_URL,
  hasProEntitlement,
  verifyOfflineLicenseKey,
  type AnnexViiMetadata,
  type BundleVerificationResult,
  type CanonicalSbom,
  type ComplianceProfile,
  type EnisaSrpDossier,
  type EnisaSrpStage,
  type HealResult,
  type LicenseVerificationResult,
  type ValidationReport,
  type VexJustification,
  type VexStatementInput,
  type VexStatus,
} from '@annexseal/core';
import { BRAND } from './brand.js';
import { SAMPLE_PRESETS } from './data/sample-sboms.js';
import type { WorkerRequest, WorkerResponse } from './worker/sbom.worker.js';

type ActiveTab = 'inspect' | 'heal' | 'vex' | 'pack' | 'enisa';

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type WorkerPayload = DistributiveOmit<WorkerRequest, 'id'>;

interface AnalyzePayload {
  sbom: CanonicalSbom;
  report: ValidationReport;
  sarif: Record<string, unknown>;
}

interface PackWorkerPayload {
  fileName: string;
  manifestJson: string;
  signatureHex: string;
  publicKeyHex: string;
  files: Array<{ path: string; sha256: string; sizeBytes: number }>;
  retentionUntilIso: string;
  zipBuffer: ArrayBuffer;
}

const LICENSE_STORAGE_KEY = 'annexseal_offline_license_v1';

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadText(content: string, filename: string, mime = 'application/json'): void {
  downloadBlob(new Blob([content], { type: mime }), filename);
}

export function App() {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);
  const pendingRef = useRef(
    new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>(),
  );

  // Core inputs
  const [sbomText, setSbomText] = useState<string>(SAMPLE_PRESETS[0]!.sbomJson);
  const [sbomFilename, setSbomFilename] = useState<string>('edge-gateway-dirty-cdx-1.4.json');
  const [lockfileText, setLockfileText] = useState<string>(SAMPLE_PRESETS[0]!.lockfileJson ?? '');
  const [lockfileName, setLockfileName] = useState<string>('package-lock.json');
  const [profile, setProfile] = useState<ComplianceProfile>('bsi-tr-03183-2-v2.1');
  const [activeTab, setActiveTab] = useState<ActiveTab>('inspect');
  const [draggingSbom, setDraggingSbom] = useState(false);

  // Analysis state
  const [analysis, setAnalysis] = useState<AnalyzePayload | null>(null);
  const [workerError, setWorkerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sevFilter, setSevFilter] = useState<'all' | 'error' | 'warning'>('all');

  // Auto-Heal state
  const [healTarget, setHealTarget] = useState<'cyclonedx-1.6' | 'spdx-3.0.1'>('cyclonedx-1.6');
  const [supplierName, setSupplierName] = useState('EuroEdge GmbH');
  const [supplierEmail, setSupplierEmail] = useState('psirt@euroedge.eu');
  const [supplierUrl, setSupplierUrl] = useState('https://euroedge.eu');
  const [supportYears, setSupportYears] = useState(5);
  const [synthesizeSha512, setSynthesizeSha512] = useState(true);
  const [healResult, setHealResult] = useState<HealResult | null>(null);

  // VEX Triage state
  const [vexMap, setVexMap] = useState<Record<string, VexStatementInput>>({});

  // Annex VII Bundle + Verifier state
  const [manufacturerAddress, setManufacturerAddress] = useState('Alexanderplatz 1, 10178 Berlin, Germany');
  const [productCategory, setProductCategory] =
    useState<AnnexViiMetadata['productCategory']>('important-class-i');
  const [intendedPurpose, setIntendedPurpose] = useState(
    'Industrial edge gateway with digital elements placed on the EU market.',
  );
  const [cvdPolicyUrl, setCvdPolicyUrl] = useState('https://euroedge.eu/.well-known/security.txt');
  const [packResult, setPackResult] = useState<PackWorkerPayload | null>(null);
  const [verifyResult, setVerifyResult] = useState<BundleVerificationResult | null>(null);

  // ENISA SRP state
  const [enisaStage, setEnisaStage] = useState<EnisaSrpStage>('24h-early-warning');
  const [arName, setArName] = useState('PSIRT Lead');
  const [euState, setEuState] = useState('Germany');
  const [csirt, setCsirt] = useState('CERT-Bund (BSI)');
  const [evidenceText, setEvidenceText] = useState(
    'Confirmed active exploitation telemetry observed on internet-facing gateway units.',
  );
  const [mitigationText, setMitigationText] = useState(
    'Emergency firmware patch built; mitigation firewall rule published to affected EU customers.',
  );
  const [enisaDossier, setEnisaDossier] = useState<EnisaSrpDossier | null>(null);
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  // Offline License state (zero nag modals — only shown when clicking a Pro export or License pill)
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

  // Boot Web Worker once
  useEffect(() => {
    const w = new Worker(new URL('./worker/sbom.worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (e: MessageEvent<WorkerResponse>) => {
      const msg = e.data;
      const entry = pendingRef.current.get(msg.id);
      if (!entry) return;
      pendingRef.current.delete(msg.id);
      if (msg.ok) entry.resolve(msg.data);
      else entry.reject(new Error(msg.error));
    };
    workerRef.current = w;
    return () => {
      w.terminate();
      workerRef.current = null;
    };
  }, []);

  const callWorker = <T,>(payload: WorkerPayload): Promise<T> => {
    return new Promise((resolve, reject) => {
      if (!workerRef.current) {
        reject(new Error('Web Worker not ready.'));
        return;
      }
      const id = ++reqIdRef.current;
      pendingRef.current.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      const transfer: Transferable[] = [];
      if (payload.type === 'verify-bundle') {
        transfer.push(payload.zipBytes);
      }
      workerRef.current.postMessage({ ...payload, id }, transfer);
    });
  };

  const vexStatements = useMemo(() => Object.values(vexMap), [vexMap]);

  // Auto-analyze whenever SBOM, profile, or VEX statements change
  useEffect(() => {
    let cancelled = false;
    setBusy(true);
    setWorkerError(null);
    callWorker<AnalyzePayload>({
      type: 'analyze',
      sbomText,
      profile,
      vexStatements,
    })
      .then((res) => {
        if (!cancelled) {
          setAnalysis(res);
          setBusy(false);
        }
      })
      .catch((err: Error) => {
        if (!cancelled) {
          setWorkerError(err.message);
          setAnalysis(null);
          setBusy(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [sbomText, profile, vexStatements]);

  const handleLoadFile = (file: File, kind: 'sbom' | 'lockfile') => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? '');
      if (kind === 'sbom') {
        setSbomText(text);
        setSbomFilename(file.name);
        setHealResult(null);
        setPackResult(null);
        setVexMap({});
      } else {
        setLockfileText(text);
        setLockfileName(file.name);
      }
    };
    reader.readAsText(file);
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

  const handleRunAutoHeal = async () => {
    setBusy(true);
    setWorkerError(null);
    try {
      const res = await callWorker<HealResult>({
        type: 'heal',
        sbomText,
        vexStatements,
        options: {
          targetFormat: healTarget,
          supplierName,
          supplierEmail,
          supplierUrl,
          supportPeriodYears: supportYears,
          lockfileContent: lockfileText || undefined,
          synthesizePlaceholderSha512: synthesizeSha512,
        },
      });
      setHealResult(res);
    } catch (err) {
      setWorkerError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportVex = async (fmt: 'openvex' | 'csaf') => {
    if (!requireProOrOpenModal(`${fmt === 'openvex' ? 'OpenVEX v0.2.0' : 'CSAF 2.0 VEX'} Export`)) return;
    const statements =
      vexStatements.length > 0
        ? vexStatements
        : (analysis?.report.kevMatches ?? []).map((m) => ({
            cveId: m.entry.cveId,
            componentRef: m.componentRef,
            purl: m.purl,
            status: 'under_investigation' as VexStatus,
            actionStatement: m.entry.recommendedAction,
          }));
    const res = await callWorker<{ json: string }>({
      type: 'export-vex',
      sbomText,
      statements,
      format: fmt,
      author: supplierName,
    });
    downloadText(
      res.json,
      fmt === 'openvex' ? 'annexseal-openvex-v0.2.0.json' : 'annexseal-csaf-2.0-vex.json',
    );
  };

  const handlePackAnnexVii = async (downloadImmediately: boolean) => {
    if (downloadImmediately && !requireProOrOpenModal('Signed 10-Year Annex VII ZIP Download')) return;
    setBusy(true);
    setWorkerError(null);
    try {
      const productName = analysis?.sbom.rootComponent?.name || 'eu-cra-product';
      const productVersion = analysis?.sbom.rootComponent?.version || '1.0.0';
      const res = await callWorker<PackWorkerPayload>({
        type: 'pack',
        sbomText,
        healOptions: {
          targetFormat: 'cyclonedx-1.6',
          supplierName,
          supplierEmail,
          supplierUrl,
          supportPeriodYears: supportYears,
          lockfileContent: lockfileText || undefined,
          synthesizePlaceholderSha512: synthesizeSha512,
        },
        meta: {
          manufacturerName: supplierName,
          manufacturerAddress,
          manufacturerEmail: supplierEmail,
          manufacturerWebsite: supplierUrl,
          productName,
          productVersion,
          productCategory,
          intendedPurpose,
          supportPeriodMonths: Math.max(60, supportYears * 12),
          cvdPolicyUrl,
          securityContactEmail: supplierEmail,
          vexStatements,
        },
      });
      setPackResult(res);
      if (downloadImmediately) {
        downloadBlob(new Blob([res.zipBuffer], { type: 'application/zip' }), res.fileName);
      }
    } catch (err) {
      setWorkerError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyZipFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = async () => {
      const buf = reader.result as ArrayBuffer;
      const res = await callWorker<BundleVerificationResult>({
        type: 'verify-bundle',
        zipBytes: buf,
      });
      setVerifyResult(res);
    };
    reader.readAsArrayBuffer(file);
  };

  const handleBuildEnisaDossier = async () => {
    const allMatches = analysis?.report.kevMatches ?? [];
    const activeMatches = allMatches.filter(
      (m) => m.vexStatus !== 'not_affected' && m.vexStatus !== 'fixed',
    );
    const relevantMatches = activeMatches.length > 0 ? activeMatches : allMatches;
    const cveIds = relevantMatches.map((m) => m.entry.cveId);
    const affectedComponents = relevantMatches.map(
      (m) => m.purl ?? `${m.componentName}@${m.componentVersion}`,
    );
    const maxCvss =
      relevantMatches.length > 0
        ? Math.max(...relevantMatches.map((m) => m.entry.cvss))
        : undefined;
    const res = await callWorker<EnisaSrpDossier>({
      type: 'enisa-dossier',
      input: {
        stage: enisaStage,
        notificationType: 'actively-exploited-vulnerability',
        manufacturerName: supplierName,
        manufacturerAddress,
        assignedRepresentativeName: arName,
        assignedRepresentativeEmail: supplierEmail,
        euMemberState: euState,
        coordinatorCsirt: csirt,
        productName: analysis?.sbom.rootComponent?.name || 'eu-cra-product',
        productVersion: analysis?.sbom.rootComponent?.version || '1.0.0',
        productCategory,
        awarenessTimestampIso: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        cveIds: cveIds.length > 0 ? cveIds : ['CVE-2024-3094'],
        affectedComponents,
        cvssScore: maxCvss,
        exploitationEvidence: evidenceText,
        affectedMemberStates: ['Germany', 'France', 'Netherlands', 'EU-wide'],
        mitigationOrPatchStatus: mitigationText,
      },
    });
    setEnisaDossier(res);
  };

  const filteredFindings = useMemo(() => {
    if (!analysis) return [];
    if (sevFilter === 'all') return analysis.report.findings;
    return analysis.report.findings.filter((f) => f.severity === sevFilter);
  }, [analysis, sevFilter]);

  const report = analysis?.report;

  return (
    <div>
      {/* Sticky Top Bar */}
      <header className="topbar">
        <div className="container topbar-inner">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <a href="/" className="brand-lockup" style={{ textDecoration: 'none' }}>
              <span className="brand-mark">AS</span>
              <span>{BRAND.name}</span>
            </a>
            <span className="zero-egress-pill" title="Strict CSP connect-src 'none' blocks all outbound requests">
              ● 0 Bytes Leave Your Browser (CSP Locked)
            </span>
          </div>
          <nav className="nav-links">
            <a href="#workbench">Workbench</a>
            <a href="#cli">CLI &amp; GitHub Action</a>
            <a href="/rules/">BSI Rules Hub</a>
            <a href="#pricing">Pricing</a>
            <button
              type="button"
              className={`btn btn-sm ${isPro ? 'btn-emerald' : ''}`}
              onClick={() => {
                setModalPromptFeature(null);
                setShowLicenseModal(true);
              }}
            >
              {isPro ? `✓ ${licenseStatus.tier.toUpperCase()}` : 'Activate Offline Key'}
            </button>
          </nav>
        </div>
      </header>

      {/* Hero */}
      <section className="hero">
        <div className="container">
          <h1>Air-Gapped EU CRA &amp; BSI TR-03183-2 v2.1.0 SBOM Auto-Healer</h1>
          <p>
            Free CLIs only tell you your CycloneDX or SPDX SBOM failed. <strong>AnnexSeal</strong>{' '}
            deterministically <strong>auto-heals</strong> legacy CycloneDX 1.4/1.5 &amp; SPDX 2.3 into
            strict <strong>CycloneDX 1.6</strong> / <strong>SPDX 3.0.1</strong> with real lockfile{' '}
            <code>SHA-512</code> digests, triages offline CISA KEVs into OpenVEX/CSAF 2.0, builds
            manual <strong>ENISA SRP 24h/72h/14d</strong> portal dossiers, and seals{' '}
            <strong>Ed25519-signed 10-year Annex VII</strong> bundles — completely offline.
          </p>
          <div className="hero-badges">
            <span className="chip">BSI TR-03183-2 v2.1.0 (26 Rules)</span>
            <span className="chip">CycloneDX 1.6 ↔ SPDX 3.0.1</span>
            <span className="chip">Offline CISA KEV ({BUILTIN_KEV_FEED_VERSION})</span>
            <span className="chip">Ed25519 10-Yr Annex VII Seal</span>
            <span className="chip">ENISA SRP (Live Sep 11, 2026)</span>
          </div>
        </div>
      </section>

      {/* Main Interactive Workbench */}
      <main id="workbench" className="container workbench-section">
        <div className="input-bar">
          <div
            className={`dropzone ${draggingSbom ? 'dragging' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDraggingSbom(true);
            }}
            onDragLeave={() => setDraggingSbom(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDraggingSbom(false);
              const file = e.dataTransfer.files[0];
              if (file) handleLoadFile(file, 'sbom');
            }}
          >
            <div className="dropzone-title">
              1. Drop SBOM File (CycloneDX 1.4–1.6 or SPDX 2.3 / 3.0.1 JSON)
            </div>
            <div className="dropzone-sub">
              Loaded: <code>{sbomFilename}</code> ({sbomText.length.toLocaleString()} bytes) — processed
              inside an isolated local Web Worker.
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <label className="btn btn-sm btn-primary">
                Choose SBOM JSON
                <input
                  type="file"
                  accept=".json,.jsonld,.cdx,.spdx"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleLoadFile(f, 'sbom');
                  }}
                />
              </label>
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setSbomText(preset.sbomJson);
                    setSbomFilename(`${preset.id}.json`);
                    setLockfileText(preset.lockfileJson ?? '');
                    setLockfileName(preset.lockfileJson ? 'package-lock.json' : '(none)');
                    setHealResult(null);
                    setPackResult(null);
                    setVexMap({});
                  }}
                >
                  Sample: {preset.badge}
                </button>
              ))}
            </div>
          </div>

          <div className="dropzone">
            <div className="dropzone-title">
              2. Optional Lockfile for Real SHA-512 &amp; URI Auto-Enrichment
            </div>
            <div className="dropzone-sub">
              Supports <code>package-lock.json</code> (decodes SRI <code>sha512-</code>!),{' '}
              <code>Cargo.lock</code>, <code>go.sum</code>, <code>requirements.txt</code>,{' '}
              <code>pom.xml</code>. Loaded: <code>{lockfileName || '(none)'}</code>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <label className="btn btn-sm">
                Attach Lockfile
                <input
                  type="file"
                  accept=".json,.lock,.sum,.txt,.xml"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleLoadFile(f, 'lockfile');
                  }}
                />
              </label>
              {lockfileText && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setLockfileText('');
                    setLockfileName('(none)');
                  }}
                >
                  Clear Lockfile
                </button>
              )}
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value as ComplianceProfile)}
                style={{
                  padding: '6px 10px',
                  borderRadius: 7,
                  border: '1px solid var(--border-strong)',
                  background: '#091020',
                  color: '#fff',
                  fontSize: 12,
                }}
              >
                <option value="bsi-tr-03183-2-v2.1">Profile: BSI TR-03183-2 v2.1.0 (Strict)</option>
                <option value="eu-cra">Profile: EU CRA Annex I / VII</option>
                <option value="ntia-min">Profile: NTIA Minimum Elements</option>
              </select>
            </div>
          </div>
        </div>

        {workerError && <div className="error-banner">{workerError}</div>}

        {/* KPI Bar */}
        {report && (
          <div className="kpi-grid">
            <div className="kpi">
              <div className="kpi-label">BSI v2.1.0 Score</div>
              <div
                className={`kpi-val ${
                  report.score >= 90 ? 'good' : report.score >= 60 ? 'warn' : 'bad'
                }`}
              >
                {report.score} / 100
              </div>
            </div>
            <div className="kpi">
              <div className="kpi-label">Detected Schema</div>
              <div className="kpi-val" style={{ fontSize: 17, marginTop: 8 }}>
                {report.sourceFormat}
              </div>
            </div>
            <div className="kpi">
              <div className="kpi-label">Errors / Warnings</div>
              <div className={`kpi-val ${report.summary.errors === 0 ? 'good' : 'bad'}`}>
                {report.summary.errors} / {report.summary.warnings}
              </div>
            </div>
            <div className="kpi">
              <div className="kpi-label">Auto-Fixable</div>
              <div className="kpi-val" style={{ color: 'var(--accent)' }}>
                {report.summary.autoFixableCount}
              </div>
            </div>
            <div className="kpi">
              <div className="kpi-label">Offline KEV / CVE Hits</div>
              <div className={`kpi-val ${report.kevMatches.length === 0 ? 'good' : 'bad'}`}>
                {report.kevMatches.length}
              </div>
            </div>
          </div>
        )}

        {/* Workbench Tabs */}
        <div className="card">
          <div className="tabs">
            <button
              type="button"
              className={`tab ${activeTab === 'inspect' ? 'active' : ''}`}
              onClick={() => setActiveTab('inspect')}
            >
              1. BSI / CRA Inspector <span className="free-tag">Free</span>
            </button>
            <button
              type="button"
              className={`tab ${activeTab === 'heal' ? 'active' : ''}`}
              onClick={() => setActiveTab('heal')}
            >
              2. Auto-Healer &amp; Converter <span className="pro-tag">Pro</span>
            </button>
            <button
              type="button"
              className={`tab ${activeTab === 'vex' ? 'active' : ''}`}
              onClick={() => setActiveTab('vex')}
            >
              3. Offline KEV &amp; VEX Triage <span className="pro-tag">Pro</span>
            </button>
            <button
              type="button"
              className={`tab ${activeTab === 'pack' ? 'active' : ''}`}
              onClick={() => setActiveTab('pack')}
            >
              4. 10-Yr Annex VII Seal <span className="pro-tag">Pro</span>
            </button>
            <button
              type="button"
              className={`tab ${activeTab === 'enisa' ? 'active' : ''}`}
              onClick={() => setActiveTab('enisa')}
            >
              5. ENISA SRP Dossier <span className="pro-tag">Pro</span>
            </button>
          </div>

          {/* TAB 1: INSPECT */}
          {activeTab === 'inspect' && report && (
            <div>
              <div className="toolbar">
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className={`btn btn-sm ${sevFilter === 'all' ? 'btn-primary' : ''}`}
                    onClick={() => setSevFilter('all')}
                  >
                    All ({report.findings.length})
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${sevFilter === 'error' ? 'btn-primary' : ''}`}
                    onClick={() => setSevFilter('error')}
                  >
                    Errors ({report.summary.errors})
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${sevFilter === 'warning' ? 'btn-primary' : ''}`}
                    onClick={() => setSevFilter('warning')}
                  >
                    Warnings ({report.summary.warnings})
                  </button>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      downloadText(JSON.stringify(analysis.sarif, null, 2), 'annexseal-report.sarif.json')
                    }
                  >
                    Download SARIF 2.1.0 (Free)
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      downloadText(JSON.stringify(report, null, 2), 'annexseal-validation-report.json')
                    }
                  >
                    Download JSON Report (Free)
                  </button>
                  {report.summary.autoFixableCount > 0 && (
                    <button
                      type="button"
                      className="btn btn-sm btn-emerald"
                      onClick={() => {
                        setActiveTab('heal');
                        void handleRunAutoHeal();
                      }}
                    >
                      Auto-Heal {report.summary.autoFixableCount} Finding(s) →
                    </button>
                  )}
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Severity</th>
                      <th>Component / Target</th>
                      <th>Spec Reference</th>
                      <th>Diagnostic &amp; Remediation</th>
                      <th>Fix</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                          Zero findings in this filter. Document complies with BSI TR-03183-2 v2.1.0!
                        </td>
                      </tr>
                    ) : (
                      filteredFindings.map((f, idx) => (
                        <tr key={`${f.ruleId}-${f.componentRef ?? 'doc'}-${idx}`}>
                          <td>
                            <a href={`/rules/${f.ruleId.toLowerCase()}/`}>
                              <code>{f.ruleId}</code>
                            </a>
                          </td>
                          <td>
                            <span className={`sev ${f.severity}`}>{f.severity}</span>
                          </td>
                          <td>
                            <code>{f.componentName ?? f.componentRef ?? 'Document'}</code>
                          </td>
                          <td style={{ color: 'var(--muted)', fontSize: 12 }}>{f.specRef}</td>
                          <td>
                            <div>{f.message}</div>
                            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 3 }}>
                              {f.remediation}
                            </div>
                          </td>
                          <td>
                            {f.autoFixable ? (
                              <span className="free-tag">Auto</span>
                            ) : (
                              <span className="pro-tag">Manual</span>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 2: AUTO-HEAL & CONVERT */}
          {activeTab === 'heal' && (
            <div>
              <div className="form-grid">
                <div className="field">
                  <label>Output Target Format (BSI v2.1.0 Compliant)</label>
                  <select
                    value={healTarget}
                    onChange={(e) => setHealTarget(e.target.value as 'cyclonedx-1.6' | 'spdx-3.0.1')}
                  >
                    <option value="cyclonedx-1.6">CycloneDX 1.6 JSON (Strict BSI v2.1.0)</option>
                    <option value="spdx-3.0.1">SPDX 3.0.1 JSON-LD (Strict BSI v2.1.0)</option>
                  </select>
                </div>
                <div className="field">
                  <label>Manufacturer / Supplier Name</label>
                  <input value={supplierName} onChange={(e) => setSupplierName(e.target.value)} />
                </div>
                <div className="field">
                  <label>PSIRT / Creator Email</label>
                  <input value={supplierEmail} onChange={(e) => setSupplierEmail(e.target.value)} />
                </div>
                <div className="field">
                  <label>Manufacturer Website URL</label>
                  <input value={supplierUrl} onChange={(e) => setSupplierUrl(e.target.value)} />
                </div>
                <div className="field">
                  <label>CRA Support Period (Years, min 5)</label>
                  <input
                    type="number"
                    min={5}
                    max={15}
                    value={supportYears}
                    onChange={(e) => setSupportYears(Number(e.target.value) || 5)}
                  />
                </div>
                <div className="field" style={{ display: 'flex', alignItems: 'flex-end' }}>
                  <label style={{ display: 'flex', gap: 8, alignItems: 'center', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={synthesizeSha512}
                      onChange={(e) => setSynthesizeSha512(e.target.checked)}
                      style={{ width: 'auto' }}
                    />
                    Synthesize fallback SHA-512 when absent from lockfile
                  </label>
                </div>
              </div>

              <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleRunAutoHeal()}
                  disabled={busy}
                >
                  {busy ? 'Healing...' : 'Run Deterministic Auto-Heal (Live Preview)'}
                </button>
                {healResult && (
                  <button
                    type="button"
                    className="btn btn-emerald"
                    onClick={() => {
                      if (!requireProOrOpenModal('Download Healed BSI v2.1.0 SBOM')) return;
                      downloadText(
                        healResult.healedJson,
                        healResult.targetFormat === 'cyclonedx-1.6'
                          ? 'healed-sbom-cyclonedx-1.6.json'
                          : 'healed-sbom-spdx-3.0.1.jsonld',
                      );
                    }}
                  >
                    Download Healed {healResult.targetFormat} {!isPro && '(Pro)'}
                  </button>
                )}
              </div>

              {healResult && (
                <div>
                  <div className="uplift-banner">
                    <div>
                      <strong>
                        Score Uplift: {healResult.beforeReport.score}/100 →{' '}
                        {healResult.afterReport.score}/100 (+
                        {healResult.afterReport.score - healResult.beforeReport.score} pts)
                      </strong>
                      <div style={{ fontSize: 12, color: '#a7f3d0' }}>
                        Errors reduced {healResult.beforeReport.summary.errors} →{' '}
                        {healResult.afterReport.summary.errors} • {healResult.actions.length}{' '}
                        deterministic patches applied • {healResult.lockfileMatchedCount} lockfile
                        matches enriched
                      </div>
                    </div>
                    <span className="free-tag">0 Bytes Uploaded</span>
                  </div>

                  <div className="two-col">
                    <div>
                      <h3 style={{ margin: '0 0 8px', fontSize: 14 }}>
                        Deterministic Patch Audit Log ({healResult.actions.length})
                      </h3>
                      <div className="table-wrap" style={{ maxHeight: 380, overflowY: 'auto' }}>
                        <table>
                          <thead>
                            <tr>
                              <th>Rule</th>
                              <th>Target</th>
                              <th>Deterministic Fix Applied</th>
                            </tr>
                          </thead>
                          <tbody>
                            {healResult.actions.map((a, idx) => (
                              <tr key={`${a.ruleId}-${idx}`}>
                                <td>
                                  <code>{a.ruleId}</code>
                                </td>
                                <td>
                                  <code>{a.componentRef ?? 'Document'}</code>
                                </td>
                                <td>
                                  {a.action}{' '}
                                  <span style={{ color: 'var(--emerald)', fontFamily: 'var(--mono)', fontSize: 11 }}>
                                    → {a.after}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                    <div>
                      <h3 style={{ margin: '0 0 8px', fontSize: 14 }}>
                        Output Preview ({healResult.targetFormat})
                      </h3>
                      <div className="code-box">{healResult.healedJson.slice(0, 6000)}</div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 3: OFFLINE KEV & VEX TRIAGE */}
          {activeTab === 'vex' && report && (
            <div>
              <div className="toolbar">
                <div style={{ fontSize: 13, color: 'var(--muted)' }}>
                  Air-gapped vulnerability index (<code>{BUILTIN_KEV_FEED_VERSION}</code>) matched{' '}
                  <strong>{report.kevMatches.length}</strong> CVE(s). Assign VEX status below to clear
                  non-reachable CVEs from your CRA Annex VII gate.
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => void handleExportVex('openvex')}>
                    Export OpenVEX v0.2.0 {!isPro && '(Pro)'}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void handleExportVex('csaf')}>
                    Export CSAF 2.0 VEX {!isPro && '(Pro)'}
                  </button>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>CVE / KEV</th>
                      <th>Component</th>
                      <th>CVSS</th>
                      <th>VEX Status</th>
                      <th>Not-Affected Justification</th>
                      <th>Recommended Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.kevMatches.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                          Zero offline CISA KEV / critical CVE hits detected on current inventory.
                        </td>
                      </tr>
                    ) : (
                      report.kevMatches.map((m) => {
                        const key = `${m.entry.cveId}::${m.componentRef}`;
                        const current = vexMap[key];
                        return (
                          <tr key={key}>
                            <td>
                              <code>{m.entry.cveId}</code>{' '}
                              {m.entry.cisaKev && <span className="sev error">CISA KEV</span>}
                            </td>
                            <td>
                              <code>
                                {m.componentName}@{m.componentVersion}
                              </code>
                            </td>
                            <td>
                              <strong>{m.entry.cvss}</strong>
                            </td>
                            <td>
                              <select
                                value={current?.status ?? 'affected'}
                                onChange={(e) => {
                                  const status = e.target.value as VexStatus;
                                  setVexMap((prev) => ({
                                    ...prev,
                                    [key]: {
                                      cveId: m.entry.cveId,
                                      componentRef: m.componentRef,
                                      purl: m.purl,
                                      status,
                                      justification:
                                        status === 'not_affected'
                                          ? prev[key]?.justification ?? 'vulnerable_code_not_in_execute_path'
                                          : undefined,
                                      actionStatement: m.entry.recommendedAction,
                                    },
                                  }));
                                }}
                                style={{
                                  padding: '5px 8px',
                                  borderRadius: 6,
                                  background: '#091020',
                                  color: '#fff',
                                  border: '1px solid var(--border-strong)',
                                  fontSize: 12,
                                }}
                              >
                                <option value="affected">affected</option>
                                <option value="under_investigation">under_investigation</option>
                                <option value="not_affected">not_affected</option>
                                <option value="fixed">fixed</option>
                              </select>
                            </td>
                            <td>
                              {current?.status === 'not_affected' ? (
                                <select
                                  value={current.justification ?? 'vulnerable_code_not_in_execute_path'}
                                  onChange={(e) => {
                                    const just = e.target.value as VexJustification;
                                    setVexMap((prev) => ({
                                      ...prev,
                                      [key]: { ...prev[key]!, justification: just },
                                    }));
                                  }}
                                  style={{
                                    padding: '5px 8px',
                                    borderRadius: 6,
                                    background: '#091020',
                                    color: '#fff',
                                    border: '1px solid var(--border-strong)',
                                    fontSize: 11,
                                  }}
                                >
                                  <option value="vulnerable_code_not_in_execute_path">
                                    vulnerable_code_not_in_execute_path
                                  </option>
                                  <option value="vulnerable_code_not_present">
                                    vulnerable_code_not_present
                                  </option>
                                  <option value="component_not_present">component_not_present</option>
                                  <option value="inline_mitigations_already_exist">
                                    inline_mitigations_already_exist
                                  </option>
                                </select>
                              ) : (
                                <span style={{ color: 'var(--muted)', fontSize: 12 }}>—</span>
                              )}
                            </td>
                            <td style={{ fontSize: 12, color: 'var(--muted)' }}>
                              {m.entry.summary} <strong>{m.entry.recommendedAction}</strong>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 4: 10-YEAR ANNEX VII SEAL & FREE TAMPER VERIFIER */}
          {activeTab === 'pack' && (
            <div className="two-col">
              <div>
                <h3 style={{ margin: '0 0 10px', fontSize: 16 }}>
                  Seal Ed25519 10-Year CRA Annex VII Bundle
                </h3>
                <div className="form-grid" style={{ gridTemplateColumns: '1fr 1fr' }}>
                  <div className="field">
                    <label>Manufacturer Legal Name</label>
                    <input value={supplierName} onChange={(e) => setSupplierName(e.target.value)} />
                  </div>
                  <div className="field">
                    <label>Registered EU / Legal Address</label>
                    <input
                      value={manufacturerAddress}
                      onChange={(e) => setManufacturerAddress(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>CRA Product Category (Annex III/IV)</label>
                    <select
                      value={productCategory}
                      onChange={(e) =>
                        setProductCategory(e.target.value as AnnexViiMetadata['productCategory'])
                      }
                    >
                      <option value="default">Default Product with Digital Elements</option>
                      <option value="important-class-i">Important Product — Class I (Annex III)</option>
                      <option value="important-class-ii">Important Product — Class II (Annex III)</option>
                      <option value="critical">Critical Product (Annex IV)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>CVD Policy / security.txt URL</label>
                    <input value={cvdPolicyUrl} onChange={(e) => setCvdPolicyUrl(e.target.value)} />
                  </div>
                </div>
                <div className="field" style={{ marginBottom: 12 }}>
                  <label>Intended Purpose (Annex VII §1)</label>
                  <input value={intendedPurpose} onChange={(e) => setIntendedPurpose(e.target.value)} />
                </div>

                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 14 }}>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void handlePackAnnexVii(false)}
                    disabled={busy}
                  >
                    Preview Sealed Manifest (Free)
                  </button>
                  <button
                    type="button"
                    className="btn btn-emerald"
                    onClick={() => void handlePackAnnexVii(true)}
                    disabled={busy}
                  >
                    Seal &amp; Download 10-Yr Annex VII ZIP {!isPro && '(Pro)'}
                  </button>
                </div>

                {packResult && (
                  <div className="card" style={{ background: '#091020' }}>
                    <div style={{ fontSize: 13, marginBottom: 8 }}>
                      <strong>{packResult.fileName}</strong> • {packResult.files.length} files sealed •
                      Retain until <code>{packResult.retentionUntilIso}</code>
                    </div>
                    <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--muted)', marginBottom: 8 }}>
                      Ed25519 Public Key: {packResult.publicKeyHex}
                      <br />
                      MANIFEST.sig: {packResult.signatureHex.slice(0, 48)}...
                    </div>
                    <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, fontFamily: 'var(--mono)' }}>
                      {packResult.files.map((f) => (
                        <li key={f.path}>
                          {f.path} ({f.sizeBytes.toLocaleString()} B) — sha256:{f.sha256.slice(0, 12)}...
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              <div className="card" style={{ background: '#091020' }}>
                <h3 style={{ margin: '0 0 6px', fontSize: 15 }}>
                  Offline Bundle Tamper Verifier <span className="free-tag">Free</span>
                </h3>
                <p style={{ fontSize: 12, color: 'var(--muted)', marginTop: 0 }}>
                  Auditors &amp; Market Surveillance Authorities can drop any AnnexSeal <code>.zip</code>{' '}
                  archive here to cryptographically verify its Ed25519 <code>MANIFEST.sig</code> and
                  every file&apos;s SHA-256 hash offline.
                </p>
                <label className="btn btn-primary btn-sm">
                  Verify Annex VII .zip Archive
                  <input
                    type="file"
                    accept=".zip"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) handleVerifyZipFile(f);
                    }}
                  />
                </label>

                {verifyResult && (
                  <div
                    style={{
                      marginTop: 14,
                      padding: 12,
                      borderRadius: 8,
                      border: `1px solid ${verifyResult.valid ? 'var(--emerald)' : 'var(--red)'}`,
                      background: verifyResult.valid ? 'var(--emerald-bg)' : 'var(--red-bg)',
                      fontSize: 12,
                    }}
                  >
                    <strong>
                      {verifyResult.valid
                        ? '✓ CRYPTOGRAPHIC SEAL VALID — ZERO TAMPERING DETECTED'
                        : '✕ VERIFICATION FAILED — TAMPERED OR INVALID ARCHIVE'}
                    </strong>
                    <div style={{ marginTop: 6, fontFamily: 'var(--mono)' }}>
                      Files Verified: {verifyResult.filesChecked}
                      <br />
                      Signed At: {verifyResult.signedAt ?? '—'}
                      <br />
                      10-Yr Retention Until: {verifyResult.retentionUntilIso ?? '—'}
                    </div>
                    {verifyResult.errors.length > 0 && (
                      <ul style={{ margin: '6px 0 0', paddingLeft: 16 }}>
                        {verifyResult.errors.map((e, i) => (
                          <li key={i}>{e}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 5: ENISA SRP DOSSIER */}
          {activeTab === 'enisa' && (
            <div>
              <div
                style={{
                  padding: '10px 14px',
                  borderRadius: 8,
                  background: 'rgba(56, 189, 248, 0.1)',
                  border: '1px solid rgba(56, 189, 248, 0.3)',
                  fontSize: 13,
                  marginBottom: 14,
                }}
              >
                <strong>Live Sep 11, 2026 Reality:</strong> The ENISA CRA Single Reporting Platform (
                <code>{ENISA_SRP_PORTAL_URL}</code>) launched with{' '}
                <strong>manual EU Login web forms only (no reporting API)</strong>. Generate a
                copy-paste-ready statutory dossier below pre-filled from your offline SBOM &amp; KEV scan.
              </div>

              <div className="form-grid">
                <div className="field">
                  <label>Statutory Stage (CRA Art. 14)</label>
                  <select
                    value={enisaStage}
                    onChange={(e) => setEnisaStage(e.target.value as EnisaSrpStage)}
                  >
                    <option value="24h-early-warning">Stage 1: 24-Hour Early Warning</option>
                    <option value="72h-notification">Stage 2: 72-Hour Full Notification</option>
                    <option value="14d-final-report">Stage 3: 14-Day Final Report</option>
                  </select>
                </div>
                <div className="field">
                  <label>Assigned Representative (EU Login AR)</label>
                  <input value={arName} onChange={(e) => setArName(e.target.value)} />
                </div>
                <div className="field">
                  <label>Main Establishment EU Member State</label>
                  <input value={euState} onChange={(e) => setEuState(e.target.value)} />
                </div>
                <div className="field">
                  <label>Coordinator CSIRT (Art. 14(7))</label>
                  <input value={csirt} onChange={(e) => setCsirt(e.target.value)} />
                </div>
                <div className="field">
                  <label>Exploitation Evidence Summary</label>
                  <input value={evidenceText} onChange={(e) => setEvidenceText(e.target.value)} />
                </div>
                <div className="field">
                  <label>Mitigation / Patch Status</label>
                  <input value={mitigationText} onChange={(e) => setMitigationText(e.target.value)} />
                </div>
              </div>

              <div style={{ display: 'flex', gap: 10, marginBottom: 14, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleBuildEnisaDossier()}
                >
                  Generate Copy-Ready ENISA SRP Dossier
                </button>
                {enisaDossier && (
                  <>
                    <button
                      type="button"
                      className="btn btn-emerald"
                      onClick={() => {
                        if (!requireProOrOpenModal('ENISA SRP Markdown Dossier Export')) return;
                        downloadText(
                          enisaDossier.markdown,
                          `enisa-srp-${enisaDossier.stage}.md`,
                          'text/markdown',
                        );
                      }}
                    >
                      Download Markdown Dossier {!isPro && '(Pro)'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        if (!requireProOrOpenModal('ENISA SRP JSON Export')) return;
                        downloadText(enisaDossier.json, `enisa-srp-${enisaDossier.stage}.json`);
                      }}
                    >
                      Download JSON {!isPro && '(Pro)'}
                    </button>
                  </>
                )}
              </div>

              {enisaDossier && (
                <div>
                  <div style={{ marginBottom: 12, fontSize: 13 }}>
                    <strong>Statutory Filing Deadline (UTC):</strong>{' '}
                    <span className="sev error">{enisaDossier.deadlineIso}</span>
                  </div>
                  {enisaDossier.sections.map((sec) => (
                    <div key={sec.sectionNumber} className="card" style={{ marginBottom: 12, background: '#091020' }}>
                      <h4 style={{ margin: '0 0 10px', fontSize: 14, color: 'var(--accent)' }}>
                        Section {sec.sectionNumber}: {sec.sectionTitle}
                      </h4>
                      <div className="table-wrap">
                        <table>
                          <tbody>
                            {sec.fields.map((f) => (
                              <tr key={f.fieldCode}>
                                <td style={{ width: 90 }}>
                                  <code>{f.fieldCode}</code>
                                </td>
                                <td style={{ width: 240 }}>
                                  <strong>{f.label}</strong>
                                  <div style={{ fontSize: 11, color: 'var(--muted)' }}>{f.portalHint}</div>
                                </td>
                                <td style={{ fontFamily: 'var(--mono)', fontSize: 12, whiteSpace: 'pre-wrap' }}>
                                  {f.value}
                                </td>
                                <td style={{ width: 90 }}>
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() => {
                                      void navigator.clipboard?.writeText(f.value);
                                      setCopiedCode(f.fieldCode);
                                      setTimeout(() => setCopiedCode(null), 1500);
                                    }}
                                  >
                                    {copiedCode === f.fieldCode ? 'Copied' : 'Copy'}
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* CLI & GitHub Action Section */}
        <section id="cli" style={{ marginTop: 42 }}>
          <h2 className="section-heading">Run Air-Gapped in CI/CD, Docker, or GitHub Actions</h2>
          <p className="section-sub">
            Same deterministic engine in your terminal and build pipelines — zero SaaS accounts, zero
            SBOM uploads, unlimited repositories and products.
          </p>
          <div className="two-col">
            <div className="card">
              <h3 style={{ margin: '0 0 8px', fontSize: 15 }}>Single-Command CLI (npm / npx)</h3>
              <div className="code-box">{`# 1. Free BSI TR-03183-2 v2.1.0 & Offline KEV Gate
npx annexseal validate sbom.json --format sarif -o cra.sarif --fail-on-error

# 2. Pro: Deterministically auto-heal CDX 1.4 -> 1.6 with real lockfile SHA-512
export ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<ed25519-sig>"
npx annexseal heal sbom.json \\
  --lockfile package-lock.json \\
  --artifacts-dir ./dist \\
  --supplier "EuroEdge GmbH" --email psirt@euroedge.eu \\
  -o sbom-bsi-1.6.json

# 3. Pro: Seal Ed25519-signed 10-Year Annex VII Archive
npx annexseal pack sbom-bsi-1.6.json \\
  --manufacturer "EuroEdge GmbH" \\
  --address "Berlin, Germany" \\
  --email psirt@euroedge.eu \\
  -o release-annex-vii.zip

# 4. Free: Offline Auditor Verification (0 network calls)
npx annexseal verify release-annex-vii.zip`}</div>
            </div>
            <div className="card">
              <h3 style={{ margin: '0 0 8px', fontSize: 15 }}>GitHub Action Workflow</h3>
              <div className="code-box">{`- name: EU CRA & BSI TR-03183-2 Gate + Annex VII Seal
  uses: annexseal/annexseal/action@v1
  with:
    sbom-path: dist/sbom.json
    lockfile-path: package-lock.json
    mode: pack # validate | heal | pack
    manufacturer: "EuroEdge GmbH"
    manufacturer-email: "psirt@euroedge.eu"
    license-key: \${{ secrets.ANNEXSEAL_LICENSE_KEY }}
    sarif-output: annexseal.sarif
    fail-on-error: "true"`}</div>
            </div>
          </div>
        </section>

        {/* Pricing Section */}
        <section id="pricing" style={{ marginTop: 44 }}>
          <h2 className="section-heading">Simple, Air-Gapped Licensing (No Per-Product Caps)</h2>
          <p className="section-sub">
            EU VAT reverse-charge corporate invoices issued automatically via Merchant of Record.
            Instant offline <code>Ed25519</code> license keys work forever inside air-gapped networks.
          </p>
          <div className="pricing-grid">
            <div className="price-card">
              <div>
                <span className="free-tag">Free Forever</span>
                <div className="price-num">$0</div>
                <div style={{ fontSize: 13, color: 'var(--muted)' }}>
                  Unlimited local inspections, SARIF CI gates, and auditor bundle verification.
                </div>
                <ul className="price-list">
                  <li>✓ All 26 BSI TR-03183-2 v2.1.0 &amp; CRA rules</li>
                  <li>✓ SARIF 2.1.0 &amp; JSON validation reports</li>
                  <li>✓ Offline CISA KEV vulnerability scan</li>
                  <li>✓ Live Auto-Heal before/after diff preview</li>
                  <li>✓ Unlimited Annex VII ZIP Ed25519 verification</li>
                </ul>
              </div>
              <a href="#workbench" className="btn" style={{ textDecoration: 'none' }}>
                Use Free Workbench
              </a>
            </div>

            <div className="price-card featured">
              <div>
                <span className="pro-tag">Most Popular • Unlimited Products</span>
                <div className="price-num">
                  {BRAND.pricing.teamAnnual}{' '}
                  <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--muted)' }}>
                    or {BRAND.pricing.teamMonthly}
                  </span>
                </div>
                <div style={{ fontSize: 13, color: 'var(--muted)' }}>
                  For SaaS, IoT &amp; embedded teams automating CRA releases in CI/CD.
                </div>
                <ul className="price-list">
                  <li>✓ Deterministic SBOM Auto-Healer (CDX 1.4/1.5 → 1.6)</li>
                  <li>✓ Lossless CycloneDX 1.6 ↔ SPDX 3.0.1 converter</li>
                  <li>✓ Lockfile &amp; local artifact SHA-512 hash enrichment</li>
                  <li>✓ Offline OpenVEX v0.2.0 &amp; CSAF 2.0 VEX export</li>
                  <li>✓ Ed25519-signed 10-Year Annex VII ZIP packager</li>
                  <li>✓ ENISA SRP 24h / 72h / 14d manual portal dossiers</li>
                </ul>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <a
                  href={BRAND.checkout.teamAnnual}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-primary"
                  style={{ textDecoration: 'none' }}
                >
                  Buy Team Pro Annual ({BRAND.pricing.teamAnnual})
                </a>
                <a
                  href={BRAND.checkout.teamMonthly}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-sm"
                  style={{ textDecoration: 'none' }}
                >
                  Or Start Monthly ({BRAND.pricing.teamMonthly})
                </a>
              </div>
            </div>

            <div className="price-card">
              <div>
                <span className="pro-tag">Enterprise • Defense / OT</span>
                <div className="price-num">{BRAND.pricing.orgAnnual}</div>
                <div style={{ fontSize: 13, color: 'var(--muted)' }}>
                  Organization-wide air-gapped CI/CD runners, custom signing keys &amp; priority updates.
                </div>
                <ul className="price-list">
                  <li>✓ Everything in Team Pro for unlimited engineers &amp; CI runners</li>
                  <li>✓ Custom org Ed25519 signing keys &amp; deterministic builds</li>
                  <li>✓ Offline custom OSV/KEV JSON database injection</li>
                  <li>✓ Multi-product consultancy batch packaging rights</li>
                  <li>✓ EU VAT invoice / SEPA PO support ({BRAND.supportEmail})</li>
                </ul>
              </div>
              <a
                href={BRAND.checkout.orgAnnual}
                target="_blank"
                rel="noreferrer"
                className="btn btn-emerald"
                style={{ textDecoration: 'none' }}
              >
                Buy Org Air-Gapped ({BRAND.pricing.orgAnnual})
              </a>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="footer">
        <div className="container" style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 16 }}>
          <div>
            <strong>{BRAND.name}</strong> — Zero-Egress EU CRA &amp; BSI TR-03183-2 v2.1.0 Engineering Workbench.
            <br />
            100% client-side execution. Zero analytics, zero cookies, zero server uploads.
          </div>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            <a href="/rules/">BSI Rules</a>
            <a href="/guides/eu-cra-annex-vii-technical-file/">Annex VII Guide</a>
            <a href="/claim/">Claim License Key</a>
            <a href="/terms/">Terms of Service</a>
            <a href="/privacy/">Privacy Policy</a>
            <a href="/refund/">Refund Policy</a>
            <a href={`mailto:${BRAND.supportEmail}`}>{BRAND.supportEmail}</a>
          </div>
        </div>
      </footer>

      {/* Offline License Modal (Zero Nag — Opens Only On User Click) */}
      {showLicenseModal && (
        <div className="modal-backdrop" onClick={() => setShowLicenseModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: '0 0 6px', color: '#fff' }}>
              {modalPromptFeature ? `Unlock ${modalPromptFeature}` : 'Offline Ed25519 License Key'}
            </h3>
            <p style={{ fontSize: 13, color: 'var(--muted)', marginTop: 0 }}>
              AnnexSeal verifies your <code>ANX1.&lt;payload&gt;.&lt;sig&gt;</code> key locally using
              embedded Ed25519 cryptography — zero license server calls, works 100% air-gapped.
            </p>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>Paste Offline License Key</label>
              <textarea
                placeholder="ANX1.eyJ2IjoxLCJ0aWVyIjoidGVhbS1wcm8i..."
                value={licenseKeyInput}
                onChange={(e) => setLicenseKeyInput(e.target.value)}
              />
            </div>
            {licenseKeyInput.trim() && !licenseStatus.valid && (
              <div className="error-banner" style={{ marginBottom: 12 }}>
                {licenseStatus.reason}
              </div>
            )}
            {licenseStatus.valid && licenseStatus.payload && (
              <div className="uplift-banner" style={{ marginBottom: 12 }}>
                <div>
                  <strong>Active Tier: {licenseStatus.tier}</strong>
                  <div style={{ fontSize: 12 }}>
                    Licensed to {licenseStatus.payload.org ?? licenseStatus.payload.sub} • Expires{' '}
                    {new Date(licenseStatus.payload.exp * 1000).toISOString().slice(0, 10)}
                  </div>
                </div>
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', gap: 8 }}>
                <button type="button" className="btn btn-primary" onClick={handleActivateLicense}>
                  Verify &amp; Activate Locally
                </button>
                {isPro && (
                  <button type="button" className="btn" onClick={handleClearLicense}>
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
                  style={{ textDecoration: 'none' }}
                >
                  Get Pro Key ({BRAND.pricing.teamAnnual})
                </a>
                <button type="button" className="btn" onClick={() => setShowLicenseModal(false)}>
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
