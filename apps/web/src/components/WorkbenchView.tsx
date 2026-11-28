import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BUILTIN_KEV_FEED_VERSION,
  ENISA_SRP_PORTAL_URL,
  type AnnexViiMetadata,
  type BundleVerificationResult,
  type CanonicalSbom,
  type ComplianceProfile,
  type EnisaSrpDossier,
  type EnisaSrpStage,
  type HealResult,
  type ValidationReport,
  type VexJustification,
  type VexStatementInput,
  type VexStatus,
} from '@annexseal/core';
import { SAMPLE_PRESETS } from '../data/sample-sboms.js';
import type { WorkerRequest, WorkerResponse } from '../worker/sbom.worker.js';

export type WorkbenchTab = 'inspect' | 'heal' | 'vex' | 'pack' | 'enisa';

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

interface WorkbenchViewProps {
  initialTab?: WorkbenchTab;
  isPro: boolean;
  onRequirePro: (featureName: string) => boolean;
}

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

export function WorkbenchView({
  initialTab = 'inspect',
  isPro,
  onRequirePro,
}: WorkbenchViewProps) {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);
  const pendingRef = useRef(
    new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>(),
  );

  const [activeTab, setActiveTab] = useState<WorkbenchTab>(initialTab);
  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  // Core inputs
  const [sbomText, setSbomText] = useState<string>(SAMPLE_PRESETS[0]!.sbomJson);
  const [sbomFilename, setSbomFilename] = useState<string>('edge-gateway-dirty-cdx-1.4.json');
  const [lockfileText, setLockfileText] = useState<string>(SAMPLE_PRESETS[0]!.lockfileJson ?? '');
  const [lockfileName, setLockfileName] = useState<string>('package-lock.json');
  const [selectedPresetId, setSelectedPresetId] = useState<string>(SAMPLE_PRESETS[0]!.id);
  const [profile, setProfile] = useState<ComplianceProfile>('bsi-tr-03183-2-v2.1');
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

  // Annex VII state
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

  useEffect(() => {
    const w = new Worker(new URL('../worker/sbom.worker.ts', import.meta.url), { type: 'module' });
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
        setSelectedPresetId('custom');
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

  const handleSelectPreset = (id: string) => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setSelectedPresetId(id);
    setSbomText(preset.sbomJson);
    setSbomFilename(`${preset.id}.json`);
    setLockfileText(preset.lockfileJson ?? '');
    setLockfileName(preset.lockfileJson ? 'package-lock.json' : '');
    setHealResult(null);
    setPackResult(null);
    setVexMap({});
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
    if (!onRequirePro(`${fmt === 'openvex' ? 'OpenVEX v0.2.0' : 'CSAF 2.0 VEX'} Export`)) return;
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
    if (downloadImmediately && !onRequirePro('Signed 10-Year Annex VII ZIP Download')) return;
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
    <main className="container-wide studio-shell">
      {/* Compact IDE-style File & Sample Bar (drag-and-drop supported) */}
      <div
        className={`studio-filebar ${draggingSbom ? 'dragging' : ''}`}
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
        <div className="file-meta-chips">
          <span className="file-chip" title="Drop any CycloneDX or SPDX JSON onto this bar">
            <span style={{ color: 'var(--accent)' }}>SBOM</span> {sbomFilename}
          </span>
          {lockfileName ? (
            <span className="file-chip">
              <span style={{ color: 'var(--emerald-soft)' }}>LOCK</span> {lockfileName}
              <button
                type="button"
                aria-label="Clear lockfile"
                onClick={() => {
                  setLockfileText('');
                  setLockfileName('');
                }}
                style={{
                  background: 'none',
                  border: 'none',
                  color: 'var(--text-dim)',
                  cursor: 'pointer',
                  padding: '0 2px',
                  fontWeight: 700,
                }}
              >
                ×
              </button>
            </span>
          ) : (
            <span style={{ fontSize: 12, color: 'var(--text-dim)' }}>
              Drag &amp; drop SBOM JSON anywhere on this bar
            </span>
          )}
        </div>

        <div className="studio-controls">
          <label className="btn btn-sm btn-primary">
            Upload SBOM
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
          <label className="btn btn-sm">
            + Lockfile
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
          <select
            aria-label="Load sample SBOM preset"
            className="studio-select"
            value={selectedPresetId}
            onChange={(e) => handleSelectPreset(e.target.value)}
          >
            {selectedPresetId === 'custom' && <option value="custom">Custom Uploaded File</option>}
            {SAMPLE_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                Sample: {p.badge}
              </option>
            ))}
          </select>
          <select
            aria-label="Compliance profile"
            className="studio-select"
            value={profile}
            onChange={(e) => setProfile(e.target.value as ComplianceProfile)}
          >
            <option value="bsi-tr-03183-2-v2.1">BSI TR-03183-2 v2.1.0</option>
            <option value="eu-cra">EU CRA Annex I / VII</option>
            <option value="ntia-min">NTIA Minimum Elements</option>
          </select>
        </div>
      </div>

      {workerError && <div className="error-banner">{workerError}</div>}

      {/* KPI Strip */}
      {report && (
        <div className="kpi-strip">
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

      {/* Main Focused Workbench Card */}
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
                  Download SARIF 2.1.0
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    downloadText(JSON.stringify(report, null, 2), 'annexseal-validation-report.json')
                  }
                >
                  Download JSON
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
                        <td style={{ color: 'var(--text-secondary)', fontSize: 12 }}>{f.specRef}</td>
                        <td>
                          <div>{f.message}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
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

        {/* TAB 2: AUTO-HEAL */}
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
                    if (!onRequirePro('Download Healed BSI v2.1.0 SBOM')) return;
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
                    <div className="table-wrap" style={{ maxHeight: 400, overflowY: 'auto' }}>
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
                              <td><code>{a.ruleId}</code></td>
                              <td><code>{a.componentRef ?? 'Document'}</code></td>
                              <td>
                                {a.action}{' '}
                                <span style={{ color: 'var(--emerald-soft)', fontFamily: 'var(--mono)', fontSize: 11 }}>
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

        {/* TAB 3: VEX TRIAGE */}
        {activeTab === 'vex' && report && (
          <div>
            <div className="toolbar">
              <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                Air-gapped vulnerability index (<code>{BUILTIN_KEV_FEED_VERSION}</code>) matched{' '}
                <strong>{report.kevMatches.length}</strong> CVE(s). Set VEX status below to clear
                non-reachable vulnerabilities from your CRA gate.
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => void handleExportVex('openvex')}
                >
                  Export OpenVEX v0.2.0 {!isPro && '(Pro)'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleExportVex('csaf')}
                >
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
                          <td><code>{m.componentName}@{m.componentVersion}</code></td>
                          <td><strong>{m.entry.cvss}</strong></td>
                          <td>
                            <select
                              className="studio-select"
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
                                className="studio-select"
                                value={current.justification ?? 'vulnerable_code_not_in_execute_path'}
                                onChange={(e) => {
                                  const just = e.target.value as VexJustification;
                                  setVexMap((prev) => ({
                                    ...prev,
                                    [key]: { ...prev[key]!, justification: just },
                                  }));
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
                              <span style={{ color: 'var(--text-dim)', fontSize: 12 }}>—</span>
                            )}
                          </td>
                          <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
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

        {/* TAB 4: ANNEX VII SEAL & VERIFIER */}
        {activeTab === 'pack' && (
          <div className="two-col">
            <div>
              <h3 style={{ margin: '0 0 12px', fontSize: 16 }}>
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
              <div className="field" style={{ marginBottom: 14 }}>
                <label>Intended Purpose (Annex VII §1)</label>
                <input value={intendedPurpose} onChange={(e) => setIntendedPurpose(e.target.value)} />
              </div>

              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 16 }}>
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
                <div className="card" style={{ background: '#060b16' }}>
                  <div style={{ fontSize: 13, marginBottom: 8 }}>
                    <strong>{packResult.fileName}</strong> • {packResult.files.length} files sealed •
                    Retain until <code>{packResult.retentionUntilIso}</code>
                  </div>
                  <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--text-secondary)', marginBottom: 8 }}>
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

            <div className="card" style={{ background: '#060b16' }}>
              <h3 style={{ margin: '0 0 8px', fontSize: 15 }}>
                Offline Bundle Tamper Verifier <span className="free-tag">Free</span>
              </h3>
              <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 0 }}>
                Auditors &amp; Market Surveillance Authorities can drop any AnnexSeal{' '}
                <code>.zip</code> archive here to cryptographically verify its Ed25519{' '}
                <code>MANIFEST.sig</code> and every file&apos;s SHA-256 hash offline.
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
                padding: '11px 14px',
                borderRadius: 9,
                background: 'rgba(56, 189, 248, 0.09)',
                border: '1px solid rgba(56, 189, 248, 0.28)',
                fontSize: 13,
                marginBottom: 16,
              }}
            >
              <strong>Live Sep 11, 2026 Reality:</strong> ENISA SRP (
              <code>{ENISA_SRP_PORTAL_URL}</code>) supports{' '}
              <strong>manual EU Login web forms only (no submission API)</strong>. Generate a
              copy-ready dossier below pre-filled from active unmitigated SBOM CVEs.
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

            <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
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
                      if (!onRequirePro('ENISA SRP Markdown Dossier Export')) return;
                      downloadText(
                        enisaDossier.markdown,
                        `enisa-srp-${enisaDossier.stage}.md`,
                        'text/markdown',
                      );
                    }}
                  >
                    Download Markdown {!isPro && '(Pro)'}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      if (!onRequirePro('ENISA SRP JSON Export')) return;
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
                  <div
                    key={sec.sectionNumber}
                    className="card"
                    style={{ marginBottom: 12, background: '#060b16' }}
                  >
                    <h4 style={{ margin: '0 0 10px', fontSize: 14, color: 'var(--accent)' }}>
                      Section {sec.sectionNumber}: {sec.sectionTitle}
                    </h4>
                    <div className="table-wrap">
                      <table>
                        <tbody>
                          {sec.fields.map((f) => (
                            <tr key={f.fieldCode}>
                              <td style={{ width: 90 }}><code>{f.fieldCode}</code></td>
                              <td style={{ width: 240 }}>
                                <strong>{f.label}</strong>
                                <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{f.portalHint}</div>
                              </td>
                              <td style={{ fontFamily: 'var(--mono)', fontSize: 12, whiteSpace: 'pre-wrap' }}>
                                {f.value}
                              </td>
                              <td style={{ width: 88 }}>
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
    </main>
  );
}
