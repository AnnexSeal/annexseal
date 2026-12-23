import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BUILTIN_KEV_FEED_VERSION,
  CISA_KEV_CATALOG_VERSION,
  CISA_KEV_TOTAL_COUNT,
  CRA_PRODUCT_CATEGORIES,
  ENISA_SRP_PORTAL_URL,
  analyzeLicensePolicy,
  classifyCraProduct,
  type AnnexViiMetadata,
  type BundleVerificationResult,
  type CanonicalSbom,
  type ComplianceProfile,
  type EnisaSrpDossier,
  type EnisaSrpStage,
  type HealResult,
  type LicensePayload,
  type LicensePolicyReport,
  type SbomDiffResult,
  type SbomMergeResult,
  type ValidationReport,
  type VexJustification,
  type VexStatementInput,
  type VexStatus,
} from '@annexseal/core';
import { DIFF_DEMO_CANDIDATE_JSON, SAMPLE_PRESETS } from '../data/sample-sboms.js';
import {
  buildAuditCertificateSummary,
  renderAuditCertificateHtml,
  sha256HexString,
  truncateJsonPreview,
  type AuditCertificateSummary,
} from '../utils/auditCertificate.js';
import type { WorkerRequest, WorkerResponse } from '../worker/sbom.worker.js';
import { IconArrowRight, IconCheck, IconCopy, IconCross, IconKey, IconUpload } from './Icons.js';

export type WorkbenchTab =
  | 'inspect'
  | 'heal'
  | 'vex'
  | 'pack'
  | 'enisa'
  | 'diff'
  | 'governance';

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
  licensePayload?: LicensePayload;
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
  licensePayload,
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

  // Local Binary Artifact SHA-512 Hasher state
  const [artifactHashes, setArtifactHashes] = useState<Record<string, string>>({});

  // Tab 6: Release Diff & Multi-SBOM Merger state
  const [diffSubTab, setDiffSubTab] = useState<'diff' | 'merge'>('diff');
  const [diffAfterText, setDiffAfterText] = useState<string>(DIFF_DEMO_CANDIDATE_JSON);
  const [diffAfterName, setDiffAfterName] = useState<string>('edge-gateway-v2.4.2-candidate.json');
  const [diffResult, setDiffResult] = useState<SbomDiffResult | null>(null);
  const [mergeInputs, setMergeInputs] = useState<Array<{ name: string; content: string }>>([
    { name: 'edge-gateway-cdx-1.4.json', content: SAMPLE_PRESETS[0]!.sbomJson },
    { name: 'plc-controller-spdx-2.3.json', content: SAMPLE_PRESETS[1]!.sbomJson },
  ]);
  const [mergeProductName, setMergeProductName] = useState('unified-edge-suite');
  const [mergeProductVersion, setMergeProductVersion] = useState('3.0.0');
  const [mergeTargetFormat, setMergeTargetFormat] = useState<'cyclonedx-1.6' | 'spdx-3.0.1'>(
    'cyclonedx-1.6',
  );
  const [mergeResult, setMergeResult] = useState<SbomMergeResult | null>(null);

  // Tab 7: Copyleft License Gate & EU CRA Annex III/IV Classifier state
  const [blockStrongCopyleft, setBlockStrongCopyleft] = useState(true);
  const [blockWeakCopyleft, setBlockWeakCopyleft] = useState(false);
  const [blockSourceAvailable, setBlockSourceAvailable] = useState(true);
  const [blockUnknownLic, setBlockUnknownLic] = useState(false);
  const [licenseReport, setLicenseReport] = useState<LicensePolicyReport | null>(null);
  const [selectedCraCategoryId, setSelectedCraCategoryId] = useState<string>(
    CRA_PRODUCT_CATEGORIES[5]!.id,
  );
  const [craAppliedNotice, setCraAppliedNotice] = useState<string | null>(null);
  const [certPreview, setCertPreview] = useState<AuditCertificateSummary | null>(null);

  const handleOpenAuditCertificate = async () => {
    if (!analysis) return;
    const sbomSha256 = await sha256HexString(sbomText);
    const computedLicenseReport =
      licenseReport ??
      analyzeLicensePolicy(analysis.sbom, {
        blockStrongCopyleft,
        blockWeakCopyleft,
        blockSourceAvailable,
        blockUnknown: blockUnknownLic,
      });
    const summary = buildAuditCertificateSummary({
      sbom: analysis.sbom,
      report: analysis.report,
      healResult,
      licenseReport: computedLicenseReport,
      profile,
      supplierName,
      sbomFilename,
      sbomSha256,
      triagedKevCount: vexStatements.filter((v) => v.status === 'not_affected' || v.status === 'fixed')
        .length,
    });
    setCertPreview(summary);
  };

  const handleDownloadAuditCertificate = (summary: AuditCertificateSummary) => {
    if (!isPro) {
      setCertPreview(null);
      onRequirePro('Executive Audit Readiness Certificate (HTML/PDF)');
      return;
    }
    const html = renderAuditCertificateHtml(summary, {
      watermarked: false,
      licensedOrg: licensePayload?.org ?? supplierName,
    });
    const safeSlug = summary.productName.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
    downloadText(html, `annexseal-audit-certificate-${safeSlug}.html`, 'text/html');
  };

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
      } else if (payload.type === 'hash-artifacts') {
        for (const f of payload.files) transfer.push(f.bytes);
      }
      workerRef.current.postMessage({ ...payload, id }, transfer);
    });
  };

  const vexStatements = useMemo(() => Object.values(vexMap), [vexMap]);
  const craClassification = useMemo(
    () => classifyCraProduct(selectedCraCategoryId),
    [selectedCraCategoryId],
  );

  // Auto-run Release Diff when viewing Tab 6 Diff sub-tab
  useEffect(() => {
    if (activeTab !== 'diff' || diffSubTab !== 'diff') return;
    let cancelled = false;
    callWorker<SbomDiffResult>({
      type: 'diff',
      beforeText: sbomText,
      afterText: diffAfterText,
      beforeLabel: sbomFilename,
      afterLabel: diffAfterName,
    })
      .then((res) => {
        if (!cancelled) setDiffResult(res);
      })
      .catch((err: Error) => {
        if (!cancelled) setWorkerError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, diffSubTab, sbomText, sbomFilename, diffAfterText, diffAfterName]);

  // Auto-run Copyleft License Policy Gate when viewing Tab 7
  useEffect(() => {
    if (activeTab !== 'governance') return;
    let cancelled = false;
    callWorker<LicensePolicyReport>({
      type: 'license-policy',
      sbomText,
      options: {
        blockStrongCopyleft,
        blockWeakCopyleft,
        blockSourceAvailable,
        blockUnknown: blockUnknownLic,
      },
    })
      .then((res) => {
        if (!cancelled) setLicenseReport(res);
      })
      .catch((err: Error) => {
        if (!cancelled) setWorkerError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [
    activeTab,
    sbomText,
    blockStrongCopyleft,
    blockWeakCopyleft,
    blockSourceAvailable,
    blockUnknownLic,
  ]);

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

  const handleHashBinaryArtifacts = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setBusy(true);
    setWorkerError(null);
    try {
      const files: Array<{ name: string; bytes: ArrayBuffer }> = [];
      for (const f of Array.from(fileList)) {
        files.push({ name: f.name, bytes: await f.arrayBuffer() });
      }
      const res = await callWorker<{ hashes: Record<string, string> }>({
        type: 'hash-artifacts',
        files,
      });
      setArtifactHashes((prev) => ({ ...prev, ...res.hashes }));
    } catch (err) {
      setWorkerError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLoadMergeFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const loaded: Array<{ name: string; content: string }> = [];
    for (const f of Array.from(fileList)) {
      loaded.push({ name: f.name, content: await f.text() });
    }
    setMergeInputs(loaded);
    setMergeResult(null);
  };

  const handleRunMerge = async () => {
    if (mergeInputs.length < 2) {
      setWorkerError('Select at least 2 SBOM files to merge.');
      return;
    }
    setBusy(true);
    setWorkerError(null);
    try {
      const res = await callWorker<SbomMergeResult>({
        type: 'merge',
        sbomTexts: mergeInputs.map((m) => m.content),
        options: {
          productName: mergeProductName,
          productVersion: mergeProductVersion,
          supplierName,
          supplierEmail,
          supplierUrl,
          targetFormat: mergeTargetFormat,
        },
      });
      setMergeResult(res);
    } catch (err) {
      setWorkerError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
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
          artifactHashes: Object.keys(artifactHashes).length > 0 ? artifactHashes : undefined,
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
          artifactHashes: Object.keys(artifactHashes).length > 0 ? artifactHashes : undefined,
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
          ...(licensePayload
            ? {
                licensedTo: {
                  ...(licensePayload.org ? { org: licensePayload.org } : {}),
                  email: licensePayload.sub,
                  tier: licensePayload.tier,
                  ...(licensePayload.orderId ? { orderId: licensePayload.orderId } : {}),
                },
              }
            : {}),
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
            <span className="file-chip-tag">SBOM</span> {sbomFilename}
          </span>
          {lockfileName ? (
            <span className="file-chip">
              <span className="file-chip-tag ok">LOCK</span> {lockfileName}
              <button
                type="button"
                aria-label="Clear lockfile"
                className="file-chip-clear"
                onClick={() => {
                  setLockfileText('');
                  setLockfileName('');
                }}
              >
                ×
              </button>
            </span>
          ) : (
            <span style={{ fontSize: 12, color: 'var(--text-dim)' }}>
              Drag &amp; drop SBOM JSON/XML/.spdx anywhere on this bar
            </span>
          )}
          {Object.keys(artifactHashes).length > 0 && (
            <span className="file-chip">
              <span className="file-chip-tag warn">SHA-512</span>{' '}
              {Object.keys(artifactHashes).length} binary(s)
              <button
                type="button"
                aria-label="Clear hashed binary artifacts"
                className="file-chip-clear"
                onClick={() => setArtifactHashes({})}
              >
                ×
              </button>
            </span>
          )}
        </div>

        <div className="studio-controls">
          <label className="btn btn-sm btn-primary" title="Upload CycloneDX JSON/XML or SPDX JSON/Tag-Value (.spdx)">
            <IconUpload size={13} />
            Upload SBOM
            <input
              type="file"
              accept=".json,.jsonld,.cdx,.spdx,.xml"
              style={{ display: 'none' }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleLoadFile(f, 'sbom');
              }}
            />
          </label>
          <label className="btn btn-sm" title="11 ecosystems: npm, pnpm, yarn, Cargo, Go, pip, Poetry, uv, Maven, Composer, Ruby, .NET">
            + Lockfile
            <input
              type="file"
              accept=".json,.lock,.sum,.txt,.xml,.yaml,.yml"
              style={{ display: 'none' }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleLoadFile(f, 'lockfile');
              }}
            />
          </label>
          <label className="btn btn-sm" title="Compute real browser-local SHA-512 digests on firmware .bin/.elf/.jar/.tgz/.whl files (0 bytes uploaded)">
            + Binaries (SHA-512)
            <input
              type="file"
              multiple
              style={{ display: 'none' }}
              onChange={(e) => void handleHashBinaryArtifacts(e.target.files)}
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
            <option value="us-fda-510k">US FDA 510(k) MedTech</option>
            <option value="cisa-2025-min">CISA 2025 SBOM Min</option>
            <option value="ntia-min">NTIA Minimum Elements</option>
          </select>
        </div>
      </div>

      {workerError && <div className="error-banner">{workerError}</div>}

      {/* Unified Architectural Telemetry Strip */}
      {report && (
        <div className="kpi-strip">
          <div className="kpi">
            <div className="kpi-label">
              {profile === 'us-fda-510k'
                ? 'FDA 510(k) Score'
                : profile === 'cisa-2025-min'
                  ? 'CISA 2025 Score'
                  : profile === 'eu-cra'
                    ? 'EU CRA Score'
                    : profile === 'ntia-min'
                      ? 'NTIA Score'
                      : 'BSI v2.1.0 Score'}
            </div>
            <div
              className={`kpi-val ${
                report.score >= 90 ? 'good' : report.score >= 60 ? 'warn' : 'bad'
              }`}
            >
              {report.score} / 100
            </div>
            <div className="kpi-meter">
              <div
                className="kpi-meter-fill"
                style={{
                  width: `${Math.max(4, report.score)}%`,
                  background:
                    report.score >= 90
                      ? 'var(--ok)'
                      : report.score >= 60
                        ? 'var(--warn)'
                        : 'var(--danger)',
                }}
              />
            </div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Detected Schema</div>
            <div className="kpi-val schema">{report.sourceFormat}</div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Errors / Warnings</div>
            <div className={`kpi-val ${report.summary.errors === 0 ? 'good' : 'bad'}`}>
              {report.summary.errors} / {report.summary.warnings}
            </div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Auto-Fixable</div>
            <div className="kpi-val seal">{report.summary.autoFixableCount}</div>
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
            1. Inspector <span className="stamp stamp-free">Free</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'heal' ? 'active' : ''}`}
            onClick={() => setActiveTab('heal')}
          >
            2. Auto-Heal <span className="stamp stamp-pro">Pro</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'vex' ? 'active' : ''}`}
            onClick={() => setActiveTab('vex')}
          >
            3. KEV &amp; VEX <span className="stamp stamp-pro">Pro</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'pack' ? 'active' : ''}`}
            onClick={() => setActiveTab('pack')}
          >
            4. Annex VII <span className="stamp stamp-pro">Pro</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'enisa' ? 'active' : ''}`}
            onClick={() => setActiveTab('enisa')}
          >
            5. ENISA SRP <span className="stamp stamp-pro">Pro</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'diff' ? 'active' : ''}`}
            onClick={() => setActiveTab('diff')}
          >
            6. Diff &amp; Merge <span className="stamp stamp-new">New</span>
          </button>
          <button
            type="button"
            className={`tab ${activeTab === 'governance' ? 'active' : ''}`}
            onClick={() => setActiveTab('governance')}
          >
            7. Licenses &amp; CRA <span className="stamp stamp-new">New</span>
          </button>
        </div>

        {/* TAB 1: INSPECT */}
        {activeTab === 'inspect' && report && (
          <div>
            <div className="toolbar">
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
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
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleOpenAuditCertificate()}
                >
                  Audit Certificate (PDF) {!isPro && '(Preview)'}
                </button>
                {report.summary.autoFixableCount > 0 && (
                  <button
                    type="button"
                    className="btn btn-sm btn-seal"
                    onClick={() => {
                      setActiveTab('heal');
                      void handleRunAutoHeal();
                    }}
                  >
                    Auto-Heal {report.summary.autoFixableCount} Finding(s)
                    <IconArrowRight size={13} />
                  </button>
                )}
              </div>
            </div>

            {!isPro && report.summary.autoFixableCount > 0 && report.score < 100 && (
              <div className="bridge-banner">
                <div>
                  <strong>
                    {report.summary.autoFixableCount} of {report.findings.length} compliance findings
                    are deterministically auto-fixable locally
                  </strong>
                  <div className="bridge-sub">
                    Preview your exact SBOM score uplift (up to 100/100 with CycloneDX 1.6 / SPDX
                    3.0.1 + real SHA-512 digests) — 0 bytes leave your browser.
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-seal"
                  onClick={() => {
                    setActiveTab('heal');
                    void handleRunAutoHeal();
                  }}
                >
                  Preview Auto-Heal Uplift
                  <IconArrowRight size={13} />
                </button>
              </div>
            )}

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
                      <td colSpan={6} style={{ color: 'var(--ok)', fontWeight: 700 }}>
                        Zero findings in this filter. Document complies with BSI TR-03183-2 v2.1.0.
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
                            <span className="stamp stamp-free">Auto</span>
                          ) : (
                            <span className="stamp stamp-pro">Manual</span>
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
                <label
                  style={{
                    display: 'flex',
                    gap: 8,
                    alignItems: 'center',
                    cursor: 'pointer',
                    textTransform: 'none',
                    fontFamily: 'var(--sans)',
                    fontSize: 13,
                    marginBottom: 8,
                  }}
                >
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

            <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleRunAutoHeal()}
                disabled={busy}
              >
                {busy ? 'Healing...' : 'Run Deterministic Auto-Heal (Live Preview)'}
              </button>
              <label className="btn">
                Drop Local Binaries for Real SHA-512
                <input
                  type="file"
                  multiple
                  style={{ display: 'none' }}
                  onChange={(e) => void handleHashBinaryArtifacts(e.target.files)}
                />
              </label>
              {healResult && (
                <button
                  type="button"
                  className="btn btn-seal"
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

            {Object.keys(artifactHashes).length > 0 && (
              <div className="sub-panel" style={{ marginBottom: 16 }}>
                <div className="toolbar" style={{ marginBottom: 8 }}>
                  <strong style={{ fontSize: 13, color: 'var(--ok-ink)' }}>
                    Browser-Local SHA-512 Artifact Digests Ready ({Object.keys(artifactHashes).length} file(s), 0 bytes uploaded)
                  </strong>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={() => setArtifactHashes({})}>
                    Clear Binaries
                  </button>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Filename</th>
                        <th>Real SHA-512 Hex (BSI §5.3.2)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(artifactHashes).map(([fname, hex]) => (
                        <tr key={fname}>
                          <td><code>{fname}</code></td>
                          <td style={{ fontFamily: 'var(--mono)', fontSize: 11, wordBreak: 'break-all', color: 'var(--text-secondary)' }}>
                            {hex}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {healResult && (
              <div>
                <div className="uplift-banner">
                  <div>
                    <strong>
                      Score Uplift: {healResult.beforeReport.score}/100 →{' '}
                      {healResult.afterReport.score}/100 (+
                      {healResult.afterReport.score - healResult.beforeReport.score} pts)
                    </strong>
                    <div className="uplift-sub">
                      Errors reduced {healResult.beforeReport.summary.errors} →{' '}
                      {healResult.afterReport.summary.errors} · {healResult.actions.length}{' '}
                      deterministic patches applied · {healResult.lockfileMatchedCount} lockfile
                      matches enriched
                    </div>
                  </div>
                  <span className="stamp stamp-free">0 Bytes Uploaded</span>
                </div>

                <div className="two-col">
                  <div>
                    <h3 className="section-heading" style={{ fontSize: 14 }}>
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
                                <span style={{ color: 'var(--ok-ink)', fontFamily: 'var(--mono)', fontSize: 11 }}>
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
                    <h3 className="section-heading" style={{ fontSize: 14 }}>
                      Output Preview ({healResult.targetFormat}){' '}
                      {!isPro && <span className="stamp stamp-pro">Preview</span>}
                    </h3>
                    {isPro ? (
                      <div className="code-box">{healResult.healedJson.slice(0, 6000)}</div>
                    ) : (() => {
                      const trunc = truncateJsonPreview(healResult.healedJson, 18);
                      return (
                        <div className="locked-code-wrap">
                          <div className="code-box locked-code-preview">{trunc.preview}</div>
                          <div className="locked-code-overlay">
                            <div className="locked-code-badge">
                              <IconKey size={13} />
                              +{trunc.hiddenLines.toLocaleString()} more lines (
                              {(trunc.hiddenBytes / 1024).toFixed(1)} KB) healed locally
                            </div>
                            <div className="locked-code-sub">
                              All {healResult.actions.length} patches &amp; SHA-512 hashes verified
                              in your browser. Unlock Pro to export full{' '}
                              <code>{healResult.targetFormat}</code> &amp; CLI automation.
                            </div>
                            <button
                              type="button"
                              className="btn btn-sm btn-seal"
                              onClick={() => onRequirePro('Download Healed BSI v2.1.0 SBOM')}
                            >
                              Unlock Full Export ($49/mo or $399/yr)
                              <IconArrowRight size={13} />
                            </button>
                          </div>
                        </div>
                      );
                    })()}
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
                Full offline CISA KEV catalog (<strong>{CISA_KEV_TOTAL_COUNT.toLocaleString()}</strong>{' '}
                CVEs, <code>v{CISA_KEV_CATALOG_VERSION}</code>) + curated exact-semver index (
                <code>{BUILTIN_KEV_FEED_VERSION}</code>) matched{' '}
                <strong>{report.kevMatches.length}</strong> CVE(s). Set VEX status below to clear
                non-reachable vulnerabilities.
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
                      <td colSpan={6} style={{ color: 'var(--ok)', fontWeight: 700 }}>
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
                            {m.matchConfidence === 'cisa-catalog-product' ? (
                              <span className="sev info" title="Matched by product name against full CISA KEV catalog; verify shipped version">
                                KEV Advisory
                              </span>
                            ) : (
                              m.entry.cisaKev && <span className="sev error">CISA KEV</span>
                            )}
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
              <h3 className="section-heading" style={{ fontSize: 16, marginBottom: 14 }}>
                Seal Ed25519 10-Year CRA Annex VII Bundle
              </h3>
              <div className="form-grid-2">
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
              <div className="field" style={{ marginBottom: 16 }}>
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
                  className="btn btn-seal"
                  onClick={() => void handlePackAnnexVii(true)}
                  disabled={busy}
                >
                  Seal &amp; Download 10-Yr Annex VII ZIP {!isPro && '(Pro)'}
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => void handleOpenAuditCertificate()}
                >
                  Audit Certificate (PDF) {!isPro && '(Preview)'}
                </button>
              </div>

              {packResult && (
                <div className="sub-panel">
                  <div style={{ fontSize: 13, marginBottom: 8, color: 'var(--ink)' }}>
                    <strong>{packResult.fileName}</strong> · {packResult.files.length} files sealed ·
                    Retain until <code>{packResult.retentionUntilIso}</code>
                  </div>
                  <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--text-secondary)', marginBottom: 8 }}>
                    Ed25519 Public Key: {packResult.publicKeyHex}
                    <br />
                    MANIFEST.sig: {packResult.signatureHex.slice(0, 48)}...
                  </div>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, fontFamily: 'var(--mono)', color: 'var(--text)' }}>
                    {packResult.files.map((f) => (
                      <li key={f.path}>
                        {f.path} ({f.sizeBytes.toLocaleString()} B) — sha256:{f.sha256.slice(0, 12)}...
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <div className="sub-panel">
              <h3 className="section-heading">
                Offline Bundle Tamper Verifier <span className="stamp stamp-free">Free</span>
              </h3>
              <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 14 }}>
                Auditors &amp; Market Surveillance Authorities can drop any AnnexSeal{' '}
                <code>.zip</code> archive here to cryptographically verify its Ed25519{' '}
                <code>MANIFEST.sig</code> and every file&apos;s SHA-256 hash offline.
              </p>
              <label className="btn btn-primary btn-sm">
                <IconUpload size={13} />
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
                  className={`status-card ${verifyResult.valid ? 'ok' : 'bad'}`}
                  style={{ marginTop: 14, marginBottom: 0 }}
                >
                  <strong style={{ color: verifyResult.valid ? 'var(--ok-ink)' : 'var(--danger-ink)' }}>
                    {verifyResult.valid
                      ? 'CRYPTOGRAPHIC SEAL VALID — ZERO TAMPERING DETECTED'
                      : 'VERIFICATION FAILED — TAMPERED OR INVALID ARCHIVE'}
                  </strong>
                  <div style={{ marginTop: 6, fontFamily: 'var(--mono)', fontSize: 11.5 }}>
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
            <div className="notice-banner">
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
                    className="btn btn-seal"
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
                {enisaDossier.sections.map((sec) => {
                  const lockedSection = !isPro && sec.sectionNumber > 1;
                  return (
                    <div key={sec.sectionNumber} className="sub-panel" style={{ marginBottom: 12 }}>
                      <div className="toolbar" style={{ marginBottom: 10 }}>
                        <h4 style={{ margin: 0, fontSize: 13.5, fontFamily: 'var(--mono)', color: 'var(--seal)' }}>
                          SECTION {sec.sectionNumber}: {sec.sectionTitle}
                        </h4>
                        {lockedSection && <span className="stamp stamp-pro">Pro Dossier Section</span>}
                      </div>
                      {lockedSection ? (
                        <div className="enisa-locked-row">
                          <div className="enisa-locked-meta">
                            <strong>{sec.fields.length} pre-filled ENISA SRP portal fields ready</strong>{' '}
                            ({sec.fields.map((f) => f.fieldCode).join(', ')}) — mapped directly from
                            your SBOM &amp; CVE inputs.
                          </div>
                          <button
                            type="button"
                            className="btn btn-sm btn-seal"
                            onClick={() => onRequirePro('Full ENISA SRP 24h/72h/14d Portal Dossier')}
                          >
                            Unlock Section {sec.sectionNumber} (Pro)
                            <IconArrowRight size={13} />
                          </button>
                        </div>
                      ) : (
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
                                  <td style={{ width: 108 }}>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={() => {
                                        if (!onRequirePro('Copy-Ready ENISA SRP Portal Fields')) return;
                                        void navigator.clipboard?.writeText(f.value);
                                        setCopiedCode(f.fieldCode);
                                        setTimeout(() => setCopiedCode(null), 1500);
                                      }}
                                    >
                                      {copiedCode === f.fieldCode ? <IconCheck size={12} /> : <IconCopy size={12} />}
                                      {copiedCode === f.fieldCode ? 'Copied' : isPro ? 'Copy' : 'Copy (Pro)'}
                                    </button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 6: RELEASE DIFF & MULTI-SBOM MERGER */}
        {activeTab === 'diff' && (
          <div>
            <div className="toolbar">
              <div className="seg-group">
                <button
                  type="button"
                  className={`seg-btn ${diffSubTab === 'diff' ? 'active' : ''}`}
                  onClick={() => setDiffSubTab('diff')}
                >
                  Release Diff &amp; Drift <span className="stamp stamp-free">Free</span>
                </button>
                <button
                  type="button"
                  className={`seg-btn ${diffSubTab === 'merge' ? 'active' : ''}`}
                  onClick={() => setDiffSubTab('merge')}
                >
                  Multi-SBOM Merger <span className="stamp stamp-pro">Pro</span>
                </button>
              </div>

              {diffSubTab === 'diff' && (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <label className="btn btn-sm btn-primary">
                    <IconUpload size={13} />
                    Upload Candidate SBOM (v2)
                    <input
                      type="file"
                      accept=".json,.jsonld,.cdx,.spdx,.xml"
                      style={{ display: 'none' }}
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (!f) return;
                        void f.text().then((txt) => {
                          setDiffAfterText(txt);
                          setDiffAfterName(f.name);
                        });
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const prevText = sbomText;
                      const prevName = sbomFilename;
                      setSbomText(diffAfterText);
                      setSbomFilename(diffAfterName);
                      setDiffAfterText(prevText);
                      setDiffAfterName(prevName);
                    }}
                  >
                    Swap v1 ↔ v2
                  </button>
                  {diffResult && (
                    <button
                      type="button"
                      className="btn btn-sm btn-seal"
                      onClick={() =>
                        downloadText(diffResult.markdown, 'annexseal-release-diff.md', 'text/markdown')
                      }
                    >
                      Download Markdown Diff
                    </button>
                  )}
                </div>
              )}
            </div>

            {diffSubTab === 'diff' && diffResult && (
              <div>
                <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginBottom: 12 }}>
                  Comparing Baseline <code>{diffResult.beforeLabel}</code> → Candidate{' '}
                  <code>{diffResult.afterLabel}</code> (100% offline in Web Worker)
                </div>

                <div className="kpi-strip">
                  <div className="kpi">
                    <div className="kpi-label">BSI Score Delta</div>
                    <div className={`kpi-val ${diffResult.scoreDelta >= 0 ? 'good' : 'bad'}`}>
                      {diffResult.scoreDelta >= 0 ? '+' : ''}
                      {diffResult.scoreDelta} pts
                    </div>
                  </div>
                  <div className="kpi">
                    <div className="kpi-label">Added / Removed</div>
                    <div className="kpi-val seal">
                      +{diffResult.added.length} / -{diffResult.removed.length}
                    </div>
                  </div>
                  <div className="kpi">
                    <div className="kpi-label">Version Changes</div>
                    <div className="kpi-val">{diffResult.versionChanges.length}</div>
                  </div>
                  <div className="kpi">
                    <div className="kpi-label">Copyleft Escalations</div>
                    <div className={`kpi-val ${diffResult.copyleftEscalations.length === 0 ? 'good' : 'bad'}`}>
                      {diffResult.copyleftEscalations.length}
                    </div>
                  </div>
                  <div className="kpi">
                    <div className="kpi-label">New / Resolved KEVs</div>
                    <div className={`kpi-val ${diffResult.newKevs.length === 0 ? 'good' : 'bad'}`}>
                      +{diffResult.newKevs.length} / -{diffResult.resolvedKevs.length}
                    </div>
                  </div>
                </div>

                {diffResult.copyleftEscalations.length > 0 && (
                  <div className="error-banner">
                    <strong>Copyleft License Escalation Detected:</strong>{' '}
                    {diffResult.copyleftEscalations
                      .map(
                        (e) =>
                          `${e.name} (${e.beforeLicenses.join(', ')} → ${e.afterLicenses.join(', ')})`,
                      )
                      .join(' · ')}
                  </div>
                )}

                <div className="two-col">
                  <div>
                    <h3 className="section-heading" style={{ fontSize: 14 }}>
                      Component &amp; Vulnerability Changes
                    </h3>
                    <div className="table-wrap" style={{ maxHeight: 380, overflowY: 'auto' }}>
                      <table>
                        <thead>
                          <tr>
                            <th>Change</th>
                            <th>Component</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {diffResult.copyleftEscalations.map((c) => (
                            <tr key={`lic-${c.key}`}>
                              <td><span className="sev error">COPYLEFT</span></td>
                              <td><code>{c.name}</code></td>
                              <td>
                                <code>{c.beforeLicenses.join(', ')}</code> →{' '}
                                <strong style={{ color: 'var(--danger)' }}>
                                  {c.afterLicenses.join(', ')} ({c.afterRisk})
                                </strong>
                              </td>
                            </tr>
                          ))}
                          {diffResult.newKevs.map((k) => (
                            <tr key={`nkev-${k.entry.cveId}-${k.componentRef}`}>
                              <td><span className="sev error">NEW KEV</span></td>
                              <td><code>{k.componentName}@{k.componentVersion}</code></td>
                              <td><code>{k.entry.cveId}</code> (CVSS {k.entry.cvss})</td>
                            </tr>
                          ))}
                          {diffResult.resolvedKevs.map((k) => (
                            <tr key={`rkev-${k.entry.cveId}-${k.componentRef}`}>
                              <td><span className="stamp stamp-free">RESOLVED</span></td>
                              <td><code>{k.componentName}@{k.componentVersion}</code></td>
                              <td>Fixed <code>{k.entry.cveId}</code></td>
                            </tr>
                          ))}
                          {diffResult.versionChanges.map((v) => (
                            <tr key={`ver-${v.key}`}>
                              <td>
                                <span className={`sev ${v.direction === 'downgraded' ? 'warning' : 'info'}`}>
                                  {v.direction}
                                </span>
                              </td>
                              <td><code>{v.name}</code></td>
                              <td>
                                <code>{v.beforeVersion}</code> → <code>{v.afterVersion}</code>
                              </td>
                            </tr>
                          ))}
                          {diffResult.added.map((a) => (
                            <tr key={`add-${a.bomRef}`}>
                              <td><span className="stamp stamp-free">ADDED</span></td>
                              <td><code>{a.name}@{a.version}</code></td>
                              <td>{a.licenses.join(', ') || 'NOASSERTION'}</td>
                            </tr>
                          ))}
                          {diffResult.removed.map((r) => (
                            <tr key={`rem-${r.bomRef}`}>
                              <td><span className="sev warning">REMOVED</span></td>
                              <td><code>{r.name}@{r.version}</code></td>
                              <td>{r.licenses.join(', ') || 'NOASSERTION'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <div>
                    <h3 className="section-heading" style={{ fontSize: 14 }}>
                      PR / Release Changelog Markdown
                    </h3>
                    <div className="code-box">{diffResult.markdown}</div>
                  </div>
                </div>
              </div>
            )}

            {diffSubTab === 'merge' && (
              <div>
                <div className="form-grid">
                  <div className="field">
                    <label>Unified Product Name</label>
                    <input
                      value={mergeProductName}
                      onChange={(e) => setMergeProductName(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Unified Release Version</label>
                    <input
                      value={mergeProductVersion}
                      onChange={(e) => setMergeProductVersion(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Merged Output Format</label>
                    <select
                      value={mergeTargetFormat}
                      onChange={(e) =>
                        setMergeTargetFormat(e.target.value as 'cyclonedx-1.6' | 'spdx-3.0.1')
                      }
                    >
                      <option value="cyclonedx-1.6">CycloneDX 1.6 JSON</option>
                      <option value="spdx-3.0.1">SPDX 3.0.1 JSON-LD</option>
                    </select>
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 14, alignItems: 'center' }}>
                  <label className="btn">
                    <IconUpload size={13} />
                    Select 2+ SBOM Files (JSON / XML / .spdx)
                    <input
                      type="file"
                      multiple
                      accept=".json,.jsonld,.cdx,.spdx,.xml"
                      style={{ display: 'none' }}
                      onChange={(e) => void handleLoadMergeFiles(e.target.files)}
                    />
                  </label>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handleRunMerge()}
                    disabled={busy}
                  >
                    {busy ? 'Merging...' : `Merge ${mergeInputs.length} SBOMs (Live Preview)`}
                  </button>
                  {mergeResult && (
                    <>
                      <button
                        type="button"
                        className="btn btn-seal"
                        onClick={() => {
                          if (!onRequirePro('Download Merged Commercial Product SBOM')) return;
                          downloadText(
                            mergeResult.mergedJson,
                            mergeResult.targetFormat === 'cyclonedx-1.6'
                              ? `${mergeProductName}-${mergeProductVersion}-merged.cdx.json`
                              : `${mergeProductName}-${mergeProductVersion}-merged.spdx.jsonld`,
                          );
                        }}
                      >
                        Download Merged SBOM {!isPro && '(Pro)'}
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          if (!onRequirePro('Load Merged SBOM Into Auto-Healer')) return;
                          setSbomText(mergeResult.mergedJson);
                          setSbomFilename(`${mergeProductName}-${mergeProductVersion}-merged.json`);
                          setSelectedPresetId('custom');
                          setActiveTab('heal');
                        }}
                      >
                        Open Merged in Auto-Heal
                        <IconArrowRight size={13} />
                      </button>
                    </>
                  )}
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 14 }}>
                  {mergeInputs.map((inp, idx) => (
                    <span key={`${inp.name}-${idx}`} className="file-chip">
                      <span className="file-chip-tag">#{idx + 1}</span> {inp.name}
                    </span>
                  ))}
                </div>

                {mergeResult && (
                  <div>
                    <div className="uplift-banner">
                      <div>
                        <strong>
                          Merged {mergeResult.inputCount} SBOMs → {mergeResult.deduplicatedComponents}{' '}
                          Unique Components ({mergeResult.duplicatesMerged} duplicates consolidated)
                        </strong>
                        <div className="uplift-sub">
                          Input inventory: {mergeResult.totalInputComponents} total components ·
                          Rewritten non-colliding dependency graph · Format: {mergeResult.targetFormat}
                        </div>
                      </div>
                      <span className="stamp stamp-free">0 Bytes Uploaded</span>
                    </div>
                    {isPro ? (
                      <div className="code-box">{mergeResult.mergedJson.slice(0, 6000)}</div>
                    ) : (() => {
                      const trunc = truncateJsonPreview(mergeResult.mergedJson, 18);
                      return (
                        <div className="locked-code-wrap">
                          <div className="code-box locked-code-preview">{trunc.preview}</div>
                          <div className="locked-code-overlay">
                            <div className="locked-code-badge">
                              <IconKey size={13} />
                              +{trunc.hiddenLines.toLocaleString()} more lines (
                              {(trunc.hiddenBytes / 1024).toFixed(1)} KB) merged locally
                            </div>
                            <div className="locked-code-sub">
                              {mergeResult.deduplicatedComponents} deduplicated components ready in{' '}
                              <code>{mergeResult.targetFormat}</code>. Unlock Pro to export full
                              merged SBOM.
                            </div>
                            <button
                              type="button"
                              className="btn btn-sm btn-seal"
                              onClick={() => onRequirePro('Download Merged Commercial Product SBOM')}
                            >
                              Unlock Full Export ($49/mo or $399/yr)
                              <IconArrowRight size={13} />
                            </button>
                          </div>
                        </div>
                      );
                    })()}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* TAB 7: COPYLEFT LICENSE GATE & EU CRA ANNEX III/IV CLASSIFIER */}
        {activeTab === 'governance' && (
          <div className="two-col">
            {/* Left: Copyleft & Restricted License Policy Gate */}
            <div>
              <div className="toolbar" style={{ marginBottom: 10 }}>
                <h3 className="section-heading" style={{ margin: 0 }}>
                  Copyleft &amp; Restricted License Gate <span className="stamp stamp-free">Free</span>
                </h3>
                {licenseReport && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      downloadText(
                        JSON.stringify(licenseReport, null, 2),
                        'annexseal-license-policy.json',
                      )
                    }
                  >
                    Export JSON
                  </button>
                )}
              </div>

              <div
                style={{
                  display: 'flex',
                  gap: 14,
                  flexWrap: 'wrap',
                  marginBottom: 12,
                  fontSize: 12.5,
                  color: 'var(--text-secondary)',
                }}
              >
                <label style={{ display: 'inline-flex', gap: 6, alignItems: 'center', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={blockStrongCopyleft}
                    onChange={(e) => setBlockStrongCopyleft(e.target.checked)}
                  />
                  Block GPL/AGPL
                </label>
                <label style={{ display: 'inline-flex', gap: 6, alignItems: 'center', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={blockWeakCopyleft}
                    onChange={(e) => setBlockWeakCopyleft(e.target.checked)}
                  />
                  Block LGPL/MPL
                </label>
                <label style={{ display: 'inline-flex', gap: 6, alignItems: 'center', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={blockSourceAvailable}
                    onChange={(e) => setBlockSourceAvailable(e.target.checked)}
                  />
                  Block SSPL/BUSL
                </label>
                <label style={{ display: 'inline-flex', gap: 6, alignItems: 'center', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={blockUnknownLic}
                    onChange={(e) => setBlockUnknownLic(e.target.checked)}
                  />
                  Block Unknown
                </label>
              </div>

              {licenseReport && (
                <>
                  <div className={`status-card ${licenseReport.passed ? 'ok' : 'bad'}`}>
                    <strong style={{ color: licenseReport.passed ? 'var(--ok-ink)' : 'var(--danger-ink)' }}>
                      {licenseReport.passed
                        ? 'LICENSE POLICY PASS — 0 blocked components'
                        : `LICENSE POLICY FAIL — ${licenseReport.blockedCount} blocked component(s)`}
                    </strong>
                    <div style={{ marginTop: 4, fontFamily: 'var(--mono)', fontSize: 11.5 }}>
                      Permissive: {licenseReport.summary.permissive} · Weak:{' '}
                      {licenseReport.summary['weak-copyleft']} · Strong:{' '}
                      {licenseReport.summary['strong-copyleft']} · Source-Avail:{' '}
                      {licenseReport.summary['source-available']} · Unknown:{' '}
                      {licenseReport.summary.unknown}
                    </div>
                  </div>

                  <div className="table-wrap" style={{ maxHeight: 420, overflowY: 'auto' }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Component</th>
                          <th>License</th>
                          <th>Risk Class</th>
                          <th>Gate</th>
                        </tr>
                      </thead>
                      <tbody>
                        {licenseReport.entries.map((entry) => (
                          <tr key={entry.componentRef}>
                            <td>
                              <code>
                                {entry.componentName}@{entry.componentVersion}
                              </code>
                            </td>
                            <td>
                              <code>{entry.licenses.join(', ')}</code>
                            </td>
                            <td>
                              <span
                                className={`sev ${
                                  entry.riskClass === 'strong-copyleft' ||
                                  entry.riskClass === 'source-available'
                                    ? 'error'
                                    : entry.riskClass === 'weak-copyleft' ||
                                        entry.riskClass === 'unknown'
                                      ? 'warning'
                                      : 'info'
                                }`}
                              >
                                {entry.riskClass}
                              </span>
                            </td>
                            <td>
                              {entry.blocked ? (
                                <span className="sev error">BLOCKED</span>
                              ) : (
                                <span className="stamp stamp-free">PASS</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>

            {/* Right: Interactive EU CRA Annex III / IV Product Risk Classifier */}
            <div className="sub-panel">
              <h3 className="section-heading">
                EU CRA Annex III &amp; IV Risk Classifier <span className="stamp stamp-free">Free</span>
              </h3>
              <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 14 }}>
                Determine whether your product qualifies for <strong>Module A self-assessment</strong>{' '}
                or requires a <strong>Notified Body (Module B+C / H / EUCC)</strong> under Regulation
                (EU) 2024/2847 Art. 32.
              </p>

              <div className="field" style={{ marginBottom: 14 }}>
                <label>Select Statutory Product Category</label>
                <select
                  value={selectedCraCategoryId}
                  onChange={(e) => {
                    setSelectedCraCategoryId(e.target.value);
                    setCraAppliedNotice(null);
                  }}
                >
                  {CRA_PRODUCT_CATEGORIES.map((cat) => (
                    <option key={cat.id} value={cat.id}>
                      {cat.title}
                    </option>
                  ))}
                </select>
              </div>

              <div
                className={`status-card ${
                  craClassification.selected.notifiedBodyRequired === 'yes'
                    ? 'bad'
                    : craClassification.selected.notifiedBodyRequired === 'conditional'
                      ? 'warn'
                      : 'ok'
                }`}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                  <strong style={{ color: 'var(--ink)' }}>
                    {craClassification.selected.annex.toUpperCase()}
                  </strong>
                  <span
                    className={`sev ${
                      craClassification.selected.notifiedBodyRequired === 'yes'
                        ? 'error'
                        : craClassification.selected.notifiedBodyRequired === 'conditional'
                          ? 'warning'
                          : 'info'
                    }`}
                  >
                    Notified Body: {craClassification.selected.notifiedBodyRequired}
                  </span>
                </div>
                <div style={{ marginBottom: 6 }}>
                  <strong>Conformity Pathway:</strong> {craClassification.selected.conformityModules}
                </div>
                <div style={{ marginBottom: 6, color: 'var(--text-secondary)' }}>
                  <strong>Guidance:</strong> {craClassification.notifiedBodyGuidance}
                </div>
                <div style={{ marginBottom: 6, color: 'var(--text-secondary)' }}>
                  <strong>Examples:</strong> {craClassification.selected.examples}
                </div>
                <div style={{ fontFamily: 'var(--mono)', fontSize: 11.5, color: 'var(--seal)', marginTop: 8 }}>
                  · Art. 14 ENISA SRP: {craClassification.mandatoryDeadlines.enisaArt14Reporting}
                  <br />· Full CE Mark &amp; Annex VII:{' '}
                  {craClassification.mandatoryDeadlines.fullCeMarkAndAnnexVii}
                </div>
              </div>

              <div style={{ marginBottom: 14 }}>
                <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6, color: 'var(--ink)' }}>
                  Required Statutory Artifacts ({craClassification.requiredArtifacts.length})
                </div>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                  {craClassification.requiredArtifacts.map((art, i) => (
                    <li key={i}>{art}</li>
                  ))}
                </ul>
              </div>

              <button
                type="button"
                className="btn btn-seal"
                style={{ width: '100%' }}
                onClick={() => {
                  setProductCategory(craClassification.productCategory);
                  setCraAppliedNotice(
                    `Applied "${craClassification.productCategory}" to Annex VII Packager.`,
                  );
                  setActiveTab('pack');
                }}
              >
                Apply &ldquo;{craClassification.productCategory}&rdquo; to Annex VII Seal
                <IconArrowRight size={14} />
              </button>
              {craAppliedNotice && (
                <div style={{ marginTop: 8, fontSize: 12, color: 'var(--ok-ink)' }}>
                  {craAppliedNotice}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Executive Audit Readiness Certificate Preview Modal */}
      {certPreview && (
        <div className="modal-backdrop" onClick={() => setCertPreview(null)}>
          <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 className="modal-title">
                Executive Audit Readiness Certificate{' '}
                {!isPro && <span className="stamp stamp-pro" style={{ marginLeft: 8 }}>Watermarked Preview</span>}
              </h3>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                aria-label="Close certificate preview"
                onClick={() => setCertPreview(null)}
                style={{ padding: '4px 6px' }}
              >
                <IconCross size={14} />
              </button>
            </div>
            <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 0, marginBottom: 14 }}>
              Print-ready HTML/PDF certificate for CE Annex VII technical files, US FDA 510(k) eSTAR
              packages, and enterprise customer security questionnaires — generated 100% locally.
            </p>

            <div className={`cert-preview-sheet ${!isPro ? 'watermarked' : ''}`}>
              {!isPro && (
                <div className="cert-watermark-layer" aria-hidden="true">
                  EVALUATION PREVIEW · UNLOCK AT ANNEXSEAL.DEV
                </div>
              )}
              <div className="cert-sheet-head">
                <div>
                  <div className="cert-kicker">AnnexSeal · Offline Audit Readiness Certificate</div>
                  <div className="cert-prod">
                    {certPreview.productName} <span>v{certPreview.productVersion}</span>
                  </div>
                  <div className="cert-meta-line">
                    {licensePayload?.org ?? certPreview.manufacturer} · {certPreview.profileLabel} ·{' '}
                    {certPreview.sourceFormat}
                  </div>
                </div>
                <div
                  className={`cert-score-box ${
                    (certPreview.errorsAfter ?? certPreview.errorsBefore) === 0 ? 'ok' : 'bad'
                  }`}
                >
                  <div className="cert-score-num">
                    {certPreview.scoreAfter ?? certPreview.scoreBefore}/100
                  </div>
                  <div className="cert-score-sub">
                    {(certPreview.errorsAfter ?? certPreview.errorsBefore) === 0
                      ? 'AUDIT READY'
                      : `${certPreview.errorsAfter ?? certPreview.errorsBefore} ERRORS`}
                  </div>
                </div>
              </div>

              <div className="cert-kpi-grid">
                <div className="cert-kpi">
                  <strong>{certPreview.totalComponents}</strong>
                  <span>Components</span>
                </div>
                <div className="cert-kpi">
                  <strong>{certPreview.sha512CoveragePct}%</strong>
                  <span>SHA-512 Coverage</span>
                </div>
                <div className="cert-kpi">
                  <strong>{certPreview.kevMatchCount}</strong>
                  <span>Offline CISA KEVs</span>
                </div>
                <div className="cert-kpi">
                  <strong>{certPreview.licenseCounts.strongCopyleft}</strong>
                  <span>Strong Copyleft</span>
                </div>
              </div>

              <div className="cert-attest-bar">
                <div>
                  <strong>SBOM SHA-256:</strong>{' '}
                  <code>
                    {isPro
                      ? certPreview.sbomSha256
                      : `${certPreview.sbomSha256.slice(0, 12)}... [UNLOCK PRO FOR FULL FINGERPRINT]`}
                  </code>
                </div>
                <div>
                  <strong>Execution:</strong> Local Web Worker · Edge CSP connect-src &apos;none&apos; · 0 Bytes Uploaded
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginTop: 16 }}>
              <button type="button" className="btn" onClick={() => setCertPreview(null)}>
                Close
              </button>
              <button
                type="button"
                className="btn btn-seal"
                onClick={() => handleDownloadAuditCertificate(certPreview)}
              >
                {isPro
                  ? 'Download Clean Certificate (HTML / Print to PDF)'
                  : 'Unlock Clean Unwatermarked Certificate ($49/mo or $399/yr)'}
                <IconArrowRight size={14} />
              </button>
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
