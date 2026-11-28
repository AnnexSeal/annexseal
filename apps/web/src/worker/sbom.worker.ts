import {
  analyzeLicensePolicy,
  computeSha512Hex,
  createAnnexViiBundle,
  diffSboms,
  generateCsaf20Vex,
  generateEnisaSrpDossier,
  generateOpenVex,
  healSbom,
  mergeSboms,
  parseSbomString,
  reportToSarif,
  validateSbom,
  verifyAnnexViiBundle,
  type AnnexViiMetadata,
  type ComplianceProfile,
  type EnisaSrpInput,
  type HealOptions,
  type LicensePolicyOptions,
  type SbomMergeOptions,
  type VexStatementInput,
} from '@annexseal/core';

export type WorkerRequest =
  | {
      id: number;
      type: 'analyze';
      sbomText: string;
      profile: ComplianceProfile;
      vexStatements: VexStatementInput[];
    }
  | {
      id: number;
      type: 'heal';
      sbomText: string;
      options: HealOptions;
      vexStatements: VexStatementInput[];
    }
  | {
      id: number;
      type: 'export-vex';
      sbomText: string;
      statements: VexStatementInput[];
      format: 'openvex' | 'csaf';
      author: string;
    }
  | {
      id: number;
      type: 'pack';
      sbomText: string;
      healOptions: HealOptions;
      meta: AnnexViiMetadata;
    }
  | {
      id: number;
      type: 'verify-bundle';
      zipBytes: ArrayBuffer;
      expectedPublicKeyHex?: string;
    }
  | {
      id: number;
      type: 'enisa-dossier';
      input: EnisaSrpInput;
    }
  | {
      id: number;
      type: 'diff';
      beforeText: string;
      afterText: string;
      beforeLabel?: string;
      afterLabel?: string;
    }
  | {
      id: number;
      type: 'merge';
      sbomTexts: string[];
      options: SbomMergeOptions;
    }
  | {
      id: number;
      type: 'license-policy';
      sbomText: string;
      options: LicensePolicyOptions;
    }
  | {
      id: number;
      type: 'hash-artifacts';
      files: Array<{ name: string; bytes: ArrayBuffer }>;
    };

export type WorkerResponse =
  | { id: number; ok: true; data: unknown }
  | { id: number; ok: false; error: string };

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    if (req.type === 'analyze') {
      const sbom = parseSbomString(req.sbomText);
      const report = validateSbom(sbom, {
        profile: req.profile,
        vexStatements: req.vexStatements,
      });
      const sarif = reportToSarif(report, 'uploaded-sbom.json');
      self.postMessage({ id: req.id, ok: true, data: { sbom, report, sarif } } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'heal') {
      const sbom = parseSbomString(req.sbomText);
      const result = healSbom(sbom, req.options);
      const afterWithVex = validateSbom(result.healedCanonical, {
        vexStatements: req.vexStatements,
      });
      self.postMessage({
        id: req.id,
        ok: true,
        data: { ...result, afterReport: afterWithVex },
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'export-vex') {
      const sbom = parseSbomString(req.sbomText);
      const doc =
        req.format === 'csaf'
          ? generateCsaf20Vex(sbom, req.statements, req.author)
          : generateOpenVex(sbom, req.statements, req.author);
      self.postMessage({
        id: req.id,
        ok: true,
        data: { json: JSON.stringify(doc, null, 2) },
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'pack') {
      const sbom = parseSbomString(req.sbomText);
      const healed = healSbom(sbom, req.healOptions);
      const bundle = createAnnexViiBundle(healed.healedCanonical, req.meta);
      const buffer = bundle.zipBytes.buffer.slice(
        bundle.zipBytes.byteOffset,
        bundle.zipBytes.byteOffset + bundle.zipBytes.byteLength,
      );
      self.postMessage(
        {
          id: req.id,
          ok: true,
          data: {
            fileName: bundle.fileName,
            manifestJson: bundle.manifestJson,
            signatureHex: bundle.signatureHex,
            publicKeyHex: bundle.publicKeyHex,
            files: bundle.files,
            retentionUntilIso: bundle.retentionUntilIso,
            zipBuffer: buffer,
          },
        } satisfies WorkerResponse,
        [buffer],
      );
      return;
    }

    if (req.type === 'verify-bundle') {
      const result = verifyAnnexViiBundle(new Uint8Array(req.zipBytes), req.expectedPublicKeyHex);
      self.postMessage({ id: req.id, ok: true, data: result } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'enisa-dossier') {
      const dossier = generateEnisaSrpDossier(req.input);
      self.postMessage({ id: req.id, ok: true, data: dossier } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'diff') {
      const before = parseSbomString(req.beforeText);
      const after = parseSbomString(req.afterText);
      const result = diffSboms(before, after, req.beforeLabel, req.afterLabel);
      self.postMessage({ id: req.id, ok: true, data: result } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'merge') {
      const parsed = req.sbomTexts.map((txt) => parseSbomString(txt));
      const result = mergeSboms(parsed, req.options);
      self.postMessage({ id: req.id, ok: true, data: result } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'license-policy') {
      const sbom = parseSbomString(req.sbomText);
      const report = analyzeLicensePolicy(sbom, req.options);
      self.postMessage({ id: req.id, ok: true, data: report } satisfies WorkerResponse);
      return;
    }

    if (req.type === 'hash-artifacts') {
      const hashes: Record<string, string> = {};
      for (const file of req.files) {
        hashes[file.name] = computeSha512Hex(new Uint8Array(file.bytes));
      }
      self.postMessage({ id: req.id, ok: true, data: { hashes } } satisfies WorkerResponse);
      return;
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    } satisfies WorkerResponse);
  }
};
