#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  createAnnexViiBundle,
  generateCsaf20Vex,
  generateEd25519Keypair,
  generateEnisaSrpDossier,
  generateOpenVex,
  hasProEntitlement,
  healSbom,
  parseSbomString,
  reportToSarif,
  scanOfflineKev,
  serializeCycloneDx16,
  serializeSpdx301,
  validateSbom,
  verifyAnnexViiBundle,
  verifyOfflineLicenseKey,
  type AnnexViiMetadata,
  type ComplianceProfile,
  type EnisaSrpStage,
  type KevEntry,
  type VexStatementInput,
} from '@annexseal/core';
import {
  formatHealSummaryTerminal,
  formatValidationMarkdown,
  formatValidationTerminal,
} from './formatters.js';
import { hashArtifactsDirectory } from './fs-utils.js';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const args = argv.slice(2);
  const command = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const rest = command === 'help' && args[0]?.startsWith('-') ? args : args.slice(1);
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i]!;
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 0) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith('-')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (token.startsWith('-') && token.length === 2) {
      const short = token.slice(1);
      const next = rest[i + 1];
      if (next && !next.startsWith('-')) {
        flags[short] = next;
        i++;
      } else {
        flags[short] = true;
      }
    } else {
      positionals.push(token);
    }
  }

  return { command, positionals, flags };
}

function flagStr(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const n of names) {
    const v = flags[n];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return undefined;
}

function flagBool(flags: Record<string, string | boolean>, ...names: string[]): boolean {
  return names.some((n) => flags[n] === true || flags[n] === 'true');
}

function ensureParentDir(filePath: string): void {
  const dir = dirname(resolve(filePath));
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function checkProLicense(flags: Record<string, string | boolean>): {
  ok: boolean;
  demo: boolean;
  reason?: string;
} {
  if (flagBool(flags, 'demo')) {
    return { ok: true, demo: true };
  }
  const key = flagStr(flags, 'license-key', 'key') ?? process.env.ANNEXSEAL_LICENSE_KEY;
  const pubKey = flagStr(flags, 'license-pubkey') ?? process.env.ANNEXSEAL_PUBLIC_KEY;
  const res = verifyOfflineLicenseKey(key, { publicKeyHex: pubKey });
  if (res.valid && hasProEntitlement(res.tier)) {
    return { ok: true, demo: false };
  }
  return {
    ok: false,
    demo: false,
    reason: res.reason ?? 'A valid AnnexSeal Pro or Org Air-Gapped offline license key is required.',
  };
}

function printProUpgradeGate(command: string, reason: string): number {
  console.error(
    [
      `[AnnexSeal Pro Required] Command "${command}" requires a Team Pro or Org Air-Gapped offline license key.`,
      `Reason: ${reason}`,
      '',
      'How to unlock (100% air-gapped — zero telemetry, zero phone-home):',
      '  1. Set ANNEXSEAL_LICENSE_KEY="ANX1.<payload>.<sig>" (or pass --license-key)',
      '  2. Preview output without a license key by adding --demo (prints summary preview only)',
      '  3. Get an instant offline Ed25519 license key at https://annexseal.pages.dev/#pricing',
    ].join('\n'),
  );
  return 2;
}

function printHelp(): void {
  console.log(`
AnnexSeal v1.0.0 — Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 SBOM Auto-Healer & Annex VII Packager

FREE COMMANDS (100% Offline, Unlimited):
  annexseal validate <sbom.json> [--format table|json|sarif|markdown] [--profile bsi-tr-03183-2-v2.1|eu-cra|ntia-min] [--kev-db <file>] [--fail-on-error] [-o <out>]
  annexseal verify <annex-vii-bundle.zip> [--pubkey <hex>]
  annexseal keygen [-o <prefix>]
  annexseal license [--key <ANX1...>]

PRO COMMANDS (Offline Ed25519 License Key via ANNEXSEAL_LICENSE_KEY, or --demo preview):
  annexseal heal <sbom.json> -o <healed.json> [--to cyclonedx-1.6|spdx-3.0.1] [--lockfile <path>] [--artifacts-dir <dir>] [--supplier <name>] [--email <email>] [--support-years 5] [--synthesize-sha512]
  annexseal convert <sbom.json> --to <cyclonedx-1.6|spdx-3.0.1> -o <out.json>
  annexseal vex <sbom.json> --format <openvex|csaf> -o <vex.json> [--default-status under_investigation]
  annexseal pack <sbom.json> -o <annex-vii.zip> --manufacturer <name> --address <addr> --email <email> [--product <name>] [--version <ver>] [--category default|important-class-i|important-class-ii|critical] [--support-months 60] [--signing-key <hex>] [--lockfile <path>] [--artifacts-dir <dir>]
  annexseal enisa-dossier --stage <24h-early-warning|72h-notification|14d-final-report> --manufacturer <name> --product <name> --version <ver> --cve <CVE-ID> -o <dossier.md>
`);
}

export function runCli(argv: string[] = process.argv): number {
  const { command, positionals, flags } = parseArgs(argv);

  if (command === 'help' || flagBool(flags, 'help', 'h')) {
    printHelp();
    return 0;
  }

  try {
    if (command === 'keygen') {
      const kp = generateEd25519Keypair();
      const prefix = flagStr(flags, 'o', 'out');
      if (prefix) {
        ensureParentDir(`${prefix}.priv.hex`);
        writeFileSync(`${prefix}.priv.hex`, `${kp.privateKeyHex}\n`, 'utf8');
        writeFileSync(`${prefix}.pub.hex`, `${kp.publicKeyHex}\n`, 'utf8');
        console.log(`Generated Ed25519 keypair:\n  Private: ${prefix}.priv.hex (KEEP SECRET)\n  Public:  ${prefix}.pub.hex`);
      } else {
        console.log(JSON.stringify(kp, null, 2));
      }
      return 0;
    }

    if (command === 'license') {
      const key = flagStr(flags, 'key', 'license-key') ?? process.env.ANNEXSEAL_LICENSE_KEY;
      const pubKey = flagStr(flags, 'pubkey', 'license-pubkey') ?? process.env.ANNEXSEAL_PUBLIC_KEY;
      const res = verifyOfflineLicenseKey(key, { publicKeyHex: pubKey });
      console.log(JSON.stringify(res, null, 2));
      return res.valid ? 0 : 1;
    }

    if (command === 'validate') {
      const inputPath = positionals[0];
      if (!inputPath) {
        console.error('Usage: annexseal validate <sbom.json>');
        return 1;
      }
      const raw = readFileSync(inputPath, 'utf8');
      const sbom = parseSbomString(raw);
      const profile = (flagStr(flags, 'profile') ?? 'bsi-tr-03183-2-v2.1') as ComplianceProfile;
      const kevDbPath = flagStr(flags, 'kev-db');
      const extraKevEntries: KevEntry[] = kevDbPath
        ? (JSON.parse(readFileSync(kevDbPath, 'utf8')) as KevEntry[])
        : [];
      const report = validateSbom(sbom, { profile, extraKevEntries });

      const format = (flagStr(flags, 'format', 'f') ?? 'table').toLowerCase();
      let rendered: string;
      if (format === 'json') {
        rendered = JSON.stringify(report, null, 2);
      } else if (format === 'sarif') {
        rendered = JSON.stringify(reportToSarif(report, inputPath), null, 2);
      } else if (format === 'markdown' || format === 'md') {
        rendered = formatValidationMarkdown(report, inputPath);
      } else {
        rendered = formatValidationTerminal(report, inputPath);
      }

      const outPath = flagStr(flags, 'o', 'out');
      if (outPath) {
        ensureParentDir(outPath);
        writeFileSync(outPath, rendered, 'utf8');
      } else {
        console.log(rendered);
      }

      if (flagBool(flags, 'fail-on-error') && !report.compliant) {
        return 1;
      }
      return 0;
    }

    if (command === 'verify') {
      const zipPath = positionals[0];
      if (!zipPath) {
        console.error('Usage: annexseal verify <annex-vii-bundle.zip> [--pubkey <hex>]');
        return 1;
      }
      const bytes = new Uint8Array(readFileSync(zipPath));
      const res = verifyAnnexViiBundle(bytes, flagStr(flags, 'pubkey'));
      console.log(JSON.stringify(res, null, 2));
      return res.valid ? 0 : 1;
    }

    if (command === 'heal') {
      const lic = checkProLicense(flags);
      if (!lic.ok) return printProUpgradeGate('heal', lic.reason!);

      const inputPath = positionals[0];
      if (!inputPath) {
        console.error('Usage: annexseal heal <sbom.json> -o <healed.json>');
        return 1;
      }
      const sbom = parseSbomString(readFileSync(inputPath, 'utf8'));
      const lockfilePath = flagStr(flags, 'lockfile');
      const artifactsDir = flagStr(flags, 'artifacts-dir');
      const targetFormat = (flagStr(flags, 'to') ?? 'cyclonedx-1.6') as 'cyclonedx-1.6' | 'spdx-3.0.1';

      const result = healSbom(sbom, {
        targetFormat,
        supplierName: flagStr(flags, 'supplier'),
        supplierEmail: flagStr(flags, 'email'),
        supplierUrl: flagStr(flags, 'url'),
        productName: flagStr(flags, 'product'),
        productVersion: flagStr(flags, 'version'),
        securityContact: flagStr(flags, 'security-contact'),
        supportPeriodYears: flagStr(flags, 'support-years')
          ? Number.parseInt(flagStr(flags, 'support-years')!, 10)
          : 5,
        lockfileContent: lockfilePath ? readFileSync(lockfilePath, 'utf8') : undefined,
        artifactHashes: artifactsDir ? hashArtifactsDirectory(artifactsDir) : undefined,
        synthesizePlaceholderSha512: flagBool(flags, 'synthesize-sha512'),
      });

      const outPath = flagStr(flags, 'o', 'out');
      if (lic.demo) {
        console.log(formatHealSummaryTerminal(result, '(demo preview — pass ANNEXSEAL_LICENSE_KEY to write file)'));
        return 0;
      }
      if (outPath) {
        ensureParentDir(outPath);
        writeFileSync(outPath, result.healedJson, 'utf8');
        console.log(formatHealSummaryTerminal(result, outPath));
      } else {
        console.log(result.healedJson);
      }
      return 0;
    }

    if (command === 'convert') {
      const lic = checkProLicense(flags);
      if (!lic.ok) return printProUpgradeGate('convert', lic.reason!);

      const inputPath = positionals[0];
      if (!inputPath) {
        console.error('Usage: annexseal convert <sbom.json> --to <cyclonedx-1.6|spdx-3.0.1> -o <out.json>');
        return 1;
      }
      const sbom = parseSbomString(readFileSync(inputPath, 'utf8'));
      const to = (flagStr(flags, 'to') ?? 'spdx-3.0.1').toLowerCase();
      const output =
        to === 'spdx-3.0.1' || to === 'spdx'
          ? JSON.stringify(serializeSpdx301(sbom), null, 2)
          : JSON.stringify(serializeCycloneDx16(sbom), null, 2);

      if (lic.demo) {
        console.log(`[DEMO PREVIEW] Converted ${sbom.sourceFormat} -> ${to} (${output.length} bytes). Supply ANNEXSEAL_LICENSE_KEY to export.`);
        return 0;
      }

      const outPath = flagStr(flags, 'o', 'out');
      if (outPath) {
        ensureParentDir(outPath);
        writeFileSync(outPath, output, 'utf8');
        console.log(`Converted ${inputPath} (${sbom.sourceFormat}) -> ${outPath} (${to})`);
      } else {
        console.log(output);
      }
      return 0;
    }

    if (command === 'vex') {
      const lic = checkProLicense(flags);
      if (!lic.ok) return printProUpgradeGate('vex', lic.reason!);

      const inputPath = positionals[0];
      if (!inputPath) {
        console.error('Usage: annexseal vex <sbom.json> --format <openvex|csaf> -o <vex.json>');
        return 1;
      }
      const sbom = parseSbomString(readFileSync(inputPath, 'utf8'));
      const matches = scanOfflineKev(sbom);
      const defaultStatus = (flagStr(flags, 'default-status') ?? 'under_investigation') as VexStatementInput['status'];
      const statements: VexStatementInput[] = matches.map((m) => ({
        cveId: m.entry.cveId,
        componentRef: m.componentRef,
        purl: m.purl,
        status: defaultStatus,
        actionStatement: m.entry.recommendedAction,
      }));

      const fmt = (flagStr(flags, 'format', 'f') ?? 'openvex').toLowerCase();
      const doc =
        fmt === 'csaf'
          ? generateCsaf20Vex(sbom, statements)
          : generateOpenVex(sbom, statements);

      const json = JSON.stringify(doc, null, 2);
      if (lic.demo) {
        console.log(`[DEMO PREVIEW] Generated ${fmt} VEX with ${statements.length} statement(s). Supply ANNEXSEAL_LICENSE_KEY to write.`);
        return 0;
      }
      const outPath = flagStr(flags, 'o', 'out');
      if (outPath) {
        ensureParentDir(outPath);
        writeFileSync(outPath, json, 'utf8');
        console.log(`Wrote ${fmt} VEX (${statements.length} statement(s)) -> ${outPath}`);
      } else {
        console.log(json);
      }
      return 0;
    }

    if (command === 'pack') {
      const lic = checkProLicense(flags);
      if (!lic.ok) return printProUpgradeGate('pack', lic.reason!);

      const inputPath = positionals[0];
      if (!inputPath) {
        console.error('Usage: annexseal pack <sbom.json> -o <bundle.zip> --manufacturer ...');
        return 1;
      }
      const rawSbom = parseSbomString(readFileSync(inputPath, 'utf8'));
      const lockfilePath = flagStr(flags, 'lockfile');
      const artifactsDir = flagStr(flags, 'artifacts-dir');
      const manufacturerName = flagStr(flags, 'manufacturer') ?? rawSbom.creator?.name ?? 'Manufacturer GmbH';
      const manufacturerEmail = flagStr(flags, 'email') ?? rawSbom.creator?.email ?? 'security@example.eu';

      const healed = healSbom(rawSbom, {
        supplierName: manufacturerName,
        supplierEmail: manufacturerEmail,
        productName: flagStr(flags, 'product'),
        productVersion: flagStr(flags, 'version'),
        lockfileContent: lockfilePath ? readFileSync(lockfilePath, 'utf8') : undefined,
        artifactHashes: artifactsDir ? hashArtifactsDirectory(artifactsDir) : undefined,
        synthesizePlaceholderSha512: flagBool(flags, 'synthesize-sha512'),
      });

      const meta: AnnexViiMetadata = {
        manufacturerName,
        manufacturerAddress: flagStr(flags, 'address') ?? 'EU Registered Office',
        manufacturerEmail,
        manufacturerWebsite: flagStr(flags, 'url') ?? rawSbom.creator?.url,
        productName: flagStr(flags, 'product') ?? healed.healedCanonical.rootComponent?.name ?? 'Product',
        productVersion: flagStr(flags, 'version') ?? healed.healedCanonical.rootComponent?.version ?? '1.0.0',
        productCategory: (flagStr(flags, 'category') ?? 'default') as AnnexViiMetadata['productCategory'],
        intendedPurpose: flagStr(flags, 'purpose') ?? 'Product with digital elements placed on the EU market.',
        supportPeriodMonths: flagStr(flags, 'support-months')
          ? Number.parseInt(flagStr(flags, 'support-months')!, 10)
          : 60,
        cvdPolicyUrl: flagStr(flags, 'cvd-url') ?? 'https://example.eu/.well-known/security.txt',
        securityContactEmail: manufacturerEmail,
        signingPrivateKeyHex: flagStr(flags, 'signing-key'),
      };

      const bundle = createAnnexViiBundle(healed.healedCanonical, meta);
      if (lic.demo) {
        console.log(
          `[DEMO PREVIEW] Built signed Annex VII archive (${bundle.files.length} files, ${bundle.zipBytes.length} bytes, retain until ${bundle.retentionUntilIso}). Supply ANNEXSEAL_LICENSE_KEY to write ZIP.`,
        );
        return 0;
      }

      const outPath = flagStr(flags, 'o', 'out') ?? bundle.fileName;
      ensureParentDir(outPath);
      writeFileSync(outPath, bundle.zipBytes);
      console.log(
        [
          `Created Ed25519-signed EU CRA Annex VII Bundle -> ${outPath}`,
          `  Files Sealed:    ${bundle.files.length}`,
          `  Retention Until: ${bundle.retentionUntilIso} (10-Yr Statutory Archive)`,
          `  Public Key:      ${bundle.publicKeyHex}`,
          `  Manifest Sig:    ${bundle.signatureHex.slice(0, 32)}...`,
        ].join('\n'),
      );
      return 0;
    }

    if (command === 'enisa-dossier') {
      const lic = checkProLicense(flags);
      if (!lic.ok) return printProUpgradeGate('enisa-dossier', lic.reason!);

      const stage = (flagStr(flags, 'stage') ?? '24h-early-warning') as EnisaSrpStage;
      const dossier = generateEnisaSrpDossier({
        stage,
        notificationType: 'actively-exploited-vulnerability',
        manufacturerName: flagStr(flags, 'manufacturer') ?? 'Manufacturer GmbH',
        manufacturerAddress: flagStr(flags, 'address') ?? 'EU Registered Office',
        assignedRepresentativeName: flagStr(flags, 'ar-name') ?? 'PSIRT Lead',
        assignedRepresentativeEmail: flagStr(flags, 'ar-email', 'email') ?? 'psirt@example.eu',
        euMemberState: flagStr(flags, 'country') ?? 'Germany',
        coordinatorCsirt: flagStr(flags, 'csirt') ?? 'CERT-Bund (BSI)',
        productName: flagStr(flags, 'product') ?? 'Product',
        productVersion: flagStr(flags, 'version') ?? '1.0.0',
        productCategory: (flagStr(flags, 'category') ?? 'default') as AnnexViiMetadata['productCategory'],
        awarenessTimestampIso: flagStr(flags, 'awareness') ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        cveIds: (flagStr(flags, 'cve') ?? 'CVE-PENDING').split(',').map((s) => s.trim()).filter(Boolean),
        affectedComponents: (flagStr(flags, 'components') ?? '').split(',').map((s) => s.trim()).filter(Boolean),
        exploitationEvidence: flagStr(flags, 'evidence') ?? 'Confirmed active exploitation telemetry received via PSIRT.',
        affectedMemberStates: (flagStr(flags, 'states') ?? 'EU-wide').split(',').map((s) => s.trim()),
        mitigationOrPatchStatus: flagStr(flags, 'mitigation') ?? 'Security patch under active development; workaround published.',
      });

      const fmt = (flagStr(flags, 'format', 'f') ?? 'markdown').toLowerCase();
      const output = fmt === 'json' ? dossier.json : dossier.markdown;
      const outPath = flagStr(flags, 'o', 'out');
      if (outPath && !lic.demo) {
        ensureParentDir(outPath);
        writeFileSync(outPath, output, 'utf8');
        console.log(`Wrote ENISA SRP ${stage} manual-portal dossier (deadline ${dossier.deadlineIso}) -> ${outPath}`);
      } else {
        console.log(output);
      }
      return 0;
    }

    console.error(`Unknown command: "${command}". Run "annexseal --help".`);
    return 1;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

const isMain =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  (process.argv[1].endsWith('cli.js') || process.argv[1].endsWith('annexseal'));

if (isMain) {
  process.exit(runCli(process.argv));
}
