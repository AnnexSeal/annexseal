import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

const getInput = (name, fallback = '') => {
  const envKey = `INPUT_${name.toUpperCase().replace(/-/g, '_')}`;
  return (process.env[envKey] ?? process.env[`INPUT_${name.toUpperCase()}`] ?? fallback).trim();
};

const setOutput = (name, value) => {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    appendFileSync(outFile, `${name}=${String(value)}\n`, 'utf8');
  }
};

const sbomPath = getInput('sbom-path');
if (!sbomPath || !existsSync(sbomPath)) {
  console.error(`AnnexSeal Action Error: sbom-path "${sbomPath}" does not exist.`);
  process.exit(1);
}

const mode = getInput('mode', 'validate').toLowerCase();
const targetFormat = getInput('target-format', 'cyclonedx-1.6');
const lockfilePath = getInput('lockfile-path');
const artifactsDir = getInput('artifacts-dir');
const manufacturer = getInput('manufacturer');
const manufacturerAddress = getInput('manufacturer-address', 'EU Registered Office');
const manufacturerEmail = getInput('manufacturer-email');
const outputPath = getInput('output-path');
const sarifOutput = getInput('sarif-output');
const licenseKey = getInput('license-key') || process.env.ANNEXSEAL_LICENSE_KEY || '';
const failOnError = getInput('fail-on-error', 'true').toLowerCase() === 'true';

const localCli = resolve(import.meta.dirname, '../packages/cli/dist/cli.js');
const runAnnexSeal = (args) => {
  const env = { ...process.env, ...(licenseKey ? { ANNEXSEAL_LICENSE_KEY: licenseKey } : {}) };
  if (existsSync(localCli)) {
    return execFileSync(process.execPath, [localCli, ...args], { env, encoding: 'utf8' });
  }
  return execFileSync('npx', ['--yes', 'annexseal', ...args], { env, encoding: 'utf8' });
};

let targetSbom = sbomPath;

if (mode === 'heal') {
  const out = outputPath || 'annexseal-healed-sbom.json';
  const args = ['heal', sbomPath, '--to', targetFormat, '-o', out];
  if (lockfilePath) args.push('--lockfile', lockfilePath);
  if (artifactsDir) args.push('--artifacts-dir', artifactsDir);
  if (manufacturer) args.push('--supplier', manufacturer);
  if (manufacturerEmail) args.push('--email', manufacturerEmail);
  console.log(runAnnexSeal(args));
  targetSbom = out;
  setOutput('output-path', out);
} else if (mode === 'pack') {
  const out = outputPath || 'annex-vii-bundle.zip';
  const args = [
    'pack',
    sbomPath,
    '-o',
    out,
    '--manufacturer',
    manufacturer || 'Manufacturer',
    '--address',
    manufacturerAddress,
    '--email',
    manufacturerEmail || 'security@example.eu',
  ];
  if (lockfilePath) args.push('--lockfile', lockfilePath);
  if (artifactsDir) args.push('--artifacts-dir', artifactsDir);
  console.log(runAnnexSeal(args));
  setOutput('output-path', out);
}

// Always emit JSON + Markdown summary + optional SARIF
const reportJsonRaw = runAnnexSeal(['validate', targetSbom, '--format', 'json']);
const report = JSON.parse(reportJsonRaw);

setOutput('score', report.score);
setOutput('compliant', report.compliant);
setOutput('errors', report.summary.errors);
setOutput('warnings', report.summary.warnings);

if (sarifOutput) {
  runAnnexSeal(['validate', targetSbom, '--format', 'sarif', '-o', sarifOutput]);
  console.log(`Wrote SARIF 2.1.0 report -> ${sarifOutput}`);
}

const mdSummary = runAnnexSeal(['validate', targetSbom, '--format', 'markdown']);
if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${mdSummary}\n`, 'utf8');
} else {
  console.log(mdSummary);
}

if (failOnError && !report.compliant) {
  console.error(
    `AnnexSeal Gate FAILED: ${report.summary.errors} BSI TR-03183-2 v2.1.0 error(s) (score ${report.score}/100).`,
  );
  process.exit(1);
}
