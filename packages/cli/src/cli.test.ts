import { describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateEd25519Keypair, mintSignedLicenseKey } from '@annexseal/core';
import { runCli } from './cli.js';

const fixturesDir = resolve(process.cwd(), '../../fixtures');
const dirtyCdx = resolve(fixturesDir, 'dirty-cdx-1.4.json');
const sampleLock = resolve(fixturesDir, 'sample-package-lock.json');

describe('annexseal CLI', () => {
  it('validates dirty SBOM and exits non-zero when --fail-on-error is set', () => {
    const code = runCli(['node', 'annexseal', 'validate', dirtyCdx, '--fail-on-error']);
    expect(code).toBe(1);
  });

  it('gates Pro heal command cleanly without license key (exit code 2)', () => {
    const prevKey = process.env.ANNEXSEAL_LICENSE_KEY;
    delete process.env.ANNEXSEAL_LICENSE_KEY;
    const code = runCli(['node', 'annexseal', 'heal', dirtyCdx]);
    if (prevKey !== undefined) process.env.ANNEXSEAL_LICENSE_KEY = prevKey;
    expect(code).toBe(2);
  });

  it('heals, packs signed Annex VII ZIP, and verifies it end-to-end with offline Ed25519 key', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'annexseal-cli-'));
    try {
      const kp = generateEd25519Keypair();
      const now = Math.floor(Date.now() / 1000);
      const licKey = mintSignedLicenseKey(
        {
          v: 1,
          kid: 'test-k1',
          tier: 'team-pro',
          sub: 'dev@euroedge.eu',
          iat: now - 60,
          exp: now + 86400,
        },
        kp.privateKeyHex,
      );

      const healedOut = join(tmp, 'healed-1.6.json');
      const healCode = runCli([
        'node',
        'annexseal',
        'heal',
        dirtyCdx,
        '--lockfile',
        sampleLock,
        '--synthesize-sha512',
        '--supplier',
        'EuroEdge GmbH',
        '--email',
        'psirt@euroedge.eu',
        '--license-key',
        licKey,
        '--license-pubkey',
        kp.publicKeyHex,
        '-o',
        healedOut,
      ]);
      expect(healCode).toBe(0);
      expect(existsSync(healedOut)).toBe(true);
      const healedDoc = JSON.parse(readFileSync(healedOut, 'utf8')) as { specVersion: string };
      expect(healedDoc.specVersion).toBe('1.6');

      const zipOut = join(tmp, 'annex-vii.zip');
      const packCode = runCli([
        'node',
        'annexseal',
        'pack',
        healedOut,
        '--manufacturer',
        'EuroEdge GmbH',
        '--address',
        'Berlin, Germany',
        '--email',
        'psirt@euroedge.eu',
        '--license-key',
        licKey,
        '--license-pubkey',
        kp.publicKeyHex,
        '-o',
        zipOut,
      ]);
      expect(packCode).toBe(0);
      expect(existsSync(zipOut)).toBe(true);

      const verifyCode = runCli(['node', 'annexseal', 'verify', zipOut]);
      expect(verifyCode).toBe(0);

      // Test new v1.1.0 CLI commands: diff, merge, classify, licenses
      const dirtySpdx = resolve(fixturesDir, 'dirty-spdx-2.3.json');
      const diffCode = runCli(['node', 'annexseal', 'diff', dirtyCdx, healedOut]);
      expect(diffCode).toBe(0);

      const mergedOut = join(tmp, 'merged-1.6.json');
      const mergeCode = runCli([
        'node',
        'annexseal',
        'merge',
        dirtyCdx,
        dirtySpdx,
        '--product',
        'unified-suite',
        '--version',
        '3.0.0',
        '--license-key',
        licKey,
        '--license-pubkey',
        kp.publicKeyHex,
        '-o',
        mergedOut,
      ]);
      expect(mergeCode).toBe(0);
      expect(existsSync(mergedOut)).toBe(true);

      const classifyCode = runCli(['node', 'annexseal', 'classify', '--category-id', 'annex-iii-c2-firewalls-ids']);
      expect(classifyCode).toBe(0);

      const licFailCode = runCli(['node', 'annexseal', 'licenses', dirtySpdx, '--block-strong-copyleft']);
      expect(licFailCode).toBe(1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
