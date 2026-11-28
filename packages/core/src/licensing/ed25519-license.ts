import type { LicensePayload, LicenseTier, LicenseVerificationResult } from '../types.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  generateEd25519Keypair,
  publicKeyFromPrivateHex,
  signEd25519,
  verifyEd25519,
} from './crypto.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

/**
 * Embedded AnnexSeal Ed25519 public key for 100% offline air-gapped verification.
 * Replace this constant with your production Ed25519 public key generated via
 * `npx annexseal keygen` before deploying Cloudflare Pages & the Dodo license worker.
 */
export const DEFAULT_LICENSE_PUBLIC_KEY_HEX =
  'c23f0d9b8d5d499e22cf57851d42e20f944de337f4cc2ea4e11c99cf50165304';

export const LICENSE_KEY_PREFIX = 'ANX1';

/**
 * Offline revocation list for refunded, charged-back, or compromised order IDs.
 * Updated via normal package/web releases without requiring any phone-home network calls.
 */
export const REVOKED_ORDER_IDS: ReadonlySet<string> = new Set<string>([]);

export function mintSignedLicenseKey(
  payload: LicensePayload,
  privateKeyHex: string,
): string {
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const payloadB64 = base64UrlEncode(payloadBytes);
  const signingInput = new TextEncoder().encode(`${LICENSE_KEY_PREFIX}.${payloadB64}`);
  const sigHex = signEd25519(signingInput, privateKeyHex);
  const sigB64 = base64UrlEncode(hexToBytes(sigHex));
  return `${LICENSE_KEY_PREFIX}.${payloadB64}.${sigB64}`;
}

export function verifyOfflineLicenseKey(
  key: string | undefined,
  options?: {
    publicKeyHex?: string;
    nowSeconds?: number;
    revokedOrderIds?: ReadonlySet<string>;
  },
): LicenseVerificationResult {
  if (!key || !key.trim()) {
    return { valid: false, tier: 'free', reason: 'No license key supplied (Free Tier active).' };
  }

  const trimmed = key.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts[0] !== LICENSE_KEY_PREFIX) {
    return {
      valid: false,
      tier: 'free',
      reason: `Invalid license key format. Expected ${LICENSE_KEY_PREFIX}.<payload>.<signature>.`,
    };
  }

  const [, payloadB64, sigB64] = parts as [string, string, string];
  const pubKeyHex = options?.publicKeyHex?.trim() || DEFAULT_LICENSE_PUBLIC_KEY_HEX;

  try {
    const sigBytes = base64UrlDecode(sigB64);
    if (sigBytes.length !== 64) {
      return { valid: false, tier: 'free', reason: 'Invalid Ed25519 signature length.' };
    }
    const signingInput = new TextEncoder().encode(`${LICENSE_KEY_PREFIX}.${payloadB64}`);
    const sigOk = verifyEd25519(signingInput, bytesToHex(sigBytes), pubKeyHex);
    if (!sigOk) {
      return { valid: false, tier: 'free', reason: 'Ed25519 license signature verification failed.' };
    }

    const payloadJson = new TextDecoder().decode(base64UrlDecode(payloadB64));
    const payload = JSON.parse(payloadJson) as LicensePayload;

    if (payload.v !== 1 || (payload.tier !== 'team-pro' && payload.tier !== 'org-airgapped')) {
      return { valid: false, tier: 'free', reason: 'Unsupported license version or tier.' };
    }

    const revokedSet = options?.revokedOrderIds ?? REVOKED_ORDER_IDS;
    if (payload.orderId && revokedSet.has(payload.orderId)) {
      return {
        valid: false,
        tier: 'free',
        payload,
        revoked: true,
        reason: `License order ${payload.orderId} has been revoked.`,
      };
    }

    const now = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && now > payload.exp) {
      return {
        valid: false,
        tier: 'free',
        payload,
        expired: true,
        reason: `License expired on ${new Date(payload.exp * 1000).toISOString().slice(0, 10)}.`,
      };
    }

    return {
      valid: true,
      tier: payload.tier,
      payload,
    };
  } catch (err) {
    return {
      valid: false,
      tier: 'free',
      reason: `Failed to parse license key: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export function hasProEntitlement(tier: LicenseTier): boolean {
  return tier === 'team-pro' || tier === 'org-airgapped';
}

export { generateEd25519Keypair, publicKeyFromPrivateHex };
