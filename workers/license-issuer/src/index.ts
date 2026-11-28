import {
  mintSignedLicenseKey,
  publicKeyFromPrivateHex,
  type LicensePayload,
} from '@annexseal/core';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';

export interface Env {
  KEY_ID: string;
  TEAM_MONTHLY_PRODUCT_ID: string;
  TEAM_ANNUAL_PRODUCT_ID: string;
  ORG_ANNUAL_PRODUCT_ID: string;
  DODO_WEBHOOK_SECRET: string;
  ANNEXSEAL_SIGNING_PRIVKEY_HEX: string;
  LICENSES?: KVNamespace;
  CORS_ORIGIN?: string;
}

interface DodoWebhookEvent {
  type?: string;
  business_id?: string;
  data?: {
    payment_id?: string;
    subscription_id?: string;
    order_id?: string;
    product_id?: string;
    product_cart?: Array<{ product_id?: string; quantity?: number }>;
    customer?: {
      email?: string;
      name?: string;
    };
    metadata?: Record<string, string>;
  };
}

interface StoredLicenseRecord {
  orderId: string;
  email: string;
  tier: LicensePayload['tier'];
  licenseKey: string;
  issuedAt: number;
  expiresAt: number;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verifies Standard Webhooks (used natively by Dodo Payments):
 *   signedPayload = `${webhookId}.${webhookTimestamp}.${rawBody}`
 *   signature header = `v1,<base64(HMAC-SHA256(secretBytes, signedPayload))>`
 */
export function verifyDodoWebhookSignature(
  rawBody: string,
  headers: {
    webhookId: string | null;
    webhookTimestamp: string | null;
    webhookSignature: string | null;
  },
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): { ok: boolean; reason?: string } {
  const { webhookId, webhookTimestamp, webhookSignature } = headers;
  if (!webhookId || !webhookTimestamp || !webhookSignature) {
    return { ok: false, reason: 'Missing Standard Webhooks headers (webhook-id/timestamp/signature).' };
  }

  const tsNum = Number.parseInt(webhookTimestamp, 10);
  if (Number.isNaN(tsNum) || Math.abs(nowSeconds - tsNum) > 300) {
    return { ok: false, reason: 'Webhook timestamp outside 5-minute replay tolerance window.' };
  }

  const rawSecret = secret.startsWith('whsec_') ? secret.slice('whsec_'.length) : secret;
  let secretBytes: Uint8Array;
  try {
    secretBytes = base64ToBytes(rawSecret);
  } catch {
    secretBytes = new TextEncoder().encode(rawSecret);
  }

  const signedContent = `${webhookId}.${webhookTimestamp}.${rawBody}`;
  const expectedMac = bytesToBase64(hmac(sha256, secretBytes, new TextEncoder().encode(signedContent)));

  const candidates = webhookSignature
    .split(/\s+/)
    .map((part) => part.trim())
    .filter(Boolean);

  for (const cand of candidates) {
    const [ver, sig] = cand.split(',');
    if (ver === 'v1' && sig && timingSafeEqual(sig, expectedMac)) {
      return { ok: true };
    }
  }

  return { ok: false, reason: 'Webhook HMAC-SHA256 signature mismatch.' };
}

function resolveTierAndDuration(
  productId: string | undefined,
  env: Env,
): { tier: LicensePayload['tier']; durationDays: number } {
  if (productId && productId === env.ORG_ANNUAL_PRODUCT_ID) {
    return { tier: 'org-airgapped', durationDays: 380 };
  }
  if (productId && productId === env.TEAM_MONTHLY_PRODUCT_ID) {
    return { tier: 'team-pro', durationDays: 35 };
  }
  // Default annual Team Pro (365 days + 15-day renewal grace for air-gapped CI)
  return { tier: 'team-pro', durationDays: 380 };
}

function jsonResponse(body: unknown, status = 200, corsOrigin = '*'): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': corsOrigin,
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'content-type',
    },
  });
}

function resolveCorsOrigin(request: Request, env: Env): string {
  const reqOrigin = request.headers.get('origin') ?? '';
  const allowed = new Set(
    [
      'https://annexseal.dev',
      'https://www.annexseal.dev',
      'https://annexseal.pages.dev',
      ...(env.CORS_ORIGIN ? env.CORS_ORIGIN.split(',').map((s) => s.trim()) : []),
    ].filter(Boolean),
  );
  if (reqOrigin && allowed.has(reqOrigin)) return reqOrigin;
  return env.CORS_ORIGIN ?? 'https://annexseal.dev';
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const cors = resolveCorsOrigin(request, env);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'access-control-allow-origin': cors,
          'access-control-allow-methods': 'GET, POST, OPTIONS',
          'access-control-allow-headers': 'content-type',
        },
      });
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      const publicKeyHex = env.ANNEXSEAL_SIGNING_PRIVKEY_HEX
        ? publicKeyFromPrivateHex(env.ANNEXSEAL_SIGNING_PRIVKEY_HEX)
        : 'unconfigured';
      return jsonResponse(
        {
          status: 'ok',
          service: 'annexseal-license-issuer',
          keyId: env.KEY_ID ?? 'anx-prod-2026-1',
          publicKeyHex,
          zeroCustomerSbomAccess: true,
        },
        200,
        cors,
      );
    }

    if (request.method === 'POST' && url.pathname === '/webhooks/dodo') {
      const rawBody = await request.text();
      const sigCheck = verifyDodoWebhookSignature(
        rawBody,
        {
          webhookId: request.headers.get('webhook-id'),
          webhookTimestamp: request.headers.get('webhook-timestamp'),
          webhookSignature: request.headers.get('webhook-signature'),
        },
        env.DODO_WEBHOOK_SECRET,
      );

      if (!sigCheck.ok) {
        return jsonResponse({ error: sigCheck.reason }, 401, cors);
      }

      let event: DodoWebhookEvent;
      try {
        event = JSON.parse(rawBody) as DodoWebhookEvent;
      } catch {
        return jsonResponse({ error: 'Invalid JSON webhook body.' }, 400, cors);
      }

      const eligibleTypes = new Set([
        'payment.succeeded',
        'subscription.active',
        'subscription.renewed',
      ]);

      if (!event.type || !eligibleTypes.has(event.type)) {
        return jsonResponse({ ignored: true, eventType: event.type ?? 'unknown' }, 200, cors);
      }

      const data = event.data ?? {};
      const candidateIds = [
        data.subscription_id,
        data.payment_id,
        data.order_id,
      ].filter((id): id is string => typeof id === 'string' && id.trim().length > 0);
      const orderId =
        candidateIds[0] ?? request.headers.get('webhook-id') ?? 'unknown';
      const email = (data.customer?.email ?? '').trim().toLowerCase();
      if (!email) {
        return jsonResponse({ error: 'Missing customer.email in Dodo event.' }, 400, cors);
      }

      // Idempotency check across BOTH subscription_id and payment_id so paired
      // subscription.active + payment.succeeded events return the exact same key
      if (env.LICENSES && event.type !== 'subscription.renewed') {
        for (const id of candidateIds) {
          const existing = await env.LICENSES.get<StoredLicenseRecord>(`order:${id}`, 'json');
          if (existing) {
            // Ensure all alias IDs point to this canonical record
            for (const aliasId of candidateIds) {
              if (aliasId !== id) {
                await env.LICENSES.put(`order:${aliasId}`, JSON.stringify(existing));
              }
            }
            return jsonResponse({ ok: true, idempotent: true, record: existing }, 200, cors);
          }
        }
      }

      const productId = data.product_id ?? data.product_cart?.[0]?.product_id;
      const { tier, durationDays } = resolveTierAndDuration(productId, env);
      const nowSec = Math.floor(Date.now() / 1000);
      const expSec = nowSec + durationDays * 86400;

      const payload: LicensePayload = {
        v: 1,
        kid: env.KEY_ID || 'anx-prod-2026-1',
        tier,
        sub: email,
        ...(data.customer?.name ? { org: data.customer.name } : {}),
        iat: nowSec,
        exp: expSec,
        orderId,
      };

      const licenseKey = mintSignedLicenseKey(payload, env.ANNEXSEAL_SIGNING_PRIVKEY_HEX);
      const record: StoredLicenseRecord = {
        orderId,
        email,
        tier,
        licenseKey,
        issuedAt: nowSec,
        expiresAt: expSec,
      };

      if (env.LICENSES) {
        const serialized = JSON.stringify(record);
        for (const id of new Set([orderId, ...candidateIds])) {
          await env.LICENSES.put(`order:${id}`, serialized);
        }
        await env.LICENSES.put(`email:${email}`, serialized);
      }

      return jsonResponse({ ok: true, record }, 200, cors);
    }

    if (request.method === 'POST' && url.pathname === '/lookup') {
      if (!env.LICENSES) {
        return jsonResponse({ error: 'License KV store not bound.' }, 503, cors);
      }
      const body = (await request.json().catch(() => null)) as {
        orderId?: string;
        email?: string;
      } | null;

      const orderId = body?.orderId?.trim();
      const email = body?.email?.trim().toLowerCase();
      if (!orderId || !email) {
        return jsonResponse({ error: 'Both orderId and email are required.' }, 400, cors);
      }

      const record = await env.LICENSES.get<StoredLicenseRecord>(`order:${orderId}`, 'json');
      if (!record || record.email !== email) {
        return jsonResponse({ error: 'No matching license record found.' }, 404, cors);
      }

      return jsonResponse({ ok: true, record }, 200, cors);
    }

    return jsonResponse({ error: 'Not found' }, 404, cors);
  },
};
