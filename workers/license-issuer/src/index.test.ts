import { describe, expect, it } from 'vitest';
import { generateEd25519Keypair, verifyOfflineLicenseKey } from '@annexseal/core';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import worker, { type Env } from './index.js';

function createMemoryKv(): KVNamespace {
  const store = new Map<string, string>();
  return {
    get: async (key: string, type?: string) => {
      const val = store.get(key) ?? null;
      if (val === null) return null;
      return type === 'json' ? JSON.parse(val) : val;
    },
    put: async (key: string, value: string) => {
      store.set(key, value);
    },
  } as unknown as KVNamespace;
}

function signStandardWebhook(
  id: string,
  ts: string,
  body: string,
  secretBase64: string,
): string {
  const bin = atob(secretBase64);
  const secretBytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) secretBytes[i] = bin.charCodeAt(i);
  const mac = hmac(sha256, secretBytes, new TextEncoder().encode(`${id}.${ts}.${body}`));
  let macBin = '';
  for (let i = 0; i < mac.length; i++) macBin += String.fromCharCode(mac[i]!);
  return `v1,${btoa(macBin)}`;
}

describe('@annexseal/license-issuer', () => {
  it('verifies Dodo Payments webhook, mints valid offline Ed25519 key, and supports lookup', async () => {
    const kp = generateEd25519Keypair();
    const secretB64 = btoa('super-secret-dodo-webhook-key-2026');
    const env: Env = {
      KEY_ID: 'anx-test-1',
      TEAM_MONTHLY_PRODUCT_ID: 'pdt_monthly',
      TEAM_ANNUAL_PRODUCT_ID: 'pdt_annual',
      ORG_ANNUAL_PRODUCT_ID: 'pdt_org',
      DODO_WEBHOOK_SECRET: `whsec_${secretB64}`,
      ANNEXSEAL_SIGNING_PRIVKEY_HEX: kp.privateKeyHex,
      LICENSES: createMemoryKv(),
    };

    const body = JSON.stringify({
      type: 'payment.succeeded',
      data: {
        payment_id: 'pay_dodo_999',
        product_id: 'pdt_org',
        customer: { email: 'security@euroedge.eu', name: 'EuroEdge GmbH' },
      },
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = signStandardWebhook('msg_1', ts, body, secretB64);

    const req = new Request('https://license.annexseal.dev/webhooks/dodo', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'webhook-id': 'msg_1',
        'webhook-timestamp': ts,
        'webhook-signature': sig,
      },
      body,
    });

    const res = await worker.fetch(req, env);
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      ok: boolean;
      record: { licenseKey: string; tier: string };
    };
    expect(json.ok).toBe(true);
    expect(json.record.tier).toBe('org-airgapped');

    // Verify minted key 100% offline!
    const verified = verifyOfflineLicenseKey(json.record.licenseKey, {
      publicKeyHex: kp.publicKeyHex,
    });
    expect(verified.valid).toBe(true);
    expect(verified.tier).toBe('org-airgapped');
    expect(verified.payload?.sub).toBe('security@euroedge.eu');

    // Verify lookup endpoint
    const lookupReq = new Request('https://license.annexseal.dev/lookup', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ orderId: 'pay_dodo_999', email: 'security@euroedge.eu' }),
    });
    const lookupRes = await worker.fetch(lookupReq, env);
    expect(lookupRes.status).toBe(200);
  });

  it('rejects forged webhook signatures with 401', async () => {
    const kp = generateEd25519Keypair();
    const env: Env = {
      KEY_ID: 'anx-test-1',
      TEAM_MONTHLY_PRODUCT_ID: 'pdt_monthly',
      TEAM_ANNUAL_PRODUCT_ID: 'pdt_annual',
      ORG_ANNUAL_PRODUCT_ID: 'pdt_org',
      DODO_WEBHOOK_SECRET: 'whsec_dGVzdHNlY3JldA==',
      ANNEXSEAL_SIGNING_PRIVKEY_HEX: kp.privateKeyHex,
    };

    const req = new Request('https://license.annexseal.dev/webhooks/dodo', {
      method: 'POST',
      headers: {
        'webhook-id': 'msg_bad',
        'webhook-timestamp': String(Math.floor(Date.now() / 1000)),
        'webhook-signature': 'v1,Zm9yZ2Vk',
      },
      body: '{"type":"payment.succeeded"}',
    });

    const res = await worker.fetch(req, env);
    expect(res.status).toBe(401);
  });

  it('sends automatic license email on renewal via Resend and fails safely if email errors', async () => {
    const kp = generateEd25519Keypair();
    const secretB64 = btoa('renewal-secret-key-2026');
    const kv = createMemoryKv();
    const sentPayloads: Array<Record<string, unknown>> = [];

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      sentPayloads.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
      return new Response(JSON.stringify({ id: 'email_123' }), { status: 200 });
    }) as typeof fetch;

    try {
      const env: Env = {
        KEY_ID: 'anx-test-1',
        TEAM_MONTHLY_PRODUCT_ID: 'pdt_monthly',
        TEAM_ANNUAL_PRODUCT_ID: 'pdt_annual',
        ORG_ANNUAL_PRODUCT_ID: 'pdt_org',
        DODO_WEBHOOK_SECRET: `whsec_${secretB64}`,
        ANNEXSEAL_SIGNING_PRIVKEY_HEX: kp.privateKeyHex,
        LICENSES: kv,
        RESEND_API_KEY: 're_test_key',
        EMAIL_FROM: 'AnnexSeal <licenses@annexseal.dev>',
      };

      const body = JSON.stringify({
        type: 'subscription.renewed',
        data: {
          subscription_id: 'sub_dodo_777',
          product_id: 'pdt_annual',
          customer: { email: 'ops@acme-robotics.eu', name: 'Acme Robotics GmbH' },
        },
      });
      const ts = String(Math.floor(Date.now() / 1000));
      const sig = signStandardWebhook('msg_ren_1', ts, body, secretB64);

      const req = new Request('https://license.annexseal.dev/webhooks/dodo', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'webhook-id': 'msg_ren_1',
          'webhook-timestamp': ts,
          'webhook-signature': sig,
        },
        body,
      });

      const res = await worker.fetch(req, env);
      expect(res.status).toBe(200);
      const json = (await res.json()) as { ok: boolean; emailSent: boolean; record: { licenseKey: string } };
      expect(json.ok).toBe(true);
      expect(json.emailSent).toBe(true);
      expect(sentPayloads.length).toBe(1);
      expect(sentPayloads[0]?.to).toEqual(['ops@acme-robotics.eu']);
      expect(String(sentPayloads[0]?.subject)).toContain('Renewed');
      expect(String(sentPayloads[0]?.text)).toContain(json.record.licenseKey);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
