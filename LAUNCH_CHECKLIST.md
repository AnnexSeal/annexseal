# AnnexSeal — 15-Minute Production Launch Playbook

Everything is already built, tested, and wired for **$0/mo fixed hosting** and **zero app-store approval queues**. Complete these steps once to go live and start collecting payouts into your **Wise Business** account via **Dodo Payments**:

---

## Step 1: Generate Your Production Ed25519 License Keypair (2 min)

Run locally inside `C:\Users\rawat\.gemini\antigravity\scratch\annexseal`:

```powershell
node packages/cli/dist/cli.js keygen
```

1. Save the printed **`privateKeyHex`** in your password manager (NEVER commit to git).
2. Paste the printed **`publicKeyHex`** into `DEFAULT_LICENSE_PUBLIC_KEY_HEX` in:
   - `packages/core/src/licensing/ed25519-license.ts`
3. Rebuild: `npm.cmd run build`

---

## Step 2: Register Domain & Deploy Browser Workbench to Cloudflare Pages (`$0/mo`, 5 min)

1. Buy **`annexseal.dev`** (available on Cloudflare Registrar / Namecheap, ~$12/yr) or **`craseal.com` / `craseal.dev`**.
   - *(If using a different domain, update `apps/web/src/brand.ts`, `apps/web/index.html`, and `apps/web/scripts/generate-seo.mjs`.)*
2. Push this repo to GitHub (`github.com/annexseal/annexseal` — handle available!).
3. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect Git**:
   - **Build command:** `npm run build:core && npm run build:web`
   - **Build output directory:** `apps/web/dist`
   - Attach custom domain `annexseal.dev`.
4. Confirm zero-egress proof: Open `https://annexseal.dev`, press `F12 → Network`, drop an SBOM, and observe **0 outbound requests** enforced by `public/_headers` (`connect-src 'none'`).
5. Submit `https://annexseal.dev/sitemap.xml` (72 pre-rendered BSI/CRA/ENISA/KEV pages) in **Google Search Console** & **Bing Webmaster Tools**.

---

## Step 3: Onboard Dodo Payments (MoR) → Wise Business Payouts (10 min)

1. Sign up on **Dodo Payments** as **Indian Individual** (`Personal PAN` + Aadhaar/Passport).
2. Link your **Wise Business** USD or EUR receiving account details:
   - **CRITICAL:** Ensure the beneficiary name on Wise Business matches your Dodo KYC legal name **character-for-character**.
   - Wise Business India automatically converts USD/EUR at mid-market FX, sweeps INR to your Indian bank account, and generates downloadable **`e-FIRA`** certificates (assign RBI Purpose Code `P0802` / `P0902`).
3. Create 3 Products in Dodo Payments:
   - **AnnexSeal Team Pro (Monthly):** `$49/mo` subscription
   - **AnnexSeal Team Pro (Annual):** `$399/yr` subscription
   - **AnnexSeal Org Air-Gapped (Annual):** `$799/yr` subscription
4. Paste the 3 live Dodo Checkout URLs into `apps/web/src/brand.ts` and the 3 Product IDs into `workers/license-issuer/wrangler.toml`.

---

## Step 4: Deploy `$0/mo` Offline License Issuer Cloudflare Worker (3 min)

```powershell
Set-Location C:\Users\rawat\.gemini\antigravity\scratch\annexseal\workers\license-issuer
npx.cmd wrangler login
npx.cmd wrangler kv namespace create LICENSES
# Copy the returned KV id into wrangler.toml and uncomment [[kv_namespaces]]
npx.cmd wrangler secret put DODO_WEBHOOK_SECRET
npx.cmd wrangler secret put ANNEXSEAL_SIGNING_PRIVKEY_HEX
npx.cmd wrangler deploy
```

1. In Dodo Payments → **Webhooks**, add `https://annexseal-license-issuer.<your-subdomain>.workers.dev/webhooks/dodo` (or custom route `license.annexseal.dev/webhooks/dodo`) subscribed to `payment.succeeded`, `subscription.active`, and `subscription.renewed`.
2. Run 1 small test checkout in Dodo Test Mode and verify the minted `ANX1...` key activates locally in the browser workbench and `npx annexseal license --key "ANX1..."`.

---

## Step 5: Publish `annexseal` CLI to npm & GitHub Actions Marketplace (3 min)

```powershell
Set-Location C:\Users\rawat\.gemini\antigravity\scratch\annexseal
npm.cmd login
npm.cmd publish --workspace=@annexseal/core --access public
npm.cmd publish --workspace=annexseal --access public
```

- Tag release `v1.0.0` on GitHub (`git tag v1.0.0 && git push --tags`) and tick **"Publish this Action to the GitHub Marketplace"** using `action/action.yml`!
- The weekly `.github/workflows/update-kev-feed.yml` cron automatically refreshes the offline CISA KEV snapshot every Monday with zero manual maintenance.
