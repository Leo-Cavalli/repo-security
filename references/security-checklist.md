# Repo Security — Reference Checklist (OWASP Web, OWASP LLM & Supply Chain)

> Loaded on demand when running deep audits, STRIDE Threat Modeling, or generating `security-fitness.test.ts`.

---

## 1. Princípio de Kerckhoffs (Open Standards vs. Private Secrets)
- **Public / Reusable (belongs in this skill):** OWASP rules, HMAC-SHA256 verification patterns, header templates, static scanners, fitness test templates.
- **Private / Project-Only (NEVER put in public skills):** cryptographic keys/secrets (`.env`), real allowlists (`.arch-security.json` in private repos), open vulnerability reports (`.arch-security/` MUST stay in `.gitignore`), anti-fraud thresholds, and production WAF/infra topology.

---

## 2. OWASP Top 10 Web — High-Signal Checks for AI-Generated Apps

1. **A01 — Broken Access Control (IDOR & Multi-Tenant Isolation)**
   - Every private API route must call an authoritative server-side auth check (e.g., `supabase.auth.getUser()`, server session verification) — never rely solely on `middleware.ts`.
   - Every DB query on tenant tables must scope by authenticated `userId`/`tenantId` **and** enforce PostgreSQL Row-Level Security (RLS) when available.
2. **A03 — Injection (SQL, XSS, CSV Formula, ReDoS)**
   - Ban `sql.raw()`, `eval()`, `new Function()`, `.innerHTML =`, and unaudited `dangerouslySetInnerHTML`.
   - Escape HTML (`& < > " '`) in any server/client generated HTML or printable PDF report.
   - Neutralize CSV Formula Injection (prefix cells starting with `= + - @ \t \r` with `'`).
   - Never pass untrusted input into `new RegExp(...)` without strict allowlist validation (e.g., `/^[a-zA-Z0-9_-]{1,64}$/`).
3. **A05 — Security Misconfiguration**
   - Configure HTTP Security Headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Strict-Transport-Security`, `Content-Security-Policy`, `Permissions-Policy`).
   - Add `Cache-Control: no-store` on sensitive API responses.
   - Set `secure: process.env.NODE_ENV === 'production'` and `sameSite: 'lax'|'strict'` on cookies.
4. **A08 — Software & Data Integrity Failures (Webhooks & Uploads)**
   - External webhooks (Stripe, RevenueCat, GitHub, etc.) MUST validate cryptographic HMAC signatures using constant-time comparison (`crypto.timingSafeEqual`) + replay timestamp window (e.g., 300s).
   - File uploads MUST enforce strict size caps (`.max(...)`), validate binary **magic bytes** (JPEG `FF D8 FF`, PNG `89 50 4E 47`, WebP `RIFF....WEBP`, PDF `%PDF-`), and bound archive decompression (anti-ZIP-bomb).

---

## 3. OWASP Top 10 for LLM Applications (AI Features)

1. **LLM01 — Prompt Injection:** Wrap untrusted user text/receipts in explicit delimiters (`<untrusted_user_input>...</untrusted_user_input>`) and instruct the system prompt to treat inner content strictly as untrusted data.
2. **LLM02 — Insecure Output Handling:** Always parse LLM outputs through strict schemas (Zod) with bounded array lengths (e.g., `.max(20)`) and require human confirmation before financial/destructive writes.
3. **LLM04 — Model Denial of Service:** Cap prompt length (`.max(4000)`), upload size (`.max(10_000_000)`), and enforce per-tenant quota / rate limits before calling paid LLM APIs.

---

## 4. Supply Chain & Zero-Slop-Squatting Policy

Before installing any new `npm` / `pip` package suggested by an AI agent:
1. **Native-First Check:** Can this be solved in < 150 lines with standard runtime APIs (`node:crypto`, `node:zlib`, `Intl`, Web APIs)? If yes, avoid adding a dependency.
2. **Existence & Reputation Check:** Verify the package exists on the official registry, has legitimate maintainers, and is not a hallucinated/typosquatted name (*slop-squatting*).
3. **Install Scripts Check:** Audit unexpected `preinstall` / `postinstall` hooks and keep framework versions above known CVE baselines.

---

## 5. Starter Template: `security-fitness.test.ts` (Vitest)

```ts
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT_DIR = path.resolve(__dirname, '../../..');
const API_DIR = path.join(ROOT_DIR, 'src/app/api');
const PUBLIC_ALLOWLIST = new Set(['webhooks/billing/route.ts']);

describe('Security Harness', () => {
  it('enforces server-side authentication on all private API routes', () => {
    // Walk API_DIR and assert every route.ts not in PUBLIC_ALLOWLIST calls your auth helper
    expect(fs.existsSync(API_DIR)).toBe(true);
  });
});
```
