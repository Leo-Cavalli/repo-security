# Repo Security — Reference Checklist (OWASP Web, Auth/MFA NIST 800-63B, OWASP API4, OWASP LLM & Supply Chain)

> Loaded on demand when running deep audits, STRIDE Threat Modeling, or generating `security-fitness.test.ts`.

---

## 1. Princípio de Kerckhoffs (Open Standards vs. Private Secrets)
- **Public / Reusable (belongs in this skill):** OWASP rules, NIST 800-63B auth standards, OWASP API4 containment patterns, HMAC-SHA256 verification patterns, header templates, static scanners, fitness test templates.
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

## 3. Strong Authentication & Session Hardening (NIST SP 800-63B Rev. 4 / W3C WebAuthn)

1. **Delegate Password Storage & MFA:** Never roll custom password hashing (`MD5`/`SHA-1` forbidden; use `Argon2id`/`scrypt` or delegate to an audited identity provider). Support **MFA (`AAL2`)** via **TOTP (RFC 6238)** or phishing-resistant **Passkeys / WebAuthn (FIDO2)** cryptographically bound to the exact RP origin/domain.
2. **Refresh Token Rotation (RTR) & Reuse Detection:** Keep access tokens short-lived (e.g., 5–15 min). Issue single-use refresh tokens stored in `HttpOnly; Secure; SameSite` cookies; if a previously rotated token is replayed, revoke the entire token family immediately.
3. **Step-Up Authentication (`AAL2`):** Require recent second-factor verification before high-risk mutations (email/password/MFA change, large financial transfers, mass export, or account/tenant deletion).
4. **Anti-Enumeration & Breach Screening:** Return generic login/reset error messages and check new passwords against breached-password corpuses (NIST 800-63B) rather than arbitrary composition rules.

---

## 4. Post-Login Compromised-Account Containment (OWASP API4:2023)

Assume an attacker can hijack a valid session and rotate IPs freely via VPNs/residential proxies:
1. **Identity-Keyed Rate Limiting (Not Just IP):** Key Token Bucket / Sliding Window limiters by **`userId` / `tenantId`** (returning `HTTP 429` + `Retry-After`) — IP-only limits fail against VPN rotation and shared NATs.
2. **Concurrency Limiter on Heavy Endpoints:** Cap in-flight parallel requests per `userId` (e.g., 1–2 concurrent imports/exports/AI scans) so a single compromised account cannot exhaust worker pools or database connections.
3. **Tenant Write & Budget Quotas:** Enforce daily/hourly ceilings on bulk mutations, file imports, exports, and paid external API/LLM calls, plus strict Zod array/payload `.max(...)` caps.
4. **Database Ceiling (`statement_timeout`):** Configure `statement_timeout` (e.g., 10s–15s) on the PostgreSQL client/pool and enforce mandatory pagination caps (`limit <= 100`) on list/export queries.
5. **Session Kill Switch & Audit Trail:** Provide server-side session revocation ("Sign out all devices") and emit structured security logs (`userId`, `route`, `status`, `quotaExceeded`) without leaking PII/secrets.

---

## 5. OWASP Top 10 for LLM Applications (AI Features)

1. **LLM01 — Prompt Injection:** Wrap untrusted user text/receipts in explicit delimiters (`<untrusted_user_input>...</untrusted_user_input>`) and instruct the system prompt to treat inner content strictly as untrusted data.
2. **LLM02 — Insecure Output Handling:** Always parse LLM outputs through strict schemas (Zod) with bounded array lengths (e.g., `.max(20)`) and require human confirmation before financial/destructive writes.
3. **LLM04 — Model Denial of Service:** Cap prompt length (`.max(4000)`), upload size (`.max(10_000_000)`), and enforce per-tenant quota / rate limits before calling paid LLM APIs.

---

## 6. Supply Chain & Zero-Slop-Squatting Policy

Before installing any new `npm` / `pip` package suggested by an AI agent:
1. **Native-First Check:** Can this be solved in < 150 lines with standard runtime APIs (`node:crypto`, `node:zlib`, `Intl`, Web APIs)? If yes, avoid adding a dependency.
2. **Existence & Reputation Check:** Verify the package exists on the official registry, has legitimate maintainers, and is not a hallucinated/typosquatted name (*slop-squatting*).
3. **Install Scripts Check:** Audit unexpected `preinstall` / `postinstall` hooks and keep framework versions above known CVE baselines.

---

## 7. Starter Template: `security-fitness.test.ts` (Vitest)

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
