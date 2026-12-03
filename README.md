# 🛡️ Repo Security — Autonomous Cybersecurity Auditor & STRIDE Threat Modeling (`repo-security` v1.2.0)

> 🇺🇸 **English** | [🇧🇷 Leia em Português](./README.pt-BR.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Version: 1.2.0](https://img.shields.io/badge/Version-1.2.0-cyan.svg)](./package.json)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-emerald.svg)](#)
[![On-Demand Invocation](https://img.shields.io/badge/Trigger-Explicit_Only-amber.svg)](./SKILL.md)
[![5-Skill Ecosystem](https://img.shields.io/badge/Ecosystem-architect_%2B_builder_%2B_visualizer_%2B_refactor_%2B_security-purple.svg)](https://github.com/Leo-Cavalli/repo-visualizer)

**Catch AI-generated security bugs deterministically before production — with 100% standalone autonomy.**  
`repo-security` is a **zero-dependency Open Source Cybersecurity Skill** for AI Agents (`disable-model-invocation: true` — triggered explicitly for STRIDE Threat Modeling, pre-deploy audits, and Security Harness generation).

Following **Kerckhoffs's Principle**, the public skill holds **only universal security standards** (OWASP Top 10, OWASP LLM Top 10, Supply Chain / Zero-Slop-Squatting), while all project-specific allowlists and secrets stay private in `.arch-security.json` / `.env` and reports stay git-ignored in `.arch-security/`.

---

## 🔍 8 Deterministic Static Scanners (0 LLM Tokens)

`scripts/check_security.cjs` audits any codebase without external npm dependencies:
1. **API Auth Boundary (`P0` · OWASP A01):** detects private API routes missing authoritative server-side authentication (respecting `publicRoutes` in `.arch-security.json`).
2. **Secrets & Webhook Cryptography (`P0` · OWASP A02/A08):** flags hardcoded credentials and non-constant-time (`===`) webhook signature comparisons instead of HMAC-SHA256 + `crypto.timingSafeEqual`.
3. **Dangerous Sinks (`P0`/`P1` · OWASP A03):** flags `eval()`, `new Function()`, `sql.raw()`, `.innerHTML =`, and unaudited `dangerouslySetInnerHTML`.
4. **HTTP Security Headers & Cookies (`P1`/`P2` · OWASP A05):** verifies `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`, `Referrer-Policy`, `Cache-Control: no-store`, and `secure` cookie flags.
5. **Uploads & Dynamic RegExp ReDoS (`P1` · OWASP A03/A04):** detects unbounded upload/base64 Zod schemas missing `.max()` and dynamic `new RegExp(...)` without strict allowlists.
6. **LLM / AI Safety (`P2` · OWASP LLM01):** checks `generateObject` / `generateText` prompts for untrusted-input delimiters and anti-prompt-injection guardrails.
7. **Supply Chain & Artifact Hygiene (`P1`/`P2` · OWASP A06):** verifies `.arch-security/` is listed in `.gitignore` and flags lifecycle install scripts (`preinstall`/`postinstall`).
8. **Post-Login Containment & Auth Crypto (`P0`/`P2` · OWASP API4:2023 / NIST SP 800-63B):** flags weak password hashing (`MD5`/`SHA-1`), heavy authenticated API routes (`import`, `export`, `ai`, `scan`, `upload`, `bulk`, `pdf`) missing per-user rate limit / concurrency / quota guards, and DB clients initialized without `statement_timeout`.

---

## 🤖 100% Standalone + CLI Agentic Nudge (`[NEXT_ACTION_HINT]`)

Every run emits two self-contained files plus an explicit CLI hint on `stdout`:
- `.arch-security/security-manifest.json` — machine-readable findings (`P0`–`P3`, OWASP ref, Wave `W1`/`W2`)
- `.arch-security/remediation-prompt.md` — ready-to-execute remediation brief for **any AI CLI** (Antigravity, Claude Code, Cursor, Codex, Gemini CLI)
- **`[NEXT_ACTION_HINT]`** on `stdout` — notifies the AI agent whether to hand off to `repo-refactor` (if installed) or proceed autonomously using `.arch-security/remediation-prompt.md` after user confirmation.

---

## 🚀 Installation

### Option 1: Via `npx skills` (Recommended)
```bash
npx skills add Leo-Cavalli/repo-security
```

### Option 2: Via `git clone`
```bash
# Google Antigravity / Cursor / Windsurf / standard .agents
git clone https://github.com/Leo-Cavalli/repo-security.git ~/.agents/skills/repo-security

# Gemini CLI
git clone https://github.com/Leo-Cavalli/repo-security.git ~/.gemini/skills/repo-security
```

---

## 💻 CLI Usage (`v1.2.0`)

```bash
# Run deterministic audit with Risk Score (1-5)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /path/to/repo --lang en

# Fast pre-commit / CI mode (git-changed files only + exit code 1 on P0/P1)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /path/to/repo --changed --fail-on P1

# Machine-readable JSON output for CI
node ~/.agents/skills/repo-security/scripts/check_security.cjs /path/to/repo --json

# Dry run (no files written; justified suppressions supported via `ignoredFindings` in `.arch-security.json`)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /path/to/repo --dry-run
```

---

## 🤝 The 5-Skill AI Engineering Ecosystem

Works **100% standalone** or combined with:
1. **[`repo-architect`](https://github.com/Leo-Cavalli/repo-architect)** — Preventive Clean Architecture, Deep Modules, `.arch-fitness.json`, `i18n` & lightweight `Security by Design`
2. **[`repo-builder`](https://github.com/Leo-Cavalli/repo-builder)** — Write-time `@arch:*` annotations for up to 90% token savings
3. **[`repo-visualizer`](https://github.com/Leo-Cavalli/repo-visualizer)** — Bilingual C4/ERD/UML/arc42 Dashboard + Standalone LLM Prompt Builder
4. **[`repo-refactor`](https://github.com/Leo-Cavalli/repo-refactor)** — On-demand safe surgical refactoring (automatically absorbs `security-manifest.json` into Wave 1)
5. **`repo-security`** — On-demand OWASP/LLM/Supply-Chain auditor, STRIDE Threat Modeling & Standalone Remediation Prompt

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](./LICENSE).
