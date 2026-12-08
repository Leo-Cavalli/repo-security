#!/usr/bin/env node
/**
 * Repo Security — Deterministic Zero-Dependency Cybersecurity Auditor (0 LLM Tokens)
 * Scans OWASP Web, OWASP LLM, Uploads/ReDoS, Secrets/Webhooks, Security Headers & Supply Chain.
 * Emits `.arch-security/security-manifest.json`, `.arch-security/remediation-prompt.md`,
 * and an explicit `[NEXT_ACTION_HINT]` nudge on stdout so any AI CLI can act autonomously
 * with or without `repo-refactor`.
 *
 * Usage:
 *   node check_security.cjs <repoPath> [--json] [--lang en|pt-BR] [--dry-run]
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const IGNORE_DIRS = new Set([
  'node_modules', '.next', '.git', 'dist', 'build', 'out',
  '.arch-visualizer', '.arch-security', 'coverage', 'android', 'ios', 'drizzle'
]);

const CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const SENSITIVE_PATH_RE = /(auth|billing|webhook|middleware|security|crypto|payment|schema|session|token)/i;

function getGitChangedFiles(absRepo) {
  try {
    const out = execFileSync('git', ['status', '--porcelain'], {
      cwd: absRepo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    });
    const changed = new Set();
    for (const line of out.split(/\r?\n/)) {
      if (!line.trim()) continue;
      let filePart = line.slice(3).trim();
      if (filePart.includes(' -> ')) filePart = filePart.split(' -> ').pop().trim();
      filePart = norm(filePart.replace(/^"|"$/g, ''));
      if (filePart) changed.add(filePart);
    }
    return changed;
  } catch {
    return null;
  }
}

function computeRiskScore(summary, scannedRelPaths) {
  if (summary.p0 > 0) return 5;
  const sensitiveCount = scannedRelPaths.filter((p) => SENSITIVE_PATH_RE.test(p)).length;
  let score = 1;
  if (summary.p1 > 0) score = Math.max(score, 4);
  else if (summary.p2 > 0) score = Math.max(score, 2);
  if (sensitiveCount >= 3 || scannedRelPaths.length >= 20) score = Math.min(5, Math.max(score, 3));
  else if (sensitiveCount >= 1) score = Math.min(5, Math.max(score, 2));
  return score;
}

function applyIgnoredFindings(findings, ignoredList) {
  if (!Array.isArray(ignoredList) || ignoredList.length === 0) return { kept: findings, suppressed: 0 };
  let suppressed = 0;
  const kept = findings.filter((f) => {
    const matched = ignoredList.some((ig) => {
      if (!ig || !ig.reason) return false;
      const fileOk = !ig.file || norm(ig.file) === f.file;
      const catOk = !ig.category || String(f.category).toLowerCase().includes(String(ig.category).toLowerCase());
      const msgOk = !ig.messageContains || String(f.message).includes(ig.messageContains);
      return fileOk && catOk && msgOk;
    });
    if (matched) suppressed++;
    return !matched;
  });
  return { kept, suppressed };
}

function norm(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function isTestFile(relPath) {
  return /(^|\/)(__tests__|tests|test)\/|\.(test|spec)\.[jt]sx?$/i.test(relPath);
}

function walkFiles(rootDir, currentDir = rootDir, acc = []) {
  if (!fs.existsSync(currentDir)) return acc;
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        walkFiles(rootDir, path.join(currentDir, entry.name), acc);
      }
    } else if (CODE_EXTS.has(path.extname(entry.name))) {
      const full = path.join(currentDir, entry.name);
      acc.push({ full, rel: norm(path.relative(rootDir, full)) });
    }
  }
  return acc;
}

function findLineNumber(content, regexOrText) {
  const idx = typeof regexOrText === 'string'
    ? content.indexOf(regexOrText)
    : content.search(regexOrText);
  if (idx < 0) return 1;
  return content.slice(0, idx).split('\n').length;
}

function loadSecurityConfig(absRepo) {
  const cfgPath = path.join(absRepo, '.arch-security.json');
  const defaults = {
    authPattern: null,
    rateLimitPattern: null,
    apiDir: 'src/app/api',
    publicRoutes: [],
    auditedSinks: [],
    requireSecurityHeaders: true,
    requirePostLoginContainment: true
  };
  if (!fs.existsSync(cfgPath)) return { config: defaults, hasConfig: false };
  try {
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    return { config: { ...defaults, ...raw }, hasConfig: true };
  } catch {
    return { config: defaults, hasConfig: false };
  }
}

function auditSecurity(absRepo, options = {}) {
  const { config, hasConfig } = loadSecurityConfig(absRepo);
  const allFiles = walkFiles(absRepo);
  const changedSet = options.changedOnly ? getGitChangedFiles(absRepo) : null;
  const prodFiles = allFiles.filter((f) => !isTestFile(f.rel) && (!changedSet || changedSet.has(f.rel)));
  const findings = [];

  const push = (item) => {
    findings.push({
      id: `SEC-${String(findings.length + 1).padStart(3, '0')}`,
      severity: item.severity,
      wave: item.severity === 'P0' || item.severity === 'P1' ? 1 : 2,
      waveId: item.severity === 'P0' || item.severity === 'P1' ? 'W1' : 'W2',
      category: item.category,
      owaspRef: item.owaspRef,
      file: item.file,
      line: item.line || 1,
      message: item.message,
      remediation: item.remediation
    });
  };

  // 1. API Auth Boundary (OWASP A01)
  const apiPrefix = norm(config.apiDir).replace(/\/$/, '') + '/';
  const publicSet = new Set((config.publicRoutes || []).map(norm));
  const fallbackAuthRe = /\b(requireAuthenticatedTenant|getServerSession|getUser|requireAuth|verifyJwt|authenticateRequest)\s*\(/;

  for (const f of prodFiles) {
    if (!f.rel.startsWith(apiPrefix) || !/route\.[jt]sx?$/.test(f.rel)) continue;
    const relFromApi = f.rel.slice(apiPrefix.length);
    if (publicSet.has(relFromApi) || publicSet.has(f.rel)) continue;
    const content = fs.readFileSync(f.full, 'utf8');
    const hasAuth = config.authPattern
      ? content.includes(config.authPattern)
      : fallbackAuthRe.test(content);
    if (!hasAuth) {
      push({
        severity: 'P0',
        category: 'API Auth Boundary',
        owaspRef: 'OWASP A01: Broken Access Control',
        file: f.rel,
        line: 1,
        message: `Private API route missing authoritative server-side auth check (${config.authPattern || 'auth helper'}).`,
        remediation: `Call ${config.authPattern || 'your server-side auth guard'} before reading/mutating data, or explicitly allowlist in .arch-security.json if intentionally public.`
      });
    }
  }

  // 2. Hardcoded Secrets & Weak Webhook Comparison (OWASP A02 / A08)
  const secretPatterns = [
    { name: 'Stripe Live Key', re: /\bsk_live_[A-Za-z0-9]{12,}/ },
    { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{30,}/ },
    { name: 'GitHub Token', re: /\bghp_[A-Za-z0-9]{20,}/ },
    { name: 'Private Key PEM', re: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/ }
  ];
  const weakSigRe = /\b(signatureHeader|webhookSecret|stripeSignature)\s*===\s*/;

  for (const f of prodFiles) {
    const content = fs.readFileSync(f.full, 'utf8');
    for (const sp of secretPatterns) {
      if (sp.re.test(content)) {
        push({
          severity: 'P0',
          category: 'Hardcoded Secret',
          owaspRef: 'OWASP A02: Cryptographic Failures',
          file: f.rel,
          line: findLineNumber(content, sp.re),
          message: `Possible hardcoded secret detected (${sp.name}).`,
          remediation: 'Revoke the exposed credential immediately and move it to environment variables (.env).'
        });
      }
    }
    if (weakSigRe.test(content)) {
      push({
        severity: 'P0',
        category: 'Webhook Cryptography',
        owaspRef: 'OWASP A08: Software & Data Integrity Failures',
        file: f.rel,
        line: findLineNumber(content, weakSigRe),
        message: 'Non-constant-time comparison (===) detected on webhook signature or secret.',
        remediation: 'Use HMAC-SHA256 + crypto.timingSafeEqual() and validate replay timestamp tolerance.'
      });
    }
  }

  // 3. Dangerous Sinks (OWASP A03)
  const auditedSinks = Array.isArray(config.auditedSinks) ? config.auditedSinks : [];
  const sinkRules = [
    { name: 'eval()', re: /\beval\s*\(/, severity: 'P0' },
    { name: 'new Function()', re: /\bnew\s+Function\s*\(/, severity: 'P0' },
    { name: 'sql.raw()', re: /\bsql\.raw\s*\(/, severity: 'P0' },
    { name: 'dangerouslySetInnerHTML', re: /\bdangerouslySetInnerHTML\b/, severity: 'P1' },
    { name: '.innerHTML =', re: /\.innerHTML\s*=/, severity: 'P1' }
  ];

  for (const f of prodFiles) {
    let content = fs.readFileSync(f.full, 'utf8');
    for (const sink of auditedSinks) {
      if (norm(sink.file) === f.rel && sink.pattern) {
        content = content.split(sink.pattern).join('');
      }
    }
    for (const rule of sinkRules) {
      if (rule.re.test(content)) {
        push({
          severity: rule.severity,
          category: 'Dangerous Sink',
          owaspRef: 'OWASP A03: Injection / XSS',
          file: f.rel,
          line: findLineNumber(content, rule.re),
          message: `Dangerous sink '${rule.name}' detected in production code.`,
          remediation: `Eliminate '${rule.name}' or sanitize strictly and register an audited exception in .arch-security.json.`
        });
      }
    }
  }

  // 4. HTTP Security Headers & Cookies (OWASP A05)
  const nextConfigFile = ['next.config.ts', 'next.config.mjs', 'next.config.js']
    .map((name) => path.join(absRepo, name))
    .find((p) => fs.existsSync(p));

  if (nextConfigFile && config.requireSecurityHeaders !== false && (!changedSet || changedSet.has(norm(path.relative(absRepo, nextConfigFile))))) {
    const cfgText = fs.readFileSync(nextConfigFile, 'utf8');
    const relCfg = norm(path.relative(absRepo, nextConfigFile));
    const required = [
      'X-Frame-Options',
      'X-Content-Type-Options',
      'Referrer-Policy',
      'Strict-Transport-Security',
      'Content-Security-Policy',
      'no-store'
    ];
    const missing = required.filter((h) => !cfgText.includes(h));
      if (missing.length > 0) {
        push({
          severity: 'P1',
          category: 'HTTP Security Headers',
          owaspRef: 'OWASP A05: Security Misconfiguration',
          file: relCfg,
          line: 1,
          message: `Missing recommended HTTP security headers/directives: ${missing.join(', ')}.`,
          remediation: 'Add headers() in next.config.* enforcing CSP, X-Frame-Options, HSTS, nosniff, Referrer-Policy, and Cache-Control: no-store on /api/:path*.'
        });
      }
      if (cfgText.includes("'unsafe-eval'") && !/NODE_ENV\s*!==\s*['"]production['"]|isDev\b/.test(cfgText)) {
        push({
          severity: 'P2',
          category: 'Permissive CSP (unsafe-eval)',
          owaspRef: 'OWASP A05: Security Misconfiguration',
          file: relCfg,
          line: findLineNumber(cfgText, "'unsafe-eval'"),
          message: "Content-Security-Policy enables `'unsafe-eval'` unconditionally in production.",
          remediation: "Restrict `'unsafe-eval'` to `process.env.NODE_ENV !== 'production'` (Next.js dev HMR) so production CSP blocks dynamic JS evaluation."
        });
      }
    }

  for (const f of prodFiles) {
    if (!f.rel.startsWith(apiPrefix)) continue;
    const content = fs.readFileSync(f.full, 'utf8');
    if (content.includes('cookies.set(') && !/secure\s*:/.test(content)) {
      push({
        severity: 'P2',
        category: 'Cookie Hardening',
        owaspRef: 'OWASP A05: Security Misconfiguration',
        file: f.rel,
        line: findLineNumber(content, 'cookies.set('),
        message: 'Cookie set without explicit `secure` attribute.',
        remediation: "Set `secure: process.env.NODE_ENV === 'production'` on cookie options."
      });
    }
  }

  // 5. Unbounded Uploads & Dynamic ReDoS (OWASP A03 / A04)
  const unboundedUploadRe = /(fileBase64|base64|fileContent)\s*:\s*z\.string\(\)(?![^,\n}]*\.max\()/;
  const dynamicRegexRe = /new\s+RegExp\s*\(\s*`[^`]*\$\{/;

  for (const f of prodFiles) {
    const content = fs.readFileSync(f.full, 'utf8');
    if (f.rel.startsWith(apiPrefix) && unboundedUploadRe.test(content)) {
      push({
        severity: 'P1',
        category: 'Unbounded Upload',
        owaspRef: 'OWASP A04: Insecure Design (DoS)',
        file: f.rel,
        line: findLineNumber(content, unboundedUploadRe),
        message: 'Upload/base64 Zod string field lacks an explicit `.max(...)` size cap.',
        remediation: 'Add `.max(...)` and binary magic-byte verification before processing uploaded files.'
      });
    }
    if (dynamicRegexRe.test(content) && !/(SAFE_[A-Z_]+_RE|escapeRegExp|\/\^\[a-zA-Z0-9)/.test(content)) {
      push({
        severity: 'P1',
        category: 'Dynamic RegExp (ReDoS)',
        owaspRef: 'OWASP A03: Injection / ReDoS',
        file: f.rel,
        line: findLineNumber(content, dynamicRegexRe),
        message: 'Dynamic `new RegExp(...)` built with template interpolation without visible allowlist guard.',
        remediation: 'Validate interpolated input against a strict allowlist (e.g., /^[a-zA-Z0-9_-]{1,64}$/) or escape RegExp metacharacters.'
      });
    }
  }

  // 6. LLM Prompt Injection Guardrails (OWASP LLM01)
  for (const f of prodFiles) {
    const content = fs.readFileSync(f.full, 'utf8');
    if (/\b(generateObject|generateText)\s*\(/.test(content) && /\bprompt\s*:/.test(content)) {
      if (!/untrusted|PROMPT_INJECTION/i.test(content)) {
        push({
          severity: 'P2',
          category: 'LLM Prompt Injection',
          owaspRef: 'OWASP LLM01: Prompt Injection',
          file: f.rel,
          line: findLineNumber(content, /\b(generateObject|generateText)\s*\(/),
          message: 'LLM invocation passes `prompt:` without explicit untrusted-input delimiter or anti-injection guardrail.',
          remediation: 'Wrap user input in `<untrusted_user_input>...</untrusted_user_input>` and instruct the system prompt to treat inner content strictly as untrusted data.'
        });
      }
    }
  }

  // 7. Supply Chain & .gitignore Hygiene (OWASP A06)
  const gitignorePath = path.join(absRepo, '.gitignore');
  const gitignoreText = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
  const gitignoreSafe = /\.arch-security\/?/.test(gitignoreText);
  if (!gitignoreSafe) {
    push({
      severity: 'P1',
      category: 'Artifact Hygiene',
      owaspRef: 'Kerckhoffs Principle / Secret Exposure',
      file: '.gitignore',
      line: 1,
      message: '`.arch-security/` is not ignored in `.gitignore` — open vulnerability manifests could be committed accidentally.',
      remediation: 'Add `/.arch-security/` to `.gitignore` so security scan reports remain local.'
    });
  }

  const pkgPath = path.join(absRepo, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const scripts = pkg.scripts || {};
      if (scripts.postinstall || scripts.preinstall) {
        push({
          severity: 'P2',
          category: 'Supply Chain',
          owaspRef: 'OWASP A06: Vulnerable Components',
          file: 'package.json',
          line: 1,
          message: 'Lifecycle install script (`preinstall`/`postinstall`) present in package.json — verify it is intentional.',
          remediation: 'Audit install lifecycle scripts carefully and prefer explicit build steps.'
        });
      }
    } catch {}
  }

  // 8. Post-Login Resource Containment & Auth Cryptography (OWASP API4:2023 / NIST SP 800-63B)
  const weakPwdHashRe = /createHash\s*\(\s*['"](md5|sha1)['"]\s*\)/i;
  const heavyRoutePathRe = /(import|export|\/ai\/|scan|upload|batch|bulk|report|pdf|generate)/i;
  const heavyRouteBodyRe = /\b(generateObject|generateText|parseStatement|exportTransactions|bulkCreate|insertMany)\b/;
  const defaultRateLimitRe = /\b(rateLimit|checkRateLimit|enforceRateLimit|consumeRateLimit|withRateLimit|withConcurrencyLimit|acquireSlot|concurrencyLimit|checkQuota|enforceQuota|ratelimit|Ratelimit|limiter)\b/i;
  const dbInitPathRe = /(^|\/)(db|database|postgres|prisma)(\/index)?\.[jt]sx?$/i;

  for (const f of prodFiles) {
    const content = fs.readFileSync(f.full, 'utf8');

    // 8a. Weak password hashing (NIST SP 800-63B / OWASP A02)
    if (weakPwdHashRe.test(content) && /\bpassword\b/i.test(content)) {
      push({
        severity: 'P0',
        category: 'Weak Password Cryptography',
        owaspRef: 'OWASP A02 / NIST SP 800-63B',
        file: f.rel,
        line: findLineNumber(content, weakPwdHashRe),
        message: 'Weak hash algorithm (MD5/SHA-1) detected in password-handling code.',
        remediation: 'Use Argon2id, scrypt, or delegate authentication to a modern audited identity provider.'
      });
    }

    if (config.requirePostLoginContainment !== false) {
      // 8b. Heavy private API routes missing per-user rate limit / concurrency containment (OWASP API4)
      if (f.rel.startsWith(apiPrefix) && /route\.[jt]sx?$/.test(f.rel)) {
        const relFromApi = f.rel.slice(apiPrefix.length);
        if (!publicSet.has(relFromApi) && !publicSet.has(f.rel)) {
          const isHeavy = heavyRoutePathRe.test(f.rel) || heavyRouteBodyRe.test(content);
          if (isHeavy) {
            const hasContainment = config.rateLimitPattern
              ? content.includes(config.rateLimitPattern)
              : defaultRateLimitRe.test(content);
            if (!hasContainment) {
              push({
                severity: 'P2',
                category: 'Post-Login Containment (OWASP API4)',
                owaspRef: 'OWASP API4:2023 — Unrestricted Resource Consumption',
                file: f.rel,
                line: 1,
                message: 'Heavy/expensive authenticated API route lacks visible per-user rate limit, concurrency cap, or quota guard.',
                remediation: 'Enforce a per-userId Token Bucket + Concurrency Limiter (HTTP 429 + Retry-After) so a compromised account cannot exhaust CPU, DB, or LLM budgets.'
              });
            }
          }
        }
      }

      // 8c. DB pool/client missing statement_timeout / query_timeout (OWASP API4)
      if (dbInitPathRe.test(f.rel) && /\b(postgres\s*\(|new\s+Pool\s*\()/.test(content)) {
        if (!/(statement_timeout|query_timeout)/i.test(content)) {
          push({
            severity: 'P2',
            category: 'DB Timeout Containment (OWASP API4)',
            owaspRef: 'OWASP API4:2023 — Unrestricted Resource Consumption',
            file: f.rel,
            line: findLineNumber(content, /\b(postgres\s*\(|new\s+Pool\s*\()/),
            message: 'Database client initialization lacks an explicit `statement_timeout` or `query_timeout` ceiling.',
            remediation: 'Configure PostgreSQL `statement_timeout` (e.g., 10s–15s) on the DB client/pool to bound runaway queries.'
          });
        }
      }

      // 8d. Large upload/import API routes calling raw request.json() without pre-parse byte cap (OWASP API4)
      if (f.rel.startsWith(apiPrefix) && /route\.[jt]sx?$/.test(f.rel)) {
        const isLargeUploadRoute = /(upload|scan|import)/i.test(f.rel) || /\bfileBase64\b/.test(content);
        if (isLargeUploadRoute && /\brequest\.json\s*\(/.test(content)) {
          if (!/(content-length|readBoundedJsonBody|maxBytes|byteLength)/i.test(content)) {
            push({
              severity: 'P2',
              category: 'Unbounded JSON Parse (OWASP API4)',
              owaspRef: 'OWASP API4:2023 — Pre-Parse Memory Exhaustion',
              file: f.rel,
              line: findLineNumber(content, /\brequest\.json\s*\(/),
              message: 'Upload/import route calls `request.json()` without checking `content-length` or bounding raw body bytes first.',
              remediation: 'Check `content-length` and cap raw body byte length (returning HTTP 413) before calling `JSON.parse()`, as Zod `.max()` only runs after V8 heap allocation.'
            });
          }
        }
      }
    }

    // 8e. Direct ORM Repository missing multi-tenant filter (Anti-"RLS Theater" when using direct DATABASE_URL)
    if (/\.(repository|repo)\.[jt]s$/i.test(f.rel) && /\b(drizzle-orm|@prisma\/client)\b/.test(content)) {
      if (!/(userId|user_id|tenantId|tenant_id|organizationId|org_id)/i.test(content)) {
        push({
          severity: 'P1',
          category: 'ORM Tenant Isolation (Anti-RLS Bypass)',
          owaspRef: 'OWASP A01: Broken Access Control',
          file: f.rel,
          line: 1,
          message: 'Direct ORM repository has no visible tenant filter (`userId` / `tenantId`). Direct DB connections (`postgres` role) bypass Supabase/PostgreSQL RLS by default.',
          remediation: 'Scope every tenant query explicitly by `userId`/`tenantId` (or add a justified exception in `.arch-security.json` if this table is intentionally global).'
        });
      }
    }
  }

  const { kept: filteredFindings, suppressed: suppressedCount } = applyIgnoredFindings(findings, config.ignoredFindings);

  const summary = {
    total: filteredFindings.length,
    p0: filteredFindings.filter((f) => f.severity === 'P0').length,
    p1: filteredFindings.filter((f) => f.severity === 'P1').length,
    p2: filteredFindings.filter((f) => f.severity === 'P2').length,
    p3: filteredFindings.filter((f) => f.severity === 'P3').length
  };
  const riskScore = computeRiskScore(summary, prodFiles.map((f) => f.rel));

  return {
    schemaVersion: '1.2.2',
    generator: 'repo-security v1.2.2',
    generatedAt: new Date().toISOString(),
    repoName: path.basename(absRepo),
    repoPath: absRepo,
    changedOnly: Boolean(changedSet),
    hasSecurityConfig: hasConfig,
    gitignoreSafe,
    scannedFiles: prodFiles.length,
    suppressedCount,
    riskScore,
    summary,
    findings: filteredFindings
  };
}

function buildStandalonePrompt(manifest, lang) {
  const isPt = lang === 'pt-BR';
  const lines = [
    isPt
      ? `# 🛡️ Plano Standalone de Remediação de Segurança — ${manifest.repoName}`
      : `# 🛡️ Standalone Security Remediation Prompt — ${manifest.repoName}`,
    '',
    isPt
      ? `> Gerado automaticamente por \`${manifest.generator}\` em ${manifest.generatedAt}.`
      : `> Automatically generated by \`${manifest.generator}\` at ${manifest.generatedAt}.`,
    isPt
      ? `> **Placar:** ${manifest.summary.p0} P0 | ${manifest.summary.p1} P1 | ${manifest.summary.p2} P2 | ${manifest.summary.p3} P3 (${manifest.scannedFiles} arquivos auditados).`
      : `> **Scorecard:** ${manifest.summary.p0} P0 | ${manifest.summary.p1} P1 | ${manifest.summary.p2} P2 | ${manifest.summary.p3} P3 (${manifest.scannedFiles} files audited).`,
    ''
  ];

  if (manifest.findings.length === 0) {
    lines.push(
      isPt
        ? '✅ Nenhum achado estático aberto! Mantenha as travas ativas no `security-fitness.test.ts` e revise o Threat Model STRIDE antes da próxima feature sensível.'
        : '✅ Zero open static findings! Keep your `security-fitness.test.ts` active and run a STRIDE Threat Model before the next sensitive feature.'
    );
    return lines.join('\n');
  }

  lines.push(isPt ? '## Protocolo de Execução Segura (Modo Autônomo)' : '## Safe Execution Protocol (Standalone Mode)');
  lines.push(
    isPt
      ? '1. **Peça aprovação ao desenvolvedor** antes de alterar rotas públicas, schemas ou autenticação.\n2. Para cada item **P0** e **P1**, escreva primeiro um teste automatizado que reproduza a falha.\n3. Aplique a correção mínima mantendo o comportamento legítimo.\n4. Re-execute `check_security.cjs`, `typecheck` e `test` até zerar P0/P1.\n5. Adicione a invariante em `security-fitness.test.ts`.'
      : '1. **Ask the developer for confirmation** before modifying auth flows, public routes, or schemas.\n2. For each **P0** and **P1** item, write a failing security regression test first.\n3. Apply the minimal surgical fix preserving legitimate behavior.\n4. Re-run `check_security.cjs`, `typecheck`, and `test` until P0/P1 reach zero.\n5. Lock the invariant inside `security-fitness.test.ts`.'
  );
  lines.push('', isPt ? '## Achados Priorizados' : '## Prioritized Findings', '');

  for (const f of manifest.findings) {
    lines.push(`- **[${f.severity}][${f.id}]** \`${f.file}:${f.line}\` (${f.owaspRef})`);
    lines.push(`  - **Issue:** ${f.message}`);
    lines.push(`  - **Fix:** ${f.remediation}`);
  }
  return lines.join('\n');
}

function parseArgs(argv) {
  const opts = { target: process.cwd(), json: false, dryRun: false, changedOnly: false, failOn: null, lang: 'en' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--changed') opts.changedOnly = true;
    else if (a === '--fail-on' && argv[i + 1]) opts.failOn = String(argv[++i]).toUpperCase();
    else if (a === '--lang' && argv[i + 1]) opts.lang = argv[++i];
    else if (!a.startsWith('--')) opts.target = a;
  }
  return opts;
}

function shouldFail(summary, failOn) {
  if (!failOn) return false;
  if (failOn === 'P0') return summary.p0 > 0;
  if (failOn === 'P1') return summary.p0 > 0 || summary.p1 > 0;
  if (failOn === 'P2') return summary.p0 > 0 || summary.p1 > 0 || summary.p2 > 0;
  return false;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const absRepo = path.resolve(opts.target);
  if (!fs.existsSync(absRepo)) {
    console.error(`[repo-security] Directory not found: ${absRepo}`);
    process.exit(1);
  }

  const manifest = auditSecurity(absRepo, { changedOnly: opts.changedOnly });
  const promptMd = buildStandalonePrompt(manifest, opts.lang);
  const outDir = path.join(absRepo, '.arch-security');
  const manifestPath = path.join(outDir, 'security-manifest.json');
  const promptPath = path.join(outDir, 'remediation-prompt.md');

  if (!opts.dryRun) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');
    fs.writeFileSync(promptPath, promptMd, 'utf8');
  }

  if (opts.json) {
    console.log(JSON.stringify(manifest, null, 2));
    if (shouldFail(manifest.summary, opts.failOn)) process.exit(1);
    return;
  }

  const s = manifest.summary;
  console.log(`\n🛡️  [${manifest.generator}] Deterministic Security Audit (${opts.lang})`);
  console.log(`📂 Repository: ${manifest.repoPath} (${manifest.scannedFiles} file(s)${manifest.changedOnly ? ' — --changed mode' : ''})`);
  console.log(`⚙️  Config (.arch-security.json): ${manifest.hasSecurityConfig ? 'loaded' : 'default heuristics'}${manifest.suppressedCount > 0 ? ` | suppressed: ${manifest.suppressedCount}` : ''}`);
  console.log(`📊 Findings: ${s.p0} P0 | ${s.p1} P1 | ${s.p2} P2 | ${s.p3} P3 | Risk Score: ${manifest.riskScore}/5\n`);

  for (const f of manifest.findings) {
    console.log(`  [${f.severity}] ${f.id} ${f.file}:${f.line} — ${f.message}`);
  }
  if (manifest.findings.length === 0) {
    console.log('  ✅ 0 open findings detected!');
  }

  console.log('');
  if (opts.dryRun) {
    console.log('[repo-security] --dry-run enabled: no files written.');
  } else {
    console.log(`[repo-security] Manifest written: ${norm(path.relative(absRepo, manifestPath))}`);
    console.log(`[repo-security] Standalone AI prompt written: ${norm(path.relative(absRepo, promptPath))}`);
  }

  // Explicit CLI Agentic Nudge (100% standalone, optional repo-refactor bridge)
  console.log(`[NEXT_ACTION_HINT] Findings: ${s.p0} P0 | ${s.p1} P1 | ${s.p2} P2 | ${s.p3} P3 (Risk ${manifest.riskScore}/5)`);
  if (s.total > 0) {
    console.log('-> Optional integration: if `repo-refactor` is installed, run it to absorb `.arch-security/security-manifest.json` into Wave 1 batches.');
    console.log('-> Standalone mode (no other skill required): read `.arch-security/remediation-prompt.md` and ask the user for confirmation before applying P0/P1 fixes.');
  } else {
    console.log('-> Security gate clean. Keep `security-fitness.test.ts` active in CI.');
  }

  if (shouldFail(s, opts.failOn)) process.exit(1);
}

module.exports = { auditSecurity, buildStandalonePrompt };

if (require.main === module) {
  main();
}
