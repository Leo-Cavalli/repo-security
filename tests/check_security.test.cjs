const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { auditSecurity } = require('../scripts/check_security.cjs');

function withTempRepo(setupFn, assertFn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-sec-test-'));
  try {
    setupFn(dir);
    assertFn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('flags missing API auth (P0), unconditional unsafe-eval CSP (P2), and missing API4 containment (P2)', () => {
  withTempRepo(
    (dir) => {
      fs.writeFileSync(path.join(dir, '.gitignore'), '/.arch-security/\n');
      fs.writeFileSync(
        path.join(dir, 'next.config.ts'),
        `const h = "X-Frame-Options X-Content-Type-Options Referrer-Policy Strict-Transport-Security Content-Security-Policy no-store 'unsafe-eval'";`
      );
      const routeDir = path.join(dir, 'src/app/api/transactions/export');
      fs.mkdirSync(routeDir, { recursive: true });
      fs.writeFileSync(path.join(routeDir, 'route.ts'), 'export async function GET() { return Response.json({}); }');
    },
    (dir) => {
      const res = auditSecurity(dir);
      assert.equal(res.summary.p0, 1);
      assert.ok(res.findings.some((f) => f.category === 'API Auth Boundary'));
      assert.ok(res.findings.some((f) => f.category === 'Permissive CSP (unsafe-eval)'));
      assert.ok(res.findings.some((f) => f.category === 'Post-Login Containment (OWASP API4)'));
    }
  );
});

test('passes with 0 findings when auth, rate limit, gitignore, and dev-only unsafe-eval are properly configured', () => {
  withTempRepo(
    (dir) => {
      fs.writeFileSync(path.join(dir, '.gitignore'), '/.arch-security/\n');
      fs.writeFileSync(
        path.join(dir, '.arch-security.json'),
        JSON.stringify({ authPattern: 'requireAuth(', rateLimitPattern: 'enforceRateLimit(' })
      );
      fs.writeFileSync(
        path.join(dir, 'next.config.ts'),
        `const isDev = process.env.NODE_ENV !== 'production';
         const csp = isDev ? "'unsafe-eval'" : "";
         export const headers = "X-Frame-Options X-Content-Type-Options Referrer-Policy Strict-Transport-Security Content-Security-Policy no-store";`
      );
      const routeDir = path.join(dir, 'src/app/api/transactions/export');
      fs.mkdirSync(routeDir, { recursive: true });
      fs.writeFileSync(
        path.join(routeDir, 'route.ts'),
        'export async function GET() { requireAuth(); return enforceRateLimit(); }'
      );
    },
    (dir) => {
      const res = auditSecurity(dir);
      assert.equal(res.summary.total, 0);
    }
  );
});
