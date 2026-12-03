---
name: repo-security
description: Auditor de cibersegurança autônomo (OWASP Top 10, OWASP API4 Contenção Pós-Login, OWASP LLM Top 10, NIST SP 800-63B Auth/MFA/Passkeys, Supply Chain / Zero-Slop-Squatting e Threat Modeling STRIDE) para projetos construídos com IA. Gera manifesto JSON (`.arch-security/security-manifest.json`), prompt standalone de remediação (`.arch-security/remediation-prompt.md`), sinal `[NEXT_ACTION_HINT]` no CLI e travas automáticas (`security-fitness.test.ts`), funcionando 100% sem depender de outras skills e integrando-se opcionalmente ao `repo-refactor`.
disable-model-invocation: true
---

# Repo Security — Auditoria Determinística, Threat Modeling & Remediação Segura

Esta skill executa **auditorias de cibersegurança sob demanda** com base no **Princípio de Kerckhoffs**: padrões universais e determinísticos na skill; exceções, allowlists e segredos exclusivamente privados em `.arch-security.json` / `.env` dentro de cada projeto.

> **100% Autônoma:** funciona sozinha em qualquer agente/CLI de IA (Antigravity, Claude Code, Cursor, Codex, Gemini CLI). Se `repo-refactor` estiver instalada, ela consome o manifesto automaticamente; caso contrário, o próprio `.arch-security/remediation-prompt.md` + sinal `[NEXT_ACTION_HINT]` guia a remediação com segurança.

---

## 1. Quando Invocar Esta Skill

1. **Antes de implementar uma feature sensível** (autenticação, pagamentos/webhooks, uploads, integração com IA/LLM, exportações) → rode o **Mini Threat Model STRIDE (5 min)**.
2. **Antes de abrir PR ou fazer deploy em produção** → rode o **Auditor Determinístico (`check_security.cjs`)** e zere todos os achados `P0` e `P1`.
3. **Ao adotar uma base de código existente** → gere `.arch-security.json`, o manifesto de achados e o **Security Harness (`security-fitness.test.ts`)**.

---

## 2. Protocolo de Execução (4 Fases)

### Fase 1 — Configurar Fronteiras Privadas (`.arch-security.json`)
Verifique se existe `.arch-security.json` na raiz do repositório alvo. Se não existir, proponha criá-lo (e garanta que `.arch-security/` esteja no `.gitignore` para nunca commitar relatórios de vulnerabilidades abertas):

```json
{
  "authPattern": "requireAuthenticatedTenant(",
  "rateLimitPattern": "enforceRateLimit(",
  "apiDir": "src/app/api",
  "publicRoutes": ["webhooks/billing/route.ts"],
  "auditedSinks": [
    {
      "file": "src/app/layout.tsx",
      "pattern": "dangerouslySetInnerHTML={{ __html: themeInitScript }}",
      "reason": "Static inline theme script without user input"
    }
  ],
  "requireSecurityHeaders": true
}
```

### Fase 2 — Executar o Auditor Determinístico (0 Tokens de LLM)
```bash
node "<diretorio-da-skill>/repo-security/scripts/check_security.cjs" "<caminho-do-repositorio>"
# Modo rápido pré-commit / CI (só arquivos alterados no git + exit code 1 se P0/P1):
node "<diretorio-da-skill>/repo-security/scripts/check_security.cjs" "<caminho-do-repositorio>" --changed --fail-on P1
# Opções: --json | --lang en|pt-BR | --dry-run (supressões justificadas via `ignoredFindings` no `.arch-security.json`)
```

O script executa 8 scanners (Auth Boundary, Secrets & Webhooks, Dangerous Sinks, HTTP Headers & Cookies, Uploads & ReDoS, LLM Prompt Injection, Supply Chain & `.gitignore`, e Post-Login Containment OWASP API4 / Auth Crypto NIST 800-63B) e produz:
- `.arch-security/security-manifest.json` — achados estruturados (`P0`–`P3`, `owaspRef`, `wave` `W0`–`W3`);
- `.arch-security/remediation-prompt.md` — **prompt standalone pronto** para qualquer IA remediar os achados;
- **`[NEXT_ACTION_HINT]` no `stdout`** — aviso automático ao CLI informando quantos `P0`/`P1`/`P2` existem e qual arquivo ler a seguir.

### Fase 3 — Remediação Segura (Com ou Sem `repo-refactor`)
- **Se `repo-refactor` estiver instalada:** acione `repo-refactor` para transformar o `.arch-security/security-manifest.json` em ondas cirúrgicas com Blast Radius e Testes de Caracterização.
- **Modo Standalone (sem `repo-refactor`):** leia `.arch-security/remediation-prompt.md`, apresente os achados `P0`/`P1` ao desenvolvedor e **peça confirmação** antes de aplicar as correções seguindo o ciclo:
  1. Escrever/atualizar **teste automatizado** que reproduz a vulnerabilidade (ex.: payload adulterado no HMAC, upload sem magic bytes, rota sem auth);
  2. Aplicar a correção mínima preservando o comportamento legítimo;
  3. Re-rodar `check_security.cjs` + `typecheck` + `test` até zerar os `P0`/`P1`.

### Fase 4 — Travar a Conquista com *Security Fitness Functions*
Para que a vulnerabilidade nunca volte em futuras sessões com IA, adicione ou atualize `security-fitness.test.ts` (template em [`references/security-checklist.md`](./references/security-checklist.md)) validando no CI/Vitest:
- Cobertura de auth em todas as rotas de API fora da allowlist;
- Proibição de sinks perigosos não auditados;
- Presença de HTTP Security Headers + `Cache-Control: no-store`;
- Testes criptográficos de assinatura de webhook (HMAC + anti-replay).

---

## 3. Mini Threat Model STRIDE (4 Perguntas Antes de Features Sensíveis)

Sempre que o usuário pedir uma análise preventiva antes de codar, responda em 1 bloco enxuto:
1. **Quais são as portas de entrada?** (HTTP/API, Webhook, Upload, Texto/Imagem para LLM, Exportação)
2. **O que pode dar errado?** (Spoofing/Auth, Tampering/Integridade, Information Disclosure, DoS/Limites, Elevation of Privilege, Prompt Injection)
3. **Qual trava concreta vai no código?** (HMAC, Zod + `.max()`, Magic Bytes, RLS, Headers, `<untrusted_input>`)
4. **Qual teste prova que a trava funciona?** (Teste unitário + *Security Fitness Function*)

---

## 4. Referência Profunda (Sob Demanda)
- Consulte [`references/security-checklist.md`](./references/security-checklist.md) para a lista completa OWASP Top 10, **Auth/MFA/Passkeys (NIST SP 800-63B Rev. 4)**, **Contenção Pós-Login (OWASP API4:2023)**, OWASP LLM Top 10, política *Zero-Slop-Squatting* e template de `security-fitness.test.ts`.
