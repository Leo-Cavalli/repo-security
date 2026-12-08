# 🛡️ Repo Security — Auditor Autônomo de Cibersegurança & Threat Modeling STRIDE (`repo-security` v1.2.2)

> [🇺🇸 Read in English](./README.md) | 🇧🇷 **Português (BR)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Version: 1.2.2](https://img.shields.io/badge/Version-1.2.2-cyan.svg)](./package.json)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-emerald.svg)](#)
[![Sob Demanda](https://img.shields.io/badge/Trigger-Sob_Demanda-amber.svg)](./SKILL.md)
[![Ecossistema 5 Skills](https://img.shields.io/badge/Ecosystem-architect_%2B_builder_%2B_visualizer_%2B_refactor_%2B_security-purple.svg)](https://github.com/Leo-Cavalli/repo-visualizer)

**Detecte falhas de segurança geradas por IA de forma determinística antes de ir para produção — com autonomia 100% standalone.**  
O `repo-security` é uma **Skill Open Source de Cibersegurança sem dependências externas** para Agentes de IA (estritamente sob demanda — carregada apenas quando solicitada para Threat Modeling STRIDE, auditorias pré-deploy e geração de *Security Fitness Functions*).

Seguindo o **Princípio de Kerckhoffs**, a skill pública contém **apenas padrões universais** (OWASP Top 10, OWASP LLM Top 10, Supply Chain / *Zero-Slop-Squatting*), enquanto allowlists, exceções auditadas e segredos ficam privados em `.arch-security.json` / `.env` e relatórios ficam ignorados no `.gitignore` em `.arch-security/`.

---

## 🔍 8 Scanners Estáticos Determinísticos (0 Tokens de LLM)

O `scripts/check_security.cjs` audita qualquer repositório apenas com Node.js nativo:
1. **Fronteira de Auth em APIs (`P0` · OWASP A01):** detecta rotas privadas sem chamada autoritativa de autenticação no servidor (respeitando `publicRoutes` no `.arch-security.json`).
2. **Segredos & Criptografia de Webhooks (`P0` · OWASP A02/A08):** flagra chaves hardcoded e comparações frágeis (`===`) em assinaturas de webhook em vez de HMAC-SHA256 + `crypto.timingSafeEqual`.
3. **Sinks Perigosos (`P0`/`P1` · OWASP A03):** flagra `eval()`, `new Function()`, `sql.raw()`, `.innerHTML =` e `dangerouslySetInnerHTML` não auditados.
4. **HTTP Security Headers & Cookies (`P1`/`P2` · OWASP A05):** verifica `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`, `Referrer-Policy`, `Cache-Control: no-store` e atributo `secure` em cookies.
5. **Uploads & ReDoS (`P1` · OWASP A03/A04):** detecta campos Zod de upload/base64 sem `.max()` e `new RegExp(...)` dinâmico sem allowlist estrita.
6. **Segurança de IA / LLMs (`P2` · OWASP LLM01):** verifica delimitadores de input não confiável e guardrails anti-prompt-injection em chamadas `generateObject` / `generateText`.
7. **Supply Chain & Higiene de Artefatos (`P1`/`P2` · OWASP A06):** alerta se `.arch-security/` não estiver no `.gitignore` e sinaliza hooks `preinstall`/`postinstall` no `package.json`.
8. **Contenção Pós-Login & Criptografia de Auth (`P0`/`P2` · OWASP API4:2023 / NIST SP 800-63B):** flagra hash fraco de senha (`MD5`/`SHA-1`), rotas autenticadas pesadas (`import`, `export`, `ai`, `scan`, `upload`, `bulk`, `pdf`) sem Rate Limit / limite de concorrência / cota por `userId`, e inicialização de banco sem `statement_timeout`.

---

## 🤖 100% Standalone + "Cutucão" no CLI (`[NEXT_ACTION_HINT]`)

Cada execução gera dois artefatos autocontidos + um sinal explícito no `stdout`:
- `.arch-security/security-manifest.json` — achados estruturados (`P0`–`P3`, referência OWASP, Onda `W1`/`W2`)
- `.arch-security/remediation-prompt.md` — briefing pronto de remediação para **qualquer CLI de IA** (Antigravity, Claude Code, Cursor, Codex, Gemini CLI)
- **`[NEXT_ACTION_HINT]`** no `stdout` — avisa o agente se deve acionar o `repo-refactor` (caso instalado) ou seguir de forma autônoma lendo `.arch-security/remediation-prompt.md` após confirmação do usuário.

---

## 🚀 Como Instalar

```bash
# Via npx skills (Recomendado)
npx skills add Leo-Cavalli/repo-security

# Ou via git clone
git clone https://github.com/Leo-Cavalli/repo-security.git ~/.agents/skills/repo-security
```

---

## 💻 Uso via CLI (`v1.2.0`)

```bash
# Auditoria determinística completa com Risk Score (1-5)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /caminho/do/repo --lang pt-BR

# Modo pré-commit / CI (só arquivos alterados no git + exit code 1 se P0/P1)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /caminho/do/repo --changed --fail-on P1

# Saída JSON para CI
node ~/.agents/skills/repo-security/scripts/check_security.cjs /caminho/do/repo --json

# Simulação sem gravar arquivos (suporta supressões justificadas via `ignoredFindings` no `.arch-security.json`)
node ~/.agents/skills/repo-security/scripts/check_security.cjs /caminho/do/repo --dry-run
```

---

## 🤝 Ecossistema de 5 Skills para Engenharia com IA

Funciona **100% standalone** ou integrado com:
1. **[`repo-architect`](https://github.com/Leo-Cavalli/repo-architect)** — Prevenção, Deep Modules, `.arch-fitness.json`, `i18n` & perfil leve `Security by Design`
2. **[`repo-builder`](https://github.com/Leo-Cavalli/repo-builder)** — Anotações Write-Time `@arch:*` (até 90% menos tokens)
3. **[`repo-visualizer`](https://github.com/Leo-Cavalli/repo-visualizer)** — Dashboard Bilíngue C4/DER/UML/arc42 + Gerador Standalone de Prompt LLM
4. **[`repo-refactor`](https://github.com/Leo-Cavalli/repo-refactor)** — Refatoração cirúrgica segura sob demanda (absorve `security-manifest.json` na Onda 1)
5. **`repo-security`** — Auditor OWASP/LLM/Supply-Chain sob demanda, Threat Modeling STRIDE & Prompt Standalone de Remediação

---

## 📄 Licença

Distribuído sob a licença **MIT**. Veja [LICENSE](./LICENSE).
