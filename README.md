# MCP Security Policy Pack & Offline Validator (2026)

Independent, zero-dependency, fail-closed **Model Context Protocol (MCP)** runtime guardrail policy templates (mapped for educational reference to the OWASP® MCP Top 10 & ASI02 categories), JSON Schema, and an offline Python CLI validator for CI/CD pipelines.

## Interactive Browser Companions (100% Client-Side · Zero Login)

- **Interactive MCP Security Posture Auditor:** [modelcontextguard.com](https://modelcontextguard.com/) — score 12 MCP gateway, OAuth audience, sandboxing, and schema-pinning controls and export a Markdown remediation report.
- **AI Agent Tool-Call Blast Radius & Policy Builder:** [toolcallsecurity.com](https://toolcallsecurity.com/) — simulate agent tool-call exposure (`shell_exec`, `sql_query`, `http_fetch`, `send_email`, `oauth_token_read`) and generate least-privilege runtime JSON policies.
- **Know-Your-Agent (KYA) Identity, KYB & Sanctions Screening Calculator:** [kyascreening.com](https://kyascreening.com/) — model autonomous B2B AI agent identity verification, OFAC/sanctions screening latency, and financial/API tool-access risk.

---

## Why This Exists (2026 Threat Model)

The Model Context Protocol explicitly delegates security enforcement to implementing teams. Production incidents (including `CVE-2025-49596` on exposed MCP Inspector instances, malicious third-party MCP packages, and `tools/list` description rug-pulls) require deterministic guardrails enforced **outside** the LLM context window:

| Risk Category | Reference | Enforced by This Pack |
| :--- | :--- | :--- |
| Raw OAuth Token Passthrough | MCP Auth Spec (2026-07) | `ban_token_passthrough: true` + `oauth_audience_validation: true` |
| Tool Description Poisoning / Rug-Pulls | OWASP ASI02 / MCP-02 | `schema_hash_pinning: true` + untrusted tool-output isolation |
| Unbounded Shell / SQL / Egress Execution | OWASP ASI02 | `default_action: "DENY"`, mandatory HITL gates, strict domain allowlists |
| Exposed Local/Remote Inspector & Secrets | CVE-2025-49596 | `mcp_policy_check.py --mcp-config` catches `0.0.0.0`, `http://`, hardcoded tokens, and broad root mounts |

---

## Included Policies

- [`policies/mcp-enterprise-guardrail-baseline.json`](policies/mcp-enterprise-guardrail-baseline.json) — Full enterprise MCP gateway & authorization baseline aligned with the July 2026 stateless MCP specification.
- [`policies/owasp-asi02-coding-agent.json`](policies/owasp-asi02-coding-agent.json) — Least-privilege runtime guardrail profile for AI coding agents (Claude Code, Cursor, local dev agents).
- [`policies/owasp-asi02-readonly-rag.json`](policies/owasp-asi02-readonly-rag.json) — Zero-mutation read-only profile for customer-facing RAG and support agents.
- [`policies/mcp-policy.schema.json`](policies/mcp-policy.schema.json) — JSON Schema (Draft 2020-12) for editor autocomplete and validation.

---

## Quick Start (Python 3.10+ · Zero External Dependencies)

### 1. Validate a Runtime Guardrail Policy (Fail-Closed)

```bash
python3 validator/mcp_policy_check.py --policy policies/mcp-enterprise-guardrail-baseline.json
python3 validator/mcp_policy_check.py --policy policies/owasp-asi02-coding-agent.json
python3 validator/mcp_policy_check.py --policy policies/owasp-asi02-readonly-rag.json
```

### 2. Audit an `mcp.json` Server Configuration Before Deployment

```bash
python3 validator/mcp_policy_check.py --mcp-config /path/to/mcp.json
```

Detects:
- Hardcoded API keys/tokens in `env` or `headers` (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `Bearer `, private key blocks)
- Unauthenticated `0.0.0.0` binds and plaintext remote `http://` endpoints
- Dangerous command arguments (`sudo`, `rm -rf`, `--no-sandbox`, `--allow-all`)
- Broad sensitive filesystem mounts (`/`, `/etc`, `~/.ssh`, `.env`)

### 3. Run the Extreme-Prejudice Adversarial Test Suite

```bash
python3 tests/test_extreme_prejudice.py
```

---

## Reference Guides

- [2026 OWASP MCP Top 10 Security Checklist](https://modelcontextguard.com/owasp-mcp-top-10-checklist/)
- [Why Raw Token Passthrough Breaks MCP Security](https://modelcontextguard.com/mcp-token-passthrough-security/)
- [Defending Against OWASP ASI02 Tool Misuse](https://toolcallsecurity.com/owasp-asi02-tool-misuse/)
- [Blocking MCP Tool Description Poisoning at Runtime](https://toolcallsecurity.com/mcp-tool-poisoning-defense/)

## Disclaimers & Trademark Notice

- **Independent Community Resource (Not Affiliated):** This repository is an independent open-source project provided strictly for educational and informational reference **as-is with no warranty**; it is not formal security certification, penetration testing, or legal advice, and does not guarantee compliance with any standard.
- **Trademark Attribution:** The OWASP® Word Mark is a registered trademark of OWASP Foundation, Inc. in the United States and other countries. This repository is not affiliated with, sponsored, or endorsed by OWASP Foundation, Inc., Anthropic, Cursor, or any third-party vendor. All third-party product names and trademarks belong to their respective owners.

## License

MIT — free to adopt, fork, and embed in commercial or open-source CI/CD pipelines.
