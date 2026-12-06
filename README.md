# hamingo-hackathon
# Hamingo — Agent Rails (Software Built for Agents)

> *"The internet was built for people: forms, buttons, logins, CAPTCHAs, checkout pages. Agents are now becoming users of software too, and almost nothing is built for them... The companies that build the roads for agents will matter as much as the agents themselves."*

**Hamingo** is a zero-dependency, cryptographically verifiable runtime, gateway, MCP server, SDK, and interactive Control Plane making AI agents first-class software citizens across all seven infrastructure pillars:

| Pillar | What Hamingo Implements | Code |
|---|---|---|
| **1. Agent-Native Interfaces** | Typed `/.well-known/agent.json` capability manifest, JSON-Schema validation, structured affordances (`_affordances`), HTTP `402` negotiation, MCP stdio JSON-RPC 2.0 server, plus live **Legacy Human-Web vs Agent Gateway** benchmark (`v1` -> `v2` DOM drift + CAPTCHA failure demo). | [`src/gateway/catalog.mjs`](src/gateway/catalog.mjs), [`src/legacy/human-web.mjs`](src/legacy/human-web.mjs), [`src/mcp/server.mjs`](src/mcp/server.mjs) |
| **2. Cryptographic Identity** | Real Ed25519 DIDs for humans, agents, and platform authority; canonical JSON Human-to-Agent **Delegation Mandates (`DCT`)**; Ed25519-signed HTTP requests with timestamp replay windows & single-use nonces; instant mandate revocation. | [`src/core/crypto.mjs`](src/core/crypto.mjs), [`src/core/identity.mjs`](src/core/identity.mjs) |
| **3. Permissions & Guardrails** | Capability scopes, merchant allowlists, hard per-tx & daily caps, plus **Human-in-the-Loop Escalation (`202 APPROVAL_REQUIRED`)** with Ed25519 co-signed approval & idempotent resume. | [`src/core/policy.mjs`](src/core/policy.mjs) |
| **4. Safe Payments & Signing** | Atomic SQLite double-entry wallets (`BEGIN IMMEDIATE`), spend envelopes, **2-phase escrow (`HOLD -> SETTLE / REFUND`)**, native HTTP `402` challenges, Ed25519 signed receipts, and detached commitment signing (`/v1/sign`). | [`src/core/payments.mjs`](src/core/payments.mjs) |
| **5. Scoped Agent Memory** | Persistent SQLite + **FTS5** memory scoped by `(principal, agent, namespace)` with Ed25519 provenance signatures, TTL expiration, and **AES-256-GCM sealed secrets** (`sec_ref_...` handles; agents never read raw credentials). | [`src/core/memory.mjs`](src/core/memory.mjs) |
| **6. Sandboxes & Chaos** | Instant cloned-state in-memory SQLite **Shadow Sandboxes** (`X-Agent-Sandbox`), virtual clock offsets, chaos fault injection (`failRate`, `force503`, `force402`, `latencyMs`), exact state diffing, and hardened **`node:vm`** isolated script execution. | [`src/core/sandbox.mjs`](src/core/sandbox.mjs) |
| **7. Testing & Audit** | Tamper-evident SHA-256 hash-chained SQLite audit log + built-in **8-Scenario Security, Chaos & Benchmark Suite**. | [`src/core/audit.mjs`](src/core/audit.mjs), [`src/testing/suite.mjs`](src/testing/suite.mjs) |

---

## Quickstart (Zero External Dependencies — Runs on Node.js >= 22.13 / 24)

```bash
# 1. Start the Hamingo Control Plane & Agent Gateway (http://127.0.0.1:4310)
node bin/hamingo.mjs serve

# 2. Run the 8-scenario security, chaos & benchmark verification suite
node bin/hamingo.mjs test

# 3. Run the official node:test suite
node --test tests/hamingo.test.mjs

# 4. Run the 7-step autonomous agent mission demo (live or --sandbox dry-run)
node bin/hamingo.mjs demo
node bin/hamingo.mjs demo --sandbox

# 5. Start the Model Context Protocol (MCP) stdio server for external AI agents
node bin/hamingo.mjs mcp
```

*(On Windows PowerShell where `npm.ps1` execution policy is restricted, `node bin/hamingo.mjs ...` or `cmd /c npm test` works immediately with zero setup.)*

---

## Agent Request Signing Protocol

Every agent HTTP request to `/v1/capabilities/*`, `/v1/payments/*`, `/v1/sign`, or `/v1/memory/*` proves **who the agent is** and **which human delegated authority**:

- `X-Agent-Did`: `did:hamingo:agent:procure-bot`
- `X-Agent-Timestamp`: Epoch milliseconds (validated within `±300s`)
- `X-Agent-Nonce`: Single-use random nonce (blocks replay attacks)
- `X-Agent-Signature`: Base64URL Ed25519 signature over `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256_HEX(BODY)`
- `X-Delegation-Token`: Base64URL Human-signed Delegation Mandate (`hamingo-dct/1.0`)
- Optional `Idempotency-Key`: Guarantees exactly-once payment holds & orders under retries
- Optional `X-Approval-Id`: Supplies co-signed human approval when resuming an escalated `202` request
- Optional `X-Agent-Sandbox`: Routes the request into an isolated cloned-state sandbox

See [`sdk/js/hamingo-client.mjs`](sdk/js/hamingo-client.mjs) for the full zero-dependency JavaScript Agent SDK.
