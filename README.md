# Pinlock — Multi-Protocol Agent Security Guard

Deterministic firewall and transactional rollback engine securing **MCP JSON-RPC 2.0**, **A2A v1.0** (Agent-to-Agent), and **Direct HTTP/REST & WebSocket** tool calls through one compact, auditable TypeScript core (`core/`).

Zero LLM inference on the hot path. Zero external cryptography packages (uses Node.js built-in `crypto` for SHA-256, HMAC-SHA256, timing-safe comparisons, and Ed25519).

## Unified Architecture (Stages 1–3)

Every wire adapter translates raw traffic into a single normalized structure: `Action(actor, target, args, direction)`.

| Layer | Module | Formal Basis / Guarantee |
| :--- | :--- | :--- |
| **00. Delegated Authority** | `core/capability.ts` | Macaroon-style HMAC-SHA256 caveat chains; monotonic narrowing (read-only, spend/call caps, protocol & target scopes); O(1) mid-task revocation. |
| **01. Schema & Card Pinning** | `core/pin-store.ts`, `adapters/a2a-jsonrpc.ts` | Deterministic canonical JSON + SHA-256 lockfile for MCP tools; SHA-256 + Ed25519 signature verification for A2A `/.well-known/agent-card.json`. |
| **02. Input & SSRF Guard** | `core/input-validator.ts` | `additionalProperties: false`, OS-level `realpath()` containment (blocks sibling-prefix and symlink escapes), URL scheme/host allowlist & SSRF metadata blocking. |
| **03. Denning Lattice Taint** | `core/lattice.ts`, `core/taint-engine.ts` | 4-element bounded join-semilattice $L = (C \times I, \sqsubseteq, \sqcup, \bot)$ verified over all 64 triples. A2A handoffs carry HMAC-sealed taint envelopes (`state_B' = state_B ⊔ state_A`). |
| **04. Rollback & Hash Chain** | `core/rollback-manager.ts`, `core/hash-chain.ts` | 3-bucket execution (undoable pre-edit snapshots, compensatable inverse actions, irreversible human queue). Audit journal chained via $H_n = \text{SHA-256}(H_{n-1} \parallel \text{canonical}(e_n))$. |

## Protocol Adapters

- `adapters/mcp-jsonrpc.ts` — MCP JSON-RPC 2.0 (`stdio`, `http-sse`, `streamable-http`)
- `adapters/a2a-jsonrpc.ts` — A2A v1.0 (`message/send`, `tasks/send`, Ed25519 Agent Cards, HMAC-sealed taint envelopes)
- `adapters/http-rest.ts` — Direct HTTP/REST (`GET/POST/PUT/PATCH/DELETE`) and WebSocket (`WS_SEND`)

## Quick Start

```bash
# Install dependencies
npm install

# Run all 10 unit, protocol, and mathematical proof tests
npx tsx --test core/__tests__/guard-engine.test.ts core/__tests__/proofs-and-protocols.test.ts

# Start the security console & runtime server (port 3000)
npm run dev

# Drop-in CLI wrapper for any local MCP stdio server
npx tsx cli/mcp-guard.ts wrap --server-id local-fs -- npx tsx examples/mock-mcp-server.ts
```

## Honest Engineering Limits

- **Shared-key scope on HMAC chains**: Caveat chains and cross-agent taint envelopes assume a single trust domain holding `PINLOCK_AUTHORITY_KEY` (defaults to an ephemeral per-process CSPRNG key). Cross-organization verification uses asymmetric Ed25519 signatures on Agent Cards.
- **Day-1 tool vetting**: Pinning detects silent mutations after approval; it cannot catch a server that is already malicious on Day 1.
- **Taint friction & approval fatigue**: Use narrow `safe_exception_roots` for draft folders and reserve the `irreversible` bucket strictly for destructive or external actions.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
