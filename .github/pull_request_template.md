## Summary
Describe the change and which layer it touches (`core/`, `adapters/`, `proxy/`, `cli/`, `server/`, or `src/`).

## Checklist
- [ ] `core/` remains strictly protocol-agnostic (operates only on normalized `Action` records).
- [ ] `npm run lint` passes with zero errors.
- [ ] `npm test` passes (all deterministic `node:test` suites green).
- [ ] `npm run build` succeeds.
- [ ] No secrets, `.env` files, or `.mcp-guard-sandbox/` artifacts are included.
