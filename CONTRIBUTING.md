# Contributing to Pinlock

Thank you for helping strengthen deterministic MCP security tooling.

## Development Workflow

1. Fork and clone the repository.
2. Install dependencies with `npm install`.
3. Make changes respecting the **Day-1 Architectural Seam**:
   - Keep `core/` strictly protocol-agnostic (operate only on normalized `Action` objects).
   - Keep wire-protocol parsing inside `adapters/`.
4. Run verification before opening a pull request:
   - `npm run lint`
   - `npm test`
   - `npm run build`

## Security Reporting

Please do not open public issues for security vulnerabilities in Pinlock's containment, canonicalization, or pinning logic. Include a minimal reproduction test case using `node:test`.
