# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

Pinlock is a deterministic security firewall enforcing schema pinning, canonical path containment, taint gating, and transactional rollback.

If you discover a bypass or flaw in:
- `core/pin-store.ts` (canonicalization or SHA-256 verification)
- `core/input-validator.ts` (schema validation, `realpath()` containment, or URL allowlists)
- `core/taint-engine.ts` (session taint propagation or egress blocking)
- `core/rollback-manager.ts` (snapshot integrity or approval gating)

Please **do not** open a public GitHub issue. Report it privately via GitHub Security Advisories with a minimal reproduction case (ideally as a `node:test` snippet) and expected vs. actual behavior.
