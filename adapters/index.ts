import type { ProtocolName } from '../core/types';

export interface ProtocolAdapterInfo {
  id: ProtocolName;
  label: string;
  status: 'active' | 'roadmap';
  wireFormat: string;
  description: string;
}

/**
 * Protocol Adapter Registry (§7.1–§7.3):
 * All three wire adapters translate raw traffic into the single normalized
 * Action structure consumed by GuardEngine.
 */
export const PROTOCOL_ADAPTERS: ProtocolAdapterInfo[] = [
  {
    id: 'mcp-jsonrpc',
    label: 'MCP JSON-RPC 2.0',
    status: 'active',
    wireFormat: 'stdio / HTTP-SSE / Streamable HTTP',
    description:
      'Inline proxy adapter translating tools/list and tools/call frames into normalized Action structures.',
  },
  {
    id: 'a2a-jsonrpc',
    label: 'Agent-to-Agent (A2A v1.0)',
    status: 'active',
    wireFormat: 'JSON-RPC + /.well-known/agent-card.json (Ed25519)',
    description:
      'Verifies Ed25519-signed Agent Cards against SHA-256 pins and propagates HMAC-sealed Denning lattice taint across agent handoffs.',
  },
  {
    id: 'http-rest',
    label: 'Direct REST & WebSockets',
    status: 'active',
    wireFormat: 'HTTPS / WSS',
    description:
      'Enforces delegated authority, SSRF/URL validation, Denning lattice egress blocking, and rollback on direct API and WebSocket calls.',
  },
];

export * from './mcp-jsonrpc';
export * from './a2a-jsonrpc';
export * from './http-rest';
