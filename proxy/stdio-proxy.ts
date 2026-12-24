import { spawn } from 'node:child_process';
import readline from 'node:readline';
import {
  decisionToJsonRpcError,
  extractToolsFromListResponse,
  isJsonRpcRequest,
  isJsonRpcResponse,
  mcpRequestToAction,
  type JsonRpcRequest,
} from '../adapters/mcp-jsonrpc';
import type { GuardEngine } from '../core/guard-engine';

export interface StdioProxyOptions {
  engine: GuardEngine;
  serverId: string;
  sessionId: string;
  command: string;
  args: string[];
  env?: NodeJS.ProcessEnv;
}

/**
 * Bidirectional stdio JSON-RPC 2.0 transparent proxy (§5.1 Transport Proxy).
 * Sits inline between an MCP Client (Claude Desktop, Cursor, coding agent)
 * and a downstream MCP Server process without requiring changes to either side.
 */
export function startStdioProxy(options: StdioProxyOptions): {
  stop: () => void;
  pid: number | undefined;
} {
  const { engine, serverId, sessionId, command, args, env } = options;
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    env: { ...process.env, ...env },
  });

  // Correlation map tracks outbound request IDs -> method/tool for response verification
  const pendingRequests = new Map<string | number, JsonRpcRequest>();

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  const writeToClient = (payload: unknown) => {
    process.stdout.write(JSON.stringify(payload) + '\n');
  };

  const writeToServer = (payload: unknown) => {
    if (child.stdin.writable) {
      child.stdin.write(JSON.stringify(payload) + '\n');
    }
  };

  // Client -> Guard -> Server
  clientRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeToClient({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON-RPC 2.0 frame.' },
      });
      return;
    }

    if (!isJsonRpcRequest(parsed)) {
      writeToServer(parsed);
      return;
    }

    if (parsed.id !== undefined && parsed.id !== null) {
      pendingRequests.set(parsed.id, parsed);
    }

    if (parsed.method === 'tools/list') {
      engine.appendJournal({
        eventType: 'tools_list',
        sessionId,
        serverId,
        target: 'tools/list',
        outcome: 'info',
        message: `Forwarding tools/list discovery request to "${serverId}".`,
      });
      writeToServer(parsed);
      return;
    }

    if (parsed.method === 'tools/call') {
      const action = mcpRequestToAction(parsed, { sessionId, serverId, actor: 'stdio-client' });
      if (action) {
        const decision = engine.evaluateAction(action);
        if (decision.outcome !== 'allowed') {
          if (parsed.id !== undefined && parsed.id !== null) {
            pendingRequests.delete(parsed.id);
          }
          writeToClient(decisionToJsonRpcError(parsed.id, decision));
          return;
        }
      }
    }

    writeToServer(parsed);
  });

  // Server -> Guard -> Client
  serverRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return;
    }

    if (isJsonRpcResponse(parsed) && parsed.id !== null && pendingRequests.has(parsed.id)) {
      const originalReq = pendingRequests.get(parsed.id)!;
      pendingRequests.delete(parsed.id);

      if (originalReq.method === 'tools/list' && parsed.result) {
        const tools = extractToolsFromListResponse(parsed);
        const results = engine.registerServerTools(serverId, tools);
        const drifted = results.filter((r) => r.status === 'drift');
        if (drifted.length > 0 && engine.getPolicy().block_on_schema_drift) {
          writeToClient({
            jsonrpc: '2.0',
            id: parsed.id,
            error: {
              code: -32010,
              message: `MCP Security Guard [SCHEMA_DRIFT]: Blocked tools/list response due to SHA-256 mismatch on: ${drifted.map((d) => d.toolName).join(', ')}.`,
              data: {
                driftedTools: drifted.map((d) => ({
                  toolName: d.toolName,
                  expectedHash: d.expectedHash,
                  actualHash: d.actualHash,
                  diff: d.diff,
                })),
              },
            },
          });
          return;
        }
      }
    }

    writeToClient(parsed);
  });

  child.stderr.on('data', (chunk) => {
    process.stderr.write(`[mcp-server:${serverId}] ${chunk.toString()}`);
  });

  child.on('exit', (code) => {
    clientRl.close();
    serverRl.close();
    process.exit(code ?? 0);
  });

  return {
    pid: child.pid,
    stop: () => {
      clientRl.close();
      serverRl.close();
      child.kill('SIGTERM');
    },
  };
}
