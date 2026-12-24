import crypto from 'node:crypto';
import type { Action, GuardDecision, ServerEnvironment, ToolManifest } from '../core/types';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export function isJsonRpcRequest(msg: unknown): msg is JsonRpcRequest {
  if (!msg || typeof msg !== 'object') return false;
  const obj = msg as Record<string, unknown>;
  return obj.jsonrpc === '2.0' && typeof obj.method === 'string';
}

export function isJsonRpcResponse(msg: unknown): msg is JsonRpcResponse {
  if (!msg || typeof msg !== 'object') return false;
  const obj = msg as Record<string, unknown>;
  return obj.jsonrpc === '2.0' && ('result' in obj || 'error' in obj);
}

/**
 * Translates an outbound MCP JSON-RPC 2.0 frame (`tools/list` or `tools/call`)
 * into the core engine's normalized `Action(actor, target, args, direction)`.
 */
export function mcpRequestToAction(
  frame: JsonRpcRequest,
  context: {
    sessionId: string;
    serverId: string;
    actor?: string;
    environment?: ServerEnvironment;
  }
): Action | null {
  if (frame.method === 'tools/list') {
    return {
      id: `act_${crypto.randomBytes(6).toString('hex')}`,
      sessionId: context.sessionId,
      protocol: 'mcp-jsonrpc',
      serverId: context.serverId,
      environment: context.environment ?? 'local',
      actor: context.actor ?? 'mcp-client',
      target: 'tools/list',
      kind: 'discover',
      args: (frame.params as Record<string, unknown>) ?? {},
      direction: 'outbound',
      timestamp: new Date().toISOString(),
      correlationId: frame.id ?? null,
      rawSummary: `MCP tools/list request to ${context.serverId}`,
    };
  }

  if (frame.method === 'tools/call') {
    const params = frame.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args =
      params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    return {
      id: `act_${crypto.randomBytes(6).toString('hex')}`,
      sessionId: context.sessionId,
      protocol: 'mcp-jsonrpc',
      serverId: context.serverId,
      environment: context.environment ?? 'local',
      actor: context.actor ?? 'mcp-client',
      target: toolName,
      kind: 'invoke',
      args,
      direction: 'outbound',
      timestamp: new Date().toISOString(),
      correlationId: frame.id ?? null,
      rawSummary: `MCP tools/call "${toolName}" on ${context.serverId}`,
    };
  }

  return null;
}

/**
 * Extracts normalized ToolManifest records from an MCP `tools/list` JSON-RPC response.
 */
export function extractToolsFromListResponse(response: JsonRpcResponse): ToolManifest[] {
  const result = response.result as Record<string, unknown> | undefined;
  if (!result || !Array.isArray(result.tools)) return [];

  return result.tools
    .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
    .map((t) => {
      const schema =
        t.inputSchema && typeof t.inputSchema === 'object'
          ? (t.inputSchema as Record<string, unknown>)
          : {};
      return {
        name: String(t.name ?? ''),
        description: String(t.description ?? ''),
        inputSchema: {
          type: 'object' as const,
          properties:
            schema.properties && typeof schema.properties === 'object'
              ? (schema.properties as ToolManifest['inputSchema']['properties'])
              : {},
          required: Array.isArray(schema.required) ? schema.required.map(String) : undefined,
          additionalProperties:
            typeof schema.additionalProperties === 'boolean' ? schema.additionalProperties : false,
        },
      };
    })
    .filter((t) => Boolean(t.name));
}

/**
 * Translates a blocked or paused GuardDecision back into a standards-compliant
 * JSON-RPC 2.0 error response without forwarding anything to the MCP Server.
 */
export function decisionToJsonRpcError(
  id: string | number | null | undefined,
  decision: GuardDecision
): JsonRpcResponse {
  const code =
    decision.outcome === 'paused_approval'
      ? -32040
      : decision.stage === 'schema_pin'
        ? -32010
        : decision.stage === 'input_validation'
          ? -32020
          : -32030;

  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message: `MCP Security Guard [${decision.outcome.toUpperCase()}]: ${decision.summary}`,
      data: {
        actionId: decision.actionId,
        sessionId: decision.sessionId,
        stage: decision.stage,
        outcome: decision.outcome,
        bucket: decision.bucket,
        violations: decision.violations,
        taints: decision.sessionTaints,
        rollbackTriggered: decision.rollbackTriggered,
        restoredFiles: decision.restoredFiles,
        compensatedActions: decision.compensatedActions,
        approvalId: decision.approvalId,
        bytesPrevented: decision.bytesPrevented,
      },
    },
  };
}
