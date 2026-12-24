import crypto from 'node:crypto';
import type { Action, ServerEnvironment } from '../core/types';

export type HttpVerb = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface RestToolRequest {
  method: HttpVerb;
  url: string;
  body?: Record<string, unknown>;
  headers?: Record<string, string>;
  actor?: string;
  estimatedCostUsd?: number;
  capabilityId?: string;
}

export interface WebSocketToolFrame {
  channel: string;
  url: string;
  payload: Record<string, unknown>;
  actor?: string;
  estimatedCostUsd?: number;
  capabilityId?: string;
}

const VERB_TO_TARGET: Record<HttpVerb, string> = {
  GET: 'http_get',
  POST: 'http_post',
  PUT: 'http_put',
  PATCH: 'http_patch',
  DELETE: 'http_delete',
};

/**
 * Translates direct HTTP/REST tool calls into normalized core Action structs (§7.1–7.2).
 * Reuses the exact same GuardEngine layers (Authority, Schema, Input/SSRF, Lattice Taint, Rollback).
 */
export function restRequestToAction(
  req: RestToolRequest,
  context: {
    sessionId: string;
    serverId: string;
    environment?: ServerEnvironment;
  }
): Action {
  const args: Record<string, unknown> = {
    url: req.url,
  };
  if (req.body !== undefined) {
    args.body = req.body;
  }

  return {
    id: `act_${crypto.randomBytes(6).toString('hex')}`,
    sessionId: context.sessionId,
    protocol: 'http-rest',
    serverId: context.serverId,
    environment: context.environment ?? 'edge',
    actor: req.actor ?? 'rest-agent-client',
    target: VERB_TO_TARGET[req.method],
    kind: 'invoke',
    args,
    direction: 'outbound',
    timestamp: new Date().toISOString(),
    rawSummary: `REST ${req.method} ${req.url}`,
    estimatedCostUsd: req.estimatedCostUsd,
    capabilityId: req.capabilityId,
  };
}

/**
 * Translates outbound WebSocket frames into normalized core Action structs.
 */
export function wsFrameToAction(
  frame: WebSocketToolFrame,
  context: {
    sessionId: string;
    serverId: string;
    environment?: ServerEnvironment;
  }
): Action {
  return {
    id: `act_${crypto.randomBytes(6).toString('hex')}`,
    sessionId: context.sessionId,
    protocol: 'http-rest',
    serverId: context.serverId,
    environment: context.environment ?? 'edge',
    actor: frame.actor ?? 'ws-agent-client',
    target: 'ws_send',
    kind: 'invoke',
    args: {
      url: frame.url,
      channel: frame.channel,
      payload: frame.payload,
    },
    direction: 'outbound',
    timestamp: new Date().toISOString(),
    rawSummary: `WS_SEND ${frame.url} (${frame.channel})`,
    estimatedCostUsd: frame.estimatedCostUsd,
    capabilityId: frame.capabilityId,
  };
}
