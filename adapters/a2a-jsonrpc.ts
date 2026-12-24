import crypto from 'node:crypto';
import { canonicalizeCompact, canonicalizeJson, sha256Hex } from '../core/canonical';
import {
  AuthorityEngine,
  signCanonicalEd25519,
  verifyCanonicalEd25519,
} from '../core/capability';
import { latticeJoin, type LatticePoint } from '../core/lattice';
import type { Action, ServerEnvironment } from '../core/types';

export interface A2AAgentSkill {
  id: string;
  name: string;
  description: string;
  tags: string[];
}

/**
 * A2A v1.0 Agent Card specification (`/.well-known/agent-card.json` and legacy `agent.json`).
 */
export interface A2AAgentCard {
  agentId: string;
  name: string;
  version: string;
  url: string;
  description: string;
  capabilities: {
    streaming: boolean;
    pushNotifications: boolean;
    stateTransitionHistory: boolean;
  };
  skills: A2AAgentSkill[];
  publicKeyPem: string;
}

export interface SignedA2AAgentCard {
  card: A2AAgentCard;
  canonicalPayload: string;
  sha256: string;
  signatureBase64: string;
  signedAt: string;
}

export interface A2ACardVerificationResult {
  valid: boolean;
  hashMatches: boolean;
  signatureValid: boolean;
  expectedHash: string;
  actualHash: string;
  reason?: string;
}

export interface A2AJsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: 'message/send' | 'tasks/send' | 'agent/card';
  params: {
    fromAgent: string;
    toAgent: string;
    taskId?: string;
    message: string;
    artifactSummary?: string;
    taintEnvelope?: A2ATaintEnvelope;
    estimatedCostUsd?: number;
    capabilityId?: string;
    url?: string;
  };
}

export interface A2ATaintEnvelope {
  fromAgent: string;
  toAgent: string;
  c: 0 | 1;
  i: 0 | 1;
  timestamp: string;
  hmacTag: string;
}

/**
 * Canonicalizes an A2A Agent Card deterministically for SHA-256 pinning and Ed25519 signing.
 */
export function canonicalizeAgentCard(card: A2AAgentCard): string {
  return canonicalizeCompact(card);
}

export function canonicalizeAgentCardPretty(card: A2AAgentCard): string {
  return canonicalizeJson(card);
}

export function signAgentCard(card: A2AAgentCard, privateKeyPem: string): SignedA2AAgentCard {
  const canonicalPayload = canonicalizeAgentCard(card);
  const sha256 = sha256Hex(canonicalPayload);
  const signatureBase64 = signCanonicalEd25519(canonicalPayload, privateKeyPem);
  return {
    card: structuredClone(card),
    canonicalPayload,
    sha256,
    signatureBase64,
    signedAt: new Date().toISOString(),
  };
}

/**
 * Verifies both the pinned SHA-256 digest and the Ed25519 signature over an A2A Agent Card.
 * Detects even a 1-character spoof in description, skill instructions, or endpoint URL.
 */
export function verifyAgentCard(
  candidateCard: A2AAgentCard,
  pinnedHash: string,
  signatureBase64: string,
  pinnedPublicKeyPem: string
): A2ACardVerificationResult {
  const canonical = canonicalizeAgentCard(candidateCard);
  const actualHash = sha256Hex(canonical);
  const hashMatches = actualHash === pinnedHash;
  const signatureValid = verifyCanonicalEd25519(canonical, signatureBase64, pinnedPublicKeyPem);

  if (!hashMatches && !signatureValid) {
    return {
      valid: false,
      hashMatches,
      signatureValid,
      expectedHash: pinnedHash,
      actualHash,
      reason: 'Agent Card SHA-256 pin mismatch and Ed25519 signature verification failed (spoofed card).',
    };
  }
  if (!hashMatches) {
    return {
      valid: false,
      hashMatches,
      signatureValid,
      expectedHash: pinnedHash,
      actualHash,
      reason: `Agent Card SHA-256 pin mismatch (expected ${pinnedHash.slice(0, 12)}…, got ${actualHash.slice(0, 12)}…).`,
    };
  }
  if (!signatureValid) {
    return {
      valid: false,
      hashMatches,
      signatureValid,
      expectedHash: pinnedHash,
      actualHash,
      reason: 'Agent Card Ed25519 signature verification failed against pinned public key.',
    };
  }

  return {
    valid: true,
    hashMatches: true,
    signatureValid: true,
    expectedHash: pinnedHash,
    actualHash,
  };
}

/**
 * Strips control characters and truncates untrusted A2A artifact summaries before display or logging.
 */
export function sanitizeA2AArtifactSummary(raw: string, maxLength = 240): string {
  const cleaned = raw.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength)}…`;
}

/**
 * Creates an HMAC-authenticated cross-agent taint envelope so no intermediate
 * hop can strip Confidentiality (SECRET) or Integrity (UNTRUSTED) bits.
 */
export function createTaintedHandoff(
  authority: AuthorityEngine,
  fromAgent: string,
  toAgent: string,
  sourceLattice: LatticePoint
): A2ATaintEnvelope {
  const timestamp = new Date().toISOString();
  const payload = {
    fromAgent,
    toAgent,
    c: sourceLattice.c,
    i: sourceLattice.i,
    timestamp,
  };
  return {
    ...payload,
    hmacTag: authority.signTaintEnvelope(payload),
  };
}

export function verifyTaintedHandoff(
  authority: AuthorityEngine,
  envelope: A2ATaintEnvelope,
  receiverLattice: LatticePoint
): { valid: boolean; joinedLattice: LatticePoint; reason?: string } {
  const ok = authority.verifyTaintEnvelope(
    {
      fromAgent: envelope.fromAgent,
      toAgent: envelope.toAgent,
      c: envelope.c,
      i: envelope.i,
      timestamp: envelope.timestamp,
    },
    envelope.hmacTag
  );
  if (!ok) {
    return {
      valid: false,
      joinedLattice: receiverLattice,
      reason: 'Forged or tampered A2A taint envelope rejected (HMAC-SHA256 mismatch).',
    };
  }
  const incoming: LatticePoint = { c: envelope.c, i: envelope.i };
  return {
    valid: true,
    joinedLattice: latticeJoin(receiverLattice, incoming),
  };
}

/**
 * Translates an A2A JSON-RPC frame (`message/send`, `tasks/send`, `agent/card`)
 * into the normalized core Action structure (§7.1).
 */
export function a2aRequestToAction(
  frame: A2AJsonRpcRequest,
  context: {
    sessionId: string;
    serverId: string;
    environment?: ServerEnvironment;
  }
): Action {
  const targetMap: Record<A2AJsonRpcRequest['method'], string> = {
    'message/send': 'a2a_send_message',
    'tasks/send': 'a2a_send_task',
    'agent/card': 'a2a_fetch_agent_card',
  };

  const args: Record<string, unknown> = {
    fromAgent: frame.params.fromAgent,
    toAgent: frame.params.toAgent,
    message: frame.params.message,
  };
  if (frame.params.taskId) args.taskId = frame.params.taskId;
  if (frame.params.artifactSummary) {
    args.artifactSummary = sanitizeA2AArtifactSummary(frame.params.artifactSummary);
  }
  if (frame.params.url) {
    args.url = frame.params.url;
  }

  return {
    id: `act_${crypto.randomBytes(6).toString('hex')}`,
    sessionId: context.sessionId,
    protocol: 'a2a-jsonrpc',
    serverId: context.serverId,
    environment: context.environment ?? 'production',
    actor: frame.params.fromAgent,
    target: targetMap[frame.method],
    kind: frame.method === 'agent/card' ? 'discover' : 'invoke',
    args,
    direction: 'inbound',
    timestamp: new Date().toISOString(),
    correlationId: frame.id,
    rawSummary: `A2A ${frame.method}: ${frame.params.fromAgent} -> ${frame.params.toAgent}`,
    estimatedCostUsd: frame.params.estimatedCostUsd,
    capabilityId: frame.params.capabilityId,
    propagatedLattice: frame.params.taintEnvelope
      ? { c: frame.params.taintEnvelope.c, i: frame.params.taintEnvelope.i }
      : undefined,
  };
}
