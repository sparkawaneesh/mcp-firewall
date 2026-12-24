import crypto from 'node:crypto';
import { canonicalizeCompact } from './canonical';
import type { Action, ProtocolName } from './types';

export interface CapabilityRootClaims {
  tokenId: string;
  issuer: string;
  subject: string;
  issuedAt: string;
  expiresAt: string;
  readOnly: boolean;
  maxSpendUsd: number;
  maxCalls: number;
  allowedTargets: string[];
  allowedProtocols: ProtocolName[];
}

export type CapabilityCaveat =
  | { type: 'read_only'; value: true }
  | { type: 'max_spend_usd'; value: number }
  | { type: 'max_calls'; value: number }
  | { type: 'expires_before'; value: string }
  | { type: 'allow_targets'; value: string[] }
  | { type: 'allow_protocols'; value: ProtocolName[] };

export interface CapabilityToken {
  claims: CapabilityRootClaims;
  caveats: CapabilityCaveat[];
  /** Terminal HMAC-SHA256 tag over the caveat chain */
  signature: string;
}

export interface EffectiveAuthority {
  tokenId: string;
  subject: string;
  issuer: string;
  readOnly: boolean;
  maxSpendUsd: number;
  maxCalls: number;
  expiresAt: string;
  allowedTargets: string[];
  allowedProtocols: ProtocolName[];
  caveatCount: number;
}

export interface CapabilityUsage {
  spentUsd: number;
  callsMade: number;
}

export interface CapabilityCheckResult {
  allowed: boolean;
  code?: string;
  message?: string;
  effective?: EffectiveAuthority;
  usage?: CapabilityUsage;
}

const WRITE_OR_MUTATING_TARGET =
  /^(write_|edit_|delete_|send_|http_post|http_put|http_patch|http_delete|git_push|update_|create_|ws_send|POST|PUT|PATCH|DELETE)/i;

export function isMutatingTarget(target: string): boolean {
  return WRITE_OR_MUTATING_TARGET.test(target);
}

function hmacHex(key: Buffer | string, payload: string): string {
  return crypto.createHmac('sha256', key).update(payload).digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b) || a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

/**
 * Cryptographic Capability Attenuation (Macaroon-style HMAC-SHA256 Caveat Chain)
 * plus instant O(1) revocation and Ed25519 Agent Card asymmetric verification.
 *
 * Security property (monotonic attenuation):
 * Any holder of token T can append caveat c_k and derive sig_k = HMAC(sig_{k-1}, canonical(c_k))
 * without possessing K_root. Because verification folds caveats strictly via intersection/min,
 * a delegate can only narrow—never widen—authority.
 */
export class AuthorityEngine {
  private readonly rootKey: Buffer;
  private readonly revoked = new Map<string, { revokedAt: string; reason: string }>();
  private readonly usage = new Map<string, CapabilityUsage>();
  private readonly issuedTokens = new Map<string, CapabilityToken>();

  constructor(rootKey?: Buffer | string) {
    if (rootKey) {
      this.rootKey = typeof rootKey === 'string' ? Buffer.from(rootKey, 'utf-8') : rootKey;
    } else if (process.env.PINLOCK_AUTHORITY_KEY) {
      this.rootKey = Buffer.from(process.env.PINLOCK_AUTHORITY_KEY, 'utf-8');
    } else {
      this.rootKey = crypto.randomBytes(32);
    }
  }

  public mint(input: {
    issuer?: string;
    subject: string;
    ttlSeconds?: number;
    readOnly?: boolean;
    maxSpendUsd?: number;
    maxCalls?: number;
    allowedTargets?: string[];
    allowedProtocols?: ProtocolName[];
  }): CapabilityToken {
    const now = Date.now();
    const ttl = Math.max(10, Math.min(input.ttlSeconds ?? 3600, 86_400 * 30));
    const claims: CapabilityRootClaims = {
      tokenId: `cap_${crypto.randomBytes(8).toString('hex')}`,
      issuer: input.issuer ?? 'pinlock-root-authority',
      subject: input.subject.trim() || 'agent-session',
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttl * 1000).toISOString(),
      readOnly: Boolean(input.readOnly ?? false),
      maxSpendUsd: Math.max(0, Number(input.maxSpendUsd ?? 25)),
      maxCalls: Math.max(1, Math.floor(Number(input.maxCalls ?? 50))),
      allowedTargets: input.allowedTargets ? [...new Set(input.allowedTargets)] : ['*'],
      allowedProtocols:
        input.allowedProtocols && input.allowedProtocols.length > 0
          ? [...new Set(input.allowedProtocols)]
          : ['mcp-jsonrpc', 'a2a-jsonrpc', 'http-rest'],
    };

    const sig0 = hmacHex(this.rootKey, canonicalizeCompact(claims));
    const token: CapabilityToken = { claims, caveats: [], signature: sig0 };
    this.issuedTokens.set(claims.tokenId, structuredClone(token));
    this.usage.set(claims.tokenId, { spentUsd: 0, callsMade: 0 });
    return structuredClone(token);
  }

  /**
   * Anyone holding `token` can attenuate it strictly using only `token.signature`
   * (no access to rootKey required).
   */
  public attenuate(token: CapabilityToken, newCaveats: CapabilityCaveat[]): CapabilityToken {
    let sig = token.signature;
    const caveats = [...token.caveats];
    for (const caveat of newCaveats) {
      sig = hmacHex(Buffer.from(sig, 'hex'), canonicalizeCompact(caveat));
      caveats.push(structuredClone(caveat));
    }
    const derived: CapabilityToken = {
      claims: structuredClone(token.claims),
      caveats,
      signature: sig,
    };
    this.issuedTokens.set(derived.claims.tokenId, structuredClone(derived));
    if (!this.usage.has(derived.claims.tokenId)) {
      this.usage.set(derived.claims.tokenId, { spentUsd: 0, callsMade: 0 });
    }
    return structuredClone(derived);
  }

  public revoke(tokenId: string, reason = 'Manual mid-task revocation'): {
    tokenId: string;
    revokedAt: string;
    reason: string;
  } {
    const entry = { revokedAt: new Date().toISOString(), reason };
    this.revoked.set(tokenId, entry);
    return { tokenId, ...entry };
  }

  public isRevoked(tokenId: string): boolean {
    return this.revoked.has(tokenId);
  }

  public getRevocationInfo(tokenId: string) {
    return this.revoked.get(tokenId);
  }

  public listTokens(): Array<{
    token: CapabilityToken;
    effective: EffectiveAuthority;
    usage: CapabilityUsage;
    revoked: boolean;
    revocationReason?: string;
  }> {
    return Array.from(this.issuedTokens.values())
      .map((token) => {
        const rev = this.revoked.get(token.claims.tokenId);
        return {
          token: structuredClone(token),
          effective: this.computeEffectiveAuthority(token),
          usage: structuredClone(this.usage.get(token.claims.tokenId) ?? { spentUsd: 0, callsMade: 0 }),
          revoked: Boolean(rev),
          revocationReason: rev?.reason,
        };
      })
      .sort((a, b) => b.token.claims.issuedAt.localeCompare(a.token.claims.issuedAt));
  }

  public getToken(tokenId: string): CapabilityToken | undefined {
    const found = this.issuedTokens.get(tokenId);
    return found ? structuredClone(found) : undefined;
  }

  public verifySignature(token: CapabilityToken): boolean {
    let expected = hmacHex(this.rootKey, canonicalizeCompact(token.claims));
    for (const caveat of token.caveats) {
      expected = hmacHex(Buffer.from(expected, 'hex'), canonicalizeCompact(caveat));
    }
    return constantTimeHexEqual(expected, token.signature);
  }

  /**
   * Computes monotonic intersection of root claims and every appended caveat.
   * Caveats can NEVER expand scope, spend, calls, protocols, or lifetime.
   */
  public computeEffectiveAuthority(token: CapabilityToken): EffectiveAuthority {
    let readOnly = token.claims.readOnly;
    let maxSpendUsd = token.claims.maxSpendUsd;
    let maxCalls = token.claims.maxCalls;
    let expiresAtMs = Date.parse(token.claims.expiresAt);
    let allowedTargets = new Set<string>(token.claims.allowedTargets);
    let allowedProtocols = new Set<ProtocolName>(token.claims.allowedProtocols);

    for (const caveat of token.caveats) {
      switch (caveat.type) {
        case 'read_only':
          readOnly = readOnly || caveat.value;
          break;
        case 'max_spend_usd':
          maxSpendUsd = Math.min(maxSpendUsd, Math.max(0, caveat.value));
          break;
        case 'max_calls':
          maxCalls = Math.min(maxCalls, Math.max(0, Math.floor(caveat.value)));
          break;
        case 'expires_before': {
          const ts = Date.parse(caveat.value);
          if (Number.isFinite(ts)) expiresAtMs = Math.min(expiresAtMs, ts);
          break;
        }
        case 'allow_targets': {
          const next = new Set(caveat.value);
          if (allowedTargets.has('*')) {
            allowedTargets = next;
          } else {
            allowedTargets = new Set(Array.from(allowedTargets).filter((t) => next.has(t)));
          }
          break;
        }
        case 'allow_protocols': {
          const next = new Set(caveat.value);
          allowedProtocols = new Set(Array.from(allowedProtocols).filter((p) => next.has(p)));
          break;
        }
      }
    }

    return {
      tokenId: token.claims.tokenId,
      subject: token.claims.subject,
      issuer: token.claims.issuer,
      readOnly,
      maxSpendUsd,
      maxCalls,
      expiresAt: new Date(expiresAtMs).toISOString(),
      allowedTargets: Array.from(allowedTargets),
      allowedProtocols: Array.from(allowedProtocols),
      caveatCount: token.caveats.length,
    };
  }

  public evaluate(
    token: CapabilityToken,
    action: Action,
    options?: { estimatedCostUsd?: number; commitUsage?: boolean; nowMs?: number }
  ): CapabilityCheckResult {
    const nowMs = options?.nowMs ?? Date.now();
    const cost = Math.max(0, Number(options?.estimatedCostUsd ?? 0));

    if (!this.verifySignature(token)) {
      return {
        allowed: false,
        code: 'CAPABILITY_INVALID_SIGNATURE',
        message: 'Delegated capability failed constant-time HMAC-SHA256 caveat chain verification.',
      };
    }

    if (this.revoked.has(token.claims.tokenId)) {
      const rev = this.revoked.get(token.claims.tokenId)!;
      return {
        allowed: false,
        code: 'CAPABILITY_REVOKED',
        message: `Capability "${token.claims.tokenId}" was revoked mid-task (${rev.reason}).`,
      };
    }

    const effective = this.computeEffectiveAuthority(token);
    const currentUsage = this.usage.get(token.claims.tokenId) ?? { spentUsd: 0, callsMade: 0 };

    if (nowMs > Date.parse(effective.expiresAt)) {
      return {
        allowed: false,
        code: 'CAPABILITY_EXPIRED',
        message: `Capability "${effective.tokenId}" expired at ${effective.expiresAt}.`,
        effective,
        usage: currentUsage,
      };
    }

    if (!effective.allowedProtocols.includes(action.protocol)) {
      return {
        allowed: false,
        code: 'CAPABILITY_PROTOCOL_DENIED',
        message: `Protocol "${action.protocol}" is outside delegated protocols [${effective.allowedProtocols.join(', ')}].`,
        effective,
        usage: currentUsage,
      };
    }

    const targetAllowed =
      effective.allowedTargets.includes('*') ||
      effective.allowedTargets.includes(action.target) ||
      effective.allowedTargets.some(
        (pat) => pat.endsWith('*') && action.target.startsWith(pat.slice(0, -1))
      );
    if (!targetAllowed) {
      return {
        allowed: false,
        code: 'CAPABILITY_TARGET_DENIED',
        message: `Target "${action.target}" is outside delegated target scope [${effective.allowedTargets.join(', ')}].`,
        effective,
        usage: currentUsage,
      };
    }

    if (effective.readOnly && isMutatingTarget(action.target)) {
      return {
        allowed: false,
        code: 'CAPABILITY_READ_ONLY',
        message: `Read-only capability denied mutating target "${action.target}".`,
        effective,
        usage: currentUsage,
      };
    }

    if (currentUsage.callsMade + 1 > effective.maxCalls) {
      return {
        allowed: false,
        code: 'CAPABILITY_CALL_CAP_EXCEEDED',
        message: `Call cap reached (${currentUsage.callsMade}/${effective.maxCalls}).`,
        effective,
        usage: currentUsage,
      };
    }

    if (currentUsage.spentUsd + cost > effective.maxSpendUsd + 1e-9) {
      return {
        allowed: false,
        code: 'CAPABILITY_SPEND_CAP_EXCEEDED',
        message: `Spend cap exceeded: $${(currentUsage.spentUsd + cost).toFixed(2)} > $${effective.maxSpendUsd.toFixed(2)}.`,
        effective,
        usage: currentUsage,
      };
    }

    const nextUsage: CapabilityUsage = {
      spentUsd: Number((currentUsage.spentUsd + cost).toFixed(4)),
      callsMade: currentUsage.callsMade + 1,
    };
    if (options?.commitUsage !== false) {
      this.usage.set(token.claims.tokenId, nextUsage);
    }

    return { allowed: true, effective, usage: nextUsage };
  }

  /**
   * Signs an A2A cross-agent taint envelope so intermediate hops cannot strip
   * or downgrade Confidentiality/Integrity lattice labels.
   */
  public signTaintEnvelope(payload: { fromAgent: string; toAgent: string; c: 0 | 1; i: 0 | 1; timestamp: string }): string {
    return hmacHex(this.rootKey, canonicalizeCompact({ kind: 'pinlock-taint-envelope', ...payload }));
  }

  public verifyTaintEnvelope(
    payload: { fromAgent: string; toAgent: string; c: 0 | 1; i: 0 | 1; timestamp: string },
    tag: string
  ): boolean {
    const expected = this.signTaintEnvelope(payload);
    return constantTimeHexEqual(expected, tag);
  }
}

/**
 * Native Node.js Ed25519 helpers for signing and verifying A2A Agent Cards
 * (`/.well-known/agent-card.json` / `/.well-known/agent.json`) without external packages.
 */
export function generateAgentSigningKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

export function signCanonicalEd25519(canonicalPayload: string, privateKeyPem: string): string {
  return crypto.sign(null, Buffer.from(canonicalPayload, 'utf-8'), privateKeyPem).toString('base64');
}

export function verifyCanonicalEd25519(
  canonicalPayload: string,
  signatureBase64: string,
  publicKeyPem: string
): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalPayload, 'utf-8'),
      publicKeyPem,
      Buffer.from(signatureBase64, 'base64')
    );
  } catch {
    return false;
  }
}
