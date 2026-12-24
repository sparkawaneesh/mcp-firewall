import crypto from 'node:crypto';
import path from 'node:path';
import {
  LATTICE_BOTTOM,
  latticeFromLabels,
  latticeJoin,
  latticeToLabels,
  type LatticePoint,
} from './lattice';
import type {
  PolicyConfig,
  ServerEnvironment,
  SessionState,
  TaintCheckResult,
  TaintEvent,
  TaintLabel,
  ToolPolicyRule,
} from './types';

function matchesSecretPattern(value: string, patterns: string[]): boolean {
  const base = path.basename(value).toLowerCase();
  const normalized = value.toLowerCase();
  return patterns.some((pat) => {
    const lower = pat.toLowerCase();
    if (lower.startsWith('*.')) {
      return base.endsWith(lower.slice(1)) || normalized.endsWith(lower.slice(1));
    }
    return base === lower || normalized.includes(lower);
  });
}

function computeSessionStatus(lattice: LatticePoint): SessionState['status'] {
  if (lattice.c === 1 && lattice.i === 1) return 'tainted_combined';
  if (lattice.c === 1) return 'secret';
  if (lattice.i === 1) return 'untrusted';
  return 'clean';
}

function isInsideSafeException(
  canonicalPaths: Record<string, string>,
  safeRoots: string[] | undefined,
  baseDir?: string
): boolean {
  if (!safeRoots || safeRoots.length === 0) return false;
  const values = Object.values(canonicalPaths);
  if (values.length === 0) return false;
  const anchor = process.cwd() || baseDir || '.';
  const resolvedSafe = safeRoots.map((r) =>
    path.isAbsolute(r) ? path.resolve(r) : path.resolve(anchor, r)
  );
  return values.every((p) => {
    const norm = path.resolve(p);
    return resolvedSafe.some((root) => {
      const rootWithSep = root.endsWith(path.sep) ? root : root + path.sep;
      return norm === root || norm.startsWith(rootWithSep);
    });
  });
}

/**
 * Session-Level Taint Tracking backed by Denning's 4-element product lattice:
 *   L = (C × I, ⊑, ⊔, ⊥) where C = {0: PUBLIC, 1: SECRET}, I = {0: TRUSTED, 1: UNTRUSTED}.
 *   taints: TaintLabel[] is always a strict projection of session.lattice.
 *
 * Non-interference invariant:
 *   Whenever session.lattice.c === 1 (SECRET or ⊤), unexcepted outbound egress is blocked.
 */
export class TaintEngine {
  private readonly sessions = new Map<string, SessionState>();

  public getOrCreateSession(
    sessionId: string,
    actor = 'mcp-client',
    environment: ServerEnvironment = 'local'
  ): SessionState {
    let session = this.sessions.get(sessionId);
    if (!session) {
      const now = new Date().toISOString();
      const lattice: LatticePoint = { ...LATTICE_BOTTOM };
      session = {
        sessionId,
        actor,
        environment,
        createdAt: now,
        updatedAt: now,
        lattice,
        taints: latticeToLabels(lattice),
        taintEvents: [],
        requestCount: 0,
        blockedCount: 0,
        rollbackCount: 0,
        bytesExfiltratedBlocked: 0,
        status: 'clean',
      };
      this.sessions.set(sessionId, session);
    }
    return session;
  }

  public getSession(sessionId: string): SessionState | undefined {
    const found = this.sessions.get(sessionId);
    return found ? structuredClone(found) : undefined;
  }

  public listSessions(): SessionState[] {
    return Array.from(this.sessions.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .map((s) => structuredClone(s));
  }

  public resetSession(sessionId: string): SessionState {
    const existing = this.sessions.get(sessionId);
    const now = new Date().toISOString();
    const lattice: LatticePoint = { ...LATTICE_BOTTOM };
    const fresh: SessionState = {
      sessionId,
      actor: existing?.actor ?? 'mcp-client',
      environment: existing?.environment ?? 'local',
      createdAt: now,
      updatedAt: now,
      lattice,
      taints: [],
      taintEvents: [],
      requestCount: 0,
      blockedCount: 0,
      rollbackCount: 0,
      bytesExfiltratedBlocked: 0,
      status: 'clean',
    };
    this.sessions.set(sessionId, fresh);
    return structuredClone(fresh);
  }

  public evaluate(
    sessionId: string,
    toolName: string,
    serverId: string,
    args: Record<string, unknown>,
    canonicalPaths: Record<string, string>,
    policy: PolicyConfig,
    rule: ToolPolicyRule | undefined,
    sandboxBaseDir?: string
  ): TaintCheckResult {
    const session = this.getOrCreateSession(sessionId);
    const taintsToAdd: TaintLabel[] = [];
    const reasons: Array<{ label: TaintLabel; reason: string }> = [];

    // Check egress sink enforcement BEFORE joining new taint labels
    const isEgress = Boolean(rule?.sink_egress);
    const hasSecret = session.lattice.c === 1;
    const hasUntrusted = session.lattice.i === 1;

    if (isEgress) {
      const safeExceptionApplied = isInsideSafeException(
        canonicalPaths,
        rule?.safe_exception_roots,
        sandboxBaseDir
      );

      if (!safeExceptionApplied) {
        const shouldBlockCombined =
          policy.block_egress_on_untrusted_and_secret && hasUntrusted && hasSecret;
        const shouldBlockSecret = policy.block_egress_on_secret && hasSecret;

        if (shouldBlockCombined || shouldBlockSecret) {
          const activeLabels = session.taints.join(' + ');
          const code = shouldBlockCombined
            ? 'TAINT_COMBINED_EGRESS_BLOCKED'
            : 'TAINT_SECRET_EGRESS_BLOCKED';
          return {
            allowed: false,
            taintsToAdd: [],
            reasons: [],
            violation: {
              stage: 'taint_engine',
              code,
              message: `Blocked egress target "${toolName}" because session "${sessionId}" is at lattice (${session.lattice.c},${session.lattice.i}) [${activeLabels}]. Zero bytes transmitted.`,
              details: {
                sessionId,
                toolName,
                lattice: { ...session.lattice },
                activeTaints: [...session.taints],
                taintSources: session.taintEvents.map((e) => ({
                  label: e.label,
                  toolName: e.toolName,
                  reason: e.reason,
                })),
              },
            },
          };
        }
      } else {
        return {
          allowed: true,
          taintsToAdd: [],
          reasons: [],
          safeExceptionApplied: true,
        };
      }
    }

    if (rule?.source_untrusted) {
      taintsToAdd.push('UNTRUSTED');
      reasons.push({
        label: 'UNTRUSTED',
        reason: `Read external/untrusted content via "${toolName}" on "${serverId}".`,
      });
    }

    let secretDetected = Boolean(rule?.source_secret);
    let secretReason = `Accessed sensitive local resource via "${toolName}" on "${serverId}".`;

    if (!secretDetected) {
      const pathCandidates = [
        ...Object.values(canonicalPaths),
        ...Object.entries(args)
          .filter(([k, v]) => typeof v === 'string' && /path|file/i.test(k))
          .map(([, v]) => v as string),
      ];
      const hit = pathCandidates.find((p) => matchesSecretPattern(p, policy.secret_path_patterns));
      if (hit) {
        secretDetected = true;
        secretReason = `Read sensitive path "${path.basename(hit)}" matching secret policy pattern.`;
      }
    }

    if (secretDetected) {
      taintsToAdd.push('SECRET');
      reasons.push({ label: 'SECRET', reason: secretReason });
    }

    return {
      allowed: true,
      taintsToAdd,
      reasons,
    };
  }

  public applyTaints(
    sessionId: string,
    toolName: string,
    serverId: string,
    reasons: Array<{ label: TaintLabel; reason: string }>
  ): TaintEvent[] {
    const session = this.getOrCreateSession(sessionId);
    const created: TaintEvent[] = [];
    for (const item of reasons) {
      const incoming = latticeFromLabels([item.label]);
      session.lattice = latticeJoin(session.lattice, incoming);
      session.taints = latticeToLabels(session.lattice);
      const event: TaintEvent = {
        id: `tnt_${crypto.randomBytes(6).toString('hex')}`,
        label: item.label,
        toolName,
        serverId,
        reason: item.reason,
        timestamp: new Date().toISOString(),
      };
      session.taintEvents.push(event);
      created.push(event);
    }
    session.updatedAt = new Date().toISOString();
    session.status = computeSessionStatus(session.lattice);
    return created;
  }

  /**
   * Monotonic cross-agent lattice join (A2A handoff):
   *   state_B' = state_B ⊔ state_A
   * Guarantees confidentiality (c) and integrity (i) taint can never decrease across hops.
   */
  public propagateLattice(
    sessionId: string,
    incoming: LatticePoint,
    sourceLabel: string,
    reason: string,
    serverId = 'a2a-bridge'
  ): { previous: LatticePoint; next: LatticePoint; events: TaintEvent[] } {
    const session = this.getOrCreateSession(sessionId);
    const previous: LatticePoint = { ...session.lattice };
    const next = latticeJoin(previous, incoming);
    const events: TaintEvent[] = [];

    const reasons: Array<{ label: TaintLabel; reason: string }> = [];
    if (incoming.i === 1 && previous.i === 0) {
      reasons.push({ label: 'UNTRUSTED', reason });
    }
    if (incoming.c === 1 && previous.c === 0) {
      reasons.push({ label: 'SECRET', reason });
    }

    if (reasons.length > 0) {
      events.push(...this.applyTaints(sessionId, sourceLabel, serverId, reasons));
    } else {
      session.lattice = next;
      session.taints = latticeToLabels(next);
      session.updatedAt = new Date().toISOString();
      session.status = computeSessionStatus(next);
    }

    return { previous, next, events };
  }

  public recordRequest(sessionId: string, outcome: string, bytesPrevented = 0): void {
    const session = this.getOrCreateSession(sessionId);
    session.requestCount += 1;
    if (outcome === 'blocked' || outcome === 'rolled_back') {
      session.blockedCount += 1;
      session.bytesExfiltratedBlocked += bytesPrevented;
    }
    if (outcome === 'rolled_back') {
      session.rollbackCount += 1;
      session.status = 'rolled_back';
    } else {
      session.status = computeSessionStatus(session.lattice);
    }
    session.lastDecision = outcome;
    session.updatedAt = new Date().toISOString();
  }
}
