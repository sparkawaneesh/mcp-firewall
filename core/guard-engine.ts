import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { AuthorityEngine, type CapabilityToken } from './capability';
import {
  GENESIS_PREV_HASH,
  computeJournalEntryHash,
  verifyJournalHashChain,
} from './hash-chain';
import { validateActionInputs } from './input-validator';
import { verifyLatticeAxioms } from './lattice';
import { PinStore } from './pin-store';
import { loadPolicyFromFile, parsePolicyYaml, serializePolicyYaml } from './policy-loader';
import { RollbackManager } from './rollback-manager';
import { TaintEngine } from './taint-engine';
import type {
  Action,
  ApprovalRequest,
  GuardDecision,
  GuardViolation,
  JournalEntry,
  PinVerificationResult,
  PolicyConfig,
  ReversibilityBucket,
  ToolManifest,
} from './types';

export interface GuardEngineOptions {
  policyPath?: string;
  lockfilePath?: string;
  journalPath?: string;
  sandboxRoot: string;
  backupDir: string;
  initialPolicy?: PolicyConfig;
  persist?: boolean;
  authorityKey?: Buffer | string;
}

/**
 * Core protocol-agnostic security engine (§7.1, Stage 1→3 unified).
 * Evaluates normalized Actions across MCP JSON-RPC, A2A v1.0, and REST/WebSockets:
 *   0. Delegated Authority & Restraint (HMAC-SHA256 caveat chain + revocation + budget/call caps)
 *   1. Schema-Drift Pinning (SHA-256 fingerprint + diff)
 *   2. Strict Input Validation (additionalProperties: false + realpath + URL/SSRF allowlist)
 *   3. Denning Lattice Taint Tracking (L = (C × I, ⊑, ⊔, ⊥) -> egress blocking)
 *   4. Transactional Rollback (3-Bucket: undoable snapshot, compensatable log, irreversible queue)
 * Every audit entry is sealed into a tamper-evident SHA-256 hash chain.
 */
export class GuardEngine {
  public readonly authorityEngine: AuthorityEngine;
  public readonly pinStore: PinStore;
  public readonly taintEngine: TaintEngine;
  public readonly rollbackManager: RollbackManager;
  private readonly policyPath?: string;
  private readonly journalPath?: string;
  private readonly sandboxRoot: string;
  private readonly persist: boolean;
  private policy: PolicyConfig;
  private policyYaml: string;
  private readonly journal: JournalEntry[] = [];
  private lastJournalHash: string = GENESIS_PREV_HASH;
  private readonly toolRegistry = new Map<string, Map<string, ToolManifest>>();

  constructor(options: GuardEngineOptions) {
    this.sandboxRoot = path.resolve(options.sandboxRoot);
    this.policyPath = options.policyPath;
    this.journalPath = options.journalPath;
    this.persist = options.persist ?? true;

    if (!fs.existsSync(this.sandboxRoot)) {
      fs.mkdirSync(this.sandboxRoot, { recursive: true });
    }

    if (options.initialPolicy) {
      this.policy = structuredClone(options.initialPolicy);
      this.policyYaml = serializePolicyYaml(this.policy);
    } else if (this.policyPath) {
      const loaded = loadPolicyFromFile(this.policyPath, path.join(this.sandboxRoot, 'work'));
      this.policy = loaded.policy;
      this.policyYaml = loaded.yamlText;
    } else {
      throw new Error('GuardEngine requires either initialPolicy or policyPath.');
    }

    this.authorityEngine = new AuthorityEngine(options.authorityKey);
    this.pinStore = new PinStore({
      lockfilePath: this.persist ? options.lockfilePath : undefined,
      autoPinOnFirstSeen: this.policy.auto_pin_on_first_seen,
      persist: this.persist,
    });
    this.taintEngine = new TaintEngine();
    this.rollbackManager = new RollbackManager({
      sandboxRoot: this.sandboxRoot,
      backupDir: options.backupDir,
    });

    if (this.persist && this.journalPath && fs.existsSync(this.journalPath)) {
      this.loadJournalFromDisk();
    }
  }

  private loadJournalFromDisk(): void {
    if (!this.journalPath || !fs.existsSync(this.journalPath)) return;
    const content = fs.readFileSync(this.journalPath, 'utf-8');
    const lines = content.split('\n').filter(Boolean);
    const parsed: JournalEntry[] = [];
    for (const line of lines) {
      try {
        parsed.push(JSON.parse(line) as JournalEntry);
      } catch {
        // Skip malformed lines
      }
    }

    // If legacy unchained entries exist from Stage 1, start a fresh genesis hash chain
    // so integrity verification starts accurately from entry 0 rather than failing on old format.
    const allChained = parsed.every((e) => Boolean(e.prevHash && e.entryHash));
    if (!allChained && parsed.length > 0) {
      const legacyBackup = `${this.journalPath}.pre-chain.bak`;
      try {
        if (!fs.existsSync(legacyBackup)) {
          fs.copyFileSync(this.journalPath, legacyBackup);
        }
        fs.writeFileSync(this.journalPath, '', 'utf-8');
      } catch {
        // Keep empty in-memory chain if backup cannot be written
      }
      this.journal.length = 0;
      this.lastJournalHash = GENESIS_PREV_HASH;
      return;
    }

    // Keep full window consistent with genesis chain verification
    const check = verifyJournalHashChain(parsed);
    if (!check.valid && parsed.length > 0) {
      this.journal.push(...parsed);
      this.lastJournalHash = parsed[parsed.length - 1].entryHash ?? GENESIS_PREV_HASH;
      return;
    }

    this.journal.push(...parsed);
    this.lastJournalHash = check.headHash;
  }

  public appendJournal(entry: Omit<JournalEntry, 'id' | 'timestamp' | 'prevHash' | 'entryHash'>): JournalEntry {
    const base = {
      id: `jrn_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...entry,
    };
    const prevHash = this.lastJournalHash;
    const entryHash = computeJournalEntryHash(prevHash, base);
    const full: JournalEntry = {
      ...base,
      prevHash,
      entryHash,
    };
    this.lastJournalHash = entryHash;
    this.journal.push(full);
    if (this.persist && this.journalPath) {
      const dir = path.dirname(this.journalPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.appendFileSync(this.journalPath, JSON.stringify(full) + '\n', 'utf-8');
    }
    return full;
  }

  public verifyAuditChain() {
    return verifyJournalHashChain(this.journal);
  }

  public verifyAllProofs() {
    const lattice = verifyLatticeAxioms();
    const auditChain = this.verifyAuditChain();
    const pins = this.pinStore.listPins();
    return {
      verifiedAt: new Date().toISOString(),
      allValid: lattice.valid && auditChain.valid,
      lattice,
      auditChain,
      activePins: pins.length,
      activeCapabilities: this.authorityEngine.listTokens().length,
      revokedCapabilities: this.authorityEngine.listTokens().filter((t) => t.revoked).length,
    };
  }

  public getJournal(limit = 150): JournalEntry[] {
    return this.journal.slice(-limit).reverse().map((j) => structuredClone(j));
  }

  public getJournalRawJsonl(): string {
    return this.journal.map((j) => JSON.stringify(j)).join('\n') + (this.journal.length ? '\n' : '');
  }

  public getPolicy(): PolicyConfig {
    return structuredClone(this.policy);
  }

  public getPolicyYaml(): string {
    return this.policyYaml;
  }

  public updatePolicyFromYaml(yamlText: string): { valid: boolean; policy?: PolicyConfig; errors: string[] } {
    const result = parsePolicyYaml(yamlText);
    if (!result.valid || !result.policy) {
      return result;
    }
    this.policy = result.policy;
    this.policyYaml = YAML.stringify(result.policy);
    this.pinStore.setAutoPin(this.policy.auto_pin_on_first_seen);
    if (this.persist && this.policyPath) {
      fs.writeFileSync(this.policyPath, this.policyYaml, 'utf-8');
    }
    this.appendJournal({
      eventType: 'policy_updated',
      outcome: 'info',
      message: `Updated declarative policy.yaml (mode=${this.policy.mode}, ${Object.keys(this.policy.tools).length} tool rules).`,
      metadata: {
        mode: this.policy.mode,
        approvedRoots: this.policy.approved_roots,
        toolRuleCount: Object.keys(this.policy.tools).length,
      },
    });
    return { valid: true, policy: this.getPolicy(), errors: [] };
  }

  public registerServerTools(serverId: string, tools: ToolManifest[]): PinVerificationResult[] {
    const map = new Map<string, ToolManifest>();
    for (const tool of tools) {
      map.set(tool.name, structuredClone(tool));
    }
    this.toolRegistry.set(serverId, map);

    const verifications = this.pinStore.verifyManifestList(serverId, tools, {
      allowInitialAutoPin: this.policy.auto_pin_on_first_seen,
    });

    const drifted = verifications.filter((v) => v.status === 'drift');
    const newlyPinned = verifications.filter((v) => v.status === 'pinned_initial');

    if (drifted.length > 0) {
      for (const d of drifted) {
        this.appendJournal({
          eventType: 'schema_drift',
          serverId,
          target: d.toolName,
          outcome: 'blocked',
          message: `Schema drift detected for "${d.toolName}" on "${serverId}" (expected ${d.expectedHash?.slice(0, 10)}…, got ${d.actualHash.slice(0, 10)}…).`,
          metadata: {
            expectedHash: d.expectedHash,
            actualHash: d.actualHash,
          },
        });
      }
    } else {
      this.appendJournal({
        eventType: 'tools_list',
        serverId,
        outcome: 'allowed',
        message: `Verified tools/list manifest for "${serverId}" (${tools.length} tools, ${newlyPinned.length} newly pinned).`,
      });
    }

    return verifications;
  }

  public getRegisteredTool(serverId: string, toolName: string): ToolManifest | undefined {
    return this.toolRegistry.get(serverId)?.get(toolName);
  }

  public approvePinUpdate(serverId: string, manifest: ToolManifest, approvedBy = 'security-operator') {
    const pin = this.pinStore.pinTool(serverId, manifest, approvedBy);
    let serverMap = this.toolRegistry.get(serverId);
    if (!serverMap) {
      serverMap = new Map();
      this.toolRegistry.set(serverId, serverMap);
    }
    serverMap.set(manifest.name, structuredClone(manifest));
    this.appendJournal({
      eventType: 'pin_approved',
      serverId,
      target: manifest.name,
      outcome: 'info',
      message: `Approved new SHA-256 pin rev ${pin.revision} for "${manifest.name}" on "${serverId}" (${pin.sha256.slice(0, 12)}…).`,
      metadata: { revision: pin.revision, sha256: pin.sha256, approvedBy },
    });
    return pin;
  }

  /**
   * Evaluates a single normalized Action through all 5 deterministic layers (0..4).
   * When a policy violation occurs in a session with prior undoable snapshots
   * or compensatable actions, transactional rollback fires automatically.
   */
  public evaluateAction(
    action: Action,
    options?: {
      toolManifest?: ToolManifest;
      capabilityToken?: CapabilityToken;
      skipApprovalQueue?: boolean;
      estimatedPayloadBytes?: number;
      nowMs?: number;
    }
  ): GuardDecision {
    const start = performance.now();
    const session = this.taintEngine.getOrCreateSession(
      action.sessionId,
      action.actor,
      action.environment
    );
    const rule = this.policy.tools[action.target];
    const bucket: ReversibilityBucket = this.rollbackManager.classifyBucket(
      rule,
      this.policy.default_bucket
    );
    const manifest =
      options?.toolManifest ?? this.getRegisteredTool(action.serverId, action.target);
    const violations: GuardViolation[] = [];

    const buildBlocked = (
      stage: Exclude<GuardDecision['stage'], 'allowed'>,
      pinCheck?: PinVerificationResult
    ): GuardDecision => {
      let restoredFiles: string[] = [];
      let compensatedActions: string[] = [];
      let rollbackTriggered = false;

      if (this.policy.auto_rollback_on_violation) {
        const rb = this.rollbackManager.rollbackSession(action.sessionId);
        if (rb.restoredFiles.length > 0 || rb.compensatedActions.length > 0) {
          rollbackTriggered = true;
          restoredFiles = rb.restoredFiles;
          compensatedActions = rb.compensatedActions;
          this.appendJournal({
            eventType: 'rollback_executed',
            sessionId: action.sessionId,
            serverId: action.serverId,
            environment: action.environment,
            target: action.target,
            outcome: 'restored',
            message: `Auto-rollback executed for session "${action.sessionId}": restored ${restoredFiles.length} file(s), executed ${compensatedActions.length} compensating action(s).`,
            metadata: { restoredFiles, compensatedActions, snapshotIds: rb.snapshotIds },
          });
        }
      }

      const bytesPrevented =
        options?.estimatedPayloadBytes ??
        (stage === 'taint_engine' ? Buffer.byteLength(JSON.stringify(action.args), 'utf-8') : 0);
      const outcome = rollbackTriggered ? 'rolled_back' : 'blocked';
      this.taintEngine.recordRequest(action.sessionId, outcome, bytesPrevented);
      const updatedSession = this.taintEngine.getOrCreateSession(action.sessionId);

      const summary = violations.map((v) => v.message).join(' ');
      this.appendJournal({
        eventType:
          stage === 'delegated_authority'
            ? 'capability_denied'
            : stage === 'schema_pin'
              ? 'schema_drift'
              : stage === 'input_validation'
                ? 'input_rejected'
                : 'egress_blocked',
        sessionId: action.sessionId,
        serverId: action.serverId,
        environment: action.environment,
        target: action.target,
        outcome: rollbackTriggered ? 'restored' : 'blocked',
        message: `${summary}${rollbackTriggered ? ` Rolled back: ${restoredFiles.join(', ') || compensatedActions.join(', ')}.` : ''}`,
        metadata: {
          protocol: action.protocol,
          violations: violations.map((v) => v.code),
          bytesPrevented,
          restoredFiles,
          compensatedActions,
          capabilityId: action.capabilityId ?? options?.capabilityToken?.claims.tokenId,
        },
      });

      return {
        actionId: action.id,
        sessionId: action.sessionId,
        serverId: action.serverId,
        toolName: action.target,
        protocol: action.protocol,
        outcome,
        stage,
        bucket,
        violations,
        taintsApplied: [],
        sessionTaints: [...updatedSession.taints],
        sessionLattice: { ...updatedSession.lattice },
        pinCheck,
        capabilityId: action.capabilityId ?? options?.capabilityToken?.claims.tokenId,
        rollbackTriggered,
        restoredFiles,
        compensatedActions,
        bytesPrevented,
        latencyMs: Number((performance.now() - start).toFixed(2)),
        timestamp: new Date().toISOString(),
        summary,
      };
    };

    // LAYER 0: Delegated Authority & Restraint (Stage 3 — Macaroon HMAC-SHA256 caveat chain)
    const tokenToCheck =
      options?.capabilityToken ??
      (action.capabilityId ? this.authorityEngine.getToken(action.capabilityId) : undefined);
    if (action.capabilityId && !tokenToCheck && this.policy.mode === 'enforce') {
      violations.push({
        stage: 'delegated_authority',
        code: 'CAPABILITY_NOT_FOUND',
        message: `Delegated capability "${action.capabilityId}" was not found or has not been issued by this authority.`,
      });
      return buildBlocked('delegated_authority');
    }
    if (tokenToCheck && this.policy.mode === 'enforce') {
      const capCheck = this.authorityEngine.evaluate(tokenToCheck, action, {
        estimatedCostUsd: action.estimatedCostUsd ?? 0,
        commitUsage: true,
        nowMs: options?.nowMs,
      });
      if (!capCheck.allowed) {
        violations.push({
          stage: 'delegated_authority',
          code: capCheck.code ?? 'CAPABILITY_DENIED',
          message: capCheck.message ?? 'Delegated capability denied this action.',
          details: {
            tokenId: tokenToCheck.claims.tokenId,
            effective: capCheck.effective,
            usage: capCheck.usage,
          },
        });
        return buildBlocked('delegated_authority');
      }
    }

    // LAYER 1: Schema-Drift Pinning (§3.1)
    let pinCheck: PinVerificationResult | undefined;
    if (manifest) {
      pinCheck = this.pinStore.verifyTool(action.serverId, manifest, {
        allowInitialAutoPin: this.policy.auto_pin_on_first_seen,
      });
      if (this.policy.block_on_schema_drift && this.policy.mode === 'enforce') {
        if (pinCheck.status === 'drift') {
          violations.push({
            stage: 'schema_pin',
            code: 'SCHEMA_DRIFT_DETECTED',
            message: `Tool "${action.target}" on "${action.serverId}" failed SHA-256 pin verification (expected ${pinCheck.expectedHash?.slice(0, 12)}…, received ${pinCheck.actualHash.slice(0, 12)}…). Execution halted.`,
            details: {
              expectedHash: pinCheck.expectedHash,
              actualHash: pinCheck.actualHash,
            },
          });
          return buildBlocked('schema_pin', pinCheck);
        }
        if (pinCheck.status === 'unpinned') {
          violations.push({
            stage: 'schema_pin',
            code: 'UNPINNED_TOOL',
            message: `Tool "${action.target}" has no approved SHA-256 pin in pins.lock.json.`,
          });
          return buildBlocked('schema_pin', pinCheck);
        }
      }
    }

    // LAYER 2: Strict Input Validation & Path Canonicalization (§3.2)
    const validation = validateActionInputs(
      action.args,
      manifest?.inputSchema,
      this.policy,
      rule,
      this.sandboxRoot
    );
    if (!validation.valid && this.policy.mode === 'enforce') {
      violations.push(...validation.violations);
      return buildBlocked('input_validation', pinCheck);
    }

    // LAYER 3: Denning Lattice Taint Tracking (§3.3)
    const taintResult = this.taintEngine.evaluate(
      action.sessionId,
      action.target,
      action.serverId,
      validation.sanitizedArgs,
      validation.canonicalPaths,
      this.policy,
      rule,
      this.sandboxRoot
    );
    if (!taintResult.allowed && taintResult.violation && this.policy.mode === 'enforce') {
      violations.push(taintResult.violation);
      return buildBlocked('taint_engine', pinCheck);
    }

    // LAYER 4: 3-Bucket Action Classification & Transactional Protection (§3.4)
    if (bucket === 'irreversible' && !options?.skipApprovalQueue && this.policy.mode === 'enforce') {
      const approval = this.rollbackManager.queueIrreversible(
        action,
        session.taints,
        `Irreversible action "${action.target}" (${action.protocol}) paused pending explicit human approval.`
      );
      this.taintEngine.recordRequest(action.sessionId, 'paused_approval');
      this.appendJournal({
        eventType: 'approval_queued',
        sessionId: action.sessionId,
        serverId: action.serverId,
        environment: action.environment,
        target: action.target,
        outcome: 'paused',
        message: `Paused irreversible action "${action.target}" in human approval queue (${approval.id}).`,
        metadata: { approvalId: approval.id, protocol: action.protocol, taints: session.taints },
      });
      return {
        actionId: action.id,
        sessionId: action.sessionId,
        serverId: action.serverId,
        toolName: action.target,
        protocol: action.protocol,
        outcome: 'paused_approval',
        stage: 'rollback_manager',
        bucket,
        violations: [],
        taintsApplied: [],
        sessionTaints: [...session.taints],
        sessionLattice: { ...session.lattice },
        pinCheck,
        approvalId: approval.id,
        capabilityId: action.capabilityId ?? options?.capabilityToken?.claims.tokenId,
        rollbackTriggered: false,
        restoredFiles: [],
        compensatedActions: [],
        bytesPrevented: 0,
        latencyMs: Number((performance.now() - start).toFixed(2)),
        timestamp: new Date().toISOString(),
        summary: `Paused "${action.target}" in human approval queue (${approval.id}).`,
      };
    }

    // Pre-execution snapshot for locally undoable file mutations
    let snapshotId: string | undefined;
    if (bucket === 'undoable' && rule?.snapshot_path_arg) {
      const resolvedTarget = validation.canonicalPaths[rule.snapshot_path_arg];
      if (resolvedTarget) {
        const snap = this.rollbackManager.captureSnapshot(action, resolvedTarget);
        snapshotId = snap.id;
        this.appendJournal({
          eventType: 'snapshot_captured',
          sessionId: action.sessionId,
          serverId: action.serverId,
          environment: action.environment,
          target: action.target,
          outcome: 'info',
          message: `Captured pre-edit snapshot "${snap.relativePath}" (${snap.id}) before forwarding "${action.target}".`,
          metadata: { snapshotId: snap.id, relativePath: snap.relativePath, sha256: snap.previousSha256 },
        });
      }
    }

    // Register compensating inverse call for compensatable bucket
    let compensatingId: string | undefined;
    if (bucket === 'compensatable') {
      const comp = this.rollbackManager.recordCompensatingAction(action, rule ?? { bucket });
      compensatingId = comp.id;
      this.appendJournal({
        eventType: 'compensation_armed',
        sessionId: action.sessionId,
        serverId: action.serverId,
        environment: action.environment,
        target: action.target,
        outcome: 'info',
        message: `Armed compensating action "${comp.compensateTool}" for "${action.target}".`,
        metadata: { compensatingId: comp.id, compensateTool: comp.compensateTool },
      });
    }

    // Stamp lattice taints on allowed reads
    const taintEvents = this.taintEngine.applyTaints(
      action.sessionId,
      action.target,
      action.serverId,
      taintResult.reasons
    );
    for (const ev of taintEvents) {
      this.appendJournal({
        eventType: 'taint_stamped',
        sessionId: action.sessionId,
        serverId: action.serverId,
        environment: action.environment,
        target: action.target,
        outcome: 'info',
        message: `Stamped session "${action.sessionId}" with ${ev.label === 'UNTRUSTED' ? 'Orange Ink (UNTRUSTED)' : 'Red Ink (SECRET)'}: ${ev.reason}`,
        metadata: { label: ev.label, taintEventId: ev.id, protocol: action.protocol },
      });
    }

    this.taintEngine.recordRequest(action.sessionId, 'allowed');
    const updatedSession = this.taintEngine.getOrCreateSession(action.sessionId);

    const allowedSummary =
      taintEvents.length > 0
        ? `Allowed "${action.target}"; lattice now (${updatedSession.lattice.c},${updatedSession.lattice.i}) [${updatedSession.taints.join(' + ')}].`
        : snapshotId
          ? `Allowed "${action.target}"; pre-edit snapshot ${snapshotId} saved.`
          : taintResult.safeExceptionApplied
            ? `Allowed "${action.target}" via safe_exception_roots directory scope.`
            : `Allowed "${action.target}" via ${action.protocol} (all deterministic checks passed).`;

    this.appendJournal({
      eventType: 'tools_call',
      sessionId: action.sessionId,
      serverId: action.serverId,
      environment: action.environment,
      target: action.target,
      outcome: 'allowed',
      message: allowedSummary,
      metadata: {
        protocol: action.protocol,
        bucket,
        snapshotId,
        compensatingId,
        lattice: updatedSession.lattice,
        taints: updatedSession.taints,
        capabilityId: action.capabilityId ?? options?.capabilityToken?.claims.tokenId,
      },
    });

    return {
      actionId: action.id,
      sessionId: action.sessionId,
      serverId: action.serverId,
      toolName: action.target,
      protocol: action.protocol,
      outcome: 'allowed',
      stage: 'allowed',
      bucket,
      violations: [],
      taintsApplied: taintEvents.map((t) => t.label),
      sessionTaints: [...updatedSession.taints],
      sessionLattice: { ...updatedSession.lattice },
      pinCheck,
      snapshotId,
      compensatingId,
      capabilityId: action.capabilityId ?? options?.capabilityToken?.claims.tokenId,
      rollbackTriggered: false,
      restoredFiles: [],
      compensatedActions: [],
      bytesPrevented: 0,
      latencyMs: Number((performance.now() - start).toFixed(2)),
      timestamp: new Date().toISOString(),
      summary: allowedSummary,
    };
  }

  public resolveApproval(
    approvalId: string,
    decision: 'approved' | 'rejected',
    resolvedBy = 'security-operator',
    resolutionNote?: string
  ): ApprovalRequest | undefined {
    const resolved = this.rollbackManager.resolveApproval(
      approvalId,
      decision,
      resolvedBy,
      resolutionNote
    );
    if (!resolved) return undefined;
    this.appendJournal({
      eventType: 'approval_resolved',
      sessionId: resolved.sessionId,
      serverId: resolved.action.serverId,
      environment: resolved.action.environment,
      target: resolved.action.target,
      outcome: decision === 'approved' ? 'allowed' : 'blocked',
      message: `Human operator ${decision} queued action "${resolved.action.target}" (${approvalId}).`,
      metadata: { approvalId, resolvedBy, resolutionNote },
    });
    return resolved;
  }

  public resetSession(sessionId: string) {
    const fresh = this.taintEngine.resetSession(sessionId);
    this.rollbackManager.clearSessionRecords(sessionId);
    this.appendJournal({
      eventType: 'session_reset',
      sessionId,
      outcome: 'info',
      message: `Reset lattice state to (0,0) ⊥ CLEAN and cleared records for "${sessionId}".`,
    });
    return fresh;
  }

  public getSandboxRoot(): string {
    return this.sandboxRoot;
  }
}
