import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from './canonical';
import type {
  Action,
  ApprovalRequest,
  CompensatingRecord,
  ReversibilityBucket,
  SnapshotRecord,
  TaintLabel,
  ToolPolicyRule,
} from './types';

export interface RollbackOutcome {
  restoredFiles: string[];
  compensatedActions: string[];
  snapshotIds: string[];
}

/**
 * Transactional Rollback & 3-Bucket Action Classification (§3.4):
 * 1. undoable      — captures pre-edit file snapshots and restores automatically on abort.
 * 2. compensatable — logs inverse tool call parameters to undo external non-local mutations.
 * 3. irreversible  — pauses JSON-RPC execution in a pending Human Approval Queue.
 */
export class RollbackManager {
  private readonly backupDir: string;
  private readonly sandboxRoot: string;
  private readonly snapshots: SnapshotRecord[] = [];
  private readonly compensations: CompensatingRecord[] = [];
  private readonly approvals = new Map<string, ApprovalRequest>();

  constructor(options: { sandboxRoot: string; backupDir: string }) {
    this.sandboxRoot = path.resolve(options.sandboxRoot);
    this.backupDir = path.resolve(options.backupDir);
    if (!fs.existsSync(this.backupDir)) {
      fs.mkdirSync(this.backupDir, { recursive: true });
    }
  }

  public classifyBucket(
    rule: ToolPolicyRule | undefined,
    defaultBucket: ReversibilityBucket
  ): ReversibilityBucket {
    return rule?.bucket ?? defaultBucket;
  }

  public captureSnapshot(
    action: Action,
    targetResolvedPath: string
  ): SnapshotRecord {
    const resolved = path.resolve(targetResolvedPath);
    const rootWithSep = this.sandboxRoot.endsWith(path.sep)
      ? this.sandboxRoot
      : this.sandboxRoot + path.sep;
    if (!resolved.startsWith(rootWithSep) && resolved !== this.sandboxRoot) {
      throw new Error(`Refusing to snapshot path outside sandbox root: ${resolved}`);
    }

    const relativePath = path.relative(this.sandboxRoot, resolved);
    const existedBefore = fs.existsSync(resolved);
    const previousContent = existedBefore ? fs.readFileSync(resolved, 'utf-8') : null;
    const previousSha256 = previousContent !== null ? sha256Hex(previousContent) : null;
    const id = `snap_${crypto.randomBytes(6).toString('hex')}`;

    if (previousContent !== null) {
      const backupFile = path.join(this.backupDir, `${id}.bak`);
      fs.writeFileSync(backupFile, previousContent, 'utf-8');
    }

    const record: SnapshotRecord = {
      id,
      sessionId: action.sessionId,
      actionId: action.id,
      serverId: action.serverId,
      toolName: action.target,
      relativePath,
      resolvedPath: resolved,
      existedBefore,
      previousContent,
      previousSha256,
      capturedAt: new Date().toISOString(),
      restored: false,
    };

    this.snapshots.push(record);
    return structuredClone(record);
  }

  public finalizeSnapshotAfterWrite(snapshotId: string): SnapshotRecord | undefined {
    const record = this.snapshots.find((s) => s.id === snapshotId);
    if (!record) return undefined;
    if (fs.existsSync(record.resolvedPath)) {
      const content = fs.readFileSync(record.resolvedPath, 'utf-8');
      record.afterContent = content;
      record.afterSha256 = sha256Hex(content);
    }
    return structuredClone(record);
  }

  public recordCompensatingAction(
    action: Action,
    rule: ToolPolicyRule
  ): CompensatingRecord {
    const id = `cmp_${crypto.randomBytes(6).toString('hex')}`;
    const compensateTool = rule.compensate_tool ?? `revert_${action.target}`;
    const record: CompensatingRecord = {
      id,
      sessionId: action.sessionId,
      actionId: action.id,
      serverId: action.serverId,
      originalTool: action.target,
      compensateTool,
      originalArgs: structuredClone(action.args),
      compensateArgs: {
        revertsActionId: action.id,
        originalTool: action.target,
        ...(typeof action.args.id === 'string' || typeof action.args.id === 'number'
          ? { targetId: action.args.id }
          : {}),
        ...(typeof action.args.ticket_id === 'string' ? { ticket_id: action.args.ticket_id } : {}),
        ...(typeof action.args.tx_id === 'string' ? { tx_id: action.args.tx_id } : {}),
      },
      reason: rule.compensate_reason ?? `Inverse action registered for ${action.target}.`,
      status: 'armed',
      recordedAt: new Date().toISOString(),
    };
    this.compensations.push(record);
    return structuredClone(record);
  }

  public rollbackSession(sessionId: string): RollbackOutcome {
    const restoredFiles: string[] = [];
    const compensatedActions: string[] = [];
    const snapshotIds: string[] = [];
    const now = new Date().toISOString();

    // Restore snapshots in reverse chronological order (LIFO)
    const pendingSnapshots = this.snapshots
      .filter((s) => s.sessionId === sessionId && !s.restored)
      .reverse();

    for (const snap of pendingSnapshots) {
      if (snap.existedBefore && snap.previousContent !== null) {
        const dir = path.dirname(snap.resolvedPath);
        if (!fs.existsSync(dir)) {
          fs.mkdirSync(dir, { recursive: true });
        }
        fs.writeFileSync(snap.resolvedPath, snap.previousContent, 'utf-8');
      } else if (!snap.existedBefore && fs.existsSync(snap.resolvedPath)) {
        fs.unlinkSync(snap.resolvedPath);
      }
      snap.restored = true;
      snap.restoredAt = now;
      restoredFiles.push(snap.relativePath);
      snapshotIds.push(snap.id);
    }

    // Trigger armed compensating actions in reverse order
    const armedComps = this.compensations
      .filter((c) => c.sessionId === sessionId && c.status === 'armed')
      .reverse();

    for (const comp of armedComps) {
      comp.status = 'executed';
      comp.executedAt = now;
      compensatedActions.push(`${comp.compensateTool}(reverts ${comp.originalTool})`);
    }

    return { restoredFiles, compensatedActions, snapshotIds };
  }

  public restoreSingleSnapshot(snapshotId: string): SnapshotRecord | undefined {
    const snap = this.snapshots.find((s) => s.id === snapshotId);
    if (!snap) return undefined;
    if (snap.existedBefore && snap.previousContent !== null) {
      const dir = path.dirname(snap.resolvedPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(snap.resolvedPath, snap.previousContent, 'utf-8');
    } else if (!snap.existedBefore && fs.existsSync(snap.resolvedPath)) {
      fs.unlinkSync(snap.resolvedPath);
    }
    snap.restored = true;
    snap.restoredAt = new Date().toISOString();
    return structuredClone(snap);
  }

  public queueIrreversible(
    action: Action,
    taintsAtRequest: TaintLabel[],
    reason: string
  ): ApprovalRequest {
    const id = `apr_${crypto.randomBytes(6).toString('hex')}`;
    const riskSummary =
      taintsAtRequest.length > 0
        ? `Session carries ${taintsAtRequest.join(' + ')} ink and attempted an irreversible operation (${action.target}).`
        : `Action "${action.target}" is classified as irreversible and requires explicit human sign-off.`;

    const req: ApprovalRequest = {
      id,
      sessionId: action.sessionId,
      action: structuredClone(action),
      bucket: 'irreversible',
      reason,
      riskSummary,
      taintsAtRequest: [...taintsAtRequest],
      status: 'pending',
      requestedAt: new Date().toISOString(),
    };

    this.approvals.set(id, req);
    return structuredClone(req);
  }

  public resolveApproval(
    approvalId: string,
    decision: 'approved' | 'rejected',
    resolvedBy = 'security-operator',
    resolutionNote?: string
  ): ApprovalRequest | undefined {
    const req = this.approvals.get(approvalId);
    if (!req || req.status !== 'pending') return undefined;
    req.status = decision;
    req.resolvedAt = new Date().toISOString();
    req.resolvedBy = resolvedBy;
    req.resolutionNote = resolutionNote;
    return structuredClone(req);
  }

  public listSnapshots(sessionId?: string): SnapshotRecord[] {
    const list = sessionId
      ? this.snapshots.filter((s) => s.sessionId === sessionId)
      : this.snapshots;
    return [...list].reverse().map((s) => structuredClone(s));
  }

  public listCompensations(sessionId?: string): CompensatingRecord[] {
    const list = sessionId
      ? this.compensations.filter((c) => c.sessionId === sessionId)
      : this.compensations;
    return [...list].reverse().map((c) => structuredClone(c));
  }

  public listApprovals(status?: ApprovalRequest['status']): ApprovalRequest[] {
    const all = Array.from(this.approvals.values());
    const filtered = status ? all.filter((a) => a.status === status) : all;
    return filtered
      .sort((a, b) => b.requestedAt.localeCompare(a.requestedAt))
      .map((a) => structuredClone(a));
  }

  public getApproval(approvalId: string): ApprovalRequest | undefined {
    const found = this.approvals.get(approvalId);
    return found ? structuredClone(found) : undefined;
  }

  public clearSessionRecords(sessionId: string): void {
    for (let i = this.snapshots.length - 1; i >= 0; i--) {
      if (this.snapshots[i].sessionId === sessionId) this.snapshots.splice(i, 1);
    }
    for (let i = this.compensations.length - 1; i >= 0; i--) {
      if (this.compensations[i].sessionId === sessionId) this.compensations.splice(i, 1);
    }
  }
}
