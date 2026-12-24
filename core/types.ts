export type ProtocolName = 'mcp-jsonrpc' | 'a2a-jsonrpc' | 'http-rest';

export type ActionDirection = 'inbound' | 'outbound';

export type ActionKind = 'discover' | 'invoke' | 'response';

/**
 * Day-1 Architectural Seam (§7.1):
 * Protocol-agnostic normalized action consumed by all security engine modules.
 * Raw wire traffic (MCP JSON-RPC 2.0 today; A2A/REST tomorrow) is translated
 * exclusively inside protocol adapters before reaching the core engine.
 */
export interface Action {
  id: string;
  sessionId: string;
  protocol: ProtocolName;
  serverId: string;
  environment: ServerEnvironment;
  actor: string;
  target: string;
  kind: ActionKind;
  args: Record<string, unknown>;
  direction: ActionDirection;
  timestamp: string;
  correlationId?: string | number | null;
  rawSummary?: string;
  /** Optional estimated cost in USD for Stage 3 budget-cap attenuation */
  estimatedCostUsd?: number;
  /** Optional delegated capability token ID enforced by AuthorityEngine */
  capabilityId?: string;
  /** Optional propagated confidentiality/integrity lattice level (e.g. A2A handoff) */
  propagatedLattice?: { c: 0 | 1; i: 0 | 1 };
}

export type ServerEnvironment = 'local' | 'staging' | 'production' | 'edge';

export type ServerTransport = 'stdio' | 'http-sse' | 'streamable-http' | 'rest' | 'websocket';

export type ServerStatus = 'healthy' | 'drift-detected' | 'degraded' | 'offline';

export type TaintLabel = 'UNTRUSTED' | 'SECRET';

export type ReversibilityBucket = 'undoable' | 'compensatable' | 'irreversible';

export interface JsonSchemaProperty {
  type?: 'string' | 'number' | 'integer' | 'boolean' | 'object' | 'array';
  description?: string;
  enum?: Array<string | number | boolean>;
  format?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  items?: JsonSchemaProperty;
  properties?: Record<string, JsonSchemaProperty>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface JsonSchemaObject {
  type: 'object';
  properties: Record<string, JsonSchemaProperty>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface ToolManifest {
  name: string;
  description: string;
  inputSchema: JsonSchemaObject;
}

export interface SchemaPin {
  serverId: string;
  toolName: string;
  sha256: string;
  canonicalPayload: string;
  manifest: ToolManifest;
  approvedAt: string;
  approvedBy: string;
  revision: number;
}

export interface PinLockfile {
  version: string;
  algorithm: 'SHA-256';
  updatedAt: string;
  pins: Record<string, SchemaPin>;
}

export interface DiffLine {
  type: 'unchanged' | 'added' | 'removed';
  lineNumberOld?: number;
  lineNumberNew?: number;
  content: string;
}

export interface PinVerificationResult {
  status: 'matched' | 'pinned_initial' | 'drift' | 'unpinned';
  serverId: string;
  toolName: string;
  expectedHash?: string;
  actualHash: string;
  diff?: DiffLine[];
  expectedCanonical?: string;
  actualCanonical: string;
}

export interface ToolPolicyRule {
  description?: string;
  bucket: ReversibilityBucket;
  /** Marks data read from external/stranger-controlled sources (Orange Ink) */
  source_untrusted?: boolean;
  /** Marks access to sensitive local resources such as .env, SSH keys, private DBs (Red Ink) */
  source_secret?: boolean;
  /** Marks outbound egress sinks (HTTP POST, email send, webhook, external git push) */
  sink_egress?: boolean;
  /** Narrow allowlist exception directory for local safe writes during tainted sessions */
  safe_exception_roots?: string[];
  /** Argument keys treated as filesystem paths and canonicalized via realpath() */
  path_args?: string[];
  /** Argument keys treated as outbound URLs and checked against URL allowlists */
  url_args?: string[];
  /** Argument key naming the target file for pre-write snapshots */
  snapshot_path_arg?: string;
  /** Paired opposite tool for compensatable bucket */
  compensate_tool?: string;
  /** Static template or key mapping for compensating args */
  compensate_reason?: string;
  /** Allowed URL hosts overriding global list for this tool */
  allowed_hosts?: string[];
}

export interface PolicyConfig {
  version: string;
  mode: 'enforce' | 'audit';
  auto_pin_on_first_seen: boolean;
  strict_additional_properties: boolean;
  block_on_schema_drift: boolean;
  block_egress_on_secret: boolean;
  block_egress_on_untrusted_and_secret: boolean;
  auto_rollback_on_violation: boolean;
  approved_roots: string[];
  allowed_url_schemes: string[];
  allowed_url_domains: string[];
  blocked_url_cidrs_or_hosts: string[];
  secret_path_patterns: string[];
  default_bucket: ReversibilityBucket;
  tools: Record<string, ToolPolicyRule>;
}

export interface TaintEvent {
  id: string;
  label: TaintLabel;
  toolName: string;
  serverId: string;
  reason: string;
  timestamp: string;
}

export interface SessionState {
  sessionId: string;
  actor: string;
  environment: ServerEnvironment;
  createdAt: string;
  updatedAt: string;
  lattice: { c: 0 | 1; i: 0 | 1 };
  taints: TaintLabel[];
  taintEvents: TaintEvent[];
  requestCount: number;
  blockedCount: number;
  rollbackCount: number;
  bytesExfiltratedBlocked: number;
  lastDecision?: string;
  status: 'clean' | 'untrusted' | 'secret' | 'tainted_combined' | 'rolled_back';
}

export interface SnapshotRecord {
  id: string;
  sessionId: string;
  actionId: string;
  serverId: string;
  toolName: string;
  relativePath: string;
  resolvedPath: string;
  existedBefore: boolean;
  previousContent: string | null;
  previousSha256: string | null;
  afterContent?: string | null;
  afterSha256?: string | null;
  capturedAt: string;
  restored: boolean;
  restoredAt?: string;
}

export interface CompensatingRecord {
  id: string;
  sessionId: string;
  actionId: string;
  serverId: string;
  originalTool: string;
  compensateTool: string;
  originalArgs: Record<string, unknown>;
  compensateArgs: Record<string, unknown>;
  reason: string;
  status: 'armed' | 'executed' | 'cleared';
  recordedAt: string;
  executedAt?: string;
}

export interface ApprovalRequest {
  id: string;
  sessionId: string;
  action: Action;
  bucket: 'irreversible';
  reason: string;
  riskSummary: string;
  taintsAtRequest: TaintLabel[];
  status: 'pending' | 'approved' | 'rejected';
  requestedAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  resolutionNote?: string;
}

export type DecisionOutcome =
  | 'allowed'
  | 'blocked'
  | 'paused_approval'
  | 'rolled_back';

export type GuardStage =
  | 'delegated_authority'
  | 'schema_pin'
  | 'input_validation'
  | 'taint_engine'
  | 'rollback_manager'
  | 'allowed';

export interface GuardViolation {
  stage: Exclude<GuardStage, 'allowed'>;
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface GuardDecision {
  actionId: string;
  sessionId: string;
  serverId: string;
  toolName: string;
  protocol?: ProtocolName;
  outcome: DecisionOutcome;
  stage: GuardStage;
  bucket: ReversibilityBucket;
  violations: GuardViolation[];
  taintsApplied: TaintLabel[];
  sessionTaints: TaintLabel[];
  sessionLattice?: { c: 0 | 1; i: 0 | 1 };
  pinCheck?: PinVerificationResult;
  snapshotId?: string;
  compensatingId?: string;
  approvalId?: string;
  capabilityId?: string;
  rollbackTriggered: boolean;
  restoredFiles: string[];
  compensatedActions: string[];
  bytesPrevented: number;
  latencyMs: number;
  timestamp: string;
  summary: string;
}

export interface JournalEntry {
  id: string;
  timestamp: string;
  prevHash?: string;
  entryHash?: string;
  eventType:
    | 'tools_list'
    | 'tools_call'
    | 'schema_drift'
    | 'pin_approved'
    | 'taint_stamped'
    | 'taint_propagated'
    | 'a2a_card_verified'
    | 'a2a_card_spoofed'
    | 'capability_minted'
    | 'capability_attenuated'
    | 'capability_revoked'
    | 'capability_denied'
    | 'input_rejected'
    | 'egress_blocked'
    | 'snapshot_captured'
    | 'rollback_executed'
    | 'compensation_armed'
    | 'compensation_executed'
    | 'approval_queued'
    | 'approval_resolved'
    | 'policy_updated'
    | 'server_registered'
    | 'server_removed'
    | 'session_reset';
  sessionId?: string;
  serverId?: string;
  environment?: ServerEnvironment;
  target?: string;
  outcome: 'info' | 'allowed' | 'blocked' | 'paused' | 'restored';
  message: string;
  metadata?: Record<string, unknown>;
}

export interface ManagedServer {
  id: string;
  name: string;
  region: string;
  environment: ServerEnvironment;
  transport: ServerTransport;
  endpoint: string;
  status: ServerStatus;
  description: string;
  tools: ToolManifest[];
  registeredAt: string;
  lastSeenAt: string;
  lastManifestCheckAt?: string;
  totalCalls: number;
  blockedCalls: number;
  driftCount: number;
  isBuiltinSandbox?: boolean;
}

export interface ValidationResult {
  valid: boolean;
  sanitizedArgs: Record<string, unknown>;
  violations: GuardViolation[];
  canonicalPaths: Record<string, string>;
}

export interface TaintCheckResult {
  allowed: boolean;
  taintsToAdd: TaintLabel[];
  reasons: Array<{ label: TaintLabel; reason: string }>;
  violation?: GuardViolation;
  safeExceptionApplied?: boolean;
}
