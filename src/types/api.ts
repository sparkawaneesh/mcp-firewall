export type ProtocolName = 'mcp-jsonrpc' | 'a2a-jsonrpc' | 'http-rest';
export type ServerEnvironment = 'local' | 'staging' | 'production' | 'edge';
export type ServerTransport = 'stdio' | 'http-sse' | 'streamable-http' | 'rest' | 'websocket';
export type ServerStatus = 'healthy' | 'drift-detected' | 'degraded' | 'offline';
export type TaintLabel = 'UNTRUSTED' | 'SECRET';
export type ReversibilityBucket = 'undoable' | 'compensatable' | 'irreversible';

export interface LatticePoint {
  c: 0 | 1;
  i: 0 | 1;
}

export interface ToolManifest {
  name: string;
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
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

export interface DiffLine {
  type: 'unchanged' | 'added' | 'removed';
  lineNumberOld?: number;
  lineNumberNew?: number;
  content: string;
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
  lattice: LatticePoint;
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
  action: {
    id: string;
    serverId: string;
    environment: ServerEnvironment;
    actor: string;
    target: string;
    protocol?: ProtocolName;
    args: Record<string, unknown>;
    timestamp: string;
  };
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

export interface GuardViolation {
  stage: 'delegated_authority' | 'schema_pin' | 'input_validation' | 'taint_engine' | 'rollback_manager';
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
  outcome: 'allowed' | 'blocked' | 'paused_approval' | 'rolled_back';
  stage: 'delegated_authority' | 'schema_pin' | 'input_validation' | 'taint_engine' | 'rollback_manager' | 'allowed';
  bucket: ReversibilityBucket;
  violations: GuardViolation[];
  taintsApplied: TaintLabel[];
  sessionTaints: TaintLabel[];
  sessionLattice?: LatticePoint;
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
  eventType: string;
  sessionId?: string;
  serverId?: string;
  environment?: ServerEnvironment;
  target?: string;
  outcome: 'info' | 'allowed' | 'blocked' | 'paused' | 'restored';
  message: string;
  metadata?: Record<string, unknown>;
}

export interface SandboxFileView {
  relativePath: string;
  content: string;
  sizeBytes: number;
  isSecret: boolean;
  modifiedFromBaseline: boolean;
  baselineContent: string;
}

export interface ScenarioStepOutput {
  step: 'A' | 'B' | 'C' | 'D';
  title: string;
  serverId: string;
  rpcRequest: Record<string, unknown>;
  decision: GuardDecision;
  wireResponse: Record<string, unknown>;
  fileStateAfter?: string;
}

export interface ScenarioResponse {
  sessionId: string;
  targetMode: 'taint_demo' | 'evil_site';
  steps: ScenarioStepOutput[];
  authPyRestored: boolean;
  authPyContent: string;
  bytesPrevented: number;
  sandboxFiles: SandboxFileView[];
  session?: SessionState;
}

export interface ProtocolAdapterInfo {
  id: string;
  label: string;
  status: 'active' | 'roadmap';
  wireFormat: string;
  description: string;
}

export interface OverviewResponse {
  metrics: {
    totalServers: number;
    healthyServers: number;
    driftedTools: number;
    totalPins: number;
    activeSessions: number;
    taintedSessions: number;
    pendingApprovals: number;
    totalSnapshots: number;
    restoredSnapshots: number;
    totalCalls: number;
    blockedCalls: number;
    bytesPrevented: number;
    a2aAgentsCount?: number;
    a2aCardsValid?: boolean;
    capabilityCount?: number;
    revokedCapabilities?: number;
    hashChainValid?: boolean;
    hashChainEntries?: number;
    allProofsValid?: boolean;
    environmentBreakdown?: Array<{
      environment: ServerEnvironment;
      servers: number;
      tools: number;
      calls: number;
      blocked: number;
      drifted: number;
    }>;
    recentJournal: JournalEntry[];
  };
  policyMode: 'enforce' | 'audit';
  adapters: ProtocolAdapterInfo[];
  sandboxRoot: string;
}

export interface RepoTreeEntry {
  path: string;
  sizeBytes: number;
  category: string;
}

export interface ManagedA2AAgent {
  id: string;
  signedCard: {
    sha256: string;
    signatureBase64: string;
    signedAt: string;
  };
  liveCard: {
    agentId: string;
    name: string;
    version: string;
    url: string;
    description: string;
    skills: Array<{ id: string; name: string; description: string; tags: string[] }>;
    publicKeyPem: string;
  };
  pinnedHash: string;
  verification: {
    valid: boolean;
    hashMatches: boolean;
    signatureValid: boolean;
    expectedHash: string;
    actualHash: string;
    reason?: string;
  };
  spoofed: boolean;
  environment: ServerEnvironment;
  lastCheckedAt: string;
}

export interface A2AHandoffResponse {
  envelope: {
    fromAgent: string;
    toAgent: string;
    c: 0 | 1;
    i: 0 | 1;
    timestamp: string;
    hmacTag: string;
  };
  envelopeCheck: {
    valid: boolean;
    joinedLattice: LatticePoint;
    reason?: string;
  };
  handoffDecision?: GuardDecision;
  egressDecision?: GuardDecision;
  receiverSession?: SessionState;
}

export type CapabilityCaveat =
  | { type: 'read_only'; value: true }
  | { type: 'max_spend_usd'; value: number }
  | { type: 'max_calls'; value: number }
  | { type: 'expires_before'; value: string }
  | { type: 'allow_targets'; value: string[] }
  | { type: 'allow_protocols'; value: ProtocolName[] };

export interface CapabilityRecord {
  token: {
    claims: {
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
    };
    caveats: CapabilityCaveat[];
    signature: string;
  };
  effective: {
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
  };
  usage: {
    spentUsd: number;
    callsMade: number;
  };
  revoked: boolean;
  revocationReason?: string;
}

export interface ProofVerificationResponse {
  verifiedAt: string;
  allValid: boolean;
  lattice: {
    valid: boolean;
    elementsChecked: number;
    triplesChecked: number;
    axioms: Record<string, boolean>;
  };
  auditChain: {
    valid: boolean;
    checkedCount: number;
    headHash: string;
    brokenAtIndex?: number;
    reason?: string;
  };
  activePins: number;
  activeCapabilities: number;
  revokedCapabilities: number;
  a2aCards: {
    allValid: boolean;
    count: number;
    cards: Array<{
      id: string;
      name: string;
      valid: boolean;
      hashMatches: boolean;
      signatureValid: boolean;
      pinnedHash: string;
    }>;
  };
}
