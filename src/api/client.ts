import type {
  A2AHandoffResponse,
  ApprovalRequest,
  CapabilityCaveat,
  CapabilityRecord,
  CompensatingRecord,
  GuardDecision,
  JournalEntry,
  ManagedA2AAgent,
  ManagedServer,
  OverviewResponse,
  PinVerificationResult,
  ProofVerificationResponse,
  ProtocolName,
  RepoTreeEntry,
  SandboxFileView,
  ScenarioResponse,
  SchemaPin,
  ServerEnvironment,
  ServerTransport,
  SessionState,
  SnapshotRecord,
} from '../types/api';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(
      (data as { error?: string }).error || `Request failed (${res.status})`
    ) as Error & { errors?: string[] };
    if (Array.isArray((data as { errors?: string[] }).errors)) {
      err.errors = (data as { errors?: string[] }).errors;
    }
    throw err;
  }
  return data as T;
}

export const api = {
  getOverview: () => requestJson<OverviewResponse>('/api/overview'),
  verifyProofs: () => requestJson<ProofVerificationResponse>('/api/proofs/verify'),

  listServers: () => requestJson<{ servers: ManagedServer[] }>('/api/servers'),
  registerServer: (payload: {
    id: string;
    name: string;
    region: string;
    environment: ServerEnvironment;
    transport: ServerTransport;
    endpoint: string;
    description: string;
  }) =>
    requestJson<{ server: ManagedServer }>('/api/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  removeServer: (id: string) =>
    requestJson<{ removed: boolean }>(`/api/servers/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  refreshServer: (id: string) =>
    requestJson<{ server: ManagedServer; checks: PinVerificationResult[] }>(
      `/api/servers/${encodeURIComponent(id)}/refresh`,
      { method: 'POST' }
    ),

  getPins: () =>
    requestJson<{
      lockfile: { version: string; algorithm: string; updatedAt: string };
      pins: SchemaPin[];
      drifts: PinVerificationResult[];
    }>('/api/pins'),
  simulateDrift: (serverId: string, toolName: string) =>
    requestJson<{ drift: PinVerificationResult; drifts: PinVerificationResult[]; server: ManagedServer }>(
      '/api/pins/simulate-drift',
      { method: 'POST', body: JSON.stringify({ serverId, toolName }) }
    ),
  restoreCleanManifest: (serverId: string, toolName: string) =>
    requestJson<{ check: PinVerificationResult; drifts: PinVerificationResult[]; server: ManagedServer }>(
      '/api/pins/restore-clean',
      { method: 'POST', body: JSON.stringify({ serverId, toolName }) }
    ),
  approveDrift: (serverId: string, toolName: string, approvedBy?: string) =>
    requestJson<{ pin: SchemaPin; drifts: PinVerificationResult[]; pins: SchemaPin[] }>(
      '/api/pins/approve',
      { method: 'POST', body: JSON.stringify({ serverId, toolName, approvedBy }) }
    ),

  executeRpc: (payload: {
    serverId: string;
    sessionId: string;
    frame: Record<string, unknown>;
    actor?: string;
  }) =>
    requestJson<{
      decision?: GuardDecision;
      wireResponse: Record<string, unknown>;
      sandboxFiles: SandboxFileView[];
      session?: SessionState;
    }>('/api/proxy/rpc', { method: 'POST', body: JSON.stringify(payload) }),

  runScenario: (targetMode: 'taint_demo' | 'evil_site' = 'taint_demo', sessionId?: string) =>
    requestJson<ScenarioResponse>('/api/proxy/scenario', {
      method: 'POST',
      body: JSON.stringify({ targetMode, sessionId }),
    }),

  // Stage 2: A2A Agent Cards & Taint Handoffs
  listA2AAgents: () => requestJson<{ agents: ManagedA2AAgent[] }>('/api/a2a/agents'),
  verifyA2AAgent: (id: string) =>
    requestJson<{ agent: ManagedA2AAgent }>(`/api/a2a/agents/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
    }),
  simulateA2ASpoof: (id: string) =>
    requestJson<{ agent: ManagedA2AAgent }>(
      `/api/a2a/agents/${encodeURIComponent(id)}/simulate-spoof`,
      { method: 'POST' }
    ),
  restoreA2ACard: (id: string) =>
    requestJson<{ agent: ManagedA2AAgent }>(`/api/a2a/agents/${encodeURIComponent(id)}/restore`, {
      method: 'POST',
    }),
  runA2AHandoff: (payload: {
    fromAgent: string;
    toAgent: string;
    sourceMode: 'secret' | 'combined' | 'untrusted';
    tamperEnvelope?: boolean;
    message?: string;
    egressUrl?: string;
  }) =>
    requestJson<A2AHandoffResponse>('/api/a2a/handoff', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Stage 2: Direct REST & WebSocket execution
  executeRestOrWs: (payload: {
    mode: 'rest' | 'websocket';
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    url: string;
    channel?: string;
    body?: Record<string, unknown>;
    sessionId?: string;
    estimatedCostUsd?: number;
    capabilityId?: string;
  }) =>
    requestJson<{ decision: GuardDecision; session?: SessionState }>('/api/rest/execute', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Stage 3: Delegated Authority & Restraint
  listCapabilities: () => requestJson<{ capabilities: CapabilityRecord[] }>('/api/capabilities'),
  mintCapability: (payload: {
    subject: string;
    readOnly?: boolean;
    maxSpendUsd?: number;
    maxCalls?: number;
    ttlSeconds?: number;
    allowedTargets?: string[];
    allowedProtocols?: ProtocolName[];
  }) =>
    requestJson<{ token: CapabilityRecord['token']; effective: CapabilityRecord['effective'] }>(
      '/api/capabilities/mint',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  attenuateCapability: (tokenId: string, caveats: CapabilityCaveat[]) =>
    requestJson<{ token: CapabilityRecord['token']; effective: CapabilityRecord['effective'] }>(
      '/api/capabilities/attenuate',
      { method: 'POST', body: JSON.stringify({ tokenId, caveats }) }
    ),
  revokeCapability: (tokenId: string, reason?: string) =>
    requestJson<{ revoked: { tokenId: string; revokedAt: string; reason: string } }>(
      `/api/capabilities/${encodeURIComponent(tokenId)}/revoke`,
      { method: 'POST', body: JSON.stringify({ reason }) }
    ),
  testCapability: (payload: {
    capabilityId: string;
    protocol: ProtocolName;
    target: string;
    estimatedCostUsd?: number;
    url?: string;
  }) =>
    requestJson<{ decision: GuardDecision; capabilities: CapabilityRecord[] }>(
      '/api/capabilities/test',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  getSandboxFiles: () => requestJson<{ files: SandboxFileView[] }>('/api/sandbox/files'),
  resetSandbox: () => requestJson<{ files: SandboxFileView[] }>('/api/sandbox/reset', { method: 'POST' }),

  getSessions: () =>
    requestJson<{
      sessions: SessionState[];
      snapshots: SnapshotRecord[];
      compensations: CompensatingRecord[];
    }>('/api/sessions'),
  resetSession: (sessionId: string) =>
    requestJson<{ session: SessionState }>(`/api/sessions/${encodeURIComponent(sessionId)}/reset`, {
      method: 'POST',
    }),
  rollbackSession: (sessionId: string) =>
    requestJson<{
      restoredFiles: string[];
      compensatedActions: string[];
      sandboxFiles: SandboxFileView[];
      snapshots: SnapshotRecord[];
      compensations: CompensatingRecord[];
    }>(`/api/sessions/${encodeURIComponent(sessionId)}/rollback`, { method: 'POST' }),
  restoreSnapshot: (snapshotId: string) =>
    requestJson<{ snapshot: SnapshotRecord; sandboxFiles: SandboxFileView[] }>(
      `/api/snapshots/${encodeURIComponent(snapshotId)}/restore`,
      { method: 'POST' }
    ),

  getApprovals: (status?: 'pending' | 'approved' | 'rejected') =>
    requestJson<{ approvals: ApprovalRequest[] }>(
      status ? `/api/approvals?status=${status}` : '/api/approvals'
    ),
  resolveApproval: (id: string, decision: 'approved' | 'rejected', note?: string) =>
    requestJson<{ approval: ApprovalRequest }>(`/api/approvals/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision, note, resolvedBy: 'security-operator' }),
    }),

  getPolicy: () => requestJson<{ policy: Record<string, unknown>; yaml: string }>('/api/policy'),
  savePolicy: (yaml: string) =>
    requestJson<{ policy: Record<string, unknown>; yaml: string }>('/api/policy', {
      method: 'PUT',
      body: JSON.stringify({ yaml }),
    }),

  getJournal: (limit = 150) =>
    requestJson<{ entries: JournalEntry[] }>(`/api/journal?limit=${limit}`),

  getRepoTree: () => requestJson<{ files: RepoTreeEntry[] }>('/api/repo/tree'),
  getRepoFile: (filePath: string) =>
    requestJson<{ path: string; content: string; sizeBytes: number }>(
      `/api/repo/file?path=${encodeURIComponent(filePath)}`
    ),
};
