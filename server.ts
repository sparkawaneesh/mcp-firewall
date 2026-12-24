import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROTOCOL_ADAPTERS } from './adapters/index';
import type { JsonRpcRequest } from './adapters/mcp-jsonrpc';
import type { ServerEnvironment, ServerTransport } from './core/types';
import { GuardianRuntime } from './server/runtime';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === 'production';

app.use(express.json({ limit: '2mb' }));

// Initialize global MCP Guardian runtime (persists policy.yaml, pins.lock.json, journal.jsonl)
const runtime = new GuardianRuntime(__dirname);

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'pinlock-mcp-guard', mode: runtime.engine.getPolicy().mode });
});

// Overview dashboard snapshot
app.get('/api/overview', (_req, res) => {
  res.json({
    metrics: runtime.getOverviewMetrics(),
    policyMode: runtime.engine.getPolicy().mode,
    adapters: PROTOCOL_ADAPTERS,
    sandboxRoot: '.mcp-guard-sandbox/work',
  });
});

// Distributed MCP Server Fleet
app.get('/api/servers', (_req, res) => {
  res.json({ servers: runtime.listServers() });
});

app.post('/api/servers', (req, res) => {
  try {
    const body = req.body as Record<string, unknown>;
    const id = String(body.id ?? '').trim();
    const name = String(body.name ?? '').trim();
    const endpoint = String(body.endpoint ?? '').trim();
    const region = String(body.region ?? 'global').trim();
    const description = String(body.description ?? '').trim();
    const environment = (body.environment ?? 'staging') as ServerEnvironment;
    const transport = (body.transport ?? 'http-sse') as ServerTransport;

    if (!id || !name || !endpoint) {
      res.status(400).json({ error: 'id, name, and endpoint are required.' });
      return;
    }
    if (!['local', 'staging', 'production', 'edge'].includes(environment)) {
      res.status(400).json({ error: 'Invalid environment.' });
      return;
    }
    if (!['stdio', 'http-sse', 'streamable-http', 'rest', 'websocket'].includes(transport)) {
      res.status(400).json({ error: 'Invalid transport.' });
      return;
    }

    const server = runtime.registerServer({
      id,
      name,
      endpoint,
      region,
      description,
      environment,
      transport,
    });
    res.status(201).json({ server });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to register server.' });
  }
});

app.delete('/api/servers/:id', (req, res) => {
  const removed = runtime.removeServer(req.params.id);
  if (!removed) {
    res.status(404).json({ error: 'Server not found.' });
    return;
  }
  res.json({ removed: true });
});

app.post('/api/servers/:id/refresh', (req, res) => {
  try {
    const checks = runtime.refreshManifest(req.params.id);
    res.json({ server: runtime.getServer(req.params.id), checks });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Failed to refresh manifest.' });
  }
});

// Schema-Drift Pinning & Lockfile
app.get('/api/pins', (_req, res) => {
  res.json({
    lockfile: runtime.engine.pinStore.getLockfile(),
    pins: runtime.engine.pinStore.listPins(),
    drifts: runtime.listDrifts(),
  });
});

app.post('/api/pins/simulate-drift', (req, res) => {
  try {
    const { serverId, toolName } = req.body as { serverId?: string; toolName?: string };
    if (!serverId || !toolName) {
      res.status(400).json({ error: 'serverId and toolName are required.' });
      return;
    }
    const drift = runtime.simulateSchemaDrift(serverId, toolName);
    res.json({ drift, drifts: runtime.listDrifts(), server: runtime.getServer(serverId) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Simulation failed.' });
  }
});

app.post('/api/pins/restore-clean', (req, res) => {
  try {
    const { serverId, toolName } = req.body as { serverId?: string; toolName?: string };
    if (!serverId || !toolName) {
      res.status(400).json({ error: 'serverId and toolName are required.' });
      return;
    }
    const check = runtime.restoreCleanManifest(serverId, toolName);
    res.json({ check, drifts: runtime.listDrifts(), server: runtime.getServer(serverId) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Restore failed.' });
  }
});

app.post('/api/pins/approve', (req, res) => {
  try {
    const { serverId, toolName, approvedBy } = req.body as {
      serverId?: string;
      toolName?: string;
      approvedBy?: string;
    };
    if (!serverId || !toolName) {
      res.status(400).json({ error: 'serverId and toolName are required.' });
      return;
    }
    const pin = runtime.approveDrift(serverId, toolName, approvedBy || 'security-operator');
    res.json({ pin, drifts: runtime.listDrifts(), pins: runtime.engine.pinStore.listPins() });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Approve failed.' });
  }
});

// Live JSON-RPC 2.0 Proxy Execution & Scenario Runner
app.post('/api/proxy/rpc', (req, res) => {
  const { serverId, sessionId, frame, actor } = req.body as {
    serverId?: string;
    sessionId?: string;
    frame?: JsonRpcRequest;
    actor?: string;
  };
  if (!serverId || !frame || frame.jsonrpc !== '2.0' || typeof frame.method !== 'string') {
    res.status(400).json({ error: 'Valid serverId and JSON-RPC 2.0 frame are required.' });
    return;
  }
  const activeSession = (sessionId || 'live-session-1').trim();
  const output = runtime.executeJsonRpc(serverId, activeSession, frame, actor || 'coding-agent');
  res.json({
    ...output,
    session: runtime.engine.taintEngine.getSession(activeSession),
  });
});

app.post('/api/proxy/scenario', (req, res) => {
  const { sessionId, targetMode } = (req.body ?? {}) as {
    sessionId?: string;
    targetMode?: 'taint_demo' | 'evil_site';
  };
  const activeSession = (sessionId || `scenario-${Date.now()}`).trim();
  const mode = targetMode === 'evil_site' ? 'evil_site' : 'taint_demo';
  const result = runtime.runEndToEndScenario(activeSession, mode);
  res.json({
    ...result,
    session: runtime.engine.taintEngine.getSession(activeSession),
  });
});

app.get('/api/sandbox/files', (_req, res) => {
  res.json({ files: runtime.listSandboxFiles() });
});

app.post('/api/sandbox/reset', (_req, res) => {
  res.json({ files: runtime.resetSandboxFiles() });
});

// Sessions, Neon Ink Taint, Snapshots & Rollback
app.get('/api/sessions', (_req, res) => {
  res.json({
    sessions: runtime.engine.taintEngine.listSessions(),
    snapshots: runtime.engine.rollbackManager.listSnapshots(),
    compensations: runtime.engine.rollbackManager.listCompensations(),
  });
});

app.post('/api/sessions/:sessionId/reset', (req, res) => {
  const session = runtime.engine.resetSession(req.params.sessionId);
  res.json({ session });
});

app.post('/api/sessions/:sessionId/rollback', (req, res) => {
  const rb = runtime.engine.rollbackManager.rollbackSession(req.params.sessionId);
  runtime.engine.appendJournal({
    eventType: 'rollback_executed',
    sessionId: req.params.sessionId,
    outcome: 'restored',
    message: `Manual rollback executed for "${req.params.sessionId}": restored ${rb.restoredFiles.length} file(s), compensated ${rb.compensatedActions.length} action(s).`,
    metadata: rb as unknown as Record<string, unknown>,
  });
  res.json({
    ...rb,
    sandboxFiles: runtime.listSandboxFiles(),
    snapshots: runtime.engine.rollbackManager.listSnapshots(),
    compensations: runtime.engine.rollbackManager.listCompensations(),
  });
});

app.post('/api/snapshots/:id/restore', (req, res) => {
  const snap = runtime.engine.rollbackManager.restoreSingleSnapshot(req.params.id);
  if (!snap) {
    res.status(404).json({ error: 'Snapshot not found.' });
    return;
  }
  runtime.engine.appendJournal({
    eventType: 'rollback_executed',
    sessionId: snap.sessionId,
    serverId: snap.serverId,
    target: snap.toolName,
    outcome: 'restored',
    message: `Manually restored snapshot ${snap.id} (${snap.relativePath}).`,
  });
  res.json({ snapshot: snap, sandboxFiles: runtime.listSandboxFiles() });
});

// Human Approval Queue (Irreversible Bucket)
app.get('/api/approvals', (req, res) => {
  const status = req.query.status as 'pending' | 'approved' | 'rejected' | undefined;
  res.json({
    approvals: runtime.engine.rollbackManager.listApprovals(status),
  });
});

app.post('/api/approvals/:id/resolve', (req, res) => {
  const { decision, resolvedBy, note } = req.body as {
    decision?: 'approved' | 'rejected';
    resolvedBy?: string;
    note?: string;
  };
  if (decision !== 'approved' && decision !== 'rejected') {
    res.status(400).json({ error: 'decision must be "approved" or "rejected".' });
    return;
  }
  const resolved = runtime.engine.resolveApproval(
    req.params.id,
    decision,
    resolvedBy || 'security-operator',
    note
  );
  if (!resolved) {
    res.status(404).json({ error: 'Pending approval not found.' });
    return;
  }
  res.json({ approval: resolved });
});

// Policy YAML Editor & Audit Journal
app.get('/api/policy', (_req, res) => {
  res.json({
    policy: runtime.engine.getPolicy(),
    yaml: runtime.engine.getPolicyYaml(),
  });
});

app.put('/api/policy', (req, res) => {
  const { yaml } = req.body as { yaml?: string };
  if (typeof yaml !== 'string' || !yaml.trim()) {
    res.status(400).json({ error: 'YAML policy text is required.' });
    return;
  }
  const result = runtime.engine.updatePolicyFromYaml(yaml);
  if (!result.valid) {
    res.status(400).json({ error: 'Invalid policy YAML.', errors: result.errors });
    return;
  }
  res.json({ policy: result.policy, yaml: runtime.engine.getPolicyYaml() });
});

app.get('/api/journal', (req, res) => {
  const limit = Math.min(Math.max(Number(req.query.limit ?? 150), 1), 500);
  res.json({ entries: runtime.engine.getJournal(limit) });
});

app.get('/api/journal/download', (_req, res) => {
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="journal.jsonl"');
  res.send(runtime.engine.getJournalRawJsonl());
});

// GitHub Repository Structure & File Inspector
app.get('/api/repo/tree', (_req, res) => {
  res.json({ files: runtime.listRepositoryFiles() });
});

app.get('/api/repo/file', (req, res) => {
  const filePath = String(req.query.path ?? '');
  const found = runtime.readRepositoryFile(filePath);
  if (!found) {
    res.status(404).json({ error: 'Repository file not found or not permitted.' });
    return;
  }
  res.json(found);
});

// Stage 2: A2A v1.0 Agent Cards (Ed25519 + SHA-256) & Cross-Agent Taint Handoffs
app.get('/api/a2a/agents', (_req, res) => {
  res.json({ agents: runtime.listA2AAgents() });
});

app.post('/api/a2a/agents/:id/verify', (req, res) => {
  try {
    res.json({ agent: runtime.verifyA2AAgent(req.params.id) });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Agent not found.' });
  }
});

app.post('/api/a2a/agents/:id/simulate-spoof', (req, res) => {
  try {
    res.json({ agent: runtime.simulateA2ACardSpoof(req.params.id) });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Agent not found.' });
  }
});

app.post('/api/a2a/agents/:id/restore', (req, res) => {
  try {
    res.json({ agent: runtime.restoreA2AAgentCard(req.params.id) });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Agent not found.' });
  }
});

app.post('/api/a2a/handoff', (req, res) => {
  try {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const sourceMode =
      body.sourceMode === 'secret' || body.sourceMode === 'untrusted'
        ? body.sourceMode
        : 'combined';
    const result = runtime.runA2AHandoff({
      fromAgent: String(body.fromAgent ?? 'agent-triage'),
      toAgent: String(body.toAgent ?? 'agent-coder'),
      sourceMode,
      tamperEnvelope: Boolean(body.tamperEnvelope),
      message: body.message ? String(body.message) : undefined,
      egressUrl: body.egressUrl ? String(body.egressUrl) : undefined,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'A2A handoff failed.' });
  }
});

// Stage 2: Direct HTTP/REST & WebSocket Tool Calling
app.post('/api/rest/execute', (req, res) => {
  try {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const url = String(body.url ?? '').trim();
    if (!url) {
      res.status(400).json({ error: 'url is required.' });
      return;
    }
    const mode = body.mode === 'websocket' ? 'websocket' : 'rest';
    const methodRaw = String(body.method ?? 'GET').toUpperCase();
    const method = (['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(methodRaw)
      ? methodRaw
      : 'GET') as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

    const result = runtime.executeRestOrWs({
      mode,
      method,
      url,
      channel: body.channel ? String(body.channel) : undefined,
      body: body.body && typeof body.body === 'object' ? (body.body as Record<string, unknown>) : undefined,
      sessionId: body.sessionId ? String(body.sessionId) : undefined,
      actor: body.actor ? String(body.actor) : undefined,
      estimatedCostUsd: body.estimatedCostUsd !== undefined ? Number(body.estimatedCostUsd) : undefined,
      capabilityId: body.capabilityId ? String(body.capabilityId) : undefined,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'REST execution failed.' });
  }
});

// Stage 3: Delegated Authority & Restraint (Macaroon-style HMAC-SHA256 caveats + O(1) revocation)
app.get('/api/capabilities', (_req, res) => {
  res.json({ capabilities: runtime.listCapabilities() });
});

app.post('/api/capabilities/mint', (req, res) => {
  try {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const subject = String(body.subject ?? '').trim();
    if (!subject) {
      res.status(400).json({ error: 'subject is required.' });
      return;
    }
    const allowedProtocols = Array.isArray(body.allowedProtocols)
      ? body.allowedProtocols.filter((p): p is 'mcp-jsonrpc' | 'a2a-jsonrpc' | 'http-rest' =>
          p === 'mcp-jsonrpc' || p === 'a2a-jsonrpc' || p === 'http-rest'
        )
      : undefined;
    const allowedTargets = Array.isArray(body.allowedTargets)
      ? body.allowedTargets.map(String).filter(Boolean)
      : undefined;

    const minted = runtime.mintCapability({
      subject,
      readOnly: Boolean(body.readOnly),
      maxSpendUsd: body.maxSpendUsd !== undefined ? Number(body.maxSpendUsd) : 20,
      maxCalls: body.maxCalls !== undefined ? Number(body.maxCalls) : 25,
      ttlSeconds: body.ttlSeconds !== undefined ? Number(body.ttlSeconds) : 3600,
      allowedTargets,
      allowedProtocols,
    });
    res.status(201).json(minted);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to mint capability.' });
  }
});

app.post('/api/capabilities/attenuate', (req, res) => {
  try {
    const body = (req.body ?? {}) as { tokenId?: string; caveats?: unknown[] };
    if (!body.tokenId || !Array.isArray(body.caveats) || body.caveats.length === 0) {
      res.status(400).json({ error: 'tokenId and non-empty caveats array are required.' });
      return;
    }
    const attenuated = runtime.attenuateCapability(
      body.tokenId,
      body.caveats as Parameters<typeof runtime.attenuateCapability>[1]
    );
    res.json(attenuated);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Attenuation failed.' });
  }
});

app.post('/api/capabilities/:id/revoke', (req, res) => {
  const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
  res.json({ revoked: runtime.revokeCapability(req.params.id, reason) });
});

app.post('/api/capabilities/test', (req, res) => {
  try {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const capabilityId = String(body.capabilityId ?? '').trim();
    const target = String(body.target ?? 'read_file').trim();
    const protocol =
      body.protocol === 'a2a-jsonrpc' || body.protocol === 'http-rest'
        ? body.protocol
        : 'mcp-jsonrpc';
    if (!capabilityId) {
      res.status(400).json({ error: 'capabilityId is required.' });
      return;
    }
    const decision = runtime.testCapabilityAction({
      capabilityId,
      protocol,
      target,
      estimatedCostUsd: body.estimatedCostUsd !== undefined ? Number(body.estimatedCostUsd) : 0,
      url: body.url ? String(body.url) : undefined,
    });
    res.json({ decision, capabilities: runtime.listCapabilities() });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Capability test failed.' });
  }
});

// Live Mathematical Proofs & Integrity Verifier
app.get('/api/proofs/verify', (_req, res) => {
  res.json(runtime.verifyAllProofs());
});

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Pinlock MCP Guard listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
