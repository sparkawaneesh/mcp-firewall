import { ArrowRight, CheckCircle2, Play, RotateCcw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type { OverviewResponse, ProofVerificationResponse, ScenarioResponse } from '../../types/api';

interface OverviewViewProps {
  overview: OverviewResponse | null;
  onRefresh: () => void;
  onNavigate: (tab: string) => void;
}

const OUTCOME_LABELS: Record<string, { text: string; className: string }> = {
  allowed: { text: 'Allowed', className: 'text-emerald-700' },
  blocked: { text: 'Blocked', className: 'text-red-700 font-medium' },
  paused: { text: 'Pending Review', className: 'text-amber-700 font-medium' },
  restored: { text: 'Rolled Back', className: 'text-orange-700 font-medium' },
  info: { text: 'Info', className: 'text-slate-500' },
};

export function OverviewView({ overview, onRefresh, onNavigate }: OverviewViewProps) {
  const [running, setRunning] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [proofResult, setProofResult] = useState<ProofVerificationResponse | null>(null);
  const [lastScenario, setLastScenario] = useState<ScenarioResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleVerifyProofs = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await api.verifyProofs();
      setProofResult(res);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Proof verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleRunScenario = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runScenario('taint_demo');
      setLastScenario(res);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run scenario.');
    } finally {
      setRunning(false);
    }
  };

  if (!overview) {
    return (
      <div className="space-y-4">
        <div className="h-24 bg-white border border-slate-200 rounded-xl animate-pulse" />
        <div className="h-64 bg-white border border-slate-200 rounded-xl animate-pulse" />
      </div>
    );
  }

  const m = overview.metrics;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Security Overview</h1>
          <p className="text-sm text-slate-600 mt-1">
            Unified deterministic firewall across MCP JSON-RPC, A2A v1.0, and direct REST/WebSocket tool calls.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleVerifyProofs}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 text-emerald-700" />
            {verifying ? 'Verifying…' : 'Verify Proofs'}
          </button>
          <button
            type="button"
            onClick={handleRunScenario}
            disabled={running}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-4 h-4" />
            {running ? 'Running Attack Scenario…' : 'Run Issue #42 Scenario'}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 border border-red-200 bg-red-50 rounded-lg text-sm text-red-800 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {lastScenario && (
        <div className="p-4 bg-white border border-slate-200 rounded-xl flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-sm text-slate-800">
            <RotateCcw className="w-4 h-4 text-emerald-700 shrink-0" />
            <span>
              Blocked exfiltration on session{' '}
              <span className="font-mono font-medium">{lastScenario.sessionId}</span> (
              <span className="tabular-nums font-medium">{lastScenario.bytesPrevented} bytes</span>{' '}
              prevented) and restored{' '}
              <span className="font-mono font-medium">work/auth.py</span>:{' '}
              {lastScenario.authPyRestored ? 'verified identical to baseline.' : 'needs check.'}
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('sessions')}
            className="text-sm font-medium text-slate-900 hover:underline underline-offset-4 whitespace-nowrap cursor-pointer"
          >
            Open Rollback History
          </button>
        </div>
      )}

      {/* Flat single-elevation metrics strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <p className="text-xs text-slate-500">Healthy Servers</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {m.healthyServers}/{m.totalServers}
          </p>
          <p className="text-xs text-slate-500 mt-1">{m.driftedTools} drifted tool(s)</p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">SHA-256 Pinned Tools</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {m.totalPins}
          </p>
          <p className="text-xs text-slate-500 mt-1">Policy mode: {overview.policyMode}</p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">Blocked / Calls</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {m.blockedCalls}/{m.totalCalls}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {m.bytesPrevented} bytes exfil prevented
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">Pending Human Reviews</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {m.pendingApprovals}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {m.restoredSnapshots}/{m.totalSnapshots} snapshots restored
          </p>
        </div>
      </div>

      {/* Live Mathematical Proofs & Hash-Chain Integrity */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <CheckCircle2
              className={`w-4 h-4 ${
                (proofResult ? proofResult.allValid : m.allProofsValid !== false)
                  ? 'text-emerald-700'
                  : 'text-red-700'
              }`}
            />
            <h2 className="text-sm font-semibold text-slate-900">
              Formal Proofs &amp; Cryptographic Integrity
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-500">
            {proofResult
              ? `Verified ${new Date(proofResult.verifiedAt).toLocaleTimeString()}`
              : 'Live runtime invariant'}
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 text-xs">
          <div className="p-4">
            <p className="text-slate-500">Denning Product Lattice</p>
            <p className="font-mono font-semibold text-slate-900 mt-1 tabular-nums">
              {proofResult
                ? `${proofResult.lattice.triplesChecked}/64 triples ${proofResult.lattice.valid ? 'VALID' : 'FAIL'}`
                : '64/64 triples VALID'}
            </p>
            <p className="text-slate-500 mt-1">L = (C × I, ⊑, ⊔, ⊥)</p>
          </div>
          <div className="p-4">
            <p className="text-slate-500">SHA-256 Audit Chain</p>
            <p
              className={`font-mono font-semibold mt-1 tabular-nums ${
                (proofResult ? proofResult.auditChain.valid : m.hashChainValid !== false)
                  ? 'text-emerald-700'
                  : 'text-red-700'
              }`}
            >
              {(proofResult ? proofResult.auditChain.valid : m.hashChainValid !== false)
                ? `INTACT (${proofResult?.auditChain.checkedCount ?? m.hashChainEntries ?? 0} entries)`
                : 'TAMPER DETECTED'}
            </p>
            <p className="text-slate-500 mt-1 font-mono truncate">
              {proofResult ? `head: ${proofResult.auditChain.headHash.slice(0, 12)}…` : 'Chained journal.jsonl'}
            </p>
          </div>
          <div className="p-4">
            <p className="text-slate-500">A2A Agent Cards (Ed25519)</p>
            <p
              className={`font-mono font-semibold mt-1 tabular-nums ${
                (proofResult ? proofResult.a2aCards.allValid : m.a2aCardsValid !== false)
                  ? 'text-emerald-700'
                  : 'text-red-700'
              }`}
            >
              {(proofResult ? proofResult.a2aCards.allValid : m.a2aCardsValid !== false)
                ? `${proofResult?.a2aCards.count ?? m.a2aAgentsCount ?? 0} verified`
                : 'SPOOF DETECTED'}
            </p>
            <p className="text-slate-500 mt-1">/.well-known/agent-card.json</p>
          </div>
          <div className="p-4">
            <p className="text-slate-500">Delegated Capabilities</p>
            <p className="font-mono font-semibold text-slate-900 mt-1 tabular-nums">
              {proofResult?.activeCapabilities ?? m.capabilityCount ?? 0} active ·{' '}
              {proofResult?.revokedCapabilities ?? m.revokedCapabilities ?? 0} revoked
            </p>
            <p className="text-slate-500 mt-1">HMAC-SHA256 caveat chain</p>
          </div>
        </div>
      </div>

      {/* Global Environment Coverage */}
      {m.environmentBreakdown && m.environmentBreakdown.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Global Environment Coverage</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Distributed MCP server inventory and enforcement across environments
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('fleet')}
              className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-4 whitespace-nowrap cursor-pointer"
            >
              Manage Fleet
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
            {m.environmentBreakdown.map((env) => {
              const totalPinned = Math.max(m.totalPins, 1);
              const pct = Math.min(100, Math.round((env.tools / totalPinned) * 100));
              return (
                <div key={env.environment} className="p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-slate-900 capitalize">
                      {env.environment}
                    </span>
                    <span
                      className={`text-xs font-mono tabular-nums ${
                        env.drifted > 0 ? 'text-red-700 font-medium' : 'text-emerald-700'
                      }`}
                    >
                      {env.drifted > 0 ? `${env.drifted} drift` : 'Verified'}
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className={`h-full rounded-full ${env.drifted > 0 ? 'bg-red-600' : 'bg-slate-900'}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-xs text-slate-500 font-mono tabular-nums">
                    <span>
                      {env.servers} srv · {env.tools} tools
                    </span>
                    <span>
                      {env.blocked}/{env.calls} blk
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Quick Action Directory */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('pins')}
          className="text-left p-5 bg-white border border-slate-200 rounded-xl hover:border-slate-400 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between mb-1">
            <span className="text-sm font-semibold text-slate-900">Test Schema Drift</span>
            <ArrowRight className="w-4 h-4 text-slate-400" />
          </div>
          <p className="text-xs text-slate-600">
            Simulate a silent rug-pull edit on any tool description and inspect the SHA-256 diff.
          </p>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('proxy')}
          className="text-left p-5 bg-white border border-slate-200 rounded-xl hover:border-slate-400 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between mb-1">
            <span className="text-sm font-semibold text-slate-900">Open Unified Wire Lab</span>
            <ArrowRight className="w-4 h-4 text-slate-400" />
          </div>
          <p className="text-xs text-slate-600">
            Test MCP JSON-RPC, A2A HMAC-sealed taint handoffs, and direct REST/WebSocket rules.
          </p>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('policy')}
          className="text-left p-5 bg-white border border-slate-200 rounded-xl hover:border-slate-400 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between mb-1">
            <span className="text-sm font-semibold text-slate-900">Edit Policy &amp; Repo</span>
            <ArrowRight className="w-4 h-4 text-slate-400" />
          </div>
          <p className="text-xs text-slate-600">
            Update declarative policy.yaml rules or browse the full GitHub repository structure.
          </p>
        </button>
      </div>

      {/* Audit Journal Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Recent Audit Journal</h2>
            <p className="text-xs text-slate-500 mt-0.5">Structured events persisted to journal.jsonl</p>
          </div>
          <a
            href="/api/journal/download"
            className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-4 whitespace-nowrap"
          >
            Download JSONL
          </a>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4 w-28">Time</th>
                <th className="py-2.5 px-4 w-36">Event</th>
                <th className="py-2.5 px-4 w-32">Server</th>
                <th className="py-2.5 px-4">Message</th>
                <th className="py-2.5 px-4 text-right w-28">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {m.recentJournal.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-slate-500">
                    No audit entries yet. Run the Issue #42 scenario or send a JSON-RPC call in Proxy Lab.
                  </td>
                </tr>
              ) : (
                m.recentJournal.map((entry) => {
                  const outcome = OUTCOME_LABELS[entry.outcome] ?? OUTCOME_LABELS.info;
                  return (
                    <tr key={entry.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                        {new Date(entry.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                        {entry.eventType}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {entry.serverId ?? '—'}
                      </td>
                      <td className="py-2.5 px-4 text-slate-800 max-w-md truncate" title={entry.message}>
                        {entry.message}
                      </td>
                      <td className={`py-2.5 px-4 text-right whitespace-nowrap ${outcome.className}`}>
                        {outcome.text}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
