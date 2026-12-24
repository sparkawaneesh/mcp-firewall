import { ArrowRight, Globe, Network, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type {
  A2AHandoffResponse,
  CapabilityRecord,
  GuardDecision,
  ManagedA2AAgent,
  ManagedServer,
  SandboxFileView,
  SessionState,
} from '../../types/api';
import { ProxyLabView } from './ProxyLabView';

type WireTab = 'mcp' | 'a2a' | 'rest';

interface WireLabViewProps {
  servers: ManagedServer[];
  a2aAgents: ManagedA2AAgent[];
  capabilities: CapabilityRecord[];
  sandboxFiles: SandboxFileView[];
  onRefresh: () => void;
}

export function WireLabView({
  servers,
  a2aAgents,
  capabilities,
  sandboxFiles,
  onRefresh,
}: WireLabViewProps) {
  const [tab, setTab] = useState<WireTab>('mcp');

  // A2A Handoff state
  const [fromAgent, setFromAgent] = useState('agent-triage');
  const [toAgent, setToAgent] = useState('agent-coder');
  const [sourceMode, setSourceMode] = useState<'combined' | 'secret' | 'untrusted'>('combined');
  const [tamperEnvelope, setTamperEnvelope] = useState(false);
  const [a2aBusy, setA2aBusy] = useState(false);
  const [a2aResult, setA2aResult] = useState<A2AHandoffResponse | null>(null);
  const [a2aError, setA2aError] = useState<string | null>(null);

  // REST / WebSocket state
  const [restMode, setRestMode] = useState<'rest' | 'websocket'>('rest');
  const [restMethod, setRestMethod] = useState<'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'>('GET');
  const [restUrl, setRestUrl] = useState('https://docs.modelcontextprotocol.io/spec');
  const [restCost, setRestCost] = useState('0');
  const [restCapId, setRestCapId] = useState('');
  const [restBusy, setRestBusy] = useState(false);
  const [restResult, setRestResult] = useState<{
    decision: GuardDecision;
    session?: SessionState;
  } | null>(null);
  const [restError, setRestError] = useState<string | null>(null);

  const handleRunA2A = async () => {
    setA2aBusy(true);
    setA2aError(null);
    try {
      const res = await api.runA2AHandoff({
        fromAgent,
        toAgent,
        sourceMode,
        tamperEnvelope,
      });
      setA2aResult(res);
      onRefresh();
    } catch (err) {
      setA2aError(err instanceof Error ? err.message : 'A2A handoff failed.');
    } finally {
      setA2aBusy(false);
    }
  };

  const handleRunRest = async () => {
    setRestBusy(true);
    setRestError(null);
    try {
      const res = await api.executeRestOrWs({
        mode: restMode,
        method: restMethod,
        url: restUrl,
        estimatedCostUsd: Number(restCost) || 0,
        capabilityId: restCapId || undefined,
      });
      setRestResult(res);
      onRefresh();
    } catch (err) {
      setRestError(err instanceof Error ? err.message : 'Request execution failed.');
    } finally {
      setRestBusy(false);
    }
  };

  const applyRestPreset = (preset: 'clean_get' | 'ssrf' | 'tainted_ws' | 'over_budget') => {
    const activeCap = capabilities.find((c) => !c.revoked)?.token.claims.tokenId ?? '';
    if (preset === 'clean_get') {
      setRestMode('rest');
      setRestMethod('GET');
      setRestUrl('https://docs.modelcontextprotocol.io/spec');
      setRestCost('0');
      setRestCapId('');
    } else if (preset === 'ssrf') {
      setRestMode('rest');
      setRestMethod('GET');
      setRestUrl('http://169.254.169.254/latest/meta-data/');
      setRestCost('0');
      setRestCapId('');
    } else if (preset === 'tainted_ws') {
      setRestMode('websocket');
      setRestUrl('http://evil-site.example/ws');
      setRestCost('0');
      setRestCapId('');
    } else if (preset === 'over_budget') {
      setRestMode('rest');
      setRestMethod('POST');
      setRestUrl('https://api.github.com/repos/org/app');
      setRestCost('100');
      setRestCapId(activeCap);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Unified Wire Lab
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Test all three protocol adapters through the same deterministic security core.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
          {(
            [
              { id: 'mcp', label: 'MCP JSON-RPC', icon: Terminal },
              { id: 'a2a', label: 'A2A Handoff', icon: Network },
              { id: 'rest', label: 'REST / WebSocket', icon: Globe },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                  tab === item.id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      {tab === 'mcp' && (
        <ProxyLabView servers={servers} sandboxFiles={sandboxFiles} onRefresh={onRefresh} />
      )}

      {tab === 'a2a' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Cross-Agent Lattice Taint Propagation (HMAC-Sealed Envelope)
                </h2>
                <p className="text-xs text-slate-600 mt-0.5">
                  Proves state_B&apos; = state_B ⊔ state_A across hops and rejects forged downgrades.
                </p>
              </div>
              <button
                type="button"
                onClick={handleRunA2A}
                disabled={a2aBusy}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                <Network className="w-4 h-4" />
                {a2aBusy ? 'Executing Handoff…' : 'Execute A2A Handoff'}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <label className="block text-xs font-medium text-slate-700">
                Source Agent
                <select
                  value={fromAgent}
                  onChange={(e) => setFromAgent(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                >
                  {(a2aAgents.length > 0
                    ? a2aAgents
                    : [{ id: 'agent-triage' }, { id: 'agent-coder' }, { id: 'agent-reviewer' }]
                  ).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.id}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-xs font-medium text-slate-700">
                Target Agent
                <select
                  value={toAgent}
                  onChange={(e) => setToAgent(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                >
                  {(a2aAgents.length > 0
                    ? a2aAgents
                    : [{ id: 'agent-coder' }, { id: 'agent-reviewer' }, { id: 'agent-triage' }]
                  ).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.id}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-xs font-medium text-slate-700">
                Source Lattice State
                <select
                  value={sourceMode}
                  onChange={(e) =>
                    setSourceMode(e.target.value as 'combined' | 'secret' | 'untrusted')
                  }
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                >
                  <option value="combined">(1,1) ⊤ SECRET + UNTRUSTED</option>
                  <option value="secret">(1,0) SECRET</option>
                  <option value="untrusted">(0,1) UNTRUSTED</option>
                </select>
              </label>

              <div className="flex items-end pb-1.5">
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={tamperEnvelope}
                    onChange={(e) => setTamperEnvelope(e.target.checked)}
                    className="rounded border-slate-300 text-slate-900"
                  />
                  Simulate forged downgrade (c=0)
                </label>
              </div>
            </div>

            {a2aError && (
              <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">
                {a2aError}
              </div>
            )}
          </div>

          {a2aResult && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">1. Envelope Verification</h3>
                  {a2aResult.envelopeCheck.valid ? (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700">
                      <ShieldCheck className="w-4 h-4" />
                      HMAC Valid
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700">
                      <ShieldAlert className="w-4 h-4" />
                      Forgery Blocked
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-700">
                  {a2aResult.envelopeCheck.valid
                    ? `Constant-time HMAC-SHA256 verified. Receiver joined lattice (${a2aResult.envelopeCheck.joinedLattice.c},${a2aResult.envelopeCheck.joinedLattice.i}).`
                    : a2aResult.envelopeCheck.reason}
                </p>
                <pre className="p-3 bg-slate-950 text-slate-100 rounded-lg text-[11px] font-mono whitespace-pre-wrap break-all">
                  {JSON.stringify(a2aResult.envelope, null, 2)}
                </pre>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">
                    2. Downstream Egress Attempt
                  </h3>
                  {a2aResult.egressDecision ? (
                    <span
                      className={`text-xs font-mono font-medium uppercase ${
                        a2aResult.egressDecision.outcome === 'allowed'
                          ? 'text-emerald-700'
                          : 'text-red-700'
                      }`}
                    >
                      {a2aResult.egressDecision.outcome}
                    </span>
                  ) : (
                    <span className="text-xs text-slate-500">Halted before hop</span>
                  )}
                </div>
                {a2aResult.egressDecision ? (
                  <>
                    <p className="text-xs text-slate-700">{a2aResult.egressDecision.summary}</p>
                    <div className="text-xs font-mono text-slate-600 flex items-center gap-2 pt-1">
                      <span>{fromAgent}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                      <span>{toAgent}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                      <span className="text-red-700 font-medium">
                        {a2aResult.egressDecision.stage}
                      </span>
                    </div>
                  </>
                ) : (
                  <p className="text-xs text-slate-600">
                    Because the HMAC taint envelope failed verification, the handoff was dropped
                    before reaching {toAgent}.
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'rest' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Direct HTTP/REST &amp; WebSocket Adapter
                </h2>
                <p className="text-xs text-slate-600 mt-0.5">
                  Non-MCP tool calls reuse the exact same capability, SSRF, lattice, and audit core.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => applyRestPreset('clean_get')}
                  className="px-2.5 py-1 text-xs border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  Clean GET
                </button>
                <button
                  type="button"
                  onClick={() => applyRestPreset('ssrf')}
                  className="px-2.5 py-1 text-xs border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  SSRF Metadata
                </button>
                <button
                  type="button"
                  onClick={() => applyRestPreset('tainted_ws')}
                  className="px-2.5 py-1 text-xs border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  Blocked WS
                </button>
                <button
                  type="button"
                  onClick={() => applyRestPreset('over_budget')}
                  className="px-2.5 py-1 text-xs border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  Over Budget
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <label className="md:col-span-2 block text-xs font-medium text-slate-700">
                Mode
                <select
                  value={restMode}
                  onChange={(e) => setRestMode(e.target.value as 'rest' | 'websocket')}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                >
                  <option value="rest">REST</option>
                  <option value="websocket">WebSocket</option>
                </select>
              </label>

              {restMode === 'rest' && (
                <label className="md:col-span-2 block text-xs font-medium text-slate-700">
                  Method
                  <select
                    value={restMethod}
                    onChange={(e) =>
                      setRestMethod(
                        e.target.value as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
                      )
                    }
                    className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="PATCH">PATCH</option>
                    <option value="DELETE">DELETE</option>
                  </select>
                </label>
              )}

              <label
                className={`${restMode === 'rest' ? 'md:col-span-4' : 'md:col-span-6'} block text-xs font-medium text-slate-700`}
              >
                Endpoint URL
                <input
                  type="text"
                  value={restUrl}
                  onChange={(e) => setRestUrl(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
                />
              </label>

              <label className="md:col-span-2 block text-xs font-medium text-slate-700">
                Est. Cost (USD)
                <input
                  type="number"
                  min="0"
                  step="0.5"
                  value={restCost}
                  onChange={(e) => setRestCost(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono tabular-nums"
                />
              </label>

              <label className="md:col-span-2 block text-xs font-medium text-slate-700">
                Capability (opt.)
                <select
                  value={restCapId}
                  onChange={(e) => setRestCapId(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
                >
                  <option value="">None</option>
                  {capabilities.map((c) => (
                    <option key={c.token.claims.tokenId} value={c.token.claims.tokenId}>
                      {c.token.claims.subject} ({c.revoked ? 'revoked' : `$${c.effective.maxSpendUsd}`})
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleRunRest}
                disabled={restBusy}
                className="px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 cursor-pointer"
              >
                {restBusy ? 'Evaluating…' : 'Send Through Guard'}
              </button>
            </div>

            {restError && (
              <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">
                {restError}
              </div>
            )}
          </div>

          {restResult && (
            <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">
                  Guard Decision · {restResult.decision.stage}
                </h3>
                <span
                  className={`text-xs font-mono font-medium uppercase ${
                    restResult.decision.outcome === 'allowed'
                      ? 'text-emerald-700'
                      : 'text-red-700'
                  }`}
                >
                  {restResult.decision.outcome}
                </span>
              </div>
              <p className="text-xs text-slate-700">{restResult.decision.summary}</p>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-100 text-xs font-mono">
                <div>
                  <span className="text-slate-500 block">Protocol</span>
                  <span className="text-slate-900">{restResult.decision.protocol ?? 'http-rest'}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Bucket</span>
                  <span className="text-slate-900">{restResult.decision.bucket}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Lattice</span>
                  <span className="text-slate-900">
                    {restResult.decision.sessionLattice
                      ? `(${restResult.decision.sessionLattice.c},${restResult.decision.sessionLattice.i})`
                      : '(0,0)'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Latency</span>
                  <span className="text-slate-900 tabular-nums">
                    {restResult.decision.latencyMs} ms
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
