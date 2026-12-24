import { Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { api } from '../../api/client';
import type {
  ManagedA2AAgent,
  ManagedServer,
  ServerEnvironment,
  ServerTransport,
} from '../../types/api';

interface FleetViewProps {
  servers: ManagedServer[];
  a2aAgents: ManagedA2AAgent[];
  onRefresh: () => void;
}

export function FleetView({ servers, a2aAgents, onRefresh }: FleetViewProps) {
  const [envFilter, setEnvFilter] = useState<'all' | ServerEnvironment>('all');
  const [showAddForm, setShowAddForm] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [form, setForm] = useState({
    id: '',
    name: '',
    region: 'us-west-2',
    environment: 'staging' as ServerEnvironment,
    transport: 'http-sse' as ServerTransport,
    endpoint: 'https://mcp-example.internal/sse',
    description: '',
  });

  const filtered =
    envFilter === 'all' ? servers : servers.filter((s) => s.environment === envFilter);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!form.id.trim() || !form.name.trim() || !form.endpoint.trim()) {
      setError('Server ID, display name, and endpoint are required.');
      return;
    }
    try {
      const { server } = await api.registerServer(form);
      setNotice(`Registered "${server.name}" and pinned initial tools/list manifest.`);
      setForm({
        id: '',
        name: '',
        region: 'us-west-2',
        environment: 'staging',
        transport: 'http-sse',
        endpoint: 'https://mcp-example.internal/sse',
        description: '',
      });
      setShowAddForm(false);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register server.');
    }
  };

  const handleRefreshServer = async (id: string) => {
    setBusyId(id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.refreshServer(id);
      const driftCount = res.checks.filter((c) => c.status === 'drift').length;
      setNotice(
        driftCount > 0
          ? `Manifest check on "${id}" flagged ${driftCount} drifted tool(s).`
          : `Manifest check on "${id}" verified ${res.checks.length} tool(s) clean.`
      );
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Manifest refresh failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRemove = async (server: ManagedServer) => {
    setBusyId(server.id);
    setError(null);
    setNotice(null);
    try {
      await api.removeServer(server.id);
      setNotice(`Removed "${server.name}" from fleet.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove server.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Fleet &amp; Agent Cards</h1>
          <p className="text-sm text-slate-600 mt-1">
            Monitor MCP, REST, and WebSocket endpoints plus Ed25519-signed A2A v1.0 peer Agent Cards.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowAddForm((prev) => !prev)}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          {showAddForm ? 'Close Form' : 'Register MCP Server'}
        </button>
      </div>

      {error && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-sm text-red-800">{error}</div>
      )}
      {notice && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-sm text-emerald-800">
          {notice}
        </div>
      )}

      {showAddForm && (
        <form onSubmit={handleRegister} className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">Add Monitored MCP Server</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <label className="block text-xs font-medium text-slate-700">
              Server ID
              <input
                type="text"
                required
                placeholder="billing-mcp"
                value={form.id}
                onChange={(e) => setForm({ ...form, id: e.target.value })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Display Name
              <input
                type="text"
                required
                placeholder="Billing Analytics MCP"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Region
              <input
                type="text"
                placeholder="us-west-2"
                value={form.region}
                onChange={(e) => setForm({ ...form, region: e.target.value })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Environment
              <select
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value as ServerEnvironment })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-slate-900"
              >
                <option value="local">local</option>
                <option value="staging">staging</option>
                <option value="production">production</option>
                <option value="edge">edge</option>
              </select>
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Transport
              <select
                value={form.transport}
                onChange={(e) => setForm({ ...form, transport: e.target.value as ServerTransport })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-slate-900"
              >
                <option value="stdio">stdio</option>
                <option value="http-sse">http-sse</option>
                <option value="streamable-http">streamable-http</option>
                <option value="rest">rest</option>
                <option value="websocket">websocket</option>
              </select>
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Endpoint URI
              <input
                type="text"
                required
                value={form.endpoint}
                onChange={(e) => setForm({ ...form, endpoint: e.target.value })}
                className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </label>
          </div>
          <label className="block text-xs font-medium text-slate-700">
            Description
            <input
              type="text"
              placeholder="Purpose and trust boundary for this MCP server"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900"
            />
          </label>
          <div className="flex justify-end gap-3">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-4 py-2 text-sm text-slate-700 hover:text-slate-900 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer"
            >
              Save &amp; Pin Manifest
            </button>
          </div>
        </form>
      )}

      {/* Segmented environment filter (interactive tabs) */}
      <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
        {(['all', 'local', 'staging', 'production', 'edge'] as const).map((env) => (
          <button
            key={env}
            type="button"
            onClick={() => setEnvFilter(env)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              envFilter === env
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {env === 'all' ? 'All Environments' : env}
          </button>
        ))}
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 px-4">Server</th>
                <th className="py-3 px-4">Environment · Region</th>
                <th className="py-3 px-4">Transport</th>
                <th className="py-3 px-4 text-right">Tools</th>
                <th className="py-3 px-4 text-right">Blocked / Total</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filtered.map((server) => (
                <tr key={server.id} className="hover:bg-slate-50/70">
                  <td className="py-3.5 px-4">
                    <p className="font-medium text-slate-900">{server.name}</p>
                    <p className="text-xs font-mono text-slate-500">{server.id}</p>
                  </td>
                  <td className="py-3.5 px-4 text-xs text-slate-600 whitespace-nowrap">
                    <span className="capitalize text-slate-800">{server.environment}</span>
                    <span className="mx-1.5 text-slate-300">·</span>
                    <span className="font-mono">{server.region}</span>
                  </td>
                  <td className="py-3.5 px-4 text-xs font-mono text-slate-600 whitespace-nowrap">
                    {server.transport}
                  </td>
                  <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs text-slate-700">
                    {server.tools.length}
                  </td>
                  <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs text-slate-700">
                    {server.blockedCalls} / {server.totalCalls}
                  </td>
                  <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                    {server.status === 'drift-detected' ? (
                      <span className="text-red-700 font-medium">
                        Drift Detected ({server.driftCount})
                      </span>
                    ) : (
                      <span className="text-emerald-700 font-medium">Healthy</span>
                    )}
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleRefreshServer(server.id)}
                        disabled={busyId === server.id}
                        aria-label={`Verify manifest for ${server.name}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        Verify
                      </button>
                      {!server.isBuiltinSandbox && (
                        <button
                          type="button"
                          onClick={() => handleRemove(server)}
                          disabled={busyId === server.id}
                          aria-label={`Remove ${server.name}`}
                          className="p-1.5 text-slate-400 hover:text-red-700 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Stage 2: A2A Peer Agent Cards (Ed25519 + SHA-256) */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              A2A v1.0 Peer Agent Cards
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Verified against Ed25519 signatures and pinned SHA-256 digests (/.well-known/agent-card.json)
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            {a2aAgents.filter((a) => !a.spoofed).length}/{a2aAgents.length} valid
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Agent</th>
                <th className="py-2.5 px-4">Env</th>
                <th className="py-2.5 px-4">Pinned SHA-256</th>
                <th className="py-2.5 px-4">Signature State</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {a2aAgents.map((agent) => (
                <tr key={agent.id} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4">
                    <p className="font-medium text-slate-900">{agent.liveCard.name}</p>
                    <p className="font-mono text-slate-500">{agent.id}</p>
                  </td>
                  <td className="py-3 px-4 capitalize text-slate-700">{agent.environment}</td>
                  <td className="py-3 px-4 font-mono text-slate-600 tabular-nums">
                    {agent.pinnedHash.slice(0, 14)}…
                  </td>
                  <td className="py-3 px-4">
                    {agent.spoofed ? (
                      <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        Spoof Detected
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Ed25519 Verified
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      {agent.spoofed ? (
                        <button
                          type="button"
                          disabled={busyId === agent.id}
                          onClick={async () => {
                            setBusyId(agent.id);
                            try {
                              await api.restoreA2ACard(agent.id);
                              setNotice(`Restored verified Ed25519 card for "${agent.id}".`);
                              onRefresh();
                            } finally {
                              setBusyId(null);
                            }
                          }}
                          className="px-2.5 py-1 text-xs font-medium text-emerald-800 border border-emerald-300 rounded-md hover:bg-emerald-50 cursor-pointer"
                        >
                          Restore Clean
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busyId === agent.id}
                          onClick={async () => {
                            setBusyId(agent.id);
                            try {
                              await api.simulateA2ASpoof(agent.id);
                              setNotice(`Simulated Agent Card spoof on "${agent.id}" — blocked by Ed25519 + SHA-256.`);
                              onRefresh();
                            } finally {
                              setBusyId(null);
                            }
                          }}
                          className="px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 rounded-md hover:bg-red-50 cursor-pointer"
                        >
                          Simulate Spoof
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyId === agent.id}
                        onClick={async () => {
                          setBusyId(agent.id);
                          try {
                            await api.verifyA2AAgent(agent.id);
                            onRefresh();
                          } finally {
                            setBusyId(null);
                          }
                        }}
                        className="px-2.5 py-1 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                      >
                        Verify
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
