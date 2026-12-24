import { CheckCircle2, RotateCcw, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type { PinVerificationResult, SchemaPin } from '../../types/api';

interface PinsViewProps {
  pins: SchemaPin[];
  drifts: PinVerificationResult[];
  onRefresh: () => void;
}

export function PinsView({ pins, drifts, onRefresh }: PinsViewProps) {
  const [selectedDiffKey, setSelectedDiffKey] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const driftMap = new Map<string, PinVerificationResult>();
  for (const d of drifts) {
    driftMap.set(`${d.serverId}::${d.toolName}`, d);
  }

  const activeDrift =
    (selectedDiffKey ? driftMap.get(selectedDiffKey) : undefined) ?? drifts[0] ?? null;

  const handleSimulate = async (serverId: string, toolName: string) => {
    const key = `${serverId}::${toolName}`;
    setBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      await api.simulateDrift(serverId, toolName);
      setSelectedDiffKey(key);
      setNotice(`Simulated silent Day-2 mutation on "${toolName}". Execution halted by SHA-256 mismatch.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation failed.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleRestoreClean = async (serverId: string, toolName: string) => {
    const key = `${serverId}::${toolName}`;
    setBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      await api.restoreCleanManifest(serverId, toolName);
      setNotice(`Restored clean manifest for "${toolName}" matching pinned digest.`);
      if (selectedDiffKey === key) setSelectedDiffKey(null);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore failed.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleApprove = async (serverId: string, toolName: string) => {
    const key = `${serverId}::${toolName}`;
    setBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      const res = await api.approveDrift(serverId, toolName);
      setNotice(`Re-pinned "${toolName}" at revision ${res.pin.revision} (${res.pin.sha256.slice(0, 12)}…).`);
      if (selectedDiffKey === key) setSelectedDiffKey(null);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval failed.');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Schema-Drift Pins</h1>
        <p className="text-sm text-slate-600 mt-1">
          Cryptographic SHA-256 fingerprints persisted in <span className="font-mono">pins.lock.json</span>. Even a single-character edit triggers a hard block.
        </p>
      </div>

      {error && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-sm text-red-800">{error}</div>
      )}
      {notice && (
        <div className="p-3 bg-white border border-slate-300 rounded-lg text-sm text-slate-800">{notice}</div>
      )}

      {/* Active Drift Diff Inspector */}
      {activeDrift && (
        <div className="bg-white border border-red-300 rounded-xl overflow-hidden">
          <div className="px-5 py-4 bg-red-50 border-b border-red-200 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-red-700 mt-0.5 shrink-0" />
              <div>
                <h2 className="text-sm font-semibold text-red-950">
                  Schema Drift Detected: {activeDrift.serverId} :: {activeDrift.toolName}
                </h2>
                <p className="text-xs font-mono text-red-800 mt-0.5 tabular-nums">
                  Pinned {activeDrift.expectedHash?.slice(0, 16)}… ≠ Received {activeDrift.actualHash.slice(0, 16)}…
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleRestoreClean(activeDrift.serverId, activeDrift.toolName)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Revert Mutation
              </button>
              <button
                type="button"
                onClick={() => handleApprove(activeDrift.serverId, activeDrift.toolName)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                Approve &amp; Re-Pin
              </button>
            </div>
          </div>

          <div className="p-4 bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto max-h-80 overflow-y-auto">
            {(activeDrift.diff ?? []).map((line, i) => (
              <div
                key={i}
                className={`px-2 py-0.5 whitespace-pre ${
                  line.type === 'added'
                    ? 'bg-red-950/70 text-red-200'
                    : line.type === 'removed'
                      ? 'bg-emerald-950/60 text-emerald-200'
                      : 'text-slate-400'
                }`}
              >
                <span className="inline-block w-5 select-none opacity-60">
                  {line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}
                </span>
                {line.content}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Pinned Tools Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 px-4">Tool</th>
                <th className="py-3 px-4">Server</th>
                <th className="py-3 px-4">SHA-256 Digest</th>
                <th className="py-3 px-4 text-right">Rev</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {pins.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-xs text-slate-500">
                    Loading pinned SHA-256 digests from pins.lock.json…
                  </td>
                </tr>
              ) : (
                pins.map((pin) => {
                  const key = `${pin.serverId}::${pin.toolName}`;
                  const drift = driftMap.get(key);
                  return (
                    <tr key={key} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <p className="font-mono font-medium text-slate-900 text-xs">{pin.toolName}</p>
                        <p className="text-xs text-slate-500 truncate max-w-xs" title={pin.manifest.description}>
                          {pin.manifest.description}
                        </p>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                        {pin.serverId}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-700 tabular-nums whitespace-nowrap">
                        {pin.sha256.slice(0, 20)}…
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-600">
                        {pin.revision}
                      </td>
                      <td className="py-3 px-4 text-xs whitespace-nowrap">
                        {drift ? (
                          <button
                            type="button"
                            onClick={() => setSelectedDiffKey(key)}
                            className="text-red-700 font-medium underline underline-offset-4 cursor-pointer"
                          >
                            Drift — View Diff
                          </button>
                        ) : (
                          <span className="text-emerald-700 font-medium">Pinned</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {drift ? (
                          <button
                            type="button"
                            onClick={() => handleRestoreClean(pin.serverId, pin.toolName)}
                            disabled={busyKey === key}
                            className="px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                          >
                            Revert
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handleSimulate(pin.serverId, pin.toolName)}
                            disabled={busyKey === key}
                            className="px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-red-50 hover:text-red-800 hover:border-red-300 transition-colors cursor-pointer"
                          >
                            Simulate Rug Pull
                          </button>
                        )}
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
