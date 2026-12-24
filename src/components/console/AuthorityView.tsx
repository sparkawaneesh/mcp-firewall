import { Ban, KeyRound, Lock, Plus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { api } from '../../api/client';
import type { CapabilityRecord, GuardDecision, ProtocolName } from '../../types/api';

interface AuthorityViewProps {
  capabilities: CapabilityRecord[];
  onRefresh: () => void;
}

export function AuthorityView({ capabilities, onRefresh }: AuthorityViewProps) {
  const [subject, setSubject] = useState('worker-agent');
  const [maxSpendUsd, setMaxSpendUsd] = useState('15');
  const [maxCalls, setMaxCalls] = useState('20');
  const [readOnly, setReadOnly] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [testDecision, setTestDecision] = useState<GuardDecision | null>(null);

  const handleMint = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await api.mintCapability({
        subject,
        maxSpendUsd: Number(maxSpendUsd) || 15,
        maxCalls: Number(maxCalls) || 20,
        readOnly,
        allowedProtocols: ['mcp-jsonrpc', 'a2a-jsonrpc', 'http-rest'],
      });
      setNotice(
        `Minted root capability ${res.token.claims.tokenId} for "${res.token.claims.subject}".`
      );
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to mint capability.');
    }
  };

  const handleAttenuate = async (tokenId: string, mode: 'read_only' | 'cap_1_usd' | 'widen_999') => {
    setBusyId(tokenId);
    setError(null);
    setNotice(null);
    try {
      const caveat =
        mode === 'read_only'
          ? { type: 'read_only' as const, value: true as const }
          : mode === 'cap_1_usd'
            ? { type: 'max_spend_usd' as const, value: 1 }
            : { type: 'max_spend_usd' as const, value: 999 };
      const res = await api.attenuateCapability(tokenId, [caveat]);
      setNotice(
        mode === 'widen_999'
          ? `Appended max_spend_usd=999 caveat — effective cap remained $${res.effective.maxSpendUsd} (monotonic intersection).`
          : `Attenuated ${tokenId} -> readOnly=${res.effective.readOnly}, maxSpend=$${res.effective.maxSpendUsd}.`
      );
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to attenuate capability.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRevoke = async (tokenId: string) => {
    setBusyId(tokenId);
    setError(null);
    setNotice(null);
    try {
      await api.revokeCapability(tokenId, 'Operator revoked token mid-task');
      setNotice(`Revoked ${tokenId} in O(1). All attenuated copies sharing this ID are dead.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke capability.');
    } finally {
      setBusyId(null);
    }
  };

  const handleTest = async (
    capabilityId: string,
    protocol: ProtocolName,
    target: string,
    cost = 0
  ) => {
    setBusyId(capabilityId);
    setError(null);
    try {
      const res = await api.testCapability({
        capabilityId,
        protocol,
        target,
        estimatedCostUsd: cost,
      });
      setTestDecision(res.decision);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Delegated Authority &amp; Restraint
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Stage 3 cryptographic capability chains (HMAC-SHA256 caveats): delegates can only narrow authority, never widen it, and revocation takes effect immediately.
        </p>
      </div>

      {error && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-sm text-red-800">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 bg-white border border-slate-300 rounded-lg text-sm text-slate-800">
          {notice}
        </div>
      )}

      {testDecision && (
        <div className="p-4 bg-white border border-slate-200 rounded-xl flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-800">
            <span className="font-semibold">Live test result:</span>{' '}
            <span
              className={`font-mono font-medium uppercase ${
                testDecision.outcome === 'allowed' ? 'text-emerald-700' : 'text-red-700'
              }`}
            >
              {testDecision.outcome}
            </span>{' '}
            — {testDecision.summary}
          </div>
          <span className="font-mono text-xs text-slate-500">stage: {testDecision.stage}</span>
        </div>
      )}

      {/* Mint Root Capability */}
      <form
        onSubmit={handleMint}
        className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-end"
      >
        <label className="md:col-span-4 block text-xs font-medium text-slate-700">
          Delegate Subject
          <input
            type="text"
            required
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
          />
        </label>
        <label className="md:col-span-2 block text-xs font-medium text-slate-700">
          Max Spend ($)
          <input
            type="number"
            min="0"
            step="1"
            value={maxSpendUsd}
            onChange={(e) => setMaxSpendUsd(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono tabular-nums"
          />
        </label>
        <label className="md:col-span-2 block text-xs font-medium text-slate-700">
          Max Calls
          <input
            type="number"
            min="1"
            value={maxCalls}
            onChange={(e) => setMaxCalls(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono tabular-nums"
          />
        </label>
        <div className="md:col-span-2 flex items-center pb-2">
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={readOnly}
              onChange={(e) => setReadOnly(e.target.checked)}
              className="rounded border-slate-300"
            />
            Read-only
          </label>
        </div>
        <div className="md:col-span-2">
          <button
            type="submit"
            className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Mint Token
          </button>
        </div>
      </form>

      {/* Active Capability Chains */}
      <div className="space-y-3">
        {capabilities.map((rec) => {
          const id = rec.token.claims.tokenId;
          return (
            <div
              key={id}
              className="bg-white border border-slate-200 rounded-xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <KeyRound className="w-4 h-4 text-slate-700" />
                    <span className="text-sm font-semibold text-slate-900">
                      {rec.token.claims.subject}
                    </span>
                    <span className="font-mono text-xs text-slate-500">{id}</span>
                  </div>
                  <p className="text-xs font-mono text-slate-500 mt-1">
                    HMAC head: {rec.token.signature.slice(0, 20)}… · {rec.effective.caveatCount}{' '}
                    caveat(s)
                  </p>
                </div>

                <span
                  className={`text-xs font-medium ${
                    rec.revoked ? 'text-red-700' : 'text-emerald-700'
                  }`}
                >
                  {rec.revoked ? 'Revoked' : 'Active'}
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs border-y border-slate-100 py-3">
                <div>
                  <span className="text-slate-500 block">Effective Mode</span>
                  <span className="font-mono text-slate-900 font-medium">
                    {rec.effective.readOnly ? 'read_only' : 'read_write'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Spend Usage / Cap</span>
                  <span className="font-mono tabular-nums text-slate-900">
                    ${rec.usage.spentUsd.toFixed(2)} / ${rec.effective.maxSpendUsd.toFixed(2)}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Calls / Cap</span>
                  <span className="font-mono tabular-nums text-slate-900">
                    {rec.usage.callsMade} / {rec.effective.maxCalls}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Protocols</span>
                  <span className="font-mono text-slate-900">
                    {rec.effective.allowedProtocols.join(', ')}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busyId === id || rec.revoked}
                  onClick={() => handleAttenuate(id, 'read_only')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50 cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5" />
                  Add read_only
                </button>
                <button
                  type="button"
                  disabled={busyId === id || rec.revoked}
                  onClick={() => handleAttenuate(id, 'cap_1_usd')}
                  className="px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50 cursor-pointer"
                >
                  Cap $1
                </button>
                <button
                  type="button"
                  disabled={busyId === id || rec.revoked}
                  onClick={() => handleAttenuate(id, 'widen_999')}
                  className="px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50 cursor-pointer"
                >
                  Try Widen ($999)
                </button>
                <button
                  type="button"
                  disabled={busyId === id}
                  onClick={() => handleTest(id, 'http-rest', 'http_post', 3)}
                  className="px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50 cursor-pointer"
                >
                  Test $3 POST
                </button>
                <button
                  type="button"
                  disabled={busyId === id}
                  onClick={() => handleTest(id, 'mcp-jsonrpc', 'read_file', 0)}
                  className="px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50 cursor-pointer"
                >
                  Test read_file
                </button>
                {!rec.revoked && (
                  <button
                    type="button"
                    disabled={busyId === id}
                    onClick={() => handleRevoke(id)}
                    className="ml-auto inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-red-700 border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-50 cursor-pointer"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    Revoke Mid-Task
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
