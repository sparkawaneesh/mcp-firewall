import { RotateCcw } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type { CompensatingRecord, SessionState, SnapshotRecord } from '../../types/api';

interface SessionsRollbackViewProps {
  sessions: SessionState[];
  snapshots: SnapshotRecord[];
  compensations: CompensatingRecord[];
  onRefresh: () => void;
}

export function SessionsRollbackView({
  sessions,
  snapshots,
  compensations,
  onRefresh,
}: SessionsRollbackViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleRollbackSession = async (sessionId: string) => {
    setBusyId(sessionId);
    setNotice(null);
    try {
      const res = await api.rollbackSession(sessionId);
      setNotice(
        `Rolled back "${sessionId}": restored ${res.restoredFiles.length} file(s), executed ${res.compensatedActions.length} compensating action(s).`
      );
      onRefresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleResetSession = async (sessionId: string) => {
    setBusyId(sessionId);
    setNotice(null);
    try {
      await api.resetSession(sessionId);
      setNotice(`Cleared Neon Ink taint stamps for "${sessionId}".`);
      onRefresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleRestoreSnapshot = async (snapshotId: string) => {
    setBusyId(snapshotId);
    setNotice(null);
    try {
      const res = await api.restoreSnapshot(snapshotId);
      setNotice(`Restored snapshot ${res.snapshot.id} (${res.snapshot.relativePath}).`);
      onRefresh();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Sessions, Neon Ink &amp; Rollback
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Inspect active Orange/Red Ink taint stamps, pre-edit file snapshots, and paired compensating actions.
        </p>
      </div>

      {notice && (
        <div className="p-3 bg-white border border-slate-300 rounded-lg text-sm text-slate-800">{notice}</div>
      )}

      {/* Sessions Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">Active Sessions</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Session ID</th>
                <th className="py-2.5 px-4">Neon Ink State</th>
                <th className="py-2.5 px-4 text-right">Requests</th>
                <th className="py-2.5 px-4 text-right">Blocked</th>
                <th className="py-2.5 px-4 text-right">Bytes Saved</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-slate-500">
                    No active sessions yet. Run a request or scenario in Proxy Lab.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => (
                  <tr key={s.sessionId} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4">
                      <p className="font-mono font-medium text-slate-900">{s.sessionId}</p>
                      <p className="text-slate-500">
                        {s.actor} · {s.environment}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <span className="text-slate-500 mr-2 tabular-nums">
                        ({s.lattice?.c ?? 0},{s.lattice?.i ?? 0})
                      </span>
                      {s.taints.length === 0 ? (
                        <span className="text-emerald-700 font-medium">⊥ CLEAN</span>
                      ) : (
                        s.taints.map((t, i) => (
                          <span key={t}>
                            {i > 0 && ' ⊔ '}
                            <span
                              className={
                                t === 'UNTRUSTED'
                                  ? 'text-orange-700 font-medium'
                                  : 'text-red-700 font-medium'
                              }
                            >
                              {t === 'UNTRUSTED' ? 'UNTRUSTED' : 'SECRET'}
                            </span>
                          </span>
                        ))
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                      {s.requestCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                      {s.blockedCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                      {s.bytesExfiltratedBlocked}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleRollbackSession(s.sessionId)}
                          disabled={busyId === s.sessionId}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-800 border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          Rollback
                        </button>
                        <button
                          type="button"
                          onClick={() => handleResetSession(s.sessionId)}
                          disabled={busyId === s.sessionId}
                          className="px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                        >
                          Clear Ink
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* File Snapshots (Undoable Bucket) */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">
            Pre-Edit File Snapshots (Undoable Bucket)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Snapshot</th>
                <th className="py-2.5 px-4">File Path</th>
                <th className="py-2.5 px-4">Session</th>
                <th className="py-2.5 px-4">SHA-256 (Before)</th>
                <th className="py-2.5 px-4">State</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {snapshots.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-slate-500">
                    No snapshots captured yet. Local file edits automatically save backups here.
                  </td>
                </tr>
              ) : (
                snapshots.map((snap) => (
                  <tr key={snap.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 font-mono text-slate-900">{snap.id}</td>
                    <td className="py-3 px-4 font-mono text-slate-800">{snap.relativePath}</td>
                    <td className="py-3 px-4 font-mono text-slate-600">{snap.sessionId}</td>
                    <td className="py-3 px-4 font-mono text-slate-600 tabular-nums">
                      {snap.previousSha256 ? `${snap.previousSha256.slice(0, 14)}…` : 'new file'}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {snap.restored ? (
                        <span className="text-emerald-700 font-medium">Restored</span>
                      ) : (
                        <span className="text-amber-700 font-medium">Armed</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleRestoreSnapshot(snap.id)}
                        disabled={busyId === snap.id}
                        className="px-2.5 py-1 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                      >
                        Restore
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Compensating Actions (Compensatable Bucket) */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">
            Compensating Inverse Actions (Compensatable Bucket)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Original Tool</th>
                <th className="py-2.5 px-4">Inverse Tool</th>
                <th className="py-2.5 px-4">Session</th>
                <th className="py-2.5 px-4">Reason</th>
                <th className="py-2.5 px-4 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {compensations.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-slate-500">
                    No compensating actions recorded. Try calling &ldquo;create_draft_ticket&rdquo; in Proxy Lab.
                  </td>
                </tr>
              ) : (
                compensations.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 font-mono text-slate-900">{c.originalTool}</td>
                    <td className="py-3 px-4 font-mono text-slate-800">{c.compensateTool}</td>
                    <td className="py-3 px-4 font-mono text-slate-600">{c.sessionId}</td>
                    <td className="py-3 px-4 text-slate-600">{c.reason}</td>
                    <td className="py-3 px-4 text-right font-medium capitalize">
                      <span className={c.status === 'executed' ? 'text-orange-700' : 'text-slate-700'}>
                        {c.status}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
