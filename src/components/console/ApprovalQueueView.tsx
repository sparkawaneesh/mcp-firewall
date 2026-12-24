import { CheckCircle2, ShieldAlert, XCircle } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type { ApprovalRequest } from '../../types/api';

interface ApprovalQueueViewProps {
  approvals: ApprovalRequest[];
  onRefresh: () => void;
  onNavigateProxy: () => void;
}

export function ApprovalQueueView({
  approvals,
  onRefresh,
  onNavigateProxy,
}: ApprovalQueueViewProps) {
  const [filter, setFilter] = useState<'pending' | 'all'>('pending');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState<string | null>(null);

  const visible =
    filter === 'pending' ? approvals.filter((a) => a.status === 'pending') : approvals;

  const handleResolve = async (id: string, decision: 'approved' | 'rejected') => {
    setBusyId(id);
    setNotice(null);
    try {
      await api.resolveApproval(id, decision, notes[id] || undefined);
      setNotice(`Marked request ${id} as ${decision}.`);
      onRefresh();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Human Approval Queue
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Irreversible JSON-RPC actions (external email, public pushes, production deletes) pause here until explicitly approved.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setFilter('pending')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              filter === 'pending' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            Pending ({approvals.filter((a) => a.status === 'pending').length})
          </button>
          <button
            type="button"
            onClick={() => setFilter('all')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              filter === 'all' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            All ({approvals.length})
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 bg-white border border-slate-300 rounded-lg text-sm text-slate-800">{notice}</div>
      )}

      {visible.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-xl p-10 text-center">
          <p className="text-sm font-medium text-slate-900 mb-1">No {filter === 'pending' ? 'pending ' : ''}irreversible requests</p>
          <p className="text-xs text-slate-600 mb-4">
            Send an irreversible action such as <span className="font-mono">send_email</span> in Proxy Lab to pause it for review here.
          </p>
          <button
            type="button"
            onClick={onNavigateProxy}
            className="px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer"
          >
            Open Proxy Lab
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {visible.map((item) => (
            <div key={item.id} className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2 text-xs text-slate-500 mb-1">
                    <span className="font-mono text-slate-700">{item.id}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{item.action.serverId}</span>
                    <span aria-hidden="true">·</span>
                    <span>{new Date(item.requestedAt).toLocaleTimeString()}</span>
                  </div>
                  <h2 className="text-base font-semibold text-slate-900 font-mono">
                    {item.action.target}
                  </h2>
                  <p className="text-xs text-slate-600 mt-1">{item.riskSummary}</p>
                </div>

                <span
                  className={`text-xs font-medium capitalize ${
                    item.status === 'pending'
                      ? 'text-amber-700'
                      : item.status === 'approved'
                        ? 'text-emerald-700'
                        : 'text-red-700'
                  }`}
                >
                  {item.status}
                </span>
              </div>

              {item.taintsAtRequest.length > 0 && (
                <div className="flex items-center gap-2 text-xs text-red-800 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>
                    Warning: session carried{' '}
                    <span className="font-mono font-semibold">{item.taintsAtRequest.join(' + ')}</span> ink when queued.
                  </span>
                </div>
              )}

              <pre className="p-3 bg-slate-950 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto">
                {JSON.stringify(item.action.args, null, 2)}
              </pre>

              {item.status === 'pending' ? (
                <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 pt-1">
                  <input
                    type="text"
                    placeholder="Optional reviewer note (recorded in journal.jsonl)"
                    value={notes[item.id] ?? ''}
                    onChange={(e) => setNotes({ ...notes, [item.id]: e.target.value })}
                    className="flex-1 px-3 py-2 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900"
                  />
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleResolve(item.id, 'rejected')}
                      disabled={busyId === item.id}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-red-800 bg-white border border-red-300 rounded-lg hover:bg-red-50 cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      Reject
                    </button>
                    <button
                      type="button"
                      onClick={() => handleResolve(item.id, 'approved')}
                      disabled={busyId === item.id}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Approve Once
                    </button>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-500">
                  Resolved by {item.resolvedBy ?? 'operator'}
                  {item.resolutionNote ? ` — "${item.resolutionNote}"` : ''}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
