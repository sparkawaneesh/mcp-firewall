import {
  ArrowLeft,
  CheckSquare,
  FileCode2,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  RefreshCw,
  RotateCcw,
  Server,
  Terminal,
} from 'lucide-react';
import type {
  ApprovalRequest,
  CapabilityRecord,
  CompensatingRecord,
  ManagedA2AAgent,
  ManagedServer,
  OverviewResponse,
  PinVerificationResult,
  RepoTreeEntry,
  SandboxFileView,
  SchemaPin,
  SessionState,
  SnapshotRecord,
} from '../../types/api';
import { ApprovalQueueView } from './ApprovalQueueView';
import { AuthorityView } from './AuthorityView';
import { FleetView } from './FleetView';
import { OverviewView } from './OverviewView';
import { PinsView } from './PinsView';
import { PolicyRepoView } from './PolicyRepoView';
import { SessionsRollbackView } from './SessionsRollbackView';
import { WireLabView } from './WireLabView';

export type ConsoleTab =
  | 'overview'
  | 'fleet'
  | 'pins'
  | 'proxy'
  | 'authority'
  | 'sessions'
  | 'approvals'
  | 'policy';

interface ConsoleShellProps {
  activeTab: ConsoleTab;
  onChangeTab: (tab: ConsoleTab) => void;
  onBackToLanding: () => void;
  onRefreshAll: () => void;
  overview: OverviewResponse | null;
  servers: ManagedServer[];
  a2aAgents: ManagedA2AAgent[];
  capabilities: CapabilityRecord[];
  pins: SchemaPin[];
  drifts: PinVerificationResult[];
  sandboxFiles: SandboxFileView[];
  sessions: SessionState[];
  snapshots: SnapshotRecord[];
  compensations: CompensatingRecord[];
  approvals: ApprovalRequest[];
  policyYaml: string;
  repoFiles: RepoTreeEntry[];
}

const NAV_ITEMS: Array<{ id: ConsoleTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'fleet', label: 'Fleet & Cards', icon: Server },
  { id: 'pins', label: 'Schema Pins', icon: Fingerprint },
  { id: 'proxy', label: 'Wire Lab', icon: Terminal },
  { id: 'authority', label: 'Authority', icon: KeyRound },
  { id: 'sessions', label: 'Sessions & Rollback', icon: RotateCcw },
  { id: 'approvals', label: 'Approval Queue', icon: CheckSquare },
  { id: 'policy', label: 'Policy & Repo', icon: FileCode2 },
];

export function ConsoleShell(props: ConsoleShellProps) {
  const pendingCount = props.approvals.filter((a) => a.status === 'pending').length;
  const spoofCount = props.a2aAgents.filter((a) => a.spoofed).length;
  const activeLabel = NAV_ITEMS.find((i) => i.id === props.activeTab)?.label ?? 'Overview';

  return (
    <div className="min-h-screen bg-[#F8F9FB] text-slate-900 flex flex-col md:flex-row">
      <aside className="md:w-60 shrink-0 bg-white border-b md:border-b-0 md:border-r border-slate-200 flex flex-col">
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
          <button
            type="button"
            onClick={props.onBackToLanding}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap cursor-pointer"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Pinlock
          </button>
          <button
            type="button"
            onClick={props.onBackToLanding}
            aria-label="Back to landing page"
            className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Site
          </button>
        </div>

        <nav className="flex md:flex-col overflow-x-auto md:overflow-visible p-2 md:p-3 gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = props.activeTab === item.id;
            const badge =
              item.id === 'approvals' && pendingCount > 0
                ? pendingCount
                : item.id === 'pins' && props.drifts.length > 0
                  ? props.drifts.length
                  : item.id === 'fleet' && spoofCount > 0
                    ? spoofCount
                    : 0;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => props.onChangeTab(item.id)}
                className={`flex items-center justify-between gap-2 px-3 py-2 text-sm rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white font-medium'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <span className="inline-flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {badge > 0 && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      active ? 'text-amber-300' : 'text-red-700 font-semibold'
                    }`}
                  >
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden md:block mt-auto p-4 border-t border-slate-100 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Unified Core (Stages 1–3)</p>
          <p className="font-mono">mode: {props.overview?.policyMode ?? 'enforce'}</p>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-4">
          <div className="text-sm text-slate-500 flex items-center gap-2 truncate">
            <span>Console</span>
            <span aria-hidden="true">/</span>
            <span className="text-slate-900 font-medium truncate">{activeLabel}</span>
          </div>
          <button
            type="button"
            onClick={props.onRefreshAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </header>

        <main className="flex-1 p-6 max-w-[1280px] w-full mx-auto">
          {props.activeTab === 'overview' && (
            <OverviewView
              overview={props.overview}
              onRefresh={props.onRefreshAll}
              onNavigate={(tab) => props.onChangeTab(tab as ConsoleTab)}
            />
          )}
          {props.activeTab === 'fleet' && (
            <FleetView
              servers={props.servers}
              a2aAgents={props.a2aAgents}
              onRefresh={props.onRefreshAll}
            />
          )}
          {props.activeTab === 'pins' && (
            <PinsView pins={props.pins} drifts={props.drifts} onRefresh={props.onRefreshAll} />
          )}
          {props.activeTab === 'proxy' && (
            <WireLabView
              servers={props.servers}
              a2aAgents={props.a2aAgents}
              capabilities={props.capabilities}
              sandboxFiles={props.sandboxFiles}
              onRefresh={props.onRefreshAll}
            />
          )}
          {props.activeTab === 'authority' && (
            <AuthorityView
              capabilities={props.capabilities}
              onRefresh={props.onRefreshAll}
            />
          )}
          {props.activeTab === 'sessions' && (
            <SessionsRollbackView
              sessions={props.sessions}
              snapshots={props.snapshots}
              compensations={props.compensations}
              onRefresh={props.onRefreshAll}
            />
          )}
          {props.activeTab === 'approvals' && (
            <ApprovalQueueView
              approvals={props.approvals}
              onRefresh={props.onRefreshAll}
              onNavigateProxy={() => props.onChangeTab('proxy')}
            />
          )}
          {props.activeTab === 'policy' && (
            <PolicyRepoView
              initialPolicyYaml={props.policyYaml}
              repoFiles={props.repoFiles}
              onRefresh={props.onRefreshAll}
            />
          )}
        </main>
      </div>
    </div>
  );
}
