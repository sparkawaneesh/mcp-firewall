import { useCallback, useEffect, useState } from 'react';
import { api } from './api/client';
import { ConsoleShell, type ConsoleTab } from './components/console/ConsoleShell';
import { LandingPage } from './components/landing/LandingPage';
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
} from './types/api';

const VALID_TABS = new Set<ConsoleTab>([
  'overview',
  'fleet',
  'pins',
  'proxy',
  'authority',
  'sessions',
  'approvals',
  'policy',
]);

export default function App() {
  const [view, setView] = useState<'landing' | 'console'>(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('view') === 'console' || params.get('autostart') === '1') {
      return 'console';
    }
    return 'landing';
  });

  const [activeTab, setActiveTab] = useState<ConsoleTab>(() => {
    const params = new URLSearchParams(window.location.search);
    const t = params.get('tab') as ConsoleTab | null;
    return t && VALID_TABS.has(t) ? t : 'overview';
  });

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [servers, setServers] = useState<ManagedServer[]>([]);
  const [a2aAgents, setA2aAgents] = useState<ManagedA2AAgent[]>([]);
  const [capabilities, setCapabilities] = useState<CapabilityRecord[]>([]);
  const [pins, setPins] = useState<SchemaPin[]>([]);
  const [drifts, setDrifts] = useState<PinVerificationResult[]>([]);
  const [sandboxFiles, setSandboxFiles] = useState<SandboxFileView[]>([]);
  const [sessions, setSessions] = useState<SessionState[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotRecord[]>([]);
  const [compensations, setCompensations] = useState<CompensatingRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [policyYaml, setPolicyYaml] = useState<string>('');
  const [repoFiles, setRepoFiles] = useState<RepoTreeEntry[]>([]);

  const refreshAll = useCallback(async () => {
    try {
      const [ov, srv, a2a, caps, pinRes, sb, sess, appr, pol, repo] = await Promise.all([
        api.getOverview(),
        api.listServers(),
        api.listA2AAgents(),
        api.listCapabilities(),
        api.getPins(),
        api.getSandboxFiles(),
        api.getSessions(),
        api.getApprovals(),
        api.getPolicy(),
        api.getRepoTree(),
      ]);
      setOverview(ov);
      setServers(srv.servers);
      setA2aAgents(a2a.agents);
      setCapabilities(caps.capabilities);
      setPins(pinRes.pins);
      setDrifts(pinRes.drifts);
      setSandboxFiles(sb.files);
      setSessions(sess.sessions);
      setSnapshots(sess.snapshots);
      setCompensations(sess.compensations);
      setApprovals(appr.approvals);
      setPolicyYaml(pol.yaml);
      setRepoFiles(repo.files);
    } catch {
      // Backend may be warming up on first mount
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleOpenConsole = (tab?: string) => {
    const nextTab: ConsoleTab =
      tab && VALID_TABS.has(tab as ConsoleTab) ? (tab as ConsoleTab) : 'overview';
    setActiveTab(nextTab);
    setView('console');
    refreshAll();
    const url = new URL(window.location.href);
    url.searchParams.set('view', 'console');
    url.searchParams.set('tab', nextTab);
    window.history.replaceState({}, '', url.toString());
  };

  const handleChangeTab = (tab: ConsoleTab) => {
    setActiveTab(tab);
    const url = new URL(window.location.href);
    url.searchParams.set('view', 'console');
    url.searchParams.set('tab', tab);
    window.history.replaceState({}, '', url.toString());
  };

  const handleBackToLanding = () => {
    setView('landing');
    refreshAll();
    const url = new URL(window.location.href);
    url.searchParams.delete('view');
    url.searchParams.delete('tab');
    url.searchParams.delete('autostart');
    window.history.replaceState({}, '', url.toString());
  };

  if (view === 'landing') {
    return (
      <LandingPage
        overview={overview}
        repoFiles={repoFiles}
        onOpenConsole={handleOpenConsole}
      />
    );
  }

  return (
    <ConsoleShell
      activeTab={activeTab}
      onChangeTab={handleChangeTab}
      onBackToLanding={handleBackToLanding}
      onRefreshAll={refreshAll}
      overview={overview}
      servers={servers}
      a2aAgents={a2aAgents}
      capabilities={capabilities}
      pins={pins}
      drifts={drifts}
      sandboxFiles={sandboxFiles}
      sessions={sessions}
      snapshots={snapshots}
      compensations={compensations}
      approvals={approvals}
      policyYaml={policyYaml}
      repoFiles={repoFiles}
    />
  );
}
