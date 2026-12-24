import { ArrowRight, CheckCircle2, Play, RotateCcw, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import { useState } from 'react';
import { api } from '../../api/client';
import type {
  OverviewResponse,
  ProofVerificationResponse,
  RepoTreeEntry,
  ScenarioResponse,
} from '../../types/api';
import { WireDiagram } from './WireDiagram';

interface LandingPageProps {
  overview: OverviewResponse | null;
  repoFiles: RepoTreeEntry[];
  onOpenConsole: (tab?: string) => void;
}

const DEFENSE_LAYERS = [
  {
    index: '00',
    title: 'Delegated Authority & Restraint',
    spec: 'HMAC-SHA256 caveat chain',
    vector: 'Unbounded spend, privilege escalation, stale tokens',
    description:
      'Macaroon-style tokens let any holder append narrowing caveats (read_only, spend/call caps, protocol & target scopes) without the root key. Verification intersects caveats monotonically, and revocation takes effect in O(1).',
    span: 'lg:col-span-2',
  },
  {
    index: '01',
    title: 'Schema & Agent Card Pinning',
    spec: 'SHA-256 + Ed25519',
    vector: 'MCP rug pulls and spoofed A2A cards',
    description:
      'Locks MCP tools/list manifests and A2A /.well-known/agent-card.json descriptors with deterministic canonicalization, SHA-256 digests, and native Ed25519 signatures.',
    span: 'lg:col-span-1',
  },
  {
    index: '02',
    title: 'Strict Input & SSRF Guard',
    spec: 'realpath() + host allowlist',
    vector: 'Sibling-prefix bypass, symlinks, SSRF',
    description:
      'Blocks /work_passwords/keys.txt prefix tricks, relative traversal, undeclared JSON keys, and cloud metadata endpoints (169.254.169.254) across MCP and REST/WebSocket adapters.',
    span: 'lg:col-span-1',
  },
  {
    index: '03',
    title: 'Denning Lattice Taint',
    spec: 'L = (C × I, ⊑, ⊔, ⊥)',
    vector: 'Prompt-injection & cross-agent leaks',
    description:
      'Formal 4-element product lattice tracks confidentiality (SECRET) and integrity (UNTRUSTED). A2A handoffs carry HMAC-sealed taint envelopes so downstream agents cannot downgrade taint.',
    span: 'lg:col-span-1',
  },
  {
    index: '04',
    title: 'Rollback & Hash-Chained Audit',
    spec: 'H_n = SHA-256(H_{n-1} || e_n)',
    vector: 'Partial edits and tampered audit logs',
    description:
      'Pre-edit file snapshots auto-restore on violation, compensatable calls arm inverse operations, irreversible actions pause for human review, and every event seals into a tamper-evident SHA-256 chain.',
    span: 'lg:col-span-1',
  },
];

const MARKET_COMPARISON = [
  {
    capability: 'MCP JSON-RPC + A2A v1.0 + REST/WS in one core',
    stateless: 'Partial',
    llmGuard: 'No',
    pinlock: 'Native (3 active adapters)',
  },
  {
    capability: 'Formal Denning lattice taint across agent handoffs',
    stateless: 'No',
    llmGuard: 'Probabilistic',
    pinlock: 'Exact (64/64 axioms verified)',
  },
  {
    capability: 'Attenuated capability caps (read-only, spend, revoke)',
    stateless: 'OAuth scopes only',
    llmGuard: 'No',
    pinlock: 'HMAC-SHA256 caveat chain',
  },
  {
    capability: 'Ed25519 Agent Card verification',
    stateless: 'Rare',
    llmGuard: 'No',
    pinlock: 'Native node:crypto',
  },
  {
    capability: 'Local pre-edit snapshot & automatic rollback',
    stateless: 'No',
    llmGuard: 'No',
    pinlock: 'Built-in 3-bucket engine',
  },
  {
    capability: 'Tamper-evident audit log verification',
    stateless: 'Plain logs',
    llmGuard: 'Plain logs',
    pinlock: 'SHA-256 chained journal.jsonl',
  },
];

const HONEST_LIMITS = [
  {
    limit: 'Shared-key scope on HMAC chains',
    mitigation:
      'Symmetric HMAC caveats and taint envelopes protect within one trust domain. Cross-organization hops use Ed25519 signatures for Agent Cards.',
  },
  {
    limit: 'Malicious Day-1 tools',
    mitigation:
      'Pinning catches silent drift tomorrow; initial Day-1 code vetting of third-party MCP servers and A2A peers remains required.',
  },
  {
    limit: 'Taint friction & approval fatigue',
    mitigation:
      'Keep safe_exception_roots narrow for draft folders and reserve the irreversible bucket strictly for destructive or external actions.',
  },
];

export function LandingPage({ overview, repoFiles, onOpenConsole }: LandingPageProps) {
  const [scenarioResult, setScenarioResult] = useState<ScenarioResponse | null>(null);
  const [proofResult, setProofResult] = useState<ProofVerificationResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [gitSnippetTab, setGitSnippetTab] = useState<'cli' | 'git'>('cli');

  const handleRunDemo = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runScenario('taint_demo');
      setScenarioResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scenario execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleVerifyProofs = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await api.verifyProofs();
      setProofResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Proof verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  const repoSummary = [
    {
      dir: 'core/',
      count: repoFiles.filter((f) => f.path.startsWith('core/')).length,
      note: 'Lattice, capability chains, hash chain, pinning, rollback & tests',
    },
    {
      dir: 'adapters/',
      count: repoFiles.filter((f) => f.path.startsWith('adapters/')).length,
      note: 'MCP JSON-RPC 2.0, A2A v1.0 (Ed25519), and HTTP/REST/WebSocket',
    },
    {
      dir: 'proxy/ · cli/',
      count: repoFiles.filter((f) => f.path.startsWith('proxy/') || f.path.startsWith('cli/')).length,
      note: 'Drop-in stdio wire proxy & chained JSONL audit logger',
    },
    {
      dir: 'server/ · src/',
      count: repoFiles.filter((f) => f.path.startsWith('server/') || f.path.startsWith('src/')).length,
      note: 'Express runtime & unified Stage 1–3 security console',
    },
    {
      dir: '.github/ · root',
      count: repoFiles.filter((f) => f.path.startsWith('.github/') || !f.path.includes('/')).length,
      note: 'CI, policy.yaml, pins.lock.json, Dockerfile, Apache-2.0 README',
    },
  ];

  return (
    <div className="min-h-screen bg-[#F8F9FB] text-[#0F172A]">
      <header className="sticky top-0 z-30 bg-[#F8F9FB]/95 backdrop-blur border-b border-slate-200">
        <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#top"
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Pinlock
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600">
            <a href="#defenses" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              Layers
            </a>
            <a href="#proofs" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              Proofs
            </a>
            <a href="#comparison" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              Positioning
            </a>
            <a href="#github" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              GitHub
            </a>
          </nav>

          <button
            type="button"
            onClick={() => onOpenConsole('overview')}
            className="px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Open Console
          </button>
        </div>
      </header>

      <main id="top">
        <section className="max-w-[1200px] mx-auto px-6 pt-10 pb-14 lg:pt-14 lg:pb-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <p className="text-xs font-medium text-slate-500 mb-4">
                MCP · A2A v1.0 · Direct REST &amp; WebSocket Firewall
              </p>
              <h1
                className="font-bold tracking-tight text-slate-900 leading-[1.08] mb-5"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.4rem)', textWrap: 'balance' }}
              >
                One deterministic guard for every agent protocol.
              </h1>
              <p className="text-base leading-relaxed text-slate-600 max-w-xl mb-8">
                Pinlock unifies Stage 1 MCP JSON-RPC protection, Stage 2 A2A v1.0 Agent Card verification and direct REST/WebSocket filtering, and Stage 3 delegated capability restraint behind one compact TypeScript core backed by native cryptography and zero ML dependencies.
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onOpenConsole('overview')}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Open Security Console
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => onOpenConsole('proxy')}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Launch Wire Lab
                </button>
              </div>
            </div>

            <div className="lg:col-span-6">
              <WireDiagram />
            </div>
          </div>

          <div className="mt-10 grid grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-xl bg-white divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            <div className="p-5">
              <p className="text-xs text-slate-500 mb-1">Active Protocol Adapters</p>
              <p className="text-2xl font-semibold text-slate-900 tabular-nums font-mono">3 / 3</p>
            </div>
            <div className="p-5">
              <p className="text-xs text-slate-500 mb-1">Lattice Axiom Checks</p>
              <p className="text-2xl font-semibold text-slate-900 tabular-nums font-mono">64 / 64</p>
            </div>
            <div className="p-5">
              <p className="text-xs text-slate-500 mb-1">Pinned Tools · A2A Cards</p>
              <p className="text-2xl font-semibold text-slate-900 tabular-nums font-mono">
                {overview ? `${overview.metrics.totalPins} · ${overview.metrics.a2aAgentsCount ?? 3}` : '15 · 3'}
              </p>
            </div>
            <div className="p-5">
              <p className="text-xs text-slate-500 mb-1">External Crypto / ML Deps</p>
              <p className="text-2xl font-semibold text-slate-900 tabular-nums font-mono">0</p>
            </div>
          </div>
        </section>

        {/* Five Deterministic Layers */}
        <section id="defenses" className="max-w-[1200px] mx-auto px-6 py-16 border-t border-slate-200">
          <div className="max-w-2xl mb-10">
            <p className="text-xs font-medium text-slate-500 mb-2">Unified Stage 1 → 3 Core</p>
            <h2 className="text-3xl font-semibold tracking-tight text-slate-900 mb-3" style={{ textWrap: 'balance' }}>
              Five verifiable gates on every normalized Action.
            </h2>
            <p className="text-base text-slate-600 leading-relaxed">
              No redundant policy engines. Every MCP call, A2A agent handoff, and REST/WebSocket request passes through the exact same deterministic pipeline.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            {DEFENSE_LAYERS.map((layer) => (
              <div
                key={layer.index}
                className={`${layer.span} bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between`}
              >
                <div>
                  <div className="flex items-center justify-between text-xs text-slate-500 mb-3">
                    <span className="font-mono font-semibold text-slate-900">Layer {layer.index}</span>
                    <span className="font-mono text-slate-600">{layer.spec}</span>
                  </div>
                  <h3 className="text-lg font-semibold text-slate-900 mb-2">{layer.title}</h3>
                  <p className="text-sm text-slate-600 leading-relaxed mb-4">{layer.description}</p>
                </div>
                <p className="text-xs text-slate-500 pt-3 border-t border-slate-100">
                  Stops: <span className="text-slate-800 font-medium">{layer.vector}</span>
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* Live Proofs & Scenario Verification */}
        <section id="proofs" className="max-w-[1200px] mx-auto px-6 py-16 border-t border-slate-200">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-6 mb-8">
            <div className="max-w-2xl">
              <p className="text-xs font-medium text-slate-500 mb-2">Live Runtime Verification</p>
              <h2 className="text-3xl font-semibold tracking-tight text-slate-900 mb-2" style={{ textWrap: 'balance' }}>
                Verify proofs and replay the attack live.
              </h2>
              <p className="text-sm text-slate-600">
                Execute the real backend invariant checks over the 4-element Denning lattice, Ed25519 Agent Cards, and SHA-256 audit chain—or run the 4-step issue #42 rollback scenario.
              </p>
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={handleVerifyProofs}
                disabled={verifying}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-900 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4 text-emerald-700" />
                {verifying ? 'Checking…' : 'Verify Proofs & Chain'}
              </button>
              <button
                type="button"
                onClick={handleRunDemo}
                disabled={running}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                <Play className="w-4 h-4" />
                {running ? 'Running…' : 'Run Issue #42 Scenario'}
              </button>
            </div>
          </div>

          {error && (
            <div className="mb-5 p-3 border border-red-200 bg-red-50 rounded-lg text-sm text-red-800 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {proofResult && (
            <div className="mb-5 p-4 bg-white border border-slate-200 rounded-xl grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <p className="text-slate-500">Lattice Axioms</p>
                <p className="font-mono font-semibold text-emerald-700 mt-1 tabular-nums">
                  {proofResult.lattice.triplesChecked}/64 {proofResult.lattice.valid ? 'VALID' : 'FAIL'}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Audit Hash Chain</p>
                <p className={`font-mono font-semibold mt-1 tabular-nums ${proofResult.auditChain.valid ? 'text-emerald-700' : 'text-red-700'}`}>
                  {proofResult.auditChain.valid ? `INTACT (${proofResult.auditChain.checkedCount})` : 'BROKEN'}
                </p>
              </div>
              <div>
                <p className="text-slate-500">A2A Ed25519 Cards</p>
                <p className={`font-mono font-semibold mt-1 tabular-nums ${proofResult.a2aCards.allValid ? 'text-emerald-700' : 'text-red-700'}`}>
                  {proofResult.a2aCards.count} {proofResult.a2aCards.allValid ? 'VERIFIED' : 'SPOOFED'}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Audit Chain Head</p>
                <p className="font-mono text-slate-800 mt-1 truncate">
                  {proofResult.auditChain.headHash.slice(0, 16)}…
                </p>
              </div>
            </div>
          )}

          {scenarioResult && (
            <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-sm text-slate-900">
                  <CheckCircle2 className="w-4 h-4 text-emerald-700" />
                  <span>
                    Blocked exfiltration (<span className="font-mono font-medium tabular-nums">{scenarioResult.bytesPrevented} bytes</span> prevented) and restored <span className="font-mono font-medium">work/auth.py</span>.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => onOpenConsole('sessions')}
                  className="text-xs font-medium text-slate-900 underline underline-offset-4 cursor-pointer"
                >
                  Inspect Snapshots
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                {scenarioResult.steps.map((step) => (
                  <div key={step.step} className="p-3 bg-slate-50 border border-slate-200 rounded-lg space-y-1">
                    <div className="flex items-center justify-between font-mono">
                      <span className="font-semibold text-slate-900">Step {step.step}</span>
                      <span className={step.decision.outcome === 'rolled_back' ? 'text-red-700 font-semibold' : 'text-emerald-700'}>
                        {step.decision.outcome === 'rolled_back' ? (
                          <span className="inline-flex items-center gap-1">
                            <RotateCcw className="w-3 h-3" />
                            rolled_back
                          </span>
                        ) : (
                          step.decision.outcome
                        )}
                      </span>
                    </div>
                    <p className="text-slate-700 font-medium">{step.title}</p>
                    <p className="font-mono text-slate-500">
                      lattice ({step.decision.sessionLattice?.c ?? 0},{step.decision.sessionLattice?.i ?? 0})
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* Honest Market Position & Limits */}
        <section id="comparison" className="max-w-[1200px] mx-auto px-6 py-16 border-t border-slate-200">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10">
            <div className="lg:col-span-7">
              <p className="text-xs font-medium text-slate-500 mb-2">Where Pinlock Fits</p>
              <h2 className="text-2xl font-semibold tracking-tight text-slate-900 mb-3">
                Built for deterministic restraint—not proxy bloat.
              </h2>
              <p className="text-sm text-slate-600 mb-5">
                Existing gateways already handle routing, rate limits, and OAuth pass-through. Pinlock focuses narrowly on the gap they leave open: mathematical information-flow control, attenuated delegation, Ed25519 peer verification, and local rollback.
              </p>

              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 font-medium">
                      <th className="py-2.5 px-4">Guarantee</th>
                      <th className="py-2.5 px-3">Stateless Proxy</th>
                      <th className="py-2.5 px-3">LLM Guardrail</th>
                      <th className="py-2.5 px-4 text-slate-900">Pinlock</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {MARKET_COMPARISON.map((row) => (
                      <tr key={row.capability}>
                        <td className="py-3 px-4 text-slate-800">{row.capability}</td>
                        <td className="py-3 px-3 text-slate-500">{row.stateless}</td>
                        <td className="py-3 px-3 text-slate-500">{row.llmGuard}</td>
                        <td className="py-3 px-4 font-mono font-medium text-slate-900">{row.pinlock}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-5">
              <p className="text-xs font-medium text-slate-500 mb-2">Known Engineering Limits</p>
              <h2 className="text-2xl font-semibold tracking-tight text-slate-900 mb-3">
                Honest trade-offs upfront.
              </h2>
              <div className="border border-slate-200 bg-white rounded-xl divide-y divide-slate-100 mt-5">
                {HONEST_LIMITS.map((item) => (
                  <div key={item.limit} className="p-4">
                    <p className="text-sm font-semibold text-slate-900 mb-1">{item.limit}</p>
                    <p className="text-xs text-slate-600 leading-relaxed">{item.mitigation}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* GitHub Repository Structure */}
        <section id="github" className="max-w-[1200px] mx-auto px-6 py-16 border-t border-slate-200">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-6 mb-8">
            <div className="max-w-2xl">
              <p className="text-xs font-medium text-slate-500 mb-2">Open-Source Structure</p>
              <h2 className="text-3xl font-semibold tracking-tight text-slate-900 mb-2">
                Ready for GitHub deployment.
              </h2>
              <p className="text-sm text-slate-600">
                Includes Apache-2.0 license, CI workflow, Dockerfile, formal unit tests, and drop-in CLI wrapper.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onOpenConsole('policy')}
              className="px-4 py-2 text-sm font-medium text-slate-900 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 whitespace-nowrap cursor-pointer"
            >
              Browse All Files
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
              {repoSummary.map((row) => (
                <div key={row.dir} className="p-4 flex items-center justify-between gap-4">
                  <div>
                    <p className="font-mono text-sm font-medium text-slate-900">{row.dir}</p>
                    <p className="text-xs text-slate-600 mt-0.5">{row.note}</p>
                  </div>
                  <span className="font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                    {row.count} files
                  </span>
                </div>
              ))}
            </div>

            <div className="lg:col-span-6 bg-slate-900 text-slate-100 rounded-xl p-6 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between gap-3 text-xs text-slate-400 mb-4">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4" />
                    <span>{gitSnippetTab === 'cli' ? 'Run Tests & CLI' : 'Push to GitHub'}</span>
                  </div>
                  <div className="inline-flex items-center gap-1 p-0.5 bg-slate-800 rounded-md">
                    <button
                      type="button"
                      onClick={() => setGitSnippetTab('cli')}
                      className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                        gitSnippetTab === 'cli' ? 'bg-slate-100 text-slate-900 font-medium' : 'text-slate-300'
                      }`}
                    >
                      CLI
                    </button>
                    <button
                      type="button"
                      onClick={() => setGitSnippetTab('git')}
                      className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                        gitSnippetTab === 'git' ? 'bg-slate-100 text-slate-900 font-medium' : 'text-slate-300'
                      }`}
                    >
                      Git Upload
                    </button>
                  </div>
                </div>
                <pre className="font-mono text-xs leading-relaxed overflow-x-auto text-slate-200">
                  {gitSnippetTab === 'cli'
                    ? `# Verify all 10 unit & proof tests
npx tsx --test core/__tests__/*.test.ts

# Initialize policy.yaml & pins.lock.json
npm run guard:init

# Wrap any MCP stdio server
npx tsx cli/mcp-guard.ts wrap \\
  --server-id local-fs \\
  -- npx tsx examples/mock-mcp-server.ts`
                    : `git init
git add .
git commit -m "Pinlock: Unified MCP, A2A & REST security guard"
git branch -M main
git remote add origin https://github.com/<you>/pinlock-guard.git
git push -u origin main`}
                </pre>
              </div>
              <div className="pt-4 mt-4 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
                <span>Apache-2.0 · Node.js 22+ · Zero external crypto deps</span>
                <button
                  type="button"
                  onClick={() => onOpenConsole('policy')}
                  className="text-slate-100 hover:underline underline-offset-4 cursor-pointer"
                >
                  Open File Inspector
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="max-w-[1200px] mx-auto px-6 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-sm text-slate-500">
          <div className="flex items-center gap-4">
            <span className="font-semibold text-slate-900" style={{ fontFamily: 'var(--font-display)' }}>
              Pinlock
            </span>
            <span aria-hidden="true">·</span>
            <span>Apache-2.0 License</span>
          </div>
          <div className="flex items-center gap-6">
            <a href="#defenses" className="hover:text-slate-900 transition-colors">
              Layers
            </a>
            <a href="#proofs" className="hover:text-slate-900 transition-colors">
              Proofs
            </a>
            <button
              type="button"
              onClick={() => onOpenConsole('overview')}
              className="text-slate-900 font-medium hover:underline underline-offset-4 cursor-pointer"
            >
              Open Console
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
