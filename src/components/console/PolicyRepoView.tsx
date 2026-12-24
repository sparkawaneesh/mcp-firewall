import { Check, Copy, Download, Save } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { RepoTreeEntry } from '../../types/api';

interface PolicyRepoViewProps {
  initialPolicyYaml: string;
  repoFiles: RepoTreeEntry[];
  onRefresh: () => void;
}

export function PolicyRepoView({ initialPolicyYaml, repoFiles, onRefresh }: PolicyRepoViewProps) {
  const [subTab, setSubTab] = useState<'policy' | 'repo'>('policy');
  const [yamlText, setYamlText] = useState(initialPolicyYaml);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveErrors, setSaveErrors] = useState<string[]>([]);

  const [selectedPath, setSelectedPath] = useState<string>('README.md');
  const [fileContent, setFileContent] = useState<string>('');
  const [loadingFile, setLoadingFile] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copiedGit, setCopiedGit] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const gitUploadCommand = `git init
git add .
git commit -m "Initial commit: Pinlock MCP JSON-RPC Security Guard"
git branch -M main
git remote add origin https://github.com/<your-username>/pinlock-mcp-guard.git
git push -u origin main`;

  useEffect(() => {
    setYamlText(initialPolicyYaml);
  }, [initialPolicyYaml]);

  useEffect(() => {
    if (subTab !== 'repo') return;
    setLoadingFile(true);
    api
      .getRepoFile(selectedPath)
      .then((res) => setFileContent(res.content))
      .catch(() => setFileContent('// Unable to load file.'))
      .finally(() => setLoadingFile(false));
  }, [subTab, selectedPath]);

  const handleSavePolicy = async () => {
    setSaving(true);
    setSaveMessage(null);
    setSaveErrors([]);
    try {
      const res = await api.savePolicy(yamlText);
      setYamlText(res.yaml);
      setSaveMessage('Saved and reloaded declarative policy.yaml on the live guard engine.');
      onRefresh();
    } catch (err) {
      const e = err as Error & { errors?: string[] };
      setSaveErrors(e.errors && e.errors.length > 0 ? e.errors : [e.message]);
    } finally {
      setSaving(false);
    }
  };

  const handleCopyFile = async () => {
    try {
      await navigator.clipboard.writeText(fileContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleCopyGit = async () => {
    try {
      await navigator.clipboard.writeText(gitUploadCommand);
      setCopiedGit(true);
      setTimeout(() => setCopiedGit(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const filteredFiles = searchQuery.trim()
    ? repoFiles.filter((f) => f.path.toLowerCase().includes(searchQuery.trim().toLowerCase()))
    : repoFiles;

  const grouped = filteredFiles.reduce<Record<string, RepoTreeEntry[]>>((acc, file) => {
    if (!acc[file.category]) acc[file.category] = [];
    acc[file.category].push(file);
    return acc;
  }, {});

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Policy &amp; GitHub Repository
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Edit live <span className="font-mono">policy.yaml</span> rules or inspect every file in the GitHub-ready repository tree.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setSubTab('policy')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              subTab === 'policy' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            policy.yaml Editor
          </button>
          <button
            type="button"
            onClick={() => setSubTab('repo')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              subTab === 'repo' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            GitHub Files ({repoFiles.length})
          </button>
        </div>
      </div>

      {subTab === 'policy' ? (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-mono text-slate-600">./policy.yaml</span>
            <div className="flex items-center gap-2">
              <a
                href="/api/journal/download"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50"
              >
                <Download className="w-3.5 h-3.5" />
                Export journal.jsonl
              </a>
              <button
                type="button"
                onClick={handleSavePolicy}
                disabled={saving}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                {saving ? 'Validating…' : 'Save & Reload Policy'}
              </button>
            </div>
          </div>

          {saveMessage && (
            <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-800">
              {saveMessage}
            </div>
          )}
          {saveErrors.length > 0 && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800 space-y-1">
              {saveErrors.map((msg, i) => (
                <p key={i}>{msg}</p>
              ))}
            </div>
          )}

          <textarea
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
            rows={24}
            aria-label="Declarative policy YAML editor"
            className="w-full p-4 font-mono text-xs bg-slate-950 text-slate-100 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900 leading-relaxed"
          />
        </div>
      ) : (
        <div className="space-y-5">
          {/* GitHub Upload Command Card */}
          <div className="bg-slate-900 text-slate-100 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs text-slate-400 mb-2">Upload to GitHub</p>
              <pre className="font-mono text-xs text-slate-200 overflow-x-auto leading-relaxed">
                {gitUploadCommand}
              </pre>
            </div>
            <button
              type="button"
              onClick={handleCopyGit}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-900 bg-white rounded-lg hover:bg-slate-100 whitespace-nowrap shrink-0 self-start lg:self-center cursor-pointer"
            >
              {copiedGit ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedGit ? 'Copied Commands' : 'Copy Git Commands'}
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-4 max-h-[600px] flex flex-col gap-3">
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter repository files…"
                aria-label="Filter repository files"
                className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
              <div className="overflow-y-auto space-y-4 flex-1">
                {Object.entries(grouped).length === 0 ? (
                  <p className="text-xs text-slate-500 px-2 py-4">No files match &ldquo;{searchQuery}&rdquo;.</p>
                ) : (
                  Object.entries(grouped).map(([category, items]) => (
                    <div key={category}>
                      <p className="text-xs font-semibold text-slate-500 mb-1.5 px-2">{category}</p>
                      <div className="space-y-0.5">
                        {items.map((item) => (
                          <button
                            key={item.path}
                            type="button"
                            onClick={() => setSelectedPath(item.path)}
                            className={`w-full text-left px-2.5 py-1.5 rounded-md text-xs font-mono flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                              selectedPath === item.path
                                ? 'bg-slate-900 text-white'
                                : 'text-slate-700 hover:bg-slate-100'
                            }`}
                          >
                            <span className="truncate">{item.path}</span>
                            <span className="opacity-60 tabular-nums shrink-0">
                              {(item.sizeBytes / 1024).toFixed(1)}k
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col max-h-[600px]">
              <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between gap-3">
                <span className="font-mono text-xs font-medium text-slate-900 truncate">
                  {selectedPath}
                </span>
                <button
                  type="button"
                  onClick={handleCopyFile}
                  className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied' : 'Copy File'}
                </button>
              </div>
              <pre className="flex-1 p-4 bg-slate-950 text-slate-100 font-mono text-xs overflow-auto leading-relaxed">
                {loadingFile ? 'Loading file…' : fileContent}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
