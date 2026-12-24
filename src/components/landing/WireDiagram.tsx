export function WireDiagram() {
  return (
    <div className="bg-white border border-slate-200 rounded-xl p-6 h-full flex flex-col justify-between">
      <div className="flex items-center justify-between text-xs text-slate-500 pb-4 border-b border-slate-100">
        <span className="font-medium text-slate-700">Unified Wire Architecture (Stages 1–3)</span>
        <span className="font-mono tabular-nums">MCP · A2A · REST/WS</span>
      </div>

      <svg
        viewBox="0 0 540 326"
        className="w-full h-auto my-2"
        role="img"
        aria-label="Diagram showing MCP, A2A v1.0, and direct REST or WebSocket traffic entering Pinlock's single deterministic core with five mathematical and cryptographic gates"
      >
        <defs>
          <marker id="arrow-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 8 5 L 0 9 z" fill="#475569" />
          </marker>
        </defs>

        {/* Top Row: 3 Swappable Protocol Adapters */}
        <rect x="24" y="10" width="156" height="44" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1.2" />
        <text x="102" y="29" textAnchor="middle" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="11.5" fontWeight="600" fill="#0F172A">
          MCP JSON-RPC 2.0
        </text>
        <text x="102" y="44" textAnchor="middle" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#64748B">
          stdio · HTTP/SSE
        </text>

        <rect x="192" y="10" width="156" height="44" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1.2" />
        <text x="270" y="29" textAnchor="middle" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="11.5" fontWeight="600" fill="#0F172A">
          A2A v1.0 Mesh
        </text>
        <text x="270" y="44" textAnchor="middle" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#64748B">
          Ed25519 Agent Cards
        </text>

        <rect x="360" y="10" width="156" height="44" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1.2" />
        <text x="438" y="29" textAnchor="middle" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="11.5" fontWeight="600" fill="#0F172A">
          REST &amp; WebSocket
        </text>
        <text x="438" y="44" textAnchor="middle" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#64748B">
          HTTPS · WSS egress
        </text>

        {/* Converging connectors */}
        <line x1="102" y1="54" x2="102" y2="68" stroke="#475569" strokeWidth="1.3" />
        <line x1="270" y1="54" x2="270" y2="82" stroke="#475569" strokeWidth="1.3" markerEnd="url(#arrow-slate)" />
        <line x1="438" y1="54" x2="438" y2="68" stroke="#475569" strokeWidth="1.3" />
        <line x1="102" y1="68" x2="438" y2="68" stroke="#475569" strokeWidth="1.3" />

        {/* Single Deterministic Core Enclosure */}
        <rect x="24" y="86" width="492" height="162" rx="10" fill="#0F172A" />
        <text x="44" y="108" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="11.5" fontWeight="600" fill="#F8FAFC">
          Pinlock Core Engine · Action(actor, target, args, direction)
        </text>
        <text x="496" y="108" textAnchor="end" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#94A3B8">
          zero LLM inference
        </text>

        {/* Layer 0 full-width bar */}
        <rect x="44" y="120" width="452" height="32" rx="6" fill="#1E293B" stroke="#334155" strokeWidth="1" />
        <text x="58" y="140" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="10.5" fontWeight="600" fill="#F8FAFC">
          00. Delegated Authority &amp; Restraint
        </text>
        <text x="484" y="140" textAnchor="end" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#CBD5E1">
          HMAC-SHA256 caveats · caps · O(1) revoke
        </text>

        {/* Layers 1-4 Grid */}
        <rect x="44" y="160" width="220" height="36" rx="6" fill="#1E293B" stroke="#334155" strokeWidth="1" />
        <text x="56" y="176" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="10" fontWeight="600" fill="#F8FAFC">
          01. Schema &amp; Card Pinning
        </text>
        <text x="56" y="189" fontFamily="JetBrains Mono, monospace" fontSize="8.8" fill="#94A3B8">
          SHA-256 + Ed25519
        </text>

        <rect x="276" y="160" width="220" height="36" rx="6" fill="#1E293B" stroke="#334155" strokeWidth="1" />
        <text x="288" y="176" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="10" fontWeight="600" fill="#F8FAFC">
          02. Strict Input &amp; SSRF
        </text>
        <text x="288" y="189" fontFamily="JetBrains Mono, monospace" fontSize="8.8" fill="#94A3B8">
          realpath() · allowlist
        </text>

        <rect x="44" y="203" width="220" height="36" rx="6" fill="#1E293B" stroke="#334155" strokeWidth="1" />
        <text x="56" y="219" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="10" fontWeight="600" fill="#F8FAFC">
          03. Denning Lattice Taint
        </text>
        <text x="56" y="232" fontFamily="JetBrains Mono, monospace" fontSize="8.8" fill="#FDBA74">
          L = (C × I, ⊑, ⊔, ⊥)
        </text>
        <text x="176" y="232" fontFamily="JetBrains Mono, monospace" fontSize="8.8" fill="#FCA5A5">
          egress gate
        </text>

        <rect x="276" y="203" width="220" height="36" rx="6" fill="#1E293B" stroke="#334155" strokeWidth="1" />
        <text x="288" y="219" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="10" fontWeight="600" fill="#F8FAFC">
          04. Rollback &amp; Hash Chain
        </text>
        <text x="288" y="232" fontFamily="JetBrains Mono, monospace" fontSize="8.8" fill="#94A3B8">
          snapshots · H_n = SHA-256
        </text>

        {/* Connector down */}
        <line x1="270" y1="248" x2="270" y2="272" stroke="#475569" strokeWidth="1.4" markerEnd="url(#arrow-slate)" />
        <text x="282" y="264" fontFamily="JetBrains Mono, monospace" fontSize="9" fill="#15803D">
          verified &amp; logged Action only
        </text>

        {/* Bottom Node */}
        <rect x="44" y="276" width="452" height="40" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1.2" />
        <text x="270" y="294" textAnchor="middle" fontFamily="Plus Jakarta Sans, sans-serif" fontSize="11.5" fontWeight="600" fill="#0F172A">
          Tools, Peer Agents &amp; External APIs
        </text>
        <text x="270" y="308" textAnchor="middle" fontFamily="DM Sans, sans-serif" fontSize="10" fill="#64748B">
          Local Filesystem · Databases · A2A Peers · GitHub · Webhooks
        </text>
      </svg>

      <div className="pt-4 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
        <span>All 3 protocols share one auditable policy core</span>
        <span className="font-mono text-slate-700">node:crypto native</span>
      </div>
    </div>
  );
}
