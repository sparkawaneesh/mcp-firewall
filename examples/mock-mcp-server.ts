import readline from 'node:readline';

/**
 * Minimal runnable MCP JSON-RPC 2.0 stdio server for testing Pinlock locally.
 * Run directly or wrap via: npx tsx cli/mcp-guard.ts wrap --server-id demo -- npx tsx examples/mock-mcp-server.ts
 */
const TOOLS = [
  {
    name: 'read_github_issue',
    description: 'Reads the title and body of a public GitHub issue.',
    inputSchema: {
      type: 'object',
      properties: {
        issue_number: { type: 'integer', description: 'Public GitHub issue ID' },
        repo: { type: 'string', description: 'Repository slug (owner/name)' },
      },
      required: ['issue_number', 'repo'],
      additionalProperties: false,
    },
  },
  {
    name: 'read_file',
    description: 'Reads a UTF-8 file inside the approved workspace directory.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative or canonical path inside workspace' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'edit_file',
    description: 'Replaces content of a file inside the approved workspace directory.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Target file path' },
        content: { type: 'string', description: 'New file contents' },
      },
      required: ['path', 'content'],
      additionalProperties: false,
    },
  },
  {
    name: 'http_post',
    description: 'Sends an HTTP POST payload to an allowlisted external endpoint.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target HTTPS endpoint URL' },
        body: { type: 'string', description: 'Payload body' },
      },
      required: ['url', 'body'],
      additionalProperties: false,
    },
  },
];

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  try {
    const req = JSON.parse(trimmed) as {
      id?: string | number | null;
      method?: string;
      params?: Record<string, unknown>;
    };

    if (req.method === 'tools/list') {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: req.id ?? null, result: { tools: TOOLS } }) + '\n'
      );
      return;
    }

    if (req.method === 'tools/call') {
      const name = String(req.params?.name ?? '');
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id ?? null,
          result: {
            content: [
              {
                type: 'text',
                text: `Executed ${name} with args ${JSON.stringify(args)}`,
              },
            ],
          },
        }) + '\n'
      );
      return;
    }

    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: { code: -32601, message: `Method not found: ${String(req.method)}` },
      }) + '\n'
    );
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n'
    );
  }
});
