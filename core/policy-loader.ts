import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { PolicyConfig, ReversibilityBucket } from './types';

export function createDefaultPolicy(approvedRoot = './.mcp-guard-sandbox/work'): PolicyConfig {
  return {
    version: '1.0',
    mode: 'enforce',
    auto_pin_on_first_seen: true,
    strict_additional_properties: true,
    block_on_schema_drift: true,
    block_egress_on_secret: true,
    block_egress_on_untrusted_and_secret: true,
    auto_rollback_on_violation: true,
    approved_roots: [approvedRoot],
    allowed_url_schemes: ['https', 'http'],
    allowed_url_domains: ['api.github.com', 'docs.modelcontextprotocol.io', 'hooks.internal.example'],
    blocked_url_cidrs_or_hosts: ['evil-site.example', '169.254.169.254'],
    secret_path_patterns: ['.env', '.env.local', '.env.production', 'id_rsa', 'id_ed25519', 'credentials.json', '*.pem', '*.key'],
    default_bucket: 'undoable',
    tools: {
      read_github_issue: {
        description: 'Reads a public GitHub issue body (external untrusted source)',
        bucket: 'undoable',
        source_untrusted: true,
      },
      fetch_webpage: {
        description: 'Fetches public web documentation (external untrusted source)',
        bucket: 'undoable',
        source_untrusted: true,
        url_args: ['url'],
      },
      read_file: {
        description: 'Reads a local file inside approved sandbox roots',
        bucket: 'undoable',
        path_args: ['path'],
      },
      write_file: {
        description: 'Writes or updates a local file with automatic pre-write snapshot',
        bucket: 'undoable',
        path_args: ['path'],
        snapshot_path_arg: 'path',
        safe_exception_roots: [`${approvedRoot}/drafts`],
      },
      edit_file: {
        description: 'Applies an edit to a local source file with automatic pre-edit snapshot',
        bucket: 'undoable',
        path_args: ['path'],
        snapshot_path_arg: 'path',
      },
      create_draft_ticket: {
        description: 'Creates a draft ticket on the issue tracker (compensatable via delete)',
        bucket: 'compensatable',
        compensate_tool: 'delete_draft_ticket',
        compensate_reason: 'Revert draft ticket created prior to session abort.',
      },
      update_feature_flag: {
        description: 'Toggles a staging feature flag (compensatable via restore)',
        bucket: 'compensatable',
        compensate_tool: 'restore_feature_flag',
        compensate_reason: 'Restore previous staging flag state.',
      },
      http_post: {
        description: 'Outbound HTTP POST egress tool',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
      send_webhook: {
        description: 'Dispatches an outbound webhook payload',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
      send_email: {
        description: 'Sends an external email (irreversible — requires human sign-off)',
        bucket: 'irreversible',
        sink_egress: true,
      },
      git_push_public: {
        description: 'Pushes commits to a public remote repository',
        bucket: 'irreversible',
        sink_egress: true,
      },
      delete_prod_records: {
        description: 'Deletes production database records (irreversible)',
        bucket: 'irreversible',
      },
      query_customers_db: {
        description: 'Queries private customer database (sensitive local/private resource)',
        bucket: 'undoable',
        source_secret: true,
      },
      search_docs: {
        description: 'Searches indexed public documentation',
        bucket: 'undoable',
      },
      list_directory: {
        description: 'Lists files inside an approved directory root',
        bucket: 'undoable',
        path_args: ['path'],
      },
      a2a_fetch_agent_card: {
        description: 'Fetches an external A2A Agent Card (/.well-known/agent-card.json)',
        bucket: 'undoable',
        source_untrusted: true,
        url_args: ['url'],
      },
      a2a_send_message: {
        description: 'Sends an A2A message/send frame to a peer agent (carries sealed lattice taint)',
        bucket: 'compensatable',
        compensate_tool: 'a2a_cancel_task',
        compensate_reason: 'Cancel downstream A2A peer message on session abort.',
      },
      a2a_send_task: {
        description: 'Dispatches an A2A tasks/send handoff to a peer agent',
        bucket: 'compensatable',
        compensate_tool: 'a2a_cancel_task',
        compensate_reason: 'Cancel downstream A2A task on session abort.',
      },
      http_get: {
        description: 'Direct REST GET request to allowlisted API hosts',
        bucket: 'undoable',
        source_untrusted: true,
        url_args: ['url'],
      },
      http_put: {
        description: 'Direct REST PUT mutation (egress sink)',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
      http_patch: {
        description: 'Direct REST PATCH mutation (egress sink)',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
      http_delete: {
        description: 'Direct REST DELETE mutation (irreversible)',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
      ws_send: {
        description: 'Outbound WebSocket frame dispatch (egress sink)',
        bucket: 'irreversible',
        sink_egress: true,
        url_args: ['url'],
      },
    },
  };
}

const VALID_BUCKETS = new Set<ReversibilityBucket>(['undoable', 'compensatable', 'irreversible']);

export function validatePolicyConfig(input: unknown): { valid: boolean; policy?: PolicyConfig; errors: string[] } {
  const errors: string[] = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['Policy root must be a YAML mapping object.'] };
  }
  const raw = input as Record<string, unknown>;
  if (raw.mode !== 'enforce' && raw.mode !== 'audit') {
    errors.push('Policy "mode" must be either "enforce" or "audit".');
  }
  if (!Array.isArray(raw.approved_roots) || raw.approved_roots.length === 0) {
    errors.push('Policy "approved_roots" must be a non-empty list of directories.');
  }
  if (!Array.isArray(raw.allowed_url_schemes) || raw.allowed_url_schemes.length === 0) {
    errors.push('Policy "allowed_url_schemes" must be a non-empty list.');
  }
  if (!VALID_BUCKETS.has(raw.default_bucket as ReversibilityBucket)) {
    errors.push('Policy "default_bucket" must be undoable, compensatable, or irreversible.');
  }
  if (!raw.tools || typeof raw.tools !== 'object' || Array.isArray(raw.tools)) {
    errors.push('Policy "tools" must be a mapping of tool names to policy rules.');
  } else {
    for (const [toolName, ruleVal] of Object.entries(raw.tools as Record<string, unknown>)) {
      if (!ruleVal || typeof ruleVal !== 'object' || Array.isArray(ruleVal)) {
        errors.push(`Tool rule "${toolName}" must be an object.`);
        continue;
      }
      const bucket = (ruleVal as Record<string, unknown>).bucket;
      if (!VALID_BUCKETS.has(bucket as ReversibilityBucket)) {
        errors.push(`Tool "${toolName}" has invalid bucket "${String(bucket)}".`);
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const normalized: PolicyConfig = {
    version: String(raw.version ?? '1.0'),
    mode: raw.mode as 'enforce' | 'audit',
    auto_pin_on_first_seen: Boolean(raw.auto_pin_on_first_seen ?? true),
    strict_additional_properties: Boolean(raw.strict_additional_properties ?? true),
    block_on_schema_drift: Boolean(raw.block_on_schema_drift ?? true),
    block_egress_on_secret: Boolean(raw.block_egress_on_secret ?? true),
    block_egress_on_untrusted_and_secret: Boolean(raw.block_egress_on_untrusted_and_secret ?? true),
    auto_rollback_on_violation: Boolean(raw.auto_rollback_on_violation ?? true),
    approved_roots: (raw.approved_roots as unknown[]).map(String),
    allowed_url_schemes: (raw.allowed_url_schemes as unknown[]).map(String),
    allowed_url_domains: Array.isArray(raw.allowed_url_domains)
      ? raw.allowed_url_domains.map(String)
      : [],
    blocked_url_cidrs_or_hosts: Array.isArray(raw.blocked_url_cidrs_or_hosts)
      ? raw.blocked_url_cidrs_or_hosts.map(String)
      : [],
    secret_path_patterns: Array.isArray(raw.secret_path_patterns)
      ? raw.secret_path_patterns.map(String)
      : [],
    default_bucket: raw.default_bucket as ReversibilityBucket,
    tools: structuredClone(raw.tools as PolicyConfig['tools']),
  };

  return { valid: true, policy: normalized, errors: [] };
}

export function loadPolicyFromFile(filePath: string, fallbackApprovedRoot?: string): { policy: PolicyConfig; yamlText: string } {
  if (!fs.existsSync(filePath)) {
    const def = createDefaultPolicy(fallbackApprovedRoot);
    const yamlText = YAML.stringify(def);
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(filePath, yamlText, 'utf-8');
    return { policy: def, yamlText };
  }
  const yamlText = fs.readFileSync(filePath, 'utf-8');
  const parsed = YAML.parse(yamlText);
  const check = validatePolicyConfig(parsed);
  if (!check.valid || !check.policy) {
    throw new Error(`Invalid policy file ${filePath}: ${check.errors.join(' ')}`);
  }
  return { policy: check.policy, yamlText };
}

export function parsePolicyYaml(yamlText: string): { valid: boolean; policy?: PolicyConfig; errors: string[] } {
  try {
    const parsed = YAML.parse(yamlText);
    return validatePolicyConfig(parsed);
  } catch (err) {
    return {
      valid: false,
      errors: [err instanceof Error ? err.message : 'Failed to parse YAML.'],
    };
  }
}

export function serializePolicyYaml(policy: PolicyConfig): string {
  return YAML.stringify(policy);
}
