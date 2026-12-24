#!/usr/bin/env node
import path from 'node:path';
import { GuardEngine } from '../core/guard-engine';
import { startStdioProxy } from '../proxy/stdio-proxy';

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function main(): void {
  const argv = process.argv.slice(2);
  const subcommand = argv[0] ?? 'help';
  const cwd = process.cwd();
  const policyPath = process.env.MCP_GUARD_POLICY ?? path.join(cwd, 'policy.yaml');
  const lockfilePath = process.env.MCP_GUARD_LOCKFILE ?? path.join(cwd, 'pins.lock.json');
  const journalPath = process.env.MCP_GUARD_JOURNAL ?? path.join(cwd, 'journal.jsonl');
  const sandboxRoot = path.join(cwd, '.mcp-guard-sandbox');
  const backupDir = path.join(sandboxRoot, '.backups');

  if (subcommand === 'init') {
    const engine = new GuardEngine({ policyPath, lockfilePath, journalPath, sandboxRoot, backupDir });
    console.log(`Initialized Pinlock MCP Guard:`);
    console.log(`  policy:   ${policyPath}`);
    console.log(`  lockfile: ${lockfilePath} (${engine.pinStore.listPins().length} pins)`);
    console.log(`  journal:  ${journalPath}`);
    return;
  }

  if (subcommand === 'verify') {
    const engine = new GuardEngine({ policyPath, lockfilePath, journalPath, sandboxRoot, backupDir });
    const pins = engine.pinStore.listPins();
    console.log(`Verified ${pins.length} cryptographic SHA-256 pins from ${lockfilePath}.`);
    for (const pin of pins) {
      console.log(`  - ${pin.serverId}::${pin.toolName} (rev ${pin.revision}) ${pin.sha256.slice(0, 16)}…`);
    }
    return;
  }

  if (subcommand === 'wrap') {
    const dashDash = argv.indexOf('--');
    if (dashDash === -1 || dashDash + 1 >= argv.length) {
      console.error('Usage: mcp-guard wrap --server-id <id> [--session-id <id>] -- <command> [args...]');
      process.exit(1);
    }
    const serverId = getFlag(argv.slice(0, dashDash), '--server-id') ?? 'wrapped-mcp';
    const sessionId =
      getFlag(argv.slice(0, dashDash), '--session-id') ?? `cli-${Date.now()}`;
    const cmd = argv[dashDash + 1];
    const cmdArgs = argv.slice(dashDash + 2);

    const engine = new GuardEngine({ policyPath, lockfilePath, journalPath, sandboxRoot, backupDir });
    startStdioProxy({
      engine,
      serverId,
      sessionId,
      command: cmd,
      args: cmdArgs,
    });
    return;
  }

  console.log(`Pinlock — MCP JSON-RPC Security Guard & Transactional Firewall

Commands:
  init                                      Create default policy.yaml & pins.lock.json
  verify                                    List and inspect SHA-256 tool pins
  wrap --server-id <id> -- <cmd> [args...]  Run transparent stdio JSON-RPC 2.0 proxy`);
}

main();
