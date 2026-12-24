import fs from 'node:fs';
import path from 'node:path';
import { canonicalizeJson, computeLineDiff, sha256Hex } from './canonical';
import type {
  PinLockfile,
  PinVerificationResult,
  SchemaPin,
  ToolManifest,
} from './types';

function makePinKey(serverId: string, toolName: string): string {
  return `${serverId}::${toolName}`;
}

export interface PinStoreOptions {
  lockfilePath?: string;
  autoPinOnFirstSeen?: boolean;
  persist?: boolean;
}

/**
 * Schema-Drift Pinning (§3.1):
 * Stores canonicalized SHA-256 fingerprints of approved tool manifests in
 * pins.lock.json. Even a single-character mutation in a description or input
 * schema triggers a drift block with a precise line-by-line diff.
 */
export class PinStore {
  private readonly lockfilePath?: string;
  private readonly persist: boolean;
  private autoPinOnFirstSeen: boolean;
  private lockfile: PinLockfile;

  constructor(options: PinStoreOptions = {}) {
    this.lockfilePath = options.lockfilePath;
    this.persist = options.persist ?? Boolean(options.lockfilePath);
    this.autoPinOnFirstSeen = options.autoPinOnFirstSeen ?? true;
    this.lockfile = this.loadLockfile();
  }

  private loadLockfile(): PinLockfile {
    if (this.lockfilePath && fs.existsSync(this.lockfilePath)) {
      const raw = fs.readFileSync(this.lockfilePath, 'utf-8');
      const parsed = JSON.parse(raw) as PinLockfile;
      if (parsed && typeof parsed.pins === 'object') {
        return parsed;
      }
    }
    return {
      version: '1.0',
      algorithm: 'SHA-256',
      updatedAt: new Date().toISOString(),
      pins: {},
    };
  }

  private saveLockfile(): void {
    this.lockfile.updatedAt = new Date().toISOString();
    if (!this.persist || !this.lockfilePath) return;
    const dir = path.dirname(this.lockfilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(this.lockfilePath, JSON.stringify(this.lockfile, null, 2) + '\n', 'utf-8');
  }

  public setAutoPin(enabled: boolean): void {
    this.autoPinOnFirstSeen = enabled;
  }

  public getLockfile(): PinLockfile {
    return structuredClone(this.lockfile);
  }

  public listPins(serverId?: string): SchemaPin[] {
    const all = Object.values(this.lockfile.pins);
    const filtered = serverId ? all.filter((p) => p.serverId === serverId) : all;
    return filtered
      .sort((a, b) => a.serverId.localeCompare(b.serverId) || a.toolName.localeCompare(b.toolName))
      .map((p) => structuredClone(p));
  }

  public getPin(serverId: string, toolName: string): SchemaPin | undefined {
    const found = this.lockfile.pins[makePinKey(serverId, toolName)];
    return found ? structuredClone(found) : undefined;
  }

  public fingerprintTool(manifest: ToolManifest): { canonical: string; sha256: string } {
    const normalized = {
      name: manifest.name,
      description: manifest.description,
      inputSchema: manifest.inputSchema,
    };
    const canonical = canonicalizeJson(normalized);
    return { canonical, sha256: sha256Hex(canonical) };
  }

  public pinTool(
    serverId: string,
    manifest: ToolManifest,
    approvedBy = 'operator'
  ): SchemaPin {
    const key = makePinKey(serverId, manifest.name);
    const existing = this.lockfile.pins[key];
    const { canonical, sha256 } = this.fingerprintTool(manifest);

    const pin: SchemaPin = {
      serverId,
      toolName: manifest.name,
      sha256,
      canonicalPayload: canonical,
      manifest: structuredClone(manifest),
      approvedAt: new Date().toISOString(),
      approvedBy,
      revision: existing ? existing.revision + 1 : 1,
    };

    this.lockfile.pins[key] = pin;
    this.saveLockfile();
    return structuredClone(pin);
  }

  public removePin(serverId: string, toolName: string): boolean {
    const key = makePinKey(serverId, toolName);
    if (!(key in this.lockfile.pins)) return false;
    delete this.lockfile.pins[key];
    this.saveLockfile();
    return true;
  }

  public removeServerPins(serverId: string): number {
    let removed = 0;
    for (const [key, pin] of Object.entries(this.lockfile.pins)) {
      if (pin.serverId === serverId) {
        delete this.lockfile.pins[key];
        removed++;
      }
    }
    if (removed > 0) this.saveLockfile();
    return removed;
  }

  public verifyTool(
    serverId: string,
    manifest: ToolManifest,
    options?: { allowInitialAutoPin?: boolean; approvedBy?: string }
  ): PinVerificationResult {
    const { canonical, sha256 } = this.fingerprintTool(manifest);
    const key = makePinKey(serverId, manifest.name);
    const existing = this.lockfile.pins[key];

    if (!existing) {
      const shouldAutoPin = options?.allowInitialAutoPin ?? this.autoPinOnFirstSeen;
      if (shouldAutoPin) {
        this.pinTool(serverId, manifest, options?.approvedBy ?? 'day1-auto-pin');
        return {
          status: 'pinned_initial',
          serverId,
          toolName: manifest.name,
          expectedHash: sha256,
          actualHash: sha256,
          actualCanonical: canonical,
        };
      }
      return {
        status: 'unpinned',
        serverId,
        toolName: manifest.name,
        actualHash: sha256,
        actualCanonical: canonical,
      };
    }

    if (existing.sha256 === sha256) {
      return {
        status: 'matched',
        serverId,
        toolName: manifest.name,
        expectedHash: existing.sha256,
        actualHash: sha256,
        expectedCanonical: existing.canonicalPayload,
        actualCanonical: canonical,
      };
    }

    return {
      status: 'drift',
      serverId,
      toolName: manifest.name,
      expectedHash: existing.sha256,
      actualHash: sha256,
      expectedCanonical: existing.canonicalPayload,
      actualCanonical: canonical,
      diff: computeLineDiff(existing.canonicalPayload, canonical),
    };
  }

  public verifyManifestList(
    serverId: string,
    manifests: ToolManifest[],
    options?: { allowInitialAutoPin?: boolean }
  ): PinVerificationResult[] {
    return manifests.map((tool) => this.verifyTool(serverId, tool, options));
  }
}
