import fs from 'node:fs';
import path from 'node:path';
import type { JournalEntry } from '../core/types';

/**
 * Append-only structured JSONL audit journal writer for CLI and proxy modes.
 */
export class AuditJournal {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  public write(entry: JournalEntry): void {
    fs.appendFileSync(this.filePath, JSON.stringify(entry) + '\n', 'utf-8');
  }

  public readTail(limit = 100): JournalEntry[] {
    if (!fs.existsSync(this.filePath)) return [];
    const lines = fs
      .readFileSync(this.filePath, 'utf-8')
      .split('\n')
      .filter(Boolean)
      .slice(-limit);
    const entries: JournalEntry[] = [];
    for (const line of lines) {
      try {
        entries.push(JSON.parse(line) as JournalEntry);
      } catch {
        // Ignore malformed entry
      }
    }
    return entries;
  }

  public getPath(): string {
    return this.filePath;
  }
}
