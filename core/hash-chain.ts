import { canonicalizeCompact, sha256Hex } from './canonical';
import type { JournalEntry } from './types';

export const GENESIS_PREV_HASH = '0'.repeat(64);

/**
 * Computes the chained SHA-256 commitment over a journal entry:
 *   H_n = SHA-256(H_{n-1} || "\n" || canonical(entry_without_hash))
 * Any modification, deletion, or reordering of historical entries invalidates
 * all subsequent hashes deterministically.
 */
export function computeJournalEntryHash(
  prevHash: string,
  entryWithoutHash: Omit<JournalEntry, 'prevHash' | 'entryHash'>
): string {
  return sha256Hex(`${prevHash}\n${canonicalizeCompact(entryWithoutHash)}`);
}

export function verifyJournalHashChain(chronologicalEntries: readonly JournalEntry[]): {
  valid: boolean;
  checkedCount: number;
  headHash: string;
  brokenAtIndex?: number;
  reason?: string;
} {
  let prevHash = GENESIS_PREV_HASH;
  for (let i = 0; i < chronologicalEntries.length; i++) {
    const entry = chronologicalEntries[i];
    if (!entry.prevHash || !entry.entryHash) {
      return {
        valid: false,
        checkedCount: i,
        headHash: prevHash,
        brokenAtIndex: i,
        reason: `Entry at index ${i} (${entry.id}) is missing hash-chain fields.`,
      };
    }
    if (entry.prevHash !== prevHash) {
      return {
        valid: false,
        checkedCount: i,
        headHash: prevHash,
        brokenAtIndex: i,
        reason: `Broken prevHash link at index ${i} (${entry.id}): expected ${prevHash.slice(0, 12)}…, found ${entry.prevHash.slice(0, 12)}….`,
      };
    }
    const { prevHash: _p, entryHash: _h, ...payload } = entry;
    const expected = computeJournalEntryHash(prevHash, payload);
    if (expected !== entry.entryHash) {
      return {
        valid: false,
        checkedCount: i,
        headHash: prevHash,
        brokenAtIndex: i,
        reason: `Tampered payload detected at index ${i} (${entry.id}): SHA-256 mismatch.`,
      };
    }
    prevHash = entry.entryHash;
  }

  return {
    valid: true,
    checkedCount: chronologicalEntries.length,
    headHash: prevHash,
  };
}
