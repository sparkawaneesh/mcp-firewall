import crypto from 'node:crypto';
import type { DiffLine } from './types';

/**
 * Deterministic canonical JSON serializer: sorts object keys recursively so
 * semantically identical schemas always yield identical SHA-256 digests.
 */
export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(sortValue(value), null, 2);
}

export function canonicalizeCompact(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    const sorted: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      sorted[k] = sortValue(v);
    }
    return sorted;
  }
  return value;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Computes a clean, deterministic line-by-line diff between two canonical JSON strings
 * using an LCS matrix so operators can inspect exact single-character schema mutations.
 */
export function computeLineDiff(oldText: string, newText: string): DiffLine[] {
  const oldLines = oldText.split('\n');
  const newLines = newText.split('\n');
  const m = oldLines.length;
  const n = newLines.length;

  // Guard against extreme pathological sizes while remaining exact for tool manifests
  if (m * n > 250_000) {
    const fallback: DiffLine[] = [];
    const maxLen = Math.max(m, n);
    for (let i = 0; i < maxLen; i++) {
      if (oldLines[i] === newLines[i]) {
        fallback.push({
          type: 'unchanged',
          lineNumberOld: i + 1,
          lineNumberNew: i + 1,
          content: oldLines[i] ?? '',
        });
      } else {
        if (i < m) {
          fallback.push({ type: 'removed', lineNumberOld: i + 1, content: oldLines[i] });
        }
        if (i < n) {
          fallback.push({ type: 'added', lineNumberNew: i + 1, content: newLines[i] });
        }
      }
    }
    return fallback;
  }

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const result: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      result.push({
        type: 'unchanged',
        lineNumberOld: i + 1,
        lineNumberNew: j + 1,
        content: oldLines[i],
      });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      result.push({
        type: 'removed',
        lineNumberOld: i + 1,
        content: oldLines[i],
      });
      i++;
    } else {
      result.push({
        type: 'added',
        lineNumberNew: j + 1,
        content: newLines[j],
      });
      j++;
    }
  }

  while (i < m) {
    result.push({ type: 'removed', lineNumberOld: i + 1, content: oldLines[i] });
    i++;
  }
  while (j < n) {
    result.push({ type: 'added', lineNumberNew: j + 1, content: newLines[j] });
    j++;
  }

  return result;
}
