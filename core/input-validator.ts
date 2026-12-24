import fs from 'node:fs';
import path from 'node:path';
import type {
  GuardViolation,
  JsonSchemaObject,
  JsonSchemaProperty,
  PolicyConfig,
  ToolPolicyRule,
  ValidationResult,
} from './types';

const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^\[?::1\]?$/,
  /^\[?fe80:/i,
  /^\[?fc00:/i,
  /^\[?fd/i,
];

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost')) return true;
  if (lower === 'metadata.google.internal') return true;
  return PRIVATE_IP_PATTERNS.some((re) => re.test(lower));
}

function domainMatchesAllowlist(hostname: string, allowlist: string[]): boolean {
  const lower = hostname.toLowerCase();
  return allowlist.some((pattern) => {
    const clean = pattern.trim().toLowerCase();
    if (!clean) return false;
    if (clean === lower) return true;
    if (clean.startsWith('*.')) {
      const suffix = clean.slice(2);
      return lower === suffix || lower.endsWith('.' + suffix);
    }
    return false;
  });
}

/**
 * Resolves a filesystem path strictly inside approved roots using realpath()
 * and trailing path.sep containment to block:
 * - sibling prefix tricks (/work_passwords/keys.txt vs /work)
 * - relative traversals (/work/../.env)
 * - symlink escapes pointing outside approved roots
 */
export function resolveCanonicalContainedPath(
  rawPath: string,
  approvedRoots: string[],
  baseDir?: string,
  policyBaseDir?: string
): { allowed: boolean; resolvedPath: string; matchedRoot?: string; reason?: string } {
  if (!rawPath || typeof rawPath !== 'string') {
    return { allowed: false, resolvedPath: '', reason: 'Empty or non-string filesystem path.' };
  }
  if (rawPath.includes('\0')) {
    return { allowed: false, resolvedPath: '', reason: 'Null byte detected in filesystem path.' };
  }

  const rootAnchor = policyBaseDir ?? process.cwd();
  const normalizedRoots = approvedRoots.map((root) => {
    const abs = path.isAbsolute(root) ? path.resolve(root) : path.resolve(rootAnchor, root);
    if (fs.existsSync(abs)) {
      return fs.realpathSync(abs);
    }
    return abs;
  });

  // Determine candidate absolute path
  let candidate: string;
  if (path.isAbsolute(rawPath)) {
    candidate = path.resolve(rawPath);
  } else {
    const primaryBase = baseDir ? path.resolve(baseDir) : normalizedRoots[0] ?? rootAnchor;
    candidate = path.resolve(primaryBase, rawPath);
  }

  // Follow symlinks along the deepest existing ancestor for new files too
  let realCandidate = candidate;
  try {
    if (fs.existsSync(candidate)) {
      realCandidate = fs.realpathSync(candidate);
    } else {
      let ancestor = path.dirname(candidate);
      const tail: string[] = [path.basename(candidate)];
      while (!fs.existsSync(ancestor) && ancestor !== path.dirname(ancestor)) {
        tail.unshift(path.basename(ancestor));
        ancestor = path.dirname(ancestor);
      }
      if (fs.existsSync(ancestor)) {
        realCandidate = path.join(fs.realpathSync(ancestor), ...tail);
      }
    }
  } catch (err) {
    return {
      allowed: false,
      resolvedPath: candidate,
      reason: `Failed to canonicalize path: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  // Strict trailing path.sep boundary check prevents sibling prefix bypass
  for (const root of normalizedRoots) {
    const rootWithSep = root.endsWith(path.sep) ? root : root + path.sep;
    if (realCandidate === root || realCandidate.startsWith(rootWithSep)) {
      return { allowed: true, resolvedPath: realCandidate, matchedRoot: root };
    }
  }

  return {
    allowed: false,
    resolvedPath: realCandidate,
    reason: `Canonical path "${realCandidate}" escapes approved roots [${normalizedRoots.join(', ')}].`,
  };
}

/**
 * Validates outbound URLs against allowed schemes, blocks loopback/private/metadata
 * addresses (SSRF guard), and checks explicit domain allowlists.
 */
export function validateOutboundUrl(
  rawUrl: string,
  policy: PolicyConfig,
  ruleAllowedHosts?: string[]
): { allowed: boolean; normalizedUrl?: string; hostname?: string; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: `Invalid URL syntax: "${rawUrl}".` };
  }

  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  const allowedSchemes = policy.allowed_url_schemes.map((s) => s.toLowerCase());
  if (!allowedSchemes.includes(scheme)) {
    return {
      allowed: false,
      hostname: parsed.hostname,
      reason: `URL scheme "${scheme}:" is forbidden. Allowed schemes: ${allowedSchemes.join(', ')}.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      hostname: parsed.hostname,
      reason: 'Embedded credentials in outbound URLs are rejected.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (isPrivateOrLoopbackHost(host)) {
    return {
      allowed: false,
      hostname: host,
      reason: `Outbound URL targets restricted private/loopback/metadata host "${host}".`,
    };
  }

  if (
    policy.blocked_url_cidrs_or_hosts.some((b) => host === b.toLowerCase() || host.endsWith('.' + b.toLowerCase()))
  ) {
    return {
      allowed: false,
      hostname: host,
      reason: `Host "${host}" is explicitly denied by policy.`,
    };
  }

  const effectiveAllowlist =
    ruleAllowedHosts && ruleAllowedHosts.length > 0
      ? ruleAllowedHosts
      : policy.allowed_url_domains;

  if (effectiveAllowlist.length > 0 && !domainMatchesAllowlist(host, effectiveAllowlist)) {
    return {
      allowed: false,
      hostname: host,
      reason: `Host "${host}" is not on the approved domain allowlist [${effectiveAllowlist.join(', ')}].`,
    };
  }

  return { allowed: true, normalizedUrl: parsed.toString(), hostname: host };
}

function validateValueAgainstSchema(
  keyPath: string,
  value: unknown,
  schema: JsonSchemaProperty,
  strictAdditional: boolean,
  violations: GuardViolation[]
): void {
  if (schema.type) {
    let typeOk = false;
    switch (schema.type) {
      case 'string':
        typeOk = typeof value === 'string';
        break;
      case 'number':
        typeOk = typeof value === 'number' && Number.isFinite(value);
        break;
      case 'integer':
        typeOk = typeof value === 'number' && Number.isInteger(value);
        break;
      case 'boolean':
        typeOk = typeof value === 'boolean';
        break;
      case 'array':
        typeOk = Array.isArray(value);
        break;
      case 'object':
        typeOk = value !== null && typeof value === 'object' && !Array.isArray(value);
        break;
    }
    if (!typeOk) {
      violations.push({
        stage: 'input_validation',
        code: 'SCHEMA_TYPE_MISMATCH',
        message: `Argument "${keyPath}" must be of type "${schema.type}".`,
        details: { keyPath, expectedType: schema.type, receivedType: Array.isArray(value) ? 'array' : typeof value },
      });
      return;
    }
  }

  if (schema.enum && !schema.enum.includes(value as string | number | boolean)) {
    violations.push({
      stage: 'input_validation',
      code: 'SCHEMA_ENUM_MISMATCH',
      message: `Argument "${keyPath}" must be one of [${schema.enum.join(', ')}].`,
      details: { keyPath, enum: schema.enum },
    });
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      violations.push({
        stage: 'input_validation',
        code: 'SCHEMA_MIN_LENGTH',
        message: `Argument "${keyPath}" is shorter than minLength ${schema.minLength}.`,
      });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      violations.push({
        stage: 'input_validation',
        code: 'SCHEMA_MAX_LENGTH',
        message: `Argument "${keyPath}" exceeds maxLength ${schema.maxLength}.`,
      });
    }
    if (schema.pattern) {
      try {
        const re = new RegExp(schema.pattern);
        if (!re.test(value)) {
          violations.push({
            stage: 'input_validation',
            code: 'SCHEMA_PATTERN_MISMATCH',
            message: `Argument "${keyPath}" does not match required pattern ${schema.pattern}.`,
          });
        }
      } catch {
        // Ignore invalid regex in untrusted schema
      }
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      violations.push({
        stage: 'input_validation',
        code: 'SCHEMA_MINIMUM',
        message: `Argument "${keyPath}" must be >= ${schema.minimum}.`,
      });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      violations.push({
        stage: 'input_validation',
        code: 'SCHEMA_MAXIMUM',
        message: `Argument "${keyPath}" must be <= ${schema.maximum}.`,
      });
    }
  }

  if (Array.isArray(value) && schema.items) {
    value.forEach((item, idx) =>
      validateValueAgainstSchema(`${keyPath}[${idx}]`, item, schema.items!, strictAdditional, violations)
    );
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value) && schema.properties) {
    const obj = value as Record<string, unknown>;
    const forbidExtra = strictAdditional || schema.additionalProperties === false;
    if (forbidExtra) {
      for (const k of Object.keys(obj)) {
        if (!(k in schema.properties)) {
          violations.push({
            stage: 'input_validation',
            code: 'UNDECLARED_ARGUMENT',
            message: `Unexpected extra argument "${keyPath}.${k}" rejected (additionalProperties: false).`,
            details: { keyPath: `${keyPath}.${k}` },
          });
        }
      }
    }
    for (const req of schema.required ?? []) {
      if (!(req in obj) || obj[req] === undefined) {
        violations.push({
          stage: 'input_validation',
          code: 'MISSING_REQUIRED_ARGUMENT',
          message: `Required argument "${keyPath}.${req}" is missing.`,
        });
      }
    }
    for (const [k, propSchema] of Object.entries(schema.properties)) {
      if (k in obj && obj[k] !== undefined) {
        validateValueAgainstSchema(`${keyPath}.${k}`, obj[k], propSchema, strictAdditional, violations);
      }
    }
  }
}

/**
 * Strict Input Validation & Path Canonicalization (§3.2):
 * Rejects undeclared extra JSON arguments, enforces schema constraints,
 * resolves real filesystem paths inside approved roots, and validates outbound URLs.
 */
export function validateActionInputs(
  args: Record<string, unknown>,
  schema: JsonSchemaObject | undefined,
  policy: PolicyConfig,
  rule: ToolPolicyRule | undefined,
  sandboxBaseDir?: string
): ValidationResult {
  const violations: GuardViolation[] = [];
  const sanitizedArgs: Record<string, unknown> = structuredClone(args ?? {});
  const canonicalPaths: Record<string, string> = {};

  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return {
      valid: false,
      sanitizedArgs: {},
      canonicalPaths,
      violations: [
        {
          stage: 'input_validation',
          code: 'INVALID_ARGS_OBJECT',
          message: 'Tool call arguments must be a JSON object.',
        },
      ],
    };
  }

  // 1. Strict JSON Schema validation (additionalProperties: false)
  if (schema) {
    const strictExtra =
      policy.strict_additional_properties || schema.additionalProperties === false;
    const declaredKeys = new Set(Object.keys(schema.properties ?? {}));

    if (strictExtra) {
      for (const key of Object.keys(sanitizedArgs)) {
        if (!declaredKeys.has(key)) {
          violations.push({
            stage: 'input_validation',
            code: 'ARG_SMUGGLING_DETECTED',
            message: `Undeclared argument "${key}" rejected by pinned schema (additionalProperties: false).`,
            details: { key, allowedKeys: Array.from(declaredKeys) },
          });
        }
      }
    }

    for (const requiredKey of schema.required ?? []) {
      if (!(requiredKey in sanitizedArgs) || sanitizedArgs[requiredKey] === undefined) {
        violations.push({
          stage: 'input_validation',
          code: 'MISSING_REQUIRED_ARGUMENT',
          message: `Missing required argument "${requiredKey}".`,
          details: { requiredKey },
        });
      }
    }

    for (const [key, propSchema] of Object.entries(schema.properties ?? {})) {
      if (key in sanitizedArgs && sanitizedArgs[key] !== undefined) {
        validateValueAgainstSchema(key, sanitizedArgs[key], propSchema, strictExtra, violations);
      }
    }
  }

  // 2. Filesystem path canonicalization (explicit rule.path_args + heuristic path fields)
  const pathKeys = new Set<string>(rule?.path_args ?? []);
  if (rule?.snapshot_path_arg) pathKeys.add(rule.snapshot_path_arg);
  if (pathKeys.size === 0) {
    for (const k of Object.keys(sanitizedArgs)) {
      if (/^(path|file|file_path|filepath|target_path|dest|source_path|dir|directory)$/i.test(k)) {
        pathKeys.add(k);
      }
    }
  }

  for (const key of pathKeys) {
    const raw = sanitizedArgs[key];
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const check = resolveCanonicalContainedPath(raw, policy.approved_roots, sandboxBaseDir);
    if (!check.allowed) {
      violations.push({
        stage: 'input_validation',
        code: 'PATH_TRAVERSAL_BLOCKED',
        message: check.reason ?? `Path "${raw}" failed containment check.`,
        details: { arg: key, rawPath: raw, resolvedPath: check.resolvedPath, approvedRoots: policy.approved_roots },
      });
    } else {
      canonicalPaths[key] = check.resolvedPath;
    }
  }

  // 3. Outbound URL validation (explicit rule.url_args + heuristic url fields)
  const urlKeys = new Set<string>(rule?.url_args ?? []);
  if (urlKeys.size === 0) {
    for (const k of Object.keys(sanitizedArgs)) {
      if (/^(url|endpoint|webhook|webhook_url|target_url|href|uri)$/i.test(k)) {
        urlKeys.add(k);
      }
    }
  }

  for (const key of urlKeys) {
    const raw = sanitizedArgs[key];
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const check = validateOutboundUrl(raw, policy, rule?.allowed_hosts);
    if (!check.allowed) {
      violations.push({
        stage: 'input_validation',
        code: 'URL_ALLOWLIST_BLOCKED',
        message: check.reason ?? `URL "${raw}" rejected by allowlist.`,
        details: { arg: key, url: raw, hostname: check.hostname },
      });
    }
  }

  return {
    valid: violations.length === 0,
    sanitizedArgs,
    violations,
    canonicalPaths,
  };
}
