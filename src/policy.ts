import { createHash } from 'node:crypto';

export type Decision = 'allow' | 'require_approval' | 'deny';

export type ArgType = 'string' | 'number' | 'boolean' | 'object' | 'array';

export interface ArgFieldRule {
  type: ArgType;
  required?: boolean;
  min?: number;
  max?: number;
  maxLength?: number;
}

export type ArgSchema = Record<string, ArgFieldRule>;

export interface ToolCallRequest {
  callerId: string;
  scopes: string[];
  tool: string;
  resource: string;
  args: Record<string, unknown>;
}

export interface PolicyRule {
  id: string;
  effect: Decision;
  tool: string;
  resource: string;
  requiredScopes?: string[];
  argsSchema?: ArgSchema;
  reason?: string;
}

export interface PolicyEvaluation {
  decision: Decision;
  ruleId: string | null;
  reason: string;
  fingerprint: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('non-finite number is not allowed in canonical JSON');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const entries = Object.keys(record)
      .sort()
      .filter((key) => record[key] !== undefined)
      .map((key) => JSON.stringify(key) + ':' + canonicalJson(record[key]));
    return '{' + entries.join(',') + '}';
  }
  throw new Error(`unsupported value type in canonical JSON: ${typeof value}`);
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function fingerprintRequest(request: ToolCallRequest): string {
  const scopes = [...new Set(request.scopes)].sort();
  return sha256Hex(
    canonicalJson({
      callerId: request.callerId,
      scopes,
      tool: request.tool,
      resource: request.resource,
      args: request.args,
    }),
  );
}

// Linear-time '*' wildcard matcher avoids regex backtracking on adversarial patterns.
export function matchWildcard(pattern: string, value: string): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let match = 0;

  while (v < value.length) {
    if (p < pattern.length && pattern[p] === value[v]) {
      p += 1;
      v += 1;
    } else if (p < pattern.length && pattern[p] === '*') {
      star = p;
      match = v;
      p += 1;
    } else if (star !== -1) {
      p = star + 1;
      match += 1;
      v = match;
    } else {
      return false;
    }
  }

  while (p < pattern.length && pattern[p] === '*') {
    p += 1;
  }
  return p === pattern.length;
}

function matchesType(value: unknown, expected: ArgType): boolean {
  if (expected === 'array') return Array.isArray(value);
  if (expected === 'object') return isPlainObject(value);
  if (expected === 'number') return typeof value === 'number' && Number.isFinite(value);
  return typeof value === expected;
}

export function validateArgs(args: unknown, schema: ArgSchema): string[] {
  if (!isPlainObject(args)) {
    return ['args must be a plain object'];
  }
  const errors: string[] = [];

  for (const [field, rule] of Object.entries(schema)) {
    const value = args[field];
    if (value === undefined) {
      if (rule.required) {
        errors.push(`missing required arg "${field}"`);
      }
      continue;
    }
    if (!matchesType(value, rule.type)) {
      errors.push(`arg "${field}" must be of type ${rule.type}`);
      continue;
    }
    if (rule.type === 'number' && rule.min !== undefined && (value as number) < rule.min) {
      errors.push(`arg "${field}" is below min ${rule.min}`);
    }
    if (rule.type === 'number' && rule.max !== undefined && (value as number) > rule.max) {
      errors.push(`arg "${field}" exceeds max ${rule.max}`);
    }
    if (
      (rule.type === 'string' || rule.type === 'array') &&
      rule.maxLength !== undefined &&
      (value as string | unknown[]).length > rule.maxLength
    ) {
      errors.push(`arg "${field}" exceeds maxLength ${rule.maxLength}`);
    }
  }

  return errors;
}

function hasRequiredScopes(granted: readonly string[], required?: readonly string[]): boolean {
  if (!required || required.length === 0) return true;
  const scopeSet = new Set(granted);
  return required.every((scope) => scopeSet.has(scope));
}

function validateRequestShape(request: ToolCallRequest): string | null {
  if (!request || typeof request !== 'object') return 'request must be an object';
  if (typeof request.callerId !== 'string' || request.callerId.length === 0) {
    return 'callerId must be a non-empty string';
  }
  if (!Array.isArray(request.scopes) || request.scopes.some((s) => typeof s !== 'string')) {
    return 'scopes must be a string array';
  }
  if (typeof request.tool !== 'string' || request.tool.length === 0) {
    return 'tool must be a non-empty string';
  }
  if (typeof request.resource !== 'string' || request.resource.length === 0) {
    return 'resource must be a non-empty string';
  }
  if (!isPlainObject(request.args)) {
    return 'args must be a plain object';
  }
  return null;
}

export function evaluatePolicy(request: ToolCallRequest, rules: readonly PolicyRule[]): PolicyEvaluation {
  const shapeError = validateRequestShape(request);
  if (shapeError !== null) {
    return {
      decision: 'deny',
      ruleId: null,
      reason: shapeError,
      fingerprint: sha256Hex(`invalid:${shapeError}`),
    };
  }

  let fingerprint: string;
  try {
    fingerprint = fingerprintRequest(request);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'invalid payload';
    return {
      decision: 'deny',
      ruleId: null,
      reason: `invalid request payload: ${message}`,
      fingerprint: sha256Hex(`invalid:${request.callerId}:${request.tool}:${request.resource}`),
    };
  }

  const matching = rules.filter(
    (rule) =>
      matchWildcard(rule.tool, request.tool) &&
      matchWildcard(rule.resource, request.resource) &&
      hasRequiredScopes(request.scopes, rule.requiredScopes),
  );

  // Explicit deny always wins regardless of rule ordering.
  const denyRule = matching.find((rule) => rule.effect === 'deny');
  if (denyRule) {
    return {
      decision: 'deny',
      ruleId: denyRule.id,
      reason: denyRule.reason ?? `explicitly denied by rule "${denyRule.id}"`,
      fingerprint,
    };
  }

  let firstSchemaFailure: { ruleId: string; errors: string[] } | null = null;
  for (const rule of matching) {
    if (rule.argsSchema) {
      const errors = validateArgs(request.args, rule.argsSchema);
      if (errors.length > 0) {
        if (!firstSchemaFailure) {
          firstSchemaFailure = { ruleId: rule.id, errors };
        }
        continue;
      }
    }
    return {
      decision: rule.effect,
      ruleId: rule.id,
      reason: rule.reason ?? `matched rule "${rule.id}" (${rule.effect})`,
      fingerprint,
    };
  }

  if (firstSchemaFailure) {
    return {
      decision: 'deny',
      ruleId: firstSchemaFailure.ruleId,
      reason: `schema validation failed for rule "${firstSchemaFailure.ruleId}": ${firstSchemaFailure.errors.join('; ')}`,
      fingerprint,
    };
  }

  return {
    decision: 'deny',
    ruleId: null,
    reason: 'denied by default (no matching policy rule)',
    fingerprint,
  };
}
