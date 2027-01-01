import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { ApprovalStore, type ApprovalRecord } from './approvals.ts';
import { AuditLog, type AuditEntry, type ChainVerificationResult } from './audit.ts';
import {
  canonicalJson,
  evaluatePolicy,
  fingerprintRequest,
  type Decision,
  type PolicyRule,
  type ToolCallRequest,
} from './policy.ts';

export * from './policy.ts';
export * from './approvals.ts';
export * from './audit.ts';

export interface GrantClaims {
  grantId: string;
  callerId: string;
  tool: string;
  resource: string;
  requestFingerprint: string;
  ruleId: string | null;
  approvalId?: string;
  issuedAt: number;
  expiresAt: number;
}

export interface SignedGrant {
  payload: string;
  signature: string;
}

export type GrantVerifyResult =
  | { ok: true; claims: GrantClaims }
  | { ok: false; reason: string };

export interface GatewayResult {
  decision: Decision;
  ruleId: string | null;
  reason: string;
  fingerprint: string;
  grant?: SignedGrant;
  approval?: ApprovalRecord;
  auditEntry: AuditEntry;
}

export interface PolicyGatewayOptions {
  rules: PolicyRule[];
  signingSecret: string | Buffer;
  grantTtlMs?: number;
  approvalTtlMs?: number;
  now?: () => number;
}

function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export class PolicyGateway {
  readonly approvals: ApprovalStore;
  readonly audit: AuditLog;
  readonly #rules: readonly PolicyRule[];
  readonly #signingSecret: Buffer;
  readonly #grantTtlMs: number;
  readonly #now: () => number;

  constructor(options: PolicyGatewayOptions) {
    const secret =
      typeof options.signingSecret === 'string'
        ? Buffer.from(options.signingSecret, 'utf8')
        : options.signingSecret;
    if (secret.length === 0) {
      throw new Error('signingSecret must be non-empty');
    }
    const grantTtlMs = options.grantTtlMs ?? 60_000;
    if (!Number.isFinite(grantTtlMs) || grantTtlMs <= 0) {
      throw new Error('grantTtlMs must be a positive finite number');
    }
    this.#rules = [...options.rules];
    this.#signingSecret = Buffer.from(secret);
    this.#grantTtlMs = grantTtlMs;
    this.#now = options.now ?? (() => Date.now());
    this.approvals = new ApprovalStore({
      defaultTtlMs: options.approvalTtlMs,
      now: this.#now,
    });
    this.audit = new AuditLog(this.#now);
  }

  #sign(payload: string): string {
    return createHmac('sha256', this.#signingSecret).update(payload, 'utf8').digest('base64url');
  }

  #issueGrant(request: ToolCallRequest, fingerprint: string, ruleId: string | null, approvalId?: string): SignedGrant {
    const issuedAt = this.#now();
    const claims: GrantClaims = {
      grantId: randomUUID(),
      callerId: request.callerId,
      tool: request.tool,
      resource: request.resource,
      requestFingerprint: fingerprint,
      ruleId,
      expiresAt: issuedAt + this.#grantTtlMs,
      issuedAt,
      ...(approvalId !== undefined ? { approvalId } : {}),
    };
    const payload = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
    const grant: SignedGrant = { payload, signature: this.#sign(payload) };

    this.audit.append({
      event: 'grant_issued',
      callerId: request.callerId,
      tool: request.tool,
      resource: request.resource,
      requestFingerprint: fingerprint,
      decision: 'allow',
      ruleId,
      reason: `issued grant "${claims.grantId}"${approvalId ? ` under approval "${approvalId}"` : ''}`,
    });

    return grant;
  }

  evaluate(request: ToolCallRequest, options: { approvalId?: string } = {}): GatewayResult {
    const evaluation = evaluatePolicy(request, this.#rules);

    // Explicit deny always overrides any previously granted approval.
    if (evaluation.decision === 'deny') {
      const auditEntry = this.audit.append({
        event: 'decision',
        callerId: request.callerId ?? 'unknown',
        tool: request.tool ?? 'unknown',
        resource: request.resource ?? 'unknown',
        requestFingerprint: evaluation.fingerprint,
        decision: 'deny',
        ruleId: evaluation.ruleId,
        reason: evaluation.reason,
      });
      return {
        decision: 'deny',
        ruleId: evaluation.ruleId,
        reason: evaluation.reason,
        fingerprint: evaluation.fingerprint,
        auditEntry,
      };
    }

    if (options.approvalId !== undefined) {
      const check = this.approvals.verifyForRequest(options.approvalId, evaluation.fingerprint);
      if (!check.ok) {
        const auditEntry = this.audit.append({
          event: 'decision',
          callerId: request.callerId,
          tool: request.tool,
          resource: request.resource,
          requestFingerprint: evaluation.fingerprint,
          decision: 'deny',
          ruleId: evaluation.ruleId,
          reason: check.reason,
        });
        return {
          decision: 'deny',
          ruleId: evaluation.ruleId,
          reason: check.reason,
          fingerprint: evaluation.fingerprint,
          auditEntry,
        };
      }
      const auditEntry = this.audit.append({
        event: 'decision',
        callerId: request.callerId,
        tool: request.tool,
        resource: request.resource,
        requestFingerprint: evaluation.fingerprint,
        decision: 'allow',
        ruleId: evaluation.ruleId,
        reason: `allowed via approval "${check.record.id}"`,
      });
      const grant = this.#issueGrant(request, evaluation.fingerprint, evaluation.ruleId, check.record.id);
      return {
        decision: 'allow',
        ruleId: evaluation.ruleId,
        reason: `allowed via approval "${check.record.id}"`,
        fingerprint: evaluation.fingerprint,
        grant,
        approval: check.record,
        auditEntry,
      };
    }

    if (evaluation.decision === 'allow') {
      const auditEntry = this.audit.append({
        event: 'decision',
        callerId: request.callerId,
        tool: request.tool,
        resource: request.resource,
        requestFingerprint: evaluation.fingerprint,
        decision: 'allow',
        ruleId: evaluation.ruleId,
        reason: evaluation.reason,
      });
      const grant = this.#issueGrant(request, evaluation.fingerprint, evaluation.ruleId);
      return {
        decision: 'allow',
        ruleId: evaluation.ruleId,
        reason: evaluation.reason,
        fingerprint: evaluation.fingerprint,
        grant,
        auditEntry,
      };
    }

    const approval = this.approvals.create({
      requestFingerprint: evaluation.fingerprint,
      callerId: request.callerId,
      tool: request.tool,
      resource: request.resource,
      ruleId: evaluation.ruleId ?? 'unknown',
      reason: evaluation.reason,
    });
    const auditEntry = this.audit.append({
      event: 'decision',
      callerId: request.callerId,
      tool: request.tool,
      resource: request.resource,
      requestFingerprint: evaluation.fingerprint,
      decision: 'require_approval',
      ruleId: evaluation.ruleId,
      reason: evaluation.reason,
    });
    this.audit.append({
      event: 'approval_created',
      callerId: request.callerId,
      tool: request.tool,
      resource: request.resource,
      requestFingerprint: evaluation.fingerprint,
      decision: 'require_approval',
      ruleId: evaluation.ruleId,
      reason: `created approval "${approval.id}"`,
    });
    return {
      decision: 'require_approval',
      ruleId: evaluation.ruleId,
      reason: evaluation.reason,
      fingerprint: evaluation.fingerprint,
      approval,
      auditEntry,
    };
  }

  approve(approvalId: string, actorId: string, note?: string): ApprovalRecord {
    const record = this.approvals.approve(approvalId, actorId, note);
    this.audit.append({
      event: 'approval_approved',
      callerId: actorId,
      tool: record.tool,
      resource: record.resource,
      requestFingerprint: record.requestFingerprint,
      decision: 'approved',
      ruleId: record.ruleId,
      reason: note ?? `approval "${record.id}" approved by "${actorId}"`,
    });
    return record;
  }

  reject(approvalId: string, actorId: string, note?: string): ApprovalRecord {
    const record = this.approvals.reject(approvalId, actorId, note);
    this.audit.append({
      event: 'approval_rejected',
      callerId: actorId,
      tool: record.tool,
      resource: record.resource,
      requestFingerprint: record.requestFingerprint,
      decision: 'rejected',
      ruleId: record.ruleId,
      reason: note ?? `approval "${record.id}" rejected by "${actorId}"`,
    });
    return record;
  }

  verifyGrant(grant: SignedGrant, request?: ToolCallRequest): GrantVerifyResult {
    const logReject = (reason: string, claims?: Partial<GrantClaims>): GrantVerifyResult => {
      this.audit.append({
        event: 'grant_rejected',
        callerId: claims?.callerId ?? 'unknown',
        tool: claims?.tool ?? 'unknown',
        resource: claims?.resource ?? 'unknown',
        requestFingerprint: claims?.requestFingerprint ?? 'unknown',
        decision: 'deny',
        ruleId: claims?.ruleId ?? null,
        reason,
      });
      return { ok: false, reason };
    };

    if (
      !grant ||
      typeof grant.payload !== 'string' ||
      grant.payload.length === 0 ||
      typeof grant.signature !== 'string' ||
      grant.signature.length === 0
    ) {
      return logReject('malformed grant');
    }

    const expectedSig = this.#sign(grant.payload);
    if (!safeStringEqual(expectedSig, grant.signature)) {
      return logReject('invalid grant signature');
    }

    let claims: GrantClaims;
    try {
      claims = JSON.parse(Buffer.from(grant.payload, 'base64url').toString('utf8')) as GrantClaims;
    } catch {
      return logReject('malformed grant payload JSON');
    }

    if (typeof claims.expiresAt !== 'number' || !Number.isFinite(claims.expiresAt)) {
      return logReject('grant missing valid expiresAt', claims);
    }
    if (this.#now() >= claims.expiresAt) {
      return logReject(`grant "${claims.grantId}" has expired`, claims);
    }

    if (request !== undefined) {
      let reqFp: string;
      try {
        reqFp = fingerprintRequest(request);
      } catch {
        return logReject('invalid request payload for grant check', claims);
      }
      if (!safeStringEqual(claims.requestFingerprint, reqFp)) {
        return logReject('grant payload fingerprint mismatch', claims);
      }
    }

    this.audit.append({
      event: 'grant_verified',
      callerId: claims.callerId,
      tool: claims.tool,
      resource: claims.resource,
      requestFingerprint: claims.requestFingerprint,
      decision: 'allow',
      ruleId: claims.ruleId,
      reason: `verified grant "${claims.grantId}"`,
    });

    return { ok: true, claims };
  }

  verifyAuditChain(): ChainVerificationResult {
    return this.audit.verifyChain();
  }
}
