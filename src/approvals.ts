import { randomUUID, timingSafeEqual } from 'node:crypto';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired';

export interface ApprovalRecord {
  id: string;
  requestFingerprint: string;
  callerId: string;
  tool: string;
  resource: string;
  ruleId: string;
  reason: string;
  status: ApprovalStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number;
  decidedBy?: string;
  decisionNote?: string;
}

export interface CreateApprovalInput {
  requestFingerprint: string;
  callerId: string;
  tool: string;
  resource: string;
  ruleId: string;
  reason: string;
  ttlMs?: number;
}

export type ApprovalVerificationResult =
  | { ok: true; record: ApprovalRecord }
  | { ok: false; reason: string; record?: ApprovalRecord };

export interface ApprovalStoreOptions {
  defaultTtlMs?: number;
  now?: () => number;
}

function digestsEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export class ApprovalStore {
  readonly #records = new Map<string, ApprovalRecord>();
  readonly #defaultTtlMs: number;
  readonly #now: () => number;

  constructor(options: ApprovalStoreOptions = {}) {
    const ttl = options.defaultTtlMs ?? 5 * 60_000;
    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new Error('defaultTtlMs must be a positive finite number');
    }
    this.#defaultTtlMs = ttl;
    this.#now = options.now ?? (() => Date.now());
  }

  #syncExpiry(record: ApprovalRecord): void {
    if (record.status === 'pending' && this.#now() >= record.expiresAt) {
      record.status = 'expired';
      record.decidedAt = this.#now();
    }
  }

  create(input: CreateApprovalInput): ApprovalRecord {
    const ttlMs = input.ttlMs ?? this.#defaultTtlMs;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error('ttlMs must be a positive finite number');
    }
    const createdAt = this.#now();
    const record: ApprovalRecord = {
      id: randomUUID(),
      requestFingerprint: input.requestFingerprint,
      callerId: input.callerId,
      tool: input.tool,
      resource: input.resource,
      ruleId: input.ruleId,
      reason: input.reason,
      status: 'pending',
      createdAt,
      expiresAt: createdAt + ttlMs,
    };
    this.#records.set(record.id, record);
    return { ...record };
  }

  get(id: string): ApprovalRecord | undefined {
    const record = this.#records.get(id);
    if (!record) return undefined;
    this.#syncExpiry(record);
    return { ...record };
  }

  #transition(id: string, target: 'approved' | 'rejected', actorId: string, note?: string): ApprovalRecord {
    if (typeof actorId !== 'string' || actorId.length === 0) {
      throw new Error('actorId must be a non-empty string');
    }
    const record = this.#records.get(id);
    if (!record) {
      throw new Error(`approval "${id}" not found`);
    }
    this.#syncExpiry(record);
    if (record.status !== 'pending') {
      throw new Error(`cannot transition approval "${id}" from "${record.status}" to "${target}"`);
    }
    record.status = target;
    record.decidedAt = this.#now();
    record.decidedBy = actorId;
    if (note !== undefined) {
      record.decisionNote = note;
    }
    return { ...record };
  }

  approve(id: string, actorId: string, note?: string): ApprovalRecord {
    return this.#transition(id, 'approved', actorId, note);
  }

  reject(id: string, actorId: string, note?: string): ApprovalRecord {
    return this.#transition(id, 'rejected', actorId, note);
  }

  expireDue(): ApprovalRecord[] {
    const expired: ApprovalRecord[] = [];
    for (const record of this.#records.values()) {
      if (record.status === 'pending' && this.#now() >= record.expiresAt) {
        this.#syncExpiry(record);
        expired.push({ ...record });
      }
    }
    return expired;
  }

  verifyForRequest(id: string, requestFingerprint: string): ApprovalVerificationResult {
    const record = this.#records.get(id);
    if (!record) {
      return { ok: false, reason: `approval "${id}" not found` };
    }
    this.#syncExpiry(record);
    // Reject payload mismatch before exposing record metadata to prevent TOCTOU tampering.
    if (!digestsEqual(record.requestFingerprint, requestFingerprint)) {
      return { ok: false, reason: 'approval payload fingerprint mismatch' };
    }
    if (record.status === 'expired' || (record.status === 'approved' && this.#now() >= record.expiresAt)) {
      return { ok: false, reason: `approval "${id}" has expired`, record: { ...record } };
    }
    if (record.status === 'rejected') {
      return { ok: false, reason: `approval "${id}" was rejected`, record: { ...record } };
    }
    if (record.status !== 'approved') {
      return { ok: false, reason: `approval "${id}" is still pending`, record: { ...record } };
    }
    return { ok: true, record: { ...record } };
  }
}
