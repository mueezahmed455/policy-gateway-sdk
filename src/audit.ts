import { canonicalJson, sha256Hex } from './policy.ts';

export const GENESIS_HASH = '0'.repeat(64);

export type AuditEventType =
  | 'decision'
  | 'approval_created'
  | 'approval_approved'
  | 'approval_rejected'
  | 'grant_issued'
  | 'grant_verified'
  | 'grant_rejected';

export interface AuditEntry {
  seq: number;
  timestamp: number;
  event: AuditEventType;
  callerId: string;
  tool: string;
  resource: string;
  requestFingerprint: string;
  decision?: string;
  ruleId?: string | null;
  reason: string;
  prevHash: string;
  entryHash: string;
}

export type AuditEntryInput = Omit<AuditEntry, 'seq' | 'timestamp' | 'prevHash' | 'entryHash'> & {
  timestamp?: number;
};

export type ChainVerificationResult =
  | { ok: true; count: number; headHash: string }
  | { ok: false; brokenAt: number; reason: string };

export function computeEntryHash(entry: Omit<AuditEntry, 'entryHash'>): string {
  return sha256Hex(canonicalJson(entry));
}

export function verifyAuditChain(chain: readonly AuditEntry[]): ChainVerificationResult {
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < chain.length; i += 1) {
    const entry = chain[i];
    if (!entry || typeof entry !== 'object') {
      return { ok: false, brokenAt: i, reason: 'entry is not an object' };
    }
    if (entry.seq !== i) {
      return { ok: false, brokenAt: i, reason: `expected seq ${i}, got ${String(entry.seq)}` };
    }
    if (entry.prevHash !== expectedPrev) {
      return { ok: false, brokenAt: i, reason: 'prevHash mismatch' };
    }
    const { entryHash, ...body } = entry;
    let computed: string;
    try {
      computed = computeEntryHash(body);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'hash computation failed';
      return { ok: false, brokenAt: i, reason: msg };
    }
    if (entryHash !== computed) {
      return { ok: false, brokenAt: i, reason: 'entryHash mismatch' };
    }
    expectedPrev = entryHash;
  }

  return { ok: true, count: chain.length, headHash: expectedPrev };
}

export class AuditLog {
  readonly #entries: AuditEntry[] = [];
  readonly #now: () => number;

  constructor(now: () => number = () => Date.now()) {
    this.#now = now;
  }

  append(input: AuditEntryInput): AuditEntry {
    const seq = this.#entries.length;
    const prevHash = seq === 0 ? GENESIS_HASH : this.#entries[seq - 1].entryHash;
    const body: Omit<AuditEntry, 'entryHash'> = {
      seq,
      timestamp: input.timestamp ?? this.#now(),
      event: input.event,
      callerId: input.callerId,
      tool: input.tool,
      resource: input.resource,
      requestFingerprint: input.requestFingerprint,
      decision: input.decision,
      ruleId: input.ruleId,
      reason: input.reason,
      prevHash,
    };
    const entry: AuditEntry = { ...body, entryHash: computeEntryHash(body) };
    this.#entries.push(entry);
    return { ...entry };
  }

  entries(): AuditEntry[] {
    return this.#entries.map((entry) => ({ ...entry }));
  }

  verifyChain(chain?: readonly AuditEntry[]): ChainVerificationResult {
    return verifyAuditChain(chain ?? this.#entries);
  }
}
