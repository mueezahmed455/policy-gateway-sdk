import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ApprovalStore,
  AuditLog,
  PolicyGateway,
  canonicalJson,
  evaluatePolicy,
  fingerprintRequest,
  matchWildcard,
  verifyAuditChain,
  type PolicyRule,
  type ToolCallRequest,
} from '../src/gateway.ts';

function makeClock(start = 1_700_000_000_000) {
  let time = start;
  return {
    now: () => time,
    advance(ms: number) {
      time += ms;
    },
  };
}

const baseRules: PolicyRule[] = [
  {
    id: 'allow-docs',
    effect: 'allow',
    tool: 'fs.read',
    resource: 'docs/*',
    requiredScopes: ['docs:read'],
  },
  {
    id: 'allow-small-refund',
    effect: 'allow',
    tool: 'billing.refund',
    resource: 'order:*',
    requiredScopes: ['billing:refund'],
    argsSchema: {
      amount: { type: 'number', required: true, max: 500 },
      note: { type: 'string', maxLength: 64 },
      tags: { type: 'array' },
      meta: { type: 'object' },
    },
  },
  {
    id: 'approve-large-refund',
    effect: 'require_approval',
    tool: 'billing.refund',
    resource: 'order:*',
    requiredScopes: ['billing:refund'],
    argsSchema: {
      amount: { type: 'number', required: true, max: 5000 },
      note: { type: 'string', maxLength: 64 },
      tags: { type: 'array' },
      meta: { type: 'object' },
    },
  },
  {
    id: 'deny-secrets',
    effect: 'deny',
    tool: '*',
    resource: '*/secrets/*',
    reason: 'secrets forbidden',
  },
  {
    id: 'deny-admin-tool',
    effect: 'deny',
    tool: 'admin.*',
    resource: '*',
  },
];

describe('policy engine', () => {
  it('denies by default when no rule matches', () => {
    const res = evaluatePolicy(
      { callerId: 'c1', scopes: ['docs:read'], tool: 'shell.exec', resource: 'host:1', args: {} },
      baseRules,
    );
    assert.equal(res.decision, 'deny');
    assert.equal(res.ruleId, null);
    assert.match(res.reason, /denied by default/i);
  });

  it('explicit deny always wins even when declared after allow', () => {
    const res = evaluatePolicy(
      { callerId: 'c1', scopes: ['docs:read'], tool: 'fs.read', resource: 'docs/secrets/token', args: {} },
      baseRules,
    );
    assert.equal(res.decision, 'deny');
    assert.equal(res.ruleId, 'deny-secrets');
    assert.equal(res.reason, 'secrets forbidden');
  });

  it('matches wildcards linearly without regex backtracking issues', () => {
    assert.equal(matchWildcard('docs/*', 'docs/a/b.md'), true);
    assert.equal(matchWildcard('docs/*.md', 'docs/a.txt'), false);
    assert.equal(matchWildcard('*a*a*a*a*a*b', 'a'.repeat(40)), false);
  });

  it('enforces required scopes', () => {
    const res = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'fs.read', resource: 'docs/readme.md', args: {} },
      baseRules,
    );
    assert.equal(res.decision, 'deny');
    assert.equal(res.ruleId, null);
  });

  it('rejects missing required fields, wrong types, non-finite numbers, max caps, and maxLength', () => {
    const missing = evaluatePolicy(
      { callerId: 'c1', scopes: ['billing:refund'], tool: 'billing.refund', resource: 'order:1', args: {} },
      baseRules,
    );
    assert.equal(missing.decision, 'deny');
    assert.match(missing.reason, /missing required arg "amount"/);

    const wrongType = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: '100' },
      },
      baseRules,
    );
    assert.equal(wrongType.decision, 'deny');
    assert.match(wrongType.reason, /must be of type number/);

    const nonFinite = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: Number.POSITIVE_INFINITY },
      },
      baseRules,
    );
    assert.equal(nonFinite.decision, 'deny');
    assert.match(nonFinite.reason, /non-finite/i);

    const overCap = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: 6000 },
      },
      baseRules,
    );
    assert.equal(overCap.decision, 'deny');
    assert.match(overCap.reason, /exceeds max 500/);

    const tooLong = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: 100, note: 'x'.repeat(65) },
      },
      baseRules,
    );
    assert.equal(tooLong.decision, 'deny');
    assert.match(tooLong.reason, /exceeds maxLength 64/);

    const badArray = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: 100, tags: { not: 'array' } },
      },
      baseRules,
    );
    assert.equal(badArray.decision, 'deny');
    assert.match(badArray.reason, /must be of type array/);

    const badObject = evaluatePolicy(
      {
        callerId: 'c1',
        scopes: ['billing:refund'],
        tool: 'billing.refund',
        resource: 'order:1',
        args: { amount: 100, meta: ['not', 'object'] },
      },
      baseRules,
    );
    assert.equal(badObject.decision, 'deny');
    assert.match(badObject.reason, /must be of type object/);
  });

  it('enforces numeric min bound', () => {
    const rules: PolicyRule[] = [
      {
        id: 'refund-min-1',
        effect: 'allow',
        tool: 'billing.refund',
        resource: 'order:*',
        argsSchema: { amount: { type: 'number', required: true, min: 1, max: 500 } },
      },
      {
        id: 'credit-min-0',
        effect: 'allow',
        tool: 'billing.credit',
        resource: 'order:*',
        argsSchema: { amount: { type: 'number', required: true, min: 0 } },
      },
    ];
    const negRefund = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'billing.refund', resource: 'order:1', args: { amount: -10 } },
      rules,
    );
    assert.equal(negRefund.decision, 'deny');
    assert.match(negRefund.reason, /below min 1/);

    const zeroRefund = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'billing.refund', resource: 'order:1', args: { amount: 0 } },
      rules,
    );
    assert.equal(zeroRefund.decision, 'deny');
    assert.match(zeroRefund.reason, /below min 1/);

    const minRefund = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'billing.refund', resource: 'order:1', args: { amount: 1 } },
      rules,
    );
    assert.equal(minRefund.decision, 'allow');

    const negCredit = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'billing.credit', resource: 'order:1', args: { amount: -1 } },
      rules,
    );
    assert.equal(negCredit.decision, 'deny');
    assert.match(negCredit.reason, /below min 0/);

    const zeroCredit = evaluatePolicy(
      { callerId: 'c1', scopes: [], tool: 'billing.credit', resource: 'order:1', args: { amount: 0 } },
      rules,
    );
    assert.equal(zeroCredit.decision, 'allow');
  });

  it('produces order-invariant canonical JSON and request fingerprints', () => {
    assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), canonicalJson({ a: { c: 3, d: 2 }, b: 1 }));
    const fp1 = fingerprintRequest({
      callerId: 'c1',
      scopes: ['b', 'a', 'b'],
      tool: 't',
      resource: 'r',
      args: { x: 1, y: 2 },
    });
    const fp2 = fingerprintRequest({
      callerId: 'c1',
      scopes: ['a', 'b'],
      tool: 't',
      resource: 'r',
      args: { y: 2, x: 1 },
    });
    assert.equal(fp1, fp2);
  });

  it('supports tiered allow -> require_approval -> deny caps', () => {
    const small = evaluatePolicy(
      { callerId: 'c1', scopes: ['billing:refund'], tool: 'billing.refund', resource: 'order:1', args: { amount: 200 } },
      baseRules,
    );
    const medium = evaluatePolicy(
      { callerId: 'c1', scopes: ['billing:refund'], tool: 'billing.refund', resource: 'order:1', args: { amount: 1500 } },
      baseRules,
    );
    const huge = evaluatePolicy(
      { callerId: 'c1', scopes: ['billing:refund'], tool: 'billing.refund', resource: 'order:1', args: { amount: 9000 } },
      baseRules,
    );
    assert.equal(small.decision, 'allow');
    assert.equal(small.ruleId, 'allow-small-refund');
    assert.equal(medium.decision, 'require_approval');
    assert.equal(medium.ruleId, 'approve-large-refund');
    assert.equal(huge.decision, 'deny');
  });
});

describe('approval state machine', () => {
  it('enforces pending -> approved | rejected | expired terminal states', () => {
    const clock = makeClock();
    const store = new ApprovalStore({ defaultTtlMs: 1000, now: clock.now });

    const a1 = store.create({
      requestFingerprint: 'fp-1',
      callerId: 'c1',
      tool: 'billing.refund',
      resource: 'order:1',
      ruleId: 'approve-large-refund',
      reason: 'needs review',
    });
    assert.equal(a1.status, 'pending');
    const approved = store.approve(a1.id, 'reviewer-1', 'ok');
    assert.equal(approved.status, 'approved');
    assert.throws(() => store.reject(a1.id, 'reviewer-2'), /cannot transition/);
    assert.throws(() => store.approve(a1.id, 'reviewer-2'), /cannot transition/);

    const a2 = store.create({
      requestFingerprint: 'fp-2',
      callerId: 'c1',
      tool: 'billing.refund',
      resource: 'order:2',
      ruleId: 'approve-large-refund',
      reason: 'needs review',
    });
    const rejected = store.reject(a2.id, 'reviewer-1', 'no');
    assert.equal(rejected.status, 'rejected');
    assert.throws(() => store.approve(a2.id, 'reviewer-2'), /cannot transition/);

    const a3 = store.create({
      requestFingerprint: 'fp-3',
      callerId: 'c1',
      tool: 'billing.refund',
      resource: 'order:3',
      ruleId: 'approve-large-refund',
      reason: 'needs review',
    });
    clock.advance(1000);
    assert.equal(store.get(a3.id)?.status, 'expired');
    assert.throws(() => store.approve(a3.id, 'reviewer-1'), /cannot transition/);
  });

  it('rejects tampered payload fingerprints and expired approvals', () => {
    const clock = makeClock();
    const gateway = new PolicyGateway({
      rules: baseRules,
      signingSecret: 'test-secret',
      grantTtlMs: 30_000,
      approvalTtlMs: 10_000,
      now: clock.now,
    });

    const req: ToolCallRequest = {
      callerId: 'agent-1',
      scopes: ['billing:refund'],
      tool: 'billing.refund',
      resource: 'order:77',
      args: { amount: 1200, note: 'damaged' },
    };

    const initial = gateway.evaluate(req);
    assert.equal(initial.decision, 'require_approval');
    assert.ok(initial.approval);
    const id = initial.approval.id;

    // Pending approval cannot be used yet.
    const whilePending = gateway.evaluate(req, { approvalId: id });
    assert.equal(whilePending.decision, 'deny');
    assert.match(whilePending.reason, /still pending/);

    gateway.approve(id, 'lead-1');

    // TOCTOU: mutating args must fail fingerprint verification without leaking record.
    const tampered = gateway.evaluate(
      { ...req, args: { amount: 4999, note: 'damaged' } },
      { approvalId: id },
    );
    assert.equal(tampered.decision, 'deny');
    assert.match(tampered.reason, /fingerprint mismatch/);

    // Exact payload succeeds and receives a signed grant.
    const ok = gateway.evaluate(req, { approvalId: id });
    assert.equal(ok.decision, 'allow');
    assert.ok(ok.grant);
    const verified = gateway.verifyGrant(ok.grant, req);
    assert.equal(verified.ok, true);
    assert.equal(verified.ok && verified.claims.approvalId, id);

    // After TTL, approval is expired.
    clock.advance(10_000);
    const expired = gateway.evaluate(req, { approvalId: id });
    assert.equal(expired.decision, 'deny');
    assert.match(expired.reason, /expired/);
  });

  it('explicit deny still overrides an approved approvalId', () => {
    const gateway = new PolicyGateway({
      rules: baseRules,
      signingSecret: 'test-secret',
    });
    const allowedReq: ToolCallRequest = {
      callerId: 'agent-1',
      scopes: ['billing:refund'],
      tool: 'billing.refund',
      resource: 'order:88',
      args: { amount: 1000 },
    };
    const pending = gateway.evaluate(allowedReq);
    assert.ok(pending.approval);
    gateway.approve(pending.approval.id, 'lead-1');

    const denied = gateway.evaluate(
      { ...allowedReq, resource: 'order:88/secrets/key' },
      { approvalId: pending.approval.id },
    );
    assert.equal(denied.decision, 'deny');
    assert.equal(denied.ruleId, 'deny-secrets');
  });
});

describe('signed execution grants', () => {
  it('verifies HMAC signature, request binding, and expiry', () => {
    const clock = makeClock();
    const gateway = new PolicyGateway({
      rules: baseRules,
      signingSecret: 'secret-A',
      grantTtlMs: 5_000,
      now: clock.now,
    });
    const otherGateway = new PolicyGateway({
      rules: baseRules,
      signingSecret: 'secret-B',
      grantTtlMs: 5_000,
      now: clock.now,
    });

    const req: ToolCallRequest = {
      callerId: 'agent-1',
      scopes: ['docs:read'],
      tool: 'fs.read',
      resource: 'docs/guide.md',
      args: {},
    };
    const res = gateway.evaluate(req);
    assert.equal(res.decision, 'allow');
    assert.ok(res.grant);

    assert.equal(gateway.verifyGrant(res.grant, req).ok, true);

    // Wrong signing secret.
    const wrongSecret = otherGateway.verifyGrant(res.grant, req);
    assert.equal(wrongSecret.ok, false);
    assert.match(wrongSecret.reason, /signature/);

    // Tampered payload with original signature.
    const tamperedPayload = Buffer.from(
      JSON.stringify({ grantId: 'forged', expiresAt: clock.now() + 999999 }),
      'utf8',
    ).toString('base64url');
    const badSig = gateway.verifyGrant({ payload: tamperedPayload, signature: res.grant.signature });
    assert.equal(badSig.ok, false);
    assert.match(badSig.reason, /signature/);

    // Tampered request against valid grant.
    const wrongReq = gateway.verifyGrant(res.grant, { ...req, resource: 'docs/other.md' });
    assert.equal(wrongReq.ok, false);
    assert.match(wrongReq.reason, /fingerprint mismatch/);

    // Expired grant.
    clock.advance(5_000);
    const expired = gateway.verifyGrant(res.grant, req);
    assert.equal(expired.ok, false);
    assert.match(expired.reason, /expired/);
  });
});

describe('hash-chained audit log', () => {
  it('verifies intact chain and detects mutation, deletion, insertion, and reordering', () => {
    const log = new AuditLog(makeClock().now);
    log.append({ event: 'decision', callerId: 'c1', tool: 't1', resource: 'r1', requestFingerprint: 'f1', reason: 'a' });
    log.append({ event: 'decision', callerId: 'c1', tool: 't2', resource: 'r2', requestFingerprint: 'f2', reason: 'b' });
    log.append({ event: 'decision', callerId: 'c1', tool: 't3', resource: 'r3', requestFingerprint: 'f3', reason: 'c' });

    const intact = log.verifyChain();
    assert.equal(intact.ok, true);
    assert.equal(intact.ok && intact.count, 3);

    // Mutation of entry field.
    const mutated = log.entries();
    mutated[1] = { ...mutated[1], reason: 'tampered' };
    const mutatedRes = verifyAuditChain(mutated);
    assert.equal(mutatedRes.ok, false);
    assert.equal(mutatedRes.ok === false && mutatedRes.brokenAt, 1);

    // Deletion of middle entry.
    const deleted = log.entries();
    deleted.splice(1, 1);
    const deletedRes = verifyAuditChain(deleted);
    assert.equal(deletedRes.ok, false);
    assert.equal(deletedRes.ok === false && deletedRes.brokenAt, 1);

    // Insertion of duplicate entry.
    const inserted = log.entries();
    inserted.splice(1, 0, { ...inserted[0] });
    const insertedRes = verifyAuditChain(inserted);
    assert.equal(insertedRes.ok, false);
    assert.equal(insertedRes.ok === false && insertedRes.brokenAt, 1);

    // Reordering.
    const reordered = log.entries();
    [reordered[0], reordered[1]] = [reordered[1], reordered[0]];
    const reorderedRes = verifyAuditChain(reordered);
    assert.equal(reorderedRes.ok, false);
    assert.equal(reorderedRes.ok === false && reorderedRes.brokenAt, 0);
  });

  it('maintains valid chain across full gateway flow', () => {
    const gateway = new PolicyGateway({ rules: baseRules, signingSecret: 'chain-secret' });
    const r = gateway.evaluate({
      callerId: 'agent-1',
      scopes: ['docs:read'],
      tool: 'fs.read',
      resource: 'docs/spec.md',
      args: {},
    });
    assert.ok(r.grant);
    gateway.verifyGrant(r.grant);
    gateway.evaluate({
      callerId: 'agent-1',
      scopes: ['docs:read'],
      tool: 'fs.read',
      resource: 'docs/secrets/x',
      args: {},
    });
    const result = gateway.verifyAuditChain();
    assert.equal(result.ok, true);
    assert.equal(result.ok && result.count, 4);
  });
});
