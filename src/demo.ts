import { PolicyGateway, type PolicyRule, type ToolCallRequest } from './gateway.ts';

const rules: PolicyRule[] = [
  {
    id: 'allow-read-docs',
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
      reason: { type: 'string', required: true, maxLength: 120 },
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
      reason: { type: 'string', required: true, maxLength: 120 },
    },
  },
  {
    id: 'deny-secrets',
    effect: 'deny',
    tool: '*',
    resource: 'secrets/*',
    reason: 'secrets access is always forbidden',
  },
];

const gateway = new PolicyGateway({
  rules,
  signingSecret: 'demo-only-hmac-secret-change-in-prod',
  grantTtlMs: 60_000,
  approvalTtlMs: 5 * 60_000,
});

const readRes = gateway.evaluate({
  callerId: 'agent-1',
  scopes: ['docs:read'],
  tool: 'fs.read',
  resource: 'docs/onboarding.md',
  args: {},
});
const grantCheck = readRes.grant ? gateway.verifyGrant(readRes.grant) : null;
console.log('1. allow + grant:', readRes.decision, '| grant verified:', grantCheck?.ok);

const denyRes = gateway.evaluate({
  callerId: 'agent-1',
  scopes: ['docs:read'],
  tool: 'fs.read',
  resource: 'secrets/api-key.env',
  args: {},
});
console.log('2. explicit deny:', denyRes.decision, '| rule:', denyRes.ruleId);

const defaultDeny = gateway.evaluate({
  callerId: 'agent-1',
  scopes: ['docs:read'],
  tool: 'shell.exec',
  resource: 'host:local',
  args: { cmd: 'whoami' },
});
console.log('3. default deny:', defaultDeny.decision, '| reason:', defaultDeny.reason);

const capRes = gateway.evaluate({
  callerId: 'agent-1',
  scopes: ['billing:refund'],
  tool: 'billing.refund',
  resource: 'order:9001',
  args: { amount: 9999, reason: 'over cap' },
});
console.log('4. cap rejected:', capRes.decision, '| reason:', capRes.reason);

const refundReq: ToolCallRequest = {
  callerId: 'agent-1',
  scopes: ['billing:refund'],
  tool: 'billing.refund',
  resource: 'order:42',
  args: { amount: 1200, reason: 'damaged item' },
};
const pending = gateway.evaluate(refundReq);
console.log('5. approval queued:', pending.decision, '| status:', pending.approval?.status);

const approvalId = pending.approval!.id;
gateway.approve(approvalId, 'human-reviewer', 'receipt verified');

const tampered = gateway.evaluate(
  { ...refundReq, args: { amount: 4500, reason: 'damaged item' } },
  { approvalId },
);
console.log('6. tampered args:', tampered.decision, '| reason:', tampered.reason);

const approved = gateway.evaluate(refundReq, { approvalId });
console.log('7. exact approved:', approved.decision, '| grant issued:', Boolean(approved.grant));

const intact = gateway.verifyAuditChain();
console.log('8. audit intact:', intact.ok, '| entries:', intact.ok ? intact.count : -1);

const tamperedLog = gateway.audit.entries();
tamperedLog[0] = { ...tamperedLog[0], reason: 'rewritten history' };
const broken = gateway.audit.verifyChain(tamperedLog);
console.log('9. tamper detect:', broken.ok, '| brokenAt:', broken.ok ? -1 : broken.brokenAt);
