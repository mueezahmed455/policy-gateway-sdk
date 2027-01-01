# policy-gateway-sdk

[![CI](https://github.com/mueezahmed455/policy-gateway-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/policy-gateway-sdk/actions/workflows/ci.yml)

Standalone, zero-dependency TypeScript SDK (Node v24 native type-stripping) for governing MCP tool calls with:

- **Declarative policy engine** (`src/policy.ts`): ordered `allow` / `require_approval` / `deny` rules, deny-by-default, explicit deny always wins, linear-time `*` wildcard matching, required-scope checks, and minimal arg schema validation (`required`, `type`, `max`, `maxLength`).
- **Approval state machine** (`src/approvals.ts`): `pending -> approved | rejected | expired`, bound to the SHA-256 fingerprint of the canonical tool-call payload to prevent TOCTOU argument tampering between approval and execution.
- **Tamper-evident decision log** (`src/audit.ts`): append-only SHA-256 hash chain (`prevHash -> entryHash`) with `verifyChain()` detecting mutation, deletion, insertion, or reordering.
- **Policy gateway** (`src/gateway.ts`): combines evaluation, approval queue, HMAC-SHA256 signed short-lived execution grants (verified with `crypto.timingSafeEqual` and expiry checks), and audit receipts.

## Requirements

- Node.js `>=24` (uses native TypeScript erasable syntax and built-in `node:crypto`, `node:test`, `node:assert/strict`)
- Zero external npm dependencies

## Run

```bash
node --test
node src/demo.ts
```

## Usage

```ts
import { PolicyGateway } from './src/gateway.ts';

const gateway = new PolicyGateway({
  signingSecret: process.env.GATEWAY_SECRET!,
  rules: [
    { id: 'allow-read', effect: 'allow', tool: 'fs.read', resource: 'docs/*', requiredScopes: ['docs:read'] },
    { id: 'approve-refund', effect: 'require_approval', tool: 'billing.refund', resource: 'order:*', argsSchema: { amount: { type: 'number', required: true, max: 5000 } } },
    { id: 'deny-secrets', effect: 'deny', tool: '*', resource: '*/secrets/*' },
  ],
});

const result = gateway.evaluate({
  callerId: 'agent-1',
  scopes: ['docs:read'],
  tool: 'fs.read',
  resource: 'docs/guide.md',
  args: {},
});

if (result.grant) {
  const verified = gateway.verifyGrant(result.grant);
  console.log(verified.ok);
}
```

## Scope Note

This package intentionally ships only the standalone, in-memory core SDK (policy engine, signed grants, approval state machine, and hash-chained decision log). MCP server/transport middleware, a Web UI for human approvals, and persistent Postgres/SQLite storage are future adapters outside this package.
