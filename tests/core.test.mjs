import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  buildAuditReceipt,
  effectiveHeaders,
  extractFindings,
  isValidFramingPolicy,
  jcsCanonicalize,
  normalizeSolverOutput,
  parseNginxConfig,
  selectLocation,
  sha256Hex
} from '../dist/core/index.js';

test('1. Nginx location precedence (^~ beats regex; longest prefix wins)', () => {
  const locs = [
    { id: '1', kind: 'prefix', pattern: '/', headers: [] },
    { id: '2', kind: 'prefix', pattern: '/api/', headers: [] },
    { id: '3', kind: 'preferential_prefix', pattern: '/api/v1/', headers: [] },
    { id: '4', kind: 'regex_cs', pattern: '^/api/v1/.*$', headers: [] }
  ];
  const chosen = selectLocation('/api/v1/users', locs);
  assert.equal(chosen?.id, '3');
});

test('2. add_header status allowlist and inherit modes (on/off/merge)', () => {
  const parent = [{ name: 'X-Frame-Options', value: 'DENY', always: false }];
  const child = [{ name: 'X-Content-Type-Options', value: 'nosniff', always: false }];

  // Status 200 is in allowlist; 202 is not unless always=true
  assert.equal(effectiveHeaders(parent, child, 'merge', 200).length, 2);
  assert.equal(effectiveHeaders(parent, child, 'merge', 202).length, 0);
  assert.equal(effectiveHeaders(parent, child, 'off', 200).length, 1);
  assert.equal(effectiveHeaders(parent, child, 'on', 200).length, 1);
});

test('3. INV-04 framing policy rejects wildcards and unsafe schemes', () => {
  assert.equal(isValidFramingPolicy("'none'", null), true);
  assert.equal(isValidFramingPolicy('*', null), false);
  assert.equal(isValidFramingPolicy('https:', null), false);
  assert.equal(isValidFramingPolicy(null, 'ALLOW-FROM https://a.test'), false);
  assert.equal(isValidFramingPolicy(null, 'DENY'), true);
});

test('4. RFC 8785 JCS sorting and lone surrogate rejection', () => {
  assert.equal(jcsCanonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.throws(() => jcsCanonicalize('\ud800'), /JCS_LONE_SURROGATE/);
});

test('5. NIST SHA-256 test vector and SMT solver agreement', async () => {
  const digest = await sha256Hex('abc');
  assert.equal(
    digest,
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );

  const conf = `
    server {
      server_name example.com;
      add_header Access-Control-Allow-Origin "*";
      location /api/ {
        add_header X-Custom "1";
      }
    }
  `;
  const ir = parseNginxConfig(conf);
  const findings = extractFindings(ir);
  assert.ok(findings.length >= 2);

  const corsFinding = findings.find(
    (f) => f.invariant === 'INV-01-CORS-WILDCARD-OR-REFLECT'
  );
  assert.ok(corsFinding);

  const nativeOut = execFileSync('z3', ['-in'], {
    input: corsFinding.smtQuery,
    encoding: 'utf8'
  });
  const outcome = normalizeSolverOutput(corsFinding, nativeOut);
  assert.equal(outcome.verdict, 'SAT');

  const receipt = await buildAuditReceipt(conf, ir, [outcome]);
  assert.equal(receipt.schema, 'edgeproof-receipt/v1');
  assert.equal(receipt.receiptSha256.length, 64);
});
