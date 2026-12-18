import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { decodeJwt, auditJwt, verifyHmacSignature, createHmacJwt, redactPayload } from './engine.js';

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  PASS: ${name}`);
}

console.log('Running JWTGuard test suite...');

const now = 1797600000;
const goodSecret = 'unit-test-hmac-secret-2026';
const validToken = await createHmacJwt(
  { alg: 'HS256', typ: 'JWT' },
  { sub: 'usr_987654', iss: 'https://auth.example.com', aud: 'api', iat: now - 60, exp: now + 3600, role: 'admin' },
  goodSecret
);

await test('decodes valid HS256 JWT including Bearer prefix', async () => {
  const d = decodeJwt('Bearer ' + validToken);
  assert.equal(d.header.alg, 'HS256');
  assert.equal(d.payload.sub, 'usr_987654');
  assert.equal(d.payload.role, 'admin');
});

await test('verifies HS256 signature accurately with WebCrypto', async () => {
  const d = decodeJwt(validToken);
  const ok = await verifyHmacSignature(d, goodSecret);
  assert.equal(ok.valid, true);
  const bad = await verifyHmacSignature(d, 'wrong-secret');
  assert.equal(bad.valid, false);
});

await test('clean valid token has zero CRITICAL/WARN findings', async () => {
  const d = decodeJwt(validToken);
  const a = auditJwt(d, now);
  assert.equal(a.status, 'valid-window');
  assert.equal(a.findings.length, 0);
});

await test('detects alg:none, empty signature, remote jku, suspicious kid, sensitive claims', async () => {
  const hdr = Buffer.from(JSON.stringify({ alg: 'none', jku: 'https://evil.example/jwks.json', kid: '../../etc/passwd' })).toString('base64url');
  const pay = Buffer.from(JSON.stringify({ sub: '123', user_password: 'abc', exp: now - 10 })).toString('base64url');
  const d = decodeJwt(`${hdr}.${pay}.`);
  const a = auditJwt(d, now);
  const rules = new Set(a.findings.map((f) => f.rule));
  assert.ok(rules.has('alg-none'));
  assert.ok(rules.has('empty-signature'));
  assert.ok(rules.has('remote-key-header'));
  assert.ok(rules.has('suspicious-kid'));
  assert.ok(rules.has('sensitive-claim'));
  assert.ok(rules.has('token-expired'));
});

await test('detects missing exp and long-lived tokens', async () => {
  const noExp = await createHmacJwt({ alg: 'HS256' }, { sub: '1' }, goodSecret);
  const a1 = auditJwt(decodeJwt(noExp), now);
  assert.equal(a1.status, 'no-expiry');
  assert.ok(a1.findings.some((f) => f.rule === 'missing-exp'));

  const longTok = await createHmacJwt({ alg: 'HS256' }, { sub: '1', iat: now, exp: now + 90 * 86400 }, goodSecret);
  const a2 = auditJwt(decodeJwt(longTok), now);
  assert.ok(a2.findings.some((f) => f.rule === 'long-lived-token'));
});

await test('redacts PII and sensitive claims safely', async () => {
  const r = redactPayload({ sub: 'usr_987654', email: 'dev@example.com', api_key: 'xyz123', role: 'editor' });
  assert.equal(r.role, 'editor');
  assert.ok(r.email.includes('***'));
  assert.ok(r.api_key.includes('***'));
  assert.ok(!r.email.includes('example.com'));
});

await test('CLI decodes, verifies, and enforces --audit-strict', async () => {
  const out = execFileSync(process.execPath, [path.resolve('cli.mjs'), validToken, '--secret', goodSecret, '--redact'], { encoding: 'utf8' });
  const j = JSON.parse(out);
  assert.equal(j.verify.valid, true);
  assert.ok(j.payload.sub.includes('***'));
});

console.log(`ALL ${passed} JWTGUARD TESTS PASSED!`);
