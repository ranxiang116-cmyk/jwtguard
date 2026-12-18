#!/usr/bin/env node
// JWTGuard CLI — Zero-dependency offline JWT decoder, security auditor & HS256/384/512 verifier
import { decodeJwt, auditJwt, verifyHmacSignature, redactPayload } from './engine.js';

const args = process.argv.slice(2);
if (!args.length || args.includes('-h') || args.includes('--help')) {
  console.log(`JWTGuard CLI — Offline JWT Decoder, Security Auditor & Verifier

Usage:
  node cli.mjs "<jwt>" [--secret KEY] [--redact] [--audit-strict]
`);
  process.exit(0);
}

const token = args[0];
const getOpt = (f) => {
  const i = args.indexOf(f);
  return i >= 0 && args[i + 1] ? args[i + 1] : '';
};

const decoded = decodeJwt(token);
const audit = auditJwt(decoded);
const secret = getOpt('--secret');
const verify = secret ? await verifyHmacSignature(decoded, secret) : null;

const out = {
  header: decoded.header,
  payload: args.includes('--redact') ? redactPayload(decoded.payload) : decoded.payload,
  status: audit.status,
  expiresInSec: audit.expiresInSec,
  verify,
  findings: audit.findings,
};
console.log(JSON.stringify(out, null, 2));

if (args.includes('--audit-strict') && audit.findings.some((f) => f.severity === 'CRITICAL')) {
  process.exit(2);
}
