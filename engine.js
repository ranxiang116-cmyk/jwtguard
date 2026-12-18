// JWTGuard Core Engine — 100% client-side, zero external dependencies
// Decodes JWT Header/Payload (UTF-8 safe Base64URL), runs 8 security audits,
// verifies HS256/HS384/HS512 via WebCrypto (browser & Node 22), and redacts sensitive claims.

const SENSITIVE_CLAIM_RE = /(password|passwd|secret|token|api[_-]?key|ssn|credit|card|cvv|phone|mobile|address|private|pin)/i;

export function base64UrlToBytes(b64u) {
  let s = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4 !== 0) s += '=';
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(s, 'base64'));
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64Url(bytes) {
  let b64;
  if (typeof Buffer !== 'undefined') {
    b64 = Buffer.from(bytes).toString('base64');
  } else {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    b64 = btoa(bin);
  }
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeBase64UrlJson(part, label) {
  try {
    const bytes = base64UrlToBytes(part);
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    const obj = JSON.parse(text);
    if (!obj || typeof obj !== 'object') throw new Error(`${label} is not a JSON object`);
    return obj;
  } catch (e) {
    throw new Error(`Invalid JWT ${label}: ${e.message}`);
  }
}

export function decodeJwt(rawToken) {
  const clean = String(rawToken || '').trim().replace(/^Bearer\s+/i, '').trim();
  if (!clean) throw new Error('JWT input is empty');
  const parts = clean.split('.');
  if (parts.length !== 3) {
    throw new Error(`Expected 3 dot-separated JWT segments (header.payload.signature), got ${parts.length}`);
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson(headerB64, 'header');
  const payload = decodeBase64UrlJson(payloadB64, 'payload');
  return {
    raw: clean,
    headerB64,
    payloadB64,
    signatureB64,
    signingInput: `${headerB64}.${payloadB64}`,
    header,
    payload,
  };
}

export function auditJwt(decoded, nowSec = Math.floor(Date.now() / 1000)) {
  const findings = [];
  const { header, payload, signatureB64 } = decoded;
  const alg = String(header.alg || '');

  if (!alg || alg.toLowerCase() === 'none') {
    findings.push({
      severity: 'CRITICAL',
      rule: 'alg-none',
      message: `Insecure JWT algorithm "${alg || 'missing'}" — unsigned tokens can be forged freely.`,
    });
  }
  if (!signatureB64) {
    findings.push({
      severity: 'CRITICAL',
      rule: 'empty-signature',
      message: 'JWT signature segment is empty.',
    });
  }
  if (header.jku || header.x5u) {
    findings.push({
      severity: 'CRITICAL',
      rule: 'remote-key-header',
      message: 'Header contains jku/x5u remote key URL — high SSRF and key-injection risk if not allowlisted.',
    });
  }
  if (typeof header.kid === 'string' && /(\.\.|\/|;|'|"|\$)/.test(header.kid)) {
    findings.push({
      severity: 'CRITICAL',
      rule: 'suspicious-kid',
      message: `Suspicious characters in "kid" header ("${header.kid}") — check for path traversal or SQLi.`,
    });
  }

  let status = 'valid-window';
  let expiresInSec = null;
  if (typeof payload.exp !== 'number') {
    status = 'no-expiry';
    findings.push({
      severity: 'WARN',
      rule: 'missing-exp',
      message: 'Missing numeric "exp" claim — token never expires on its own.',
    });
  } else {
    expiresInSec = payload.exp - nowSec;
    if (expiresInSec <= 0) {
      status = 'expired';
      findings.push({
        severity: 'WARN',
        rule: 'token-expired',
        message: `Token expired ${Math.abs(expiresInSec)}s ago (${new Date(payload.exp * 1000).toISOString()}).`,
      });
    } else if (typeof payload.iat === 'number' && payload.exp - payload.iat > 30 * 86400) {
      findings.push({
        severity: 'WARN',
        rule: 'long-lived-token',
        message: `Token lifetime is ${Math.round((payload.exp - payload.iat) / 86400)} days (>30d) — consider shorter access tokens + refresh rotation.`,
      });
    }
  }

  if (typeof payload.nbf === 'number' && payload.nbf > nowSec) {
    status = 'not-yet-valid';
    findings.push({
      severity: 'INFO',
      rule: 'not-before-future',
      message: `Token is not valid until ${new Date(payload.nbf * 1000).toISOString()} (nbf).`,
    });
  }
  if (!payload.iss) {
    findings.push({ severity: 'INFO', rule: 'missing-iss', message: 'Missing "iss" (issuer) claim.' });
  }
  if (!payload.aud) {
    findings.push({ severity: 'INFO', rule: 'missing-aud', message: 'Missing "aud" (audience) claim.' });
  }

  for (const key of Object.keys(payload)) {
    if (SENSITIVE_CLAIM_RE.test(key)) {
      findings.push({
        severity: 'CRITICAL',
        rule: 'sensitive-claim',
        message: `Potentially sensitive claim "${key}" is stored in plaintext Base64URL payload (JWT payloads are NOT encrypted).`,
      });
    }
  }

  const order = { CRITICAL: 0, WARN: 1, INFO: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  return { status, expiresInSec, findings };
}

export function redactPayload(payload) {
  const out = {};
  for (const [k, v] of Object.entries(payload || {})) {
    if (SENSITIVE_CLAIM_RE.test(k) || /^(email|sub|user_id|uid|name)$/i.test(k)) {
      out[k] = typeof v === 'string' && v.length > 4 ? `${v.slice(0, 2)}***${v.slice(-2)}` : '***REDACTED***';
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = redactPayload(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export async function verifyHmacSignature(decoded, secret) {
  const algMap = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };
  const hashName = algMap[String(decoded.header.alg || '').toUpperCase()];
  if (!hashName) {
    return { supported: false, valid: false, reason: `Algorithm "${decoded.header.alg}" is not HS256/HS384/HS512.` };
  }
  if (!secret) {
    return { supported: true, valid: false, reason: 'Provide an HMAC secret to verify signature locally.' };
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return { supported: false, valid: false, reason: 'WebCrypto SubtleCrypto unavailable.' };
  }
  const enc = new TextEncoder();
  const key = await subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: hashName }, false, ['sign']);
  const sigBuf = await subtle.sign('HMAC', key, enc.encode(decoded.signingInput));
  const expected = bytesToBase64Url(new Uint8Array(sigBuf));
  const valid = expected === decoded.signatureB64;
  return { supported: true, valid, reason: valid ? `Valid ${decoded.header.alg} signature` : 'Signature mismatch' };
}

export async function createHmacJwt(header, payload, secret) {
  const algMap = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };
  const alg = String(header.alg || 'HS256').toUpperCase();
  const hashName = algMap[alg];
  if (!hashName) throw new Error(`Unsupported HMAC alg: ${alg}`);
  const enc = new TextEncoder();
  const hB64 = bytesToBase64Url(enc.encode(JSON.stringify({ ...header, alg })));
  const pB64 = bytesToBase64Url(enc.encode(JSON.stringify(payload)));
  const input = `${hB64}.${pB64}`;
  const key = await globalThis.crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: hashName }, false, ['sign']);
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(input));
  return `${input}.${bytesToBase64Url(new Uint8Array(sig))}`;
}
