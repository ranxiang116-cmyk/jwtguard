# JWTGuard

**100% Offline JWT Decoder, Security Auditor & Local WebCrypto HS256/384/512 Verifier** (Web + Zero-Dependency Node.js CLI).

🔗 **Live Web App:** https://ranxiang116-cmyk.github.io/jwtguard/

## Features

- Decode JWT Header & Payload strictly client-side (supports `Bearer ` prefix & UTF-8 claims)
- 8 built-in security checks: `alg:none`, empty signature, remote `jku`/`x5u` headers, suspicious `kid` traversal/SQLi patterns, missing `exp`, expired tokens, overly long TTL (>30d), and plaintext sensitive claims
- Local `HS256` / `HS384` / `HS512` signature verification via native WebCrypto (`crypto.subtle`)
- One-click PII & secret claim redaction for safe sharing in bug reports
- Zero external dependencies & zero network requests

## CLI Usage

```bash
node cli.mjs "$TOKEN" --secret "$JWT_SECRET" --redact
node cli.mjs "$TOKEN" --audit-strict
```

## Run Tests

```bash
node test.mjs
```

## License

MIT
