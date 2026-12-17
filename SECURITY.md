# Security Policy

## Authorized Use Only
REAPay is built strictly for authorized software analysis, security auditing, AI model inspection, interoperability engineering, and educational research.

## Hardcoded Safety Guarantees
1. **No Arbitrary Execution**: Static parsers (`reapay.binary`, `reapay.ai_reverse`, `reapay.crypto`) never execute inspected binaries or deserialize Python pickle payloads (`pickle.loads` is never called on untrusted inputs).
2. **Credential Redaction**: `reapay.api` and `reapay.protocol` strip `Authorization`, `Cookie`, `Set-Cookie`, and API keys before generating OpenAPI specs or SDK artifacts.
3. **SSRF Protection**: `reapay.downloader` blocks private, loopback, and link-local IP ranges (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`, etc.) and enforces domain allowlists and size caps.
4. **Sandbox Isolation**: `reapay.sandbox` enforces non-root UID, read-only mounts, network disabled by default, memory/CPU quotas, and audit logs.
