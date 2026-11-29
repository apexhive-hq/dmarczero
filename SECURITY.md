# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly by emailing **apexhive.hq@proton.me** with:

- A description of the vulnerability and affected component (`cli`/`core` or `cloudflare-worker`).
- Minimal reproduction steps or proof of concept.
- Any relevant version numbers (`node dist/cli.js --version` or Worker `/api/health` version).

Please do not open public GitHub issues for undisclosed security vulnerabilities.

## Security Design Scope

- **Zero RUF / PII Ingestion**: RUA parsers strictly reject DMARC forensic (`RUF`) reports across plain XML, `.gz`, multi-entry ZIPs (`DEFLATE` and `STORE`), and nested `multipart/*` MIME parts before storing any data.
- **TLS Trust & Resolver Integrity**: TLS audits verify `socket.authorized` and flag fake-IP/loopback proxy paths (`proxy_unverified`). DoH mode (`--doh`) disables silent fallback to system DNS.
- **Worker Fail-Closed Controls**: The Cloudflare Worker fails closed (`503`) if `DASHBOARD_ADMIN_TOKEN` is unset, uses constant-time token checks and DO-backed revocable `HttpOnly` HMAC sessions, enforces `ALLOWED_ORIGINS` CORS allowlists, strict HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`), strict FQDN `MONITORED_DOMAINS` validation, and SSRF-protected HTTPS webhook delivery.
