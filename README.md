# DMARCZero

[![CI](https://github.com/apexhive-hq/dmarczero/actions/workflows/ci.yml/badge.svg)](https://github.com/apexhive-hq/dmarczero/actions/workflows/ci.yml)

**Audit email authentication DNS records, catch accidental SPF/DMARC/TLS drift in CI, and stream-parse DMARC aggregate (`RUA`) reports without Elasticsearch or recurring SaaS fees.**

Built with zero runtime dependencies for **Node.js >= 20.0.0** (CLI/core) and self-hosted **Cloudflare Email Workers** (`Node.js >= 22.13.0` for local Wrangler/SQLite tests), strictly rejecting `RUF` forensic reports containing email PII. Licensed under [MIT](./LICENSE).

## Why DMARCZero?

After Google and Yahoo enforced bulk sender authentication, teams and agencies often face two extremes:
- Commercial SaaS platforms with recurring per-domain fees.
- Heavy self-hosted stacks like `parsedmarc` requiring Elasticsearch + Kibana clusters.

DMARCZero runs with **zero runtime dependencies** and **zero C++ native addons**, paired with a self-hosted **Cloudflare Worker** package so your DMARC aggregate (`RUA`) reports stay inside your own infrastructure.

## Architecture

```text
+-------------------------------------------------------------------+
|                     Local CLI / GitHub Actions                    |
|  node dist/cli.js check | snapshot | diff | parse-rua | report    |
|  Node.js built-ins: dns/promises, tls, zlib, crypto, test         |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|             Self-Hosted Cloudflare Worker (BYO Free Tier)         |
|  Email Workers (email()) ---> RUA .xml/.gz/.zip Parser (No RUF)   |
|         |                                  |                      |
|         v                                  v                      |
|  SQLite Durable Object              Cron Drift Sentinel           |
|  (RUA stats + DNS/TLS baselines)    (DNS/TLS -> SSRF-Safe Alerts) |
|         |                                                         |
|         v                                                         |
|  Fail-Closed Admin-Authenticated Zero-CDN Web Dashboard           |
+-------------------------------------------------------------------+
```

## Quickstart (Install from Source)

> **Note:** DMARCZero is not yet published as a public npm package. Clone and build from source below (or run `npm link` after building if you want to invoke bare `dmarczero ...` commands instead of `node dist/cli.js ...`).

Requires **Node.js >= 20.0.0** and **pnpm**.

```bash
git clone https://github.com/apexhive-hq/dmarczero.git
cd dmarczero
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build

# Verify CLI version
node dist/cli.js --version

# 1. Audit DNS (SPF 10-lookup recursion, DMARC, DKIM, MTA-STS, TLS-RPT, CAA) & TLS cert trust/expiry
#    Use --doh (recommended) to bypass proxied / fake-IP system DNS; omit --doh to use system DNS.
#    Note: `example.com` is an IANA placeholder domain that intentionally triggers missing/revoked/weak demo findings (exit 1 with --fail-on-error).
node dist/cli.js check example.com --selectors google,selector1,default --doh --fail-on-error

# 2. Save baseline snapshot for anti-drift CI guard (--doh recommended; --force overrides untrusted guard)
node dist/cli.js snapshot example.com --out dmarczero.snapshot.json --doh

# 3. Detect accidental DNS/TLS drift in CI (exits 1 on drift, exits 2 on untrusted/legacy baseline unless --force)
node dist/cli.js diff example.com --snapshot dmarczero.snapshot.json --doh --fail-on-drift

# 4. Stream-parse DMARC RUA aggregate reports (.xml, .xml.gz, .zip — strictly rejects RUF PII reports)
node dist/cli.js parse-rua ./examples/sample-rua.xml --json

# 5. Generate standalone zero-CDN XSS-safe HTML security report (supports white-label title/footer)
node dist/cli.js report ./examples/sample-rua.xml --out dmarc-report.html --title "Client DMARC Report" --footer "SecOps Team"
```

## BYO Cloudflare Worker Deployment (Self-Hosted)

Requires **Node.js >= 22.13.0** and **pnpm**.

```bash
cd cloudflare-worker
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck
pnpm test

# Configure admin auth and optional domain/webhook settings via Wrangler:
# wrangler secret put DASHBOARD_ADMIN_TOKEN
# wrangler secret put ALERT_WEBHOOK_URL
# wrangler secret put TELEGRAM_CHAT_ID
pnpm exec wrangler deploy
```

1. Set `DASHBOARD_ADMIN_TOKEN` via `wrangler secret put DASHBOARD_ADMIN_TOKEN`. The dashboard (`GET /`) and `/api/summary` fail closed (`503`) if unconfigured and require either `Authorization: Bearer <token>` or an `HttpOnly` HMAC session cookie (`401` otherwise).
2. Enable **Cloudflare Email Routing** for your domain and route `dmarc@yourdomain.com` to the deployed `dmarczero-worker`.
3. Add `rua=mailto:dmarc@yourdomain.com` to your `_dmarc.yourdomain.com` TXT record.
4. Configure `MONITORED_DOMAINS` (strict FQDNs) to enable RUA ingestion (fail-closed by default unless `ALLOW_UNLISTED_DOMAINS="true"` is explicitly set) and daily Cron DNS/TLS drift alerts.
5. Optional: set `WEBHOOK_ALLOWLIST` (comma-separated HTTPS hostnames) to allow outbound alert webhooks beyond the default Discord/Slack/Telegram allowlist.

## Privacy & Security Guarantees

- **Zero RUF / PII Ingestion**: Strictly rejects forensic `RUF` reports containing email content (including across all entries of multi-file ZIPs and nested MIME parts).
- **Zero Telemetry**: Never phones home or sends domain/report data to external servers.
- **Offline Mail-Provider Attribution**: Attributes sending IPs across Google Workspace, Microsoft 365, SendGrid, Amazon SES, Mailgun, Postmark, and Cloudflare Email completely offline with zero external lookups.
- **TLS Trust Verification**: Inspects certificate metadata while verifying `socket.authorized` and `authorizationError`; untrusted, self-signed, or hostname-mismatched certificates never receive an `'ok'` status.
- **XSS-Free Rendering & White-Label Export**: Static HTML reports (`node dist/cli.js report` / Blob export) use zero CDNs, text-escaped rendering (zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or `document.write`), and `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none';`), while Worker HTTP responses enforce strict HTTP security headers (`Content-Security-Policy` with `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`) since browsers ignore `frame-ancestors` in `<meta>` tags.
- **SSRF-Protected Webhooks & Domain Validation**: Outbound alerts require HTTPS, allowlisted hosts (`discord.com`, `discordapp.com`, `api.telegram.org` with `TELEGRAM_CHAT_ID`, `hooks.slack.com`), private/loopback/IPv4/IPv6 blocking, `AbortSignal.timeout(...)`, and `redirect: 'manual'`. `MONITORED_DOMAINS` is validated as strict FQDNs.

## License

[MIT License](./LICENSE) — Copyright (c) 2026 ApexHive Labs.
