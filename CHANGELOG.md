# Changelog

All notable changes to DMARCZero are documented in this file.

## [1.0.2] - 2026-11-29

- Added `-v` / `--version` CLI flag returning `1.0.2` (matching `package.json`, `cloudflare-worker/package.json`, and `WORKER_VERSION`).
- Updated CLI `--help` output and `README.md` Quickstart to use runnable `node dist/cli.js ...` commands with source installation steps, `--doh`-first DNS/TLS audit guidance, CI status badge, and `npm link` option.
- Added [SECURITY.md](./SECURITY.md) and [CHANGELOG.md](./CHANGELOG.md).

## [1.0.1] - 2026-11-29

- Fixed `cloudflare-worker/pnpm-workspace.yaml` explicit `allowBuilds` booleans for `esbuild` and `workerd`.
- Added `trustedResolver` baseline tracking to snapshots and rejected untrusted or legacy baselines on `diff` (`exit 2`) unless overridden with `--force`; `snapshot` refuses untrusted audits (`exit 2`) unless `--force` is passed.
- Hardened `createDohResolver().lookupAddress` and `runTlsAudit` so DoH lookup failures surface cleanly and never fall back silently to system DNS (`198.18.0.1`) under `--doh`.
- Marked fake-IP/loopback TLS proxy paths on non-loopback domains as `proxy_unverified` and included `DNS_RESOLVER_UNTRUSTED` / `TLS_PROXY_PATH_WARNING` / `proxy_unverified` in `check --fail-on-error`.
- Stopped swallowing `resolveMx` lookup errors (`MX_DNS_ERROR` / `DNS_RESOLVER_UNTRUSTED`) and aligned `parse-rua` / `report` exit codes on rejected RUF/oversized inputs.

## [1.0.0] - 2026-11-26

- Converted DMARCZero (CLI/core and Cloudflare Email Worker) to 100% Pure Free MIT Open Source.
- Implemented zero-dependency SPF recursion audit (RFC 7208 10-lookup limit), DMARC, DKIM, MTA-STS, TLS-RPT, CAA, TLS trust (`socket.authorized`), streaming RUA `.xml`/`.gz`/`.zip` parsing with strict RUF privacy rejection, and zero-CDN XSS-safe HTML reports.
- Hardened Cloudflare Email Worker with fail-closed `DASHBOARD_ADMIN_TOKEN` + `HttpOnly` HMAC sessions, `ALLOWED_ORIGINS` CORS allowlist, security headers, strict FQDN `MONITORED_DOMAINS` validation, SSRF-protected outbound webhook alerts, and nested MIME / multi-entry ZIP size caps.
