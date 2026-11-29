#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import {
  auditDns,
  createDohResolver,
  DEFAULT_DKIM_SELECTORS,
  isFakeOrLoopbackResolvedIp,
  type DnsResolver
} from './dns-audit.js';
import { auditTls, type TlsAuditResult } from './tls-audit.js';
import { createSnapshot, diffSnapshots, isBaselineSnapshotTrusted, loadSnapshot, saveSnapshot } from './diff.js';
import { parseRuaPath } from './rua-parser.js';
import { generateHtmlReport } from './report-html.js';

export interface CliRuntime {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
  resolver?: DnsResolver;
  color?: boolean;
}

function makeColorizer(enabled: boolean) {
  const wrap = (code: string, text: string) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : text);
  return {
    bold: (s: string) => wrap('1', s),
    dim: (s: string) => wrap('2', s),
    green: (s: string) => wrap('32', s),
    yellow: (s: string) => wrap('33', s),
    red: (s: string) => wrap('31', s),
    cyan: (s: string) => wrap('36', s)
  };
}

function formatTable(headers: string[], rows: string[][]): string[] {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length))
  );
  const padRow = (cols: string[]) =>
    cols.map((c, i) => (c ?? '').padEnd(widths[i] ?? 0)).join('  ');
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  return [padRow(headers), sep, ...rows.map(padRow)];
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | boolean> } {
  const positional: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < args.length; i++) {
    const token = args[i] ?? '';
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        flags.set(token.slice(2, eqIdx), token.slice(eqIdx + 1));
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags.set(key, next);
          i += 1;
        } else {
          flags.set(key, true);
        }
      }
    } else {
      positional.push(token);
    }
  }

  return { positional, flags };
}

export const CLI_VERSION = '1.0.2';

function printHelp(out: (line: string) => void): void {
  out([
    `DMARCZero v${CLI_VERSION} — DNS / DMARC / TLS Anti-Drift Guard & RUA Aggregate Analyzer (MIT)`,
    '',
    'Usage (or run `dmarczero ...` after `npm link`):',
    '  node dist/cli.js check <domain> [--selectors s1,s2] [--port 443] [--no-tls] [--doh [url]] [--fail-on-error] [--json]',
    '  node dist/cli.js snapshot <domain> [--out dmarczero.snapshot.json] [--selectors s1,s2] [--no-tls] [--doh [url]] [--force]',
    '  node dist/cli.js diff <domain> [--snapshot dmarczero.snapshot.json] [--fail-on-drift] [--no-tls] [--doh [url]] [--force] [--json]',
    '  node dist/cli.js parse-rua <file_or_dir> [--json]',
    '  node dist/cli.js report <file_or_dir> [--out dmarc-report.html] [--title "..."] [--footer "..."]',
    '  node dist/cli.js --version | -v'
  ].join('\n'));
}

export async function runCli(argv: string[], runtime?: Partial<CliRuntime>): Promise<number> {
  const stdout = runtime?.stdout ?? ((s: string) => process.stdout.write(`${s}\n`));
  const stderr = runtime?.stderr ?? ((s: string) => process.stderr.write(`${s}\n`));
  const colorEnabled = runtime?.color ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const c = makeColorizer(colorEnabled);

  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp(stdout);
    return 0;
  }
  if (cmd === '-v' || cmd === '--version' || cmd === 'version') {
    stdout(CLI_VERSION);
    return 0;
  }

  const { positional, flags } = parseFlags(rest);
  const asJson = flags.get('json') === true;
  const selectorsArg = typeof flags.get('selectors') === 'string'
    ? String(flags.get('selectors')).split(',').map((s) => s.trim()).filter(Boolean)
    : DEFAULT_DKIM_SELECTORS;
  const skipTls = flags.get('no-tls') === true;
  const failOnError = flags.get('fail-on-error') === true;
  const port = typeof flags.get('port') === 'string' ? Number.parseInt(String(flags.get('port')), 10) : 443;
  const dohFlag = flags.get('doh');
  const useDoh = dohFlag === true || (typeof dohFlag === 'string' && dohFlag.trim().length > 0);
  const resolverOverride = runtime?.resolver ?? (
    dohFlag === true
      ? createDohResolver()
      : typeof dohFlag === 'string' && dohFlag.trim()
        ? createDohResolver({ endpoint: dohFlag.trim() })
        : undefined
  );

  const runTlsAudit = async (domain: string): Promise<TlsAuditResult | null> => {
    if (skipTls) return null;
    if (useDoh) {
      const makeDohTlsError = (reason: string): TlsAuditResult => ({
        host: domain,
        port,
        servername: domain,
        remoteAddress: null,
        checkedAt: new Date().toISOString(),
        reachable: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        serialNumber: null,
        fingerprint256: null,
        issuerChain: [],
        status: 'error',
        error: `DoH address lookup failed for ${domain}: ${reason} (system DNS fallback disabled under --doh)`
      });
      if (!resolverOverride?.lookupAddress) {
        return makeDohTlsError('resolver does not support A address lookup');
      }
      try {
        const dohIp = await resolverOverride.lookupAddress(domain);
        if (!dohIp) {
          return makeDohTlsError('no A record returned');
        }
        return auditTls(domain, { port, servername: domain, connectHost: dohIp });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        return makeDohTlsError(msg);
      }
    }
    return auditTls(domain, { port });
  };

  const colorStatus = (status: string): string => {
    const u = status.toUpperCase();
    if (u === 'OK' || u === 'PASS') return c.green(u);
    if (u === 'WARN' || u === 'WARNING') return c.yellow(u);
    return c.red(u);
  };

  try {
    if (cmd === 'check') {
      const domain = positional[0];
      if (!domain) {
        stderr('Error: missing <domain> argument for check');
        return 2;
      }
      const dns = await auditDns(domain, {
        selectors: selectorsArg,
        resolver: resolverOverride,
        probeSystemResolver: useDoh && !runtime?.resolver
      });
      const tls = await runTlsAudit(domain);

      if (
        tls?.reachable &&
        tls.remoteAddress &&
        domain.toLowerCase() !== 'localhost' &&
        !domain.startsWith('127.') &&
        isFakeOrLoopbackResolvedIp(tls.remoteAddress)
      ) {
        dns.findings.push({
          code: 'TLS_PROXY_PATH_WARNING',
          severity: 'warn',
          message: `TLS connected to ${tls.remoteAddress} (fake-IP / loopback proxy range); result may reflect a proxy path`
        });
      }

      if (asJson) {
        stdout(JSON.stringify({ dns, tls }, null, 2));
      } else {
        const formatSpfLine = () => {
          if (dns.spf.present) return `${dns.spf.lookupCount}/${dns.spf.maxLookups} lookups (${colorStatus(dns.spf.status)})`;
          if (dns.spf.resolutionStatus === 'untrusted') return c.yellow('UNCONFIRMED (DNS_RESOLVER_UNTRUSTED — retry with --doh)');
          if (dns.spf.lookupError) return c.red(`RESOLVER ERROR (${dns.spf.lookupError.code}: ${dns.spf.lookupError.message})`);
          if (dns.spf.resolutionStatus === 'nxdomain') return c.red('NXDOMAIN (domain not found)');
          return c.red('MISSING');
        };
        const formatDmarcLine = () => {
          if (dns.dmarc.present) return `p=${dns.dmarc.policy ?? 'invalid'} pct=${dns.dmarc.pct}% (${colorStatus(dns.dmarc.status)})`;
          if (dns.dmarc.resolutionStatus === 'untrusted') return c.yellow('UNCONFIRMED (DNS_RESOLVER_UNTRUSTED — retry with --doh)');
          if (dns.dmarc.lookupError) return c.red(`RESOLVER ERROR (${dns.dmarc.lookupError.code}: ${dns.dmarc.lookupError.message})`);
          if (dns.dmarc.resolutionStatus === 'nxdomain') return c.red('MISSING (NXDOMAIN)');
          return c.red('MISSING');
        };
        stdout(c.bold(`DMARCZero Audit: ${dns.domain} (Score: ${dns.score}/100)`));
        stdout(`  SPF:   ${formatSpfLine()}`);
        stdout(`  DMARC: ${formatDmarcLine()}`);
        const activeDkim = dns.dkim.filter((d) => d.present);
        stdout(`  DKIM:  ${activeDkim.length > 0 ? activeDkim.map((d) => (d.revoked ? `${d.selector}(revoked)` : `${d.selector}(${d.keyBits ?? '?'}b)`)).join(', ') : c.yellow('none found')}`);
        const stsLabel = dns.mtaSts.present ? c.green('present') : dns.mtaSts.lookupError ? c.red(`error (${dns.mtaSts.lookupError.code})`) : dns.mtaSts.resolutionStatus === 'untrusted' ? c.yellow('unconfirmed') : c.yellow('missing');
        const rptLabel = dns.tlsRpt.present ? c.green('present') : dns.tlsRpt.lookupError ? c.red(`error (${dns.tlsRpt.lookupError.code})`) : dns.tlsRpt.resolutionStatus === 'untrusted' ? c.yellow('unconfirmed') : c.yellow('missing');
        const caaLabel = dns.caa.present ? c.green(`${dns.caa.records.length} record(s)`) : dns.caa.lookupError ? c.red(`error (${dns.caa.lookupError.code})`) : dns.caa.resolutionStatus === 'untrusted' ? c.yellow('unconfirmed') : c.yellow('missing');
        stdout(`  STS:   ${stsLabel} | TLS-RPT: ${rptLabel} | CAA: ${caaLabel}`);
        if (tls) {
          if (tls.reachable) {
            const viaStr = tls.remoteAddress ? ` via ${tls.remoteAddress}` : '';
            if (tls.status === 'proxy_unverified') {
              const trustStr = c.yellow('UNTRUSTED PROXY PATH (fake-IP / loopback)');
              stdout(`  TLS:   ${tls.daysRemaining}d remaining, ${trustStr}${viaStr} (${c.yellow('PROXY_UNVERIFIED')})`);
            } else {
              const trustStr = tls.authorized
                ? c.green('trusted')
                : c.red(`UNTRUSTED: ${tls.authorizationError ?? 'verification failed'}`);
              stdout(`  TLS:   ${tls.daysRemaining}d remaining, ${trustStr}${viaStr} (${colorStatus(tls.status)})`);
            }
          } else {
            stdout(`  TLS:   ${c.red(`ERROR: ${tls.error ?? 'unreachable'}`)}`);
          }
        }
        if (dns.findings.length > 0) {
          stdout('  Findings:');
          for (const f of dns.findings) {
            stdout(`    - [${colorStatus(f.severity)}] ${f.code}: ${f.message}`);
          }
        }
      }
      const hasErrorFinding = dns.findings.some(
        (f) =>
          f.severity === 'error' ||
          f.code === 'DNS_RESOLVER_UNTRUSTED' ||
          f.code === 'TLS_PROXY_PATH_WARNING'
      );
      const hasTlsFailure = tls
        ? tls.status === 'error' ||
          tls.status === 'expired' ||
          tls.status === 'critical' ||
          tls.status === 'proxy_unverified'
        : false;
      return failOnError && (hasErrorFinding || hasTlsFailure) ? 1 : 0;
    }

    if (cmd === 'snapshot') {
      const domain = positional[0];
      if (!domain) {
        stderr('Error: missing <domain> argument for snapshot');
        return 2;
      }
      const outPath = typeof flags.get('out') === 'string' ? String(flags.get('out')) : 'dmarczero.snapshot.json';
      const force = flags.get('force') === true;
      const dns = await auditDns(domain, {
        selectors: selectorsArg,
        resolver: resolverOverride,
        probeSystemResolver: useDoh && !runtime?.resolver
      });
      const tls = await runTlsAudit(domain);
      const snap = createSnapshot(dns, tls);
      if (snap.trustedResolver === false && !force) {
        const reason = dns.resolverAnomalies.join('; ') || 'DNS resolver or TLS proxy-path anomaly detected';
        stderr(`Error: refusing to save untrusted snapshot for ${dns.domain} (${reason}); retry with --doh or override with --force`);
        return 2;
      }
      await saveSnapshot(outPath, snap);
      if (snap.trustedResolver === false) {
        stderr(`Warning: saved untrusted snapshot for ${dns.domain} with --force (diff will refuse untrusted baselines)`);
      }
      stdout(c.green(`Saved snapshot for ${dns.domain} to ${outPath}`));
      return 0;
    }

    if (cmd === 'diff') {
      const domain = positional[0];
      if (!domain) {
        stderr('Error: missing <domain> argument for diff');
        return 2;
      }
      const snapPath = typeof flags.get('snapshot') === 'string' ? String(flags.get('snapshot')) : 'dmarczero.snapshot.json';
      const failOnDrift = flags.get('fail-on-drift') === true;
      const force = flags.get('force') === true;
      const baseline = await loadSnapshot(snapPath);
      if (!isBaselineSnapshotTrusted(baseline)) {
        const baselineIssue =
          baseline.trustedResolver === false
            ? 'was recorded with an untrusted resolver/proxy path'
            : 'is a legacy snapshot missing trustedResolver verification';
        if (!force) {
          stderr(`Error: baseline snapshot ${snapPath} for ${baseline.domain} ${baselineIssue}; diff aborted (re-create baseline with --doh or override with --force)`);
          if (asJson) {
            stdout(JSON.stringify({
              domain: baseline.domain,
              untrusted: true,
              error: baseline.trustedResolver === false ? 'UNTRUSTED_BASELINE_SNAPSHOT' : 'LEGACY_BASELINE_SNAPSHOT'
            }, null, 2));
          }
          return 2;
        }
        stderr(`Warning: proceeding with --force against baseline snapshot ${snapPath} (${baselineIssue})`);
      }

      const dns = await auditDns(domain, {
        selectors: selectorsArg,
        resolver: resolverOverride,
        probeSystemResolver: useDoh && !runtime?.resolver
      });

      const resolverUntrusted =
        dns.findings.some((f) => f.code === 'DNS_RESOLVER_UNTRUSTED') ||
        (!useDoh && dns.resolverAnomalies.length > 0) ||
        Boolean(dns.spf.lookupError && dns.dmarc.lookupError);
      if (resolverUntrusted) {
        const reason = dns.resolverAnomalies.join('; ') || 'DNS resolver anomaly detected';
        stderr(`Error: DNS resolver untrusted for ${dns.domain} (${reason}); diff aborted (retry with --doh)`);
        if (asJson) {
          stdout(JSON.stringify({ domain: dns.domain, untrusted: true, error: 'DNS_RESOLVER_UNTRUSTED', resolverAnomalies: dns.resolverAnomalies }, null, 2));
        }
        return 2;
      }

      const tls = await runTlsAudit(domain);
      const current = createSnapshot(dns, tls);
      if (current.trustedResolver === false) {
        stderr(`Error: TLS proxy path untrusted for ${dns.domain}; diff aborted (retry with --doh)`);
        if (asJson) {
          stdout(JSON.stringify({ domain: dns.domain, untrusted: true, error: 'TLS_PROXY_PATH_WARNING', remoteAddress: tls?.remoteAddress ?? null }, null, 2));
        }
        return 2;
      }
      const drift = diffSnapshots(baseline, current, { force });

      if (asJson) {
        stdout(JSON.stringify(drift, null, 2));
      } else if (!drift.hasDrift) {
        stdout(c.green(`No drift detected for ${drift.domain}`));
      } else {
        stdout(c.red(`DRIFT DETECTED for ${drift.domain} (${drift.changes.length} change(s)):`));
        for (const ch of drift.changes) {
          stdout(`  - [${colorStatus(ch.severity)}] ${ch.field}: ${ch.message}`);
          stdout(`      before: ${ch.before}`);
          stdout(`      after:  ${ch.after}`);
        }
      }
      return failOnDrift && drift.hasDrift ? 1 : 0;
    }

    if (cmd === 'parse-rua') {
      const target = positional[0];
      if (!target) {
        stderr('Error: missing <file_or_dir> argument for parse-rua');
        return 2;
      }
      const result = await parseRuaPath(target);
      if (asJson) {
        stdout(JSON.stringify(result, null, 2));
      } else {
        const rateStr = result.passRate >= 95
          ? c.green(`${result.passRate}%`)
          : result.passRate >= 80
            ? c.yellow(`${result.passRate}%`)
            : c.red(`${result.passRate}%`);
        stdout(c.bold(`DMARCZero RUA Summary (${result.reports.length} report(s), ${result.rejectedFiles.length} rejected)`));
        stdout(`  Total Messages: ${result.totalMessages} | DMARC Pass: ${c.green(String(result.dmarcPass))} (${rateStr}) | Fail: ${result.dmarcFail > 0 ? c.red(String(result.dmarcFail)) : '0'}`);
        const allSources = result.reports.flatMap((r) => r.sources);
        if (allSources.length > 0) {
          stdout('');
          const tableLines = formatTable(
            ['Source IP', 'Provider', 'Header-From', 'Total', 'Pass', 'Fail', 'Risk'],
            allSources.map((s) => [
              s.sourceIp,
              s.provider,
              s.headerFrom,
              String(s.totalCount),
              String(s.dmarcPass),
              String(s.dmarcFail),
              s.suspicious ? 'SUSPICIOUS' : 'OK'
            ])
          );
          for (const line of tableLines) {
            stdout(`  ${line.endsWith('SUSPICIOUS') ? c.red(line) : line}`);
          }
        }
        if (result.rejectedFiles.length > 0) {
          stdout('');
          stdout(c.yellow('  Rejected Files (Privacy / Safety Firewall):'));
          for (const rf of result.rejectedFiles) {
            stdout(`    - ${rf.file}: ${rf.reason}`);
          }
        }
      }
      return result.rejectedFiles.length > 0 ? 1 : 0;
    }

    if (cmd === 'report') {
      const target = positional[0];
      if (!target) {
        stderr('Error: missing <file_or_dir> argument for report');
        return 2;
      }
      const outPath = typeof flags.get('out') === 'string' ? String(flags.get('out')) : 'dmarc-report.html';
      const title = typeof flags.get('title') === 'string' ? String(flags.get('title')) : undefined;
      const footerText = typeof flags.get('footer') === 'string' ? String(flags.get('footer')) : undefined;
      const rua = await parseRuaPath(target);
      if (rua.reports.length === 0 && rua.rejectedFiles.length > 0) {
        stderr(`Error: all input files were rejected (${rua.rejectedFiles.length} rejected, 0 RUA reports)`);
        return 1;
      }
      const html = generateHtmlReport({ rua, title, footerText });
      await writeFile(outPath, html, 'utf8');
      stdout(c.green(`Generated zero-CDN HTML report at ${outPath}`));
      return 0;
    }

    stderr(`Unknown command: ${cmd}`);
    return 2;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}`);
    return 1;
  }
}

function isExecutedDirectly(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
