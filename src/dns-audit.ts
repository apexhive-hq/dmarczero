import { promises as dns } from 'node:dns';
import { createPublicKey } from 'node:crypto';

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface CaaRecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
}

export interface DnsResolver {
  resolveTxt(hostname: string): Promise<string[][]>;
  resolveMx(hostname: string): Promise<MxRecord[]>;
  resolveCaa(hostname: string): Promise<CaaRecord[]>;
  lookupAddress?(hostname: string): Promise<string | null>;
}

export type Severity = 'ok' | 'warn' | 'error';
export type DnsResolutionStatus = 'ok' | 'missing' | 'nxdomain' | 'resolver_error' | 'untrusted';

export interface DnsLookupError {
  code: string;
  message: string;
}

export interface AuditFinding {
  code: string;
  severity: Severity;
  message: string;
}

export interface SpfLookupNode {
  domain: string;
  mechanism: string;
  record: string | null;
  children: SpfLookupNode[];
  loop?: boolean;
  error?: string;
}

export interface SpfAuditResult {
  present: boolean;
  record: string | null;
  multipleRecords: boolean;
  lookupCount: number;
  maxLookups: number;
  status: Severity;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
  allQualifier: string | null;
  loops: string[];
  tree: SpfLookupNode | null;
  findings: AuditFinding[];
}

export interface DmarcAuditResult {
  present: boolean;
  record: string | null;
  validVersion: boolean;
  policy: 'none' | 'quarantine' | 'reject' | null;
  subdomainPolicy: 'none' | 'quarantine' | 'reject' | null;
  pct: number;
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  rua: string[];
  ruf: string[];
  status: Severity;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
  findings: AuditFinding[];
}

export interface DkimSelectorResult {
  selector: string;
  host: string;
  present: boolean;
  record: string | null;
  keyType: string | null;
  keyBits: number | null;
  revoked: boolean;
  status: Severity;
  findings: AuditFinding[];
}

export interface MtaStsResult {
  present: boolean;
  record: string | null;
  id: string | null;
  status: Severity;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
}

export interface TlsRptResult {
  present: boolean;
  record: string | null;
  rua: string[];
  status: Severity;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
}

export interface CaaAuditResult {
  present: boolean;
  records: CaaRecord[];
  status: Severity;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
}

export interface MxAuditResult {
  present: boolean;
  resolutionStatus: DnsResolutionStatus;
  lookupError: DnsLookupError | null;
}

export interface DnsAuditReport {
  domain: string;
  auditedAt: string;
  mx: MxRecord[];
  mxAudit: MxAuditResult;
  spf: SpfAuditResult;
  dmarc: DmarcAuditResult;
  dkim: DkimSelectorResult[];
  mtaSts: MtaStsResult;
  tlsRpt: TlsRptResult;
  caa: CaaAuditResult;
  score: number;
  resolverAnomalies: string[];
  findings: AuditFinding[];
}

export interface DnsAuditOptions {
  selectors?: string[];
  resolver?: DnsResolver;
  timeoutMs?: number;
  maxSpfDepth?: number;
  probeSystemResolver?: boolean;
  systemLookupAddress?: (hostname: string) => Promise<string | null>;
}

export const DEFAULT_DKIM_SELECTORS = [
  'google',
  'selector1',
  'selector2',
  's1',
  's2',
  'default',
  'k1'
];

export interface DohResolverOptions {
  endpoint?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export const DEFAULT_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

function createDefaultResolver(): DnsResolver {
  return {
    resolveTxt: (hostname: string) => dns.resolveTxt(hostname),
    resolveMx: (hostname: string) => dns.resolveMx(hostname),
    resolveCaa: (hostname: string) => dns.resolveCaa(hostname) as Promise<CaaRecord[]>,
    lookupAddress: (hostname: string) => dns.lookup(hostname).then((r) => r.address).catch(() => null)
  };
}

function makeDnsCodedError(code: string, message: string): Error & { code: string } {
  const err = new Error(message) as Error & { code: string };
  err.code = code;
  return err;
}

function parseDohTxtChunks(rawData: string): string[] {
  const chunks: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(rawData)) !== null) {
    chunks.push((m[1] ?? '').replace(/\\(.)/g, '$1'));
  }
  if (chunks.length > 0) return chunks;
  return [rawData.replace(/^"|"$/g, '')];
}

function parseDohCaaRecord(rawData: string): CaaRecord | null {
  const m = /^(\d+)\s+(issue|issuewild|iodef)\s+"([^"]*)"/i.exec(rawData.trim());
  if (!m) return null;
  const critical = Number.parseInt(m[1] ?? '0', 10) || 0;
  const tag = (m[2] ?? '').toLowerCase();
  const val = m[3] ?? '';
  if (tag === 'issue') return { critical, issue: val };
  if (tag === 'issuewild') return { critical, issuewild: val };
  if (tag === 'iodef') return { critical, iodef: val };
  return null;
}

/**
 * Zero-dependency DNS-over-HTTPS (DoH) resolver using Node's built-in fetch().
 * Useful behind proxied or fake-IP system DNS resolvers where UDP/stub TXT queries fail.
 */
export function createDohResolver(options: DohResolverOptions = {}): DnsResolver {
  const endpoint = options.endpoint ?? DEFAULT_DOH_ENDPOINT;
  const parsedEndpoint = new URL(endpoint);
  if (parsedEndpoint.protocol !== 'https:') {
    throw new Error(`DoH endpoint must use HTTPS: ${endpoint}`);
  }
  const timeoutMs = options.timeoutMs ?? 5000;
  const fetchImpl = options.fetchFn ?? fetch;

  async function query(hostname: string, type: 'TXT' | 'MX' | 'CAA', typeCode: number): Promise<string[]> {
    const url = `${endpoint}?name=${encodeURIComponent(hostname)}&type=${type}`;
    let resp: Response;
    try {
      resp = await fetchImpl(url, {
        headers: { accept: 'application/dns-json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs)
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      throw makeDnsCodedError('EDOH_NETWORK', `DoH query failed for ${type} ${hostname}: ${msg}`);
    }

    if (resp.status >= 300 && resp.status < 400) {
      throw makeDnsCodedError('EDOH_REDIRECT', `Blocked redirect from DoH endpoint (HTTP ${resp.status})`);
    }
    if (!resp.ok) {
      throw makeDnsCodedError('EDOH_HTTP', `DoH HTTP ${resp.status} for ${type} ${hostname}`);
    }

    const body = (await resp.json()) as {
      Status?: number;
      Answer?: Array<{ type?: number; data?: string }>;
    };

    if (body.Status === 3) {
      throw makeDnsCodedError('NXDOMAIN', `queryTxt NXDOMAIN ${hostname}`);
    }
    if (body.Status === 2) {
      throw makeDnsCodedError('ESERVFAIL', `queryTxt ESERVFAIL ${hostname}`);
    }
    if (body.Status === 5) {
      throw makeDnsCodedError('EREFUSED', `queryTxt EREFUSED ${hostname}`);
    }
    if (typeof body.Status === 'number' && body.Status !== 0) {
      throw makeDnsCodedError(`EDOH_STATUS_${body.Status}`, `DoH status ${body.Status} for ${type} ${hostname}`);
    }

    const answers = (body.Answer ?? [])
      .filter((a) => a.type === undefined || a.type === typeCode)
      .map((a) => a.data ?? '')
      .filter(Boolean);

    if (answers.length === 0) {
      throw makeDnsCodedError('ENODATA', `query${type} ENODATA ${hostname}`);
    }
    return answers;
  }

  return {
    async resolveTxt(hostname: string): Promise<string[][]> {
      const raw = await query(hostname, 'TXT', 16);
      return raw.map(parseDohTxtChunks);
    },
    async resolveMx(hostname: string): Promise<MxRecord[]> {
      const raw = await query(hostname, 'MX', 15);
      const out: MxRecord[] = [];
      for (const item of raw) {
        const m = /^(\d+)\s+(\S+)$/.exec(item.trim());
        if (!m) continue;
        out.push({
          priority: Number.parseInt(m[1] ?? '0', 10) || 0,
          exchange: (m[2] ?? '').replace(/\.$/, '')
        });
      }
      return out;
    },
    async resolveCaa(hostname: string): Promise<CaaRecord[]> {
      const raw = await query(hostname, 'CAA', 257);
      return raw.map(parseDohCaaRecord).filter((r): r is CaaRecord => r !== null);
    },
    async lookupAddress(hostname: string): Promise<string | null> {
      const url = `${endpoint}?name=${encodeURIComponent(hostname)}&type=A`;
      let resp: Response;
      try {
        resp = await fetchImpl(url, {
          headers: { accept: 'application/dns-json' },
          redirect: 'manual',
          signal: AbortSignal.timeout(timeoutMs)
        });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        throw makeDnsCodedError('EDOH_NETWORK', `DoH A lookup failed for ${hostname}: ${msg}`);
      }
      if (resp.status >= 300 && resp.status < 400) {
        throw makeDnsCodedError('EDOH_REDIRECT', `Blocked redirect from DoH endpoint (HTTP ${resp.status})`);
      }
      if (!resp.ok) {
        throw makeDnsCodedError('EDOH_HTTP', `DoH HTTP ${resp.status} for A ${hostname}`);
      }
      const body = (await resp.json()) as {
        Status?: number;
        Answer?: Array<{ type?: number; data?: string }>;
      };
      if (body.Status === 3) {
        throw makeDnsCodedError('NXDOMAIN', `queryA NXDOMAIN ${hostname}`);
      }
      if (body.Status === 2) {
        throw makeDnsCodedError('ESERVFAIL', `queryA ESERVFAIL ${hostname}`);
      }
      if (body.Status === 5) {
        throw makeDnsCodedError('EREFUSED', `queryA EREFUSED ${hostname}`);
      }
      if (typeof body.Status === 'number' && body.Status !== 0) {
        throw makeDnsCodedError(`EDOH_STATUS_${body.Status}`, `DoH status ${body.Status} for A ${hostname}`);
      }
      const a = (body.Answer ?? []).find((x) => x.type === 1 && x.data);
      return a?.data ?? null;
    }
  };
}

function classifyDnsError(err: unknown): { isAbsent: boolean; resolutionStatus: DnsResolutionStatus; error: DnsLookupError } {
  const code = String((err as { code?: string })?.code ?? '').toUpperCase();
  const msg = err instanceof Error ? err.message : String(err);
  if (code === 'ENODATA') {
    return { isAbsent: true, resolutionStatus: 'missing', error: { code, message: msg } };
  }
  if (code === 'ENOTFOUND' || code === 'NXDOMAIN') {
    return { isAbsent: true, resolutionStatus: 'nxdomain', error: { code, message: msg } };
  }
  const normalizedCode = code || (/timeout/i.test(msg) ? 'ETIMEOUT' : 'DNS_ERROR');
  return { isAbsent: false, resolutionStatus: 'resolver_error', error: { code: normalizedCode, message: msg } };
}

export function isFakeOrLoopbackResolvedIp(ip: string | null): boolean {
  if (!ip) return false;
  const clean = ip.trim().toLowerCase();
  if (clean === '::1' || clean === '0.0.0.0') return true;
  if (clean.startsWith('127.')) return true;
  // 198.18.0.0/15 (RFC 2544 benchmark / common Clash/Mihomo fake-IP TUN range)
  const m = /^198\.(18|19)\.\d{1,3}\.\d{1,3}$/.exec(clean);
  if (m) return true;
  return false;
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(makeDnsCodedError('ETIMEOUT', `DNS timeout after ${timeoutMs}ms (${label})`));
        }, timeoutMs);
      })
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function safeResolveTxt(
  resolver: DnsResolver,
  host: string,
  timeoutMs: number
): Promise<{ records: string[]; resolutionStatus: DnsResolutionStatus; lookupError: DnsLookupError | null }> {
  try {
    const chunks = await withTimeout(resolver.resolveTxt(host), timeoutMs, `TXT ${host}`);
    return {
      records: chunks.map((parts) => parts.join('')),
      resolutionStatus: 'ok',
      lookupError: null
    };
  } catch (err: unknown) {
    const info = classifyDnsError(err);
    if (info.isAbsent) {
      return { records: [], resolutionStatus: info.resolutionStatus, lookupError: null };
    }
    throw err;
  }
}

function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, '');
}

export async function auditSpf(
  domain: string,
  resolver: DnsResolver,
  timeoutMs = 5000,
  maxDepth = 15
): Promise<SpfAuditResult> {
  const normalized = normalizeDomain(domain);
  const findings: AuditFinding[] = [];
  const loops: string[] = [];
  let lookupCount = 0;

  let rootTxt: string[] = [];
  let rootResolutionStatus: DnsResolutionStatus = 'ok';
  try {
    const res = await safeResolveTxt(resolver, normalized, timeoutMs);
    rootTxt = res.records;
    rootResolutionStatus = res.resolutionStatus;
  } catch (err: unknown) {
    const info = classifyDnsError(err);
    findings.push({
      code: 'SPF_DNS_ERROR',
      severity: 'error',
      message: `DNS resolver error querying SPF TXT for ${normalized} (${info.error.code}): ${info.error.message}`
    });
    return {
      present: false,
      record: null,
      multipleRecords: false,
      lookupCount: 0,
      maxLookups: 10,
      status: 'error',
      resolutionStatus: 'resolver_error',
      lookupError: info.error,
      allQualifier: null,
      loops,
      tree: null,
      findings
    };
  }

  const spfRecords = rootTxt.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (spfRecords.length === 0) {
    const missingStatus: DnsResolutionStatus = rootResolutionStatus === 'nxdomain' ? 'nxdomain' : 'missing';
    findings.push({
      code: 'SPF_MISSING',
      severity: 'error',
      message:
        missingStatus === 'nxdomain'
          ? `Domain ${normalized} returned NXDOMAIN/ENOTFOUND when querying SPF`
          : `No SPF (v=spf1) TXT record found for ${normalized}`
    });
    return {
      present: false,
      record: null,
      multipleRecords: false,
      lookupCount: 0,
      maxLookups: 10,
      status: 'error',
      resolutionStatus: missingStatus,
      lookupError: null,
      allQualifier: null,
      loops,
      tree: null,
      findings
    };
  }

  const multipleRecords = spfRecords.length > 1;
  if (multipleRecords) {
    findings.push({
      code: 'SPF_MULTIPLE',
      severity: 'error',
      message: `Found ${spfRecords.length} SPF records on ${normalized} (RFC 7208 allows only 1)`
    });
  }

  const rootRecord = spfRecords[0] ?? null;
  let allQualifier: string | null = null;

  const walk = async (
    targetDomain: string,
    mechanismLabel: string,
    ancestors: Set<string>,
    depth: number,
    knownRecord?: string
  ): Promise<SpfLookupNode> => {
    const normTarget = normalizeDomain(targetDomain);
    if (ancestors.has(normTarget)) {
      loops.push(normTarget);
      findings.push({
        code: 'SPF_LOOP',
        severity: 'error',
        message: `Circular SPF reference detected involving ${normTarget}`
      });
      return { domain: normTarget, mechanism: mechanismLabel, record: null, children: [], loop: true };
    }

    if (depth > maxDepth) {
      findings.push({
        code: 'SPF_MAX_DEPTH',
        severity: 'error',
        message: `SPF recursion exceeded maximum depth (${maxDepth}) at ${normTarget}`
      });
      return { domain: normTarget, mechanism: mechanismLabel, record: null, children: [], error: 'Max depth exceeded' };
    }

    let record = knownRecord ?? null;
    if (record === null) {
      try {
        const res = await safeResolveTxt(resolver, normTarget, timeoutMs);
        const matches = res.records.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
        if (matches.length > 1) {
          findings.push({
            code: 'SPF_CHILD_MULTIPLE',
            severity: 'error',
            message: `Included SPF domain ${normTarget} has ${matches.length} SPF records`
          });
        }
        record = matches[0] ?? null;
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        findings.push({ code: 'SPF_LOOKUP_ERROR', severity: 'error', message: `SPF lookup error on ${normTarget}: ${msg}` });
        return { domain: normTarget, mechanism: mechanismLabel, record: null, children: [], error: msg };
      }
    }

    const node: SpfLookupNode = { domain: normTarget, mechanism: mechanismLabel, record, children: [] };
    if (!record) {
      findings.push({
        code: 'SPF_INCLUDE_MISSING',
        severity: 'warn',
        message: `No SPF record found at referenced domain ${normTarget}`
      });
      return node;
    }

    const nextAncestors = new Set(ancestors);
    nextAncestors.add(normTarget);

    const tokens = record.trim().split(/\s+/).slice(1);
    const hasAllMechanism = tokens.some((t) => /^[+\-~?]?all$/i.test(t));
    for (const rawToken of tokens) {
      if (!rawToken) continue;
      const qualifierMatch = /^([+\-~?])?(.*)$/.exec(rawToken);
      const qualifier = qualifierMatch?.[1] ?? '+';
      const body = (qualifierMatch?.[2] ?? rawToken).toLowerCase();

      if (body === 'all') {
        if (depth === 0) {
          allQualifier = `${qualifier}all`;
          if (qualifier === '+') {
            findings.push({
              code: 'SPF_PLUS_ALL',
              severity: 'error',
              message: `SPF ends with +all on ${normTarget}, allowing any IP to send mail`
            });
          } else if (qualifier === '?') {
            findings.push({
              code: 'SPF_NEUTRAL_ALL',
              severity: 'warn',
              message: `SPF ends with ?all (neutral) on ${normTarget}; prefer ~all or -all`
            });
          }
        }
        continue;
      }

      if (body.startsWith('ip4:') || body.startsWith('ip6:') || body.startsWith('exp=')) {
        continue;
      }

      if (body.startsWith('include:')) {
        const incDomain = body.slice('include:'.length);
        lookupCount += 1;
        if (incDomain) {
          const child = await walk(incDomain, rawToken, nextAncestors, depth + 1);
          node.children.push(child);
        }
      } else if (body.startsWith('redirect=')) {
        if (hasAllMechanism) {
          // RFC 7208 Section 6.1: redirect modifier MUST be ignored if an "all" mechanism is present
          continue;
        }
        const redirDomain = body.slice('redirect='.length);
        lookupCount += 1;
        if (redirDomain) {
          const child = await walk(redirDomain, rawToken, nextAncestors, depth + 1);
          node.children.push(child);
        }
      } else if (
        body === 'a' || body.startsWith('a:') || body.startsWith('a/') ||
        body === 'mx' || body.startsWith('mx:') || body.startsWith('mx/') ||
        body === 'ptr' || body.startsWith('ptr:') ||
        body.startsWith('exists:')
      ) {
        lookupCount += 1;
        if (body === 'ptr' || body.startsWith('ptr:')) {
          findings.push({
            code: 'SPF_PTR_DEPRECATED',
            severity: 'warn',
            message: `SPF uses deprecated ptr mechanism on ${normTarget}`
          });
        }
      }
    }

    return node;
  };

  const tree = await walk(normalized, 'root', new Set<string>(), 0, rootRecord ?? undefined);

  if (lookupCount > 10) {
    findings.push({
      code: 'SPF_LOOKUP_EXCEEDED',
      severity: 'error',
      message: `SPF requires ${lookupCount}/10 DNS lookups (exceeds RFC 7208 limit of 10 — PermError risk)`
    });
  } else if (lookupCount >= 9) {
    findings.push({
      code: 'SPF_LOOKUP_NEAR_LIMIT',
      severity: 'warn',
      message: `SPF uses ${lookupCount}/10 DNS lookups (at 9–10 ceiling — high risk of exceeding limit)`
    });
  }

  const status: Severity = findings.some((f) => f.severity === 'error')
    ? 'error'
    : findings.some((f) => f.severity === 'warn')
      ? 'warn'
      : 'ok';

  return {
    present: true,
    record: rootRecord,
    multipleRecords,
    lookupCount,
    maxLookups: 10,
    status,
    resolutionStatus: 'ok',
    lookupError: null,
    allQualifier,
    loops,
    tree,
    findings
  };
}

export async function auditDmarc(
  domain: string,
  resolver: DnsResolver,
  timeoutMs = 5000
): Promise<DmarcAuditResult> {
  const normalized = normalizeDomain(domain);
  const host = `_dmarc.${normalized}`;
  const findings: AuditFinding[] = [];

  let txts: string[] = [];
  let dmarcResolutionStatus: DnsResolutionStatus = 'ok';
  try {
    const res = await safeResolveTxt(resolver, host, timeoutMs);
    txts = res.records;
    dmarcResolutionStatus = res.resolutionStatus;
  } catch (err: unknown) {
    const info = classifyDnsError(err);
    findings.push({
      code: 'DMARC_DNS_ERROR',
      severity: 'error',
      message: `DNS resolver error querying DMARC TXT for ${host} (${info.error.code}): ${info.error.message}`
    });
    return {
      present: false,
      record: null,
      validVersion: false,
      policy: null,
      subdomainPolicy: null,
      pct: 100,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      status: 'error',
      resolutionStatus: 'resolver_error',
      lookupError: info.error,
      findings
    };
  }

  const dmarcRecords = txts.filter((r) => /^v=DMARC1(\s*;|$)/i.test(r.trim()));
  if (dmarcRecords.length === 0) {
    const missingStatus: DnsResolutionStatus = dmarcResolutionStatus === 'nxdomain' ? 'nxdomain' : 'missing';
    findings.push({
      code: 'DMARC_MISSING',
      severity: 'error',
      message:
        missingStatus === 'nxdomain'
          ? `DMARC host ${host} returned NXDOMAIN/ENOTFOUND`
          : `No DMARC record (v=DMARC1) found at ${host}`
    });
    return {
      present: false,
      record: null,
      validVersion: false,
      policy: null,
      subdomainPolicy: null,
      pct: 100,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      status: 'error',
      resolutionStatus: missingStatus,
      lookupError: null,
      findings
    };
  }

  if (dmarcRecords.length > 1) {
    findings.push({
      code: 'DMARC_MULTIPLE',
      severity: 'error',
      message: `Found ${dmarcRecords.length} DMARC records at ${host} (only 1 is permitted)`
    });
  }

  const record = dmarcRecords[0] ?? '';
  const tags = new Map<string, string>();
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();
    tags.set(key, val);
  }

  const validVersion = tags.get('v') === 'DMARC1';
  if (!validVersion) {
    findings.push({ code: 'DMARC_INVALID_VERSION', severity: 'error', message: `Invalid DMARC version tag at ${host}` });
  }

  const rawP = tags.get('p')?.toLowerCase();
  const policy = rawP === 'none' || rawP === 'quarantine' || rawP === 'reject' ? rawP : null;
  if (!policy) {
    findings.push({ code: 'DMARC_INVALID_POLICY', severity: 'error', message: `Missing or invalid DMARC policy (p=) at ${host}` });
  } else if (policy === 'none') {
    findings.push({
      code: 'DMARC_POLICY_NONE',
      severity: 'warn',
      message: `DMARC policy is p=none (monitoring only); consider moving to quarantine or reject`
    });
  }

  const rawSp = tags.get('sp')?.toLowerCase();
  const subdomainPolicy = rawSp === 'none' || rawSp === 'quarantine' || rawSp === 'reject' ? rawSp : null;

  const rawPct = tags.get('pct');
  const parsedPct = rawPct !== undefined ? Number.parseInt(rawPct, 10) : 100;
  const pct = Number.isFinite(parsedPct) && parsedPct >= 0 && parsedPct <= 100 ? parsedPct : 100;
  if (rawPct !== undefined && (!Number.isFinite(parsedPct) || parsedPct < 0 || parsedPct > 100)) {
    findings.push({ code: 'DMARC_INVALID_PCT', severity: 'warn', message: `Invalid DMARC pct=${rawPct}` });
  } else if (pct < 100) {
    findings.push({ code: 'DMARC_PARTIAL_PCT', severity: 'warn', message: `DMARC pct=${pct}% (not applied to 100% of mail)` });
  }

  const adkim: 'r' | 's' = tags.get('adkim')?.toLowerCase() === 's' ? 's' : 'r';
  const aspf: 'r' | 's' = tags.get('aspf')?.toLowerCase() === 's' ? 's' : 'r';

  const rua = (tags.get('rua') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (tags.get('ruf') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (rua.length === 0) {
    findings.push({
      code: 'DMARC_NO_RUA',
      severity: 'warn',
      message: `DMARC record has no rua= aggregate report destination`
    });
  }
  if (ruf.length > 0) {
    findings.push({
      code: 'DMARC_RUF_PRIVACY_NOTE',
      severity: 'warn',
      message: `DMARC record enables ruf= forensic reports (contains PII; DMARCZero strictly rejects RUF ingestion)`
    });
  }

  const status: Severity = findings.some((f) => f.severity === 'error')
    ? 'error'
    : findings.some((f) => f.severity === 'warn')
      ? 'warn'
      : 'ok';

  return {
    present: true,
    record,
    validVersion,
    policy,
    subdomainPolicy,
    pct,
    adkim,
    aspf,
    rua,
    ruf,
    status,
    resolutionStatus: 'ok',
    lookupError: null,
    findings
  };
}

function measureDkimKeyBits(base64PubKey: string, keyType: string): number | null {
  if (!base64PubKey) return null;
  try {
    const clean = base64PubKey.replace(/\s+/g, '');
    const der = Buffer.from(clean, 'base64');
    if (der.length === 0) return null;
    if (keyType.toLowerCase() === 'ed25519') {
      return der.length * 8;
    }
    const pem = `-----BEGIN PUBLIC KEY-----\n${clean.match(/.{1,64}/g)?.join('\n') ?? clean}\n-----END PUBLIC KEY-----`;
    const keyObj = createPublicKey(pem);
    const details = keyObj.asymmetricKeyDetails;
    if (details?.modulusLength) {
      return details.modulusLength;
    }
    return null;
  } catch {
    return null;
  }
}

export async function auditDkim(
  domain: string,
  selectors: string[],
  resolver: DnsResolver,
  timeoutMs = 5000
): Promise<DkimSelectorResult[]> {
  const normalized = normalizeDomain(domain);
  const results: DkimSelectorResult[] = [];

  for (const rawSelector of selectors) {
    const selector = rawSelector.trim();
    if (!selector) continue;
    const host = `${selector}._domainkey.${normalized}`;
    const findings: AuditFinding[] = [];

    let txts: string[] = [];
    try {
      const res = await safeResolveTxt(resolver, host, timeoutMs);
      txts = res.records;
    } catch (err: unknown) {
      const info = classifyDnsError(err);
      findings.push({
        code: 'DKIM_DNS_ERROR',
        severity: 'warn',
        message: `DNS resolver error querying DKIM ${host} (${info.error.code}): ${info.error.message}`
      });
      results.push({
        selector,
        host,
        present: false,
        record: null,
        keyType: null,
        keyBits: null,
        revoked: false,
        status: 'warn',
        findings
      });
      continue;
    }

    const dkimRecord = txts.find((t) => /(^|;\s*)p=/i.test(t) || /^v=DKIM1/i.test(t.trim())) ?? null;
    if (!dkimRecord) {
      results.push({
        selector,
        host,
        present: false,
        record: null,
        keyType: null,
        keyBits: null,
        revoked: false,
        status: 'ok',
        findings
      });
      continue;
    }

    const tags = new Map<string, string>();
    for (const part of dkimRecord.split(';')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx === -1) continue;
      tags.set(trimmed.slice(0, eqIdx).trim().toLowerCase(), trimmed.slice(eqIdx + 1).trim());
    }

    const keyType = (tags.get('k') ?? 'rsa').toLowerCase();
    const pubKey = tags.get('p') ?? '';
    const revoked = tags.has('p') && pubKey === '';

    if (revoked) {
      findings.push({
        code: 'DKIM_KEY_REVOKED',
        severity: 'warn',
        message: `DKIM selector "${selector}" has an empty p= tag (key revoked)`
      });
    }

    const keyBits = revoked ? 0 : measureDkimKeyBits(pubKey, keyType);
    if (!revoked && keyType === 'rsa' && keyBits !== null && keyBits < 2048) {
      findings.push({
        code: 'DKIM_WEAK_RSA_KEY',
        severity: 'warn',
        message: `DKIM selector "${selector}" uses a weak ${keyBits}-bit RSA key (< 2048 bits)`
      });
    }

    const status: Severity = findings.some((f) => f.severity === 'error')
      ? 'error'
      : findings.some((f) => f.severity === 'warn')
        ? 'warn'
        : 'ok';

    results.push({
      selector,
      host,
      present: true,
      record: dkimRecord,
      keyType,
      keyBits,
      revoked,
      status,
      findings
    });
  }

  return results;
}

export async function auditDns(domain: string, options: DnsAuditOptions = {}): Promise<DnsAuditReport> {
  const normalized = normalizeDomain(domain);
  const resolver = options.resolver ?? createDefaultResolver();
  const timeoutMs = options.timeoutMs ?? 5000;
  const selectors = options.selectors && options.selectors.length > 0 ? options.selectors : DEFAULT_DKIM_SELECTORS;
  const systemLookup = options.systemLookupAddress
    ?? ((options.resolver === undefined || options.probeSystemResolver)
      ? (h: string) => dns.lookup(h).then((r) => r.address).catch(() => null)
      : undefined);

  const [spf, dmarc, dkim, mxRes, mtaStsRes, tlsRptRes, caaRes, lookedUpRes, systemIp] = await Promise.all([
    auditSpf(normalized, resolver, timeoutMs, options.maxSpfDepth ?? 15),
    auditDmarc(normalized, resolver, timeoutMs),
    auditDkim(normalized, selectors, resolver, timeoutMs),
    withTimeout(resolver.resolveMx(normalized), timeoutMs, `MX ${normalized}`)
      .then((records) => ({
        records,
        resolutionStatus: (records.length > 0 ? 'ok' : 'missing') as DnsResolutionStatus,
        error: null as DnsLookupError | null
      }))
      .catch((err: unknown) => {
        const info = classifyDnsError(err);
        if (info.isAbsent) {
          return { records: [] as MxRecord[], resolutionStatus: info.resolutionStatus, error: null as DnsLookupError | null };
        }
        return { records: [] as MxRecord[], resolutionStatus: 'resolver_error' as DnsResolutionStatus, error: info.error };
      }),
    safeResolveTxt(resolver, `_mta-sts.${normalized}`, timeoutMs)
      .then((r) => ({ ...r, error: null as DnsLookupError | null }))
      .catch((err: unknown) => {
        const info = classifyDnsError(err);
        return { records: [] as string[], resolutionStatus: 'resolver_error' as DnsResolutionStatus, error: info.error };
      }),
    safeResolveTxt(resolver, `_smtp._tls.${normalized}`, timeoutMs)
      .then((r) => ({ ...r, error: null as DnsLookupError | null }))
      .catch((err: unknown) => {
        const info = classifyDnsError(err);
        return { records: [] as string[], resolutionStatus: 'resolver_error' as DnsResolutionStatus, error: info.error };
      }),
    withTimeout(resolver.resolveCaa(normalized), timeoutMs, `CAA ${normalized}`)
      .then((records) => ({ records, resolutionStatus: 'ok' as DnsResolutionStatus, error: null as DnsLookupError | null }))
      .catch((err: unknown) => {
        const info = classifyDnsError(err);
        if (info.isAbsent) {
          return { records: [] as CaaRecord[], resolutionStatus: info.resolutionStatus, error: null as DnsLookupError | null };
        }
        return { records: [] as CaaRecord[], resolutionStatus: 'resolver_error' as DnsResolutionStatus, error: info.error };
      }),
    resolver.lookupAddress
      ? resolver.lookupAddress(normalized).then(
          (address) => ({ address, error: null as DnsLookupError | null }),
          (err: unknown) => ({ address: null as string | null, error: classifyDnsError(err).error })
        )
      : Promise.resolve({ address: null as string | null, error: null as DnsLookupError | null }),
    systemLookup ? systemLookup(normalized).catch(() => null) : Promise.resolve(null)
  ]);

  const lookedUpIp = lookedUpRes.address;

  const mtaStsRec = mtaStsRes.records.find((t) => /^v=STSv1/i.test(t.trim())) ?? null;
  const mtaStsIdMatch = mtaStsRec ? /(?:^|;\s*)id=([^;\s]+)/i.exec(mtaStsRec) : null;
  const mtaSts: MtaStsResult = {
    present: mtaStsRec !== null,
    record: mtaStsRec,
    id: mtaStsIdMatch?.[1] ?? null,
    status: mtaStsRec ? 'ok' : 'warn',
    resolutionStatus: mtaStsRec ? 'ok' : mtaStsRes.error ? 'resolver_error' : mtaStsRes.resolutionStatus,
    lookupError: mtaStsRes.error
  };

  const tlsRptRec = tlsRptRes.records.find((t) => /^v=TLSRPTv1/i.test(t.trim())) ?? null;
  const tlsRptRuaMatch = tlsRptRec ? /(?:^|;\s*)rua=([^;]+)/i.exec(tlsRptRec) : null;
  const tlsRpt: TlsRptResult = {
    present: tlsRptRec !== null,
    record: tlsRptRec,
    rua: tlsRptRuaMatch?.[1] ? tlsRptRuaMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [],
    status: tlsRptRec ? 'ok' : 'warn',
    resolutionStatus: tlsRptRec ? 'ok' : tlsRptRes.error ? 'resolver_error' : tlsRptRes.resolutionStatus,
    lookupError: tlsRptRes.error
  };

  const caa: CaaAuditResult = {
    present: caaRes.records.length > 0,
    records: caaRes.records,
    status: caaRes.records.length > 0 ? 'ok' : 'warn',
    resolutionStatus: caaRes.records.length > 0 ? 'ok' : caaRes.error ? 'resolver_error' : caaRes.resolutionStatus,
    lookupError: caaRes.error
  };

  const resolverAnomalies: string[] = [];
  const resolverHijackedIp = isFakeOrLoopbackResolvedIp(lookedUpIp) ? lookedUpIp : null;
  const systemHijackedIp = isFakeOrLoopbackResolvedIp(systemIp) ? systemIp : null;

  if (resolverHijackedIp) {
    resolverAnomalies.push(
      `System resolver mapped ${normalized} to ${resolverHijackedIp} (fake-IP / loopback proxy range); TXT lookups may be intercepted — retry with --doh`
    );
  } else if (systemHijackedIp && options.probeSystemResolver) {
    if (Boolean(spf.lookupError && dmarc.lookupError) || lookedUpRes.error) {
      const errDetail = lookedUpRes.error?.message ?? spf.lookupError?.message ?? 'DoH resolver failed';
      resolverAnomalies.push(
        `System stub DNS mapped ${normalized} to ${systemHijackedIp} (fake-IP / loopback proxy range), and DoH lookup failed (${errDetail})`
      );
    } else {
      resolverAnomalies.push(
        `System stub DNS mapped ${normalized} to ${systemHijackedIp} (fake-IP / loopback proxy range); DoH bypassed stub for DNS, check TLS remoteAddress for proxy path`
      );
    }
  }

  if (spf.lookupError && dmarc.lookupError) {
    resolverAnomalies.push(
      `Both SPF (${spf.lookupError.code}) and DMARC (${dmarc.lookupError.code}) failed with resolver errors — retry with --doh`
    );
  }

  const reclassifyUntrusted = (findings: AuditFinding[]): AuditFinding[] => {
    if (!resolverHijackedIp) return findings;
    return findings.map((f) =>
      f.code.endsWith('_MISSING') || f.code === 'DKIM_NONE_FOUND'
        ? {
            code: 'DNS_RESOLVER_UNTRUSTED',
            severity: 'warn',
            message: `Unconfirmed (${f.code}): system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh`
          }
        : f
    );
  };

  if (resolverHijackedIp) {
    if (!spf.present && !spf.lookupError) {
      spf.resolutionStatus = 'untrusted';
      spf.status = 'warn';
      spf.findings = reclassifyUntrusted(spf.findings);
    }
    if (!dmarc.present && !dmarc.lookupError) {
      dmarc.resolutionStatus = 'untrusted';
      dmarc.status = 'warn';
      dmarc.findings = reclassifyUntrusted(dmarc.findings);
    }
    if (!mtaSts.present && !mtaSts.lookupError) mtaSts.resolutionStatus = 'untrusted';
    if (!tlsRpt.present && !tlsRpt.lookupError) tlsRpt.resolutionStatus = 'untrusted';
    if (!caa.present && !caa.lookupError) caa.resolutionStatus = 'untrusted';
  }

  const mx = mxRes.records;
  const mxAudit: MxAuditResult = {
    present: mx.length > 0,
    resolutionStatus: mx.length > 0 ? 'ok' : mxRes.error ? 'resolver_error' : mxRes.resolutionStatus,
    lookupError: mxRes.error
  };

  if (resolverHijackedIp && !mxAudit.present && !mxAudit.lookupError) {
    mxAudit.resolutionStatus = 'untrusted';
  }

  const allFindings: AuditFinding[] = [
    ...spf.findings,
    ...dmarc.findings,
    ...dkim.flatMap((d) => d.findings)
  ];

  if (mxAudit.lookupError) {
    allFindings.push({
      code: 'MX_DNS_ERROR',
      severity: 'warn',
      message: `DNS resolver error querying MX for ${normalized} (${mxAudit.lookupError.code}): ${mxAudit.lookupError.message}`
    });
  } else if (mxAudit.resolutionStatus === 'untrusted' && resolverHijackedIp) {
    allFindings.push({
      code: 'DNS_RESOLVER_UNTRUSTED',
      severity: 'warn',
      message: `Unconfirmed MX: system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh`
    });
  }

  for (const anomaly of resolverAnomalies) {
    allFindings.push({
      code: 'DNS_RESOLVER_ANOMALY',
      severity: 'warn',
      message: anomaly
    });
  }

  const activeDkim = dkim.filter((d) => d.present && !d.revoked);
  if (activeDkim.length === 0) {
    allFindings.push(
      resolverHijackedIp
        ? {
            code: 'DNS_RESOLVER_UNTRUSTED',
            severity: 'warn',
            message: `Unconfirmed DKIM: system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh`
          }
        : {
            code: 'DKIM_NONE_FOUND',
            severity: 'warn',
            message: `No active DKIM keys found for probed selectors (${selectors.join(', ')})`
          }
    );
  }
  if (!mtaSts.present) {
    allFindings.push(
      mtaSts.lookupError
        ? { code: 'MTA_STS_DNS_ERROR', severity: 'warn', message: `DNS resolver error querying _mta-sts.${normalized} (${mtaSts.lookupError.code}): ${mtaSts.lookupError.message}` }
        : resolverHijackedIp
          ? { code: 'DNS_RESOLVER_UNTRUSTED', severity: 'warn', message: `Unconfirmed MTA-STS: system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh` }
          : { code: 'MTA_STS_MISSING', severity: 'warn', message: `No MTA-STS record found at _mta-sts.${normalized}` }
    );
  }
  if (!tlsRpt.present) {
    allFindings.push(
      tlsRpt.lookupError
        ? { code: 'TLS_RPT_DNS_ERROR', severity: 'warn', message: `DNS resolver error querying _smtp._tls.${normalized} (${tlsRpt.lookupError.code}): ${tlsRpt.lookupError.message}` }
        : resolverHijackedIp
          ? { code: 'DNS_RESOLVER_UNTRUSTED', severity: 'warn', message: `Unconfirmed TLS-RPT: system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh` }
          : { code: 'TLS_RPT_MISSING', severity: 'warn', message: `No TLS-RPT record found at _smtp._tls.${normalized}` }
    );
  }
  if (!caa.present) {
    allFindings.push(
      caa.lookupError
        ? { code: 'CAA_DNS_ERROR', severity: 'warn', message: `DNS resolver error querying CAA for ${normalized} (${caa.lookupError.code}): ${caa.lookupError.message}` }
        : resolverHijackedIp
          ? { code: 'DNS_RESOLVER_UNTRUSTED', severity: 'warn', message: `Unconfirmed CAA: system DNS mapped ${normalized} to ${resolverHijackedIp}; retry with --doh` }
          : { code: 'CAA_MISSING', severity: 'warn', message: `No CAA records found for ${normalized}` }
    );
  }

  let score = 100;
  for (const f of allFindings) {
    if (f.severity === 'error') score -= 20;
    else if (f.severity === 'warn') score -= 7;
  }
  score = Math.max(0, Math.min(100, score));

  const sortedMx = [...mx].sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));

  return {
    domain: normalized,
    auditedAt: new Date().toISOString(),
    mx: sortedMx,
    mxAudit,
    spf,
    dmarc,
    dkim,
    mtaSts,
    tlsRpt,
    caa,
    score,
    resolverAnomalies,
    findings: allFindings
  };
}
