import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runCli } from '../dist/index.js';

function createCapturedRuntime(resolver) {
  const out = [];
  const err = [];
  return {
    out,
    err,
    runtime: {
      stdout: (line) => out.push(line),
      stderr: (line) => err.push(line),
      resolver
    }
  };
}

describe('cli: E2E offline workflow tests', () => {
  it('runs check, snapshot, and diff --fail-on-drift end-to-end', async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'dmarczero-cli-'));
    try {
      let spfValue = 'v=spf1 ip4:203.0.113.5 -all';
      const resolver = {
        async resolveTxt(h) {
          if (h === 'cli.example') return [[spfValue]];
          if (h === '_dmarc.cli.example') return [['v=DMARC1; p=reject; rua=mailto:dmarc@cli.example']];
          const e = new Error('ENODATA');
          e.code = 'ENODATA';
          throw e;
        },
        async resolveMx() {
          return [{ priority: 10, exchange: 'mx.cli.example' }];
        },
        async resolveCaa() {
          return [{ critical: 0, issue: 'letsencrypt.org' }];
        }
      };

      // 1. check --json --no-tls
      const c1 = createCapturedRuntime(resolver);
      const code1 = await runCli(['check', 'cli.example', '--no-tls', '--json'], c1.runtime);
      assert.equal(code1, 0);
      const parsed = JSON.parse(c1.out.join('\n'));
      assert.equal(parsed.dns.domain, 'cli.example');

      // 2. snapshot
      const snapFile = path.join(tmpDir, 'dmarczero.snapshot.json');
      const c2 = createCapturedRuntime(resolver);
      const code2 = await runCli(['snapshot', 'cli.example', '--no-tls', '--out', snapFile], c2.runtime);
      assert.equal(code2, 0);

      // 3. diff (no drift -> exit 0)
      const c3 = createCapturedRuntime(resolver);
      const code3 = await runCli(['diff', 'cli.example', '--no-tls', '--snapshot', snapFile, '--fail-on-drift'], c3.runtime);
      assert.equal(code3, 0);

      // 4. diff after accidental SPF change -> exit 1
      spfValue = 'v=spf1 ip4:203.0.113.99 ~all';
      const c4 = createCapturedRuntime(resolver);
      const code4 = await runCli(['diff', 'cli.example', '--no-tls', '--snapshot', snapFile, '--fail-on-drift'], c4.runtime);
      assert.equal(code4, 1);
      assert.ok(c4.out.join('\n').includes('DRIFT DETECTED'));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs parse-rua and white-label report on a directory containing RUA + rejected RUF', async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'dmarczero-rua-cli-'));
    try {
      const ruaXml = `<feedback><report_metadata><org_name>yahoo.com</org_name><email>dmarc@yahoo.com</email><report_id>r1</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>cli.example</domain><p>reject</p></policy_published><record><row><source_ip>192.0.2.5</source_ip><count>10</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>cli.example</header_from></identifiers></record></feedback>`;
      writeFileSync(path.join(tmpDir, 'valid-rua.xml'), ruaXml, 'utf8');
      writeFileSync(path.join(tmpDir, 'forensic!ruf!99.xml'), 'Feedback-Type: auth-failure\nOriginal-Mail-From: a@b.com', 'utf8');

      const c1 = createCapturedRuntime();
      const code1 = await runCli(['parse-rua', tmpDir, '--json'], c1.runtime);
      assert.equal(code1, 1);
      const parsed = JSON.parse(c1.out.join('\n'));
      assert.equal(parsed.reports.length, 1);
      assert.equal(parsed.rejectedFiles.length, 1);
      assert.equal(parsed.totalMessages, 10);

      const cleanCode = await runCli(['parse-rua', path.join(tmpDir, 'valid-rua.xml'), '--json'], createCapturedRuntime().runtime);
      assert.equal(cleanCode, 0);

      const reportOut = path.join(tmpDir, 'out.html');
      const c2 = createCapturedRuntime();
      const code2 = await runCli(
        ['report', tmpDir, '--out', reportOut, '--title', 'Acme Client Audit', '--footer', 'Prepared by Acme SecOps'],
        c2.runtime
      );
      assert.equal(code2, 0);
      const html = readFileSync(reportOut, 'utf8');
      assert.ok(html.includes('Acme Client Audit'));
      assert.ok(html.includes('Prepared by Acme SecOps'));
      assert.ok(html.includes('192.0.2.5'));
      assert.ok(!/0x[0-9a-fA-F]{40}/.test(html));
      assert.ok(!html.includes('USDC'));
      assert.ok(!html.includes('ApexHive'));

      // --footer "" must suppress the default footer cleanly
      const noFooterOut = path.join(tmpDir, 'nofooter.html');
      const c3 = createCapturedRuntime();
      const code3 = await runCli(
        ['report', tmpDir, '--out', noFooterOut, '--footer', ''],
        c3.runtime
      );
      assert.equal(code3, 0);
      const noFooterHtml = readFileSync(noFooterOut, 'utf8');
      assert.ok(!noFooterHtml.includes('<footer>'));
      assert.ok(!noFooterHtml.includes('MIT Open Source'));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports -v / --version and rejects removed commercial verify-license command cleanly', async () => {
    const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'));
    for (const flag of ['-v', '--version']) {
      const cv = createCapturedRuntime();
      const codeV = await runCli([flag], cv.runtime);
      assert.equal(codeV, 0);
      assert.equal(cv.out.join('\n').trim(), pkg.version);
    }

    const ch = createCapturedRuntime();
    const codeH = await runCli(['--help'], ch.runtime);
    assert.equal(codeH, 0);
    assert.ok(ch.out.join('\n').includes(`DMARCZero v${pkg.version}`));
    assert.ok(ch.out.join('\n').includes('node dist/cli.js'));

    const c = createCapturedRuntime();
    const code = await runCli(['verify-license', 'license.json'], c.runtime);
    assert.equal(code, 2);
    assert.ok(c.err.join('\n').includes('Unknown command'));
  });

  it('distinguishes DNS resolver errors from missing records, supports --doh, and parses bundled examples/sample-rua.xml', async () => {
    const errTimeout = Object.assign(new Error('queryTxt ETIMEOUT'), { code: 'ETIMEOUT' });
    const failingResolver = {
      async resolveTxt() { throw errTimeout; },
      async resolveMx() { throw errTimeout; },
      async resolveCaa() { throw errTimeout; }
    };
    const cErr = createCapturedRuntime(failingResolver);
    const codeErr = await runCli(['check', 'broken.example', '--no-tls'], cErr.runtime);
    assert.equal(codeErr, 0);
    const errOut = cErr.out.join('\n');
    assert.ok(errOut.includes('RESOLVER ERROR (ETIMEOUT'));
    assert.ok(!errOut.includes('SPF:   MISSING'));

    // --fail-on-error exits 1 when resolver/DNS errors or untrusted resolver state exist
    const cFailErr = createCapturedRuntime(failingResolver);
    const codeFailErr = await runCli(['check', 'broken.example', '--no-tls', '--fail-on-error'], cFailErr.runtime);
    assert.equal(codeFailErr, 1);

    const untrustedCheckResolver = {
      async resolveTxt() { const e = new Error('ENODATA'); e.code = 'ENODATA'; throw e; },
      async resolveMx() { return []; },
      async resolveCaa() { return []; },
      async lookupAddress() { return '198.18.0.1'; }
    };
    const cUntrustedFail = createCapturedRuntime(untrustedCheckResolver);
    const codeUntrustedFail = await runCli(['check', 'hijacked.example', '--no-tls', '--fail-on-error'], cUntrustedFail.runtime);
    assert.equal(codeUntrustedFail, 1);

    // Revoked DKIM displays selector(revoked) instead of (0b)
    const revokedResolver = {
      async resolveTxt(h) {
        if (h === 'rev.example') return [['v=spf1 -all']];
        if (h === '_dmarc.rev.example') return [['v=DMARC1; p=reject; rua=mailto:dmarc@rev.example']];
        if (h === '20230601._domainkey.rev.example') return [['v=DKIM1; k=rsa; p=']];
        const e = new Error('ENODATA');
        e.code = 'ENODATA';
        throw e;
      },
      async resolveMx() { return [{ priority: 10, exchange: 'mx.rev.example' }]; },
      async resolveCaa() { return [{ critical: 0, issue: 'letsencrypt.org' }]; }
    };
    const cRev = createCapturedRuntime(revokedResolver);
    const codeRev = await runCli(['check', 'rev.example', '--selectors', '20230601', '--no-tls'], cRev.runtime);
    assert.equal(codeRev, 0);
    assert.ok(cRev.out.join('\n').includes('20230601(revoked)'));

    // snapshot refuses untrusted resolver (exit 2) unless --force, and diff refuses untrusted baseline snapshot (exit 2)
    const tmpDiffDir = mkdtempSync(path.join(os.tmpdir(), 'dmarczero-untrusted-diff-'));
    try {
      const snapFile = path.join(tmpDiffDir, 'snap.json');
      const hijackedResolver = {
        async resolveTxt() { const e = new Error('ENODATA'); e.code = 'ENODATA'; throw e; },
        async resolveMx() { return []; },
        async resolveCaa() { return []; },
        async lookupAddress() { return '198.18.0.1'; }
      };

      const refusedSnapFile = path.join(tmpDiffDir, 'refused-snap.json');
      const cRefusedSnap = createCapturedRuntime(hijackedResolver);
      const codeRefusedSnap = await runCli(['snapshot', 'rev.example', '--no-tls', '--out', refusedSnapFile], cRefusedSnap.runtime);
      assert.equal(codeRefusedSnap, 2);
      assert.ok(cRefusedSnap.err.join('\n').includes('--force'));

      const forcedSnapFile = path.join(tmpDiffDir, 'forced-snap.json');
      const cForcedSnap = createCapturedRuntime(hijackedResolver);
      const codeForcedSnap = await runCli(['snapshot', 'rev.example', '--no-tls', '--force', '--out', forcedSnapFile], cForcedSnap.runtime);
      assert.equal(codeForcedSnap, 0);

      const cForcedBaselineDiff = createCapturedRuntime(revokedResolver);
      const codeForcedBaselineDiff = await runCli(['diff', 'rev.example', '--no-tls', '--snapshot', forcedSnapFile], cForcedBaselineDiff.runtime);
      assert.equal(codeForcedBaselineDiff, 2);
      assert.ok(cForcedBaselineDiff.err.join('\n').includes('untrusted'));

      await runCli(['snapshot', 'rev.example', '--selectors', '20230601', '--no-tls', '--out', snapFile], createCapturedRuntime(revokedResolver).runtime);
      const legacySnap = JSON.parse(readFileSync(snapFile, 'utf8'));
      delete legacySnap.trustedResolver;
      const legacySnapFile = path.join(tmpDiffDir, 'legacy-snap.json');
      writeFileSync(legacySnapFile, JSON.stringify(legacySnap, null, 2), 'utf8');

      const cLegacyDiff = createCapturedRuntime(revokedResolver);
      const codeLegacyDiff = await runCli(['diff', 'rev.example', '--selectors', '20230601', '--no-tls', '--snapshot', legacySnapFile, '--json'], cLegacyDiff.runtime);
      assert.equal(codeLegacyDiff, 2);
      assert.ok(cLegacyDiff.err.join('\n').includes('--doh'));
      assert.equal(JSON.parse(cLegacyDiff.out.join('\n')).error, 'LEGACY_BASELINE_SNAPSHOT');

      const cLegacyForceDiff = createCapturedRuntime(revokedResolver);
      const codeLegacyForceDiff = await runCli(['diff', 'rev.example', '--selectors', '20230601', '--no-tls', '--snapshot', legacySnapFile, '--force'], cLegacyForceDiff.runtime);
      assert.equal(codeLegacyForceDiff, 0);

      const cUntrustedDiff = createCapturedRuntime(hijackedResolver);
      const codeUntrustedDiff = await runCli(['diff', 'rev.example', '--no-tls', '--snapshot', snapFile, '--fail-on-drift'], cUntrustedDiff.runtime);
      assert.equal(codeUntrustedDiff, 2);
      assert.ok(cUntrustedDiff.err.join('\n').includes('untrusted'));
    } finally {
      rmSync(tmpDiffDir, { recursive: true, force: true });
    }

    // parse-rua returns 1 and report returns 1 when all inputs are rejected (reports=0, rejected>0)
    const tmpRufDir = mkdtempSync(path.join(os.tmpdir(), 'dmarczero-all-ruf-'));
    try {
      writeFileSync(path.join(tmpRufDir, 'only!ruf!1.xml'), 'Feedback-Type: auth-failure\nOriginal-Mail-From: a@b.com', 'utf8');
      const cAllRuf = createCapturedRuntime();
      const codeAllRuf = await runCli(['parse-rua', tmpRufDir, '--json'], cAllRuf.runtime);
      assert.equal(codeAllRuf, 1);

      const cReportRuf = createCapturedRuntime();
      const codeReportRuf = await runCli(['report', tmpRufDir, '--out', path.join(tmpRufDir, 'unused.html')], cReportRuf.runtime);
      assert.equal(codeReportRuf, 1);
      assert.ok(cReportRuf.err.join('\n').includes('all input files were rejected'));
    } finally {
      rmSync(tmpRufDir, { recursive: true, force: true });
    }

    // Verify --doh flag invokes DoH fetch cleanly, and DoH lookup failure does NOT fall back to system DNS for TLS
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = new URL(String(url));
      const name = u.searchParams.get('name');
      const type = u.searchParams.get('type');
      if (name === 'doh-fail.example') {
        return new Response('upstream error', { status: 502 });
      }
      if (type === 'TXT' && name === 'doh-cli.example') {
        return Response.json({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 ip4:203.0.113.5 -all"' }] });
      }
      if (type === 'TXT' && name === '_dmarc.doh-cli.example') {
        return Response.json({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@doh-cli.example"' }] });
      }
      if (type === 'MX') {
        return Response.json({ Status: 0, Answer: [{ type: 15, data: '10 mx.doh-cli.example.' }] });
      }
      return Response.json({ Status: 0, Answer: [] });
    };
    try {
      const cDoh = createCapturedRuntime();
      const codeDoh = await runCli(['check', 'doh-cli.example', '--no-tls', '--doh', '--json'], cDoh.runtime);
      assert.equal(codeDoh, 0);
      const dohParsed = JSON.parse(cDoh.out.join('\n'));
      assert.equal(dohParsed.dns.spf.present, true);
      assert.equal(dohParsed.dns.dmarc.policy, 'reject');

      const cDohFail = createCapturedRuntime();
      const codeDohFail = await runCli(['check', 'doh-fail.example', '--doh', '--fail-on-error', '--json'], cDohFail.runtime);
      assert.equal(codeDohFail, 1);
      const dohFailParsed = JSON.parse(cDohFail.out.join('\n'));
      assert.equal(dohFailParsed.tls.reachable, false);
      assert.equal(dohFailParsed.tls.status, 'error');
      assert.ok(dohFailParsed.tls.error.includes('DoH address lookup failed'));
      assert.ok(dohFailParsed.tls.error.includes('system DNS fallback disabled'));
    } finally {
      globalThis.fetch = origFetch;
    }

    // Parse bundled examples/sample-rua.xml fixture
    const samplePath = fileURLToPath(new URL('../examples/sample-rua.xml', import.meta.url));
    const cSample = createCapturedRuntime();
    const codeSample = await runCli(['parse-rua', samplePath, '--json'], cSample.runtime);
    assert.equal(codeSample, 0);
    const sampleParsed = JSON.parse(cSample.out.join('\n'));
    assert.equal(sampleParsed.reports.length, 1);
    assert.equal(sampleParsed.totalMessages, 45);
    assert.equal(sampleParsed.dmarcPass, 42);
    assert.equal(sampleParsed.dmarcFail, 3);
    assert.equal(sampleParsed.suspiciousSources[0].sourceIp, '198.51.100.77');
  });
});
