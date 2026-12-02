import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Actor, Dataset } from 'apify';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { auditEmailDeliverability, detectMailProvider, parseDmarcRecord, parseSpfPolicy } from '../src/auditor.js';
import { runBatchEmailAuth, startStandbyEmailAuthMcpServer } from '../src/main.js';

function textOf(res: { content?: unknown; toolResult?: unknown }): string {
  const items = (res.content ?? []) as Array<{ type: string; text?: string }>;
  return items[0]?.text ?? '';
}

test('parseSpfPolicy, parseDmarcRecord, and detectMailProvider classify records accurately', () => {
  assert.deepEqual(parseSpfPolicy('v=spf1 include:_spf.google.com include:amazonses.com -all'), {
    policy: '-all',
    lookupEstimate: 2,
  });
  assert.deepEqual(parseDmarcRecord('v=DMARC1; p=reject; rua=mailto:dmarc@example.com'), {
    policy: 'reject',
    rua: 'mailto:dmarc@example.com',
  });
  assert.equal(detectMailProvider(['aspmx.l.google.com']), 'Google Workspace');
});

test('auditEmailDeliverability blocks loopback/SSRF targets when allowPrivateHosts is false', async () => {
  const rep = await auditEmailDeliverability({ domain: 'http://127.0.0.1/' });
  assert.equal(rep.deliverabilityScore, 0);
  assert.match(rep.error ?? '', /Blocked private IP/i);
});

test('Standby Server Actor (/mcp) handles readiness probe, tools, and budget cutoff', async () => {
  let allow = true;
  const standby = await startStandbyEmailAuthMcpServer({
    port: 0,
    chargeFn: async () => (!allow ? { allowed: false, reason: 'Budget exhausted' } : { allowed: true }),
  });

  try {
    const probe = await fetch(`http://127.0.0.1:${standby.port}/`, {
      headers: { 'x-apify-container-server-readiness-probe': '1' },
    });
    assert.equal(probe.status, 200);

    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${standby.port}/mcp`));
    const client = new Client({ name: 'email-auth-standby-test', version: '1.0.0' });
    await client.connect(transport);

    const tools = await client.listTools();
    assert.deepEqual(tools.tools.map((t) => t.name).sort(), ['audit_email_deliverability', 'check_domain_ssl_dns']);

    allow = false;
    const blocked = await client.callTool({
      name: 'audit_email_deliverability',
      arguments: { domain: 'caliberfoundry.com' },
    });
    assert.equal(blocked.isError, true);
    assert.match(textOf(blocked), /charge_limit_reached/);
    await transport.close();
  } finally {
    await standby.close();
  }
});

test('Live integration + Batch Dataset & SUMMARY KVS test on caliberfoundry.com', async () => {
  const tmpStorage = await fs.mkdtemp(path.join(os.tmpdir(), 'apify-email-auth-test-'));
  process.env.CRAWLEE_STORAGE_DIR = tmpStorage;
  process.env.APIFY_LOCAL_STORAGE_DIR = tmpStorage;

  try {
    await Actor.init({ gracefulShutdown: false });
    const summary = await runBatchEmailAuth({
      domains: ['caliberfoundry.com'],
      checkTls: true,
      timeoutMs: 6000,
    });
    assert.equal(summary.domainsAudited, 1);
    assert.equal(summary.errors, 0);
    assert.ok(summary.averageScore >= 70, `Expected score >= 70, got ${summary.averageScore}`);

    const dataset = await Dataset.open();
    const { items } = await dataset.getData();
    assert.equal(items.length, 1);
    assert.ok((items[0].mxCount as number) >= 1);
    assert.equal(items[0].tlsValid, true);

    const kvsSummary = await Actor.getValue<Record<string, unknown>>('SUMMARY');
    assert.deepEqual(kvsSummary, summary);
  } finally {
    await Actor.exit({ exit: false });
    delete process.env.CRAWLEE_STORAGE_DIR;
    delete process.env.APIFY_LOCAL_STORAGE_DIR;
    await fs.rm(tmpStorage, { recursive: true, force: true });
  }
});
