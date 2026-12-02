import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { Actor, log } from 'apify';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { auditEmailDeliverability } from './auditor.js';
import { createEmailAuthMcpServer } from './mcpServer.js';

const ActorInputSchema = z.object({
  domains: z.array(z.string().min(3)).min(1).max(100).default(['caliberfoundry.com']),
  customDkimSelectors: z.array(z.string()).optional().default([]),
  checkTls: z.boolean().optional().default(true),
  timeoutMs: z.number().int().min(1000).max(20000).optional().default(6000),
});

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > 1024 * 1024) throw new Error('Request payload exceeds 1MB limit');
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? JSON.parse(text) : undefined;
}

/**
 * Starts the Apify Standby Server Actor HTTP listener at /mcp with multi-tenant PPE billing.
 */
export async function startStandbyEmailAuthMcpServer(options?: {
  port?: number;
  chargeFn?: (requestId?: string) => Promise<{ allowed: boolean; reason?: string }>;
}): Promise<{ httpServer: http.Server; port: number; close: () => Promise<void> }> {
  const targetPort = options?.port ?? (Actor.config.get('standbyPort') || 8080);
  const chargeFn =
    options?.chargeFn ??
    (async (requestId?: string) => {
      const pricingInfo = Actor.getChargingManager().getPricingInfo();
      if (!pricingInfo.isPayPerEvent) return { allowed: true };
      const res = await Actor.charge({
        eventName: 'domain-audited',
        count: 1,
        requestId,
        idempotencyKey: requestId ? `req-${requestId}-${crypto.randomUUID()}` : crypto.randomUUID(),
      });
      return {
        allowed: res.chargedCount >= 1,
        reason: res.chargedCount < 1 ? 'Pay-per-event budget limit reached.' : undefined,
      };
    });

  const httpServer = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    if (req.headers['x-apify-container-server-readiness-probe']) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Readiness probe OK\n');
      return;
    }
    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    if (reqUrl.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', mode: 'standby-mcp' }));
      return;
    }
    if (reqUrl.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found', expectedMcpPath: '/mcp' }));
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'method_not_allowed', message: 'Standby /mcp expects POST JSON-RPC.' }));
      return;
    }

    const reqIdHdr = req.headers['x-actor-request-id'] ?? req.headers['x-apify-request-id'];
    const apifyRequestId = Array.isArray(reqIdHdr) ? reqIdHdr[0] : reqIdHdr;

    try {
      const parsedBody = await readJsonBody(req);
      const server = createEmailAuthMcpServer({
        onBillableDomain: () => chargeFn(apifyRequestId),
      });
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (err) {
      log.error('Standby Email Auth MCP request failed', { error: err instanceof Error ? err.message : String(err) });
      if (!res.headersSent) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_request', message: err instanceof Error ? err.message : String(err) }));
      }
    }
  });

  await new Promise<void>((resolve) => httpServer.listen(targetPort, '0.0.0.0', resolve));
  const address = httpServer.address();
  const actualPort = typeof address === 'object' && address ? address.port : targetPort;

  return {
    httpServer,
    port: actualPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/**
 * Runs batch DNS/DMARC/SPF/DKIM/TLS audits across domains and persists results + SUMMARY KVS.
 */
export async function runBatchEmailAuth(rawInput: unknown): Promise<{
  domainsAudited: number;
  averageScore: number;
  dmarcEnforcedCount: number;
  errors: number;
}> {
  const input = ActorInputSchema.parse(rawInput ?? {});
  const pricingInfo = Actor.getChargingManager().getPricingInfo();
  const reports = [];
  let errors = 0;

  for (const domain of input.domains) {
    if (pricingInfo.isPayPerEvent) {
      const charge = await Actor.charge({
        eventName: 'domain-audited',
        count: 1,
        idempotencyKey: crypto.randomUUID(),
      });
      if (charge.chargedCount < 1) break;
    }
    const rep = await auditEmailDeliverability({
      domain,
      customDkimSelectors: input.customDkimSelectors,
      checkTls: input.checkTls,
      timeoutMs: input.timeoutMs,
    });
    if (rep.error) errors++;
    reports.push(rep);
  }

  if (reports.length > 0) await Actor.pushData(reports);

  const valid = reports.filter((r) => !r.error);
  const averageScore = valid.length ? Number((valid.reduce((s, r) => s + r.deliverabilityScore, 0) / valid.length).toFixed(1)) : 0;
  const dmarcEnforcedCount = valid.filter((r) => r.dmarcPolicy === 'reject' || r.dmarcPolicy === 'quarantine').length;

  const summary = {
    domainsAudited: reports.length,
    averageScore,
    dmarcEnforcedCount,
    errors,
  };
  await Actor.setValue('SUMMARY', summary);
  return summary;
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  process.argv[1].endsWith('main.js');

if (isEntrypoint) {
  await Actor.init();
  const isStandby = process.env.APIFY_META_ORIGIN === 'STANDBY' || process.env.MCP_STANDBY_MODE === 'true';
  if (isStandby) {
    const standby = await startStandbyEmailAuthMcpServer();
    log.info('Email Deliverability Standby MCP Server listening', { port: standby.port, path: '/mcp' });
  } else {
    const input = await Actor.getInput();
    const summary = await runBatchEmailAuth(input ?? {});
    log.info('Email Deliverability Batch run finished', summary);
    await Actor.exit();
  }
}
