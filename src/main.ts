import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { Actor, log } from 'apify';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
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
  const envPort = Number(process.env.PORT || process.env.ACTOR_WEB_SERVER_PORT || 0) || undefined;
  const targetPort = options?.port ?? envPort ?? (Actor.config.get('standbyPort') || 8080);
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

/**
 * Starts the local stdio MCP transport (default for Glama, Claude Desktop, Cursor, and self-hosted CLI).
 */
export async function startStdioMcpServer(options?: { allowPrivateHosts?: boolean }): Promise<void> {
  const server = createEmailAuthMcpServer({ allowPrivateHosts: options?.allowPrivateHosts ?? process.env.ALLOW_PRIVATE_FETCH === 'true' });
  const transport = new StdioServerTransport();
  const shutdown = async () => {
    try { await transport.close(); } catch {}
    try { await server.close(); } catch {}
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
  await server.connect(transport);
}

async function main(): Promise<void> {
  const isExplicitStdio = process.argv.includes('--stdio') || process.env.MCP_TRANSPORT === 'stdio';
  const isExplicitHttp =
    process.argv.includes('--http') ||
    process.env.APIFY_META_ORIGIN === 'STANDBY' ||
    process.env.MCP_STANDBY_MODE === 'true' ||
    process.env.MCP_TRANSPORT === 'http';
  const isApifyBatch =
    process.argv.includes('--batch') ||
    process.env.APIFY_IS_AT_HOME === '1' ||
    Boolean(process.env.APIFY_ACTOR_RUN_ID);

  const useStdio = isExplicitStdio || (!isExplicitHttp && !isApifyBatch);
  if (useStdio) {
    await startStdioMcpServer();
    return;
  }

  const inApifyCloud = process.env.APIFY_IS_AT_HOME === '1' || process.env.APIFY_META_ORIGIN === 'STANDBY';
  if (inApifyCloud || isApifyBatch) {
    await Actor.init();
  }

  if (isExplicitHttp) {
    const standby = await startStandbyEmailAuthMcpServer();
    log.info('Standby Streamable HTTP MCP server listening', { port: standby.port, path: '/mcp' });
    const shutdown = async () => {
      await standby.close();
      if (inApifyCloud) await Actor.exit();
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
    return;
  }

  try {
    const rawInput = await Actor.getInput();
    const summary = await runBatchEmailAuth(rawInput ?? {});
    log.info('Batch run finished', summary);
  } finally {
    await Actor.exit();
  }
}

const isEntrypoint = Boolean(
  process.argv[1] && (process.argv[1].endsWith('main.js') || process.argv[1].endsWith('main.ts'))
);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
