import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { auditEmailDeliverability } from './auditor.js';

export interface McpServerOptions {
  allowPrivateHosts?: boolean;
  onBillableDomain?: () => Promise<{ allowed: boolean; reason?: string }>;
}

/**
 * Builds an MCP server exposing read-only Email Deliverability (MX/SPF/DMARC/DKIM) and TLS/DNS audit tools.
 */
export function createEmailAuthMcpServer(options?: McpServerOptions): McpServer {
  const server = new McpServer({
    name: 'caliberfoundry-email-deliverability-dmarc-ssl',
    version: '1.0.0',
  });

  server.registerTool(
    'audit_email_deliverability',
    {
      title: 'Audit Email Deliverability (MX, SPF, DMARC, DKIM, SSL)',
      description:
        'Use when checking email sending health, cold outbound readiness, or DMARC/SPF spoofing posture for any domain. Checks MX provider, SPF lookup count, DMARC enforcement (p=reject/quarantine/none), DKIM selectors, BIMI, CAA, and live port-443 TLS.',
      inputSchema: {
        domain: z.string().min(3).describe('Public domain name or URL (e.g. caliberfoundry.com).'),
        customDkimSelectors: z.array(z.string()).optional().describe('Optional extra DKIM selector names to probe.'),
        checkTls: z.boolean().optional().default(true).describe('Also inspect port-443 TLS certificate validity.'),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ domain, customDkimSelectors, checkTls }) => {
      if (options?.onBillableDomain) {
        const charge = await options.onBillableDomain();
        if (!charge.allowed) {
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', reason: charge.reason }) }] };
        }
      }
      const report = await auditEmailDeliverability({
        domain,
        customDkimSelectors,
        checkTls,
        allowPrivateHosts: options?.allowPrivateHosts ?? false,
      });
      return { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] };
    }
  );

  server.registerTool(
    'check_domain_ssl_dns',
    {
      title: 'Check Domain TLS Certificate & Core DNS (MX/SPF/CAA)',
      description:
        'Use for fast SSL/TLS expiration and core DNS checks without probing DKIM selectors. Returns TLS subject, issuer, validTo, daysRemaining, MX hosts, SPF policy, and CAA records.',
      inputSchema: {
        domain: z.string().min(3).describe('Public domain name or URL (e.g. stripe.com).'),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ domain }) => {
      if (options?.onBillableDomain) {
        const charge = await options.onBillableDomain();
        if (!charge.allowed) {
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: 'charge_limit_reached', reason: charge.reason }) }] };
        }
      }
      const report = await auditEmailDeliverability({
        domain,
        checkDkim: false,
        checkTls: true,
        allowPrivateHosts: options?.allowPrivateHosts ?? false,
      });
      return { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] };
    }
  );

  return server;
}
