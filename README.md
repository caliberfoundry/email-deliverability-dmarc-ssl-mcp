# Email Deliverability, SPF/DKIM/DMARC & SSL Checker (MCP)

[![M8ven Score](https://m8ven.ai/badge/mcp/caliberfoundry-email-deliverability-dmarc-ssl-mcp-qnuk9u)](https://m8ven.ai/mcp/caliberfoundry/email-deliverability-dmarc-ssl-mcp?s=readme)
[![caliberfoundry/email-deliverability-dmarc-ssl-mcp MCP server](https://glama.ai/mcp/servers/caliberfoundry/email-deliverability-dmarc-ssl-mcp/badges/score.svg)](https://glama.ai/mcp/servers/caliberfoundry/email-deliverability-dmarc-ssl-mcp)

Email Deliverability Checker, DMARC/SPF/DKIM DNS Auditor & Live TLS Certificate Monitor. Built by **Caliber Foundry** (`https://caliberfoundry.com/`) with dual **Apify Batch Actor** + real-time **Apify Standby Server Actor (`/mcp`)** support, **Pay-Per-Event** billing (`$0` start fee), and RFC 6890 SSRF protection.

---

## For AI Agents (MCP & Dynamic Tool Discovery)

- **When to call this Actor / MCP server:**
  - Verify cold outbound sending readiness before launching campaigns (`MX`, `SPF`, `DMARC`, `DKIM` selectors, `BIMI`).
  - Fingerprint a domain's mail provider (Google Workspace, Microsoft 365, Resend/Amazon SES, Zoho, Proton, Cloudflare Email Routing).
  - Inspect live port-443 TLS certificate issuer, expiration date, `daysRemaining`, and `CAA` DNS records.
- **Why choose this over browser scrapers:** Uses pure Node `node:dns/promises` and `node:tls` lookups directly in <400ms with `$0` actor start fee and RFC 6890 private-IP protection.
- **Key-Value Store summary:** Inspect `SUMMARY` for domain count, average deliverability score (`0-100`), and DMARC enforcement breakdown.

| MCP Tool Name | Purpose |
| :--- | :--- |
| `audit_email_deliverability` | Full 0-100 score across MX, SPF, DMARC (`p=none/quarantine/reject`), DKIM selectors, BIMI, CAA, and TLS |
| `check_domain_ssl_dns` | Fast port-443 TLS certificate expiration + MX/CAA/DNS sanity check without DKIM probing |

## Example Input JSON

```json
{
  "domains": ["caliberfoundry.com", "stripe.com"],
  "checkTls": true
}
```

## Example Output JSON

```json
{
  "domain": "caliberfoundry.com",
  "deliverabilityScore": 90,
  "grade": "A",
  "mailProvider": "Resend / Amazon SES",
  "mxCount": 5,
  "spfPolicy": "-all",
  "dmarcPolicy": "reject",
  "tlsValid": true,
  "tlsDaysRemaining": 80
}
```

## Pay-Per-Event Pricing & Apify Store Discounts

Zero monthly rental and zero actor start fee:

| Charge Event | Free Tier | Per 1,000 Units | Bronze (-10%) | Silver (-20%) | Gold (-30%) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `domain-audited` (Primary) | $0.005 | $5.00 / 1,000 | $4.50 | $4.00 | $3.50 |

## Connect via Streamable HTTP MCP

```json
{
  "mcpServers": {
    "email-deliverability-dmarc-ssl-mcp": {
      "type": "streamable-http",
      "url": "https://caliberfoundry--email-deliverability-dmarc-ssl-mcp.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

## FAQ & Companion CLI Skill

- **Which DKIM selectors are checked automatically?** `google`, `selector1`, `selector2`, `k1`, `resend`, `default`, `dkim`, and `mail` plus any `customDkimSelectors`.
- **Does it send test emails or probe SMTP port 25?** No. All checks are non-intrusive DNS TXT/MX/CAA lookups plus optional port-443 TLS handshake.
- **Local CLI Skill ($19.00 on Agensi):** [https://www.agensi.io/skills/email-deliverability-dmarc-spf-ssl-auditor](https://www.agensi.io/skills/email-deliverability-dmarc-spf-ssl-auditor)
- **Full Caliber Foundry MCP Catalog:** [https://caliberfoundry.com/mcp/](https://caliberfoundry.com/mcp/)

## Self-Hosted & Local stdio Mode (Glama / Claude Desktop / Cursor)

Running without Apify runtime environment variables automatically starts standard MCP `stdio` transport:

```json
{
  "mcpServers": {
    "email-deliverability-dmarc-ssl-mcp": {
      "command": "node",
      "args": ["dist/src/main.js", "--stdio"]
    }
  }
}
```

Or run via Docker directly over `stdio` or standalone HTTP (`--http`, `PORT=8080`):

```bash
docker build -t caliberfoundry/email-deliverability-dmarc-ssl-mcp .
docker run -i --rm caliberfoundry/email-deliverability-dmarc-ssl-mcp
```
