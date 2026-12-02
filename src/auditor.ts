import dns from 'node:dns/promises';
import tls from 'node:tls';
import { assertSafePublicDomain } from './ssrf.js';

export interface EmailDeliverabilityReport {
  domain: string;
  deliverabilityScore: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  mailProvider: string;
  mxCount: number;
  mxRecords: Array<{ exchange: string; priority: number }>;
  spfRecord: string | null;
  spfPolicy: string | null;
  spfLookupEstimate: number;
  dmarcRecord: string | null;
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | null;
  dmarcRua: string | null;
  dkimSelectorsFound: string[];
  bimiRecord: string | null;
  caaRecords: string[];
  tlsValid: boolean | null;
  tlsSubject: string | null;
  tlsIssuer: string | null;
  tlsValidTo: string | null;
  tlsDaysRemaining: number | null;
  findings: string[];
  error: string | null;
  auditedAt: string;
}

export const DEFAULT_DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'k1', 'resend', 'default', 'dkim', 'mail'];

/**
 * Parses SPF all-qualifier policy and counts external DNS lookup mechanisms against RFC 7208 10-lookup cap.
 */
export function parseSpfPolicy(spf: string | null): { policy: string | null; lookupEstimate: number } {
  if (!spf) return { policy: null, lookupEstimate: 0 };
  const qMatch = spf.match(/([+\-~?]?all)\b/i);
  const policy = qMatch ? qMatch[1].toLowerCase() : null;
  const tokens = spf.split(/\s+/);
  let lookupEstimate = 0;
  for (const t of tokens) {
    if (/^(include:|redirect=|a\b|a:|mx\b|mx:|ptr\b|exists:)/i.test(t)) lookupEstimate++;
  }
  return { policy, lookupEstimate };
}

/**
 * Extracts DMARC p= enforcement policy and rua= reporting URI from _dmarc TXT record.
 */
export function parseDmarcRecord(dmarc: string | null): {
  policy: 'reject' | 'quarantine' | 'none' | null;
  rua: string | null;
} {
  if (!dmarc) return { policy: null, rua: null };
  const pMatch = dmarc.match(/\bp=(reject|quarantine|none)\b/i);
  const ruaMatch = dmarc.match(/\brua=([^;\s]+)/i);
  return {
    policy: pMatch ? (pMatch[1].toLowerCase() as 'reject' | 'quarantine' | 'none') : null,
    rua: ruaMatch ? ruaMatch[1] : null,
  };
}

/**
 * Fingerprints likely email provider from MX exchange hostnames.
 */
export function detectMailProvider(exchanges: string[]): string {
  const joined = exchanges.join(' ').toLowerCase();
  if (!joined) return 'None';
  if (joined.includes('google.com') || joined.includes('googlemail.com') || joined.includes('smtp.google.com')) return 'Google Workspace';
  if (joined.includes('outlook.com') || joined.includes('protection.outlook.com')) return 'Microsoft 365';
  if (joined.includes('amazonaws.com') || joined.includes('amazonses.com')) return 'Amazon SES / Resend';
  if (joined.includes('zoho.')) return 'Zoho Mail';
  if (joined.includes('protonmail.ch') || joined.includes('proton.me')) return 'Proton Mail';
  if (joined.includes('cloudflare.net')) return 'Cloudflare Email Routing';
  if (joined.includes('mimecast.')) return 'Mimecast';
  if (joined.includes('pphosted.')) return 'Proofpoint';
  if (joined.includes('fastmail.')) return 'Fastmail';
  return 'Custom / Other';
}

async function checkTlsCertificate(host: string, timeoutMs: number): Promise<{
  valid: boolean;
  subject: string | null;
  issuer: string | null;
  validTo: string | null;
  daysRemaining: number | null;
}> {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, timeout: timeoutMs }, () => {
      try {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        socket.end();
        const validTo = cert?.valid_to ? String(cert.valid_to) : null;
        const expiryMs = validTo ? Date.parse(validTo) : NaN;
        const daysRemaining = Number.isFinite(expiryMs) ? Math.floor((expiryMs - Date.now()) / 86400000) : null;
        resolve({
          valid: Boolean(authorized && (daysRemaining === null || daysRemaining > 0)),
          subject: cert?.subject?.CN ? String(cert.subject.CN) : null,
          issuer: cert?.issuer?.O ? String(cert.issuer.O) : null,
          validTo,
          daysRemaining,
        });
      } catch {
        socket.destroy();
        resolve({ valid: false, subject: null, issuer: null, validTo: null, daysRemaining: null });
      }
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, subject: null, issuer: null, validTo: null, daysRemaining: null });
    });
    socket.on('error', () => {
      resolve({ valid: false, subject: null, issuer: null, validTo: null, daysRemaining: null });
    });
  });
}

/**
 * Audits a public domain across MX, SPF, DMARC, DKIM selectors, BIMI, CAA, and optional port-443 TLS.
 */
export async function auditEmailDeliverability(options: {
  domain: string;
  customDkimSelectors?: string[];
  checkDkim?: boolean;
  checkTls?: boolean;
  timeoutMs?: number;
  allowPrivateHosts?: boolean;
}): Promise<EmailDeliverabilityReport> {
  const auditedAt = new Date().toISOString();
  let domain: string;
  try {
    domain = await assertSafePublicDomain(options.domain, options.allowPrivateHosts ?? false);
  } catch (err) {
    return {
      domain: options.domain,
      deliverabilityScore: 0,
      grade: 'F',
      mailProvider: 'Blocked / Invalid',
      mxCount: 0,
      mxRecords: [],
      spfRecord: null,
      spfPolicy: null,
      spfLookupEstimate: 0,
      dmarcRecord: null,
      dmarcPolicy: null,
      dmarcRua: null,
      dkimSelectorsFound: [],
      bimiRecord: null,
      caaRecords: [],
      tlsValid: null,
      tlsSubject: null,
      tlsIssuer: null,
      tlsValidTo: null,
      tlsDaysRemaining: null,
      findings: [err instanceof Error ? err.message : String(err)],
      error: err instanceof Error ? err.message : String(err),
      auditedAt,
    };
  }

  const selectors = Array.from(
    new Set([
      ...(options.checkDkim === false ? [] : DEFAULT_DKIM_SELECTORS),
      ...(options.customDkimSelectors ?? []).map((s) => s.trim()).filter(Boolean),
    ])
  );

  const [mxRaw, rootTxtRaw, dmarcTxtRaw, bimiTxtRaw, caaRaw, tlsRes, dkimResults] = await Promise.all([
    dns.resolveMx(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => []),
    dns.resolveTxt(`_dmarc.${domain}`).catch(() => []),
    dns.resolveTxt(`default._bimi.${domain}`).catch(() => []),
    dns.resolveCaa(domain).catch(() => []),
    options.checkTls === false ? Promise.resolve(null) : checkTlsCertificate(domain, options.timeoutMs ?? 6000),
    Promise.all(
      selectors.map(async (sel) => {
        const recs = await dns.resolveTxt(`${sel}._domainkey.${domain}`).catch(() => []);
        const joined = recs.flat().join('');
        return /p=|v=dkim1/i.test(joined) ? sel : null;
      })
    ),
  ]);

  const mxRecords = [...mxRaw].sort((a, b) => a.priority - b.priority);
  const mailProvider = detectMailProvider(mxRecords.map((m) => m.exchange));
  const rootTxts = rootTxtRaw.map((chunks) => chunks.join(''));
  const spfRecord = rootTxts.find((t) => /^v=spf1\b/i.test(t)) ?? null;
  const spfParsed = parseSpfPolicy(spfRecord);

  const dmarcTxts = dmarcTxtRaw.map((chunks) => chunks.join(''));
  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t)) ?? null;
  const dmarcParsed = parseDmarcRecord(dmarcRecord);

  const bimiRecord = bimiTxtRaw.map((c) => c.join('')).find((t) => /^v=BIMI1\b/i.test(t)) ?? null;
  const caaRecords = caaRaw.map((c) => `${c.issue || c.issuewild || c.iodef || 'tag'}`);
  const dkimSelectorsFound = dkimResults.filter((s): s is string => Boolean(s));

  let score = 0;
  const findings: string[] = [];

  if (mxRecords.length > 0) score += 20;
  else findings.push('No MX records configured for domain');

  if (spfRecord) {
    score += spfParsed.policy === '-all' ? 20 : spfParsed.policy === '~all' ? 16 : 10;
    if (spfParsed.lookupEstimate > 10) findings.push(`SPF exceeds RFC 7208 10 DNS lookup limit (~${spfParsed.lookupEstimate})`);
    if (spfParsed.policy !== '-all' && spfParsed.policy !== '~all') findings.push(`Weak SPF all-policy: ${spfParsed.policy ?? 'missing'}`);
  } else {
    findings.push('Missing v=spf1 TXT record');
  }

  if (dmarcRecord) {
    if (dmarcParsed.policy === 'reject') score += 25;
    else if (dmarcParsed.policy === 'quarantine') score += 20;
    else {
      score += 12;
      findings.push('DMARC is in monitoring mode (p=none); upgrade to p=quarantine or p=reject');
    }
    if (!dmarcParsed.rua) findings.push('DMARC lacks rua= aggregate reporting address');
  } else {
    findings.push('Missing _dmarc TXT record');
  }

  if (dkimSelectorsFound.length > 0) score += 15;
  else if (options.checkDkim !== false) findings.push('No common DKIM selector keys detected (may use custom selector)');

  if (tlsRes) {
    if (tlsRes.valid) {
      score += 15;
      if (tlsRes.daysRemaining !== null && tlsRes.daysRemaining < 14) {
        score -= 5;
        findings.push(`TLS certificate expires soon (${tlsRes.daysRemaining} days remaining)`);
      }
    } else {
      findings.push('Port 443 TLS check failed or certificate invalid');
    }
  } else {
    score += 10;
  }

  if (caaRecords.length > 0 || bimiRecord) score += 5;

  const finalScore = Math.max(0, Math.min(100, score));
  const grade: EmailDeliverabilityReport['grade'] =
    finalScore >= 90 ? 'A' : finalScore >= 75 ? 'B' : finalScore >= 60 ? 'C' : finalScore >= 40 ? 'D' : 'F';

  return {
    domain,
    deliverabilityScore: finalScore,
    grade,
    mailProvider,
    mxCount: mxRecords.length,
    mxRecords,
    spfRecord,
    spfPolicy: spfParsed.policy,
    spfLookupEstimate: spfParsed.lookupEstimate,
    dmarcRecord,
    dmarcPolicy: dmarcParsed.policy,
    dmarcRua: dmarcParsed.rua,
    dkimSelectorsFound,
    bimiRecord,
    caaRecords,
    tlsValid: tlsRes ? tlsRes.valid : null,
    tlsSubject: tlsRes ? tlsRes.subject : null,
    tlsIssuer: tlsRes ? tlsRes.issuer : null,
    tlsValidTo: tlsRes ? tlsRes.validTo : null,
    tlsDaysRemaining: tlsRes ? tlsRes.daysRemaining : null,
    findings,
    error: null,
    auditedAt,
  };
}
