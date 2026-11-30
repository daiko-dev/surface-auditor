import type { DnsScanResult, HeaderSeverity, HttpScanResult } from './schemas';

export const UNREACHABLE_HTTP_PENALTY = 15;

const HEADER_PENALTIES: Record<string, number> = {
  'strict-transport-security': 12,
  'content-security-policy': 12,
  'x-frame-options': 7,
  'x-content-type-options': 7,
  'permissions-policy': 4,
  'referrer-policy': 3
};

function fallbackHeaderPenalty(severity: HeaderSeverity): number {
  if (severity === 'high') return 12;
  if (severity === 'medium') return 7;
  return 4;
}

export function calculateRiskScore(dns: DnsScanResult, http: HttpScanResult): {
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
} {
  let score = 0;

  // Email anti-spoofing penalties (up to 40 pts)
  if (!dns.dmarc.present || dns.dmarc.policy === 'missing') {
    score += 22;
  } else if (dns.dmarc.policy === 'none') {
    score += 15;
  } else if (dns.dmarc.policy === 'quarantine') {
    score += 5;
  }

  if (!dns.spf.present || dns.spf.policy === 'missing') {
    score += 18;
  } else if (dns.spf.policy === 'permissive') {
    score += 18;
  } else if (dns.spf.policy === 'neutral') {
    score += 10;
  } else if (dns.spf.policy === 'softfail') {
    score += 4;
  }

  // HTTP telemetry: avoid silent 0-pt pass or false 45-pt header loss when unreachable.
  if (http.statusCode === null) {
    score += UNREACHABLE_HTTP_PENALTY;
  } else {
    // Deduplicated HTTP security headers penalties (up to 45 pts across 6 headers)
    const seenHeaders = new Set<string>();
    let headerPenalty = 0;
    for (const header of http.headers) {
      const key = header.name.trim().toLowerCase();
      if (seenHeaders.has(key)) continue;
      seenHeaders.add(key);
      if (!header.present) {
        headerPenalty += HEADER_PENALTIES[key] ?? fallbackHeaderPenalty(header.severity);
      }
    }
    score += Math.min(45, headerPenalty);

    // Exposed stack penalties (up to 15 pts)
    const server = http.exposedStack.server?.trim() ?? '';
    if (server.length > 0 && /\d/.test(server)) {
      score += 8;
    } else if (server.length > 0) {
      score += 3;
    }

    const poweredBy = http.exposedStack.poweredBy?.trim() ?? '';
    if (poweredBy.length > 0) {
      score += 7;
    }
  }

  const riskScore = Math.min(100, Math.max(0, score));

  let riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low';
  if (riskScore >= 75) riskLevel = 'critical';
  else if (riskScore >= 50) riskLevel = 'high';
  else if (riskScore >= 25) riskLevel = 'medium';

  return { riskScore, riskLevel };
}
