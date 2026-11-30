import type { DnsScanResult, HttpScanResult } from './schemas';

export function calculateRiskScore(dns: DnsScanResult, http: HttpScanResult): {
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
} {
  let score = 0;

  // Email anti-spoofing penalties (up to 40 pts)
  if (!dns.dmarc.present) {
    score += 22;
  } else if (dns.dmarc.policy === 'none') {
    score += 15;
  } else if (dns.dmarc.policy === 'quarantine') {
    score += 5;
  }

  if (!dns.spf.present) {
    score += 18;
  } else if (dns.spf.policy === 'permissive') {
    score += 18;
  } else if (dns.spf.policy === 'neutral') {
    score += 10;
  } else if (dns.spf.policy === 'softfail') {
    score += 4;
  }

  // HTTP security headers penalties (up to 45 pts)
  for (const header of http.headers) {
    if (!header.present) {
      if (header.severity === 'high') score += 12;
      else if (header.severity === 'medium') score += 8;
      else score += 5;
    }
  }

  // Exposed stack penalties (up to 15 pts)
  if (http.exposedStack.server && /\d/.test(http.exposedStack.server)) {
    score += 8;
  } else if (http.exposedStack.server) {
    score += 3;
  }

  if (http.exposedStack.poweredBy) {
    score += 7;
  }

  const riskScore = Math.min(100, Math.max(0, score));

  let riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low';
  if (riskScore >= 75) riskLevel = 'critical';
  else if (riskScore >= 50) riskLevel = 'high';
  else if (riskScore >= 25) riskLevel = 'medium';

  return { riskScore, riskLevel };
}
