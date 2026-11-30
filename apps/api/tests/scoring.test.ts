import { describe, expect, it } from 'bun:test';
import type { DnsScanResult, HttpScanResult, SecurityHeaderResult } from '../src/schemas';
import { calculateRiskScore, UNREACHABLE_HTTP_PENALTY } from '../src/scoring';

function makeDns(overrides: Partial<DnsScanResult> = {}): DnsScanResult {
  return {
    a: ['93.184.216.34'],
    aaaa: [],
    mx: [{ exchange: 'mail.example.com', priority: 10 }],
    ns: ['ns1.example.com'],
    txt: ['v=spf1 -all'],
    spf: {
      present: true,
      record: 'v=spf1 -all',
      policy: 'strict',
      detail: 'Strict SPF'
    },
    dmarc: {
      present: true,
      record: 'v=DMARC1; p=reject',
      policy: 'reject',
      detail: 'Reject DMARC'
    },
    ...overrides
  };
}

function makeAllSixHeaders(present: boolean): SecurityHeaderResult[] {
  return [
    {
      name: 'strict-transport-security',
      present,
      value: present ? 'max-age=31536000' : null,
      severity: 'high',
      recommendation: ''
    },
    {
      name: 'content-security-policy',
      present,
      value: present ? "default-src 'self'" : null,
      severity: 'high',
      recommendation: ''
    },
    {
      name: 'x-frame-options',
      present,
      value: present ? 'DENY' : null,
      severity: 'medium',
      recommendation: ''
    },
    {
      name: 'x-content-type-options',
      present,
      value: present ? 'nosniff' : null,
      severity: 'medium',
      recommendation: ''
    },
    {
      name: 'permissions-policy',
      present,
      value: present ? 'camera=()' : null,
      severity: 'low',
      recommendation: ''
    },
    {
      name: 'referrer-policy',
      present,
      value: present ? 'no-referrer' : null,
      severity: 'low',
      recommendation: ''
    }
  ];
}

function makeHttp(overrides: Partial<HttpScanResult> = {}): HttpScanResult {
  return {
    url: 'https://example.com/',
    statusCode: 200,
    headers: makeAllSixHeaders(true),
    exposedStack: { server: null, poweredBy: null },
    missingCount: 0,
    ...overrides
  };
}

describe('calculateRiskScore', () => {
  it('scores 0 (low) for hardened email, all 6 HTTP headers, and no exposed stack', () => {
    expect(calculateRiskScore(makeDns(), makeHttp())).toEqual({
      riskScore: 0,
      riskLevel: 'low'
    });
  });

  it('scores exact 100 (critical) across Email (40) + 6 Headers (45) + Exposed Stack (15)', () => {
    const dns = makeDns({
      spf: { present: false, record: null, policy: 'missing', detail: '' },
      dmarc: { present: false, record: null, policy: 'missing', detail: '' }
    });
    const http = makeHttp({
      headers: makeAllSixHeaders(false),
      exposedStack: { server: 'nginx/1.24.0', poweredBy: 'Express' },
      missingCount: 6
    });

    expect(calculateRiskScore(dns, http)).toEqual({
      riskScore: 100,
      riskLevel: 'critical'
    });
  });

  it('applies exact 6-header weights (12+12+7+7+4+3=45), deduplicates, and caps at 45', () => {
    const expectedByHeader: Record<string, number> = {
      'strict-transport-security': 12,
      'content-security-policy': 12,
      'x-frame-options': 7,
      'x-content-type-options': 7,
      'permissions-policy': 4,
      'referrer-policy': 3
    };

    for (const [name, weight] of Object.entries(expectedByHeader)) {
      const headers = makeAllSixHeaders(true).map((h) =>
        h.name === name ? { ...h, present: false, value: null } : h
      );
      expect(calculateRiskScore(makeDns(), makeHttp({ headers })).riskScore).toBe(weight);
    }

    const duplicatedMissing = [
      ...makeAllSixHeaders(false),
      {
        name: 'strict-transport-security',
        present: false,
        value: null,
        severity: 'high' as const,
        recommendation: ''
      },
      {
        name: 'custom-extra-header',
        present: false,
        value: null,
        severity: 'high' as const,
        recommendation: ''
      }
    ];
    expect(calculateRiskScore(makeDns(), makeHttp({ headers: duplicatedMissing })).riskScore).toBe(
      45
    );
  });

  it('penalizes DMARC/SPF policies including present-but-missing DMARC tags', () => {
    expect(
      calculateRiskScore(
        makeDns({ dmarc: { present: true, record: 'v=DMARC1; rua=mailto:a@b.c', policy: 'missing', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(22);

    expect(
      calculateRiskScore(
        makeDns({ dmarc: { present: true, record: 'v=DMARC1; p=none', policy: 'none', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(15);

    expect(
      calculateRiskScore(
        makeDns({ dmarc: { present: true, record: 'v=DMARC1; p=quarantine', policy: 'quarantine', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(5);

    expect(
      calculateRiskScore(
        makeDns({ spf: { present: true, record: 'v=spf1 +all', policy: 'permissive', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(18);

    expect(
      calculateRiskScore(
        makeDns({ spf: { present: true, record: 'v=spf1 ?all', policy: 'neutral', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(10);

    expect(
      calculateRiskScore(
        makeDns({ spf: { present: true, record: 'v=spf1 ~all', policy: 'softfail', detail: '' } }),
        makeHttp()
      ).riskScore
    ).toBe(4);
  });

  it('handles unreachable HTTP (statusCode === null) cleanly and maps risk boundaries', () => {
    expect(UNREACHABLE_HTTP_PENALTY).toBe(15);

    const unreachable = makeHttp({
      url: '',
      statusCode: null,
      headers: [],
      exposedStack: { server: 'nginx/1.24.0', poweredBy: 'Express' },
      missingCount: 0
    });

    expect(calculateRiskScore(makeDns(), unreachable)).toEqual({
      riskScore: 15,
      riskLevel: 'low'
    });

    const missingEmail = makeDns({
      spf: { present: false, record: null, policy: 'missing', detail: '' },
      dmarc: { present: false, record: null, policy: 'missing', detail: '' }
    });
    expect(calculateRiskScore(missingEmail, unreachable)).toEqual({
      riskScore: 55,
      riskLevel: 'high'
    });

    // Server without digits (+3), whitespace-only stack (+0), and boundary levels
    expect(
      calculateRiskScore(
        makeDns(),
        makeHttp({ exposedStack: { server: 'cloudflare', poweredBy: '   ' } })
      ).riskScore
    ).toBe(3);

    // Boundary: 24 -> low, 25 -> medium (12+12=24; 5+12+8=25)
    expect(
      calculateRiskScore(
        makeDns(),
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.severity === 'high' ? { ...h, present: false, value: null } : h
          )
        })
      )
    ).toEqual({ riskScore: 24, riskLevel: 'low' });

    expect(
      calculateRiskScore(
        makeDns({
          dmarc: { present: true, record: 'v=DMARC1; p=quarantine', policy: 'quarantine', detail: '' }
        }),
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.name === 'strict-transport-security'
              ? { ...h, present: false, value: null }
              : h
          ),
          exposedStack: { server: 'nginx/1.24.0', poweredBy: null }
        })
      )
    ).toEqual({ riskScore: 25, riskLevel: 'medium' });

    // Boundary: 49 -> medium (15+10+12+12), 50 -> high (22+18+7+3)
    expect(
      calculateRiskScore(
        makeDns({
          dmarc: { present: true, record: 'v=DMARC1; p=none', policy: 'none', detail: '' },
          spf: { present: true, record: 'v=spf1 ?all', policy: 'neutral', detail: '' }
        }),
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.severity === 'high' ? { ...h, present: false, value: null } : h
          )
        })
      )
    ).toEqual({ riskScore: 49, riskLevel: 'medium' });

    expect(
      calculateRiskScore(
        missingEmail,
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.name === 'x-frame-options' ? { ...h, present: false, value: null } : h
          ),
          exposedStack: { server: 'cloudflare', poweredBy: null }
        })
      )
    ).toEqual({ riskScore: 50, riskLevel: 'high' });

    // Boundary: 74 -> high (22+18+12+12+7+3=74), 75 -> critical (22+18+12+12+3+8=75)
    expect(
      calculateRiskScore(
        missingEmail,
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.severity === 'high' ||
            h.name === 'x-frame-options' ||
            h.name === 'referrer-policy'
              ? { ...h, present: false, value: null }
              : h
          )
        })
      )
    ).toEqual({ riskScore: 74, riskLevel: 'high' });

    expect(
      calculateRiskScore(
        missingEmail,
        makeHttp({
          headers: makeAllSixHeaders(true).map((h) =>
            h.severity === 'high' || h.name === 'referrer-policy'
              ? { ...h, present: false, value: null }
              : h
          ),
          exposedStack: { server: 'nginx/1.24.0', poweredBy: null }
        })
      )
    ).toEqual({ riskScore: 75, riskLevel: 'critical' });
  });
});
