import { describe, expect, it } from 'bun:test';
import {
  AnalyzeRequestSchema,
  AnalyzeResponseSchema,
  DiffQuerySchema,
  DiffResponseSchema,
  DomainSchema,
  HistoryListResponseSchema,
  HistoryQuerySchema,
  IdParamSchema,
  ScanReportSchema,
  ScanRequestSchema,
  type ScanReport
} from '../src/schemas';

function buildValidReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    domain: 'example.com',
    scannedAt: '2026-11-30T02:00:00.000Z',
    riskScore: 32,
    riskLevel: 'medium',
    warnings: [],
    crt: {
      subdomains: ['api.example.com', 'www.example.com'],
      total: 2
    },
    dns: {
      a: ['93.184.216.34'],
      aaaa: ['2606:2800:220:1:248:1893:25c8:1946'],
      mx: [{ exchange: 'mail.example.com', priority: 10 }],
      ns: ['ns1.example.com'],
      txt: ['v=spf1 -all'],
      spf: {
        present: true,
        record: 'v=spf1 -all',
        policy: 'strict',
        detail: 'Política SPF estricta (-all).'
      },
      dmarc: {
        present: true,
        record: 'v=DMARC1; p=reject',
        policy: 'reject',
        detail: 'Política DMARC óptima (p=reject).'
      }
    },
    http: {
      url: 'https://example.com/',
      statusCode: 200,
      headers: [
        {
          name: 'strict-transport-security',
          present: true,
          value: 'max-age=31536000',
          severity: 'high',
          recommendation: 'HSTS configurado'
        }
      ],
      exposedStack: {
        server: null,
        poweredBy: null
      },
      missingCount: 0
    },
    ...overrides
  };
}

describe('DomainSchema', () => {
  it('normalizes valid ASCII, punycode, and alphabetic Unicode IDNs', () => {
    expect(DomainSchema.parse('example.com')).toBe('example.com');
    expect(DomainSchema.parse('  Sub.Example.COM  ')).toBe('sub.example.com');
    expect(DomainSchema.parse('a.co')).toBe('a.co');

    const maxLenDomain = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`;
    expect(maxLenDomain.length).toBe(253);
    expect(DomainSchema.parse(maxLenDomain)).toBe(maxLenDomain);

    expect(DomainSchema.parse('example.xn--p1ai')).toBe('example.xn--p1ai');
    expect(DomainSchema.parse('example.xn--vermgensberatung-pwb')).toBe(
      'example.xn--vermgensberatung-pwb'
    );
    expect(DomainSchema.parse('xn--espaa-rta.es')).toBe('xn--espaa-rta.es');
    expect(DomainSchema.parse('xn--bcher-kva.example')).toBe('xn--bcher-kva.example');

    expect(DomainSchema.parse('españa.es')).toBe('xn--espaa-rta.es');
    expect(DomainSchema.parse('ESPAÑA.ES')).toBe('xn--espaa-rta.es');
    expect(DomainSchema.parse('münchen.de')).toBe('xn--mnchen-3ya.de');
    expect(DomainSchema.parse('web2-españa.es')).toBe('xn--web2-espaa-19a.es');
    expect(DomainSchema.parse('e\u0301xample.com')).toBe('xn--xample-9ua.com');
  });

  it('rejects control characters before trimming, whitespace, URLs, and IP literals', () => {
    const invalidInputs = [
      '',
      '   ',
      'a.b',
      'example.com\n',
      '\texample.com',
      'example.com\r',
      'example.com\0',
      ' example.com\n ',
      'example\u00a0.com',
      'example\u2003.com',
      'https://example.com',
      'http://example.com',
      'example.com/path',
      'example.com?q=1',
      'example.com:443',
      'user@example.com',
      'example.com.',
      '.example.com',
      'a..b.com',
      'localhost',
      'example.123',
      '123.123',
      '127.0.0.1',
      '8.8.8.8',
      '::1',
      '[::1]',
      '-bad.com',
      'bad-.com',
      'bad_label.com',
      `${'a'.repeat(64)}.com`,
      `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(62)}`
    ];

    for (const input of invalidInputs) {
      expect(DomainSchema.safeParse(input).success).toBe(false);
    }
  });

  it('rejects homoglyphs, fullwidth punctuation, zero-width chars, and invalid punycode', () => {
    const spoofed = [
      '①②⑦.0.0.1',
      'foo。com',
      'foo／bar.com',
      'foo\u200Bbar.com',
      'foo\u202Ebar.com',
      '✨.com',
      'xn--.com',
      'a.xn--',
      'xn--a.com',
      'xn--example.com',
      'xn--0ci.com',
      'xn--ls8h.com'
    ];

    for (const input of spoofed) {
      expect(DomainSchema.safeParse(input).success).toBe(false);
    }
  });
});

describe('ScanRequestSchema & AnalyzeRequestSchema', () => {
  it('accepts valid ScanRequest and ScanReport payloads with optional id and diff', () => {
    expect(ScanRequestSchema.safeParse({ domain: 'Example.COM' }).success).toBe(true);
    expect(ScanRequestSchema.safeParse({ domain: '127.0.0.1' }).success).toBe(false);

    const minimalValid = AnalyzeRequestSchema.safeParse({ report: buildValidReport() });
    expect(minimalValid.success).toBe(true);

    const fullValid = ScanReportSchema.safeParse(
      buildValidReport({
        id: 42,
        http: {
          url: '',
          statusCode: null,
          headers: [],
          exposedStack: { server: null, poweredBy: null },
          missingCount: 0
        },
        diff: {
          previousScanAt: '2026-11-29T02:00:00Z',
          added: ['new.example.com'],
          removed: []
        }
      })
    );
    expect(fullValid.success).toBe(true);
  });

  it('rejects missing dns/http or malformed bounded fields in AnalyzeRequestSchema', () => {
    const base = buildValidReport();

    const missingDns = { ...base } as Record<string, unknown>;
    delete missingDns.dns;
    expect(AnalyzeRequestSchema.safeParse({ report: missingDns }).success).toBe(false);

    const missingHttp = { ...base } as Record<string, unknown>;
    delete missingHttp.http;
    expect(AnalyzeRequestSchema.safeParse({ report: missingHttp }).success).toBe(false);

    expect(
      AnalyzeRequestSchema.safeParse({
        report: buildValidReport({ domain: '127.0.0.1' })
      }).success
    ).toBe(false);

    expect(
      AnalyzeRequestSchema.safeParse({
        report: buildValidReport({ scannedAt: '2026-11-30' })
      }).success
    ).toBe(false);

    expect(
      AnalyzeRequestSchema.safeParse({
        report: buildValidReport({ riskScore: 101 })
      }).success
    ).toBe(false);

    expect(
      AnalyzeRequestSchema.safeParse({
        report: buildValidReport({
          http: {
            ...base.http,
            url: 'javascript:alert(1)'
          }
        })
      }).success
    ).toBe(false);

    expect(
      AnalyzeRequestSchema.safeParse({
        report: buildValidReport({
          crt: {
            subdomains: Array.from({ length: 5001 }, (_, i) => `s${i}.example.com`),
            total: 5001
          }
        })
      }).success
    ).toBe(false);
  });
});

describe('Query, Param, and Response Schemas', () => {
  it('validates HistoryQuerySchema defaults and bounds', () => {
    expect(HistoryQuerySchema.parse({})).toEqual({ limit: 15 });
    expect(HistoryQuerySchema.parse({ limit: '1' })).toEqual({ limit: 1 });
    expect(HistoryQuerySchema.parse({ limit: '100' })).toEqual({ limit: 100 });
    expect(HistoryQuerySchema.parse({ limit: 25 })).toEqual({ limit: 25 });

    for (const bad of ['', '0', '101', '-1', 'abc', '15px', null, 0, 101, 1.5]) {
      expect(HistoryQuerySchema.safeParse({ limit: bad }).success).toBe(false);
    }
  });

  it('validates IdParamSchema and DiffQuerySchema positive integer IDs', () => {
    expect(IdParamSchema.parse({ id: '1' })).toEqual({ id: 1 });
    expect(IdParamSchema.parse({ id: '420' })).toEqual({ id: 420 });
    expect(DiffQuerySchema.parse({ fromId: '10', toId: '12' })).toEqual({ fromId: 10, toId: 12 });

    for (const bad of ['0', '-1', '01', '1.5', 'abc', '99999999999999999999']) {
      expect(IdParamSchema.safeParse({ id: bad }).success).toBe(false);
      expect(DiffQuerySchema.safeParse({ fromId: bad, toId: '1' }).success).toBe(false);
    }
  });

  it('validates response contract schemas', () => {
    expect(
      HistoryListResponseSchema.safeParse({
        scans: [
          {
            id: 1,
            domain: 'example.com',
            scannedAt: '2026-11-30T02:00:00Z',
            riskScore: 10,
            riskLevel: 'low',
            subdomainCount: 4
          }
        ]
      }).success
    ).toBe(true);

    expect(
      DiffResponseSchema.safeParse({
        domain: 'example.com',
        fromId: 1,
        toId: 2,
        fromScannedAt: '2026-11-29T02:00:00Z',
        toScannedAt: '2026-11-30T02:00:00Z',
        added: ['new.example.com'],
        removed: ['old.example.com']
      }).success
    ).toBe(true);

    expect(
      AnalyzeResponseSchema.safeParse({
        markdown: '## Resumen Ejecutivo',
        generatedAt: '2026-11-30T02:00:00Z'
      }).success
    ).toBe(true);
    expect(
      AnalyzeResponseSchema.safeParse({
        markdown: '',
        generatedAt: '2026-11-30T02:00:00Z'
      }).success
    ).toBe(false);
  });
});
