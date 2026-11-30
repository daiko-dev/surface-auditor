import { describe, expect, it } from 'bun:test';
import http from 'node:http';
import net from 'node:net';
import { scanCrt } from '../src/scanners/crt';
import { analyzeDmarc, analyzeSpf, scanDns } from '../src/scanners/dns';
import { executePinnedHttpRequest, scanHttp, SECURITY_HEADERS } from '../src/scanners/http';
import { createPinnedLookup, SsrfError } from '../src/security/ssrf';

describe('scanCrt', () => {
  it('cleans multi-line SANs, strips repeated wildcards/trailing dots, filters invalid entries, and sorts deterministically', async () => {
    let seenUrl = '';
    const prevEnv = process.env.CRT_API_URL;
    process.env.CRT_API_URL = 'http://crt.mock.local/';

    try {
      const result = await scanCrt('Example.COM.', {
        fetcher: (async (url: string | URL | Request) => {
          seenUrl = String(url);
          return new Response(
            JSON.stringify([
              {
                name_value:
                  '*.Zebra.Example.com.\n*.*.API.example.com\nexample.com\nnotexample.com\nbad host.example.com\nevil<script>.example.com\na..b.example.com\n-bad.example.com'
              },
              {
                name_value: '',
                common_name: 'alpha.example.com'
              },
              {
                name_value: 'api.example.com'
              },
              null
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        })
      });

      expect(seenUrl).toBe('http://crt.mock.local/?q=%.example.com&output=json');
      expect(result).toEqual({
        subdomains: ['alpha.example.com', 'api.example.com', 'example.com', 'zebra.example.com'],
        total: 4
      });
    } finally {
      if (prevEnv === undefined) delete process.env.CRT_API_URL;
      else process.env.CRT_API_URL = prevEnv;
    }
  });

  it('handles empty arrays, HTTP gateway failures, non-JSON HTML, and non-array JSON safely', async () => {
    const empty = await scanCrt('example.com', {
      fetcher: (async () => new Response('[]', { status: 200 }))
    });
    expect(empty).toEqual({ subdomains: [], total: 0 });

    let cancelled = false;
    const nonOkResponse = {
      ok: false,
      status: 502,
      body: {
        cancel: async () => {
          cancelled = true;
        }
      }
    } as unknown as Response;

    await expect(
      scanCrt('example.com', { fetcher: (async () => nonOkResponse) })
    ).rejects.toThrow('HTTP 502');
    expect(cancelled).toBe(true);

    await expect(
      scanCrt('example.com', {
        fetcher: (async () => new Response('<html>502 Bad Gateway</html>', { status: 200 }))
      })
    ).rejects.toThrow('no JSON');

    await expect(
      scanCrt('example.com', {
        fetcher: (async () => new Response('{"error":"rate_limited"}', { status: 200 }))
      })
    ).rejects.toThrow('arreglo JSON');
  });

  it('enforces streaming maxBytes and maxSubdomains caps', async () => {
    let streamCancelled = false;
    const oversizedStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new TextEncoder().encode('x'.repeat(200)));
      },
      cancel() {
        streamCancelled = true;
      }
    });

    await expect(
      scanCrt('example.com', {
        maxBytes: 150,
        fetcher: (async () => new Response(oversizedStream, { status: 200 }))
      })
    ).rejects.toThrow('límite');
    expect(streamCancelled).toBe(true);

    const many = Array.from({ length: 10 }, (_, i) => ({
      name_value: `s${i}.example.com`
    }));
    const capped = await scanCrt('example.com', {
      maxSubdomains: 3,
      fetcher: (async () => new Response(JSON.stringify(many), { status: 200 }))
    });
    expect(capped.total).toBe(3);
    expect(capped.subdomains).toEqual(['s0.example.com', 's1.example.com', 's2.example.com']);
  });
});

describe('scanDns, SPF, and DMARC', () => {
  it('evaluates SPF strictly per RFC 7208 edge cases', () => {
    expect(analyzeSpf([]).policy).toBe('missing');
    expect(analyzeSpf(['v=spf10 -all']).policy).toBe('missing');
    expect(analyzeSpf(['v=spf1 include:not+all.example.com -all']).policy).toBe('strict');
    expect(analyzeSpf(['V=SPF1 ~all']).policy).toBe('softfail');
    expect(analyzeSpf(['v=spf1 ?all']).policy).toBe('neutral');
    expect(analyzeSpf(['v=spf1 redirect=_spf.example.com']).policy).toBe('neutral');
    expect(analyzeSpf(['v=spf1 +all']).policy).toBe('permissive');
    expect(analyzeSpf(['v=spf1 a mx all']).policy).toBe('permissive');

    const multi = analyzeSpf(['v=spf1 -all', 'v=spf1 ~all']);
    expect(multi.present).toBe(true);
    expect(multi.policy).toBe('permissive');
    expect(multi.detail).toContain('Múltiples registros SPF');
  });

  it('evaluates DMARC strictly per RFC 7489 edge cases', () => {
    expect(analyzeDmarc([]).policy).toBe('missing');
    expect(analyzeDmarc(['v=dmarc10; p=reject']).policy).toBe('missing');
    expect(analyzeDmarc(['v=DMARC1; p=reject']).policy).toBe('reject');
    expect(analyzeDmarc(['v=DMARC1; sp=reject; p=quarantine']).policy).toBe('quarantine');
    expect(analyzeDmarc(['v=DMARC1; sp=reject; p=none']).policy).toBe('none');

    const missingTagInRua = analyzeDmarc(['v=DMARC1; rua=mailto:sec@example.com?p=reject']);
    expect(missingTagInRua.present).toBe(true);
    expect(missingTagInRua.policy).toBe('missing');

    const missingPolicy = analyzeDmarc(['v=DMARC1; rua=mailto:dmarc@example.com']);
    expect(missingPolicy.present).toBe(true);
    expect(missingPolicy.policy).toBe('missing');

    const multi = analyzeDmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none']);
    expect(multi.present).toBe(true);
    expect(multi.policy).toBe('missing');
    expect(multi.detail).toContain('Múltiples registros DMARC');
  });

  it('treats ENODATA/ENOTFOUND as empty without DoH calls or warnings, and rescues transient timeouts via DoH fallback', async () => {
    let dohCalls = 0;
    const warnings: string[] = [];

    const noDataResult = await scanDns('example.com.', {
      resolver: {
        resolve4: async () => ['93.184.216.34'],
        resolve6: async () => {
          throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
        },
        resolveMx: async () => [
          { exchange: 'backup.example.com.', priority: 20 },
          { exchange: 'primary.example.com.', priority: 10 }
        ],
        resolveNs: async () => ['ns1.example.com.'],
        resolveTxt: async (name) => {
          if (name.startsWith('_dmarc.')) {
            throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
          }
          return [['v=spf1 ', '-all']];
        }
      },
      fetcher: (async () => {
        dohCalls++;
        return new Response('{}', { status: 200 });
      }),
      onWarning: (w) => warnings.push(w)
    });

    expect(dohCalls).toBe(0);
    expect(warnings).toEqual([]);
    expect(noDataResult.aaaa).toEqual([]);
    expect(noDataResult.mx).toEqual([
      { exchange: 'primary.example.com', priority: 10 },
      { exchange: 'backup.example.com', priority: 20 }
    ]);
    expect(noDataResult.ns).toEqual(['ns1.example.com']);
    expect(noDataResult.spf.policy).toBe('strict');
    expect(noDataResult.dmarc.policy).toBe('missing');

    // Simulate Bun resolveTxt timeout + primary DoH 503 failing over to secondary DoH JSON.
    const fallbackWarnings: string[] = [];
    const dohFallbackResult = await scanDns('example.com', {
      timeoutMs: 25,
      dohTimeoutMs: 500,
      dohUrls: ['http://doh1.mock/dns-query', 'http://doh2.mock/resolve'],
      resolver: {
        resolve4: async () => ['93.184.216.34'],
        resolve6: async () => [],
        resolveMx: async () => {
          throw Object.assign(new Error('ESERVFAIL'), { code: 'ESERVFAIL' });
        },
        resolveNs: async () => ['ns1.example.com'],
        resolveTxt: () => new Promise(() => {})
      },
      fetcher: (async (url: string | URL | Request) => {
        const target = String(url);
        if (target.startsWith('http://doh1.mock')) {
          return new Response('down', { status: 503 });
        }
        if (target.includes('type=MX')) {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [
                { type: 5, data: 'cname.ignored.example.' },
                { type: 15, data: '5 mail.example.com.' }
              ]
            }),
            { status: 200 }
          );
        }
        if (target.includes('_dmarc.example.com')) {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }]
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [
              { type: 5, data: 'alias.example.com.' },
              { type: 16, data: '"v=spf1 " "include:mail\\032-all"' },
              { type: 16, data: '"v=spf1 -all"' }
            ]
          }),
          { status: 200 }
        );
      }),
      onWarning: (w) => fallbackWarnings.push(w)
    });

    expect(fallbackWarnings).toEqual([]);
    expect(dohFallbackResult.mx).toEqual([{ exchange: 'mail.example.com', priority: 5 }]);
    expect(dohFallbackResult.dmarc.policy).toBe('reject');
    expect(dohFallbackResult.txt[0]).toBe('v=spf1 include:mail -all');
  });

  it('emits onWarning when both native DNS and all DoH endpoints fail', async () => {
    const warnings: string[] = [];
    const res = await scanDns('example.com', {
      resolver: {
        resolve4: async () => {
          throw Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });
        },
        resolve6: async () => [],
        resolveMx: async () => [],
        resolveNs: async () => [],
        resolveTxt: async () => []
      },
      dohUrls: ['http://doh.mock/dns-query'],
      fetcher: (async () => new Response('error', { status: 500 })),
      onWarning: (w) => warnings.push(w)
    });

    expect(res.a).toEqual([]);
    expect(warnings.length).toBe(1);
    expect(warnings[0]).toContain('A');
  });
});

describe('scanHttp & executePinnedHttpRequest', () => {
  it('includes all 6 OWASP headers, truncates values, and validates pinned IPs', async () => {
    expect(SECURITY_HEADERS.map((h) => h.name)).toEqual([
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'permissions-policy',
      'referrer-policy'
    ]);

    const longHeader = 'a'.repeat(700);
    const longStack = 'nginx/1.24.0-' + 'x'.repeat(200);

    const res = await scanHttp('example.com', ['93.184.216.34'], {
      requestFn: async () => ({
        statusCode: 200,
        headers: {
          'Strict-Transport-Security': longHeader,
          'content-security-policy': "default-src 'self'",
          'x-frame-options': ['DENY', 'SAMEORIGIN'],
          'referrer-policy': '   ',
          Server: longStack,
          'x-powered-by': 'Express'
        }
      })
    });

    expect(res.url).toBe('https://example.com/');
    expect(res.statusCode).toBe(200);
    expect(res.headers.find((h) => h.name === 'strict-transport-security')?.value?.length).toBe(512);
    expect(res.headers.find((h) => h.name === 'x-frame-options')?.value).toBe('DENY, SAMEORIGIN');
    expect(res.headers.find((h) => h.name === 'referrer-policy')).toMatchObject({
      present: false,
      value: ''
    });
    expect(res.missingCount).toBe(3);
    expect(res.exposedStack.server?.length).toBe(128);
    expect(res.exposedStack.poweredBy).toBe('Express');

    await expect(scanHttp('localhost', ['93.184.216.34'])).rejects.toBeInstanceOf(SsrfError);
    await expect(scanHttp('example.com', [])).rejects.toBeInstanceOf(SsrfError);
    await expect(scanHttp('example.com', ['127.0.0.1'])).rejects.toBeInstanceOf(SsrfError);
    await expect(scanHttp('example.com', ['93.184.216.34', '::ffff:7f00:1'])).rejects.toBeInstanceOf(
      SsrfError
    );
  });

  it('follows validated relative/public redirects up to maxRedirects and blocks SSRF redirect hops', async () => {
    const hopHosts: string[] = [];
    const lookupFn = async (host: string) => {
      if (host === 'rebind.example') return [{ address: '127.0.0.1', family: 4 }];
      if (host === 'www.example.com') return [{ address: '93.184.216.35', family: 4 }];
      return [{ address: '93.184.216.34', family: 4 }];
    };

    const ok = await scanHttp('example.com', ['93.184.216.34'], {
      lookupFn,
      requestFn: async ({ url }) => {
        hopHosts.push(url.toString());
        if (url.toString() === 'https://example.com/') {
          return { statusCode: 302, headers: { location: '/v2' } };
        }
        if (url.toString() === 'https://example.com/v2') {
          return { statusCode: 301, headers: { location: 'https://www.example.com/final' } };
        }
        return { statusCode: 200, headers: { 'referrer-policy': 'no-referrer' } };
      }
    });

    expect(hopHosts).toEqual([
      'https://example.com/',
      'https://example.com/v2',
      'https://www.example.com/final'
    ]);
    expect(ok.url).toBe('https://www.example.com/final');

    await expect(
      scanHttp('example.com', ['93.184.216.34'], {
        maxRedirects: 2,
        lookupFn,
        requestFn: async ({ url }) => ({
          statusCode: 302,
          headers: { location: `${url.origin}/next-${Math.random()}` }
        })
      })
    ).rejects.toThrow('Demasiadas redirecciones');

    const maliciousLocations = [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1/admin',
      'http://[::1]/',
      'http://[::ffff:7f00:1]/',
      'http://0x7f000001/',
      'https://user:pass@www.example.com/',
      'https://www.example.com:8443/',
      'file:///etc/passwd',
      'https://metadata.google.internal/',
      'https://rebind.example/'
    ];

    for (const loc of maliciousLocations) {
      let requestsMade = 0;
      await expect(
        scanHttp('example.com', ['93.184.216.34'], {
          lookupFn,
          requestFn: async () => {
            requestsMade++;
            return { statusCode: 302, headers: { location: loc } };
          }
        })
      ).rejects.toBeInstanceOf(SsrfError);
      expect(requestsMade).toBe(1);
    }
  });

  it('destroys streaming bodies immediately and enforces timeout on real ephemeral HTTP sockets', async () => {
    const server = http.createServer((req, res) => {
      if (req.url === '/hang') {
        return;
      }
      res.writeHead(200, {
        'content-type': 'text/plain',
        'x-seen-host': req.headers.host ?? '',
        'referrer-policy': 'strict-origin'
      });
      res.write('head');
      const interval = setInterval(() => {
        if (!res.destroyed) res.write('chunk-');
      }, 20);
      res.on('close', () => clearInterval(interval));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    try {
      const addr = server.address();
      if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');

      const lookup = createPinnedLookup('ephemeral.test', ['127.0.0.1']);
      const streamRes = await executePinnedHttpRequest({
        url: new URL(`http://ephemeral.test:${addr.port}/stream`),
        resolvedIps: ['127.0.0.1'],
        timeoutMs: 1000,
        lookup
      });

      expect(streamRes.statusCode).toBe(200);
      expect(streamRes.headers['x-seen-host']).toBe(`ephemeral.test:${addr.port}`);
      expect(streamRes.headers['referrer-policy']).toBe('strict-origin');

      await expect(
        executePinnedHttpRequest({
          url: new URL(`http://ephemeral.test:${addr.port}/hang`),
          resolvedIps: ['127.0.0.1'],
          timeoutMs: 40,
          lookup
        })
      ).rejects.toThrow('HTTP_TIMEOUT');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('sends the target domain as wire TLS SNI rather than the pinned IP', async () => {
    let clientHelloBytes = Buffer.alloc(0);
    const tcpServer = net.createServer((socket) => {
      socket.once('data', (chunk) => {
        clientHelloBytes = Buffer.from(chunk);
        socket.destroy();
      });
    });

    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    try {
      const addr = tcpServer.address();
      if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');

      const lookup = createPinnedLookup('sni-check.example', ['127.0.0.1']);
      await executePinnedHttpRequest({
        url: new URL(`https://sni-check.example:${addr.port}/`),
        resolvedIps: ['127.0.0.1'],
        timeoutMs: 1000,
        lookup
      }).catch(() => {});

      const helloText = clientHelloBytes.toString('latin1');
      expect(helloText.includes('sni-check.example')).toBe(true);
      expect(helloText.includes('127.0.0.1')).toBe(false);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });
});
