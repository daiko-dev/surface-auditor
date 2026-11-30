import { describe, expect, it } from 'bun:test';
import http from 'node:http';
import {
  createPinnedLookup,
  isBlockedIp,
  SsrfError,
  validateAndResolveDomain,
  validateTargetUrl
} from '../src/security/ssrf';

describe('isBlockedIp', () => {
  it('blocks all 15 reserved IPv4 CIDRs including 192.88.99.0/24', () => {
    const blockedIpv4 = [
      '0.0.0.0',
      '0.10.20.30',
      '10.0.0.1',
      '10.255.255.254',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.255.255.254',
      '169.254.169.254',
      '172.16.0.1',
      '172.31.255.254',
      '192.0.0.1',
      '192.0.2.1',
      '192.88.99.1',
      '192.168.1.1',
      '198.18.0.1',
      '198.19.255.254',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '239.255.255.255',
      '240.0.0.1',
      '255.255.255.255'
    ];

    for (const ip of blockedIpv4) {
      expect(isBlockedIp(ip)).toBe(true);
    }
  });

  it('allows public IPv4 addresses immediately adjacent to reserved ranges', () => {
    const publicIpv4 = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '100.63.255.255',
      '100.128.0.1',
      '172.15.255.255',
      '172.32.0.1',
      '192.88.98.255',
      '192.88.100.1',
      '192.167.255.255',
      '198.17.255.255',
      '198.20.0.1'
    ];

    for (const ip of publicIpv4) {
      expect(isBlockedIp(ip)).toBe(false);
    }
  });

  it('blocks all 16 special IPv6 CIDRs across compressed, expanded, zone-ID, and embedded forms', () => {
    const blockedIpv6 = [
      '::',
      '0:0:0:0:0:0:0:0',
      '::1',
      '0:0:0:0:0:0:0:1',
      '0000:0000:0000:0000:0000:0000:0000:0001',
      '::127.0.0.1',
      '::0.0.0.0',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '0:0:0:0:0:ffff:7f00:1',
      '0:0:0:0:0:ffff:7f00:0001',
      '::ffff:169.254.169.254',
      '::ffff:8.8.8.8',
      '::ffff:0:127.0.0.1',
      '::ffff:0:7f00:1',
      '64:ff9b::127.0.0.1',
      '64:ff9b::7f00:1',
      '64:ff9b:1::1',
      '100::1',
      '2001::1',
      '2001:2::1',
      '2001:db8::1',
      '2002:7f00:1::',
      '2002:a9fe:a9fe::1',
      '2002:c058:6301::',
      '2002:0808:0808::',
      'fc00::1',
      'fd00::1',
      'fdff::1',
      'fe80::1',
      'fe80::1%eth0',
      'fe81::1',
      'febf::ffff',
      'fec0::1',
      'feff::1',
      'ff00::1',
      'ff02::1'
    ];

    for (const ip of blockedIpv6) {
      expect(isBlockedIp(ip)).toBe(true);
    }
  });

  it('allows public IPv6 addresses including boundary fc0::1 and fails closed on invalid IPs', () => {
    expect(isBlockedIp('2606:4700:4700::1111')).toBe(false);
    expect(isBlockedIp('2606:4700:4700::1111%eth0')).toBe(false);
    expect(isBlockedIp('2001:4860:4860::8888')).toBe(false);
    expect(isBlockedIp('fc0::1')).toBe(false);
    expect(isBlockedIp('100:0:0:1::1')).toBe(false);
    expect(isBlockedIp('fe00::1')).toBe(false);

    for (const invalid of [
      '',
      'not-an-ip',
      '[::1]',
      'fe80::1%',
      'fe80::1%eth%0',
      '127.0.0.1/8',
      '0177.0.0.1',
      '2130706433'
    ]) {
      expect(isBlockedIp(invalid)).toBe(true);
    }
  });
});

describe('validateAndResolveDomain', () => {
  it('blocks internal/reserved hostnames before DNS lookup with SSRF_BLOCKED', async () => {
    let lookupCalls = 0;
    const spyLookup = async () => {
      lookupCalls++;
      return [{ address: '93.184.216.34', family: 4 }];
    };

    const blockedNames = [
      'localhost',
      'localhost.',
      'LOCALHOST.',
      'sub.localhost',
      'printer.local',
      'printer.local.',
      'metadata.google.internal',
      'metadata.google.internal.',
      'svc.localdomain',
      '1.0.0.127.in-addr.arpa',
      'router.home.arpa',
      'db.intranet',
      'api.corp',
      'nas.lan',
      'hidden.onion',
      'bad.invalid'
    ];

    for (const host of blockedNames) {
      let caught: unknown;
      try {
        await validateAndResolveDomain(host, spyLookup);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(SsrfError);
      expect((caught as SsrfError).code).toBe('SSRF_BLOCKED');
    }

    expect(lookupCalls).toBe(0);
  });

  it('resolves public domains, deduplicates IPs, and rejects private or rebinding DNS answers', async () => {
    const ok = await validateAndResolveDomain('Example.COM', async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 }
    ]);
    expect(ok.domain).toBe('example.com');
    expect(ok.resolvedIps).toEqual(['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']);

    await expect(
      validateAndResolveDomain('mixed.example', async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '::ffff:7f00:1', family: 6 }
      ])
    ).rejects.toMatchObject({ name: 'SsrfError', code: 'SSRF_BLOCKED' });

    let attempt = 0;
    const rebindLookup = async () => {
      attempt++;
      return [{ address: attempt === 1 ? '93.184.216.34' : '127.0.0.1', family: 4 }];
    };
    expect((await validateAndResolveDomain('rebind.example', rebindLookup)).resolvedIps).toEqual([
      '93.184.216.34'
    ]);
    await expect(validateAndResolveDomain('rebind.example', rebindLookup)).rejects.toMatchObject({
      name: 'SsrfError',
      code: 'SSRF_BLOCKED'
    });
  });

  it('throws DNS_RESOLUTION_FAILED on empty results or lookup errors', async () => {
    await expect(validateAndResolveDomain('empty.example', async () => [])).rejects.toMatchObject({
      name: 'SsrfError',
      code: 'DNS_RESOLUTION_FAILED'
    });

    await expect(
      validateAndResolveDomain('down.example', async () => {
        throw new Error('ENOTFOUND');
      })
    ).rejects.toMatchObject({
      name: 'SsrfError',
      code: 'DNS_RESOLUTION_FAILED'
    });
  });
});

describe('createPinnedLookup', () => {
  it('supports { all: true } clones, family filtering, 2-arg calls, and host validation', () => {
    expect(() => createPinnedLookup('example.com', [])).toThrow(SsrfError);
    expect(() => createPinnedLookup('example.com', ['not-an-ip'])).toThrow(SsrfError);

    const pinned = createPinnedLookup('Example.COM.', [
      '93.184.216.34',
      '2606:4700:4700::1111'
    ]);

    pinned('example.com', { all: true }, (err, results) => {
      expect(err).toBeNull();
      expect(Array.isArray(results)).toBe(true);
      const list = results as Array<{ address: string; family: number }>;
      expect(list).toEqual([
        { address: '93.184.216.34', family: 4 },
        { address: '2606:4700:4700::1111', family: 6 }
      ]);
      // Simulate Bun ClientRequest sorting results in place to confirm fresh clones.
      list.sort((a, b) => b.family - a.family);
    });

    pinned('EXAMPLE.COM', { all: true }, (err, results) => {
      expect(err).toBeNull();
      expect(results).toEqual([
        { address: '93.184.216.34', family: 4 },
        { address: '2606:4700:4700::1111', family: 6 }
      ]);
    });

    pinned('example.com', { family: 6 }, (err, addr, fam) => {
      expect(err).toBeNull();
      expect(addr).toBe('2606:4700:4700::1111');
      expect(fam).toBe(6);
    });

    pinned('example.com', (err, addr, fam) => {
      expect(err).toBeNull();
      expect(addr).toBe('93.184.216.34');
      expect(fam).toBe(4);
    });

    pinned('evil.com', { all: true }, (err) => {
      expect(err).toBeInstanceOf(SsrfError);
    });
  });

  it('connects node:http.request over local 127.0.0.1 and ::1 sockets via pinned lookup', async () => {
    const runSocketCheck = async (bindHost: '127.0.0.1' | '::1') => {
      const server = http.createServer((req, res) => {
        res.writeHead(200, { 'x-pinned-host': req.headers.host ?? '' });
        res.end('ok');
      });

      await new Promise<void>((resolve) => server.listen(0, bindHost, () => resolve()));
      try {
        const addr = server.address();
        if (!addr || typeof addr === 'string') throw new Error('Expected address info');

        const lookup = createPinnedLookup('pinned.example', [bindHost]);
        const result = await new Promise<{ statusCode: number; header: string | string[] | undefined }>(
          (resolve, reject) => {
            const req = http.request(
              {
                agent: false,
                hostname: 'pinned.example',
                port: addr.port,
                path: '/probe',
                headers: { Host: `pinned.example:${addr.port}` },
                lookup
              },
              (res) => {
                const header = res.headers['x-pinned-host'];
                res.resume();
                res.on('end', () => resolve({ statusCode: res.statusCode ?? 0, header }));
              }
            );
            req.on('error', reject);
            req.end();
          }
        );

        expect(result.statusCode).toBe(200);
        expect(result.header).toBe(`pinned.example:${addr.port}`);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    };

    await runSocketCheck('127.0.0.1');
    await runSocketCheck('::1');
  });
});

describe('validateTargetUrl', () => {
  it('allows valid http/https URLs on ports 80/443 and public IPs', async () => {
    const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

    const domainRes = await validateTargetUrl('https://Example.COM:443/login?next=1', publicLookup);
    expect(domainRes.url.hostname).toBe('example.com');
    expect(domainRes.resolvedIps).toEqual(['93.184.216.34']);

    const ipRes = await validateTargetUrl('https://93.184.216.34/status', publicLookup);
    expect(ipRes.resolvedIps).toEqual(['93.184.216.34']);

    const v6Res = await validateTargetUrl('http://[2606:4700:4700::1111]:80/', publicLookup);
    expect(v6Res.resolvedIps).toEqual(['2606:4700:4700::1111']);
  });

  it('blocks unsafe schemes, credentials, non-80/443 ports, IP literals, and DNS rebinding', async () => {
    const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

    const blockedUrls = [
      'file:///etc/passwd',
      'ftp://example.com/file',
      'javascript:alert(1)',
      'https://example.com/\nfoo',
      'https://user:pass@example.com/',
      'https://user@example.com/',
      'https://example.com:8443/',
      'http://example.com:8080/',
      'http://example.com:22/',
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1/admin',
      'http://0x7f000001/',
      'http://0177.0.0.1./',
      'http://[::1]/',
      'http://[0:0:0:0:0:0:0:1]/',
      'http://[::ffff:7f00:1]/',
      'http://metadata.google.internal./'
    ];

    for (const url of blockedUrls) {
      await expect(validateTargetUrl(url, publicLookup)).rejects.toBeInstanceOf(SsrfError);
    }

    await expect(
      validateTargetUrl('https://rebind.example/', async () => [{ address: '127.0.0.1', family: 4 }])
    ).rejects.toMatchObject({ name: 'SsrfError', code: 'SSRF_BLOCKED' });
  });
});
