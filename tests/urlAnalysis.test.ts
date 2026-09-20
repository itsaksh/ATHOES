import { describe, it, expect } from 'vitest';
import { analyzeUrl, WEB_SCHEMES } from '../desktop/scanner/urlAnalysis';

describe('URL parsing', () => {
  it('parses an ordinary HTTPS URL', () => {
    const a = analyzeUrl('https://example.com/page')!;
    expect(a.scheme).toBe('https:');
    expect(a.hostname).toBe('example.com');
    expect(a.isHttps).toBe(true);
    expect(a.isWebScheme).toBe(true);
    expect(a.pathname).toBe('/page');
    expect(a.labels).toEqual(['example', 'com']);
  });

  it('parses an HTTP URL without treating it as a different kind of thing', () => {
    const a = analyzeUrl('http://example.com/')!;
    expect(a.scheme).toBe('http:');
    expect(a.isHttps).toBe(false);
    expect(a.isWebScheme).toBe(true);
  });

  it('lowercases an uppercase hostname', () => {
    expect(analyzeUrl('https://EXAMPLE.COM/Path')!.hostname).toBe('example.com');
  });

  it('preserves path case — only the hostname is case-insensitive', () => {
    expect(analyzeUrl('https://example.com/MixedCase')!.pathname).toBe('/MixedCase');
  });

  it('removes a trailing dot from the hostname', () => {
    expect(analyzeUrl('https://example.com./x')!.hostname).toBe('example.com');
    expect(analyzeUrl('https://example.com./x')!.hostname).toBe(analyzeUrl('https://example.com/x')!.hostname);
  });
});

describe('ports', () => {
  it('treats an implicit default port as no port', () => {
    const a = analyzeUrl('https://example.com/')!;
    expect(a.port).toBeNull();
    expect(a.hasNonDefaultPort).toBe(false);
  });

  it('treats an explicitly written default port as the default', () => {
    expect(analyzeUrl('https://example.com:443/')!.hasNonDefaultPort).toBe(false);
    expect(analyzeUrl('http://example.com:80/')!.hasNonDefaultPort).toBe(false);
  });

  it('records a non-default port', () => {
    const a = analyzeUrl('https://example.com:8443/')!;
    expect(a.port).toBe(8443);
    expect(a.hasNonDefaultPort).toBe(true);
  });

  it('does not confuse the two schemes default ports', () => {
    // 80 is default for http but NOT for https.
    expect(analyzeUrl('https://example.com:80/')!.hasNonDefaultPort).toBe(true);
  });
});

describe('query, fragment and userinfo', () => {
  it('detects a query string without retaining a judgement about it', () => {
    const a = analyzeUrl('https://example.com/s?q=hello')!;
    expect(a.hasQuery).toBe(true);
    expect(a.hasFragment).toBe(false);
  });

  it('detects a fragment', () => {
    expect(analyzeUrl('https://example.com/#section')!.hasFragment).toBe(true);
  });

  it('detects embedded credentials and masks the password', () => {
    const a = analyzeUrl('https://alice:hunter2@example.com/')!;
    expect(a.hasUserInfo).toBe(true);
    expect(a.userInfo).toBe('alice:***');
    expect(a.userInfo).not.toContain('hunter2');
    // Crucially, the real host is the one after the @.
    expect(a.hostname).toBe('example.com');
  });

  it('detects a username-only userinfo section', () => {
    const a = analyzeUrl('https://paypal.com@evil.example/')!;
    expect(a.hasUserInfo).toBe(true);
    expect(a.hostname).toBe('evil.example');
  });

  it('reports no userinfo for an ordinary URL', () => {
    expect(analyzeUrl('https://example.com/')!.hasUserInfo).toBe(false);
  });
});

describe('IP hosts', () => {
  it('recognizes an IPv4 host', () => {
    const a = analyzeUrl('http://192.168.1.10/admin')!;
    expect(a.hostIsIpv4).toBe(true);
    expect(a.hostIsIpv6).toBe(false);
    expect(a.labels).toEqual([]);
  });

  it('recognizes an IPv6 host', () => {
    const a = analyzeUrl('http://[2001:db8::1]/x')!;
    expect(a.hostIsIpv6).toBe(true);
    expect(a.hostIsIpv4).toBe(false);
  });

  it('does not mistake a dotted hostname for an IPv4 address', () => {
    const a = analyzeUrl('https://1.2.3.example.com/')!;
    expect(a.hostIsIpv4).toBe(false);
  });

  it('rejects out-of-range octets as an IP', () => {
    // The URL parser normalizes some of these; whatever it yields must not be
    // reported as a valid dotted quad.
    const a = analyzeUrl('https://999.999.999.999.example/');
    expect(a?.hostIsIpv4).toBe(false);
  });
});

describe('punycode', () => {
  it('flags a punycode label', () => {
    expect(analyzeUrl('https://xn--80ak6aa92e.com/')!.hasPunycode).toBe(true);
  });

  it('converts a Unicode hostname to punycode and detects it', () => {
    const a = analyzeUrl('https://пример.test/')!;
    expect(a.hasPunycode).toBe(true);
    expect(a.hostname).toContain('xn--');
  });

  it('does not flag an ordinary ASCII hostname', () => {
    expect(analyzeUrl('https://example.com/')!.hasPunycode).toBe(false);
  });
});

describe('malformed and non-web input', () => {
  it('returns null rather than throwing for unparseable input', () => {
    for (const bad of ['', '   ', 'not a url', '///', 'http://', null, undefined, 42, {}]) {
      expect(analyzeUrl(bad as unknown), `should reject ${JSON.stringify(bad)}`).toBeNull();
    }
  });

  it('parses a non-web scheme but marks it as not a web scheme', () => {
    for (const url of ['file:///C:/Windows/System32', 'data:text/html,<h1>x', 'javascript:alert(1)']) {
      const a = analyzeUrl(url);
      expect(a, `${url} should parse`).not.toBeNull();
      expect(a!.isWebScheme, `${url} must not be a web scheme`).toBe(false);
    }
  });

  it('exposes exactly the two supported web schemes', () => {
    expect([...WEB_SCHEMES].sort()).toEqual(['http:', 'https:']);
  });
});

describe('determinism', () => {
  it('produces an identical analysis every time', () => {
    const url = 'https://Sub.Example.COM:8443/a/b?q=1#frag';
    const runs = Array.from({ length: 20 }, () => JSON.stringify(analyzeUrl(url)));
    expect(new Set(runs).size).toBe(1);
  });

  it('normalizes equivalent inputs to the same hostname', () => {
    const forms = ['https://EXAMPLE.com/', 'https://example.COM/', 'https://example.com./'];
    const hosts = forms.map((f) => analyzeUrl(f)!.hostname);
    expect(new Set(hosts).size).toBe(1);
  });
});
