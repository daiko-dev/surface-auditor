import type { HeaderSeverity, HttpScanResult, SecurityHeaderResult } from '../schemas';

interface HeaderSpec {
  name: string;
  severity: HeaderSeverity;
  recommendation: string;
}

const SECURITY_HEADERS: HeaderSpec[] = [
  {
    name: 'strict-transport-security',
    severity: 'high',
    recommendation:
      'Configurar HSTS (ej. max-age=31536000; includeSubDomains; preload) para forzar conexiones HTTPS.'
  },
  {
    name: 'content-security-policy',
    severity: 'high',
    recommendation:
      'Definir una política CSP restrictiva (default-src \'self\') para mitigar ataques XSS e inyección de scripts.'
  },
  {
    name: 'x-frame-options',
    severity: 'medium',
    recommendation:
      'Añadir X-Frame-Options: DENY o SAMEORIGIN (o frame-ancestors en CSP) para prevenir Clickjacking.'
  },
  {
    name: 'x-content-type-options',
    severity: 'medium',
    recommendation:
      'Establecer X-Content-Type-Options: nosniff para evitar MIME-type sniffing en el navegador.'
  },
  {
    name: 'permissions-policy',
    severity: 'low',
    recommendation:
      'Configurar Permissions-Policy para restringir APIs sensibles del navegador (cámara, micrófono, geolocalización).'
  }
];

export async function scanHttp(domain: string): Promise<HttpScanResult> {
  const targetUrl = `https://${domain}`;
  const response = await fetch(targetUrl, {
    method: 'GET',
    redirect: 'follow',
    signal: AbortSignal.timeout(5000),
    headers: {
      'User-Agent': 'surface-auditor/1.0 (passive-security-headers-check)'
    }
  });

  const headers: SecurityHeaderResult[] = SECURITY_HEADERS.map((spec) => {
    const value = response.headers.get(spec.name);
    return {
      name: spec.name,
      present: value !== null && value.trim().length > 0,
      value: value ?? null,
      severity: spec.severity,
      recommendation: spec.recommendation
    };
  });

  const server = response.headers.get('server');
  const poweredBy = response.headers.get('x-powered-by');
  const missingCount = headers.filter((h) => !h.present).length;

  return {
    url: response.url || targetUrl,
    statusCode: response.status,
    headers,
    exposedStack: {
      server: server ?? null,
      poweredBy: poweredBy ?? null
    },
    missingCount
  };
}
