import type { ScanReport } from './types';

// Puntaje: DMARC none (+15) + SPF softfail (+4) + cabeceras ausentes (12+4+3=19) + stack nginx/1.24.0 (+8) + Express (+7) = 53 (high).
export const DEMO_REPORT: ScanReport = {
	domain: 'auditoria-demo.example.com',
	scannedAt: '2026-04-10T14:30:00.000Z',
	riskScore: 53,
	riskLevel: 'high',
	warnings: [
		'Registro DMARC en modo monitoreo (p=none); los correos suplantados no se bloquean.',
		'Cabeceras Server y X-Powered-By exponen versiones exactas de la infraestructura HTTP.'
	],
	crt: {
		subdomains: [
			'api.auditoria-demo.example.com',
			'app.auditoria-demo.example.com',
			'auditoria-demo.example.com',
			'cdn.auditoria-demo.example.com',
			'staging.auditoria-demo.example.com'
		],
		total: 5
	},
	dns: {
		a: ['192.0.2.10', '192.0.2.11'],
		aaaa: ['2001:db8::10'],
		mx: [
			{ exchange: 'mx1.auditoria-demo.example.com', priority: 10 },
			{ exchange: 'mx2.auditoria-demo.example.com', priority: 20 }
		],
		ns: ['ns1.auditoria-demo.example.com', 'ns2.auditoria-demo.example.com'],
		txt: [
			'v=spf1 include:_spf.auditoria-demo.example.com ~all',
			'google-site-verification=demo-token-surface-auditor'
		],
		spf: {
			present: true,
			record: 'v=spf1 include:_spf.auditoria-demo.example.com ~all',
			policy: 'softfail',
			detail: 'Política SPF con ~all (softfail): marca remitentes no autorizados sin rechazarlos.'
		},
		dmarc: {
			present: true,
			record: 'v=DMARC1; p=none; rua=mailto:dmarc@auditoria-demo.example.com',
			policy: 'none',
			detail: 'Política DMARC en modo monitoreo (p=none): solo reporta fallos sin aplicar cuarentena ni rechazo.'
		}
	},
	http: {
		url: 'https://auditoria-demo.example.com/',
		statusCode: 200,
		headers: [
			{
				name: 'strict-transport-security',
				present: true,
				value: 'max-age=31536000; includeSubDomains',
				severity: 'high',
				recommendation:
					'Configurar HSTS (ej. max-age=31536000; includeSubDomains; preload) para forzar conexiones HTTPS.'
			},
			{
				name: 'content-security-policy',
				present: false,
				value: null,
				severity: 'high',
				recommendation:
					"Definir una política CSP restrictiva (default-src 'self') para mitigar ataques XSS e inyección de scripts."
			},
			{
				name: 'x-frame-options',
				present: true,
				value: 'SAMEORIGIN',
				severity: 'medium',
				recommendation:
					'Añadir X-Frame-Options: DENY o SAMEORIGIN (o frame-ancestors en CSP) para prevenir Clickjacking.'
			},
			{
				name: 'x-content-type-options',
				present: true,
				value: 'nosniff',
				severity: 'medium',
				recommendation:
					'Establecer X-Content-Type-Options: nosniff para evitar MIME-type sniffing en el navegador.'
			},
			{
				name: 'permissions-policy',
				present: false,
				value: null,
				severity: 'low',
				recommendation:
					'Configurar Permissions-Policy para restringir APIs sensibles del navegador (cámara, micrófono, geolocalización).'
			},
			{
				name: 'referrer-policy',
				present: false,
				value: null,
				severity: 'low',
				recommendation:
					'Configurar Referrer-Policy (ej. strict-origin-when-cross-origin o no-referrer) para limitar fuga de URLs.'
			}
		],
		exposedStack: {
			server: 'nginx/1.24.0',
			poweredBy: 'Express'
		},
		missingCount: 3
	},
	diff: {
		previousScanAt: '2026-04-03T14:30:00.000Z',
		added: ['staging.auditoria-demo.example.com'],
		removed: ['legacy.auditoria-demo.example.com']
	}
};
