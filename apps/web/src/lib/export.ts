import type { RiskLevel, ScanReport } from './types';

const RISK_LABELS: Record<RiskLevel, string> = {
	low: 'Bajo',
	medium: 'Medio',
	high: 'Alto',
	critical: 'Crítico'
};

const SEVERITY_LABELS: Record<'high' | 'medium' | 'low', string> = {
	high: 'Alta',
	medium: 'Media',
	low: 'Baja'
};

function safeText(value: unknown, fallback = 'No disponible'): string {
	if (typeof value === 'string') {
		const trimmed = value.trim();
		return trimmed.length > 0 ? trimmed : fallback;
	}
	if (typeof value === 'number' && Number.isFinite(value)) {
		return String(value);
	}
	return fallback;
}

function safeList(items: unknown): string[] {
	if (!Array.isArray(items)) return [];
	return items
		.filter((item): item is string => typeof item === 'string')
		.map((item) => item.trim())
		.filter((item) => item.length > 0);
}

export function sanitizeReportFilename(domain: string): string {
	const raw = typeof domain === 'string' ? domain.trim().toLowerCase() : '';
	const withoutExt = raw.endsWith('.md') ? raw.slice(0, -3) : raw;
	const cleaned = withoutExt
		.replace(/[/\\]/g, '-')
		.replace(/\.\.+/g, '.')
		.replace(/[^a-z0-9._-]/g, '-')
		.replace(/-+/g, '-')
		.replace(/^[.-]+|[.-]+$/g, '');

	const base = cleaned.length > 0 ? cleaned : 'reporte-auditoria';
	const prefixed = base.startsWith('surface-auditor-') ? base : `surface-auditor-${base}`;
	return `${prefixed.slice(0, 120)}.md`;
}

export function buildMarkdownReport(report: ScanReport, aiMarkdown?: string | null): string {
	const domain = safeText(report.domain, 'dominio-desconocido');
	const scannedAt = safeText(report.scannedAt);
	const riskScore = Number.isFinite(report.riskScore)
		? Math.min(100, Math.max(0, Math.round(report.riskScore)))
		: 0;
	const riskLabel = RISK_LABELS[report.riskLevel] ?? 'No disponible';

	const httpStatus =
		typeof report.http?.statusCode === 'number' && Number.isFinite(report.http.statusCode)
			? String(Math.trunc(report.http.statusCode))
			: 'Inaccesible';
	const httpUrl = safeText(report.http?.url);
	const server = safeText(report.http?.exposedStack?.server, 'No expuesto');
	const poweredBy = safeText(report.http?.exposedStack?.poweredBy, 'No expuesto');
	const missingCount =
		typeof report.http?.missingCount === 'number' && Number.isFinite(report.http.missingCount)
			? Math.max(0, Math.trunc(report.http.missingCount))
			: 0;

	const lines: string[] = [
		`# Informe de Auditoría OSINT: ${domain}`,
		'',
		`- **Dominio:** ${domain}`,
		`- **Fecha de escaneo:** ${scannedAt}`,
		`- **Puntuación de riesgo:** ${riskScore}/100 (${riskLabel})`,
		''
	];

	const warnings = safeList(report.warnings);
	if (warnings.length > 0) {
		lines.push('## Advertencias del escaneo', '');
		for (const warning of warnings) {
			lines.push(`- ${warning}`);
		}
		lines.push('');
	}

	lines.push(
		'## Superficie HTTP y cabeceras de seguridad',
		'',
		`- **URL evaluada:** ${httpUrl}`,
		`- **Estado HTTP:** ${httpStatus}`,
		`- **Cabeceras ausentes:** ${missingCount}`,
		`- **Cabecera Server:** ${server}`,
		`- **Cabecera X-Powered-By:** ${poweredBy}`,
		''
	);

	const headers = Array.isArray(report.http?.headers) ? report.http.headers : [];
	if (headers.length > 0) {
		for (const header of headers) {
			const name = safeText(header.name, 'cabecera');
			const state = header.present ? 'Presente' : 'Ausente';
			const severity = SEVERITY_LABELS[header.severity] ?? 'Media';
			const value = header.present ? safeText(header.value, 'Sin valor') : 'No configurada';
			const recommendation = safeText(header.recommendation, 'Sin recomendación.');
			lines.push(
				`- **${name}** (${state}, severidad ${severity}): \`${value}\`. Recomendación: ${recommendation}`
			);
		}
		lines.push('');
	}

	const aRecords = safeList(report.dns?.a);
	const aaaaRecords = safeList(report.dns?.aaaa);
	const nsRecords = safeList(report.dns?.ns);
	const txtRecords = safeList(report.dns?.txt);
	const mxRecords = Array.isArray(report.dns?.mx)
		? report.dns.mx.map((entry) => {
				const exchange = safeText(entry?.exchange, 'desconocido');
				const priority =
					typeof entry?.priority === 'number' && Number.isFinite(entry.priority)
						? Math.trunc(entry.priority)
						: 0;
				return `${priority} ${exchange}`;
			})
		: [];

	lines.push(
		'## Auditoría DNS y correo',
		'',
		`- **Registros A:** ${aRecords.length > 0 ? aRecords.join(', ') : 'Ninguno'}`,
		`- **Registros AAAA:** ${aaaaRecords.length > 0 ? aaaaRecords.join(', ') : 'Ninguno'}`,
		`- **Registros MX:** ${mxRecords.length > 0 ? mxRecords.join(', ') : 'Ninguno'}`,
		`- **Registros NS:** ${nsRecords.length > 0 ? nsRecords.join(', ') : 'Ninguno'}`,
		`- **Registros TXT:** ${txtRecords.length > 0 ? txtRecords.join(' | ') : 'Ninguno'}`,
		`- **SPF (${safeText(report.dns?.spf?.policy, 'missing')}):** ${safeText(report.dns?.spf?.detail)}`,
		`  - Registro: ${safeText(report.dns?.spf?.record, 'No configurado')}`,
		`- **DMARC (${safeText(report.dns?.dmarc?.policy, 'missing')}):** ${safeText(report.dns?.dmarc?.detail)}`,
		`  - Registro: ${safeText(report.dns?.dmarc?.record, 'No configurado')}`,
		''
	);

	const subdomains = safeList(report.crt?.subdomains);
	const crtTotal =
		typeof report.crt?.total === 'number' && Number.isFinite(report.crt.total)
			? Math.max(0, Math.trunc(report.crt.total))
			: subdomains.length;

	lines.push(
		'## Subdominios observados (crt.sh)',
		'',
		`- **Total detectado:** ${crtTotal}`,
		''
	);

	if (subdomains.length > 0) {
		for (const sub of subdomains) {
			lines.push(`- ${sub}`);
		}
		lines.push('');
	} else {
		lines.push('No se registraron subdominios en el último muestreo.', '');
	}

	if (report.diff) {
		const added = safeList(report.diff.added);
		const removed = safeList(report.diff.removed);
		lines.push(
			'## Cambios respecto al escaneo previo',
			'',
			`- **Escaneo de referencia:** ${safeText(report.diff.previousScanAt)}`,
			`- **Subdominios agregados:** ${added.length > 0 ? added.join(', ') : 'Ninguno'}`,
			`- **Subdominios removidos:** ${removed.length > 0 ? removed.join(', ') : 'Ninguno'}`,
			''
		);
	}

	if (typeof aiMarkdown === 'string' && aiMarkdown.trim().length > 0) {
		lines.push('## Análisis ejecutivo con IA', '', aiMarkdown.trim(), '');
	}

	return lines.join('\n');
}

export function downloadMarkdownFile(filename: string, content: string): void {
	if (typeof document === 'undefined' || typeof URL === 'undefined') {
		return;
	}

	const safeName = sanitizeReportFilename(filename);
	const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
	const objectUrl = URL.createObjectURL(blob);
	const anchor = document.createElement('a');
	anchor.href = objectUrl;
	anchor.download = safeName;
	anchor.rel = 'noopener';
	document.body.appendChild(anchor);

	try {
		anchor.click();
	} finally {
		anchor.remove();
		setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
	}
}
