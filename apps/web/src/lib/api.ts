import type {
	AnalyzeResponse,
	ApiErrorPayload,
	HealthResponse,
	HistorySummary,
	ScanDiffResult,
	ScanReport
} from './types';

export class ApiClientError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfter?: number;

	constructor(message: string, status: number, code: string, retryAfter?: number) {
		super(message);
		this.name = 'ApiClientError';
		this.status = status;
		this.code = code;
		this.retryAfter = retryAfter;
	}
}

const DEFAULT_MESSAGES: Record<number, { message: string; code: string }> = {
	400: {
		message: 'Solicitud inválida. Revisa los parámetros enviados.',
		code: 'VALIDATION_ERROR'
	},
	404: {
		message: 'El recurso solicitado no existe en el servidor.',
		code: 'NOT_FOUND'
	},
	413: {
		message: 'El contenido enviado excede el tamaño máximo permitido.',
		code: 'PAYLOAD_TOO_LARGE'
	},
	422: {
		message: 'El dominio fue rechazado por política de seguridad o fallo de resolución DNS.',
		code: 'UNPROCESSABLE_ENTITY'
	},
	429: {
		message: 'Has superado el límite de peticiones permitido. Espera antes de reintentar.',
		code: 'RATE_LIMITED'
	},
	502: {
		message: 'El proveedor externo de análisis devolvió una respuesta inválida.',
		code: 'LLM_UPSTREAM_ERROR'
	},
	503: {
		message: 'El servicio de análisis con IA no está configurado o no está disponible.',
		code: 'LLM_NOT_CONFIGURED'
	},
	504: {
		message: 'Tiempo de espera agotado al consultar el servicio externo.',
		code: 'LLM_TIMEOUT'
	}
};

function parseRetryAfter(response: Response, payload?: Partial<ApiErrorPayload>): number | undefined {
	if (typeof payload?.retryAfter === 'number' && Number.isFinite(payload.retryAfter) && payload.retryAfter > 0) {
		return Math.ceil(payload.retryAfter);
	}
	const rawHeader = response.headers.get('Retry-After')?.trim();
	if (rawHeader && /^\d+$/.test(rawHeader)) {
		const seconds = Number.parseInt(rawHeader, 10);
		if (seconds > 0) return seconds;
	}
	return undefined;
}

async function requestJson<T>(
	path: string,
	init?: RequestInit,
	fetcher: typeof fetch = fetch
): Promise<T> {
	let response: Response;
	try {
		response = await fetcher(path, init);
	} catch {
		throw new ApiClientError(
			'No se pudo conectar con el servidor de Surface Auditor.',
			0,
			'NETWORK_ERROR'
		);
	}

	let parsedBody: unknown = null;
	try {
		const text = await response.text();
		if (text.trim().length > 0) {
			parsedBody = JSON.parse(text);
		}
	} catch {
		parsedBody = null;
	}

	if (!response.ok) {
		const payload =
			parsedBody && typeof parsedBody === 'object' ? (parsedBody as Partial<ApiErrorPayload>) : undefined;
		const fallback = DEFAULT_MESSAGES[response.status] ?? {
			message: `Error inesperado del servidor (HTTP ${response.status}).`,
			code: 'HTTP_ERROR'
		};
		const retryAfter = response.status === 429 ? parseRetryAfter(response, payload) : undefined;
		const rawMsg = typeof payload?.error === 'string' ? payload.error.trim() : '';
		const message =
			rawMsg ||
			(response.status === 429 && retryAfter
				? `Has superado el límite de peticiones permitido. Espera ${retryAfter} segundos antes de reintentar.`
				: fallback.message);
		const code = typeof payload?.code === 'string' && payload.code.trim() ? payload.code.trim() : fallback.code;

		throw new ApiClientError(message, response.status, code, retryAfter);
	}

	if (parsedBody === null || typeof parsedBody !== 'object') {
		throw new ApiClientError(
			'El servidor devolvió una respuesta vacía o con formato inválido.',
			502,
			'INVALID_RESPONSE'
		);
	}

	return parsedBody as T;
}

export function fetchHealth(fetcher: typeof fetch = fetch): Promise<HealthResponse> {
	return requestJson<HealthResponse>('/api/health', { method: 'GET' }, fetcher);
}

export function runScan(domain: string, fetcher: typeof fetch = fetch): Promise<ScanReport> {
	return requestJson<ScanReport>(
		'/api/scan',
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ domain })
		},
		fetcher
	);
}

export function runAnalyze(report: ScanReport, fetcher: typeof fetch = fetch): Promise<AnalyzeResponse> {
	return requestJson<AnalyzeResponse>(
		'/api/analyze',
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ report })
		},
		fetcher
	);
}

export async function fetchHistory(limit = 15, fetcher: typeof fetch = fetch): Promise<HistorySummary[]> {
	const safeLimit = Number.isFinite(limit) ? Math.min(100, Math.max(1, Math.trunc(limit))) : 15;
	const data = await requestJson<{ scans?: HistorySummary[] }>(
		`/api/history?limit=${safeLimit}`,
		{ method: 'GET' },
		fetcher
	);
	return Array.isArray(data.scans) ? data.scans : [];
}

export function fetchScanById(id: number, fetcher: typeof fetch = fetch): Promise<ScanReport> {
	if (!Number.isSafeInteger(id) || id <= 0) {
		return Promise.reject(new ApiClientError('El identificador de escaneo debe ser un entero positivo.', 400, 'VALIDATION_ERROR'));
	}
	return requestJson<ScanReport>(`/api/history/${id}`, { method: 'GET' }, fetcher);
}

export function fetchHistoryDiff(
	fromId: number,
	toId: number,
	fetcher: typeof fetch = fetch
): Promise<ScanDiffResult> {
	if (!Number.isSafeInteger(fromId) || fromId <= 0 || !Number.isSafeInteger(toId) || toId <= 0) {
		return Promise.reject(
			new ApiClientError('Los identificadores de comparación deben ser enteros positivos.', 400, 'VALIDATION_ERROR')
		);
	}
	const params = new URLSearchParams({
		fromId: String(fromId),
		toId: String(toId)
	});
	return requestJson<ScanDiffResult>(`/api/history/diff?${params.toString()}`, { method: 'GET' }, fetcher);
}
