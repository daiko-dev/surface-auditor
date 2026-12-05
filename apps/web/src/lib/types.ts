export type HeaderSeverity = 'high' | 'medium' | 'low';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface SecurityHeaderResult {
	name: string;
	present: boolean;
	value: string | null;
	severity: HeaderSeverity;
	recommendation: string;
}

export interface HttpScanResult {
	url: string;
	statusCode: number | null;
	headers: SecurityHeaderResult[];
	exposedStack: {
		server: string | null;
		poweredBy: string | null;
	};
	missingCount: number;
}

export interface SpfAnalysis {
	present: boolean;
	record: string | null;
	policy: 'strict' | 'softfail' | 'neutral' | 'permissive' | 'missing';
	detail: string;
}

export interface DmarcAnalysis {
	present: boolean;
	record: string | null;
	policy: 'reject' | 'quarantine' | 'none' | 'missing';
	detail: string;
}

export interface DnsScanResult {
	a: string[];
	aaaa: string[];
	mx: Array<{ exchange: string; priority: number }>;
	ns: string[];
	txt: string[];
	spf: SpfAnalysis;
	dmarc: DmarcAnalysis;
}

export interface CrtScanResult {
	subdomains: string[];
	total: number;
}

export interface SubdomainDiff {
	previousScanAt: string;
	added: string[];
	removed: string[];
}

export interface ScanReport {
	id?: number;
	domain: string;
	scannedAt: string;
	riskScore: number;
	riskLevel: RiskLevel;
	warnings: string[];
	crt: CrtScanResult;
	dns: DnsScanResult;
	http: HttpScanResult;
	diff?: SubdomainDiff | null;
}

export interface HistorySummary {
	id: number;
	domain: string;
	scannedAt: string;
	riskScore: number;
	riskLevel: RiskLevel;
	subdomainCount: number;
}

export interface ScanDiffResult {
	domain: string;
	fromId: number;
	toId: number;
	fromScannedAt: string;
	toScannedAt: string;
	added: string[];
	removed: string[];
}

export interface AnalyzeResponse {
	markdown: string;
	generatedAt: string;
}

export interface HealthResponse {
	status: 'ok';
	service: string;
	timestamp: string;
	llmConfigured: boolean;
}

export interface ApiErrorPayload {
	error: string;
	code: string;
	retryAfter?: number;
	issues?: unknown[];
}
