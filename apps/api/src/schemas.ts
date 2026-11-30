import { z } from 'zod';

export const DomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3, 'El dominio debe tener al menos 3 caracteres')
  .max(253, 'El dominio excede la longitud máxima permitida')
  .regex(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    'Formato de dominio inválido. Usa un dominio válido sin protocolo ni rutas (ej. ejemplo.com)'
  );

export const ScanRequestSchema = z.object({
  domain: DomainSchema
});

export type HeaderSeverity = 'high' | 'medium' | 'low';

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
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  warnings: string[];
  crt: CrtScanResult;
  dns: DnsScanResult;
  http: HttpScanResult;
  diff?: SubdomainDiff | null;
}

export const AnalyzeRequestSchema = z.object({
  report: z.object({
    domain: z.string(),
    scannedAt: z.string(),
    riskScore: z.number().min(0).max(100),
    riskLevel: z.enum(['low', 'medium', 'high', 'critical']),
    warnings: z.array(z.string()),
    crt: z.object({
      subdomains: z.array(z.string()),
      total: z.number()
    }),
    dns: z.any(),
    http: z.any()
  })
});
