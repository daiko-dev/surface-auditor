import { isIP } from 'node:net';
import { domainToASCII, domainToUnicode } from 'node:url';
import { z } from 'zod';

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const ALLOWED_RAW_DOMAIN_RE = /^(?:[a-zA-Z0-9.-]|[\p{L}\p{M}])+$/u;
const ALLOWED_DECODED_LABEL_RE = /^(?:[a-zA-Z0-9-]|[\p{L}\p{M}])+$/u;
const ASCII_DOMAIN_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;

const INVALID_DOMAIN_MSG =
  'Formato de dominio inválido. Usa un dominio válido sin protocolo ni rutas (ej. ejemplo.com)';

function isValidPunycodeLabel(label: string): boolean {
  try {
    // Bun 1.2.14 requires an explicit ASCII copy before domainToUnicode decodes reliably.
    const asciiLabel = Buffer.from(label, 'ascii').toString('ascii');
    const decoded = domainToUnicode(asciiLabel);
    if (!decoded || decoded === asciiLabel || /^xn--/i.test(decoded)) {
      return false;
    }
    if (!ALLOWED_DECODED_LABEL_RE.test(decoded)) {
      return false;
    }
    return domainToASCII(decoded).toLowerCase() === asciiLabel;
  } catch {
    return false;
  }
}

export const DomainSchema = z.string().transform((raw, ctx) => {
  if (CONTROL_CHARS_RE.test(raw)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: INVALID_DOMAIN_MSG });
    return z.NEVER;
  }

  const trimmed = raw.replace(/^ +| +$/g, '');
  if (trimmed.length < 3) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'El dominio debe tener al menos 3 caracteres'
    });
    return z.NEVER;
  }
  if (trimmed.length > 253) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'El dominio excede la longitud máxima permitida'
    });
    return z.NEVER;
  }

  if (!ALLOWED_RAW_DOMAIN_RE.test(trimmed)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: INVALID_DOMAIN_MSG });
    return z.NEVER;
  }

  let ascii: string;
  try {
    ascii = domainToASCII(trimmed).toLowerCase();
  } catch {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: INVALID_DOMAIN_MSG });
    return z.NEVER;
  }

  if (ascii.length < 3 || ascii.length > 253 || isIP(ascii) !== 0 || !ASCII_DOMAIN_RE.test(ascii)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: INVALID_DOMAIN_MSG });
    return z.NEVER;
  }

  for (const label of ascii.split('.')) {
    if (label.startsWith('xn--') && !isValidPunycodeLabel(label)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: INVALID_DOMAIN_MSG });
      return z.NEVER;
    }
  }

  return ascii;
});

export const ScanRequestSchema = z.object({
  domain: DomainSchema
});

export const HeaderSeveritySchema = z.enum(['high', 'medium', 'low']);
export type HeaderSeverity = z.infer<typeof HeaderSeveritySchema>;

export interface SecurityHeaderResult {
  name: string;
  present: boolean;
  value: string | null;
  severity: HeaderSeverity;
  recommendation: string;
}

export const SecurityHeaderResultSchema: z.ZodType<SecurityHeaderResult> = z.object({
  name: z.string().trim().min(1).max(128),
  present: z.boolean(),
  value: z.string().max(2048).nullable(),
  severity: HeaderSeveritySchema,
  recommendation: z.string().max(512)
});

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

export const HttpScanResultSchema: z.ZodType<HttpScanResult> = z.object({
  url: z
    .string()
    .max(2048)
    .refine(
      (u) => u === '' || (!CONTROL_CHARS_RE.test(u) && /^https?:\/\/[^\s]+$/i.test(u)),
      'URL HTTP inválida en el reporte'
    ),
  statusCode: z.number().int().min(100).max(599).nullable(),
  headers: z.array(SecurityHeaderResultSchema).max(20),
  exposedStack: z.object({
    server: z.string().max(256).nullable(),
    poweredBy: z.string().max(256).nullable()
  }),
  missingCount: z.number().int().min(0).max(20)
});

export interface SpfAnalysis {
  present: boolean;
  record: string | null;
  policy: 'strict' | 'softfail' | 'neutral' | 'permissive' | 'missing';
  detail: string;
}

export const SpfAnalysisSchema: z.ZodType<SpfAnalysis> = z.object({
  present: z.boolean(),
  record: z.string().max(2048).nullable(),
  policy: z.enum(['strict', 'softfail', 'neutral', 'permissive', 'missing']),
  detail: z.string().max(512)
});

export interface DmarcAnalysis {
  present: boolean;
  record: string | null;
  policy: 'reject' | 'quarantine' | 'none' | 'missing';
  detail: string;
}

export const DmarcAnalysisSchema: z.ZodType<DmarcAnalysis> = z.object({
  present: z.boolean(),
  record: z.string().max(2048).nullable(),
  policy: z.enum(['reject', 'quarantine', 'none', 'missing']),
  detail: z.string().max(512)
});

export interface DnsScanResult {
  a: string[];
  aaaa: string[];
  mx: Array<{ exchange: string; priority: number }>;
  ns: string[];
  txt: string[];
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
}

export const DnsScanResultSchema: z.ZodType<DnsScanResult> = z.object({
  a: z.array(z.string().max(64)).max(128),
  aaaa: z.array(z.string().max(64)).max(128),
  mx: z
    .array(
      z.object({
        exchange: z.string().max(255),
        priority: z.number().int().min(0).max(65535)
      })
    )
    .max(128),
  ns: z.array(z.string().max(255)).max(64),
  txt: z.array(z.string().max(2048)).max(256),
  spf: SpfAnalysisSchema,
  dmarc: DmarcAnalysisSchema
});

export interface CrtScanResult {
  subdomains: string[];
  total: number;
}

export const CrtScanResultSchema: z.ZodType<CrtScanResult> = z.object({
  subdomains: z.array(z.string().max(255)).max(5000),
  total: z.number().int().min(0).max(1_000_000)
});

export interface SubdomainDiff {
  previousScanAt: string;
  added: string[];
  removed: string[];
}

export const SubdomainDiffSchema: z.ZodType<SubdomainDiff> = z.object({
  previousScanAt: z.string().datetime({ offset: true }).max(64),
  added: z.array(z.string().max(255)).max(5000),
  removed: z.array(z.string().max(255)).max(5000)
});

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

export const RiskLevelSchema = z.enum(['low', 'medium', 'high', 'critical']);

export const ScanReportSchema = z.object({
  id: z.number().int().positive().optional(),
  domain: DomainSchema,
  scannedAt: z.string().datetime({ offset: true }).max(64),
  riskScore: z.number().finite().min(0).max(100),
  riskLevel: RiskLevelSchema,
  warnings: z.array(z.string().max(512)).max(50),
  crt: CrtScanResultSchema,
  dns: DnsScanResultSchema,
  http: HttpScanResultSchema,
  diff: SubdomainDiffSchema.nullable().optional()
});

export const AnalyzeRequestSchema = z.object({
  report: ScanReportSchema
});

const PositiveIntIdSchema = z
  .string()
  .regex(/^[1-9]\d*$/, 'El identificador debe ser un entero positivo')
  .transform((s) => Number.parseInt(s, 10))
  .pipe(z.number().int().positive().safe());

export const HistoryQuerySchema = z.object({
  limit: z.preprocess(
    (v) => (v === undefined ? 15 : v),
    z
      .union([
        z
          .string()
          .regex(/^\d+$/, 'El límite debe ser un entero entre 1 y 100')
          .transform((s) => Number.parseInt(s, 10)),
        z.number().int()
      ])
      .pipe(z.number().int().min(1).max(100))
  )
});

export const IdParamSchema = z.object({
  id: PositiveIntIdSchema
});

export const DiffQuerySchema = z.object({
  fromId: PositiveIntIdSchema,
  toId: PositiveIntIdSchema
});

export const HistorySummarySchema = z.object({
  id: z.number().int().positive(),
  domain: z.string().max(253),
  scannedAt: z.string().datetime({ offset: true }).max(64),
  riskScore: z.number().finite().min(0).max(100),
  riskLevel: RiskLevelSchema,
  subdomainCount: z.number().int().min(0)
});

export const HistoryListResponseSchema = z.object({
  scans: z.array(HistorySummarySchema)
});

export const DiffResponseSchema = z.object({
  domain: DomainSchema,
  fromId: z.number().int().positive(),
  toId: z.number().int().positive(),
  fromScannedAt: z.string().datetime({ offset: true }).max(64),
  toScannedAt: z.string().datetime({ offset: true }).max(64),
  added: z.array(z.string().max(255)).max(5000),
  removed: z.array(z.string().max(255)).max(5000)
});

export const AnalyzeResponseSchema = z.object({
  markdown: z.string().min(1),
  generatedAt: z.string().datetime({ offset: true }).max(64)
});
