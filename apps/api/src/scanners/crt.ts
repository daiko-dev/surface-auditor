import type { CrtScanResult } from '../schemas';

interface CrtShEntry {
  name_value?: unknown;
  common_name?: unknown;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface ScanCrtOptions {
  baseUrl?: string;
  fetcher?: FetchLike;
  maxSubdomains?: number;
  maxBytes?: number;
  timeoutMs?: number;
}

const DEFAULT_CRT_BASE_URL = 'https://crt.sh';
const DEFAULT_MAX_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_SUBDOMAINS = 5000;
const DEFAULT_TIMEOUT_MS = 8000;
const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  const contentLength = response.headers?.get?.('content-length');
  if (contentLength && /^\d+$/.test(contentLength.trim())) {
    if (Number.parseInt(contentLength.trim(), 10) > maxBytes) {
      await response.body?.cancel?.().catch(() => {});
      throw new Error(`La respuesta de crt.sh excede el límite de ${maxBytes} bytes`);
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`La respuesta de crt.sh excede el límite de ${maxBytes} bytes`);
      }
      chunks.push(value);
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(combined);
  }

  if (typeof response.text === 'function') {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`La respuesta de crt.sh excede el límite de ${maxBytes} bytes`);
    }
    return text;
  }

  const parsed = await response.json();
  return JSON.stringify(parsed);
}

export async function scanCrt(domain: string, options?: ScanCrtOptions): Promise<CrtScanResult> {
  const targetDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const rawBase =
    options?.baseUrl?.trim() || process.env.CRT_API_URL?.trim() || DEFAULT_CRT_BASE_URL;
  const base = rawBase.replace(/\/+$/, '');
  const separator = base.includes('?') ? '&' : '/?';
  const url = `${base}${separator}q=%.${encodeURIComponent(targetDomain)}&output=json`;

  const timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxSubdomains = options?.maxSubdomains ?? DEFAULT_MAX_SUBDOMAINS;
  const fetcher = options?.fetcher ?? fetch;

  const response = await fetcher(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      Accept: 'application/json',
      'User-Agent': 'surface-auditor/1.0 (passive-osint)'
    }
  });

  if (!response.ok) {
    await response.body?.cancel?.().catch(() => {});
    throw new Error(`crt.sh respondió con estado HTTP ${response.status}`);
  }

  const rawText = await readBoundedResponseText(response, maxBytes);
  let data: unknown;
  try {
    data = JSON.parse(rawText);
  } catch {
    throw new Error('crt.sh devolvió una respuesta no JSON');
  }

  if (!Array.isArray(data)) {
    throw new Error('crt.sh devolvió un formato inesperado (se esperaba un arreglo JSON)');
  }

  const unique = new Set<string>();

  for (const rawEntry of data) {
    if (!rawEntry || typeof rawEntry !== 'object') continue;
    const entry = rawEntry as CrtShEntry;
    const candidates = [entry.name_value, entry.common_name];

    for (const candidate of candidates) {
      if (typeof candidate !== 'string') continue;
      for (const line of candidate.split(/\r?\n/)) {
        const cleaned = line
          .trim()
          .toLowerCase()
          .replace(/^(?:\*\.)+/, '')
          .replace(/\.+$/, '');

        if (
          cleaned.length >= 3 &&
          cleaned.length <= 253 &&
          (cleaned === targetDomain || cleaned.endsWith(`.${targetDomain}`)) &&
          VALID_HOSTNAME_RE.test(cleaned)
        ) {
          unique.add(cleaned);
          if (unique.size >= maxSubdomains) break;
        }
      }
      if (unique.size >= maxSubdomains) break;
    }

    if (unique.size >= maxSubdomains) break;
  }

  const subdomains = Array.from(unique).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return {
    subdomains,
    total: subdomains.length
  };
}
