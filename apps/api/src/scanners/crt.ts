import type { CrtScanResult } from '../schemas';

interface CrtShEntry {
  name_value?: string;
  common_name?: string;
}

export async function scanCrt(domain: string): Promise<CrtScanResult> {
  const url = `https://crt.sh/?q=%.${encodeURIComponent(domain)}&output=json`;
  const response = await fetch(url, {
    signal: AbortSignal.timeout(8000),
    headers: {
      Accept: 'application/json',
      'User-Agent': 'surface-auditor/1.0 (passive-osint)'
    }
  });

  if (!response.ok) {
    throw new Error(`crt.sh respondió con estado HTTP ${response.status}`);
  }

  const data = (await response.json()) as CrtShEntry[];
  const unique = new Set<string>();

  for (const entry of data) {
    const raw = entry.name_value ?? entry.common_name ?? '';
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const cleaned = line
        .trim()
        .toLowerCase()
        .replace(/^\*\./, '');

      if (
        cleaned &&
        (cleaned === domain || cleaned.endsWith(`.${domain}`)) &&
        !cleaned.includes(' ')
      ) {
        unique.add(cleaned);
      }
    }
  }

  const subdomains = Array.from(unique).sort((a, b) => a.localeCompare(b));
  return {
    subdomains,
    total: subdomains.length
  };
}
