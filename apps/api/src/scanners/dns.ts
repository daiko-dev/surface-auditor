import { resolve4, resolve6, resolveMx, resolveNs, resolveTxt } from 'node:dns/promises';
import type { DmarcAnalysis, DnsScanResult, SpfAnalysis } from '../schemas';

async function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms))
    ]);
  } catch {
    return fallback;
  }
}

function analyzeSpf(txtRecords: string[]): SpfAnalysis {
  const spfRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=spf1'));
  if (!spfRecord) {
    return {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se encontró registro SPF (v=spf1). Cualquier servidor podría suplantar correos del dominio.'
    };
  }

  const lower = spfRecord.toLowerCase();
  if (lower.includes('+all')) {
    return {
      present: true,
      record: spfRecord,
      policy: 'permissive',
      detail: 'Política SPF permisiva (+all): autoriza a cualquier IP a enviar correo en nombre del dominio.'
    };
  }
  if (lower.includes('-all')) {
    return {
      present: true,
      record: spfRecord,
      policy: 'strict',
      detail: 'Política SPF estricta (-all): rechaza remitentes no autorizados.'
    };
  }
  if (lower.includes('~all')) {
    return {
      present: true,
      record: spfRecord,
      policy: 'softfail',
      detail: 'Política SPF en modo softfail (~all): marca como sospechosos los correos no autorizados.'
    };
  }

  return {
    present: true,
    record: spfRecord,
    policy: 'neutral',
    detail: 'Registro SPF presente con política neutral (?all o sin mecanismo final).'
  };
}

function analyzeDmarc(dmarcTxtRecords: string[]): DmarcAnalysis {
  const dmarcRecord = dmarcTxtRecords.find((r) => r.toLowerCase().startsWith('v=dmarc1'));
  if (!dmarcRecord) {
    return {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se encontró registro DMARC en _dmarc. Sin visibilidad ni bloqueo ante spoofing.'
    };
  }

  const match = dmarcRecord.match(/\bp\s*=\s*(reject|quarantine|none)\b/i);
  const policy = (match?.[1]?.toLowerCase() as 'reject' | 'quarantine' | 'none') ?? 'none';

  if (policy === 'reject') {
    return {
      present: true,
      record: dmarcRecord,
      policy: 'reject',
      detail: 'Política DMARC óptima (p=reject): bloquea correos fraudulentos que fallen SPF/DKIM.'
    };
  }
  if (policy === 'quarantine') {
    return {
      present: true,
      record: dmarcRecord,
      policy: 'quarantine',
      detail: 'Política DMARC moderada (p=quarantine): envía a spam los correos no autenticados.'
    };
  }

  return {
    present: true,
    record: dmarcRecord,
    policy: 'none',
    detail: 'Política DMARC en modo monitoreo (p=none): no bloquea ni filtra correos suplantados.'
  };
}

export async function scanDns(domain: string): Promise<DnsScanResult> {
  const TIMEOUT = 5000;

  const [a, aaaa, mx, ns, txtRaw, dmarcTxtRaw] = await Promise.all([
    withTimeout(resolve4(domain), TIMEOUT, [] as string[]),
    withTimeout(resolve6(domain), TIMEOUT, [] as string[]),
    withTimeout(resolveMx(domain), TIMEOUT, [] as Array<{ exchange: string; priority: number }>),
    withTimeout(resolveNs(domain), TIMEOUT, [] as string[]),
    withTimeout(resolveTxt(domain), TIMEOUT, [] as string[][]),
    withTimeout(resolveTxt(`_dmarc.${domain}`), TIMEOUT, [] as string[][])
  ]);

  const txt = txtRaw.map((chunks) => chunks.join(''));
  const dmarcTxt = dmarcTxtRaw.map((chunks) => chunks.join(''));

  return {
    a,
    aaaa,
    mx: mx.sort((x, y) => x.priority - y.priority),
    ns,
    txt,
    spf: analyzeSpf(txt),
    dmarc: analyzeDmarc(dmarcTxt)
  };
}
