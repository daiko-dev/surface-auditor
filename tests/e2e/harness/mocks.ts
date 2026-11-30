export type CrtMockMode =
  | "success"
  | "empty"
  | "error_503"
  | "error_502"
  | "error_429"
  | "html_error"
  | "malformed_json"
  | "non_array_json"
  | "malicious_array"
  | "timeout";

export interface CrtControlPayload {
  mode?: CrtMockMode;
  subdomains?: string[];
  entries?: Array<{ name_value: string; common_name?: string; id?: number }>;
  rawBody?: string | null;
  delayMs?: number;
  resetCalls?: boolean;
}

export type DohMockMode =
  | "strict"
  | "softfail"
  | "neutral"
  | "permissive"
  | "bare_all"
  | "split_case"
  | "fake_prefix"
  | "missing"
  | "error_500"
  | "malformed"
  | "timeout";

export interface DohControlPayload {
  mode?: DohMockMode;
  txtRecords?: string[] | null;
  dmarcRecord?: string | null;
  delayMs?: number;
  resetCalls?: boolean;
}

export type LlmMockMode =
  | "success"
  | "rich_markdown"
  | "xss_payload"
  | "error_500"
  | "error_401"
  | "malformed"
  | "empty_choices"
  | "timeout";

export interface LlmControlPayload {
  mode?: LlmMockMode;
  markdown?: string | null;
  delayMs?: number;
  resetRequests?: boolean;
}

export interface RecordedRequest {
  method: string;
  url: string;
  path: string;
  headers: Record<string, string>;
  bodyText: string;
  bodyJson: unknown;
  timestamp: string;
}

function sleepAbortable(ms: number, signals: AbortSignal[]): Promise<"completed" | "aborted"> {
  if (ms <= 0) return Promise.resolve("completed");
  if (signals.some((s) => s.aborted)) return Promise.resolve("aborted");
  return new Promise((resolve) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      for (const s of signals) s.removeEventListener("abort", onAbort);
      resolve("aborted");
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      for (const s of signals) s.removeEventListener("abort", onAbort);
      resolve("completed");
    }, ms);
    for (const s of signals) s.addEventListener("abort", onAbort, { once: true });
  });
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

export class MockCrtServer {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private stopController = new AbortController();
  private mode: CrtMockMode = "success";
  private subdomains: string[] = ["api.example.com", "www.example.com"];
  private entries: Array<{ name_value: string; common_name?: string; id?: number }> | null = null;
  private rawBody: string | null = null;
  private delayMs = 12_000;
  public calls: RecordedRequest[] = [];

  get port(): number {
    if (!this.server || this.server.port === undefined) {
      throw new Error("MockCrtServer is not started");
    }
    return this.server.port;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  setState(patch: CrtControlPayload): void {
    if (patch.mode !== undefined) this.mode = patch.mode;
    if (patch.subdomains !== undefined) {
      this.subdomains = [...patch.subdomains];
      this.entries = null;
      this.rawBody = null;
    }
    if (patch.entries !== undefined) {
      this.entries = patch.entries;
      this.rawBody = null;
    }
    if (patch.rawBody !== undefined) this.rawBody = patch.rawBody;
    if (patch.delayMs !== undefined) this.delayMs = patch.delayMs;
    if (patch.resetCalls) this.calls = [];
  }

  reset(): void {
    this.mode = "success";
    this.subdomains = ["api.example.com", "www.example.com"];
    this.entries = null;
    this.rawBody = null;
    this.delayMs = 12_000;
    this.calls = [];
  }

  async start(): Promise<void> {
    if (this.server) return;
    this.stopController = new AbortController();
    this.server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      idleTimeout: 60,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === "/__control") {
          if (req.method === "POST") {
            const body = (await req.json()) as CrtControlPayload;
            this.setState(body);
            return Response.json({ ok: true, mode: this.mode, subdomains: this.subdomains });
          }
          return Response.json({
            mode: this.mode,
            subdomains: this.subdomains,
            callCount: this.calls.length,
            calls: this.calls,
          });
        }

        this.calls.push({
          method: req.method,
          url: req.url,
          path: u.pathname + u.search,
          headers: headersToRecord(req.headers),
          bodyText: "",
          bodyJson: null,
          timestamp: new Date().toISOString(),
        });

        if (this.mode === "timeout") {
          const outcome = await sleepAbortable(this.delayMs, [
            req.signal,
            this.stopController.signal,
          ]);
          if (outcome === "aborted") {
            return new Response("aborted", { status: 499 });
          }
          return Response.json([]);
        }
        if (this.mode === "error_503") {
          return new Response("Service Unavailable", { status: 503 });
        }
        if (this.mode === "error_502") {
          return new Response("Bad Gateway", { status: 502 });
        }
        if (this.mode === "error_429") {
          return new Response("Too Many Requests", {
            status: 429,
            headers: { "Retry-After": "60" },
          });
        }
        if (this.mode === "html_error") {
          return new Response("<html><body>Cloudflare Timeout</body></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        if (this.mode === "malformed_json") {
          return new Response("[{name_value:", {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (this.mode === "non_array_json") {
          return Response.json({ error: "rate_limited" }, { status: 200 });
        }
        if (this.mode === "empty") {
          return Response.json([]);
        }
        if (this.mode === "malicious_array") {
          const domainMatch = u.searchParams.get("q") ?? "example.com";
          const base = domainMatch.replace(/^%\./, "");
          const payload: Array<{ name_value: string; common_name: string; id: number }> = [
            { name_value: "evil.com", common_name: "evil.com", id: 1 },
            { name_value: `not${base}`, common_name: `not${base}`, id: 2 },
            { name_value: `<script>.${base}`, common_name: `<script>.${base}`, id: 3 },
            { name_value: `bad host.${base}`, common_name: `bad host.${base}`, id: 4 },
            { name_value: `user@${base}`, common_name: `user@${base}`, id: 5 },
          ];
          for (let i = 0; i < 1500; i++) {
            const sub = `sub${i}.${base}`;
            payload.push({ name_value: sub, common_name: sub, id: 100 + i });
          }
          return Response.json(payload);
        }

        if (this.rawBody !== null) {
          return new Response(this.rawBody, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (this.entries !== null) {
          return Response.json(this.entries);
        }
        return Response.json(
          this.subdomains.map((name, idx) => ({
            id: idx + 1,
            name_value: name,
            common_name: name,
          }))
        );
      },
    });
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.server) {
      this.server.stop(true);
      this.server = null;
    }
  }
}

export class MockDohServer {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private stopController = new AbortController();
  private mode: DohMockMode = "strict";
  private txtRecords: string[] | null = null;
  private dmarcRecord: string | null | undefined = undefined;
  private delayMs = 10_000;
  public calls: RecordedRequest[] = [];

  get port(): number {
    if (!this.server || this.server.port === undefined) {
      throw new Error("MockDohServer is not started");
    }
    return this.server.port;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}/dns-query`;
  }

  setState(patch: DohControlPayload): void {
    if (patch.mode !== undefined) this.mode = patch.mode;
    if (patch.txtRecords !== undefined) this.txtRecords = patch.txtRecords;
    if (patch.dmarcRecord !== undefined) this.dmarcRecord = patch.dmarcRecord;
    if (patch.delayMs !== undefined) this.delayMs = patch.delayMs;
    if (patch.resetCalls) this.calls = [];
  }

  reset(): void {
    this.mode = "strict";
    this.txtRecords = null;
    this.dmarcRecord = undefined;
    this.delayMs = 10_000;
    this.calls = [];
  }

  private resolveTxtValues(): string[] {
    if (this.txtRecords !== null) return this.txtRecords;
    switch (this.mode) {
      case "strict":
        return ['"v=spf1 include:_spf.mx.cloudflare.net -all"'];
      case "softfail":
        return ['"v=spf1 mx ~all"'];
      case "neutral":
        return ['"v=spf1 ?all"'];
      case "permissive":
        return ['"v=spf1 mx +all"'];
      case "bare_all":
        return ['"v=spf1 a mx all"'];
      case "split_case":
        return ['"V=SPF1 " "-ALL"'];
      case "fake_prefix":
        return ['"google-site-verification=abc"', '"v=spf1_fake +all"'];
      case "missing":
        return ['"google-site-verification=only-token"'];
      default:
        return ['"v=spf1 -all"'];
    }
  }

  async start(): Promise<void> {
    if (this.server) return;
    this.stopController = new AbortController();
    this.server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      idleTimeout: 60,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === "/__control") {
          if (req.method === "POST") {
            const body = (await req.json()) as DohControlPayload;
            this.setState(body);
            return Response.json({ ok: true, mode: this.mode });
          }
          return Response.json({
            mode: this.mode,
            callCount: this.calls.length,
            calls: this.calls,
          });
        }

        this.calls.push({
          method: req.method,
          url: req.url,
          path: u.pathname + u.search,
          headers: headersToRecord(req.headers),
          bodyText: "",
          bodyJson: null,
          timestamp: new Date().toISOString(),
        });

        if (this.mode === "timeout") {
          const outcome = await sleepAbortable(this.delayMs, [
            req.signal,
            this.stopController.signal,
          ]);
          if (outcome === "aborted") {
            return new Response("aborted", { status: 499 });
          }
          return Response.json({ Status: 2 });
        }
        if (this.mode === "error_500") {
          return new Response("DoH Upstream Error", { status: 500 });
        }
        if (this.mode === "malformed") {
          return new Response("{invalid-doh-json", {
            status: 200,
            headers: { "Content-Type": "application/dns-json" },
          });
        }

        const qName = u.searchParams.get("name") ?? "example.com";
        const qType = (u.searchParams.get("type") ?? "TXT").toUpperCase();

        if (qType === "TXT" || qType === "16") {
          if (qName.startsWith("_dmarc.")) {
            if (this.dmarcRecord === null) {
              return Response.json(
                { Status: 3, Answer: [] },
                { headers: { "Content-Type": "application/dns-json" } }
              );
            }
            const dmarcVal =
              this.dmarcRecord ?? '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"';
            return Response.json(
              {
                Status: 0,
                Answer: [{ name: qName, type: 16, TTL: 300, data: dmarcVal }],
              },
              { headers: { "Content-Type": "application/dns-json" } }
            );
          }

          const records = this.resolveTxtValues();
          return Response.json(
            {
              Status: 0,
              Answer: records.map((data) => ({ name: qName, type: 16, TTL: 300, data })),
            },
            { headers: { "Content-Type": "application/dns-json" } }
          );
        }

        if (qType === "A" || qType === "1") {
          return Response.json(
            { Status: 0, Answer: [{ name: qName, type: 1, TTL: 300, data: "93.184.216.34" }] },
            { headers: { "Content-Type": "application/dns-json" } }
          );
        }
        if (qType === "AAAA" || qType === "28") {
          return Response.json(
            {
              Status: 0,
              Answer: [{ name: qName, type: 28, TTL: 300, data: "2606:2800:220:1:248:1893:25c8:1946" }],
            },
            { headers: { "Content-Type": "application/dns-json" } }
          );
        }
        if (qType === "MX" || qType === "15") {
          return Response.json(
            { Status: 0, Answer: [{ name: qName, type: 15, TTL: 300, data: "10 mx.example.com." }] },
            { headers: { "Content-Type": "application/dns-json" } }
          );
        }
        if (qType === "NS" || qType === "2") {
          return Response.json(
            { Status: 0, Answer: [{ name: qName, type: 2, TTL: 300, data: "ns1.example.com." }] },
            { headers: { "Content-Type": "application/dns-json" } }
          );
        }

        return Response.json(
          { Status: 0, Answer: [] },
          { headers: { "Content-Type": "application/dns-json" } }
        );
      },
    });
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.server) {
      this.server.stop(true);
      this.server = null;
    }
  }
}

const DEFAULT_SPANISH_MARKDOWN = `## Resumen Ejecutivo
El dominio analizado presenta una exposición moderada en su perímetro HTTP y de correo. Se identificaron cabeceras de seguridad faltantes y registros DNS que requieren endurecimiento para reducir el riesgo de suplantación y exposición técnica.

## Top 3 Riesgos Críticos
1. Ausencia de cabeceras de defensa en el navegador como Content-Security-Policy y Strict-Transport-Security.
2. Configuración incompleta de políticas anti-spoofing SPF o DMARC en modo restrictivo.
3. Exposición de identificadores de servidor en respuestas HTTP públicas.

## Plan de Remediación
1. Activar políticas HSTS y CSP estrictas en el proxy inverso.
2. Publicar un registro DMARC con \`p=reject\` y validar la política SPF.

\`\`\`bash
dig TXT _dmarc.example.com +short
curl -I https://example.com
\`\`\``;

const RICH_MARKDOWN = `## Resumen Ejecutivo
Evaluación técnica con **prioridad alta** sobre \`example.com\` siguiendo recomendaciones de [OWASP](https://owasp.org).

### Hallazgos Principales
1. Falta de \`Strict-Transport-Security\` en la respuesta principal.
2. Exposición de banner \`Server\` en cabeceras públicas.

- Verificar certificados en CT logs.
- Aplicar cabeceras de endurecimiento.

\`\`\`bash
dig TXT _dmarc.example.com +short
\`\`\``;

const XSS_MARKDOWN = `## Resumen Ejecutivo
<script>window.__xss=1;window.__pwn=1;alert(1)</script>
<img src=x onerror="window.__xss=2;window.__pwn=2">
<svg onload="window.__xss=3"></svg>
Revisión de seguridad para [clic](javascript:window.__xss=4) y [data](data:text/html,<script>alert(1)</script>).

## Top 3 Riesgos Críticos
1. Intento de inyección neutralizado correctamente.

## Plan de Remediación
\`\`\`bash
dig TXT example.com +short
\`\`\``;

export class MockLlmServer {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private stopController = new AbortController();
  private mode: LlmMockMode = "success";
  private customMarkdown: string | null = null;
  private delayMs = 30_000;
  public requests: RecordedRequest[] = [];

  get port(): number {
    if (!this.server || this.server.port === undefined) {
      throw new Error("MockLlmServer is not started");
    }
    return this.server.port;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}/v1/chat/completions`;
  }

  urlForPath(path: string): string {
    const normalized = path.startsWith("/") ? path : `/${path}`;
    return `http://127.0.0.1:${this.port}${normalized}`;
  }

  setState(patch: LlmControlPayload): void {
    if (patch.mode !== undefined) this.mode = patch.mode;
    if (patch.markdown !== undefined) this.customMarkdown = patch.markdown;
    if (patch.delayMs !== undefined) this.delayMs = patch.delayMs;
    if (patch.resetRequests) this.requests = [];
  }

  reset(): void {
    this.mode = "success";
    this.customMarkdown = null;
    this.delayMs = 30_000;
    this.requests = [];
  }

  async start(): Promise<void> {
    if (this.server) return;
    this.stopController = new AbortController();
    this.server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      idleTimeout: 60,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === "/__control") {
          if (req.method === "POST") {
            const body = (await req.json()) as LlmControlPayload;
            this.setState(body);
            return Response.json({ ok: true, mode: this.mode });
          }
          return Response.json({
            mode: this.mode,
            requestCount: this.requests.length,
            requests: this.requests,
          });
        }

        const bodyText = await req.text();
        let bodyJson: unknown = null;
        try {
          bodyJson = bodyText ? JSON.parse(bodyText) : null;
        } catch {
          bodyJson = null;
        }
        this.requests.push({
          method: req.method,
          url: req.url,
          path: u.pathname + u.search,
          headers: headersToRecord(req.headers),
          bodyText,
          bodyJson,
          timestamp: new Date().toISOString(),
        });

        if (this.mode === "timeout") {
          const outcome = await sleepAbortable(this.delayMs, [
            req.signal,
            this.stopController.signal,
          ]);
          if (outcome === "aborted") {
            return new Response("aborted", { status: 499 });
          }
          return Response.json({ error: "delayed" }, { status: 504 });
        }
        if (this.mode === "error_500") {
          return new Response("Internal Upstream LLM Error", { status: 500 });
        }
        if (this.mode === "error_401") {
          return new Response("Invalid API Key", { status: 401 });
        }
        if (this.mode === "malformed") {
          return new Response("{not-json", {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (this.mode === "empty_choices") {
          return Response.json({ id: "mock-empty", choices: [] });
        }

        let content = this.customMarkdown ?? DEFAULT_SPANISH_MARKDOWN;
        if (this.customMarkdown === null) {
          if (this.mode === "rich_markdown") content = RICH_MARKDOWN;
          else if (this.mode === "xss_payload") content = XSS_MARKDOWN;
        }

        return Response.json({
          id: "mock-chatcmpl-1",
          object: "chat.completion",
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content,
              },
              finish_reason: "stop",
            },
          ],
        });
      },
    });
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.server) {
      this.server.stop(true);
      this.server = null;
    }
  }
}

export class CanaryServer {
  private server: ReturnType<typeof Bun.serve> | null = null;
  public hits = 0;
  public requests: RecordedRequest[] = [];

  get port(): number {
    if (!this.server || this.server.port === undefined) {
      throw new Error("CanaryServer is not started");
    }
    return this.server.port;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  reset(): void {
    this.hits = 0;
    this.requests = [];
  }

  async start(): Promise<void> {
    if (this.server) return;
    this.server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === "/__control") {
          if (req.method === "POST") {
            this.reset();
            return Response.json({ ok: true, hits: this.hits });
          }
          return Response.json({ hits: this.hits, requests: this.requests });
        }
        this.hits += 1;
        this.requests.push({
          method: req.method,
          url: req.url,
          path: u.pathname + u.search,
          headers: headersToRecord(req.headers),
          bodyText: "",
          bodyJson: null,
          timestamp: new Date().toISOString(),
        });
        return new Response("CANARY_SSRF_HIT", { status: 200 });
      },
    });
  }

  async stop(): Promise<void> {
    if (this.server) {
      this.server.stop(true);
      this.server = null;
    }
  }
}

export class MockSuite {
  public readonly crt = new MockCrtServer();
  public readonly doh = new MockDohServer();
  public readonly llm = new MockLlmServer();
  public readonly canary = new CanaryServer();
  private hub: ReturnType<typeof Bun.serve> | null = null;

  get controlUrl(): string {
    if (!this.hub || this.hub.port === undefined) {
      throw new Error("MockSuite control hub is not started");
    }
    return `http://127.0.0.1:${this.hub.port}`;
  }

  resetAll(): void {
    this.crt.reset();
    this.doh.reset();
    this.llm.reset();
    this.canary.reset();
  }

  async start(): Promise<void> {
    await Promise.all([
      this.crt.start(),
      this.doh.start(),
      this.llm.start(),
      this.canary.start(),
    ]);

    this.hub = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === "/__control/crt" && req.method === "POST") {
          const body = (await req.json()) as CrtControlPayload;
          this.crt.setState(body);
          return Response.json({ ok: true });
        }
        if (u.pathname === "/__control/doh" && req.method === "POST") {
          const body = (await req.json()) as DohControlPayload;
          this.doh.setState(body);
          return Response.json({ ok: true });
        }
        if (u.pathname === "/__control/llm" && req.method === "POST") {
          const body = (await req.json()) as LlmControlPayload;
          this.llm.setState(body);
          return Response.json({ ok: true });
        }
        if (u.pathname === "/__control/canary/reset" && req.method === "POST") {
          this.canary.reset();
          return Response.json({ ok: true });
        }
        if (u.pathname === "/__control/reset-all" && req.method === "POST") {
          this.resetAll();
          return Response.json({ ok: true });
        }
        if (u.pathname === "/__control/status") {
          return Response.json({
            crt: { callCount: this.crt.calls.length, calls: this.crt.calls },
            doh: { callCount: this.doh.calls.length, calls: this.doh.calls },
            llm: { requestCount: this.llm.requests.length, requests: this.llm.requests },
            canary: { hits: this.canary.hits, requests: this.canary.requests },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    });
  }

  async stop(): Promise<void> {
    if (this.hub) {
      this.hub.stop(true);
      this.hub = null;
    }
    await Promise.all([
      this.crt.stop(),
      this.doh.stop(),
      this.llm.stop(),
      this.canary.stop(),
    ]);
  }
}
