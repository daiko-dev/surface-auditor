# Surface Auditor

Surface Auditor is a passive OSINT and defensive attack-surface auditing platform for inspecting public DNS posture, email authentication, Certificate Transparency exposure, and HTTP security headers on domains you own or are authorized to test.

> [!IMPORTANT]
> Surface Auditor performs passive reconnaissance only. It queries public Certificate Transparency logs, resolves public DNS records, and issues single HTTP `GET` requests to inspect response headers without port scanning, directory brute-forcing, or active exploitation. Only scan domains that you own or have explicit written authorization to audit.

## Architecture

The repository is structured as a Bun workspaces monorepo ([`package.json`](package.json)) separating the security-hardened API backend from the defensive console frontend.

| Component | Stack | Responsibilities | Entrypoint |
|---|---|---|---|
| API server | Bun, Hono, Zod, `bun:sqlite` | SSRF validation, concurrent OSINT scanners, risk scoring, SQLite history, AI report proxy | [`apps/api/src/index.ts`](apps/api/src/index.ts) |
| Web console | SvelteKit, Svelte 5 Runes, Tailwind CSS v4, Vite | Spanish defensive console, offline demo mode, safe AST Markdown viewer, `.md` export | [`apps/web/src/routes/+page.svelte`](apps/web/src/routes/+page.svelte) |

When `POST /api/scan` receives a validated domain, [`apps/api/src/index.ts`](apps/api/src/index.ts) runs three passive scanners concurrently via `Promise.allSettled` so transient upstream failures degrade gracefully with warnings instead of aborting the audit:

- Certificate Transparency discovery in [`apps/api/src/scanners/crt.ts`](apps/api/src/scanners/crt.ts) queries `crt.sh` with an 8s timeout, enforces a 4 MiB streaming response limit and a 5,000-subdomain cap, strips wildcard prefixes and trailing dots, validates hostnames, and sorts results deterministically.
- DNS and email authentication inspection in [`apps/api/src/scanners/dns.ts`](apps/api/src/scanners/dns.ts) resolves `A`, `AAAA`, `MX`, `NS`, `TXT`, and `_dmarc` TXT records under 5s timeouts, evaluates SPF (RFC 7208) and DMARC (RFC 7489) policies, and falls back to DNS-over-HTTPS JSON endpoints (`cloudflare-dns.com` and `dns.google`) under a 4s timeout when native UDP DNS times out.
- HTTP security header and stack inspection in [`apps/api/src/scanners/http.ts`](apps/api/src/scanners/http.ts) checks six response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Permissions-Policy`, `Referrer-Policy`) and detects exposed `Server` and `X-Powered-By` banners over a pinned-IP connection with a 5s deadline across all hops.
- Deterministic risk scoring in [`apps/api/src/scoring.ts`](apps/api/src/scoring.ts) computes a `0-100` `riskScore` across email anti-spoofing (up to 40 points: DMARC up to 22, SPF up to 18), deduplicated HTTP security headers (up to 45 points, or 15 points via `UNREACHABLE_HTTP_PENALTY` when `statusCode` is `null`), and exposed stack headers (up to 15 points: `Server` with version digits 8 or without digits 3, `X-Powered-By` 7). Scores map to `low` (`0-24`), `medium` (`25-49`), `high` (`50-74`), and `critical` (`75-100`).
- Persistent scan history in [`apps/api/src/db/history.ts`](apps/api/src/db/history.ts) lazily initializes `bun:sqlite` with `PRAGMA journal_mode = WAL` and `PRAGMA busy_timeout = 5000`, persists scans inside `BEGIN IMMEDIATE` transactions, and records a `crt_ok` flag so `crt.sh` outages never produce false subdomain removals when computing diffs.

The web console proxies `/api` requests to the API server during development via [`apps/web/vite.config.ts`](apps/web/vite.config.ts) and includes an offline demo dataset in [`apps/web/src/lib/demo.ts`](apps/web/src/lib/demo.ts) plus client-side Markdown report generation in [`apps/web/src/lib/export.ts`](apps/web/src/lib/export.ts).

## Threat Model & Security Controls

### SSRF and DNS Rebinding Defense

Because the scanner initiates outbound HTTP requests toward user-supplied domains, the backend enforces validation before name resolution, during socket connection, and across every HTTP redirect hop.

1. `DomainSchema` in [`apps/api/src/schemas.ts`](apps/api/src/schemas.ts) rejects ASCII control characters before trimming, blocks IP literals, whitespace, embedded URLs, homoglyphs, fullwidth punctuation, and zero-width characters, normalizes valid Unicode IDNs to ASCII, and validates `xn--` Punycode labels via `domainToUnicode` and `domainToASCII` round-trip checks.
2. `isBlockedHostname` in [`apps/api/src/security/ssrf.ts`](apps/api/src/security/ssrf.ts) rejects reserved and internal suffixes (`localhost`, `local`, `internal`, `localdomain`, `arpa`, `home.arpa`, `intranet`, `corp`, `lan`, `onion`, `invalid`) prior to DNS resolution.
3. `isBlockedIp` in [`apps/api/src/security/ssrf.ts`](apps/api/src/security/ssrf.ts) blocks 15 reserved IPv4 CIDRs (including `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.88.99.0/24`, `192.168.0.0/16`, `224.0.0.0/4`, and `240.0.0.0/4`) and 16 special IPv6 CIDRs using 128-bit `BigInt` bitwise masking (including `::/128`, `::1/128`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2001:2::/48`, `2001:db8::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, and `ff00::/8`), while also unwrapping embedded IPv4 addresses inside mapped, translated, and 6to4 IPv6 prefixes and failing closed on unrecognized strings.
4. `createPinnedLookup` in [`apps/api/src/security/ssrf.ts`](apps/api/src/security/ssrf.ts) pins the resolved public IP addresses directly into `node:http` and `node:https` socket lookups inside [`apps/api/src/scanners/http.ts`](apps/api/src/scanners/http.ts), preventing DNS rebinding between validation and TCP connect while preserving the target domain as TLS SNI (`servername`).
5. `scanHttp` and `validateTargetUrl` handle HTTP `301`, `302`, `303`, `307`, and `308` redirects manually up to `maxRedirects = 5`. Each redirect hop rejects control characters in `Location`, enforces `http:` or `https:` without embedded credentials, restricts ports to default or `80` and `443`, re-resolves the destination host against all blocked CIDRs, and rebuilds the pinned lookup before connecting.

### Resource Exhaustion and Abuse Controls

- Per-IP fixed-window rate limiting in [`apps/api/src/index.ts`](apps/api/src/index.ts) guards `POST /api/scan` and `POST /api/analyze` using `RATE_LIMIT_MAX` (default `30`) and `RATE_LIMIT_WINDOW_MS` (default `60000` ms), bounded to `10,000` LRU-evicted IP buckets. Client IPs are read from the socket peer via `getConnInfo`, ignoring `X-Forwarded-For` and `X-Real-IP` unless `TRUST_PROXY=true`. Exhausted windows return HTTP `429` (`RATE_LIMITED`) with `Retry-After` and `X-RateLimit-*` headers.
- Request payload limits are enforced through Hono `bodyLimit` middleware and UTF-8 byte checks, capping `POST /api/scan` at `16 KiB` (`16384` bytes) and `POST /api/analyze` at `1 MiB` (`1048576` bytes) and returning HTTP `413` (`PAYLOAD_TOO_LARGE`) when exceeded.
- Network operations enforce explicit deadlines (`5s` DNS lookup, `4s` per DoH endpoint, `5s` total HTTP inspection with immediate response stream destruction, `8s` and `4 MiB` on `crt.sh`, and `25s` on upstream LLM synthesis).
- HTTP responses apply Hono `secureHeaders()` globally and enforce a strict `CORS_ORIGIN` allowlist limited to `GET`, `POST`, and `OPTIONS`.

### LLM Prompt Injection and XSS Containment

- `POST /api/analyze` fails closed with HTTP `503` (`LLM_NOT_CONFIGURED`) when `LLM_API_KEY` is missing or blank, and `/health` reports `llmConfigured: false`. `LLM_API_URL` is restricted to `http://` or `https://`, and upstream error handlers redact `Bearer` tokens and the configured API key before returning messages to clients.
- Before calling the LLM provider, `sanitizeTelemetry` and `stripAndNeutralize` in [`apps/api/src/ai/report.ts`](apps/api/src/ai/report.ts) strip ANSI escape sequences, control bytes, and zero-width or directional Unicode characters, escape `<` and `>` as `&lt;` and `&gt;`, cap field lengths and subdomain samples (50 entries), and enclose the JSON telemetry inside a single `<telemetry_data>` XML block accompanied by system instructions to treat enclosed values solely as untrusted passive data.
- On the client, [`apps/web/src/lib/markdown.ts`](apps/web/src/lib/markdown.ts) parses the returned Markdown into a typed AST rendered exclusively through native Svelte templates in [`apps/web/src/lib/components/AiReportTab.svelte`](apps/web/src/lib/components/AiReportTab.svelte) without `{@html}`. `isSafeHttpUrl` blocks `javascript:`, `data:`, and all non-`http:`/`https:` link schemes as well as control characters, downgrading unsafe links to plain text.

## Quick Start & Environment

Copy [`.env.example`](.env.example) to `.env` at the repository root, install workspace dependencies with Bun, and start both services:

```bash
cp .env.example .env
bun install
bun run dev
```

By default, `bun run dev` runs the API server on port `3001` and the SvelteKit development server on port `5173`.

| Variable | Default in `.env.example` | Purpose |
|---|---|---|
| `PORT` | `3001` | Listening port for the Hono API server |
| `CORS_ORIGIN` | `http://localhost:5173` | Comma-separated allowlist of permitted browser origins |
| `LLM_API_URL` | `https://api.groq.com/openai/v1/chat/completions` | OpenAI-compatible chat completions endpoint (`http://` or `https://`) |
| `LLM_API_KEY` | empty | API key required by `POST /api/analyze`; leaving it empty keeps AI synthesis disabled (`503`) |
| `LLM_MODEL` | `llama-3.3-70b-versatile` | Model identifier sent in chat completion requests |
| `DB_PATH` | `./surface-auditor.sqlite` | SQLite file path or `:memory:` for ephemeral storage |

> [!NOTE]
> The backend and Vite configuration also support optional runtime overrides for deployment and deterministic testing: `CRT_API_URL`, `DOH_API_URL`, `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW_MS`, `TRUST_PROXY`, and `VITE_API_URL`.

## API Reference

| Endpoint | Method | Request | Responses |
|---|---|---|---|
| `/health`, `/api/health` | `GET` | None | `200` with `{ status, service, timestamp, llmConfigured }` |
| `/api/scan` | `POST` | `{ "domain": "example.com" }` | `200` `ScanReport`; `400` `VALIDATION_ERROR`; `413` `PAYLOAD_TOO_LARGE` (> 16 KiB); `422` `SSRF_BLOCKED` or `DNS_RESOLUTION_FAILED`; `429` `RATE_LIMITED` |
| `/api/analyze` | `POST` | `{ "report": ScanReport }` | `200` `{ markdown, generatedAt }`; `400` `VALIDATION_ERROR`; `413` `PAYLOAD_TOO_LARGE` (> 1 MiB); `429` `RATE_LIMITED`; `502` `LLM_UPSTREAM_ERROR`; `503` `LLM_NOT_CONFIGURED` when `LLM_API_KEY` is missing; `504` `LLM_TIMEOUT` |
| `/api/history` | `GET` | Query `limit` (`1-100`, default `15`) | `200` `{ scans }`; `400` `VALIDATION_ERROR` |
| `/api/history/:id` | `GET` | Positive integer path `:id` | `200` `ScanReport`; `400` `VALIDATION_ERROR`; `404` `NOT_FOUND` |
| `/api/history/diff` | `GET` | Query `fromId` and `toId` (positive integers) | `200` `{ domain, fromId, toId, fromScannedAt, toScannedAt, added, removed }`; `400` `VALIDATION_ERROR` (invalid IDs, mismatched domains, or failed `crt.sh` scan); `404` `NOT_FOUND` |

`POST /api/analyze` strictly enforces fail-closed configuration checking: if `LLM_API_KEY` is unset or whitespace-only, requests under the 1 MiB body limit receive HTTP `503` with `code: "LLM_NOT_CONFIGURED"` and never make outbound calls to `LLM_API_URL`.

## Testing

Run the API unit and security test suite, workspace type checks, and production frontend build from the repository root:

```bash
bun run test
bun run check
bun run build
```

- `bun run test` executes `bun test` in `apps/api`, running 60 unit and security tests across 7 files covering SSRF IPv4/IPv6/rebinding/redirect blocking ([`apps/api/tests/ssrf.test.ts`](apps/api/tests/ssrf.test.ts)), Zod schema normalization ([`apps/api/tests/schemas.test.ts`](apps/api/tests/schemas.test.ts)), passive scanners ([`apps/api/tests/scanners.test.ts`](apps/api/tests/scanners.test.ts)), deterministic risk scoring ([`apps/api/tests/scoring.test.ts`](apps/api/tests/scoring.test.ts)), SQLite history and diffing ([`apps/api/tests/history.test.ts`](apps/api/tests/history.test.ts)), AI sanitization and `503` behavior ([`apps/api/tests/ai.test.ts`](apps/api/tests/ai.test.ts)), and HTTP routes, body limits, and rate limiting ([`apps/api/tests/api.test.ts`](apps/api/tests/api.test.ts)).
- `bun run check` runs `tsc --noEmit` in `apps/api` and `svelte-kit sync && svelte-check` in `apps/web`.
- `bun run build` compiles the SvelteKit production bundle in `apps/web`.
