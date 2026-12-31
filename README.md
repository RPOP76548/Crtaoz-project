# WeakSpots

**Web security and posture auditor with a live AI co-pilot.**

WeakSpots audits a website's DNS and email authentication, subdomains, TLS, security headers/CSP/cookies, public JavaScript, exposed files, API surface and backend origin, streams every module live, synthesizes attack chains (rule-based + AI) and explains each finding with a docked InferHub AI co-pilot.

- **Zero runtime dependencies** (pure Node.js 20.12+ built-ins).
- **Light-first UI** with a persisted dark theme, precision workbench, interactive attack surface map and raw telemetry.
- **Live InferHub AI** with token streaming, tool calling, model fallback via `/models`, and grounded attack-chain synthesis. Graceful Local Mode when no key is set.

---

## Quick start

1. Install [Node.js](https://nodejs.org) **20.12 or newer**.
2. Copy `.env.example` to `.env` and set your InferHub key (already configured in the local `.env`):
   ```env
   INFERHUB_API_KEY=sk-...
   INFERHUB_BASE_URL=https://api.inferhub.dev/v1
   INFERHUB_MODEL=deepseek-v4.1-flash-1214
   ```
   **Never commit `.env`.** It is listed in `.gitignore`; `.env.example` contains no real key.
3. Run `npm start`, open http://127.0.0.1:3000, and click **Launch Sandbox Audit** (or open `http://127.0.0.1:3000/?scan=demo`).
4. `npm test` runs the unit/integration suite (60 tests). `npm run verify` runs the end-to-end verification gate (SSRF, real DNS on example.com/discord.com, CSP nonce handling, live InferHub streaming, SSE incremental scans, AI chains, load test, theme + workbench browser checks). `npm run verify:upgrade` runs the upgrade gate (auth register/login/me/user-scoped audits/logout/429, crawler discovery, sqli/xss/traversal/auth findings + Tier 1 blocking, sandbox live patch + re-verify, full SSE scan).

---

## Optional accounts (auth)

Scanning never requires an account — guests can run any Tier 1/2 check immediately. Signing in only adds persistence:

- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`.
- Passwords are hashed with Node's built-in `crypto.scrypt` and a per-user random salt, verified with `crypto.timingSafeEqual` (never stored or logged in plaintext).
- Sessions use a signed `HttpOnly`, `SameSite=Lax` cookie (`Secure` when served over HTTPS) with a 7-day expiry. Login/register are rate-limited at 10 attempts / 15 minutes per IP (`429` + `Retry-After`), login failures always read `Invalid email or password`, and emails/passwords are validated (valid email, 8+ character password).
- A demo account is seeded on boot: `demo@weakspots.dev` / `DemoPass123!` (one-click **Use Demo Account** in the Sign in modal).
- Logged-in users get **Recent Audits** and **Verified Domains** stored per account across reloads (guests stay on the browser session). The top header shows a crisp `Sign in` button that becomes an avatar/email dropdown with `Sign out`.
- Users live in `data/users.json` (atomic JSON, gitignored); the cookie signing secret is generated into `data/.auth-secret` (or set `AUTH_SECRET`).

---

## AI: live InferHub with graceful Local Mode

The server loads `.env` automatically at boot (`process.loadEnvFile`). The API key never leaves the backend: `/api/state` exposes only status/model metadata, and the frontend contains no key.

- **OpenAI-compatible chat completions**: `POST ${INFERHUB_BASE_URL}/chat/completions` with `Authorization: Bearer ${INFERHUB_API_KEY}`, `stream: true`, tool definitions, and `reasoning_effort: low` for DeepSeek-class models.
- **Token streaming**: assistant tokens stream as SSE deltas from InferHub, are forwarded as `delta` events on the NDJSON chat stream, and render live in the Co-Pilot pane before the final formatted message.
- **Tool calling**: the co-pilot can run scanners, re-verify single findings, read reports, and stage the capped load test (never starts it). Streamed `tool_calls` deltas are accumulated across chunks.
- **Connectivity + model fallback**: boot runs `GET /models` to verify connectivity and cache the catalogue. If the configured model returns 404/`model_not_found`, the server re-fetches `/models`, picks the best available fallback (matching suffix or DeepSeek family) and retries once.
- **Live AI attack-chain synthesis**: after each scan the backend asks the model (grounded strictly in the JSON findings + detected tech stack + existing rule chains) for 1-3 additional exploit chains. Every finding id is validated against real findings; invalid chains are dropped. Deterministic rule chains always exist as fallback. AI chains are tagged `origin: "ai"` / **AI** badge in the UI.
- **Local Mode fallback**: without `INFERHUB_API_KEY` the Co-Pilot badge reads `Local Mode`; every scanner, score, export, rule chain, audience-formatted explanation and basic chat intent still works deterministically.
- **Audience modes**: Plain English, Developer (code snippets + verification commands), Executive Brief. The selected mode also adapts the Finding Inspector's risk/impact framing.
- **AI state display**: the header status pill is removed; connection state is shown only as the small `InferHub` / `Local Mode` badge inside the Co-Pilot pane.

---

## Scanner modules (OWASP Top 10:2025)

All findings follow one schema: `{ id, module, title, severity, confidence, owasp2025, pointsDeducted, summaryPlain, technicalEvidence, impact, stackFixSnippet, stackFixes, verifiable }`.

### Tier 1: runs on any public domain (passive / non-intrusive active)

| Module | What it checks |
|---|---|
| **DNS & Email Auth** | SPF (`+all`, duplicates, >10 lookups), DMARC policy/pct/rua, DKIM selectors, MTA-STS, BIMI, CAA, name servers. Uses a DNS-over-HTTPS resolver (Cloudflare then Google) so it works even when local c-ares DNS is blocked. |
| **Subdomains & Takeover** | Certificate-transparency names + common names via OS lookups, wildcard detection, dangling CNAME takeover fingerprints (20+ SaaS providers), private-looking hosts. |
| **Headers, CSP & Cookies** | HTTPS + redirect, CSP directive parsing, HSTS, COOP/COEP, Referrer-Policy, Permissions-Policy, cookie flags (values never stored), CORS, speed, compression. **CSP Level 2+ logic:** `'unsafe-inline'` is NOT flagged when a `'nonce-…'`, `'sha256/384/512-…'` hash or `'strict-dynamic'` is present (optional Info "legacy fallback" only); it is Medium only without them. |
| **TLS & Certificate** | Trust, hostname, expiry, TLS 1.0/1.1 downgrade, weak cipher acceptance, negotiated cipher strength, HTTP→HTTPS redirect chain. |
| **Client-Side & Supply Chain** | Secrets/API keys in public JS with regex + Shannon entropy + redaction, exposed source maps, third-party scripts missing SRI, robots.txt hints, security.txt. |
| **Tech Stack Fingerprint** | CDN/WAF, server, language, framework, frontend, CMS, hosting. |
| **Malware & Phishing Signals** | Passive malware indicators on the home page and first-party JS: hidden iframes, credential forms posting to another origin, crypto-miner loaders, obfuscated `eval`/hex payloads, executable download links, external meta refreshes. |

### Tier 2: requires ownership proof (active probes)

| Module | What it checks |
|---|---|
| **Exposed Files** | `/.env`, `/.git`, backups, `wp-config.php.bak`, `phpinfo`, `server-status`, actuator endpoints. Only the fact of exposure is stored. |
| **API & Web Surface** | Public Swagger/OpenAPI, GraphQL introspection, open redirects, verbose stack traces. |
| **Backend IP Behind CDN** | Origin exposure around the CDN (subtitle: Origin IP leak). |
| **Open Database Ports** | Six common database ports. |
| **SQL & NoSQL Injection** | Error-based quote probes matched against strict MySQL/PostgreSQL/SQLite/MSSQL/Oracle/MongoDB signatures (absent from baseline, confirmed by retry), baseline-vs-true-vs-false boolean differentials with confirmation, and gentle `$ne` operator checks on JSON/API endpoints. Fixes are parameterised-query snippets (`mysql2`, `pg`, Prisma, MongoDB). |
| **XSS & DOM Sinks** | Unique canary with HTML metacharacters injected into discovered parameters — flagged only when raw metacharacters reflect in `text/html` (context classified, CSP mitigation noted) — plus static DOM sink scanning in first-party JS (`innerHTML`, `document.write`, `eval`, `dangerouslySetInnerHTML` paired with `location.search`/`URLSearchParams`). |
| **Path Traversal & Redirects** | File-like parameters (`file`, `path`, `page`, `doc`, `template`, `download`) probed with benign `../` payloads and flagged only on confirmed OS file signatures; redirect-like parameters (`next`, `redirect`, `url`, `callback`, …) flagged only on a 3xx `Location` pointing at the canary host. |
| **Auth, JWT & Rate Limits** | JWTs found in cookies/headers/JSON/JS are decoded and checked for `alg: "none"`, missing `exp`, >30-day lifetime and sensitive payload fields; discovered login endpoints get a bounded 5-request bogus burst to check for `429` / `RateLimit-*` / `Retry-After`. |
| **Capped Load Test** | Manual only, verified owners: same-host 2-40 req/s ramp (~20s max, stops early, single-run lock, 60s cooldown), plus an optional external lane that launches a clamped port/time/method/concurrents request through the candy.st stress API (`CANDY_API_URL` / `CANDY_API_KEY` overrides in `.env`). |

### Shared bounded crawler (`lib/crawler.js`)

The four active AppSec modules share one same-origin, read-only crawl: max 16 pages, depth 2, strict timeouts, `safeFetch` for every request. It discovers links with query parameters, safe GET form inputs, and first-party `/api/...` endpoints referenced from same-origin JS bundles. Discovered routes are added to the Attack Surface Map as a Routes layer.

### Ownership proof

Tier 2 is enforced server-side. Publish either:
1. DNS TXT `_weakspots.<domain>  "weakspots-verify=<token>"`, or
2. `https://<domain>/.well-known/weakspots-verify.txt` containing `weakspots-verify=<token>`.

Tokens come from `POST /api/verify/start`, expire in 1 hour, and unlock that exact host for 24 hours. The built-in sandbox (`demo-shop.test`, served on 127.0.0.1) is auto-unlocked.

---

## Live streaming SSE & incremental findings

- `POST /api/scan/start` returns a one-time stream URL; `GET /api/scan/stream?id=…` is a CSRF-safe SSE stream.
- Lifecycle events: `start`, `check` (`running` → `passed`/`warn`/`fail`/`error`/`locked`), `report`, `done`, `chains` (AI chains arrive asynchronously after done), `error`.
- **Incremental updates:** every finished module's `check` event includes an interim `site` report. The UI immediately pushes findings into the queue, updates severity counters, recalculates the interim score/gauge and pipeline telemetry while other modules are still running.
- The sandbox scan normally completes in a few seconds; live AI chain synthesis follows on the same stream.

---

## UI (light-first + dark theme)

- **Launcher:** 56px top bar (brand mark, `New Audit | Recent Audits (N)`, `Sign in`, `Verify Domain`, light/dark toggle persisted in `localStorage`). **Pentest launch:** a dedicated `Attack Test · Pentest` bar with a one-click **Launch Pentest** button, a `Pentest · Attack Suite` scope button (selects the 8 Tier-2 attack checks), and a **Launch Pentest on Sandbox** button on the sandbox card; the workbench actions card also carries a **Pentest** button. Unverified domains route to the Verify Domain modal. 1120px 2-column layout: command bar (`https://` prefix + Run Audit CTA), scope switch (`Tier 1 · Safe Public` | `Tier 2 · Verified Owner`), quick targets (`example.com`, `discord.com`), interactive 10-check **Audit Coverage** matrix with T1/T2 tags (manual load test listed separately), sandbox preview card with single **Launch Sandbox Audit** CTA, and **Recent Audits** panel with grade chips.
- **Workbench:** 1680px full-bleed.
  - **Executive strip (3 cards):** animated SVG score gauge + grade + "View formula →" breakdown modal; target/tech-chips/severity distribution bar with clickable Crit/High/Med/Low/Pass counters; scan status/timer/coverage + Re-run, Export (PDF/JSON/Markdown), Verify Domain, AI Co-Pilot.
  - **Live pipeline rail:** 12-card bento grid (11 modules + Audit Summary) with running pulse, pass/warn/fail ticks, finding counts and monospace latency. Click a module to filter findings.
  - **Tabs:** Findings, Attack Chains, Attack Surface Map, Raw Telemetry.
  - **Findings master-detail 3-pane:** 360px queue (search, severity pills, streamed rows) + fluid inspector (audience-adaptive risk/impact, parsed tables for CSP directives/cookie flags/header pairs above a bounded 220px evidence well with Show all + Copy, stack-aware dark code wells with Copy Patch) + docked 380px AI Co-Pilot pane (toggleable, full-screen on mobile). Re-verify Check and Ask Co-Pilot live in the inspector header.
  - **Attack Chains:** numbered flow diagrams `[1. Finding] ──▶ [2. Finding] ──▶ [Impact]` with AI/Rule badges and Priority Fix Order.
  - **Attack Surface Map:** interactive SVG graph with curved Bézier edges, zoom/reset controls, hover edge highlighting, node click-to-inspect/filter.
  - **Raw Telemetry:** per-module JSON output with copy buttons.
- Fonts: Inter + JetBrains Mono (Google Fonts; CSP allows `fonts.googleapis.com` / `fonts.gstatic.com`, with system fallbacks when offline).

---

## Score

```
pointsDeducted = max(1, round(severityBase × confidenceMultiplier))
score          = max(0, 100 - Σ pointsDeducted)
```

Severity base: critical 25 · high 14 · medium 7 · low 3 · info 0. Confidence: high ×1.0 · medium ×0.8 · low ×0.5.
Grades: A+ ≥97 · A ≥93 · A− ≥90 · B+ ≥87 · B ≥83 · B− ≥80 · C+ ≥77 · C ≥73 · C− ≥70 · D+ ≥67 · D ≥63 · D− ≥60 · F <60.
The score is a pure function of the findings list; AI/rule attack chains never change it.

---

## API overview

| Method & path | Purpose |
|---|---|
| `GET /api/state` | AI status (`connected`, `provider`, `label` (`InferHub` / `Local Mode`), `model`, `lastCheck`), checks, audiences, load-test caps |
| `POST /api/site` | Current site/report summary |
| `POST /api/scan/start` → `GET /api/scan/stream?id=…` | Start scan / SSE lifecycle stream (`check` events include interim `site`, async `chains` event with AI chains) |
| `POST /api/check` | Run one check (NDJSON; Tier-2 gated) |
| `POST /api/finding/reverify` | Re-run only the module behind one finding |
| `POST /api/sandbox/patch` / `POST /api/sandbox/reset` | Demo sandbox only: patch one intentionally vulnerable route in memory (`sqli`, `xss`, `traversal`, `redirect`, `auth`) so **Apply Fix on Sandbox** + **Re-verify Check** flips the finding to FIXED and raises the score |
| `POST /api/auth/register` / `login` / `logout`, `GET /api/auth/me` | Optional accounts (see the Auth section) |
| `POST /api/verify/start` / `POST /api/verify/check` | Issue / check ownership proof token (DNS TXT via DoH + well-known HTTPS) |
| `POST /api/chat` | AI co-pilot NDJSON stream (`delta` chunks, `tool`, `text`, `report`, `verify`, `confirm_load`, `error`); body `{ text, site, audience }` |
| `GET /api/report/export?site=…&format=md\|json` | Download report |
| `GET /print?site=…` | Standalone printable / Save-as-PDF report |
| `GET/POST /api/chats*` | Saved audits (local JSON or Supabase) |

---

## Development

```
npm start             # start server on http://127.0.0.1:3000
npm test              # 51 unit/integration tests (node:test)
npm run verify        # 19-check end-to-end gate incl. live InferHub DNS/CSP/SSE/streaming + headless UI
npm run audit:visual  # headless Chrome screenshots to screenshots/ (dev-only playwright-core)
```

### Files

```
server.js                 HTTP server, SSE stream, routing, sessions, rate limits, security headers
lib/
  dnsx.js                 DNS-over-HTTPS resolver (Cloudflare → Google) with TTL cache
  net.js                  safeResolve / safeFetch (hop-validated SSRF guard), pinned request, TLS handshake, port probe
  ownership.js            token issue, DNS TXT (DoH) + /.well-known proof, 24h host-scoped grant
  demo.js                 Vulnerable Sandbox (local target + deterministic sample data)
  report.js               check registry, tier gate, scan orchestrator, incremental site events, AI chain merge
  ai.js                   InferHub streaming co-pilot, tool calling, model fallback, AI chain synthesis, Local Mode
  chains.js               deterministic attack-chain rules + findings signature
  scoring.js              transparent weights, deductions, grades, breakdown
  graph.js                attack-surface graph builder
  export.js               Markdown / JSON / printable HTML
  store.js                chat/audit persistence (local JSON or Supabase)
  auth.js                 optional account auth (scrypt, signed cookies, rate limits, verified domains)
  crawler.js              shared bounded same-origin crawler (links, GET forms, JS /api/ paths)
  scanners/               dns, subdomains, web, tls, clientside, tech, malicious, exposed, surface, backend, databases, sqli, xss, traversal, auth, loadtest
public/                   Light-first UI (index.html, style.css, app.js)
scripts/                  verify-all.mjs, visual-audit.mjs
test/                     node:test suites (ai, scanners, store)
.env / .env.example       InferHub config (real .env is gitignored)
```

---

## Notes

- Sessions, ownership grants and reports live in memory; restarting clears them. Saved audits persist in `data/chats.json` (or Supabase).
- `.env` holds the real InferHub key and is gitignored; `.env.example` has placeholder values only.
- Chats, reports and ownership are tied to the browser session cookie.
- A clean scan never proves a site is completely safe.
