# WeakSpots Upgrade Plan

## 1. Audit of the current codebase (bugs, bottlenecks, security flaws)

| # | Area | Problem found on disk | Fix |
|---|------|------------------------|-----|
| 1 | **Ownership gate** | `lib/ownership.js` `skipOwnership()` **defaults to `true`** (`return true; // local default`). Tier-2 checks (backend IP, DB ports, load test) run for anyone with no ownership proof. It is only a one-click "I promise". | Remove the default bypass. Replace click-to-confirm with real proof: DNS TXT `_weakspots.<host> = weakspots-verify=<token>` or `/.well-known/weakspots-verify.txt`. Keep demo sandbox auto-verified. |
| 2 | **Hidden 3rd-party attack API** | `lib/scanners.js` + `public/app.js` contain a hardcoded external stress API (`https://candy.st/api/external/attack?...`) **and a hardcoded API key embedded in public JavaScript** (`0d633ab0…`). Load test defaults to calling it. `data/load-methods.json` and `data/secret` support it. | Delete the external API path, the key, `data/load-methods.json`, `data/secret`. Load test is again only the bounded, capped, same-host ramp (2→40 rps, ~20s, early stop). |
| 3 | **SSRF gaps** | `request()` is pinned (good), but `certificateNames()` uses raw `fetch()`, `resolveLoadTarget()` accepts arbitrary external URLs, redirects are not followed/re-validated in a shared helper, and `publicAddresses()` silently drops private answers instead of failing closed. | One hardened `safeFetch()`/`safeResolve()`: validate host → resolve → reject if **any** answer is non-public → pin IP → on every redirect hop re-validate host, port, protocol and resolved IPs. Fail closed. |
| 4 | **Scanner coverage** | Only 6 coarse checks; CSP/HSTS treated as "present or missing"; no cookie SameSite values; no DKIM/MTA-STS/BIMI/DMARC policy parsing; no takeover provider fingerprints; no client-side secrets/source maps/SRI; no API surface (Swagger/GraphQL/CORS/open redirect/verbose errors); no tech fingerprinting; no TLS cipher/redirect-chain detail. | 11 independent modules returning one strict Finding schema mapped to OWASP Top 10:2025. |
| 5 | **No standard schema / opaque score** | `{severity,title,detail,fix}` only. Score = multiplicative `100*(1-w)^n`, no grade, no breakdown, not reproducible from findings. | Full schema `{id, module, title, severity, confidence, owasp2025, pointsDeducted, summaryPlain, technicalEvidence, impact, stackFixSnippet, verifiable, …}`. Transparent linear weighted deduction + A+…F grade + breakdown API. |
| 6 | **No streaming** | Checks only run inside chat; UI shows a static "checking…" chip. | SSE lifecycle stream: `queued → running → passed/warn/fail (durationMs)` via one-time POST-issued stream id (CSRF-safe). |
| 7 | **AI not grounded** | System prompt tells the model to use tools but does not inject the current structured report, tech stack, evidence or attack chains; only "plain English" voice; no reverify tool. | Evidence-grounded context block, audience modes (Plain / Developer / Executive), "How an attacker could chain this" synthesizer, stack-aware fixes, `reverify_finding` tool, graceful basic mode. |
| 8 | **UI** | Generic dark chat app with heavy animated canvas background; report hidden in a drawer; no graph, no score explanation, no filter, no export except `window.print()`. | Full rewrite as a Security Command Center: Linear/Vercel/Raycast inspired obsidian surfaces, hairline borders, monospace evidence, split findings + AI co-pilot, attack surface graph, score breakdown modal, sandbox-first landing. |
| 9 | **Repo hygiene** | No `.env.example` despite README; Supabase project URL hardcoded in `supabase/schema.sql` comment; `data/secret` unexplained; no `.gitignore`. | Add `.env.example`, `.gitignore`, sanitize schema comment. |
| 10 | **Load test concurrency** | Global `running` lock is good; keep. Demo throttling real. | Keep, clean module, remove `apiKey/port/time/concurrents` attack-API plumbing. |

## 2. Target structure & dependencies

**Runtime dependencies: ZERO** (pure Node built-ins ≥20.12). Dev/test uses `node:test`. Visual audit uses `playwright-core` installed outside the repo (temp dir) against system Chrome.

```
server.js                  HTTP server, routing, SSE, sessions, rate limits, security headers
lib/
  net.js                   cleanHost, isPublicIp, safeResolve, safeFetch (hop-validated), request, handshake, portOpen, pool
  ownership.js             token issue, DNS TXT + /.well-known verification, 24h grant, demo auto-verify
  demo.js                  Embedded Vulnerable Sandbox (real local HTTP target, deterministic Tier-1/2 sample data)
  report.js                CHECKS registry (tier 1/2), runCheck gate, scan orchestrator, summarize
  scoring.js               WEIGHTS, confidence multiplier, deduction, grade, breakdown
  chains.js                Attack-chain synthesizer
  graph.js                 Attack-surface graph builder (nodes/edges)
  export.js                Markdown / JSON / printable HTML export
  explain.js               Plain-English fallback notes
  ai.js                    Groq co-pilot: grounded context, audiences, reverify tool, basic mode
  store.js                 Chat persistence (unchanged API)
  scanners/
    common.js              finding() factory + schema enforcement + timeout helper
    dns.js                 SPF/DMARC/DKIM/MTA-STS/BIMI/CAA/NS deep audit
    subdomains.js          cert transparency + common names + wildcard + takeover fingerprints
    web.js                 headers, CSP directive parse, HSTS, COOP/COEP, cookies, CORS, speed
    tls.js                 cert chain/expiry/host, TLS downgrade, weak ciphers, HTTP→HTTPS chain
    clientside.js          JS bundles: secrets+entropy, source maps, SRI, robots/security.txt
    tech.js                CDN/WAF/server/framework/frontend/hosting fingerprint
    exposed.js             (Tier 2) sensitive paths: .env, .git, backups, phpinfo, actuator…
    surface.js             (Tier 2) Swagger/OpenAPI, GraphQL introspection, open redirect, verbose errors
    backend.js             (Tier 2) origin IP behind CDN
    databases.js           (Tier 2) 6 database ports
    loadtest.js            (Tier 2) bounded 2→40 rps ramp, early stop
public/
  index.html, style.css, app.js     Security Command Center
scripts/
  verify-all.mjs           Final automated verification
  visual-audit.mjs         Headless Chrome screenshots + console-error check
test/                      Rewritten/expanded node:test suites
```

OWASP Top 10:2025 codes used: A01 Broken Access Control · A02 Security Misconfiguration · A03 Software Supply Chain Failures · A04 Cryptographic Failures · A05 Injection · A06 Insecure Design · A07 Authentication Failures · A08 Software/Data Integrity Failures · A09 Security Logging & Alerting Failures · A10 Mishandling of Exceptional Conditions.

**Scoring formula (public, deterministic):**
`pointsDeducted = round(SEVERITY_BASE[severity] × CONFIDENCE_MULT[confidence])`
base: critical 25 · high 14 · medium 7 · low 3 · info 0; confidence: high 1.0 · medium 0.8 · low 0.5; min 1 for non-info.
`score = max(0, 100 − Σ pointsDeducted)`. Grade: A+ ≥97, A ≥93, A− ≥90, B+ ≥87, B ≥83, B− ≥80, C+ ≥77, C ≥73, C− ≥70, D+ ≥67, D ≥63, D− ≥60, F <60.

**Check tiers**
- Tier 1 (any public domain): `dns`, `subdomains`, `web`, `tls`, `clientside`, `tech`
- Tier 2 (ownership verified, or sandbox): `exposed`, `surface`, `backend`, `databases`, `loadtest` (load test never auto-runs in full scan; separate explicit action)

## 3. Phased checklist

### Phase 1 — Security foundation
- [x] Harden `lib/net.js`: `isPublicIp` full ranges, `safeResolve` fail-closed, `safeFetch` hop-validated redirects, pinned `request`, handshake/portOpen guards.
- [x] Rewrite `lib/ownership.js`: token issue/verify (DNS TXT + well-known), no default bypass, demo auto-verify.
- [x] Expand `lib/demo.js`: real vulnerable sandbox endpoints (.env, .git, backup, swagger, graphql, redirect, stack trace, JS with source map + fake key, weak headers/cookies/CORS, throttled load).
- [x] Remove candy.st API/key, `data/load-methods.json`, `data/secret`.
- **Gate:** unit tests for SSRF + ownership; `node --test`.

### Phase 2 — Scanner engine + report core
- [x] `lib/scanners/common.js` schema + timeout.
- [x] Modules: dns, subdomains, web, tls, clientside, tech (Tier 1); exposed, surface, backend, databases, loadtest (Tier 2).
- [x] `lib/report.js` registry/orchestrator, `lib/scoring.js`, `lib/chains.js`, `lib/graph.js`.
- [x] `lib/explain.js` extended fallback.
- **Gate:** run full sandbox scan programmatically; assert schema, tiers, score determinism.

### Phase 3 — Server + AI co-pilot
- [x] `server.js`: new APIs (`/api/state`, `/api/scan/start` + `/api/scan/stream` SSE, `/api/verify/*`, `/api/check`, `/api/finding/reverify`, `/api/chat`, export endpoints, chats), rate limits, headers.
- [x] `lib/ai.js`: audience modes, grounded scan context, attack-chain + tech stack injection, `reverify_finding`, updated basic mode.
- [x] `lib/export.js` markdown/JSON/print HTML.
- **Gate:** curl-level smoke tests, SSE stream parse, AI no-key mode, AI mocked tests.

### Phase 4 — Command Center UI
- [x] Rewrite `public/index.html`, `public/style.css`, `public/app.js`.
- [x] Landing + target scan, live SSE scan panel, overview with score ring & grade, score breakdown modal.
- [x] Attack surface graph (click node → filter findings + ask AI).
- [x] Findings workspace (filters, expand, evidence, stack fix tabs, copy, re-verify, ask AI).
- [x] Verification modal (DNS TXT / well-known), load-test card, export buttons.
- [x] Split-view AI co-pilot drawer with audience toggle, code blocks + copy, starter prompts, mobile full-screen.
- **Gate:** headless Chrome console errors = 0; screenshots desktop + mobile; visual inspection + polish.

### Phase 5 — Verification, docs, polish
- [x] Rewrite/expand `test/*.test.js`.
- [x] `scripts/verify-all.mjs` (SSRF, tier gating, SSE sandbox scan + determinism, AI graceful, frontend load).
- [x] `scripts/visual-audit.mjs` (Chrome screenshots of landing, live scan, results/graph, score modal, AI chat, mobile).
- [x] README, `.env.example`, `.gitignore`; run everything end-to-end and fix failures.

## 4. Dependency additions
- Runtime: **none**.
- `package.json`: add scripts `verify`, `audit:visual`; no new deps.
