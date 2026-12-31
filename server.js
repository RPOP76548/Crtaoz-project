import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { aiStatus, chat, AUDIENCES, initAi } from './lib/ai.js';
import { AuthError, defaultAuth as auth } from './lib/auth.js';
import { CANDY_METHODS, ATTACK_LIMITS, launchAttack } from './lib/attack.js';
import { DEMO_HOST, startDemo, patchSandbox, resetSandbox, sandboxState } from './lib/demo.js';
import { clearCrawlCache } from './lib/crawler.js';
import { toMarkdown, toJson, renderPrintHtml } from './lib/export.js';
import { UserError, cleanHost } from './lib/net.js';
import { issueVerification, verifyOwnership } from './lib/ownership.js';
import {
  CHECKS, CHECK_ORDER, DEFAULT_SCAN, canRun, runCheck, runScan, siteInfo, summarize,
} from './lib/report.js';
import { LOAD_STEPS, MAX_RATE, EXTERNAL_LIMITS } from './lib/scanners/loadtest.js';
import { defaultStore as store } from './lib/store.js';

const envFile = fileURLToPath(new URL('.env', import.meta.url));
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';

const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
};
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; img-src 'self' data:; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};

/* Sessions live in memory: restarting the app clears chats, reports and ownership. */
const sessions = new Map();
const scanJobs = new Map();
const loadTestCooldown = new Map(); // host -> last started (ms)
const DAY = 864e5;
const LOAD_COOLDOWN_MS = 60_000;

function getSession(req, res) {
  const id = /(?:^|;\s*)ws_session=([a-f0-9]{48})(?:;|$)/.exec(req.headers.cookie ?? '')?.[1];
  let s = id && sessions.get(id);
  if (!s) {
    const now = Date.now();
    for (const [k, v] of sessions) if (now - v.seen > DAY) sessions.delete(k);
    if (sessions.size >= 2000) sessions.delete(sessions.keys().next().value);
    // Keeping the browser's id after a restart means its ownership proof stays the same.
    s = {
      id: id ?? crypto.randomBytes(24).toString('hex'),
      verified: new Map(), pendingVerify: new Map(), reports: new Map(), history: [],
      uses: {}, seen: 0, scanning: false, user: null, onVerified: null,
    };
    sessions.set(s.id, s);
    res.setHeader('Set-Cookie', `ws_session=${s.id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800`);
  }
  if (!(s.pendingVerify instanceof Map)) s.pendingVerify = new Map();
  if (!(s.verified instanceof Map)) s.verified = new Map();
  // Optional account session: hydrate verified domains and expose persistence hooks.
  const authUser = auth.resolveSession(req.headers.cookie ?? '');
  if (authUser) {
    if (s.user?.id !== authUser.id) {
      s.user = { id: authUser.id, email: authUser.email, name: authUser.name ?? null, createdAt: authUser.createdAt };
      for (const [host, entry] of Object.entries(authUser.verified ?? {})) {
        const prev = s.verified.get(host);
        const prevAt = typeof prev === 'number' ? prev : prev?.at ?? 0;
        if (!prev || (entry?.at ?? 0) > prevAt) s.verified.set(host, entry);
      }
    }
    s.onVerified = (host, entry) => auth.setUserVerified(authUser.id, host, entry);
  } else if (s.user) {
    s.user = null;
    s.onVerified = null;
  }
  s.seen = Date.now();
  return s;
}

/** Store key: accounts persist audits per user across reloads; guests stay on the browser session id. */
const ownerKey = (session) => (session.user ? `user:${session.user.id}` : session.id);
const clientIp = (req) => String(req.headers['x-forwarded-for'] ?? req.socket?.remoteAddress ?? 'local').split(',')[0].trim();
const isSecureRequest = (req) => Boolean(req.socket?.encrypted) || String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https';

function limit(session, kind, max, minutes) {
  const now = Date.now();
  const recent = (session.uses[kind] ?? []).filter((t) => now - t < minutes * 60000);
  if (recent.length >= max) throw new UserError('That is a lot of requests in a short time. Please wait a few minutes.');
  session.uses[kind] = [...recent, now];
}

const site = (session, host) => siteInfo(session, host);

function cleanChecks(input) {
  if (input == null) return DEFAULT_SCAN;
  if (!Array.isArray(input)) throw new UserError('checks must be a list of check names.');
  const list = input.map(String).filter((id) => Object.hasOwn(CHECKS, id));
  if (!list.length) throw new UserError('There is no check with that name.');
  return list;
}

/* ---------- JSON API ---------- */

const api = {
  'GET /api/state': async () => ({
    ai: aiStatus(),
    demoHost: DEMO_HOST,
    storage: store.status(),
    version: '1.0.0',
    audiences: Object.entries(AUDIENCES).map(([id, v]) => ({ id, label: v.label })),
    checks: CHECK_ORDER.map((id) => ({ id, label: CHECKS[id].label, tier: CHECKS[id].tier, description: CHECKS[id].description, manual: !!CHECKS[id].manual })),
    defaultScan: DEFAULT_SCAN,
    attack: { methods: CANDY_METHODS, limits: ATTACK_LIMITS },
    loadTest: { steps: LOAD_STEPS, maxRate: MAX_RATE, external: EXTERNAL_LIMITS },
    sandbox: sandboxState(),
  }),

  /* ---------- Optional account auth (Phase 1) ---------- */

  'POST /api/auth/register': async ({ req, res, body }) => {
    auth.hitLimit('register', clientIp(req));
    const user = auth.register({ email: body.email, password: body.password });
    res.appendHeader('Set-Cookie', auth.issueCookie(user.id, { secure: isSecureRequest(req) }));
    return { user: auth.publicUser(user) };
  },

  'POST /api/auth/login': async ({ req, res, body }) => {
    const ip = clientIp(req);
    auth.hitLimit('login', ip);
    const user = auth.login({ email: body.email, password: body.password });
    auth.clearLimit('login', ip);
    res.appendHeader('Set-Cookie', auth.issueCookie(user.id, { secure: isSecureRequest(req) }));
    return { user: auth.publicUser(user) };
  },

  'POST /api/auth/logout': async ({ req, res, session }) => {
    res.appendHeader('Set-Cookie', auth.clearCookie({ secure: isSecureRequest(req) }));
    session.user = null;
    session.onVerified = null;
    session.verified = new Map(); // account-scoped grants leave with the account
    return { ok: true };
  },

  'GET /api/auth/me': async ({ session }) => ({
    user: session.user
      ? { id: session.user.id, email: session.user.email, name: session.user.name ?? null, createdAt: session.user.createdAt }
      : null,
  }),

  /* ---------- DDoS attack test (CandyStress API) ---------- */

  'POST /api/attack/start': async ({ session, body }) => {
    limit(session, 'attack', 20, 10);
    return launchAttack(body ?? {});
  },

  /* ---------- Sandbox live patch (demo-shop.test only) ---------- */

  'POST /api/sandbox/patch': async ({ body }) => {
    if (String(body.site ?? '').trim().toLowerCase() !== DEMO_HOST) {
      throw new UserError('Sandbox patching is only available for the built-in demo-shop.test target.');
    }
    const state = patchSandbox(body.route);
    if (!state) throw new UserError('Unknown sandbox route. Use sqli, xss, traversal, redirect or auth.');
    clearCrawlCache(DEMO_HOST);
    return { ok: true, sandbox: state };
  },

  'POST /api/sandbox/reset': async ({ body }) => {
    if (body.site != null && String(body.site).trim().toLowerCase() !== DEMO_HOST) {
      throw new UserError('Sandbox patching is only available for the built-in demo-shop.test target.');
    }
    const state = resetSandbox();
    clearCrawlCache(DEMO_HOST);
    return { ok: true, sandbox: state };
  },

  'POST /api/site': async ({ session, body }) => site(session, cleanHost(body.site)),

  'POST /api/verify/start': async ({ session, body }) => {
    limit(session, 'verify', 30, 10);
    const host = cleanHost(body.site);
    const info = issueVerification(session, host);
    return { ...info, site: site(session, host) };
  },

  'POST /api/verify/check': async ({ session, body }) => {
    limit(session, 'verify', 40, 10);
    const host = cleanHost(body.site);
    const result = await verifyOwnership(session, host);
    return { ...result, site: site(session, host) };
  },

  'POST /api/reset': async ({ session }) => {
    session.history = [];
    session.reports = new Map();
    session.pendingVerify = new Map();
    return { ok: true };
  },

  'POST /api/scan/start': async ({ session, body }) => {
    limit(session, 'scan', 30, 10);
    const host = cleanHost(body.site);
    const checks = cleanChecks(body.checks);
    if (session.scanning) throw new UserError('A scan is already running. Please wait for it to finish.');
    const now = Date.now();
    for (const [k, v] of scanJobs) if (now - v.at > 120_000) scanJobs.delete(k);
    if (scanJobs.size > 500) scanJobs.delete(scanJobs.keys().next().value);
    const streamId = crypto.randomBytes(18).toString('hex');
    scanJobs.set(streamId, { sessionId: session.id, host, checks, at: now });
    return { streamId, url: `/api/scan/stream?id=${streamId}`, host, checks };
  },

  'POST /api/check': async ({ session, body, stream }) => {
    const host = cleanHost(body.site);
    const name = String(body.check);
    if (!Object.hasOwn(CHECKS, name)) throw new UserError('There is no check with that name.');
    limit(session, 'check', 60, 10);
    if (!canRun(session, name, host)) {
      throw new UserError(`The ${CHECKS[name].label.toLowerCase()} check actively probes the server, so it runs only after you verify you own ${host} (DNS TXT record or /.well-known file) or unlock the sandbox demo.`);
    }
    const opts = {};
    if (name === 'loadtest') {
      const wait = LOAD_COOLDOWN_MS - (Date.now() - (loadTestCooldown.get(host) ?? 0));
      if (wait > 0) throw new UserError(`Please let the site rest. You can run the load test again in ${Math.ceil(wait / 1000)} seconds.`);
      loadTestCooldown.set(host, Date.now());
      if (body.path != null) opts.path = String(body.path).slice(0, 200);
      if (body.mode === 'external') {
        opts.mode = 'external';
        if (body.port != null) opts.port = body.port;
        if (body.time != null) opts.time = body.time;
        if (body.concurrents != null) opts.concurrents = body.concurrents;
        if (body.method != null) opts.method = String(body.method).slice(0, 24);
      }
    }
    await runCheck(session, name, host, (step) => stream({ type: 'step', id: name, step }), opts);
    stream({ type: 'report', host, site: site(session, host) });
  },

  'POST /api/finding/reverify': async ({ session, body }) => {
    limit(session, 'check', 60, 10);
    const host = cleanHost(body.site);
    const findingId = String(body.findingId ?? '').slice(0, 160);
    if (!findingId) throw new UserError('A finding id is required.');
    const before = summarize(session, host);
    const found = before.findings.find((f) => f.id === findingId);
    if (!found) throw new UserError('That finding is not in the current report.');
    const checkId = found.checkId ?? found.module;
    if (!CHECKS[checkId] || checkId === 'loadtest') throw new UserError('This finding cannot be re-checked automatically.');
    if (!canRun(session, checkId, host)) {
      throw new UserError(`Re-checking this finding probes the server, so it needs ownership verification for ${host} (or the sandbox demo).`);
    }
    await runCheck(session, checkId, host);
    const after = summarize(session, host);
    const still = after.findings.find((f) => f.id === findingId) ?? null;
    return {
      host, findingId, checkId, title: found.title,
      status: still ? 'still-present' : 'resolved', resolved: !still,
      scoreBefore: before.score, scoreAfter: after.score, gradeBefore: before.grade, gradeAfter: after.grade,
      finding: still, site: site(session, host),
    };
  },

  'POST /api/chat': async ({ session, body, stream }) => {
    limit(session, 'chat', 30, 10);
    await chat({
      session, text: body.text, currentHost: body.site || null, audience: body.audience,
      emit: (e) => stream(withReport(session, e)),
    });
  },

  'GET /api/chats': async ({ session }) => ({
    chats: await store.listChats(ownerKey(session)),
    storage: store.status(),
  }),

  'POST /api/chats/open': async ({ session, body }) => {
    limit(session, 'chats', 60, 10);
    const saved = await store.getChat(ownerKey(session), String(body.id ?? ''));
    if (!saved) throw new UserError('That chat could not be found.');
    session.history = Array.isArray(saved.aiHistory) ? structuredClone(saved.aiHistory) : [];
    session.reports = new Map(Object.entries(saved.reports ?? {}));
    return {
      chat: { id: saved.id, title: saved.title, host: saved.host, score: saved.score, turns: saved.turns, updatedAt: saved.updatedAt },
      site: saved.host ? site(session, saved.host) : null,
    };
  },

  'POST /api/chats/save': async ({ session, body }) => {
    limit(session, 'chats', 120, 10);
    const host = body.host ? cleanHost(body.host) : null;
    const saved = await store.saveChat(ownerKey(session), {
      id: body.id,
      title: body.title,
      host,
      score: host ? summarize(session, host).score : null,
      turns: body.turns,
      aiHistory: session.history,
      reports: Object.fromEntries(session.reports),
    });
    return { chat: saved, storage: store.status() };
  },

  'POST /api/chats/delete': async ({ session, body }) => {
    limit(session, 'chats', 60, 10);
    await store.deleteChat(ownerKey(session), String(body.id ?? ''));
    return { ok: true };
  },
};

const withReport = (session, e) =>
  e.type === 'report' || e.type === 'verify' ? { ...e, site: site(session, e.host) } : e;

async function readJson(req, maxLen = 20000) {
  // Only accepting JSON also stops other websites from posting forms to this app.
  if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) throw new UserError('Expected JSON.');
  let text = '';
  for await (const chunk of req.setEncoding('utf8')) {
    text += chunk;
    if (text.length > maxLen) throw new UserError('That message is too long.');
  }
  try {
    const v = JSON.parse(text);
    if (v && typeof v === 'object') return v;
  } catch { /* handled below */ }
  throw new UserError('Expected JSON.');
}

function sendJson(res, status, value) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(value ?? {}));
}

/* ---------- SSE scan stream ---------- */

async function handleScanStream(req, res, url) {
  const session = getSession(req, res);
  const id = url.searchParams.get('id') ?? '';
  const job = scanJobs.get(id);
  scanJobs.delete(id);
  if (!job || job.sessionId !== session.id) throw new UserError('That scan link is not valid or has expired. Start a new scan.');
  if (job.host !== DEMO_HOST) limit(session, 'scan', 30, 10);
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  let closed = false;
  res.on('close', () => { closed = true; });
  const emit = (event) => {
    if (closed || res.writableEnded || res.destroyed) return;
    try { res.write(`data: ${JSON.stringify(event)}\n\n`); } catch { closed = true; }
  };
  const ping = setInterval(() => { if (!closed && !res.writableEnded) { try { res.write(': keep-alive\n\n'); } catch { /* closed */ } } }, 10_000);
  try {
    await runScan({ session, host: job.host, checks: job.checks, emit });
  } catch (e) {
    if (!(e instanceof UserError)) console.error(e);
    emit({ type: 'error', message: e instanceof UserError ? e.message : 'The scan could not be finished.' });
  } finally {
    clearInterval(ping);
    if (!res.writableEnded) res.end();
  }
}

/* ---------- Export & print routes ---------- */

function handleExport(req, res, url) {
  const session = getSession(req, res);
  const host = cleanHost(url.searchParams.get('site'));
  const format = (url.searchParams.get('format') ?? 'json').toLowerCase();
  const report = summarize(session, host);
  if (!report.checksRun) throw new UserError(`There is no report for ${host} yet. Run a scan first.`);
  const safeName = host.replace(/[^a-z0-9.-]/g, '_');
  if (format === 'md' || format === 'markdown') {
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="weakspots-${safeName}.md"`);
    return res.end(toMarkdown(report));
  }
  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="weakspots-${safeName}.json"`);
    return res.end(toJson(report));
  }
  throw new UserError('Unsupported export format. Use json or md.');
}

function handlePrint(req, res, url) {
  const session = getSession(req, res);
  const host = cleanHost(url.searchParams.get('site'));
  const report = summarize(session, host);
  if (!report.checksRun) throw new UserError(`There is no report for ${host} yet. Run a scan first.`);
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'");
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(renderPrintHtml(report));
}

/* ---------- Server ---------- */

export const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
  const url = new URL(req.url, 'http://localhost');
  const path = url.pathname;

  const file = req.method === 'GET' && Object.hasOwn(FILES, path) && FILES[path];
  if (file) {
    res.setHeader('Content-Type', file[1]);
    res.setHeader('Cache-Control', 'no-cache');
    return res.end(fs.readFileSync(new URL(`public/${file[0]}`, import.meta.url)));
  }

  try {
    if (req.method === 'GET' && path === '/api/scan/stream') return await handleScanStream(req, res, url);
    if (req.method === 'GET' && path === '/api/report/export') return handleExport(req, res, url);
    if (req.method === 'GET' && path === '/print') return handlePrint(req, res, url);

    const route = `${req.method} ${path}`;
    res.setHeader('Cache-Control', 'no-store');
    if (!Object.hasOwn(api, route)) {
      res.statusCode = 404;
      if (path.startsWith('/api/')) return sendJson(res, 404, { error: 'Not found' });
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.end('Not found');
    }

    const stream = (event) => {
      if (!res.headersSent) res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      if (!res.writableEnded && !res.destroyed) res.write(JSON.stringify(event) + '\n');
    };
    const session = getSession(req, res);
    const maxLen = path === '/api/chats/save' ? 200000 : 20000;
    const body = req.method === 'POST' ? await readJson(req, maxLen) : {};
    const result = await api[route]({ session, body, stream, req, res, url });
    if (res.headersSent) return res.end();
    sendJson(res, 200, result ?? {});
  } catch (e) {
    if (!(e instanceof UserError) && !(e instanceof AuthError)) console.error(e);
    const message = e instanceof UserError || e instanceof AuthError ? e.message : 'Something went wrong. Please try again.';
    if (e instanceof AuthError) {
      if (e.retryAfter != null) res.setHeader('Retry-After', String(e.retryAfter));
      if (res.headersSent) {
        if (!res.writableEnded && !res.destroyed) res.write(JSON.stringify({ type: 'error', message }) + '\n');
        return res.end();
      }
      return sendJson(res, e.status, { error: message });
    }
    if (res.headersSent) {
      if (!res.writableEnded && !res.destroyed) res.write(JSON.stringify({ type: 'error', message }) + '\n');
      return res.end();
    }
    sendJson(res, e instanceof UserError ? 400 : 500, { error: message });
  }
});

await startDemo();
await initAi().catch(() => {});
if (process.env.NODE_ENV !== 'test') {
  server.listen(PORT, HOST, () => {
    const ai = aiStatus();
    console.log(`WeakSpots is running: http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${server.address().port}`);
    console.log(ai.connected ? `${ai.label} · model ${ai.model}${ai.lastCheck?.configuredAvailable === false ? ' (catalogue lookup ok)' : ''}` : 'Local Mode: no INFERHUB_API_KEY set. See .env.example.');
    console.log(store.status().provider === 'supabase' ? 'Chat storage: Supabase configured' : 'Chat storage: local (data/chats.json)');
    console.log(`Sandbox demo target: ${DEMO_HOST} (auto-unlocked) · Tier 2 on real domains requires DNS TXT or /.well-known proof`);
  });
}
