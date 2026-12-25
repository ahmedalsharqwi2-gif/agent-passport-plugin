/**
 * AgentPassport API - the server side of the approval gate.
 *
 * The owner key lives here, as a Worker secret, never on the agent's machine.
 * An agent asks for a scoped, short-lived approval; the human decides from a
 * signed link on their phone; the agent checks the grant before acting; every
 * request, decision, revocation and action lands in a hash-chained audit log.
 *
 * Cloudflare Worker + D1. No npm dependencies.
 */

const TTL_MAX_MINUTES = 120;
const TTL_DEFAULT_MINUTES = 15;
const REQUEST_TTL_MINUTES = 30;
const LINK_TTL_MINUTES = 30;
const MAX_SCOPES = 20;
const MAX_TEXT = 4000;
const RISKS = ['low', 'medium', 'high'];

/* ---------------------------------------------------------------- helpers */

const jsonHeaders = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: jsonHeaders });
}

function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function stable(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stable(value[k])).join(',') + '}';
}

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
}

function sameHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomToken(bytes = 32) {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function addMinutes(iso, minutes) {
  return new Date(new Date(iso).getTime() + minutes * 60000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function minutesLeft(iso) {
  return Math.round((new Date(iso).getTime() - Date.now()) / 60000);
}

function esc(text) {
  return String(text == null ? '' : text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const SCOPE_RE = /^[a-z][a-z0-9_.-]{1,40}:[^\s*]+$/;
const WILDCARD_RE = /^[a-z][a-z0-9_.-]{1,40}:[^\s*]+\*$/;

function cleanScopes(scopes) {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new Error('SCOPES_REQUIRED: pass at least one scope, e.g. email.send:to=client@example.com');
  }
  if (scopes.length > MAX_SCOPES) throw new Error('TOO_MANY_SCOPES: at most ' + MAX_SCOPES);
  const out = [];
  for (const raw of scopes) {
    if (typeof raw !== 'string') throw new Error('BAD_SCOPE: every scope must be a string');
    const s = raw.trim();
    if (s.length > 200) throw new Error('BAD_SCOPE: over 200 characters');
    if (!SCOPE_RE.test(s) && !WILDCARD_RE.test(s)) {
      throw new Error('BAD_SCOPE: ' + s.slice(0, 60) + ' is not capability:resource');
    }
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

function covers(approved, requested) {
  if (approved === requested) return true;
  if (approved.endsWith('*')) return requested.startsWith(approved.slice(0, -1));
  return false;
}

/* ------------------------------------------------------------------- auth */

async function agentFrom(request, env) {
  const header = request.headers.get('authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const hash = await sha256Hex(m[1].trim());
  return env.DB.prepare('SELECT * FROM agents WHERE token_hash = ? AND revoked_at IS NULL')
    .bind(hash).first();
}

function isAdmin(request, env) {
  const header = request.headers.get('authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  return !!(m && env.ADMIN_TOKEN && sameHex(m[1].trim(), env.ADMIN_TOKEN));
}

/* ------------------------------------------------------------------ audit */

async function appendAudit(env, type, requestId, data) {
  const last = await env.DB.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').first();
  const prev = last ? last.hash : null;
  const ts = nowIso();
  const hash = await sha256Hex(stable({ ts, type, request_id: requestId, data, prev }));
  await env.DB.prepare(
    'INSERT INTO audit (ts, type, request_id, data, prev, hash) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(ts, type, requestId, JSON.stringify(data), prev, hash).run();
  return { seq: null, ts, hash };
}

async function verifyChain(env) {
  const rows = await env.DB.prepare('SELECT seq, ts, type, request_id, data, prev, hash FROM audit ORDER BY seq ASC').all();
  const list = rows.results || [];
  let prev = null;
  for (let i = 0; i < list.length; i++) {
    const row = list[i];
    if (row.prev !== prev) return { valid: false, reason: 'broken link', at: row.seq };
    const expected = await sha256Hex(stable({
      ts: row.ts, type: row.type, request_id: row.request_id,
      data: JSON.parse(row.data), prev: row.prev,
    }));
    if (expected !== row.hash) return { valid: false, reason: 'edited row', at: row.seq };
    prev = row.hash;
  }
  return { valid: true, events: list.length, last: prev };
}

/* -------------------------------------------------------------- decisions */

async function signDecision(env, d) {
  return hmacHex(env.SIGNING_KEY, stable({
    kind: 'decision',
    request_id: d.request_id,
    decision: d.decision,
    scopes: d.scopes,
    ttl_minutes: d.ttl_minutes,
    decided_at: d.decided_at,
    grant_id: d.grant_id,
    grant_expires_at: d.grant_expires_at,
  }));
}

/* --------------------------------------------------------------- handlers */

async function createAgent(request, env) {
  if (!isAdmin(request, env)) return json({ error: 'UNAUTHORIZED' }, 401);
  const body = await request.json().catch(() => ({}));
  const name = String(body.name || '').trim();
  if (!name) return json({ error: 'NAME_REQUIRED' }, 400);
  const id = 'ag_' + randomToken(9).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10);
  const token = 'ap_agent_' + randomToken(32);
  const createdAt = nowIso();
  await env.DB.prepare('INSERT INTO agents (id, name, token_hash, created_at) VALUES (?, ?, ?, ?)')
    .bind(id, name, await sha256Hex(token), createdAt).run();
  await appendAudit(env, 'agent.created', null, { agent_id: id, name });
  return json({ agent_id: id, name, token, note: 'Store this token in the plugin config. It is shown once.' }, 201);
}

async function createRequest(request, env) {
  const agent = await agentFrom(request, env);
  if (!agent) return json({ error: 'UNAUTHORIZED' }, 401);
  const body = await request.json().catch(() => ({}));
  const action = String(body.action || '').trim();
  if (!action) return json({ error: 'ACTION_REQUIRED' }, 400);
  if (action.length > 500) return json({ error: 'ACTION_TOO_LONG' }, 400);
  let scopes;
  try {
    scopes = cleanScopes(body.scopes);
  } catch (e) {
    return json({ error: 'BAD_REQUEST', message: String(e.message || e) }, 400);
  }
  const risk = RISKS.includes(body.risk) ? body.risk : 'medium';
  let ttl = parseInt(body.ttl_minutes, 10);
  if (!Number.isFinite(ttl)) ttl = TTL_DEFAULT_MINUTES;
  ttl = Math.max(1, Math.min(TTL_MAX_MINUTES, ttl));

  const id = 'req_' + randomToken(9).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12);
  const link = randomToken(32);
  const createdAt = nowIso();
  const expiresAt = addMinutes(createdAt, REQUEST_TTL_MINUTES);
  const linkExpiresAt = addMinutes(createdAt, LINK_TTL_MINUTES);

  await env.DB.prepare(
    `INSERT INTO requests (id, agent_id, action, context, scopes, risk, ttl_minutes, status,
       created_at, expires_at, link_hash, link_expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`
  ).bind(
    id, agent.id, action, String(body.context || '').slice(0, MAX_TEXT), JSON.stringify(scopes),
    risk, ttl, createdAt, expiresAt, await sha256Hex(link), linkExpiresAt
  ).run();

  await appendAudit(env, 'request.created', id, {
    agent_id: agent.id, action, scopes, risk, ttl_minutes: ttl,
  });

  return json({
    request_id: id,
    status: 'pending',
    action,
    risk,
    context: String(body.context || '').slice(0, MAX_TEXT),
    scopes,
    ttl_minutes: ttl,
    created_at: createdAt,
    request_expires_at: expiresAt,
    approvals_page: `${env.PUBLIC_BASE}/o`,
    note: 'The human approves from their own approvals page. This call returns no approval link on purpose: an agent that could open one could approve itself.',
  }, 201);
}

async function getRequest(request, env, id) {
  const agent = await agentFrom(request, env);
  if (!agent) return json({ error: 'UNAUTHORIZED' }, 401);
  const row = await env.DB.prepare('SELECT * FROM requests WHERE id = ? AND agent_id = ?').bind(id, agent.id).first();
  if (!row) return json({ error: 'NO_SUCH_REQUEST' }, 404);
  return json(publicRequest(row));
}

function publicRequest(row) {
  const out = {
    request_id: row.id,
    status: row.status,
    action: row.action,
    scopes: JSON.parse(row.scopes),
    risk: row.risk,
    ttl_minutes: row.ttl_minutes,
    created_at: row.created_at,
    request_expires_at: row.expires_at,
    grant_id: null,
    grant_expires_at: null,
    granted_scopes: null,
    reason: row.reason || null,
  };
  if (row.status === 'approved') {
    out.grant_id = row.grant_id;
    out.grant_expires_at = row.grant_expires_at;
    out.granted_scopes = JSON.parse(row.decided_scopes || '[]');
    out.remaining_seconds = Math.max(0, Math.round((new Date(row.grant_expires_at) - Date.now()) / 1000));
  }
  return out;
}

async function checkScope(request, env, id) {
  const agent = await agentFrom(request, env);
  if (!agent) return json({ error: 'UNAUTHORIZED' }, 401);
  const body = await request.json().catch(() => ({}));
  const scope = String(body.scope || '').trim();
  try {
    cleanScopes([scope]);
  } catch (e) {
    return json({ allowed: false, reason: 'BAD_SCOPE', detail: String(e.message || e) }, 200);
  }
  const reqRow = await env.DB.prepare('SELECT * FROM requests WHERE id = ? AND agent_id = ?').bind(id, agent.id).first();
  if (!reqRow) return json({ allowed: false, reason: 'NO_SUCH_REQUEST' }, 200);
  if (reqRow.status !== 'approved') {
    return json({ allowed: false, reason: reqRow.status === 'pending' ? 'PENDING' : reqRow.status.toUpperCase(), detail: 'no grant for this request' }, 200);
  }
  const grant = await env.DB.prepare('SELECT * FROM grants WHERE id = ?').bind(reqRow.grant_id).first();
  if (!grant) return json({ allowed: false, reason: 'NO_SUCH_GRANT' }, 200);

  const expected = await signDecision(env, {
    request_id: reqRow.id,
    decision: reqRow.status,
    scopes: JSON.parse(reqRow.decided_scopes || '[]'),
    ttl_minutes: reqRow.decided_ttl,
    decided_at: reqRow.decided_at,
    grant_id: grant.id,
    grant_expires_at: grant.expires_at,
  });
  if (!sameHex(expected, reqRow.decision_sig || '')) {
    return json({ allowed: false, reason: 'INVALID_DECISION', detail: 'the decision does not verify against the server key' }, 200);
  }
  if (grant.revoked_at) {
    return json({ allowed: false, reason: 'REVOKED', detail: 'revoked at ' + grant.revoked_at }, 200);
  }
  if (new Date(grant.expires_at).getTime() < Date.now()) {
    return json({ allowed: false, reason: 'EXPIRED', detail: 'expired at ' + grant.expires_at }, 200);
  }
  const granted = JSON.parse(grant.scopes);
  if (!granted.some((s) => covers(s, scope))) {
    return json({ allowed: false, reason: 'SCOPE_NOT_GRANTED', detail: 'granted: ' + granted.join(', ') }, 200);
  }
  return json({
    allowed: true,
    reason: 'OK',
    grant_id: grant.id,
    scope,
    expires_at: grant.expires_at,
    remaining_seconds: Math.max(0, Math.round((new Date(grant.expires_at) - Date.now()) / 1000)),
  }, 200);
}

async function logAction(request, env) {
  const agent = await agentFrom(request, env);
  if (!agent) return json({ error: 'UNAUTHORIZED' }, 401);
  const body = await request.json().catch(() => ({}));
  const action = String(body.action || '').trim();
  if (!action) return json({ error: 'ACTION_REQUIRED' }, 400);
  const outcome = ['done', 'failed', 'skipped'].includes(body.outcome) ? body.outcome : 'done';
  const grantId = String(body.grant_id || '').trim();
  if (grantId) {
    const g = await env.DB.prepare('SELECT id FROM grants WHERE id = ? AND agent_id = ?').bind(grantId, agent.id).first();
    if (!g) return json({ error: 'NO_SUCH_GRANT' }, 404);
  }
  const data = {
    agent_id: agent.id, grant_id: grantId || null, action: action.slice(0, 500),
    outcome, detail: String(body.detail || '').slice(0, MAX_TEXT),
  };
  const entry = await appendAudit(env, 'action.logged', null, data);
  const count = await env.DB.prepare('SELECT COUNT(*) AS n FROM audit').first();
  return json({ entry: count ? count.n : null, hash: entry.hash, at: entry.ts }, 201);
}

async function verifyAudit(request, env) {
  const agent = await agentFrom(request, env);
  if (!agent && !isAdmin(request, env)) return json({ error: 'UNAUTHORIZED' }, 401);
  const chain = await verifyChain(env);
  const counts = await env.DB.prepare(
    `SELECT
       (SELECT COUNT(*) FROM requests) AS requests,
       (SELECT COUNT(*) FROM grants) AS grants,
       (SELECT COUNT(*) FROM audit WHERE type = 'action.logged') AS actions`
  ).first();
  const recent = await env.DB.prepare('SELECT seq, ts, type, request_id FROM audit ORDER BY seq DESC LIMIT 10').all();
  return json({ chain, ...counts, recent: recent.results || [] }, 200);
}

async function listRequests(request, env) {
  if (!isAdmin(request, env)) return json({ error: 'UNAUTHORIZED' }, 401);
  const rows = await env.DB.prepare('SELECT * FROM requests ORDER BY created_at DESC LIMIT 50').all();
  return json({ count: (rows.results || []).length, requests: (rows.results || []).map(publicRequest) }, 200);
}

/* --------------------------------------------------------------- the pages */

function pageShell(title, body) {
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0b1220">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin:0; font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         background:#0b1220; color:#e6edf7; padding:18px; }
  .card { max-width:520px; margin:0 auto; background:#121a2b; border:1px solid #1f2b42;
          border-radius:16px; padding:20px; }
  .brand { display:flex; align-items:center; gap:10px; margin-bottom:18px; }
  .brand b { font-size:17px; letter-spacing:.2px; }
  .brand span { color:#8fa3bf; font-size:13px; }
  h1 { font-size:20px; margin:0 0 6px; }
  h2 { font-size:14px; text-transform:uppercase; letter-spacing:.08em; color:#8fa3bf;
       margin:24px 0 8px; font-weight:600; }
  p.lead { color:#a9bad3; margin:0 0 16px; font-size:14px; }
  .action { font-size:18px; font-weight:600; margin:0 0 14px; }
  .row { display:flex; justify-content:space-between; gap:12px; padding:9px 0;
         border-top:1px solid #1f2b42; font-size:14px; }
  .row:first-of-type { border-top:none; }
  .row span:first-child { color:#8fa3bf; }
  .row span:last-child { text-align:right; }
  .muted { color:#8fa3bf; font-size:13px; }
  .chip { display:inline-block; background:#16233a; border:1px solid #26374f; color:#cfe0f5;
          border-radius:999px; padding:3px 10px; font-size:13px; margin:2px 4px 2px 0;
          font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  .risk-high { color:#ffb4a8; } .risk-medium { color:#ffd79a; } .risk-low { color:#9be7c4; }
  .btns { display:flex; gap:10px; margin-top:18px; }
  button, .btn { flex:1; border-radius:12px; border:1px solid transparent; padding:14px 16px;
          font-size:16px; font-weight:600; cursor:pointer; background:transparent; color:#e6edf7; }
  .approve { background:#10b981; color:#04231a; }
  .deny { background:transparent; color:#ffb4a8; border-color:#5a2a26; }
  .ghost { background:transparent; color:#a9bad3; border-color:#26374f; }
  a.item { display:block; text-decoration:none; color:inherit; background:#0e1626; border:1px solid #1f2b42;
           border-radius:12px; padding:12px 14px; margin-bottom:10px; }
  .itemtop { display:flex; justify-content:space-between; font-size:13px; margin-bottom:6px; }
  .itemaction { font-weight:600; margin-bottom:4px; }
  textarea { width:100%; margin-top:12px; background:#0e1626; color:#e6edf7; border:1px solid #26374f;
             border-radius:10px; padding:10px; font:14px/1.4 inherit; min-height:64px; resize:vertical; }
  .ok { color:#9be7c4; } .bad { color:#ffb4a8; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; word-break:break-all; }
  .foot { text-align:center; color:#63758f; font-size:12px; margin:16px 0 0; }
</style></head>
<body>${body}</body></html>`;
}

function brand() {
  return `<div class="brand">
    <svg width="28" height="28" viewBox="0 0 128 128" aria-hidden="true">
      <rect width="128" height="128" rx="26" fill="#10b981"/>
      <path d="M64 22 102 35v32c0 22-15 39-38 46-23-7-38-24-38-46V35L64 22z" fill="#0b1220"/>
      <path d="M46 64l12 12 24-26" fill="none" stroke="#10b981" stroke-width="11"
            stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <div><b>AgentPassport</b><br><span>approval request</span></div>
  </div>`;
}

function riskClass(risk) {
  return 'risk-' + (RISKS.includes(risk) ? risk : 'medium');
}

const SESSION_COOKIE = 'ap_session';
const SESSION_DAYS = 30;

function b64e(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64d(str) {
  const s = atob(String(str).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

async function hashPass(pass, salt, env) {
  // PBKDF2 at a useful iteration count does not fit a Worker's CPU budget, so the
  // passphrase is keyed with the server secret: a leaked database alone cannot be
  // brute-forced offline without that secret.
  return hmacHex(env.SIGNING_KEY, 'owner-pass|' + salt + '|' + pass);
}

async function sessionFrom(request, env) {
  const cookie = request.headers.get('cookie') || '';
  const m = cookie.match(/ap_session=([A-Za-z0-9_-]+)/);
  if (!m) return null;
  const row = await env.DB.prepare('SELECT * FROM sessions WHERE token_hash = ?')
    .bind(await sha256Hex(m[1])).first();
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) return null;
  return row;
}

function sessionCookie(token, maxAgeSeconds) {
  return SESSION_COOKIE + '=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + maxAgeSeconds;
}

async function startSession(env) {
  const token = randomToken(32);
  const created = nowIso();
  await env.DB.prepare('INSERT INTO sessions (id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind('se_' + randomToken(6), await sha256Hex(token), created, addMinutes(created, SESSION_DAYS * 1440)).run();
  return token;
}

async function ownerExists(env) {
  return !!(await env.DB.prepare('SELECT id FROM owner WHERE id = 1').first());
}

async function createSetupLink(request, env) {
  if (!isAdmin(request, env)) return json({ error: 'UNAUTHORIZED' }, 401);
  if (await ownerExists(env)) return json({ error: 'OWNER_EXISTS', message: 'the owner account is already set up' }, 409);
  const code = randomToken(24);
  const createdAt = nowIso();
  await env.DB.prepare('INSERT INTO setup_codes (code_hash, expires_at) VALUES (?, ?)')
    .bind(await sha256Hex(code), addMinutes(createdAt, 24 * 60)).run();
  await appendAudit(env, 'owner.setup_link', null, { expires_in_hours: 24 });
  return json({
    setup_url: env.PUBLIC_BASE + '/setup/' + code,
    expires_in_hours: 24,
    note: 'Send this to the human. It works once, for 24 hours, and only until they set their passphrase.',
  }, 201);
}

async function setupPage(env, code, error) {
  if (!code) return html(pageShell('Set up approvals', setupForm('', 'Open the setup link you were sent.')), 400);
  const row = await env.DB.prepare('SELECT * FROM setup_codes WHERE code_hash = ?').bind(await sha256Hex(code)).first();
  if (!row || row.used_at) {
    return html(pageShell('Link not valid', `<div class="card">${brand()}
      <h1 class="bad">This setup link is not valid any more</h1>
      <p class="lead">Ask for a new one. If you already set a passphrase, sign in instead.</p>
      <div class="btns"><a class="btn ghost" href="/login">Sign in</a></div></div>`), 410);
  }
  if (new Date(row.expires_at).getTime() < Date.now()) {
    return html(pageShell('Link expired', `<div class="card">${brand()}
      <h1 class="bad">This setup link expired</h1><p class="lead">Ask for a new one.</p></div>`), 410);
  }
  return html(pageShell('Set up approvals', setupForm(code, error)));
}

function setupForm(code, error) {
  return `<div class="card">${brand()}
    <h1>Set your approval passphrase</h1>
    <p class="lead">This is the one thing that approves what your agents do. Choose something you will remember;
    it is stored only as a hash on the server, never on any agent's machine.</p>
    ${error ? `<p class="bad">${esc(error)}</p>` : ''}
    <form method="POST" action="/setup/${esc(code)}">
      <textarea name="pass" placeholder="Passphrase (at least 10 characters)" style="min-height:48px"></textarea>
      <textarea name="pass2" placeholder="Same passphrase again" style="min-height:48px"></textarea>
      <div class="btns"><button class="approve" type="submit">Create my approvals page</button></div>
    </form>
    <p class="foot">After this you will stay signed in on this device for 30 days.</p></div>`;
}

async function doSetup(env, code, form) {
  const row = await env.DB.prepare('SELECT * FROM setup_codes WHERE code_hash = ?').bind(await sha256Hex(code)).first();
  if (!row || row.used_at || new Date(row.expires_at).getTime() < Date.now()) {
    return html(pageShell('Link not valid', `<div class="card">${brand()}<h1 class="bad">This setup link is not valid any more</h1></div>`), 410);
  }
  if (await ownerExists(env)) return html(pageShell('Already set up', `<div class="card">${brand()}<h1>Already set up</h1><div class="btns"><a class="btn ghost" href="/login">Sign in</a></div></div>`), 409);
  const pass = String(form.get('pass') || '');
  const pass2 = String(form.get('pass2') || '');
  if (pass.length < 10) return setupPage(env, code, 'Use at least 10 characters.');
  if (pass !== pass2) return setupPage(env, code, 'The two passphrases are not the same.');
  const salt = b64e(crypto.getRandomValues(new Uint8Array(16)));
  await env.DB.prepare('INSERT INTO owner (id, pass_hash, salt, created_at) VALUES (1, ?, ?, ?)')
    .bind(await hashPass(pass, salt, env), salt, nowIso()).run();
  await env.DB.prepare('UPDATE setup_codes SET used_at = ? WHERE code_hash = ?')
    .bind(nowIso(), await sha256Hex(code)).run();
  const token = await startSession(env);
  await appendAudit(env, 'owner.created', null, {});
  return new Response(null, {
    status: 303,
    headers: { location: '/o', 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) },
  });
}

function loginPage(error) {
  return `<div class="card">${brand()}
    <h1>Sign in</h1>
    <p class="lead">Your approval passphrase.</p>
    ${error ? `<p class="bad">${esc(error)}</p>` : ''}
    <form method="POST" action="/login">
      <textarea name="pass" placeholder="Passphrase" style="min-height:48px"></textarea>
      <div class="btns"><button class="approve" type="submit">Sign in</button></div>
    </form></div>`;
}

async function doLogin(env, form) {
  const owner = await env.DB.prepare('SELECT * FROM owner WHERE id = 1').first();
  if (!owner) return html(loginPage('No passphrase is set yet. Open your setup link first.'), 400);
  const pass = String(form.get('pass') || '');
  const hash = await hashPass(pass, owner.salt, env);
  if (!sameHex(hash, owner.pass_hash)) return html(loginPage('That passphrase is not right.'), 401);
  const token = await startSession(env);
  return new Response(null, {
    status: 303,
    headers: { location: '/o', 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) },
  });
}

async function createAgentFromOwner(env, form) {
  const name = String(form.get('name') || '').trim() || 'agent';
  const id = 'ag_' + randomToken(9).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10);
  const token = 'ap_agent_' + randomToken(32);
  const createdAt = nowIso();
  await env.DB.prepare('INSERT INTO agents (id, name, token_hash, created_at) VALUES (?, ?, ?, ?)')
    .bind(id, name.slice(0, 120), await sha256Hex(token), createdAt).run();
  await appendAudit(env, 'agent.created', null, { agent_id: id, name: name.slice(0, 120) });
  return html(pageShell('Agent token', `<div class="card">${brand()}
    <h1>Agent token for ${esc(name)}</h1>
    <p class="lead">Paste this into the plugin's <span class="mono">AGENT_PASSPORT_TOKEN</span> setting.
    It is shown once. It can ask for approvals, check them and log actions; it cannot approve anything.</p>
    <div class="row"><span>Token</span><span class="mono" style="user-select:all">${esc(token)}</span></div>
    <div class="btns"><a class="btn ghost" href="/o" style="text-align:center;text-decoration:none">Back to approvals</a></div>
    </div>`));
}

async function dashboard(env) {
  const pending = await env.DB.prepare("SELECT * FROM requests WHERE status = 'pending' ORDER BY created_at DESC LIMIT 20").all();
  const grants = await env.DB.prepare("SELECT * FROM grants WHERE revoked_at IS NULL AND expires_at > ? ORDER BY expires_at ASC LIMIT 20").bind(nowIso()).all();
  const decided = await env.DB.prepare("SELECT * FROM requests WHERE status IN ('approved','denied') ORDER BY decided_at DESC LIMIT 8").all();

  const pendingRows = (pending.results || []).map((r) => `
    <a class="item" href="/o/r/${esc(r.id)}">
      <div class="itemtop"><span class="chip risk-${esc(r.risk)}">${esc(r.risk)}</span>
      <span class="muted">${esc(minutesLeft(r.expires_at))} min to answer</span></div>
      <div class="itemaction">${esc(r.action)}</div>
      <div class="muted mono">${JSON.parse(r.scopes).map(esc).join(' · ')}</div>
    </a>`).join('');

  const grantRows = (grants.results || []).map((g) => `
    <div class="item">
      <div class="itemtop"><span class="ok">active</span><span class="muted">${esc(minutesLeft(g.expires_at))} min left</span></div>
      <div class="itemaction">${esc(g.id)}</div>
      <div class="muted mono">${JSON.parse(g.scopes).map(esc).join(' · ')}</div>
      <form method="POST" action="/o/g/${esc(g.id)}/revoke" style="margin-top:8px">
        <button class="deny" style="padding:9px 12px;font-size:14px">Revoke</button>
      </form>
    </div>`).join('');

  const decidedRows = (decided.results || []).map((r) => `
    <a class="item" href="/o/r/${esc(r.id)}">
      <div class="itemtop"><span class="${r.status === 'approved' ? 'ok' : 'bad'}">${esc(r.status)}</span>
      <span class="muted">${esc((r.decided_at || '').replace('T', ' ').replace('Z', ' UTC'))}</span></div>
      <div class="itemaction">${esc(r.action)}</div>
    </a>`).join('');

  const body = `<div class="card">${brand()}
    <h1>Approvals</h1>
    <p class="lead">${(pending.results || []).length
      ? 'Something is waiting for you.'
      : 'Nothing is waiting. Your agents are working inside what you already approved.'}</p>
    ${pendingRows || '<p class="muted">No pending requests.</p>'}
    <h2>Active grants</h2>
    ${grantRows || '<p class="muted">No active grants.</p>'}
    <h2>Recent decisions</h2>
    ${decidedRows || '<p class="muted">Nothing decided yet.</p>'}
    <h2>Add an agent</h2>
    <form method="POST" action="/o/agents">
      <textarea name="name" placeholder="Agent name, e.g. Grok Build on my laptop" style="min-height:44px"></textarea>
      <div class="btns"><button class="ghost" type="submit">Create an agent token</button></div>
    </form>
    <div class="btns" style="margin-top:22px">
      <a class="btn ghost" href="/o/audit" style="text-align:center;text-decoration:none">Audit log</a>
      <form method="POST" action="/logout" style="flex:1"><button class="ghost" type="submit">Sign out</button></form>
    </div>
  </div>`;
  return html(pageShell('Approvals', body));
}

async function requestPage(env, id) {
  const row = await env.DB.prepare('SELECT * FROM requests WHERE id = ?').bind(id).first();
  if (!row) return html(pageShell('Not found', `<div class="card">${brand()}<h1>No such request</h1></div>`), 404);
  const scopes = JSON.parse(row.scopes);
  const chips = scopes.map((s) => `<span class="chip">${esc(s)}</span>`).join('');

  if (row.status === 'pending') {
    return html(pageShell('Approve: ' + row.action, `<div class="card">${brand()}
      <h1>An agent is asking to do something</h1>
      <p class="lead">Approve and it gets exactly these scopes, for ${row.ttl_minutes} minutes.</p>
      <p class="action">${esc(row.action)}</p>
      <div class="row"><span>Scope</span><span>${chips}</span></div>
      <div class="row"><span>Risk</span><span class="${riskClass(row.risk)}">${esc(row.risk)}</span></div>
      <div class="row"><span>Grant lasts</span><span>${row.ttl_minutes} minutes</span></div>
      ${row.context ? `<div class="row"><span>Context</span><span>${esc(row.context)}</span></div>` : ''}
      <div class="row"><span>Asked</span><span>${esc(row.created_at.replace('T', ' ').replace('Z', ' UTC'))}</span></div>
      <form method="POST" action="/o/r/${esc(row.id)}/decide">
        <textarea name="reason" placeholder="Reason (optional, the agent sees it)"></textarea>
        <div class="btns">
          <button class="approve" name="decision" value="approve" type="submit">Approve</button>
          <button class="deny" name="decision" value="deny" type="submit">Deny</button>
        </div>
      </form>
      <p class="foot">The agent never sees an approval link. Only you can open this page.</p>
    </div>`));
  }

  if (row.status === 'approved') {
    const grant = await env.DB.prepare('SELECT * FROM grants WHERE id = ?').bind(row.grant_id).first();
    const revoked = grant && grant.revoked_at;
    return html(pageShell('Approved', `<div class="card">${brand()}
      <h1 class="${revoked ? 'bad' : 'ok'}">${revoked ? 'Revoked' : 'Approved'}</h1>
      <p class="lead">${esc(row.action)}</p>
      <div class="row"><span>Grant</span><span class="mono">${esc(row.grant_id)}</span></div>
      <div class="row"><span>Scope</span><span>${JSON.parse(row.decided_scopes || '[]').map((s) => `<span class="chip">${esc(s)}</span>`).join('')}</span></div>
      <div class="row"><span>Expires</span><span>${esc((row.grant_expires_at || '').replace('T', ' ').replace('Z', ' UTC'))}</span></div>
      ${revoked ? `<div class="row"><span>Revoked at</span><span>${esc(grant.revoked_at)}</span></div>` : ''}
      ${revoked ? '' : `<form method="POST" action="/o/g/${esc(row.grant_id)}/revoke">
        <div class="btns"><button class="deny" type="submit">Revoke now</button></div></form>`}
      <p class="foot"><a class="btn ghost" href="/o" style="display:block;text-align:center;text-decoration:none">Back to approvals</a></p>
    </div>`));
  }

  return html(pageShell(row.status, `<div class="card">${brand()}
    <h1 class="${row.status === 'denied' ? 'bad' : ''}">${esc(row.status)}</h1>
    <p class="lead">${esc(row.action)}</p>
    ${row.reason ? `<div class="row"><span>Reason</span><span>${esc(row.reason)}</span></div>` : ''}
    <p class="foot"><a class="btn ghost" href="/o" style="display:block;text-align:center;text-decoration:none">Back to approvals</a></p>
  </div>`));
}

async function decideRequest(env, id, form) {
  const row = await env.DB.prepare('SELECT * FROM requests WHERE id = ?').bind(id).first();
  if (!row) return html(pageShell('Not found', `<div class="card">${brand()}<h1>No such request</h1></div>`), 404);
  if (row.status !== 'pending') {
    return new Response(null, { status: 303, headers: { location: '/o/r/' + id } });
  }
  const decision = form.get('decision') === 'approve' ? 'approved' : 'denied';
  const reason = String(form.get('reason') || '').slice(0, MAX_TEXT);
  const decidedAt = nowIso();
  const scopes = JSON.parse(row.scopes);

  if (decision === 'denied') {
    await env.DB.prepare('UPDATE requests SET status = ?, decided_at = ?, reason = ? WHERE id = ?')
      .bind('denied', decidedAt, reason, row.id).run();
    await appendAudit(env, 'request.decided', row.id, { decision: 'denied', reason, agent_id: row.agent_id });
    return new Response(null, { status: 303, headers: { location: '/o/r/' + row.id } });
  }

  const grantId = 'gr_' + randomToken(9).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12);
  const grantExpires = addMinutes(decidedAt, row.ttl_minutes);
  const sig = await signDecision(env, {
    request_id: row.id, decision: 'approved', scopes, ttl_minutes: row.ttl_minutes,
    decided_at: decidedAt, grant_id: grantId, grant_expires_at: grantExpires,
  });
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE requests SET status = 'approved', decided_at = ?, decided_scopes = ?, decided_ttl = ?,
        reason = ?, grant_id = ?, grant_expires_at = ?, decision_sig = ? WHERE id = ?`
    ).bind(decidedAt, JSON.stringify(scopes), row.ttl_minutes, reason, grantId, grantExpires, sig, row.id),
    env.DB.prepare(
      'INSERT INTO grants (id, request_id, agent_id, scopes, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).bind(grantId, row.id, row.agent_id, JSON.stringify(scopes), decidedAt, grantExpires),
  ]);
  await appendAudit(env, 'request.decided', row.id, {
    decision: 'approved', scopes, ttl_minutes: row.ttl_minutes, grant_id: grantId,
    grant_expires_at: grantExpires, agent_id: row.agent_id,
  });
  return new Response(null, { status: 303, headers: { location: '/o/r/' + row.id } });
}

async function revokeGrant(env, grantId) {
  const grant = await env.DB.prepare('SELECT * FROM grants WHERE id = ?').bind(grantId).first();
  if (!grant) return html(pageShell('Not found', `<div class="card">${brand()}<h1>No such grant</h1></div>`), 404);
  const revokedAt = nowIso();
  await env.DB.prepare('UPDATE grants SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL')
    .bind(revokedAt, 'revoked by the owner', grant.id).run();
  await appendAudit(env, 'grant.revoked', grant.request_id, { grant_id: grant.id, revoked_at: revokedAt, agent_id: grant.agent_id });
  return new Response(null, { status: 303, headers: { location: '/o/r/' + grant.request_id } });
}

async function auditPage(env) {
  const chain = await verifyChain(env);
  const rows = await env.DB.prepare('SELECT seq, ts, type, request_id, data FROM audit ORDER BY seq DESC LIMIT 25').all();
  const list = (rows.results || []).map((r) => `
    <div class="row"><span>#${r.seq} ${esc(r.type)}</span>
    <span class="muted">${esc(r.ts.replace('T', ' ').replace('Z', ''))}</span></div>`).join('');
  return html(pageShell('Audit log', `<div class="card">${brand()}
    <h1>Audit log</h1>
    <p class="lead">${chain.valid
      ? 'The chain verifies: ' + chain.events + ' events, each hashing the one before.'
      : '<span class="bad">The chain does NOT verify (' + esc(chain.reason) + ' at #' + chain.at + ')</span>'}</p>
    ${list}
    <p class="foot"><a class="btn ghost" href="/o" style="display:block;text-align:center;text-decoration:none">Back</a></p>
  </div>`));
}

/* ------------------------------------------------------------------ route */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      if (path === '/' || path === '') {
        return html(pageShell('AgentPassport', `<div class="card">${brand()}
          <h1>Approval gate for AI agents</h1>
          <p class="lead">Agents ask here before a sensitive step. A human approves from a signed link.
          Every decision is signed and chained.</p>
          <div class="row"><span>Status</span><span class="ok">running</span></div>
          <div class="row"><span>API</span><span class="mono">/v1/requests</span></div>
          </div>`));
      }
      if (path === '/health') return json({ ok: true, service: 'agent-passport-api', time: nowIso() });

      if (path === '/v1/agents' && method === 'POST') return createAgent(request, env);
      if (path === '/v1/requests' && method === 'POST') return createRequest(request, env);
      if (path === '/v1/requests' && method === 'GET') return listRequests(request, env);
      if (path === '/v1/audit/verify' && method === 'GET') return verifyAudit(request, env);
      if (path === '/v1/audit' && method === 'POST') return logAction(request, env);

      const mReq = path.match(/^\/v1\/requests\/([A-Za-z0-9_]+)$/);
      if (mReq && method === 'GET') return getRequest(request, env, mReq[1]);
      const mCheck = path.match(/^\/v1\/requests\/([A-Za-z0-9_]+)\/check$/);
      if (mCheck && method === 'POST') return checkScope(request, env, mCheck[1]);

      if (path === '/v1/admin/setup-link' && method === 'POST') return createSetupLink(request, env);

      if (path.startsWith('/setup/') && method === 'GET') return setupPage(env, path.slice(7));
      if (path.startsWith('/setup/') && method === 'POST') {
        const form = await request.formData();
        return doSetup(env, path.slice(7), form);
      }
      if (path === '/login' && method === 'GET') return html(loginPage(''));
      if (path === '/login' && method === 'POST') return doLogin(env, await request.formData());
      if (path === '/logout' && method === 'POST') {
        return new Response(null, { status: 303, headers: { location: '/login', 'set-cookie': sessionCookie('', 0) } });
      }

      if (path === '/o' || path.startsWith('/o/')) {
        const session = await sessionFrom(request, env);
        if (!session) return new Response(null, { status: 303, headers: { location: '/login' } });
        if (path === '/o' && method === 'GET') return dashboard(env);
        if (path === '/o/audit' && method === 'GET') return auditPage(env);
        if (path === '/o/agents' && method === 'POST') return createAgentFromOwner(env, await request.formData());
        const mReq = path.match(/^\/o\/r\/([A-Za-z0-9_]+)$/);
        if (mReq && method === 'GET') return requestPage(env, mReq[1]);
        const mDec = path.match(/^\/o\/r\/([A-Za-z0-9_]+)\/decide$/);
        if (mDec && method === 'POST') return decideRequest(env, mDec[1], await request.formData());
        const mRev = path.match(/^\/o\/g\/([A-Za-z0-9_]+)\/revoke$/);
        if (mRev && method === 'POST') return revokeGrant(env, mRev[1]);
        return json({ error: 'NOT_FOUND' }, 404);
      }

      return json({ error: 'NOT_FOUND', path }, 404);
    } catch (err) {
      return json({ error: 'INTERNAL', message: String(err && err.message || err) }, 500);
    }
  },
};
