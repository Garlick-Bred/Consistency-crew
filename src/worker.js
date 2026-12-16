// Consistency Crew API: accounts, sessions and a small document store.
// Coaches own a "scope"; every document lives inside one coach's scope.
// Clients can read the coach's exercise library and settings, and read/write only
// their own members/<uid>/... documents. Nothing else in the scope is visible to them.

const COOKIE = 'cc_s';
const SESSION_DAYS = 60;
// The free Workers plan allows ~10 ms of CPU per request, so the iteration count is kept
// modest and every password is first mixed with a secret pepper (PEPPER) that never
// lives in the database. A leaked database alone is not enough to test guesses offline.
const PBKDF2_ITER = 20000;
// A client account may keep this many documents per collection, each up to this size.
const CLIENT_DOCS_MAX = 3000;
const CLIENT_DOC_MAX = 200000;
const enc = new TextEncoder();

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });
const err = (status, message) => json({ error: message }, status);

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const randBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
const newId = () => hex(randBytes(12));
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));

let PEPPER_KEY = null;
async function hashPassword(password, saltB64) {
  const salt = saltB64 ? Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0)) : randBytes(16);
  const pw = enc.encode(String(password).slice(0, 256));
  const peppered = PEPPER_KEY ? new Uint8Array(await crypto.subtle.sign('HMAC', PEPPER_KEY, pw)) : pw;
  const key = await crypto.subtle.importKey('raw', peppered, 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITER }, key, 256);
  return { hash: b64(bits), salt: b64(salt) };
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

const cleanEmail = (e) => String(e || '').trim().toLowerCase();
const validEmail = (e) => /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(e);
const cleanName = (n) => String(n || '').replace(/\s+/g, ' ').trim().slice(0, 60);
const COLORS = ['#188e5c', '#1d4ed8', '#d92d20', '#f5a300', '#7c3aed', '#0e7490', '#c2410c', '#be185d'];

function getCookie(req, name) {
  const c = req.headers.get('cookie') || '';
  for (const part of c.split(/;\s*/)) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i) === name) return decodeURIComponent(part.slice(i + 1));
  }
  return null;
}
const sessionCookie = (token, maxAge) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

async function currentUser(req, env) {
  const tok = getCookie(req, COOKIE);
  if (!tok || !/^[a-f0-9]{64}$/.test(tok)) return null;
  const th = await sha256(tok);
  const row = await env.DB.prepare(
    'SELECT u.id,u.email,u.name,u.role,u.coach_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?'
  ).bind(th, Date.now()).first();
  return row || null;
}
async function startSession(env, userId) {
  const token = hex(randBytes(32));
  const expires = Date.now() + SESSION_DAYS * 864e5;
  await env.DB.prepare('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)').bind(await sha256(token), userId, expires).run();
  return sessionCookie(token, SESSION_DAYS * 86400);
}
const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, coachId: u.coach_id || null });

// ---------- permissions ----------
const ID = '[A-Za-z0-9_-]{1,64}';
const COL_RE = new RegExp(`^(exercises|clients|workouts|sessions|members|private|settings|archives|members/${ID}/(workouts|sessions))$`);
function scopeOf(u) { return u.role === 'coach' ? u.id : u.coach_id; }
function canRead(u, col, id) {
  if (u.role === 'coach') return true;
  if (col === 'exercises') return true;
  if (col === 'settings') return id === undefined || id === 'app';
  if (col === 'members') return id === u.id;
  return col === `members/${u.id}/workouts` || col === `members/${u.id}/sessions`;
}
function canWrite(u, col) {
  if (u.role === 'coach') return true;
  return col === `members/${u.id}/workouts` || col === `members/${u.id}/sessions`;
}
function splitDocPath(path) {
  const p = String(path || '').split('/');
  if (p.length < 2) return null;
  const id = p.pop();
  return { col: p.join('/'), id };
}
const validId = (id) => new RegExp(`^${ID}$`).test(id || '');

// ---------- rate limit (login / signup) ----------
async function limited(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare('SELECT n,since FROM attempts WHERE k=?').bind(key).first();
  if (row && now - row.since < windowMs && row.n >= max) return true;
  if (!row || now - row.since >= windowMs) await env.DB.prepare('INSERT OR REPLACE INTO attempts (k,n,since) VALUES (?,1,?)').bind(key, now).run();
  else await env.DB.prepare('UPDATE attempts SET n=n+1 WHERE k=?').bind(key).run();
  return false;
}
// The coach's invite code lives in their private collection, which clients cannot read.
async function inviteCode(env, coachId, create) {
  const d = await env.DB.prepare("SELECT data FROM docs WHERE scope=? AND col='private' AND id='invite'").bind(coachId).first();
  let code = null;
  try { code = d ? JSON.parse(d.data).code : null; } catch {}
  if (typeof code === 'string' && /^[a-f0-9]{16,64}$/.test(code)) return code;
  if (!create) return null;
  return newInvite(env, coachId);
}
async function newInvite(env, coachId) {
  const code = hex(randBytes(10));
  await env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)')
    .bind(coachId, 'private', 'invite', JSON.stringify({ code, updatedAt: Date.now() }), Date.now()).run();
  return code;
}
const clearLimit = (env, key) => env.DB.prepare('DELETE FROM attempts WHERE k=?').bind(key).run();

async function readBody(req) {
  try { return await req.json(); } catch { return {}; }
}

// ---------- handlers ----------
async function api(req, env, url) {
  const path = url.pathname.slice(4); // after /api
  const method = req.method;
  if (method !== 'GET' && method !== 'HEAD') {
    const origin = req.headers.get('origin');
    if (origin && origin !== url.origin) return err(403, 'Bad origin');
  }

  if (path === '/coaches' && method === 'GET') {
    const r = await env.DB.prepare("SELECT id,name,brand FROM users WHERE role='coach' ORDER BY created_at").all();
    return json({ coaches: r.results.map((c) => ({ id: c.id, name: c.name, brand: c.brand || '' })) });
  }

  if (path === '/setup-state' && method === 'GET') {
    const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='coach'").first();
    return json({ hasCoach: r.n > 0 });
  }

  if (path === '/coach-setup' && method === 'POST') {
    const b = await readBody(req);
    if (!env.SETUP_CODE || !safeEqual(String(b.code || '').trim(), env.SETUP_CODE)) {
      if (await limited(env, 'setup', 10, 36e5)) return err(429, 'Too many tries. Wait an hour.');
      return err(403, 'That setup code is not right.');
    }
    // The setup code works once: after a coach exists it creates nothing.
    if (await env.DB.prepare("SELECT 1 FROM users WHERE role='coach'").first()) return err(403, 'A coach account already exists. Log in instead.');
    const email = cleanEmail(b.email), name = cleanName(b.name);
    if (!validEmail(email)) return err(400, 'Enter a valid email.');
    if (!name) return err(400, 'Enter your name.');
    if (String(b.password || '').length < 8) return err(400, 'Use at least 8 characters for your password.');
    if (await env.DB.prepare('SELECT 1 FROM users WHERE email=?').bind(email).first()) return err(409, 'That email already has an account.');
    const id = newId();
    const { hash, salt } = await hashPassword(String(b.password));
    await env.DB.prepare("INSERT INTO users (id,email,name,role,coach_id,brand,pass_hash,pass_salt,created_at) VALUES (?,?,?,'coach',NULL,?,?,?,?)")
      .bind(id, email, name, cleanName(b.brand) || 'Consistency Crew', hash, salt, Date.now()).run();
    const cookie = await startSession(env, id);
    return json({ user: { id, email, name, role: 'coach', coachId: null } }, 200, { 'set-cookie': cookie });
  }

  if (path === '/signup' && method === 'POST') {
    const b = await readBody(req);
    const ip = req.headers.get('cf-connecting-ip') || 'x';
    if (await limited(env, 'signup:' + ip, 8, 36e5)) return err(429, 'Too many sign-ups from here. Try again later.');
    const email = cleanEmail(b.email), name = cleanName(b.name);
    if (!name) return err(400, 'Enter your name.');
    if (!validEmail(email)) return err(400, 'Enter a valid email.');
    if (String(b.password || '').length < 8) return err(400, 'Use at least 8 characters for your password.');
    const coach = await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='coach'").bind(String(b.coachId || '')).first();
    if (!coach) return err(400, 'Pick your coach.');
    // Sign-up is by invitation: the code travels in the coach's sign-up link.
    const want = await inviteCode(env, coach.id, false);
    if (!want || !safeEqual(String(b.invite || '').trim(), want)) return err(403, 'That sign-up link is not valid. Ask your coach for their current link.');
    if (await env.DB.prepare('SELECT 1 FROM users WHERE email=?').bind(email).first()) return err(409, 'That email already has an account. Log in instead.');
    const id = newId();
    const { hash, salt } = await hashPassword(String(b.password));
    const now = Date.now();
    const cid = 'c' + newId().slice(0, 10);
    const color = COLORS[Math.floor(Math.random() * COLORS.length)];
    const client = { name, perWeek: 3, color, uid: id, email, linkedAt: now, joinedAt: now, updatedAt: now };
    const profile = { cid, name, perWeek: 3, color, archiveId: null, linkedAt: now };
    await env.DB.batch([
      env.DB.prepare("INSERT INTO users (id,email,name,role,coach_id,brand,pass_hash,pass_salt,created_at) VALUES (?,?,?,'client',?,NULL,?,?,?)")
        .bind(id, email, name, coach.id, hash, salt, now),
      env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)').bind(coach.id, 'clients', cid, JSON.stringify(client), now),
      env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)').bind(coach.id, 'members', id, JSON.stringify(profile), now),
    ]);
    const cookie = await startSession(env, id);
    return json({ user: { id, email, name, role: 'client', coachId: coach.id } }, 200, { 'set-cookie': cookie });
  }

  if (path === '/login' && method === 'POST') {
    const b = await readBody(req);
    const email = cleanEmail(b.email);
    const ip = req.headers.get('cf-connecting-ip') || 'x';
    // Ten tries per email from one address, so a stranger cannot lock someone out from
    // elsewhere; a cap per address against trying many emails; a loose cap per email.
    const key = 'login:' + email + ':' + ip;
    const tooMany = [await limited(env, key, 10, 15 * 6e4), await limited(env, 'loginip:' + ip, 40, 15 * 6e4), await limited(env, 'login:' + email, 100, 15 * 6e4)];
    if (tooMany.some(Boolean)) return err(429, 'Too many tries. Wait 15 minutes and try again.');
    const u = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
    if (!u) { await hashPassword('x'); return err(401, 'Email or password is wrong.'); }
    const { hash } = await hashPassword(String(b.password || ''), u.pass_salt);
    if (!safeEqual(hash, u.pass_hash)) return err(401, 'Email or password is wrong.');
    await clearLimit(env, key);
    // Housekeeping: drop expired logins and old rate-limit rows.
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE expires_at<?').bind(Date.now()),
      env.DB.prepare('DELETE FROM attempts WHERE since<?').bind(Date.now() - 864e5),
    ]);
    const cookie = await startSession(env, u.id);
    return json({ user: publicUser(u) }, 200, { 'set-cookie': cookie });
  }

  if (path === '/logout' && method === 'POST') {
    const tok = getCookie(req, COOKIE);
    if (tok) await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha256(tok)).run();
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
  }

  if (path === '/ingest' && method === 'POST') return ingest(req, env);

  const me = await currentUser(req, env);
  if (path === '/me' && method === 'GET') {
    if (!me) return json({ user: null });
    let coach = null;
    if (me.coach_id) coach = await env.DB.prepare('SELECT name,brand FROM users WHERE id=?').bind(me.coach_id).first();
    return json({ user: publicUser(me), coach });
  }
  if (!me) return err(401, 'Please log in.');

  if (path === '/password' && method === 'POST') {
    const b = await readBody(req);
    const u = await env.DB.prepare('SELECT pass_hash,pass_salt FROM users WHERE id=?').bind(me.id).first();
    const { hash } = await hashPassword(String(b.current || ''), u.pass_salt);
    if (!safeEqual(hash, u.pass_hash)) return err(401, 'Your current password is wrong.');
    if (String(b.password || '').length < 8) return err(400, 'Use at least 8 characters.');
    const n = await hashPassword(String(b.password));
    const tok = getCookie(req, COOKIE);
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET pass_hash=?,pass_salt=? WHERE id=?').bind(n.hash, n.salt, me.id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(me.id, await sha256(tok || '')),
    ]);
    return json({ ok: true });
  }

  if (path === '/ingest-key' && method === 'GET') {
    const k = await env.DB.prepare('SELECT created_at,last_used FROM ingest_keys WHERE user_id=?').bind(me.id).first();
    return json({ key: k ? { createdAt: k.created_at, lastUsed: k.last_used } : null });
  }
  if (path === '/ingest-key' && method === 'POST') {
    const token = 'cc_' + hex(randBytes(20));
    await env.DB.batch([
      env.DB.prepare('DELETE FROM ingest_keys WHERE user_id=?').bind(me.id),
      env.DB.prepare('INSERT INTO ingest_keys (token_hash,user_id,created_at) VALUES (?,?,?)').bind(await sha256(token), me.id, Date.now()),
    ]);
    return json({ key: token });
  }

  if (path === '/reset-client' && method === 'POST') {
    if (me.role !== 'coach') return err(403, 'Only your coach can do that.');
    const b = await readBody(req);
    const u = await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='client' AND coach_id=?").bind(String(b.uid || ''), me.id).first();
    if (!u) return err(404, 'That client has no account.');
    const words = ['lift', 'squat', 'press', 'row', 'pull', 'run', 'core', 'grip', 'plate', 'rack', 'bench', 'sprint'];
    const pick = () => words[crypto.getRandomValues(new Uint32Array(1))[0] % words.length];
    const temp = `${pick()}-${pick()}-${(crypto.getRandomValues(new Uint32Array(1))[0] % 9000) + 1000}`;
    const n = await hashPassword(temp);
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET pass_hash=?,pass_salt=? WHERE id=?').bind(n.hash, n.salt, u.id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id),
    ]);
    return json({ temp });
  }

  // Removing a client also removes their login: account, sessions and watch upload key.
  // Their documents stay in the coach's space.
  if (path === '/remove-client' && method === 'POST') {
    if (me.role !== 'coach') return err(403, 'Only your coach can do that.');
    const b = await readBody(req);
    const u = await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='client' AND coach_id=?").bind(String(b.uid || ''), me.id).first();
    if (!u) return json({ ok: true, removed: false });
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id),
      env.DB.prepare('DELETE FROM ingest_keys WHERE user_id=?').bind(u.id),
      env.DB.prepare("DELETE FROM users WHERE id=? AND role='client'").bind(u.id),
    ]);
    return json({ ok: true, removed: true });
  }

  if (path === '/invite' && (method === 'GET' || method === 'POST')) {
    if (me.role !== 'coach') return err(403, 'Only a coach has a sign-up link.');
    return json({ code: method === 'POST' ? await newInvite(env, me.id) : await inviteCode(env, me.id, true) });
  }

  // ----- documents -----
  const scope = scopeOf(me);
  if (!scope) return err(403, 'No coach on this account.');

  if (path === '/col' && method === 'GET') {
    const col = url.searchParams.get('path') || '';
    if (!COL_RE.test(col)) return err(400, 'Bad path');
    if (!canRead(me, col)) return err(403, 'Not allowed');
    if (me.role !== 'coach' && col === 'members') return err(403, 'Not allowed');
    const r = await env.DB.prepare('SELECT id,data FROM docs WHERE scope=? AND col=?').bind(scope, col).all();
    return json({ docs: r.results.map((d) => ({ id: d.id, data: JSON.parse(d.data) })) });
  }

  if (path === '/doc') {
    const sp = splitDocPath(url.searchParams.get('path'));
    if (!sp || !COL_RE.test(sp.col) || !validId(sp.id)) return err(400, 'Bad path');
    if (method === 'GET') {
      let ok = canRead(me, sp.col, sp.id);
      if (!ok && sp.col === 'archives' && me.role === 'client') {
        // A client may read the training history archive of the profile they are linked to.
        const m = await env.DB.prepare("SELECT data FROM docs WHERE scope=? AND col='members' AND id=?").bind(scope, me.id).first();
        ok = !!m && JSON.parse(m.data).cid === sp.id;
      }
      if (!ok) return err(403, 'Not allowed');
      const d = await env.DB.prepare('SELECT data FROM docs WHERE scope=? AND col=? AND id=?').bind(scope, sp.col, sp.id).first();
      return json({ exists: !!d, data: d ? JSON.parse(d.data) : null });
    }
    if (!canWrite(me, sp.col)) return err(403, 'Not allowed');
    if (method === 'PUT') {
      const text = await req.text();
      if (text.length > (me.role === 'coach' ? 900000 : CLIENT_DOC_MAX)) return err(413, 'Too big');
      let data;
      try { data = JSON.parse(text); } catch { return err(400, 'Bad JSON'); }
      if (!data || typeof data !== 'object' || Array.isArray(data)) return err(400, 'Bad JSON');
      if (me.role !== 'coach') {
        const c = await env.DB.prepare('SELECT COUNT(*) AS n, SUM(id=?) AS have FROM docs WHERE scope=? AND col=?').bind(sp.id, scope, sp.col).first();
        if (!c.have && c.n >= CLIENT_DOCS_MAX) return err(413, 'Too many items');
      }
      await env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)')
        .bind(scope, sp.col, sp.id, JSON.stringify(data), Date.now()).run();
      return json({ ok: true });
    }
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM docs WHERE scope=? AND col=? AND id=?').bind(scope, sp.col, sp.id).run();
      return json({ ok: true });
    }
  }

  // One-time import of client records + TrainHeroic history. The file in public/_imp is
  // AES-GCM encrypted; only this Worker holds the key (IMPORT_KEY secret).
  if (path === '/import-clients' && method === 'POST') {
    if (me.role !== 'coach' || !env.IMPORT_KEY) return err(403, 'Not allowed');
    const res = await env.ASSETS.fetch(new Request(new URL('/_imp/th.bin', url).toString()));
    if (!res.ok) return err(404, 'Nothing to import');
    const buf = new Uint8Array(await res.arrayBuffer());
    const key = await crypto.subtle.importKey('raw', Uint8Array.from(atob(env.IMPORT_KEY), (c) => c.charCodeAt(0)), 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
    const text = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
    const b = JSON.parse(text);
    const now = Date.now(), ids = {}, stmts = [];
    const put = (col, id, data) => stmts.push(env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)').bind(scope, col, id, JSON.stringify(data), now));
    for (const [cid, c] of Object.entries(b.clients || {})) {
      if (!validId(cid)) continue;
      const have = await env.DB.prepare("SELECT 1 FROM docs WHERE scope=? AND col='clients' AND id=?").bind(scope, cid).first();
      if (!have) put('clients', cid, { ...c, updatedAt: now });
      if (b.archives && b.archives[cid]) { put('archives', cid, b.archives[cid]); ids[cid] = 'arch-' + cid; }
    }
    const pa = await env.DB.prepare("SELECT data FROM docs WHERE scope=? AND col='private' AND id='archives'").bind(scope).first();
    put('private', 'archives', { ...(pa ? JSON.parse(pa.data) : {}), ...ids });
    await env.DB.batch(stmts);
    return json({ imported: Object.keys(ids) });
  }

  // Bulk upload used once when the coach moves this device's data into the account.
  if (path === '/import' && method === 'POST') {
    if (me.role !== 'coach') return err(403, 'Not allowed');
    const b = await readBody(req);
    const items = Array.isArray(b.items) ? b.items.slice(0, 2000) : [];
    const existing = new Map();
    const r = await env.DB.prepare('SELECT col,id,updated_at FROM docs WHERE scope=?').bind(scope).all();
    for (const d of r.results) existing.set(d.col + '\u0000' + d.id, d.updated_at);
    const stmts = [];
    for (const it of items) {
      if (!it || !COL_RE.test(it.col || '') || !validId(it.id) || !it.data || typeof it.data !== 'object') continue;
      const k = it.col + '\u0000' + it.id;
      const ts = +it.data.updatedAt || 0;
      // A device's saved settings never replace the account's: a new phone or browser
      // would otherwise reset choices like the unit to that device's defaults.
      if (it.col === 'settings' && existing.has(k)) continue;
      if (existing.has(k) && existing.get(k) >= ts) continue;
      stmts.push(env.DB.prepare('INSERT OR REPLACE INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)')
        .bind(scope, it.col, it.id, JSON.stringify(it.data), ts || Date.now()));
    }
    for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
    return json({ imported: stmts.length });
  }

  return err(404, 'Not found');
}

// ---------- watch uploads ----------
// An iPhone Shortcut posts each finished Apple Watch run here with the user's upload key.
// Fields are loose on purpose (Shortcuts formats numbers and dates in different ways).
function numIn(v) {
  if (v == null) return null;
  if (typeof v === 'number') return isFinite(v) ? v : null;
  // "6,312" is a thousands separator; "5,2" is a decimal comma.
  const t = String(v).replace(/(\d),(?=\d{3}(\D|$))/g, '$1').replace(/,/g, '.');
  const m = t.match(/-?\d+(\.\d+)?/);
  return m ? parseFloat(m[0]) : null;
}
function toKm(v, unit) {
  const n = numIn(v);
  if (n == null || n <= 0) return null;
  const u = String(unit || v).toLowerCase();
  if (/\bmi|mile/.test(u)) return n * 1.609344;
  if (/\bm\b|metre|meter/.test(u) && !/km/.test(u) && n > 100) return n / 1000;
  return n;
}
function toSec(v) {
  if (v == null || v === '') return null;
  if (typeof v === 'number') return v > 0 ? v : null;
  const t = String(v).trim().replace(/(\d),(?=\d{3}(\D|$))/g, '$1');
  if (/^\d+(:\d{1,2}){1,2}$/.test(t)) return t.split(':').reduce((a, x) => a * 60 + +x, 0);
  let sec = 0, hit = false;
  for (const [re, mul] of [[/(\d+(?:\.\d+)?)\s*h/i, 3600], [/(\d+(?:\.\d+)?)\s*m(?!s)/i, 60], [/(\d+(?:\.\d+)?)\s*s/i, 1]]) {
    const m = t.match(re); if (m) { sec += parseFloat(m[1]) * mul; hit = true; }
  }
  if (hit) return sec;
  const n = numIn(t);
  return n && n > 0 ? n : null;
}
function localDay(v) {
  const m = String(v || '').match(/(\d{4})-(\d{2})-(\d{2})/);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  const d = new Date(v);
  return isNaN(d) ? null : d.toISOString().slice(0, 10);
}
async function ingest(req, env) {
  const key = req.headers.get('x-key') || new URL(req.url).searchParams.get('key') || '';
  if (!/^cc_[a-f0-9]{40}$/.test(key)) return err(401, 'Missing or wrong upload key.');
  const row = await env.DB.prepare('SELECT u.* FROM ingest_keys k JOIN users u ON u.id=k.user_id WHERE k.token_hash=?').bind(await sha256(key)).first();
  if (!row) return err(401, 'That upload key is not valid any more. Make a new one in the app.');
  const scope = row.role === 'coach' ? row.id : row.coach_id;
  let b = {};
  const text = await req.text();
  try { b = JSON.parse(text); } catch { return err(400, 'Send the run as JSON.'); }
  // Shortcuts can't read whole workouts on every iPhone, so it can instead send the last few
  // hours of Walking + Running Distance samples, one per line as "date|value". The run is
  // the most recent unbroken stretch of samples (gaps under 3 minutes).
  if (b.samples && !b.start) {
    const pts = String(b.samples).split(/\r?\n/).map((l) => {
      const [d, v] = l.split('|');
      const t = Date.parse(String(d || '').trim());
      return { t, d: String(d || '').trim(), v: toKm(v, b.unit || v) };
    }).filter((x) => !isNaN(x.t) && x.v != null).sort((a, c) => a.t - c.t);
    if (!pts.length) return err(400, 'No distance samples came through. Check the Find Health Samples step.');
    let i = pts.length - 1;
    while (i > 0 && pts[i].t - pts[i - 1].t < 180000) i--;
    const run = pts.slice(i);
    const kmSum = run.reduce((a, x) => a + x.v, 0);
    if (kmSum < 0.5) return err(400, 'That looked like less than 0.5 km, so it was not saved.');
    const last = run[run.length - 1], first = run[0];
    const avgGap = run.length > 1 ? (last.t - first.t) / (run.length - 1) : 60000;
    b.start = first.d;
    b.distance = kmSum;
    b.duration = Math.round((last.t - first.t + avgGap) / 1000);
  }
  const start = b.start || b.startDate || b['Start Date'];
  const day = localDay(start);
  const got = () => ' Received: ' + JSON.stringify(b).slice(0, 400);
  if (!day) return err(400, 'The run needs a start date.' + got());
  const startMs = Date.parse(start) || Date.parse(day + 'T12:00:00Z');
  const endMs = Date.parse(b.end || b.endDate || b['End Date'] || '') || null;
  let durationSec = toSec(b.duration ?? b.Duration) || (endMs && endMs > startMs ? Math.round((endMs - startMs) / 1000) : null);
  if (durationSec && durationSec > 86400) durationSec = Math.round(durationSec / 1000); // milliseconds
  const km = toKm(b.distance ?? b['Total Distance'], b.distanceUnit || b.unit);
  const hr = numIn(b.avgHR ?? b.heartRate ?? b['Average Heart Rate']);
  const kcal = numIn(b.energy ?? b.calories ?? b['Active Energy']);
  if (!durationSec && !km) return err(400, 'The run needs a distance or a duration.' + got());

  // Where this user's sessions and workouts live, and who the athlete is.
  let sessCol = 'sessions', wkCol = 'workouts', athlete = 'me';
  if (row.role !== 'coach') {
    const m = await env.DB.prepare("SELECT data FROM docs WHERE scope=? AND col='members' AND id=?").bind(scope, row.id).first();
    const cid = m && JSON.parse(m.data).cid;
    if (!cid) return err(409, 'Your coach has not finished setting up your profile yet.');
    sessCol = `members/${row.id}/sessions`; wkCol = `members/${row.id}/workouts`; athlete = cid;
  }
  // The Find Workout action only gives the date (time shows as noon), so a run is
  // identified by its day plus its distance/duration, not by its start time.
  const sid = 'aw' + day.replace(/-/g, '') + '-' + (km ? Math.round(km * 100) : 't' + Math.round(durationSec || 0));
  const legacy = 'aw' + Math.floor(startMs / 1000);
  const dup = await env.DB.prepare("SELECT 1 FROM docs WHERE scope=? AND col=? AND (id=? OR (id=? AND (json_extract(data,'$.entries[0].sets[0].d')=? OR json_extract(data,'$.watchD')=?)))").bind(scope, sessCol, sid, legacy, km ? Math.round(km * 100) / 100 : -1, km ? Math.round(km * 100) / 100 : -1).first();
  if (dup) return new Response('Already saved this run.', { headers: { 'content-type': 'text/plain' } });

  // Match a planned run on the same day that has not been logged yet.
  const wk = await env.DB.prepare("SELECT id,data FROM docs WHERE scope=? AND col=? AND json_extract(data,'$.date')=?").bind(scope, wkCol, day).all();
  const done = await env.DB.prepare("SELECT json_extract(data,'$.workoutId') w FROM docs WHERE scope=? AND col=? AND json_extract(data,'$.day')=?").bind(scope, sessCol, day).all();
  const doneIds = new Set(done.results.map((x) => x.w));
  let plan = null, planBlock = null;
  for (const w of wk.results) {
    if (doneIds.has(w.id)) continue;
    const d = JSON.parse(w.data);
    if (row.role === 'coach' && d.assignee && d.assignee !== 'me') continue;
    const blk = (d.blocks || []).find((x) => x.mode === 'distance' || x.mode === 'time');
    if (blk) { plan = { id: w.id, ...d }; planBlock = blk; break; }
  }
  const exId = planBlock ? planBlock.exId : 'x-run';
  if (!planBlock) {
    const have = await env.DB.prepare("SELECT 1 FROM docs WHERE scope=? AND col='exercises' AND id='x-run'").bind(scope).first();
    if (!have) await env.DB.prepare("INSERT INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)").bind(scope, 'exercises', 'x-run',
      JSON.stringify({ name: 'Run', muscle: 'Conditioning', equip: 'Cardio', metric: 'distance', desc: 'Runs uploaded from Apple Watch.', cues: [], steps: [], subs: [], tags: ['run'], updatedAt: Date.now() }), Date.now()).run();
  }
  const set = {};
  if (km) set.d = Math.round(km * 100) / 100;
  // With a distance, the app stores time in minutes (same as the TrainHeroic history).
  if (durationSec) set.t = km ? Math.round(durationSec / 60 * 100) / 100 : Math.round(durationSec);
  const bits = [];
  if (hr) bits.push(`avg HR ${Math.round(hr)}`);
  if (kcal) bits.push(`${Math.round(kcal)} kcal`);
  const session = {
    workoutId: plan ? plan.id : null, title: plan ? plan.title : 'Run', athlete,
    date: new Date(startMs).toISOString(), day, durationSec: durationSec ? Math.round(durationSec) : null, effort: null,
    notes: bits.length ? 'From Apple Watch · ' + bits.join(' · ') : 'From Apple Watch',
    entries: [{ exId, mode: 'distance', sets: [set] }], prs: [], source: 'watch', raw: { duration: String(b.duration ?? '').slice(0, 40), distance: String(b.distance ?? '').slice(0, 40) }, updatedAt: Date.now(),
  };
  await env.DB.batch([
    env.DB.prepare('INSERT INTO docs (scope,col,id,data,updated_at) VALUES (?,?,?,?,?)').bind(scope, sessCol, sid, JSON.stringify(session), Date.now()),
    env.DB.prepare('UPDATE ingest_keys SET last_used=? WHERE token_hash=?').bind(Date.now(), await sha256(key)),
  ]);
  const what = [km ? `${set.d} km` : null, durationSec ? `${Math.round(durationSec / 60)} min` : null].filter(Boolean).join(', ');
  return new Response(`Saved ${what} run${plan ? ' to "' + plan.title + '"' : ''}.`, { headers: { 'content-type': 'text/plain' } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      if (!PEPPER_KEY && env.PEPPER) PEPPER_KEY = await crypto.subtle.importKey('raw', enc.encode(env.PEPPER), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      if (!env.PEPPER) return err(503, 'The server is missing its PEPPER secret.');
      try { return await api(req, env, url); }
      catch (e) { console.error(e); return err(500, 'Something went wrong. Try again.'); }
    }
    return env.ASSETS.fetch(req);
  },
};
