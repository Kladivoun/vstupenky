// © 2027 KeCl · v1.5
// Ověří Google účet a teprve pak vydá nebo uloží vstupenky (údaje i soubory).
// Po přihlášení dostane prohlížeč vlastní relaci (30 dní), která umí jen číst a zapisovat tato data.
// Relace se používáním prodlužuje.

const CERTS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const VERSION = '1.5'; // zvyš s každou změnou služby a stejně i SVC_VERSION v appce
const MAX_BODY = 900_000;
const MAX_FILE = 10_000_000;
const CHUNK = 1_000_000; // jedna hodnota v úložišti má omezenou velikost, soubor se proto dělí
const SKEW = 60; // tolerance hodin v sekundách
const SESSION_DAYS = 30;
const MAX_SESSIONS = 20;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const fromB64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const jsonPart = s => JSON.parse(new TextDecoder().decode(fromB64url(s)));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));

/* ─── Ověření Google přihlášení (stejný postup jako kefa-summary-auth) ─── */
let certs = { keys: [], expires: 0, fetched: 0 };

async function googleKey(kid) {
  const now = Date.now();
  let jwk = certs.keys.find(k => k.kid === kid);
  // Neznámý klíč obnoví seznam nejvýš jednou za minutu.
  if (now >= certs.expires || (!jwk && now - certs.fetched > 60_000)) {
    const r = await fetch(CERTS_URL);
    if (!r.ok) throw new HttpError(502, 'Google klíče se nepodařilo načíst.');
    const maxAge = Number((r.headers.get('Cache-Control') || '').match(/max-age=(\d+)/)?.[1] || 300);
    certs = { keys: (await r.json()).keys, expires: now + maxAge * 1000, fetched: now };
    jwk = certs.keys.find(k => k.kid === kid);
  }
  if (!jwk) throw new HttpError(401, 'Neplatné přihlášení.');
  return crypto.subtle.importKey('jwk', { kty: jwk.kty, n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

async function requireOwner(token, env) {
  let head, claims, signature;
  const parts = String(token || '').split('.');
  try {
    if (parts.length !== 3) throw new Error();
    head = jsonPart(parts[0]); claims = jsonPart(parts[1]); signature = fromB64url(parts[2]);
  } catch { throw new HttpError(401, 'Neplatné přihlášení.'); }
  if (head?.alg !== 'RS256' || !claims) throw new HttpError(401, 'Neplatné přihlášení.');

  const key = await googleKey(head.kid);
  const signed = new TextEncoder().encode(parts[0] + '.' + parts[1]);
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, signed)) throw new HttpError(401, 'Neplatné přihlášení.');

  const now = Date.now() / 1000;
  if (!['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss) || claims.aud !== env.GOOGLE_CLIENT_ID.trim())
    throw new HttpError(401, 'Neplatné přihlášení.');
  if (typeof claims.exp !== 'number' || claims.exp + SKEW < now) throw new HttpError(401, 'Přihlášení vypršelo.');
  if (claims.email_verified !== true || String(claims.email).toLowerCase() !== env.ALLOWED_EMAIL.trim().toLowerCase())
    throw new HttpError(403, 'Tento Google účet nemá k aplikaci přístup.');
}

/* ─── Úložiště: relace (jen otisky) a data s číslem revize ─── */
export class Store {
  constructor(state) { this.db = state.storage; }

  async fetch(request) {
    // Soubor přichází jako tělo požadavku, vše ostatní jako JSON.
    const meta = request.headers.get('X-Op');
    const { op, hash, data, rev, id } = meta ? JSON.parse(meta) : await request.json();
    const now = Date.now();
    const all = (await this.db.get('sessions')) || {};
    const sessions = Object.fromEntries(Object.entries(all).filter(([, exp]) => exp > now));

    if (op === 'login') {
      const expires = now + SESSION_DAYS * 86_400_000;
      const kept = Object.entries(sessions).sort((a, b) => b[1] - a[1]).slice(0, MAX_SESSIONS - 1);
      await this.db.put('sessions', { ...Object.fromEntries(kept), [hash]: expires });
      return Response.json({ expires });
    }
    if (!sessions[hash]) return Response.json({ error: 'Přihlášení vypršelo.' }, { status: 401 });
    if (op === 'logout') {
      delete sessions[hash];
      await this.db.put('sessions', sessions);
      return Response.json({ ok: true });
    }
    if (op === 'logout-all') {
      await this.db.put('sessions', {});
      return Response.json({ ok: true });
    }
    // Používaná relace se jednou denně prodlouží.
    if (sessions[hash] < now + (SESSION_DAYS - 1) * 86_400_000) {
      sessions[hash] = now + SESSION_DAYS * 86_400_000;
      await this.db.put('sessions', sessions);
    }
    if (op === 'check') return Response.json({ ok: true });
    // Počítadlo návštěv: jediné číslo, žádné údaje o návštěvě.
    if (op === 'hit' || op === 'count') {
      const count = ((await this.db.get('visits')) || 0) + (op === 'hit' ? 1 : 0);
      if (op === 'hit') await this.db.put('visits', count);
      return Response.json({ count });
    }
    if (op === 'file-write') return this.writeFile(id, new Uint8Array(await request.arrayBuffer()));
    if (op === 'file-read') return this.readFile(id);
    if (op === 'file-delete') {
      await this.dropFile(id);
      return Response.json({ ok: true });
    }
    const current = (await this.db.get('data')) || { rev: 0, data: null };
    if (op === 'read') return Response.json(current);
    // Zápis projde jen nad poslední známou verzí, aby se zařízení nepřepisovala navzájem.
    if (rev !== current.rev) return Response.json({ error: 'Data mezitím změnilo jiné zařízení.' }, { status: 409 });
    await this.db.put('data', { rev: rev + 1, data });
    return Response.json({ rev: rev + 1 });
  }

  async dropFile(id) {
    const old = await this.db.get(`file:${id}`);
    if (!old) return;
    await this.db.delete([`file:${id}`, ...Array.from({ length: old.chunks }, (_, i) => `file:${id}:${i}`)]);
  }

  async writeFile(id, bytes) {
    await this.dropFile(id);
    const chunks = Math.ceil(bytes.length / CHUNK);
    const entries = { [`file:${id}`]: { size: bytes.length, chunks } };
    for (let i = 0; i < chunks; i++) entries[`file:${id}:${i}`] = bytes.slice(i * CHUNK, (i + 1) * CHUNK);
    await this.db.put(entries);
    return Response.json({ ok: true });
  }

  async readFile(id) {
    const info = await this.db.get(`file:${id}`);
    if (!info) return Response.json({ error: 'Soubor nenalezen.' }, { status: 404 });
    const out = new Uint8Array(info.size);
    for (let i = 0; i < info.chunks; i++) out.set(await this.db.get(`file:${id}:${i}`), i * CHUNK);
    return new Response(out, { headers: { 'Content-Type': 'application/octet-stream' } });
  }
}

/* ─── Načtení stránky nebo souboru z odkazu na vstupenku ───
   Prohlížeč sám cizí web přečíst nesmí, proto to udělá služba. Jen pro přihlášeného majitele. */
function publicUrl(value, base) {
  let u;
  try { u = new URL(value, base); } catch { throw new HttpError(400, 'Odkaz není platný.'); }
  const h = u.hostname;
  if (!/^https?:$/.test(u.protocol) || u.port || u.username || u.password || !h.includes('.') || h.startsWith('[')
    || /^[\d.]+$/.test(h) || /\.(local|localhost|internal|workers\.dev)\.?$/.test(h)) throw new HttpError(400, 'Tenhle odkaz načíst nejde.');
  return u;
}

async function readLimited(r) {
  const parts = [];
  let size = 0;
  for (const reader = r.body?.getReader(); reader;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_FILE) { await reader.cancel(); throw new HttpError(413, 'Obsah odkazu je větší než 10 MB.'); }
    parts.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out.buffer;
}

async function openLink(url) {
  const jar = {}; // cookies jen během tohoto přesměrování, pro každý web zvlášť
  const signal = AbortSignal.timeout(20_000);
  try {
    for (let i = 0; i < 8; i++) {
      const own = jar[url.host] ||= {};
      const r = await fetch(url.href, { redirect: 'manual', signal, headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; TicketReader/1.0)', 'Accept': 'text/html,application/pdf,image/*;q=0.9,*/*;q=0.5', 'Accept-Language': 'cs,en;q=0.5',
        ...(Object.keys(own).length && { Cookie: Object.entries(own).map(([k, v]) => `${k}=${v}`).join('; ') }) } });
      for (const c of r.headers.getSetCookie()) { const m = c.match(/^([^=;]+)=([^;]*)/); if (m) own[m[1].trim()] = m[2]; }
      const next = r.status >= 300 && r.status < 400 && r.headers.get('Location');
      if (next) { await r.body?.cancel(); url = publicUrl(next, url); continue; }
      if (!r.ok) {
        await r.body?.cancel();
        throw new HttpError(422, r.status === 401 || r.status === 403 ? 'Web prodejce stránku bez přihlášení nevydal.' : `Web prodejce vrátil chybu ${r.status}.`);
      }
      return { body: await readLimited(r), url: url.href };
    }
  } catch (e) {
    if (e instanceof HttpError) throw e;
    console.error(e);
    throw new HttpError(422, e.name === 'TimeoutError' ? 'Web prodejce neodpověděl včas.' : 'Odkaz se nepodařilo otevřít.');
  }
  throw new HttpError(422, 'Odkaz se pořád dokola přesměrovává.');
}

// Stránky, které se skládají až v prohlížeči (a kreslí tam i QR kód), otevře Cloudflare ve svém prohlížeči a vrátí jako PDF.
async function drawLink(url, env) {
  if (!env.BROWSER) throw new HttpError(501, 'Ve službě chybí prohlížeč (BROWSER).');
  let r;
  try {
    r = await env.BROWSER.quickAction('pdf', { url: url.href, emulateMediaType: 'screen', gotoOptions: { waitUntil: 'networkidle2', timeout: 30_000 },
      pdfOptions: { format: 'a4', printBackground: true } });
  } catch (e) { console.error(e); throw new HttpError(422, 'Stránku se nepodařilo vykreslit.'); }
  if (r.status === 429) throw new HttpError(429, 'Dnešní nebo okamžitý limit na vykreslení stránek je vyčerpaný. Zkus to za chvíli.');
  if (!r.ok) { console.error(r.status, await r.text()); throw new HttpError(422, 'Stránku se nepodařilo vykreslit.'); }
  return { body: await readLimited(r), url: url.href };
}

async function readBody(request) {
  const text = await request.text();
  if (text.length > MAX_BODY) throw new HttpError(413, 'Příliš velký požadavek.');
  try {
    const body = JSON.parse(text);
    if (body && typeof body === 'object') return body;
  } catch { /* níže */ }
  throw new HttpError(400, 'Neplatný požadavek.');
}

const validData = d => !!d && typeof d === 'object' && Number.isFinite(d.updatedAt)
  && Array.isArray(d.events) && d.events.every(x => x && typeof x === 'object' && typeof x.id === 'string');

async function handle(request, env) {
  const path = new URL(request.url).pathname;
  const fileId = path.match(/^\/file\/([a-z0-9-]{8,64})$/)?.[1];
  const route = `${request.method} ${fileId ? '/file' : path}`;
  const ops = { 'POST /login': 'login', 'GET /data': 'read', 'PUT /data': 'write', 'POST /logout': 'logout', 'POST /logout-all': 'logout-all',
    'POST /hit': 'hit', 'GET /count': 'count', 'POST /link': 'link', 'PUT /file': 'file-write', 'GET /file': 'file-read', 'DELETE /file': 'file-delete' };
  if (route === 'GET /version') return { version: VERSION }; // veřejné: jen podle toho se pozná, co je nasazené
  const op = ops[route];
  if (!op) throw new HttpError(404, 'Neznámá adresa.');
  if (!env.ALLOWED_EMAIL?.trim()) throw new HttpError(500, 'Ve službě chybí hodnota ALLOWED_EMAIL.');
  const store = async (msg, file) => {
    const init = file ? { method: 'POST', body: file, headers: { 'X-Op': JSON.stringify(msg) } } : { method: 'POST', body: JSON.stringify(msg) };
    const r = await env.STORE.get(env.STORE.idFromName('main')).fetch('https://store/', init);
    if (!r.ok) throw new HttpError(r.status, (await r.json()).error);
    return msg.op === 'file-read' ? r.arrayBuffer() : r.json();
  };

  if (op === 'login') {
    await requireOwner((await readBody(request)).credential, env);
    const session = hex(crypto.getRandomValues(new Uint8Array(32)));
    return { session, ...await store({ op, hash: await sha256(session) }) };
  }
  const session = (request.headers.get('Authorization') || '').match(/^Bearer ([0-9a-f]{64})$/)?.[1];
  if (!session) throw new HttpError(401, 'Chybí přihlášení.');
  const msg = { op, hash: await sha256(session) };
  if (op === 'link') {
    const body = await readBody(request);
    await store({ op: 'check', hash: msg.hash });
    const url = publicUrl(body.url);
    return body.draw === true ? drawLink(url, env) : openLink(url);
  }
  if (fileId) msg.id = fileId;
  if (op === 'file-write') {
    if (Number(request.headers.get('Content-Length')) > MAX_FILE) throw new HttpError(413, 'Soubor je větší než 10 MB.');
    // Bez platné relace se soubor vůbec nenačítá do paměti.
    await store({ op: 'check', hash: msg.hash });
    const file = await request.arrayBuffer();
    if (!file.byteLength) throw new HttpError(400, 'Prázdný soubor.');
    if (file.byteLength > MAX_FILE) throw new HttpError(413, 'Soubor je větší než 10 MB.');
    return store(msg, file);
  }
  if (op === 'write') {
    const body = await readBody(request);
    if (!validData(body.data) || !Number.isInteger(body.rev)) throw new HttpError(400, 'Neplatná data.');
    Object.assign(msg, { data: body.data, rev: body.rev });
  }
  return store(msg);
}

export default {
  async fetch(request, env) {
    const headers = { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN, 'Vary': 'Origin', 'Cache-Control': 'no-store' };
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { ...headers,
        'Access-Control-Allow-Methods': 'GET, PUT, POST, DELETE',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '86400' } });
    }
    try {
      const out = await handle(request, env);
      const file = out instanceof ArrayBuffer ? out : out.body;
      if (file) return new Response(file, { headers: { ...headers, 'Content-Type': 'application/octet-stream', 'X-Content-Type-Options': 'nosniff',
        ...(out.url && { 'X-Url': out.url, 'Access-Control-Expose-Headers': 'X-Url' }) } });
      return Response.json(out, { headers });
    } catch (e) {
      const known = e instanceof HttpError;
      if (!known) console.error(e);
      return Response.json({ error: known ? e.message : 'Neočekávaná chyba služby.' }, { status: known ? e.status : 500, headers });
    }
  },
};
