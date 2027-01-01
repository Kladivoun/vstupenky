// © 2027 KeCl · v1.5
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { Store } from '../src/index.js';

const b64u = x => Buffer.from(typeof x === 'string' ? x : JSON.stringify(x)).toString('base64url');
const alg = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
let good, evil, jwk, env, db;

before(async () => {
  good = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
  evil = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
  jwk = { ...await crypto.subtle.exportKey('jwk', good.publicKey), kid: 'k1' };
  globalThis.fetch = async () => Response.json({ keys: [jwk] }, { headers: { 'Cache-Control': 'max-age=3600' } });
});
beforeEach(() => {
  db = new Map();
  const store = new Store({ storage: { get: async k => structuredClone(db.get(k)), put: async (k, v) => {
    for (const [key, val] of typeof k === 'string' ? [[k, v]] : Object.entries(k)) db.set(key, structuredClone(val)); },
    delete: async ks => void [ks].flat().forEach(k => db.delete(k)) } });
  env = { GOOGLE_CLIENT_ID: 'client-1', ALLOWED_EMAIL: 'Owner@example.com', ALLOWED_ORIGIN: 'https://web.example',
    STORE: { idFromName: n => n, get: () => ({ fetch: (u, o) => store.fetch(new Request(u, o)) }) } };
});

async function jwt(over = {}, key = good, head = {}) {
  const claims = { iss: 'https://accounts.google.com', aud: 'client-1', email: 'owner@example.com', email_verified: true, exp: Date.now() / 1000 + 600, ...over };
  const s = b64u({ alg: 'RS256', kid: 'k1', ...head }) + '.' + b64u(claims);
  return s + '.' + Buffer.from(await crypto.subtle.sign(alg.name, key.privateKey, Buffer.from(s))).toString('base64url');
}
const call = (method, path, { session, body } = {}) => worker.fetch(new Request('https://w.example' + path, {
  method, headers: session ? { Authorization: 'Bearer ' + session } : {}, body: body && JSON.stringify(body) }), env);
const login = async () => (await (await call('POST', '/login', { body: { credential: await jwt() } })).json()).session;
const data = { updatedAt: 1, events: [{ id: 'a', title: 'Žluťoučký' }] };

test('neplatná přihlášení relaci nedostanou', async () => {
  const cases = [
    [undefined, 401], ['a.b.c', 401], [await jwt({}, evil), 401], [await jwt({}, good, { alg: 'none' }), 401],
    [await jwt({}, good, { kid: 'jiny' }), 401], [await jwt({ aud: 'jina' }), 401], [await jwt({ iss: 'https://evil.example' }), 401],
    [await jwt({ exp: Date.now() / 1000 - 3600 }), 401], [await jwt({ exp: undefined }), 401],
    [await jwt({ email: 'other@example.com' }), 403], [await jwt({ email_verified: false }), 403],
  ];
  for (const [credential, status] of cases) assert.equal((await call('POST', '/login', { body: { credential } })).status, status);
  assert.equal(db.size, 0);
});

test('bez relace se data nečtou ani nezapisují', async () => {
  for (const session of [undefined, 'x', 'a'.repeat(64), await jwt()])
    for (const [m, p] of [['GET', '/data'], ['PUT', '/data'], ['POST', '/logout'], ['POST', '/logout-all'], ['GET', '/file/abcd-1234'], ['PUT', '/file/abcd-1234'], ['DELETE', '/file/abcd-1234']])
      assert.equal((await call(m, p, { session, body: m === 'PUT' ? { rev: 0, data } : undefined })).status, 401);
  assert.equal(db.has('data'), false);
});

test('zápis, čtení a kolize dvou zařízení', async () => {
  const [a, b] = [await login(), await login()];
  assert.deepEqual(await (await call('GET', '/data', { session: a })).json(), { rev: 0, data: null });
  assert.deepEqual(await (await call('PUT', '/data', { session: a, body: { rev: 0, data } })).json(), { rev: 1 });
  assert.deepEqual(await (await call('GET', '/data', { session: b })).json(), { rev: 1, data });
  assert.equal((await call('PUT', '/data', { session: b, body: { rev: 0, data: { ...data, events: [] } } })).status, 409);
  assert.deepEqual(db.get('data').data, data);
});

test('odhlášení, odhlášení všude a vypršení relace', async () => {
  const [a, b, c] = [await login(), await login(), await login()];
  const status = async s => (await call('GET', '/data', { session: s })).status;
  await call('POST', '/logout', { session: a });
  assert.deepEqual([await status(a), await status(b)], [401, 200]);
  await call('POST', '/logout-all', { session: b });
  assert.deepEqual([await status(b), await status(c)], [401, 401]);
  const d = await login();
  db.set('sessions', Object.fromEntries(Object.keys(db.get('sessions')).map(k => [k, Date.now() - 1])));
  assert.equal(await status(d), 401);
});

test('relace je uložená jen jako otisk', async () => {
  const s = await login();
  assert.equal(JSON.stringify(db.get('sessions')).includes(s), false);
});

test('vadná data, neznámá adresa a chybějící nastavení', async () => {
  const session = await login();
  for (const body of [{}, { rev: 0 }, { rev: '0', data }, { rev: 0, data: { ...data, events: {} } }, { rev: 0, data: { ...data, events: [null] } }])
    assert.equal((await call('PUT', '/data', { session, body })).status, 400);
  assert.equal((await call('GET', '/jine', { session })).status, 404);
  env.ALLOWED_EMAIL = '';
  assert.equal((await call('POST', '/login', { body: { credential: await jwt() } })).status, 500);
});

const raw = (method, id, session, body) => worker.fetch(new Request('https://w.example/file/' + id, {
  method, headers: { Authorization: 'Bearer ' + session }, body }), env);

test('soubor projde uložením, přepsáním i smazáním beze změny', async () => {
  const s = await login();
  const big = new Uint8Array(2_500_000).map((_, i) => i * 7);
  assert.equal((await raw('PUT', 'abcd-1234', s, big)).status, 200);
  const r = await raw('GET', 'abcd-1234', s);
  assert.equal(r.headers.get('Access-Control-Allow-Origin'), 'https://web.example');
  assert.deepEqual(Buffer.from(await r.arrayBuffer()), Buffer.from(big));
  await raw('PUT', 'abcd-1234', s, new Uint8Array([1, 2, 3]));
  assert.deepEqual([...new Uint8Array(await (await raw('GET', 'abcd-1234', s)).arrayBuffer())], [1, 2, 3]);
  assert.equal([...db.keys()].filter(k => k.startsWith('file:')).length, 2);
  await raw('DELETE', 'abcd-1234', s);
  assert.equal((await raw('GET', 'abcd-1234', s)).status, 404);
  assert.equal([...db.keys()].some(k => k.startsWith('file:')), false);
});

test('prázdný, příliš velký a špatně pojmenovaný soubor neprojde', async () => {
  const s = await login();
  assert.equal((await raw('PUT', 'abcd-1234', s, new Uint8Array(0))).status, 400);
  assert.equal((await raw('PUT', 'abcd-1234', s, new Uint8Array(10_000_001))).status, 413);
  assert.equal((await raw('PUT', 'X..%2F', s, new Uint8Array(3))).status, 404);
});

test('používaná relace se prodlužuje', async () => {
  const s = await login();
  const day = 86_400_000;
  db.set('sessions', Object.fromEntries(Object.keys(db.get('sessions')).map(k => [k, Date.now() + 2 * day])));
  await call('GET', '/data', { session: s });
  assert.ok(Object.values(db.get('sessions'))[0] > Date.now() + 29 * day);
});

test('odkaz: jen pro přihlášené a jen na veřejný web', async () => {
  const certs = globalThis.fetch, seen = [];
  const s = await login();
  globalThis.fetch = async u => { seen.push(String(u)); return new Response('x'); };
  try {
    for (const session of [undefined, 'a'.repeat(64)]) assert.equal((await call('POST', '/link', { session, body: { url: 'https://t.example/1' } })).status, 401);
    for (const url of ['', 'ftp://t.example/', 'http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://[::1]/', 'http://localhost/', 'https://a.internal/', 'https://t.example:8080/', 'https://a:b@t.example/', 'https://x.workers.dev/'])
      assert.equal((await call('POST', '/link', { session: s, body: { url } })).status, 400, url);
    assert.deepEqual(seen, []);
  } finally { globalThis.fetch = certs; }
});

test('odkaz: přesměrování s cookie, chyby webu a limit velikosti', async () => {
  const certs = globalThis.fetch, s = await login(), seen = [];
  const link = body => call('POST', '/link', { session: s, body });
  globalThis.fetch = async (u, o) => {
    seen.push([u, o.headers.Cookie]);
    const to = (l, c) => new Response(null, { status: 302, headers: { Location: l, ...(c && { 'Set-Cookie': c }) } });
    return { 'https://t.example/1': () => to('/2', 'sid=7; Path=/'), 'https://t.example/2': () => to('https://cdn.example/a.pdf'), 'https://cdn.example/a.pdf': () => new Response('%PDF-1'),
      'https://t.example/in': () => to('http://10.0.0.1/'), 'https://t.example/loop': () => to('/loop'), 'https://t.example/403': () => new Response('', { status: 403 }),
      'https://t.example/big': () => new Response(new Uint8Array(10_000_001)) }[u]();
  };
  try {
    const r = await link({ url: 'https://t.example/1' });
    assert.deepEqual([r.status, r.headers.get('X-Url'), await r.text()], [200, 'https://cdn.example/a.pdf', '%PDF-1']);
    assert.deepEqual(seen.map(x => x[1]), [undefined, 'sid=7', undefined]);
    for (const [p, st] of [['in', 400], ['loop', 422], ['403', 422], ['big', 413]]) assert.equal((await link({ url: 'https://t.example/' + p })).status, st, p);
  } finally { globalThis.fetch = certs; }
});

test('odkaz: vykreslení stránky prohlížečem', async () => {
  const s = await login(), link = () => call('POST', '/link', { session: s, body: { url: 'https://t.example/1', draw: true } });
  assert.equal((await link()).status, 501);
  let got;
  env.BROWSER = { quickAction: async (...a) => { got = a; return new Response('%PDF-2'); } };
  assert.equal(await (await link()).text(), '%PDF-2');
  assert.deepEqual([got[0], got[1].url], ['pdf', 'https://t.example/1']);
  env.BROWSER = { quickAction: async () => new Response('', { status: 429 }) };
  assert.equal((await link()).status, 429);
});

test('počítadlo návštěv: jen pro přihlášené, data nechá být', async () => {
  for (const [m, p] of [['POST', '/hit'], ['GET', '/count']]) assert.equal((await call(m, p)).status, 401);
  const s = await login(), n = async (m, p) => (await (await call(m, p, { session: s })).json()).count;
  await call('PUT', '/data', { session: s, body: { rev: 0, data } });
  assert.deepEqual([await n('GET', '/count'), await n('POST', '/hit'), await n('POST', '/hit'), await n('GET', '/count')], [0, 1, 2, 2]);
  assert.deepEqual(await (await call('GET', '/data', { session: s })).json(), { rev: 1, data });
});

test('verze služby je veřejná a nic dalšího neprozradí', async () => {
  const r = await call('GET', '/version');
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(await r.json()), ['version']);
});
