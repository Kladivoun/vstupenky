// (c) 2026 KeCl v1.0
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
