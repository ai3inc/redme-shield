// The list of throw-away mailbox providers: isDisposable() and the `disposable_mailbox` reason of signupRisk() (Node.js).
// No socket is opened. tests/mail_vectors.json is shared with the Python, Go, PHP and Ruby tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { Shield } from '../node/redme-shield.mjs';
import { Shield as EdgeShield } from '../node/redme-shield.edge.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./mail_vectors.json', import.meta.url), 'utf8'));
const SECRET = 'shs_test';
const sha = (text) => crypto.createHash('sha256').update(text).digest('hex');

// An engine connected to a rule server in this process. `srv` can be changed between two updates.
async function connected(t, change = {}, opts = {}) {
  const srv = { doc: { version: 'v1', disposable_sha: sha(V.list).slice(0, 20) }, text: V.list, status: 200, sign: true, asked: 0, ...change };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === '/v1/lists/disposable_domains.txt') {
      srv.asked++;
      assert.equal(init.method, 'GET');
      assert.ok(init.headers['x-shield-sig'], 'the call is signed');
      return new Response(srv.text, { status: srv.status });
    }
    if (path !== '/v1/lists') return new Response('{"ok":true}', { status: 200 });
    const body = JSON.stringify(srv.doc);
    const mac = crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${sha(body)}`).digest('hex');
    return new Response(body, { status: 200, headers: srv.sign ? { 'x-shield-resp-sig': mac } : {} });
  };
  t.after(() => { globalThis.fetch = realFetch; });
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, seed: 'unit-test-seed-0123456789abcdef', ...opts });
  s.close();
  await new Promise((r) => setTimeout(r, 15));
  return { s, srv };
}

test('mail list: the shared addresses', async (t) => {
  const { s, srv } = await connected(t);
  assert.equal(await s.refreshNow(), true);
  assert.equal(s.stats().cloud.mailList, V.count);
  for (const a of V.listed) assert.equal(s.isDisposable(a), true, a);
  for (const a of V.not_listed) assert.equal(s.isDisposable(a), false, a);
  const asked = srv.asked;
  assert.equal(await s.refreshNow(), true);
  assert.equal(srv.asked, asked, 'the same list is not fetched again');
});

test('mail list: signupRisk gives a note, never part of high', async (t) => {
  const { s } = await connected(t);
  await s.refreshNow();
  const now = 1580000000000;
  assert.deepEqual(s.signupRisk({ email: 'kim@throwaway.example', ip: '203.0.113.1' }, { now }), { level: 'review', reasons: ['disposable_mailbox'] });
  assert.deepEqual(s.signupRisk({ email: 'lee@burner.example', name: '{{7*7}}', ip: '198.51.100.1' }, { now }), { level: 'review', reasons: ['injection_payload', 'disposable_mailbox'] });
  assert.deepEqual(s.signupRisk({ email: 'kim@one.example', ip: '192.0.2.1' }, { now }), { level: 'none', reasons: [] });
});

test('mail list: another list replaces it, and a document that names none leaves it', async (t) => {
  const { s, srv } = await connected(t);
  await s.refreshNow();
  srv.doc = { version: 'v2' };
  await s.refreshNow();
  assert.equal(s.stats().cloud.mailList, V.count);
  srv.doc = { version: 'v3', disposable_sha: sha(V.next).slice(0, 20) };
  srv.text = V.next;
  await s.refreshNow();
  assert.equal(s.stats().cloud.mailList, V.next_count);
  assert.equal(s.isDisposable('a@other.example'), true);
  assert.equal(s.isDisposable('a@throwaway.example'), false);
});

test('mail list: what is not the named text is not used, and the connection stays as it is', async (t) => {
  for (const change of [{ text: `${V.list}extra.example\n` }, { status: 500 }, { status: 403 }, { status: 404 }]) {
    const { s, srv } = await connected(t, change);
    const asked = srv.asked;
    assert.equal(await s.refreshNow(), true);
    assert.equal(srv.asked, Math.max(asked, 1), 'one attempt in ten minutes');
    const c = s.stats().cloud;
    assert.deepEqual([c.state, c.consecutiveFailures, c.mailList], ['ok', 0, 0], JSON.stringify(change).slice(0, 40));
    assert.equal(s.isDisposable('a@throwaway.example'), false);
    s._mail.next = -Infinity; // ten minutes later
    Object.assign(srv, { text: V.list, status: 200 });
    await s.refreshNow();
    assert.equal(s.stats().cloud.mailList, V.count);
  }
});

test('mail list: an unsigned document and a malformed name of a list fetch nothing', async (t) => {
  const { s, srv } = await connected(t, { sign: false }, { requireSignedLists: false });
  assert.equal(await s.refreshNow(), true);
  assert.equal(srv.asked, 0);
  for (const v of [null, 1, '', 'ABCDEF0123456789abcd', 'a'.repeat(64), ['a'.repeat(20)], {}]) {
    const h = await connected(t, { doc: { version: 'v1', disposable_sha: v } });
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.srv.asked, 0, JSON.stringify(v));
  }
});

test('a 404 report says whether the address is the client\'s own', () => {
  const { cases } = JSON.parse(fs.readFileSync(new URL('./own_address_vectors.json', import.meta.url), 'utf8'));
  for (const c of cases) {
    const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, ...c.opts });
    s.close();
    let finish = null;
    const res = { statusCode: 200, setHeader() {}, end() {}, on(e, f) { if (e === 'finish') finish = f; } };
    s.middleware()({ method: 'GET', url: '/nothing-here', headers: { host: 'app.example.com', accept: '*/*', ...c.headers }, socket: { remoteAddress: c.peer } }, res, () => {});
    res.statusCode = 404;
    finish();
    const sigs = [...s._pendingProbes.values()].map((p) => p.hdr_sig);
    assert.deepEqual(sigs, [c.own ? 'ac:any|ip:own' : 'ac:any'], c.name);
  }
});

test('mail list: false without a paired workspace, when disabled, on an edge runtime, and for any input', async (t) => {
  assert.equal(new Shield({ seed: 'x'.repeat(20) }).isDisposable('a@throwaway.example'), false);
  assert.equal(new EdgeShield().isDisposable('a@throwaway.example'), false);
  const { s } = await connected(t);
  await s.refreshNow();
  const hostile = { toString() { throw new Error('no'); } };
  for (const v of [undefined, null, 0, 1.5, true, Symbol('x'), [], {}, hostile, '\0', '\ud800@\udfff', '@'.repeat(1e6), `a@${'b.'.repeat(5e5)}`, `a@${'.'.repeat(1200)}`]) {
    const t0 = performance.now();
    assert.equal(s.isDisposable(v), false);
    assert.ok(performance.now() - t0 < 100);
  }
});
