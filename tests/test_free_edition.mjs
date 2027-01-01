// What the open-source engine does with the settings and the policy of the commercial one. In-process, no sockets.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import { Shield, POLICY_CAPS } from '../node/redme-shield.mjs';

const SECRET = 'shs_test';

async function paired(doc, run, opts = {}) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ path: new URL(String(url)).pathname, headers: init.headers, body: init.body });
    const body = JSON.stringify(calls.at(-1).path === '/v1/lists' ? doc : { ok: true });
    const sig = crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
    return new Response(body, { status: 200, headers: { 'x-shield-resp-sig': sig } });
  };
  const events = [];
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, onEvent: (e) => events.push(e), ...opts });
  s.close();
  try { await s.refreshNow(); await run(s, events, calls); } finally { globalThis.fetch = real; }
}
const codes = (events) => events.filter((e) => e.type === 'log').map((e) => e.code);

test('a setting of the commercial engine is not silently ignored', () => {
  for (const [env, said] of [[{ REDME_SHIELD_DLP: 'swap' }, true], [{ REDME_SHIELD_MAZE: 'on' }, true], [{ REDME_SHIELD_DLP: 'off', REDME_SHIELD_MAZE: '0' }, false], [{}, false]]) {
    Object.assign(process.env, env);
    const events = [];
    const s = new Shield({ onEvent: (e) => events.push(e) });
    s.close();
    for (const k of Object.keys(env)) delete process.env[k];
    assert.equal(codes(events).includes('pro_engine'), said, JSON.stringify(env));
    assert.equal(s.decideRequest({ path: '/.env', clientIp: '45.1.2.3' }).status, 200, 'the engine works as always');
    assert.equal(s.decideRequest({ path: '/', clientIp: '45.1.2.3' }).status, 403);
  }
});

test('any other setting this engine does not have is named, its value never', () => {
  const env = { REDME_SHIELD_MOED: '1', REDME_SHIELD_ALOW_IPS: 'made-up', REDME_SHIELD_NO_SUCH: 'off', REDME_SHIELD_DLP: 'on' };
  Object.assign(process.env, env);
  const events = [];
  new Shield({ onEvent: (e) => events.push(e) }).close();
  for (const k of Object.keys(env)) delete process.env[k];
  const got = events.filter((e) => e.code === 'setting_unknown');
  assert.equal(got.length, 1);
  assert.ok(got[0].message.startsWith('REDME_SHIELD_ALOW_IPS, REDME_SHIELD_MOED are set, but'), got[0].message);
  assert.ok(!got[0].message.includes('made-up'));
});

test('an option of the commercial engine is said once, and does not stop the application', () => {
  for (const [opts, said] of [[{ dlp: 'swap' }, 'dlp'], [{ maze: 'on', fleet: true }, 'maze, fleet'], [{ dlp: 'off', maze: null, fleet: false, tailored: 'off' }, ''], [{}, '']]) {
    const events = [];
    const s = new Shield({ ...opts, onEvent: (e) => events.push(e) });
    s.close();
    const got = events.filter((e) => e.type === 'log' && e.code === 'pro_engine');
    assert.equal(got.length, said ? 1 : 0, JSON.stringify(opts));
    if (said) assert.ok(got[0].message.startsWith(`${said} is set`), got[0].message);
    assert.equal(s.decideRequest({ path: '/.env', clientIp: '45.1.2.3' }).status, 200);
  }
});

test('a workspace on a paid plan is told once that this engine lacks features of the plan', async () => {
  for (const [plan, said] of [['pro', 1], ['ultra', 1], ['free', 0]]) {
    await paired({ version: 'a', ent: { plan }, policy: { rev: 1 } }, async (s, events) => {
      await s.refreshNow();
      assert.equal(codes(events).filter((c) => c === 'pro_engine_plan').length, said, plan);
    });
  }
});

test('policy sections of the commercial engine change nothing, whatever they hold', async () => {
  const policy = { rev: 5, later1: { names: ['45.1.2.3'] }, later2: { mode: 'on' }, later3: [] };
  await paired({ version: 'a', ip: ['45.7.7.7'], ent: { plan: 'free' }, policy, later4: { paths: ['/made-up/zz.bak'] } }, async (s, events, calls) => {
    assert.equal(s.decideRequest({ path: '/', clientIp: '45.1.2.3' }), null);
    assert.equal(s.decideRequest({ path: '/', clientIp: '45.7.7.7' }).status, 403, 'the block list of the same document is in force');
    assert.equal(s.decideRequest({ path: '/made-up/zz.bak', clientIp: '45.1.2.4' }), null);
    assert.equal(s.decideRequest({ path: '/.env', clientIp: '45.1.2.5' }).status, 200, 'a built-in decoy stays one');
    const st = s.stats();
    assert.equal('tailored' in st.cloud, false);
    assert.deepEqual([st.cloud.policy.rev, st.cloud.policy.sections, st.cloud.policy.rejected], [5, [], {}]);
    for (const k of ['fleet', 'dlp', 'maze', 'chain']) assert.equal(k in st, false, k);
    assert.equal(calls[0].headers['x-shield-caps'], 'p2;usage1', 'none of them is announced');
    assert.equal(POLICY_CAPS, 'p2');
  }, { dlp: 'swap', maze: 'on', fleet: 'on', chain: 'on', tailored: 'on' });
});
