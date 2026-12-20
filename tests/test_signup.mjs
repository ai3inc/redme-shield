// signupRisk(): what an application can ask about a registration (Node.js). Pure in-process. tests/signup_vectors.json
// is shared with the Python, Go, PHP and Ruby tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Shield } from '../node/redme-shield.mjs';
import { Shield as EdgeShield } from '../node/redme-shield.edge.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./signup_vectors.json', import.meta.url), 'utf8'));
const SEED = 'unit-test-seed-0123456789abcdef';
const NONE = { level: 'none', reasons: [] };
const now = V.now * 1000;

test('signupRisk: the shared vectors', () => {
  for (const sc of V.scenarios) {
    const s = new Shield({ seed: SEED });
    sc.steps.forEach((st, i) => {
      const { want, dt = 0, ...signup } = st;
      assert.deepEqual(s.signupRisk(signup, { now: now + dt * 1000 }), want, `${sc.name} [${i}]`);
    });
  }
});

test('signupRisk: odd input never throws and is bounded', () => {
  const s = new Shield({ seed: SEED });
  const M = 1_000_000;
  const hostile = { toString() { throw new Error('no'); } };
  const big = ['a1'.repeat(M / 2), '1'.repeat(M), 'A'.repeat(M), 'aB'.repeat(M / 2), '@'.repeat(M), '\0'.repeat(M), '\ud800'.repeat(M), 'victim '.repeat(150_000)];
  for (const v of [undefined, null, 0, 1.5, NaN, true, 10n, Symbol('x'), [], {}, ['PrivEsc'], hostile, () => 1, '\0', '\ud800@\udfff', '', '@', ...big]) {
    const t0 = performance.now();
    for (const a of [{ email: v }, { name: v }, { org: v }, { ip: v }, { email: v, name: v, org: v, ip: v }, v]) assert.equal(s.signupRisk(a, v).level, 'none');
    assert.ok(performance.now() - t0 < 500);
  }
  assert.deepEqual(s.signupRisk(), NONE);
  assert.deepEqual(s.signupRisk({ get email() { throw new Error('no'); } }), NONE);
  let seed = 7;
  const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n; };
  const alphabet = ['a', 'Z', '0', '9', '@', '+', '.', '_', '-', ' ', '\0', '\u00e9', '\uac00', '\ud800', '\u{1f600}'];
  const text = () => Array.from({ length: rnd(40) }, () => alphabet[rnd(alphabet.length)]).join('');
  for (let i = 0; i < 3000; i++) assert.ok(['none', 'review', 'high'].includes(s.signupRisk({ email: text(), name: text(), org: text(), ip: '203.0.113.1' }).level));
});

test('signupRisk: without `now` the clock of the machine counts; a Date is taken as well', () => {
  for (const n of [undefined, 'x', Infinity, new Date(NaN)]) {
    assert.deepEqual(new Shield({ seed: SEED }).signupRisk({ email: `u${Math.floor(Date.now() / 1000)}@one.example` }, { now: n }).reasons, ['timestamped_mailbox']);
  }
  assert.equal(new Shield({ seed: SEED }).signupRisk({ email: `u${V.now}@one.example` }, { now: new Date(now) }).level, 'high');
});

test('signupRisk: a `now` among the fields of the sign-up is not read', () => {
  const body = { email: `u${V.now}@one.example`, now, opts: { now } };
  assert.deepEqual(new Shield({ seed: SEED }).signupRisk(body), NONE);
  assert.equal(new Shield({ seed: SEED }).signupRisk({ ...body, now: 0 }, { now }).level, 'high');
  assert.equal(new Shield({ seed: SEED }).signupRisk({ email: `u${Math.floor(Date.now() / 1000)}@one.example`, now }, null).level, 'high');
});

test('signupRisk: an error inside answers none', () => {
  const s = new Shield({ seed: SEED });
  s._h = () => { throw new Error('no'); };
  assert.deepEqual(s.signupRisk({ email: `dune6094735v${V.now}@one.example`, name: 'PrivEsc' }, { now }), NONE);
});

test('signupRisk: the memory is bounded and holds keyed hashes only', () => {
  const s = new Shield({ seed: SEED });
  const n = 4096 + 200;
  for (let i = 0; i < n; i++) s.signupRisk({ email: `box${62_000_000 + i * 13}x@one.example`, name: 'Person Example', org: 'Org Example', ip: `198.${i >> 8 & 255}.${i & 255}.9` }, { now });
  assert.equal(s._signupCounters.size, 4096);
  assert.equal(s._signupNets.size, 4096);
  for (const table of [s._signupNets, s._signupCounters]) {
    for (const [key, seen] of table) {
      assert.match(key, /^[0-9a-f]{24}$/);
      for (const [who, at] of seen) { assert.match(who, /^[0-9a-f]{24}$/); assert.equal(at, V.now); }
    }
  }
  // The oldest went first, and a day later everything that is looked at is gone.
  assert.deepEqual(s.signupRisk({ email: 'other62000000@one.example' }, { now }), NONE);
  assert.deepEqual(s.signupRisk({ email: `other${62_000_000 + (n - 1) * 13}@one.example` }, { now }).reasons, ['counter_shared']);
  const later = now + 86400_000;
  s.signupRisk({ email: 'late6094735@one.example', ip: '203.0.113.9' }, { now: later });
  assert.deepEqual([s._signupNets.size, s._signupCounters.size], [1, 1]);
  // One network keeps the latest three mailboxes, however many ask.
  for (let i = 0; i < 500; i++) s.signupRisk({ email: `p${i}@one.example`, ip: '203.0.113.9' }, { now: later });
  assert.deepEqual([...s._signupNets.values()].map((x) => x.length), [3]);
});

test('signupRisk: it only answers', () => {
  const events = [];
  const s = new Shield({ seed: SEED, onEvent: (e) => events.push(e), logger: (...a) => events.push(a) });
  const before = { ...s.stats(), uptimeS: 0 };
  for (let i = 0; i < 5; i++) assert.equal(s.signupRisk({ email: `dune6094735v${V.now}@one.example`, name: 'Dune 6094735 PrivEsc', ip: '203.0.113.7' }, { now }).level, 'high');
  assert.deepEqual(events, []);
  assert.equal(s.blocked({ ip: '203.0.113.7' }), false);
  assert.deepEqual({ ...s.stats(), uptimeS: 0 }, before);
  assert.doesNotMatch(JSON.stringify(s), /signup/i);
});

test('signupRisk: the kill switch, observe mode and the edge stand-in', () => {
  const a = { email: `u${V.now}@one.example`, name: 'PrivEsc' };
  assert.deepEqual(new Shield({ seed: SEED, disabled: true }).signupRisk(a, { now }), NONE);
  assert.equal(new Shield({ seed: SEED, mode: 'observe' }).signupRisk(a, { now }).level, 'high');
  const quiet = console.error;
  console.error = () => {};
  try { assert.deepEqual(new EdgeShield().signupRisk(a, { now }), NONE); } finally { console.error = quiet; }
});
