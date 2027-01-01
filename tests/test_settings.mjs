// The setting names every engine knows: one list, the same in each, and every name an engine reads is on it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Shield } from '../node/redme-shield.mjs';

const at = (p) => fs.readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const ENGINES = {
  node: ['node/redme-shield.mjs', /const SETTINGS = [^;]*;/],
  python: ['python/redmeshield.py', /^_SETTINGS = [^)]*\)/m],
  go: ['go/redme_shield.go', /const settingNames = [\s\S]*?" "\n\n/],
  php: ['php/src/Shield.php', /private const SETTINGS = [^;]*;/],
  ruby: ['ruby/lib/redme_shield.rb', /SETTINGS = %w\[[^\]]*\]/],
  java: ['java/src/main/java/ai/redme/shield/Shield.java', /String SETTINGS = [^;]*;/],
};
const words = (s) => s.replace(/^.*?=/s, '').replace(/split|%w/g, '').match(/\b[A-Z][A-Z0-9_]+\b/g).sort();

test('the list is the same in every engine, without a name twice', () => {
  const want = words(at('node/redme-shield.mjs').match(ENGINES.node[1])[0]);
  assert.ok(want.length > 40 && new Set(want).size === want.length);
  for (const [name, [file, rx]] of Object.entries(ENGINES)) assert.deepEqual(words(at(file).match(rx)[0]), want, name);
});

test('every setting an engine reads is known to it', () => {
  const env = (k) => ({ [k]: 'x' });
  const names = new Set();
  const more = ['ruby/lib/redme_shield/shield.rb', 'ruby/lib/redme_shield/crawlers.rb', 'java/src/main/java/ai/redme/shield/ShieldOptions.java'];
  for (const file of [...Object.values(ENGINES).map((e) => e[0]), ...more]) {
    for (const m of at(file).matchAll(/['"]REDME_SHIELD_([A-Z0-9_]+)['"]|process\.env\.REDME_SHIELD_([A-Z0-9_]+)/g)) names.add(m[1] || m[2]);
  }
  assert.ok(names.size > 40);
  for (const k of names) assert.deepEqual(told(env(`REDME_SHIELD_${k}`)), [], k);
});

function told(env) {
  const saved = { ...process.env };
  for (const k of Object.keys(process.env)) if (k.startsWith('REDME_SHIELD_')) delete process.env[k];
  Object.assign(process.env, env);
  try {
    const seen = [];
    new Shield({ seed: 'test-seed-not-real-0123456789abcdef', logger: (level, msg, extra) => seen.push([level, msg, extra?.code]) });
    return seen.filter((x) => /has no such setting/.test(x[1])).map((x) => x[1]);
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
  }
}

test('a misspelt setting is named once, its value never', () => {
  const got = told({ REDME_SHIELD_MOED: 'observe-me', REDME_SHIELD_ALOW_IPS: '203.0.113.5', REDME_SHIELD_MODE: 'enforce', REDME_SHIELD_NO_SUCH: 'off', REDME_SHIELD_EMPTY: '' });
  assert.equal(got.length, 1);
  assert.match(got[0], /REDME_SHIELD_ALOW_IPS, REDME_SHIELD_MOED are set/);
  assert.ok(!/observe-me|203\.0|NO_SUCH|EMPTY/.test(got[0]));
});
