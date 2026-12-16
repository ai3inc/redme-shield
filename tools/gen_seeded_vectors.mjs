// Rewrites the parts of tests/vectors.json that hold what the Node.js engine derives from a seed: the decoy of every
// built-in path, what one client finds in several decoys, and planted canaries. The other four engines must produce
// the same bytes from the same seed. Run it after a change to the decoy table; nothing else in the file is touched.
//   node tools/gen_seeded_vectors.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import { Shield } from '../node/redme-shield.mjs';

process.env.REDME_SHIELD_QUIET = '1';
const file = new URL('../tests/vectors.json', import.meta.url);
const V = JSON.parse(fs.readFileSync(file, 'utf8'));
const sv = V.seeded;
const mk = () => new Shield({ seed: sv.seed });
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');

for (const c of sv.cases) {
  const d = mk().decideRequest({ path: c.path, clientIp: c.ip });
  Object.assign(c, { body_sha256: sha(d.body), content_type: d.contentType, etag: d.headers.ETag, last_modified: d.headers['Last-Modified'] });
}
sv.mint_env_203_0_113_10 = mk().mintCanary('203.0.113.10', 'env');

// One client, several decoys: the same made-up server behind all of them. `texts` must all stand in the body.
{
  const ip = '198.51.100.44';
  const s = new Shield({ seed: sv.seed, mode: 'observe' });
  const w = s._decoyWorld();
  const [dbHost, dbUser, dbName, gitHost, repo, deployUser, branch] = w.words;
  const db = s.mintCanary(ip, '#db');
  const git = s.mintCanary(ip, '#git');
  const remote = `https://${deployUser}:${git}@${gitHost}/${repo}.git`;
  const dump = (p) => new Date(Date.parse(s.decideRequest({ path: p, clientIp: ip }).headers['Last-Modified'])).toISOString().slice(0, 19).replace('T', ' ');
  const want = {
    '/.env': [db, dbHost, dbUser, dbName],
    '/.env.bak': [db, dbHost, dbUser, dbName],
    '/.env.production': [db, dbHost, dbUser, dbName],
    '/actuator/env': [db, `jdbc:postgresql://${dbHost}:5432/${dbName}`, `"value":"${dbUser}"`],
    '/backup.sql': [`Owner: ${dbUser}`, `\\connect ${dbName}`, `-- Started on ${dump('/backup.sql')} UTC`],
    '/dump.sql': [`Owner: ${dbUser}`, `\\connect ${dbName}`, `-- Completed on ${dump('/dump.sql')} UTC`],
    '/.git/config': [remote, `[branch "${branch}"]`],
    '/.git/head': [`ref: refs/heads/${branch}\n`],
    '/.git/logs/head': [remote, ` ${w.commit} ${deployUser} <${deployUser}@${gitHost}> ${w.t0} +0000`],
    '/.aws/credentials': [`aws_access_key_id = ${s.mintCanary(ip, '#aws_credentials2')}\n`, `aws_secret_access_key = ${s.mintCanary(ip, '#aws_credentials')}\n`],
    '/.docker/config.json': [Buffer.from(`${deployUser}:${s.mintCanary(ip, '#docker')}`).toString('base64')],
  };
  sv.one_client = {
    ip,
    same_body: [['/.env', '/.env.bak', '/.env.production'], ['/backup.sql'], ['/wp-config.php', '/wp-config.php.bak']],
    same_date: ['/.git/config', '/.git/head', '/.git/logs/head'],
    files: Object.keys(want).map((path) => {
      const d = s.decideRequest({ path, clientIp: ip });
      for (const t of want[path]) if (!d.body.includes(t)) throw new Error(`${path}: ${t}`);
      return { path, texts: want[path], body_sha256: sha(d.body), etag: d.headers.ETag, last_modified: d.headers['Last-Modified'] };
    }),
  };
}

// Planted canaries: the same label and kind give the same value in every engine; `label` is what comes back.
{
  const s = mk();
  sv.planted = [['crm-admin', 'key'], ['a', 'bearer'], ['vault.root_1', 'session'], ['x'.repeat(24), 'reset'], ['0day', 'key']]
    .map(([label, kind]) => ({ label, kind, value: s.plantCanary(label, kind) }));
  sv.planted_refused = [['', 'key'], ['Admin', 'key'], ['-a', 'key'], ['a'.repeat(25), 'key'], ['a b', 'key'], ['ok', 'password'], ['ok', '']];
}

fs.writeFileSync(file, `${JSON.stringify(V, null, 1).replace(/[\u0080-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`);
console.log(`tests/vectors.json: ${sv.cases.length} decoys, ${sv.one_client.files.length} files of one client, ${sv.planted.length} planted canaries`);
