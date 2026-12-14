// End-to-end test double. Run it only inside a disposable container: it listens on 127.0.0.1.
//   node tests/e2e/fake_cloud.mjs <port> <npm-tarball> <log-file>
// One process plays two parts:
//   - the pairing and rule server the CLIs and the engines talk to (start, poll, lists, events, probes, sbom, usage).
//     Rule updates are signed with the pairing secret. An engine that announces capabilities also gets a plan and a
//     policy with one made-up shared address (198.51.100.99), and with the made-up response-check rules of
//     tests/dlp_vectors.json when it announces that check; FAKE_CLOUD_POLICY=unsigned sends them without a signature.
//     An engine that announces follow-up pages gets the made-up page descriptions of tests/maze_vectors.json
//     (FAKE_CLOUD_MAZE_MODE, default "on"; FAKE_CLOUD_MAZE_LIMITS, a JSON object, replaces the limits) and the made-up
//     host endings that go with them;
//   - an npm registry that serves the locally packed redme-shield tarball and passes every other package through to
//     the public registry, so `npx redme-shield init` can be exercised before anything is published.
// The log holds one JSON line per request. Secrets are never written to it (only whether a signature was valid).
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const [port, tarball, logFile] = [Number(process.argv[2] || 8787), process.argv[3] || '', process.argv[4] || '/tmp/fake_cloud.log'];
const dlpPolicy = JSON.parse(fs.readFileSync(new URL('../dlp_vectors.json', import.meta.url), 'utf8')).policy;
const mazeVectors = JSON.parse(fs.readFileSync(new URL('../maze_vectors.json', import.meta.url), 'utf8'));
const sessions = new Map();
const keys = new Map(); // key id -> secret
const tgz = tarball ? fs.readFileSync(tarball) : null;
const pkgVersion = tarball ? /redme-shield-(\d+\.\d+\.\d+)\.tgz$/.exec(path.basename(tarball))[1] : '';
const log = (row) => fs.appendFileSync(logFile, `${JSON.stringify({ t: Date.now(), ...row })}\n`);
const body = (req) => new Promise((resolve) => { const parts = []; req.on('data', (c) => parts.push(c)); req.on('end', () => resolve(Buffer.concat(parts))); });
const json = (res, status, doc, headers = {}) => { const b = JSON.stringify(doc); res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b), ...headers }); res.end(b); };

function signed(req, raw) {
  const secret = keys.get(req.headers['x-shield-key']);
  if (!secret) return false;
  const u = new URL(req.url, 'http://x');
  const bh = crypto.createHash('sha256').update(raw).digest('hex');
  const want = crypto.createHmac('sha256', secret).update(`${req.headers['x-shield-ts']}\n${req.headers['x-shield-nonce']}\n${req.method}\n${u.pathname}\n${bh}`).digest('hex');
  return want === req.headers['x-shield-sig'];
}

http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${port}`);
  const raw = await body(req);
  try {
    if (req.method === 'POST' && u.pathname === '/api/shield/cli/start') {
      const doc = JSON.parse(raw.toString() || '{}');
      const device = `dev_${crypto.randomBytes(8).toString('hex')}`;
      const s = { poll: crypto.randomBytes(16).toString('hex'), polls: 0, product: doc.product, stack: doc.stack };
      sessions.set(device, s);
      log({ what: 'start', product: doc.product, stack: doc.stack, ua: req.headers['user-agent'] });
      return json(res, 200, { user_code: 'TEST-0001', authorize_url: `http://127.0.0.1:${port}/shield/cli?code=TEST-0001`, device_code: device, poll_secret: s.poll, expires_in: 60, interval: 1 });
    }
    if (req.method === 'POST' && u.pathname === '/api/shield/cli/poll') {
      const doc = JSON.parse(raw.toString() || '{}');
      const s = sessions.get(doc.device_code);
      if (!s || s.poll !== doc.poll_secret) return json(res, 404, { error: 'not_found' });
      s.polls++;
      if (s.polls < 2) return json(res, 200, { status: 'pending' });
      const keyId = `sk_${String(s.product || 'web-app').slice(0, 40)}_${crypto.randomBytes(6).toString('hex')}`;
      const secret = `shs_${crypto.randomBytes(24).toString('hex')}`;
      keys.set(keyId, secret);
      sessions.delete(doc.device_code);
      log({ what: 'approved', product: s.product, stack: s.stack, key_id: keyId, polls: s.polls });
      return json(res, 200, { status: 'approved', key_id: keyId, secret, url: `http://127.0.0.1:${port}`, brain_tier: 'pro' });
    }
    if (u.pathname.startsWith('/v1/')) {
      const ok = signed(req, raw);
      let doc = null;
      try { doc = raw.length ? JSON.parse(raw.toString()) : null; } catch { doc = null; }
      const ips = [];
      if (doc && doc.ip) ips.push(doc.ip);
      for (const it of (doc && Array.isArray(doc.items) ? doc.items : [])) if (it.ip) ips.push(it.ip);
      const caps = String(req.headers['x-shield-caps'] || '').slice(0, 80);
      log({ what: `${req.method} ${u.pathname}`, key_id: req.headers['x-shield-key'] || '', signature_ok: ok, ua: req.headers['user-agent'], ips, kind: doc && doc.kind, ...(doc && (doc.kind === 'dlp_hit' || /^maze_/.test(String(doc.kind))) ? { detail: doc.detail } : {}), ...(doc && doc.detail && (doc.detail.orig || doc.detail.cb) && !/^maze_/.test(String(doc.kind)) ? { tie: { orig: doc.detail.orig, ckind: doc.detail.ckind, cb: doc.detail.cb } } : {}), ...(doc && doc.detail && doc.detail.narrow !== undefined ? { narrow: doc.detail.narrow } : {}), ...(caps ? { caps } : {}), ...(u.pathname === '/v1/usage' && doc ? { usage_keys: Object.keys(doc).sort(), req: doc.req, hosts: doc.hosts } : {}) });
      if (!ok) return json(res, 401, { error: 'bad_signature' });
      if (u.pathname === '/v1/lists') {
        const lists = { version: 'e2e-1', ip: ['198.51.100.200'], cidr: ['198.51.0.0/16', '203.0.114.0/24'] };
        if (caps.split(';').includes('p2')) {
          const now = Math.trunc(Date.now() / 1000);
          Object.assign(lists, { version: 'e2e-1-p2', seq: now, ent: { plan: 'pro', features: ['fleet'], refresh_s: 15 }, policy: { rev: 1, fleet: { ttl_s: 1800, q: [['198.51.100.99', now + 1800]] } } });
          // An engine that has the response check switched on also gets the made-up rules of the shared test vectors.
          if (caps.split(';').includes('dlp1')) {
            lists.version = 'e2e-1-p2-dlp';
            lists.ent.features.push('dlp');
            lists.policy.dlp = { ...dlpPolicy, mode: process.env.FAKE_CLOUD_DLP_MODE || 'swap' };
          }
          // An engine that has the follow-up pages switched on gets the made-up page descriptions of the shared
          // test vectors, and the made-up host endings with them.
          if (caps.split(';').includes('maze1')) {
            lists.version += '-maze';
            lists.ent.features.push('maze', 'chain');
            lists.policy.maze = { ...mazeVectors.section, mode: process.env.FAKE_CLOUD_MAZE_MODE || 'on', ...(process.env.FAKE_CLOUD_MAZE_LIMITS ? { limits: JSON.parse(process.env.FAKE_CLOUD_MAZE_LIMITS) } : {}) };
            if (caps.split(';').includes('chain1')) lists.policy.chain = mazeVectors.chain;
          }
        }
        const text = JSON.stringify(lists);
        const headers = { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) };
        if (process.env.FAKE_CLOUD_POLICY !== 'unsigned') {
          headers['x-shield-resp-sig'] = crypto.createHmac('sha256', keys.get(req.headers['x-shield-key'])).update(`resp\n${req.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(text).digest('hex')}`).digest('hex');
        }
        res.writeHead(200, headers);
        return res.end(text);
      }
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && tgz && u.pathname === '/redme-shield') {
      log({ what: 'registry packument' });
      const shasum = crypto.createHash('sha1').update(tgz).digest('hex');
      const integrity = `sha512-${crypto.createHash('sha512').update(tgz).digest('base64')}`;
      const manifest = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
      return json(res, 200, { name: 'redme-shield', 'dist-tags': { latest: pkgVersion }, versions: { [pkgVersion]: { ...manifest, dist: { tarball: `http://127.0.0.1:${port}/redme-shield/-/redme-shield-${pkgVersion}.tgz`, shasum, integrity } } } });
    }
    if (req.method === 'GET' && tgz && u.pathname === `/redme-shield/-/redme-shield-${pkgVersion}.tgz`) {
      log({ what: 'registry tarball' });
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': tgz.length });
      return res.end(tgz);
    }
    if (req.method === 'GET' && tgz) { // any other package: the public registry
      const r = await fetch(`https://registry.npmjs.org${u.pathname}`, { headers: { accept: req.headers.accept || 'application/json' } });
      const b = Buffer.from(await r.arrayBuffer());
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') || 'application/json', 'content-length': b.length });
      return res.end(b);
    }
    json(res, 404, { error: 'not_found' });
  } catch (e) {
    log({ what: 'error', message: String(e && e.message).slice(0, 120) });
    json(res, 500, { error: 'test_server_error' });
  }
}).listen(port, '127.0.0.1', () => console.log(`fake cloud + registry on http://127.0.0.1:${port}`));
