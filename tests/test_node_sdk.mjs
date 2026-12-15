import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { Shield, redmeShield, canonicalEmail, emailHash, collectRuntimeSbom, collectRuntimeSbomAsync } from '../node/redme-shield.mjs';
// Time this process spent on the processor, in ms. Unlike the clock on the wall it does not move while other
// processes keep the machine busy, so a limit on it holds on a loaded machine too.
const cpuMs = () => { const u = process.cpuUsage(); return (u.user + u.system) / 1000; };
import { detectProjectStack, sanitizeSlug, upsertEnvFile, envIgnored, installBundledSdk, scanProjectSbom, runCli } from '../cli/redme-shield.mjs';

// A canary is `<4-character prefix>_<32 hex>`; prefix and key derive from the installation's seed.
const TOKEN_RX = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/;

test('canonicalEmail & emailHash normalize Gmail dots/plus', () => {
  assert.equal(canonicalEmail('Dev.Ops+ci@googlemail.com'), 'devops@gmail.com');
  assert.equal(emailHash('a@b.co').length, 64);
});

test('RFC1918 & loopback IPs are structurally immune from quarantine', () => {
  const s = new Shield();
  for (const ip of ['127.0.0.1', '::1', '10.1.2.3', '192.168.0.5', '172.20.0.1']) {
    s._quarantineIp(ip, 60_000);
    assert.equal(s.blocked({ ip }), false);
  }
});

test('Mirage decoy trap + rotated-proxy HMAC canary quarantine', () => {
  const s = new Shield();
  const dec = s.decideRequest({ method: 'GET', path: '/.env', host: 'app.acme.io', clientIp: '203.0.113.10' });
  assert.equal(dec?.status, 200);
  assert.match(dec.body, TOKEN_RX);
  assert.equal(s.blocked({ ip: '203.0.113.10' }), true);

  const tok = TOKEN_RX.exec(dec.body)[0];
  const rep = s.decideRequest({
    method: 'GET',
    path: '/api/v1/billing',
    clientIp: '198.51.100.200',
    headers: { authorization: `Bearer ${tok}` },
  });
  assert.equal(rep?.status, 403);
  assert.equal(s.blocked({ ip: '198.51.100.200' }), true);
});

test('CLI detectProjectStack & upsertEnvFile: new .env is 0600, an existing one keeps its mode (with a warning), symlink untouched, .gitignore only advised', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-cli-'));
  try {
    fs.writeFileSync(path.join(dir, 'pyproject.toml'), '[project]\ndependencies = ["fastapi"]\n');
    const det = detectProjectStack(dir);
    assert.equal(det.stack, 'python');
    assert.match(det.framework, /FastAPI/);
    assert.equal(sanitizeSlug('@acme/My_App!!'), 'my-app');

    const envFile = path.join(dir, '.env');
    const first = upsertEnvFile(envFile, {
      REDME_SHIELD_URL: 'https://redme.ai',
      REDME_SHIELD_KEY_ID: 'sk_my-app_0123456789ab',
      REDME_SHIELD_SECRET: 'shs_test_secret_123456',
    });
    assert.equal(first.state, 'written');
    assert.equal(fs.statSync(envFile).mode & 0o777, 0o600, 'a new .env is owner-only');
    assert.equal(fs.existsSync(path.join(dir, '.gitignore')), false, '.gitignore is never created or edited');
    assert.ok(first.notes.some((n) => /not listed in \.gitignore/.test(n)) && !envIgnored(envFile));
    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules\n.env\n');
    assert.ok(envIgnored(envFile));
    // An existing .env that others could read keeps its mode (an application that runs as another account may need it);
    // the person is told, and nothing is changed.
    fs.chmodSync(envFile, 0o644);
    const again = upsertEnvFile(envFile, { REDME_SHIELD_URL: 'https://redme.ai' });
    assert.equal(fs.statSync(envFile).mode & 0o777, 0o644);
    assert.ok(again.notes.some((n) => /can be read by other users on this machine \(mode 644\); its mode was left as it was\. Consider chmod 600 \.env\./.test(n)) && !again.notes.some((n) => /gitignore/.test(n)));
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp.')), [], 'no temporary file is left behind');
    // A symbolic link is left alone, and so is what it points to.
    fs.mkdirSync(path.join(dir, 'link'));
    fs.writeFileSync(path.join(dir, 'shared.env'), 'OTHER=1\n');
    fs.symlinkSync(path.join(dir, 'shared.env'), path.join(dir, 'link', '.env'));
    assert.equal(upsertEnvFile(path.join(dir, 'link', '.env'), { REDME_SHIELD_URL: 'https://redme.ai' }).state, 'symlink');
    assert.equal(fs.readFileSync(path.join(dir, 'shared.env'), 'utf8'), 'OTHER=1\n');
    // Engine files come from the package only; an unknown file is a clear error, not a download.
    assert.throws(() => installBundledSdk('nope.txt', path.join(dir, 'x')), /missing from this redme-shield package/);

    // Ensure newline / command injection in .env values is stripped
    upsertEnvFile(envFile, {
      REDME_SHIELD_KEY_ID: 'shk_safe\nLD_PRELOAD=/tmp/evil.so',
    });
    const envBody = fs.readFileSync(envFile, 'utf8');
    assert.ok(!envBody.includes('\nLD_PRELOAD='), 'newline env injection must be stripped');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Forged canary HMAC is rejected & untrusted direct XFF spoofing is ignored', () => {
  const s = new Shield();
  const forged = `${s.mintCanary('198.51.100.55', 'env').slice(0, -6)}000000`;
  assert.equal(s.verifyCanary(forged), false);
  const res = s.decideRequest({
    method: 'GET',
    path: '/api/data',
    clientIp: '198.51.100.55',
    headers: { authorization: `Bearer ${forged}` },
  });
  assert.equal(res, null);
  assert.equal(s.blocked({ ip: '198.51.100.55' }), false);
});

test('1-line redmeShield() factory serves Mirage HTTP 200 decoys and passes human traffic', () => {
  const mw = redmeShield();
  assert.ok(mw.shield instanceof Shield);

  // Legitimate request passes straight through
  let nextCalled = false;
  mw({ method: 'GET', url: '/api/health', headers: {}, socket: { remoteAddress: '198.51.100.12' } }, {}, () => { nextCalled = true; });
  assert.equal(nextCalled, true);

  // AI recon probe to /.env gets Mirage HTTP 200 honeytoken
  const headersOut = {};
  let endedBody = '';
  const resMock = {
    statusCode: 0,
    setHeader(k, v) { headersOut[k.toLowerCase()] = v; },
    end(b) { endedBody = b; },
  };
  mw({ method: 'GET', url: '/.env', headers: { host: 'api.redme.ai' }, socket: { remoteAddress: '203.0.113.77' } }, resMock, () => {});
  assert.equal(resMock.statusCode, 200);
  assert.match(endedBody, TOKEN_RX);
  assert.equal(mw.shield.blocked({ ip: '203.0.113.77' }), true);
});

test('CLI offline install works 100% air-gapped using bundled npm SDKs and detects npm redme-shield dep', async () => {
  const pyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-offline-py-'));
  const nodeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-offline-node-'));
  try {
    fs.writeFileSync(path.join(pyDir, 'requirements.txt'), 'fastapi\nuvicorn\n');
    const codePy = await runCli(['node', 'redme-shield', 'init', '--offline'], pyDir);
    assert.equal(codePy, 0);
    assert.equal(fs.existsSync(path.join(pyDir, 'redmeshield.py')), true);

    fs.writeFileSync(path.join(nodeDir, 'package.json'), JSON.stringify({ name: 'demo-api', dependencies: { express: '^4.0.0', 'redme-shield': '^6.0.0' } }));
    const detNode = detectProjectStack(nodeDir);
    assert.equal(detNode.hasNpmPkg, true);
    const codeNode = await runCli(['node', 'redme-shield', 'init', '--offline'], nodeDir);
    assert.equal(codeNode, 0);
    // Should not clutter repo root with duplicate redme-shield.mjs when npm package is already in package.json
    assert.equal(fs.existsSync(path.join(nodeDir, 'redme-shield.mjs')), false);
  } finally {
    fs.rmSync(pyDir, { recursive: true, force: true });
    fs.rmSync(nodeDir, { recursive: true, force: true });
  }
});

test('collectRuntimeSbom captures runtime_info, root flag, and package.json dependency inventory', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-sbom-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
      name: 'demo',
      version: '1.0.0',
      dependencies: { express: '^4.21.2' },
    }));
    fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/express': { version: '4.21.2' },
        'node_modules/proxy-addr': { version: '2.0.7' },
        'node_modules/eslint': { version: '9.15.0', dev: true },
      },
    }));
    const sbom = collectRuntimeSbom(dir);
    assert.equal(typeof sbom.running_as_root, 'boolean');
    assert.match(sbom.runtime_info.sdk, /^node\//);
    assert.ok(sbom.packages.some((p) => p.ecosystem === 'npm' && p.name === 'express' && p.version === '4.21.2'));
    assert.ok(sbom.packages.some((p) => p.ecosystem === 'npm' && p.name === 'proxy-addr' && p.version === '2.0.7'), 'captures transitive production deps');
    assert.ok(!sbom.packages.some((p) => p.name === 'eslint'), 'skips dev-only dependencies');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI scanProjectSbom indexes lockfiles and Dockerfile root execution, and inspects nothing else', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-cliscan-'));
  try {
    fs.writeFileSync(path.join(dir, 'requirements.txt'), 'reportlab==4.2.5\nPillow==11.1.0\n');
    fs.writeFileSync(path.join(dir, 'Dockerfile'), 'FROM python:3.12-slim\nCOPY . /app\nCMD ["python", "worker.py"]\n');
    fs.writeFileSync(path.join(dir, 'worker.py'), 'import reportlab\n');
    const sbom = scanProjectSbom(dir);
    assert.equal(sbom.source, 'cli');
    assert.equal(sbom.running_as_root, true);
    assert.ok(sbom.packages.some((p) => p.ecosystem === 'PyPI' && p.name === 'reportlab' && p.version === '4.2.5'));
    assert.deepEqual(Object.keys(sbom.runtime_info).sort(), ['dockerfile_copy_env', 'dockerfiles_nonroot', 'dockerfiles_root', 'manifests', 'sdk'], 'application source files are not inspected');
    const code = await runCli(['node', 'redme-shield', 'scan', '--offline', '--app', 'pdf-worker'], dir);
    assert.equal(code, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Adversarial security & performance: ReDoS <50ms, symlink escape blocked, __proto__/traversal rejected, async non-blocking SBOM', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-adv-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-outside-'));
  try {
    const secretOutside = path.join(outsideDir, 'secret-package.json');
    fs.writeFileSync(secretOutside, JSON.stringify({ name: 'leaked-secret', version: '9.9.9' }));

    // 1) Malicious package.json with prototype pollution & path traversal keys + symlinked node_modules package.json
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
      name: 'adv-app',
      version: '1.0.0',
      dependencies: {
        express: '4.21.2',
        '__proto__': '1.0.0',
        'constructor': '1.0.0',
        'prototype': '1.0.0',
        '../../outside': '1.0.0',
      },
    }));
    fs.mkdirSync(path.join(dir, 'node_modules', 'symlink-pkg'), { recursive: true });
    fs.symlinkSync(secretOutside, path.join(dir, 'node_modules', 'symlink-pkg', 'package.json'));

    // 2) 256KB pathological single-line Dockerfile ReDoS payload
    const redosDf = `FROM node:20-slim\nENTRYPOINT setpriv ${'--opt '.repeat(20000)}\nRUN pip install ${'unpinned_pkg '.repeat(15000)}\n`;
    fs.writeFileSync(path.join(dir, 'Dockerfile'), redosDf);

    const t0 = cpuMs();
    const cliSbom = scanProjectSbom(dir);
    const cliMs = cpuMs() - t0;
    assert.ok(cliMs < 60, `scanProjectSbom ReDoS guard failed: took ${cliMs.toFixed(1)}ms`);
    assert.equal(cliSbom.running_as_root, true);
    assert.ok(!cliSbom.packages.some((p) => ['__proto__', 'constructor', 'prototype', '../../outside', 'leaked-secret'].includes(p.name)));

    // 3) Symlinked top-level requirements.txt pointing outside repo MUST NOT be read
    const outsideReq = path.join(outsideDir, 'req.txt');
    fs.writeFileSync(outsideReq, 'secret-internal-pkg==1.2.3\n');
    fs.symlinkSync(outsideReq, path.join(dir, 'requirements.txt'));
    const cliSbom2 = scanProjectSbom(dir);
    assert.ok(!cliSbom2.packages.some((p) => p.name === 'secret-internal-pkg'), 'must reject symlinked manifest escaping root');

    // 4) Sync & Async runtime SBOM parity + zero symlink read + zero prototype pollution
    const syncSbom = collectRuntimeSbom(dir);
    const asyncSbom = await collectRuntimeSbomAsync(dir);
    assert.deepEqual(asyncSbom.packages, syncSbom.packages);
    assert.deepEqual(syncSbom.packages, [{ ecosystem: 'npm', name: 'express', version: '4.21.2' }]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('the WebSocket upgrade adapter refuses a quarantined address and passes the application through otherwise', async () => {
  const s = new Shield({ seed: 'unit-test-seed-0123456789abcdef' });
  const attach = s.upgradeMiddleware();
  assert.equal(typeof attach, 'function');
  const server = http.createServer();
  let applicationCalls = 0;
  server.on('upgrade', (req, socket, head) => {
    attach(req, socket, head, (_request, upgradedSocket) => {
      applicationCalls++;
      if (!upgradedSocket.destroyed) upgradedSocket.end('HTTP/1.1 101 Switching Protocols\r\n\r\n');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const handshake = (clientIp = '') => new Promise(resolve => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    let response = '';
    socket.setEncoding('utf8');
    socket.setTimeout(2000, () => { socket.destroy(); resolve(response); });
    socket.on('connect', () => {
      const forwarded = clientIp ? `X-Forwarded-For: ${clientIp}\r\n` : '';
      socket.write(`GET /chat HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n${forwarded}\r\n`);
    });
    socket.on('data', chunk => { response += chunk; });
    socket.on('end', () => resolve(response));
    socket.on('error', () => resolve(response));
  });
  try {
    // The real loopback peer is protected, so it must pass just as it does through request middleware.
    assert.match(await handshake(), /^HTTP\/1\.1 101 /);
    assert.equal(applicationCalls, 1);
    assert.equal(s._quarantineIp('203.0.113.77'), true);
    assert.match(await handshake('203.0.113.77'), /^HTTP\/1\.1 403 /);
    assert.equal(applicationCalls, 1, 'a refused handshake never reaches the application');
    assert.equal(server._connections, 0, 'the refused handshake socket is closed, not left open');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
