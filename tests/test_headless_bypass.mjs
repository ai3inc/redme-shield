import test from 'node:test';
import assert from 'node:assert/strict';
import { Shield, mintHeadlessBypass } from '../node/redme-shield.mjs';

const HEADLESS_UAS = [
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36',
  'Playwright/1.50.0',
  'Mozilla/5.0 Puppeteer/23.0',
  'Selenium/4.25.0 (python mac)',
  'Mozilla/5.0 PhantomJS/2.1.1',
  'chromedp/0.11',
  'Cypress/13.15.0',
  'Mozilla/5.0 WebDriver/1.0',
];

test('headlessUa: observe by default, blocks when set to block, respects allowIps and isProtected', () => {
  const events = [];
  const obs = new Shield({ onEvent: (e) => events.push(e) });
  assert.equal(obs.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0] } }), null);
  assert.equal(obs.stats().headlessUa, 1);
  assert.ok(events.some((e) => e.type === 'headless_ua' && e.rule === 'headlesschrome'));

  const blk = new Shield({ headlessUa: 'block', allowIps: ['203.0.113.99'], isProtected: (req) => Boolean(req?.user) });
  for (const ua of HEADLESS_UAS) {
    const d = blk.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': ua } });
    assert.ok(d && d.status === 403, `expected 403 for ${ua}`);
  }
  assert.equal(blk.stats().headlessUa, HEADLESS_UAS.length);
  assert.equal(blk.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36' } }), null);
  assert.equal(blk.decideRequest({ path: '/app', clientIp: '203.0.113.99', headers: { 'user-agent': HEADLESS_UAS[0] } }), null);
  assert.equal(blk.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0] }, req: { user: 'u1' } }), null);
  assert.equal(blk.decideRequest({ path: '/app', clientIp: '66.249.66.1', headers: { 'user-agent': HEADLESS_UAS[0] } }), null);
  const off = new Shield({ headlessUa: 'off' });
  assert.equal(off.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0] } }), null);
  assert.equal(off.stats().headlessUa, 0);
});

test('bypassToken: least-privilege headless-only exemption with 5-minute HMAC signed headers', () => {
  const tok = 'redme-internal-ops-bypass-2026';
  const sh = new Shield({ headlessUa: 'block', scannerUa: 'block', bypassToken: tok });
  const signed = mintHeadlessBypass(tok);
  assert.ok(signed.startsWith('v1.') && !signed.includes(tok));

  // Signed & static tokens exempt headlessUa on normal routes
  assert.equal(sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[1], 'x-redme-shield-bypass': signed } }), null);
  assert.equal(sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0], 'x-redme-shield-bypass': tok } }), null);
  assert.equal(sh.stats().allowlisted, 2);
  assert.equal(sh.stats().blocked, 0);

  // Expired (>5m) or tampered signed header is refused
  const expired = mintHeadlessBypass(tok, Math.floor(Date.now() / 1000) - 600);
  const rExp = sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[1], 'x-redme-shield-bypass': expired } });
  assert.ok(rExp && rExp.status === 403);
  const tampered = signed.slice(0, -2) + (signed.endsWith('00') ? 'ff' : '00');
  const rTamp = sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[1], 'x-redme-shield-bypass': tampered } });
  assert.ok(rTamp && rTamp.status === 403);

  // Least privilege: valid bypass NEVER skips scannerUa or Mirage decoys (/.env) or quarantine
  const rScan = sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': 'sqlmap/1.8', 'x-redme-shield-bypass': signed } });
  assert.ok(rScan && rScan.status === 403);
  const rDecoy = sh.decideRequest({ path: '/.env', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0], 'x-redme-shield-bypass': signed } });
  assert.ok(rDecoy && rDecoy.status === 200); // decoy fires and quarantines the IP!
  const rQuar = sh.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0], 'x-redme-shield-bypass': signed } });
  assert.ok(rQuar && rQuar.status === 403); // quarantined IP stays blocked even with valid bypass!

  // Short bypass token (<16 chars) is ignored
  const weak = new Shield({ headlessUa: 'block', bypassToken: 'short-token' });
  const r = weak.decideRequest({ path: '/app', clientIp: '203.0.113.40', headers: { 'user-agent': HEADLESS_UAS[0], 'x-redme-shield-bypass': 'short-token' } });
  assert.ok(r && r.status === 403);
});
