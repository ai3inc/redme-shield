// Redme Shield — stand-in loaded on runtimes without Node.js built-ins (Next.js Edge middleware, edge/worker
// runtimes that resolve the "edge-light" / "workerd" export conditions).
//
// The engine needs node:crypto, node:net, node:fs and node:path. On an edge runtime importing it would fail at
// load time and take every route down with it. This file is resolved instead: it says so once, in one line, and
// lets every request through. Nothing is protected while it is in use — run the engine in a Node.js runtime
// (Next.js: proxy.js, or a route handler / custom server on the Node.js runtime).
export const VERSION = '6-oss';
export const SDK_VERSION = '6.5.0';
export const CRAWLER_SNAPSHOT = '';
export const UNSUPPORTED_RUNTIME = true;
export const POLICY_CAPS = '';
export const DLP_BROAD_WORDS = Object.freeze([]);

const MSG = '[redme-shield] NOT ACTIVE: this is an edge/worker runtime without Node.js built-ins, so the engine cannot load and every request passes through unprotected. Run it in a Node.js runtime (Next.js: proxy.js or a Node.js-runtime route handler).';
let said = false;
function say() {
  if (said) return;
  said = true;
  let dev = false;
  try { dev = typeof process !== 'undefined' && process.env && process.env.NODE_ENV !== 'production'; } catch { dev = false; }
  try {
    // In development the notice is made hard to miss; in production it stays one line.
    if (dev) {
      const bar = '!'.repeat(100);
      console.error(`\n${bar}\n${MSG}\n${bar}\n`);
    } else console.error(MSG);
  } catch { /* no console */ }
}
const need = () => { throw new Error(MSG); };

export class Shield {
  constructor() {
    say();
    this.base = '';
    this.keyId = '';
    this.disabled = true;
    this.cloudEnabled = false;
    this.mode = 'enforce';
    this.mirageMode = 'off';
    this.lastError = 'unsupported_runtime';
  }

  static fromEnv(opts) { return new Shield(opts); }
  decideRequest() { return null; }
  blocked() { return false; }
  resolveClient(peer) { return { ip: String(peer || ''), scope: '' }; }
  middleware() { return this.expressMiddleware(); }
  expressMiddleware() { return (req, res, next) => (typeof next === 'function' ? next() : undefined); }
  stats() { return { sdk: `node-edge-stub/${SDK_VERSION}`, disabled: true, unsupportedRuntime: true, requests: 0, warnings: ['unsupported_runtime'] }; }
  close() {}
  event() {}
  mintCanary() { return need(); }
  plantCanary() { return need(); }
  verifyCanary() { return false; }
  isDecoyCredential() { return false; }
  signupRisk() { return { level: 'none', reasons: [] }; }
  upgradeMiddleware() { return (req, socket, head, next) => (typeof next === 'function' ? next(req, socket, head) : undefined); }
  async refreshNow() { return false; }
  async flushProbes() { return 0; }
  collectRuntimeSbom() { return collectRuntimeSbom(); }
  async reportSbomNow() { return false; }
  crawlerOf() { return ''; }
  async verifyCrawler() { return ''; }
  loadCrawlerRanges() { return { updated: [], kept: { '*': 'unsupported_runtime' } }; }
  async refreshCrawlerRanges() { return { updated: [], kept: { '*': 'unsupported_runtime' } }; }
}

export function redmeShield(opts) {
  const shield = new Shield(opts);
  const mw = shield.expressMiddleware();
  mw.shield = shield;
  return mw;
}

export function canonicalEmail() { return need(); }
export function emailHash() { return need(); }
export function mintHeadlessBypass() { return need(); }
export function ruleIsTooBroad() { return true; }
export function dlpAnchorIsTooBroad() { return true; }
export function callbackHost() { return null; }
export function shapePath() { return '/'; }
export function inspectPolicy() { return { state: 'none', ent: null, rev: null, sections: {}, rejected: {} }; }
export function crawlerOperators() { return []; }
export async function fetchCrawlerRanges() { return { format: 1, updated: '', ops: {}, failed: { '*': 'unsupported_runtime' } }; }
export async function collectRuntimeSbomAsync() { return collectRuntimeSbom(); }
export function collectRuntimeSbom() {
  return { running_as_root: false, runtime_info: { sdk: `node-edge-stub/${SDK_VERSION}`, runtime: 'edge', uid: -1 }, packages: [] };
}

export default Shield;
