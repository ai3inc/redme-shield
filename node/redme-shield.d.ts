import type { IncomingMessage, ServerResponse } from 'node:http';

export const VERSION: string;
/** `'pro'`: the commercial engine; `'oss'`: the open-source one. */
export const EDITION: 'pro' | 'oss';
/** Exact release (e.g. "6.2.0"). `VERSION` stays the wire-compatible family tag. */
export const SDK_VERSION: string;
/**
 * `true` when the package resolved to its edge-runtime stand-in (Next.js Edge middleware, Workers): the engine is
 * NOT running and every request passes through. `false` in a Node.js runtime. Check it if your code can be bundled
 * for both.
 */
export const UNSUPPORTED_RUNTIME: boolean;

export function canonicalEmail(raw: string): string;
export function emailHash(raw: string): string;
export function collectRuntimeSbom(cwd?: string): {
  running_as_root: boolean;
  runtime_info: { sdk: string; runtime: string; uid: number };
  packages: Array<{ ecosystem: string; name: string; version: string }>;
};

/** Same inventory as `collectRuntimeSbom`, read without blocking the event loop (used by the periodic report). */
export function collectRuntimeSbomAsync(cwd?: string): Promise<ReturnType<typeof collectRuntimeSbom>>;

/** Date (YYYY-MM-DD) of the built-in snapshot of published crawler ranges. */
export const CRAWLER_SNAPSHOT: string;

/** The operators in the built-in snapshot, and where each publishes its list (`null`: snapshot only). */
export function crawlerOperators(): Array<{ id: string; entries: number; url: string | null }>;

/** A crawler ranges document: what `fetchCrawlerRanges()` returns and `redme-shield crawlers update` writes. */
export interface CrawlerRangesDocument {
  format: 1;
  updated: string;
  ops: Record<string, string[]>;
  failed?: Record<string, string>;
}

/** What `loadCrawlerRanges()` takes: a document of the shape above, of which only `ops` is needed. */
export type CrawlerRangesInput = Pick<CrawlerRangesDocument, 'ops'> & Partial<Pick<CrawlerRangesDocument, 'format' | 'updated'>>;

/** Which operators' lists were replaced, and for the others why the list in use was kept. */
export interface CrawlerRangesReport {
  updated: string[];
  kept: Record<string, string>;
}

/**
 * Downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and `timeoutMs` per list).
 * Never throws. Nothing in the package calls this unless you do.
 */
export function fetchCrawlerRanges(options?: { timeoutMs?: number }): Promise<CrawlerRangesDocument>;

/** Resolver used for crawler DNS verification. The default is the system resolver through `node:dns`. */
export interface CrawlerDnsResolver {
  reverse(ip: string): Promise<string[]>;
  resolve(host: string, family: 4 | 6): Promise<string[]>;
}

export interface ShieldOptions {
  url?: string;
  keyId?: string;
  secret?: string;
  mode?: 'enforce' | 'observe';
  mirageMode?: 'deceive' | 'observe' | 'off';
  trustProxy?: boolean;
  trustProxyHops?: number;
  refreshMs?: number;
  timeoutMs?: number;
  extraDecoys?: Record<string, string>;
  /**
   * Installation secret (also `REDME_SHIELD_SEED`, 16+ characters; `npx redme-shield init` writes one to `.env`).
   * Canary prefix and key derive from it, so every worker and instance recognises the same canaries and they
   * survive restarts. Without it (and without pairing) the key is random per process. Never logged or reported.
   */
  seed?: string;
  /** Optional comment line added to decoy bodies whose format allows one. Default: none. */
  decoyNotice?: string;
  /** What a refused request receives. Default: 403, text/plain, "Forbidden". */
  blockResponse?: { status?: number; contentType?: string; body?: string };
  /** Default User-Agents of public scanning tools: "observe" (default: report only), "block", or "off". */
  scannerUa?: 'observe' | 'block' | 'off';
  /** Explicit headless browser / automation User-Agents (HeadlessChrome, Playwright, Puppeteer, Selenium, PhantomJS, chromedp, Cypress, WebDriver): "observe" (default), "block", or "off" (also `REDME_SHIELD_HEADLESS_UA`). */
  headlessUa?: 'observe' | 'block' | 'off';
  /** Paths no user of an application asks for (`/app/.env.staging`, `/../../etc/passwd`), besides the decoy paths: "on" (default) handles them like a decoy path, "off" leaves them to the application. */
  neverPaths?: 'on' | 'off';
  /** 404 / 401 bursts per address: "observe" (default: report only), "quarantine", or "off". */
  burst?: 'observe' | 'quarantine' | 'off';
  /** 404 / 401 answers per address per minute that count as a burst (default 120). */
  burstThreshold?: number;
  /** "ip" (default) or "ip+ua": quarantine only the same address *and* User-Agent (gentler on shared addresses, easier to evade). */
  quarantineScope?: 'ip' | 'ip+ua';
  /** First offence 2 minutes, second 10 minutes, then `quarantineTtlMs` (default off). */
  quarantineEscalate?: boolean;
  /**
   * A client in global unicast IPv6 space is quarantined under its /64. A client that holds more than one /64 gets
   * the next ones too: `"56"` (default) quarantines the whole /56 once 8 of its /64s are quarantined (the 65th /64 of
   * a /48 is then not quarantined); `"48"` also quarantines the whole /48 once 64 of its /64s are, which can refuse
   * every other client of that /48 for the time of a quarantine; `"off"` neither (also
   * `REDME_SHIELD_QUARANTINE_WIDEN`). An unknown value means the default.
   */
  quarantineWiden?: '48' | '56' | 'off';
  /** Mask the last part of addresses in `onEvent`, `stats().recent` and the summary log line. */
  maskIps?: boolean;
  /** Emergency switch (also `REDME_SHIELD_DISABLED=1`): pass every request through untouched. */
  disabled?: boolean;
  /** Reverse proxies / CDN ranges whose forwarding headers are trusted: IPs, CIDRs, or the keyword "private". */
  trustedProxies?: string[];
  /**
   * Header a trusted proxy sets to the real client address, e.g. "cf-connecting-ip". Ignored from untrusted peers.
   * With proxy ranges in `trustedProxies`, it is honoured only when the request arrived through one of those ranges.
   * Without ranges it is honoured from any private-address peer: use that only if the proxy overwrites the header
   * and the app cannot be reached except through that proxy.
   */
  clientIpHeader?: string;
  /** Path prefixes that bypass every rule (payment webhooks, health checks). */
  allowPaths?: string[];
  /**
   * IPs / CIDRs that are never blocked, deceived or quarantined (office, monitoring, your own scanners).
   * Matched only against the address established by the trust boundary (the socket address, or the address a
   * trusted proxy attests) — never against an address that merely appears in a forwarding header.
   */
  allowIps?: string[];
  /**
   * Return true for callers that must never be blocked automatically (signed-in, paying, long-standing users).
   * Test a VERIFIED identity: a check for the mere presence of a cookie or header can be satisfied by an attacker.
   * Called only when a rule is about to act. If it throws, the caller is treated as protected and a warning is logged.
   */
  isProtected?: (req: IncomingMessage & { [k: string]: any }) => boolean;
  /** Local notifications: detections, crawler_pass, crawler_verified, cloud_degraded, cloud_recovered, cloud_paused, lists_expired, protected_hit, log. */
  onEvent?: (event: ShieldLocalEvent) => void;
  /** Replaces the default one-line console.warn output. */
  logger?: (level: 'info' | 'warn', message: string, meta: { code: string }) => void;
  /** Local quarantine duration in ms (default 30 min, max 24 h). Canary replays use twice this value. */
  quarantineTtlMs?: number;
  /** Lists received from the cloud are dropped after this long without a successful update (default 24 h, 0 = never). */
  listsMaxStaleMs?: number;
  /** Refuse list updates that do not carry a valid response signature (default true since 6.4.1; set false to allow unsigned lists). */
  requireSignedLists?: boolean;
  /** `'off'` ignores the plan and policy a paired rule server sends (also `REDME_SHIELD_POLICY=off`). */
  policy?: 'on' | 'off';
  /** `false` sends no request totals to the paired console (also `REDME_SHIELD_USAGE=0`). */
  usage?: boolean;
  /**
   * "words" (default): telemetry keeps path segments that read like a URL-dictionary word and replaces the rest with
   * `~<length>`. "shape": every segment is replaced (also `REDME_SHIELD_TELEMETRY_PATHS=shape`).
   */
  telemetryPaths?: 'words' | 'shape';
  /** Requests carrying `x-redme-shield-test: <token>` (16+ chars) exercise rules without quarantine, statistics or telemetry. */
  testToken?: string;
  /**
   * Requests carrying `x-redme-shield-bypass` (16+ char secret, also `REDME_SHIELD_BYPASS_TOKEN`) are exempt from
   * `headlessUa` only (decoys, canaries, quarantine, scannerUa remain active). Prefer 5-minute HMAC-signed
   * headers from `mintHeadlessBypass(token)` so the raw secret never travels in headers or logs.
   */
  bypassToken?: string;
  /**
   * Known crawlers (search engines, link previews, AI crawlers), recognised by source address only — a User-Agent
   * or a forwarded claim never counts. "allow" (default): a request from a published crawler range is never
   * refused, quarantined or answered with a decoy; the matched rule is reported as `crawler_pass`. A service that
   * fetches what a person asks it to (`chatgpt-user`, `google-fetchers` …) is never quarantined, and gets the decoy.
   * "off" (also `REDME_SHIELD_CRAWLERS=off`): the feature is not used at all.
   */
  knownCrawlers?: 'allow' | 'off' | boolean;
  /**
   * Operator ids (see `crawlerOperators()`, plus `yandex`) that get no special treatment. An id also
   * switches off the reverse-DNS rule of the same operator (`google-fetchers` covers `google-proxy-*.google.com`).
   * Also `REDME_SHIELD_CRAWLERS_EXCLUDE`.
   */
  excludeCrawlers?: string[];
  /** Extra IPs / CIDRs treated as a known crawler (reported as crawler "custom"). Also `REDME_SHIELD_CRAWLER_CIDRS`. */
  allowCrawlerCidrs?: string[];
  /**
   * Opt-in (also `REDME_SHIELD_CRAWLER_DNS=on`): recognise crawlers that publish no ranges by forward-confirmed
   * reverse DNS. Looked up in the background, only when a rule is about to act on an address; the answer is cached.
   * Until it arrives the ordinary rules apply to that address.
   */
  crawlerDns?: boolean;
  /**
   * Extra reverse-DNS suffixes to accept, e.g. ["example-bot.com"] (switches `crawlerDns` on). Also
   * `REDME_SHIELD_CRAWLER_DOMAINS`. A domain at or under one that a cloud or server host gives to every customer
   * (`amazonaws.com`, `googleusercontent.com`, …), a dynamic-DNS name, a public suffix (`co.uk`) or a name derived
   * from an IP address is refused: the engine logs `crawler_domain_refused` (a configuration error) and
   * `stats().crawlers.dns.refused` lists it.
   */
  allowCrawlerDomains?: string[];
  /** Time allowed for one verification, reverse plus forward lookup (default 300, 50–2000). */
  crawlerDnsTimeoutMs?: number;
  /** Replaces the system resolver for crawler DNS verification. */
  crawlerDnsResolver?: CrawlerDnsResolver;
  /** A crawler ranges document on disk, read once at start (also `REDME_SHIELD_CRAWLERS_FILE`). */
  crawlersFile?: string;
}

export interface ShieldLocalEvent {
  type: 'decoy_hit' | 'canary_trip' | 'canary_seen' | 'quarantine' | 'quarantine_evicted' | 'scanner_ua' | 'headless_ua' | 'burst' | 'crawler_pass' | 'crawler_verified' | 'cloud_degraded' | 'cloud_recovered' | 'cloud_paused' | 'policy_rejected' | 'lists_expired' | 'protected_hit' | 'log';
  [key: string]: unknown;
}

export interface ShieldStats {
  sdk: string;
  mode: 'enforce' | 'observe';
  mirageMode: 'deceive' | 'observe' | 'off';
  disabled: boolean;
  uptimeS: number;
  requests: number;
  passed: number;
  blocked: number;
  deceived: number;
  byRule: Record<'canary' | 'quarantine' | 'blocklist' | 'ua' | 'decoy', number>;
  /** What enforcement would have done while observing. `likelyLegit` counts hits that carried a cookie or credentials (heuristic). */
  observe: { wouldBlock: number; byRule: Record<string, number>; topPaths: Array<{ path: string; n: number }>; likelyLegit: number; likelyLegitPct: number };
  /** The last 20 detections (decoy hits, canary replays, new quarantines, scanner User-Agents, bursts). */
  recent: Array<{ at: string; type: string; ip: string; path: string; rule: string; crawler?: string }>;
  scannerUa: number;
  headlessUa: number;
  /** Requests refused because a canary arrived in a URL, cookie or browser request (nobody was quarantined). */
  canarySeen: number;
  bursts: number;
  suppressedEvents: number;
  canary: { seeded: boolean };
  protectedHits: number;
  allowlisted: number;
  testRequests: number;
  /** Self-measured decision time, sampled 1 in 32 requests, in microseconds. */
  overhead: { samples: number; p50Us: number | null; p99Us: number | null; maxUs: number | null };
  quarantine: { ips: number; scoped: number; ttlMs: number; evictions: number };
  /** /56 and /48 networks that are quarantined whole at this moment (see `quarantineWiden`). */
  quarantineWide: { 56: number; 48: number };
  /** Known crawlers: what is in use, and how many requests matched a rule and were let through. */
  crawlers: {
    enabled: boolean;
    snapshot: string;
    source: string;
    updated: string;
    operators: string[];
    customRanges: number;
    passed: number;
    byRule: Record<string, number>;
    byCrawler: Record<string, number>;
    dns: { enabled: false } | { enabled: true; suffixes: string[]; refused: string[]; timeoutMs: number; cached: number; inProgress: number; lookups: number; verified: number; unverified: number; failed: number; skipped: number };
  };
  clientIp: { observed: { singleHop: number; chain: number; distinctClients: number; cdnHeaders: boolean }; explicit: boolean; trustProxy: boolean; hops: number; trustedProxies: number; header: string | null };
  cloud: {
    enabled: boolean;
    state: 'off' | 'starting' | 'ok' | 'degraded' | 'auth_failed';
    consecutiveFailures: number;
    pausedForMs: number;
    lastOkAgoS: number | null;
    listsAgeS: number | null;
    listsExpired: boolean;
    signedLists: boolean;
    clockSkewS: number | null;
    rejectedRules: number;
    droppedEvents: number;
    droppedProbes: number;
    /** How many throw-away mailbox providers the rule server's list names (0: no list yet, or not connected). */
    mailList: number;
    /** Plan and policy received from the rule server: what is in force and what did not pass the local checks. */
    policy: {
      enabled: boolean;
      caps: string;
      plan: string | null;
      features: string[];
      limits: Record<string, number>;
      over: string[];
      refreshS: number | null;
      rev: number | null;
      sections: string[];
      rejected: Record<string, string>;
    };
    usage: { enabled: boolean; reports: number };
    /** Paths the rule server tailors to this workspace: entries in force, entries dropped, report lines made. */
  };
  warnings: string[];
}

export interface ShieldDecision {
  status: number;
  contentType: string;
  body: string;
  /** Extra response headers (validators for decoys, cache directives). */
  headers?: Record<string, string>;
}

/** The answer of `signupRisk()`. */
export interface SignupRisk {
  level: 'none' | 'review' | 'high';
  reasons: ('timestamped_mailbox' | 'timestamped_mailbox_old' | 'counter_echo' | 'counter_shared' | 'test_wording' | 'address_burst' | 'injection_payload' | 'disposable_mailbox')[];
}

export type ShieldExpressMiddleware = ((
  req: IncomingMessage & { originalUrl?: string; ip?: string },
  res: ServerResponse,
  next: (err?: unknown) => void
) => void) & { shield: Shield };

export class Shield {
  readonly base: string;
  readonly keyId: string;
  readonly cloudEnabled: boolean;
  readonly mode: 'enforce' | 'observe';
  readonly mirageMode: 'deceive' | 'observe' | 'off';
  readonly disabled: boolean;
  lastError: string | null;

  constructor(opts?: ShieldOptions);
  static fromEnv(opts?: ShieldOptions): Shield;
  mintCanary(ip: string, kind?: string): string;
  verifyCanary(text: string): boolean;
  /**
   * A canary to plant in your own data (a made-up admin row, an unused entry of a secret store). Derived from the
   * seed and the label alone: the same label gives the same value on every worker and after a restart, and nothing
   * is stored. When it comes back in a credential header the sender is quarantined and the event names the label
   * (`rule: "planted:<label>"`). Throws on a label that is not 1 to 24 characters of a-z, 0-9, `_`, `.`, `-`, and on
   * an engine without a seed (and on a runtime the engine cannot run on).
   */
  plantCanary(label: string, kind?: 'key' | 'bearer' | 'session' | 'reset'): string;
  /**
   * For a value that arrived in a request body (a login form, a token check): true when it holds a canary of this
   * installation, one from a decoy or one you planted. With the request as second argument the caller is treated as
   * if the value had arrived in a credential header: a tool's address is quarantined and reported; a request a
   * browser assembled is reported only. Pass the request object as it is. In the plain form
   * (`{ clientIp, headers, path }`), when no headers are given, or they are empty or cannot be read, the use is
   * reported and nobody is quarantined. Without a request nothing happens besides the answer. Never throws.
   */
  isDecoyCredential(value: unknown, req?: object | { clientIp: string; clientScope?: string; headers?: Record<string, string | string[] | undefined> | Headers | Map<string, string> | [string, string][]; path?: string; req?: unknown } | null): boolean;
  /**
   * For your own sign-up handler: does this registration look like a script that is testing the application? Advice
   * only: nobody is blocked, nothing is logged or sent, and the middleware never calls it. Use `high` to ask for more
   * before the account can do anything, and `review` as a note for yourself. `ip` is the address of the client as your
   * application knows it. Call it once for every sign-up, after you have validated the input. Ordinary people can get
   * `high` as well, above all on a shared network: do not refuse anybody on it alone. What it remembers stays in this
   * process for 24 hours, as keyed hashes only. `opts.now` is for tests (a Date, or milliseconds). Never throws; on an
   * edge runtime the level is always `none`.
   */
  signupRisk(signup: { email?: string | null; name?: string | null; org?: string | null; ip?: string | null }, opts?: { now?: number | Date }): SignupRisk;
  /** Is this the address of a throw-away mailbox? The names come from the rule server: always false without a paired workspace. Never throws. */
  isDisposable(email: string | null | undefined): boolean;
  blocked(input: { ip?: string; email?: string; scope?: string }): boolean;
  /** Applies the proxy trust boundary. `scope` is set when `ip` may be a shared intermediary. */
  resolveClient(peerAddress: string, headers?: Record<string, string | string[] | undefined>, frameworkIp?: string): { ip: string; scope: string };
  stats(): ShieldStats;
  /** Stops background timers (tests, graceful shutdown). */
  close(): void;
  decideRequest(input: {
    method?: string;
    path?: string;
    query?: string;
    host?: string;
    clientIp?: string;
    clientScope?: string;
    req?: unknown;
    headers?: Record<string, string | string[] | undefined>;
  }): ShieldDecision | null;
  middleware(): (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => void;
  expressMiddleware(): (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => void;
  /** Node `server.on('upgrade', listener)` adapter. Refused handshakes get the same address decision as HTTP requests. */
  upgradeMiddleware(): (req: IncomingMessage, socket: import('node:net').Socket, head: Buffer, next: (req: IncomingMessage, socket: import('node:net').Socket, head: Buffer) => void) => void;
  event(kind: string, payload?: { ip?: string; account?: Record<string, unknown>; detail?: Record<string, unknown> }): void;
  refreshNow(): Promise<boolean>;
  flushProbes(): Promise<number>;
  collectRuntimeSbom(cwd?: string): {
    running_as_root: boolean;
    runtime_info: { sdk: string; runtime: string; uid: number };
    packages: Array<{ ecosystem: string; name: string; version: string }>;
  };
  reportSbomNow(): Promise<boolean>;
  /** '' or the id of the known crawler this address belongs to, from what is known right now (no waiting). */
  crawlerOf(ip: string): string;
  /** Like `crawlerOf`, but waits for a DNS verification in progress (at most `crawlerDnsTimeoutMs`). */
  verifyCrawler(ip: string): Promise<string>;
  /**
   * Applies a crawler ranges document to this instance. Every entry is validated, and a list is not taken if it
   * shrank by more than half, grew to more than three times the one in use (entries or address space), or covers
   * more address space than one operator, or all operators together, may.
   */
  loadCrawlerRanges(doc: CrawlerRangesInput, source?: string): CrawlerRangesReport;
  /** Opt-in: downloads the published lists now and applies them. Nothing calls this for you. */
  refreshCrawlerRanges(options?: { timeoutMs?: number }): Promise<CrawlerRangesReport>;
}

/** What a path looks like without what it says: non-dictionary segments become `~<length>`; with `words = false` all do. */
export function shapePath(path: string, words?: boolean): string;

/** True when a server-pushed rule is generic enough to match ordinary traffic (such rules are ignored). */
export function ruleIsTooBroad(kind: 'ua' | 'prefix' | 'decoy', value: string): boolean;


/** The capabilities an engine of this release announces with a rule update (`x-shield-caps`), without the usage report. */
export const POLICY_CAPS: string;

/** What `inspectPolicy()` found in a rules document. Nothing is applied by it. */
export interface PolicyReport {
  state: 'none' | 'unsigned' | 'absent' | 'ok' | 'bad_type' | 'too_large' | 'bad_rev' | 'rev_rollback';
  ent: { plan: string; features: string[]; limits: Record<string, number>; over: string[]; refreshS: number } | null;
  rev: number | null;
  sections: Record<string, unknown>;
  rejected: Record<string, string>;
}

/** Checks the plan and policy keys of a rules document the way the engine does, without applying anything. */
export function inspectPolicy(doc: unknown, options?: { signed?: boolean; now?: number; rev?: number | null; enabled?: Set<string> | null }): PolicyReport;

/** Options for `formatEcs()`. */
export interface EcsOptions {
  host?: string;
  service?: string;
  at?: string;
}

/** Elastic Common Schema (ECS 8.11.0) + Wazuh document produced by `formatEcs()`. */
export interface EcsDocument {
  '@timestamp': string;
  ecs: { version: '8.11.0' };
  event: {
    kind: 'alert' | 'event';
    category: string[];
    type: string[];
    module: 'redme_shield';
    dataset: 'redme_shield.event';
    action: string;
    severity: number;
  };
  rule: { id: string; ruleset: 'redme-shield' };
  source?: { address: string; ip?: string };
  url?: { path: string };
  host?: { name: string };
  service?: { name: string };
  message?: string;
  redme_shield: {
    edition: 'pro' | 'oss';
    sdk_version: string;
    crawler?: string;
    count?: number;
    table?: string;
    section?: string;
    reason?: string;
  };
  wazuh_rule_level: number;
  tags: string[];
}

/** Formats a local `onEvent` / `stats().recent` entry as an ECS 8.11.0 + Wazuh JSON object (pure, offline, zero I/O). */
export function formatEcs(event: ShieldLocalEvent | Record<string, unknown>, options?: EcsOptions): EcsDocument;

export function redmeShield(opts?: ShieldOptions): ShieldExpressMiddleware;
/** Build a 5-minute HMAC-signed `x-redme-shield-bypass` header (`v1.<ts>.<hmac>`) without sending the raw secret. */
export function mintHeadlessBypass(secret: string, nowSec?: number): string;
export default Shield;
