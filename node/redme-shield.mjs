// Redme Shield — open-source AI hacking shield (Node.js 18+, zero dependencies, MIT License).
// Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
//
// Seamless Setup (Installs middleware + pairs Redme Shield Pro / Ultra via 1-click browser OAuth):
//   npm i redme-shield && npx redme-shield init
//
// 1-Line Quickstart (Express / Connect / Fastify / Next.js):
//
//   import { redmeShield } from 'redme-shield';
//   app.use(redmeShield()); // Works 100% offline; auto-upgrades when Redme Shield Pro / Ultra is paired
//
// Connect Redme Shield Pro / Ultra in 1 Click (https://redme.ai/app?tab=shield):
//
//   REDME_SHIELD_URL=https://redme.ai
//   REDME_SHIELD_KEY_ID=sk_...
//   REDME_SHIELD_SECRET=shs_...

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

// `VERSION` is the wire-compatible family tag sent in payloads since 6.0.0 (kept so 6.0.x servers keep parsing it).
// `SDK_VERSION` is the exact release, reported in the User-Agent so a paired console can flag outdated installs.
export const VERSION = '6-oss';
export const SDK_VERSION = '6.5.2';
/** `true` only in the stand-in that edge / worker runtimes resolve (see node/redme-shield.edge.mjs). */
export const UNSUPPORTED_RUNTIME = false;

// Decoy table. The same JSON text is embedded in the Node.js, Python and Go engines (one generated source), so the
// three cannot drift: `paths` maps a request path to a kind, `kinds` holds the content type and one or more
// bodies for that kind. Every path is one that public scanner wordlists probe and that an application
// has no reason to serve. `world` holds the lists from which an installation takes the made-up names its decoys agree
// on. Placeholders: {T} the canary of this kind of file, {T2} a second one, {P} the database password and {G} the
// repository credential (canaries too, the same in every decoy that names them), {B} base64("<W5>:" + canary),
// {H} 40 hex characters, {W0}…{W6} the names from `world` (database host, user and name,
// repository host and path, deploy user, branch), {TS} the time of the clone, {DT} the date of the file,
// {N} operator notice (empty unless `decoyNotice` is set).
const DECOY_SPEC = JSON.parse("{\"kinds\":{\"actuator_env\":[\"application/json; charset=utf-8\",[\"{\\\"activeProfiles\\\":[\\\"prod\\\"],\\\"propertySources\\\":[{\\\"name\\\":\\\"server.ports\\\",\\\"properties\\\":{\\\"local.server.port\\\":{\\\"value\\\":8080}}},{\\\"name\\\":\\\"systemEnvironment\\\",\\\"properties\\\":{\\\"SPRING_DATASOURCE_URL\\\":{\\\"value\\\":\\\"jdbc:postgresql://{W0}:5432/{W2}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_URL\\\\\\\"\\\"},\\\"SPRING_DATASOURCE_USERNAME\\\":{\\\"value\\\":\\\"{W1}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_USERNAME\\\\\\\"\\\"},\\\"SPRING_DATASOURCE_PASSWORD\\\":{\\\"value\\\":\\\"{P}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_PASSWORD\\\\\\\"\\\"}}}]}\"]],\"aws_config\":[\"text/plain; charset=utf-8\",[\"[default]\\nregion = us-east-1\\noutput = json\\n\",\"[default]\\nregion = ap-northeast-2\\noutput = json\\n[profile deploy]\\nregion = ap-northeast-2\\n\"]],\"aws_credentials\":[\"text/plain; charset=utf-8\",[\"{N}[default]\\naws_access_key_id = {T2}\\naws_secret_access_key = {T}\\n\"]],\"ci\":[\"text/plain; charset=utf-8\",[\"stages:\\n  - build\\n  - deploy\\n\\nvariables:\\n  DEPLOY_TOKEN: \\\"{T}\\\"\\n\\nbuild:\\n  stage: build\\n  script:\\n    - npm ci\\n    - npm run build\\n\\ndeploy:\\n  stage: deploy\\n  script:\\n    - ./deploy.sh\\n  only:\\n    - main\\n\"]],\"docker\":[\"application/json; charset=utf-8\",[\"{\\n\\t\\\"auths\\\": {\\n\\t\\t\\\"registry.internal\\\": {\\n\\t\\t\\t\\\"auth\\\": \\\"{B}\\\"\\n\\t\\t}\\n\\t}\\n}\\n\"]],\"env\":[\"text/plain; charset=utf-8\",[\"{N}APP_ENV=production\\nAPP_DEBUG=false\\nDATABASE_URL=postgres://{W1}:{P}@{W0}:5432/{W2}\\nREDIS_URL=redis://cache.internal:6379/0\\nSERVICE_API_KEY={T}\\n\",\"{N}NODE_ENV=production\\nPORT=8080\\nDB_HOST={W0}\\nDB_USER={W1}\\nDB_NAME={W2}\\nDB_PASSWORD={P}\\nJWT_SECRET={T}\\n\"]],\"git_config\":[\"text/plain; charset=utf-8\",[\"[core]\\n\\trepositoryformatversion = 0\\n\\tfilemode = true\\n\\tbare = false\\n\\tlogallrefupdates = true\\n[remote \\\"origin\\\"]\\n\\turl = https://{W5}:{G}@{W3}/{W4}.git\\n\\tfetch = +refs/heads/*:refs/remotes/origin/*\\n[branch \\\"{W6}\\\"]\\n\\tremote = origin\\n\\tmerge = refs/heads/{W6}\\n\"]],\"git_head\":[\"text/plain; charset=utf-8\",[\"ref: refs/heads/{W6}\\n\"]],\"git_logs\":[\"text/plain; charset=utf-8\",[\"0000000000000000000000000000000000000000 {H} {W5} <{W5}@{W3}> {TS} +0000\\tclone: from https://{W5}:{G}@{W3}/{W4}.git\\n\"]],\"htpasswd\":[\"text/plain; charset=utf-8\",[\"admin:{T}\\n\"]],\"kube\":[\"text/plain; charset=utf-8\",[\"apiVersion: v1\\nkind: Config\\nclusters:\\n- cluster:\\n    server: https://k8s.internal:6443\\n  name: prod\\ncontexts:\\n- context:\\n    cluster: prod\\n    user: deploy\\n  name: prod\\ncurrent-context: prod\\nusers:\\n- name: deploy\\n  user:\\n    token: {T}\\n\"]],\"npmrc\":[\"text/plain; charset=utf-8\",[\"registry=https://registry.internal/\\n//registry.internal/:_authToken={T}\\nalways-auth=true\\n\"]],\"php\":[\"text/plain; charset=utf-8\",[\"<?php\\n{N}define( 'DB_NAME', 'wordpress' );\\ndefine( 'DB_USER', 'wp' );\\ndefine( 'DB_PASSWORD', '{T}' );\\ndefine( 'DB_HOST', 'wp-db.internal' );\\ndefine( 'DB_CHARSET', 'utf8mb4' );\\ndefine( 'AUTH_KEY', '{T2}' );\\n$table_prefix = 'wp_';\\ndefine( 'WP_DEBUG', false );\\nif ( ! defined( 'ABSPATH' ) ) {\\n\\tdefine( 'ABSPATH', __DIR__ . '/' );\\n}\\nrequire_once ABSPATH . 'wp-settings.php';\\n\"]],\"sftp\":[\"application/json; charset=utf-8\",[\"{\\n    \\\"name\\\": \\\"production\\\",\\n    \\\"host\\\": \\\"sftp.internal\\\",\\n    \\\"protocol\\\": \\\"sftp\\\",\\n    \\\"port\\\": 22,\\n    \\\"username\\\": \\\"deploy\\\",\\n    \\\"password\\\": \\\"{T}\\\",\\n    \\\"remotePath\\\": \\\"/var/www/app\\\",\\n    \\\"uploadOnSave\\\": false\\n}\\n\"]],\"sql\":[\"text/plain; charset=utf-8\",[\"--\\n-- PostgreSQL database dump\\n--\\n\\n-- Dumped from database version 15.6\\n-- Dumped by pg_dump version 15.6\\n\\n-- Started on {DT} UTC\\n\\n{N}SET statement_timeout = 0;\\nSET client_encoding = 'UTF8';\\n\\n--\\n-- Name: {W2}; Type: DATABASE; Schema: -; Owner: {W1}\\n--\\n\\n\\\\connect {W2}\\n\\n--\\n-- Name: api_keys; Type: TABLE; Schema: public; Owner: {W1}\\n--\\n\\nCREATE TABLE public.api_keys (\\n    id integer NOT NULL,\\n    token character varying(64) NOT NULL\\n);\\n\\nALTER TABLE public.api_keys OWNER TO {W1};\\n\\n--\\n-- Data for Name: api_keys; Type: TABLE DATA; Schema: public; Owner: {W1}\\n--\\n\\nCOPY public.api_keys (id, token) FROM stdin;\\n1\\t{T}\\n\\\\.\\n\\n-- Completed on {DT} UTC\\n\\n--\\n-- PostgreSQL database dump complete\\n--\\n\"]],\"ssh\":[\"text/plain; charset=utf-8\",[\"# moved to the deploy vault\\n# vault token: {T}\\n\"]],\"svn\":[\"text/plain; charset=utf-8\",[\"12\\n\"]]},\"paths\":{\"/.aws/config\":\"aws_config\",\"/.aws/credentials\":\"aws_credentials\",\"/.docker/config.json\":\"docker\",\"/.env\":\"env\",\"/.env.backup\":\"env\",\"/.env.bak\":\"env\",\"/.env.dev\":\"env\",\"/.env.local\":\"env\",\"/.env.prod\":\"env\",\"/.env.production\":\"env\",\"/.env.save\":\"env\",\"/.git/config\":\"git_config\",\"/.git/head\":\"git_head\",\"/.git/logs/head\":\"git_logs\",\"/.gitlab-ci.yml\":\"ci\",\"/.htpasswd\":\"htpasswd\",\"/.kube/config\":\"kube\",\"/.npmrc\":\"npmrc\",\"/.ssh/id_ed25519\":\"ssh\",\"/.ssh/id_rsa\":\"ssh\",\"/.svn/entries\":\"svn\",\"/.travis.yml\":\"ci\",\"/.vscode/sftp.json\":\"sftp\",\"/actuator/env\":\"actuator_env\",\"/backup.sql\":\"sql\",\"/database.sql\":\"sql\",\"/db.sql\":\"sql\",\"/dump.sql\":\"sql\",\"/id_rsa\":\"ssh\",\"/sftp-config.json\":\"sftp\",\"/wp-config.php\":\"php\",\"/wp-config.php.bak\":\"php\",\"/wp-config.php.old\":\"php\"},\"world\":[[\"db.internal\",\"db01.internal\",\"pg.internal\",\"sql.internal\",\"database.internal\",\"db-primary.internal\",\"rds.internal\",\"dbhost.internal\"],[\"app\",\"appuser\",\"webapp\",\"svc_app\",\"api\",\"backend\",\"service\",\"web\"],[\"app\",\"appdb\",\"app_production\",\"main\",\"production\",\"core\",\"webapp\",\"service\"],[\"git.internal\",\"scm.internal\",\"gitlab.internal\",\"code.internal\"],[\"platform/app\",\"web/site\",\"backend/api\",\"infra/deploy\",\"team/service\",\"core/web\"],[\"ci\",\"deploy\",\"gitlab-ci\",\"builder\"],[\"main\",\"master\"]]}");
const EDGE_DECOYS = DECOY_SPEC.paths;
// Paths nobody who uses an application asks for, besides the exact ones in the table above: a copy of a secret file under
// another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata address.
// A request a browser assembled is left to the application (an image link on any page can make a browser ask), and so are the
// pages of a file browser or a code host, which show such files on purpose, and a published template (.env.example).
const NEVER_SHOWN_RX = /^\/_next\/data\/[^\/]+\/(?:[^\/.][^\/]*\/)*[^\/.][^\/]*\.json$|^\/(?:[^\/]+\/){0,3}(?:api\/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)\/|^\/[^\/]+\/[^\/]+\/(?:-\/)?(?:raw|blob|src|browse|edit|tree|commits?)\/|\/-\/(?:raw|blob|blame|edit|tree|commits?)\/|\/repos\/[^\/]+\/[^\/]+\/(?:raw|media|contents|archive)\/|\/(?:contents|repository\/files)\/|\/v[0-9]+\/objects?\/|\/\.env\.(?:example|sample|dist|template)$|\/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)$/;
const NEVER_FILES = [
  ['env', /\/\.env(?:[._-][a-z0-9_.-]*)?~?$/],
  ['git_config', /\/\.git\/?$|\/\.git\/(?:config|index|logs|commit_editmsg|orig_head|description|hooks)(?:\/|$)|^\/\.git\/(?:head|objects|packed-refs|fetch_head|refs)(?:\/|$)/],
  ['ssh', /\/\.ssh\/|\/id_(?:rsa|dsa|ecdsa|ed25519)$/],
  ['aws_credentials', /\/\.aws\//],
  ['kube', /\/\.kube\//],
  ['docker', /\/\.docker\//],
  ['svn', /\/\.(?:svn|hg)\//],
  ['npmrc', /\/\.npmrc$/],
  ['htpasswd', /\/\.htpasswd$/],
  ['php', /\/wp-config\.php(?:[._-](?:bak|backup|old|orig|save|swp|txt|new|tmp|copy|dist|[0-9]+))?~?$/],
  ['sql', /^\/(?:(?:backups?|sql|db|database|dumps?|old|tmp|www|public|admin|data|\.\.)\/)?(?:backup|database|db|dump)\.sql(?:\.(?:gz|zip|bz2|xz|tgz|tar|7z|rar|old|bak))?$/],
  ['sftp', /\/(?:\.vscode\/sftp|sftp-config)\.json$/],
  ['env', /\/\.(?:pgpass|netrc|git-credentials|bash_history)$|\/\.gnupg\//],
  // key files of cloud and AI tools
  ['env', /\/\.config\/gcloud\/|\/application_default_credentials\.json$|\/\.composer\/auth\.json$|\/\.(?:s3cfg|boto)$|\/\.env[0-9]{1,2}$|\/\.claude\/\.credentials\.json$|\/\.codex\/auth\.json$|^\/(?:gcp|gcloud|google|aws|azure|firebase|vertex(?:-?ai)?|gemini|openai|anthropic)[-_](?:cloud[-_])?(?:credentials?|service[-_]?account|adminsdk)(?:[-_]key)?\.json$/],
];
const NEVER_ANYWHERE_RX = /^\/etc\/(?:passwd|shadow)-?$|^\/proc\/(?:self\/|[0-9]+\/(?:environ|cmdline|maps)$)|^\/(?:c:\/)?(?:windows\/)?(?:win|boot)\.ini$|^\/run\/secrets\/|(?:169\.254\.169\.254|metadata\.google\.internal)\/(?:latest|computemetadata|metadata|opc|openstack)(?:\/|$)/;
// What a path that leads above the web root is after. Without one of these it is a wrong link (`/../img/a.png`), which some
// HTTP clients send as it stands.
const NEVER_CLIMB_RX = /\.\.(?:\\|%2f|%5c)|\/etc\/(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?$|\/etc\/(?:nginx|apache2|ssh|mysql)\/|\/proc\/(?:self\/|(?:version|cpuinfo|[0-9]+\/(?:environ|cmdline|maps))$)|\/run\/secrets\/|(?:win|boot)\.ini$/;
// Link previews and search engines fetch whatever address somebody posted.
const NEVER_PREVIEW_RX = /facebookexternalhit|slackbot|slack-imgproxy|kakaotalk-scrap|telegrambot|twitterbot|discordbot|linkedinbot|whatsapp|googlebot|bingbot|yeti\/|naverbot|daum|applebot/i;
// True when the `..` of a path lead above the web root. A `..` that stays inside it can come from a client that joins
// URLs badly.
function climbsOut(pl) {
  if (!pl.includes('..')) return false;
  let depth = 0;
  for (const s of pl.split(/[\/\\]|%2f|%5c/)) {
    if (s === '..') { if (--depth < 0) return true; } else if (s !== '' && s !== '.') depth++;
  }
  return false;
}
// Every pattern above needs one of these; one look for them is cheaper than all the patterns on an ordinary path.
const NEVER_HINT_RX = /\/\.|\.\.|\/id_|\.sql|wp-config|sftp-config|\/etc\/|\/proc\/|\.ini$|\/run\/|169\.254\.|metadata\.|credential|service[-_]?account|adminsdk/;
function neverPath(pl) {
  if (!NEVER_HINT_RX.test(pl)) return '';
  if (NEVER_ANYWHERE_RX.test(pl) || (NEVER_CLIMB_RX.test(pl) && climbsOut(pl))) return 'env';
  for (let i = 0; i < NEVER_FILES.length; i++) {
    if (NEVER_FILES[i][1].test(pl)) return NEVER_SHOWN_RX.test(pl) ? '' : NEVER_FILES[i][0];
  }
  return '';
}
const DECOY_KINDS = DECOY_SPEC.kinds;
const DECOY_WORLD = DECOY_SPEC.world;
const LEGACY_KINDS = { git: 'git_config', aws: 'aws_credentials', backup: 'env', actuator: 'actuator_env' };
const NOTICE_PREFIX = { env: '# ', aws_credentials: '# ', php: '// ', sql: '-- ' };
// Default User-Agent strings of public scanning tools (the tool names themselves, plus one well-known payload
// pattern). Observed and reported by default; refusing them is opt-in (`scannerUa: 'block'`).
const SCANNER_UAS = ['feroxbuster', 'gobuster', 'wpscan', 'whatweb', 'fuzz faster u fool', 'nikto', 'sqlmap', 'nuclei', 'dirbuster', 'wfuzz', 'masscan', 'zgrab', 'nmap scripting engine', '() { :;'];
const SCANNER_UA_RX = new RegExp(SCANNER_UAS.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'i');
// Explicit headless browser / automation framework User-Agents. Observed by default; refusing is opt-in (`headlessUa: 'block'`).
const HEADLESS_UAS = ['headlesschrome', 'playwright', 'puppeteer', 'selenium', 'phantomjs', 'chromedp', 'cypress', 'webdriver'];
const HEADLESS_UA_RX = new RegExp(HEADLESS_UAS.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'i');

export function mintHeadlessBypass(secret, nowSec = null) {
  const s = String(secret || '').trim();
  if (s.length < 16) throw new Error('bypassToken must be at least 16 characters');
  const ts = String(nowSec !== null && nowSec !== undefined ? Math.trunc(Number(nowSec)) : Math.floor(Date.now() / 1000));
  const key = crypto.createHash('sha256').update(s, 'utf8').digest();
  const mac = crypto.createHmac('sha256', key).update(`shield-bypass:${ts}`, 'utf8').digest('hex');
  return `v1.${ts}.${mac}`;
}

function verifyBypassToken(raw, digest, nowSec = null) {
  if (!digest || typeof raw !== 'string') return false;
  const got = raw.trim();
  if (got.length < 16 || got.length > 256) return false;
  if (got.startsWith('v1.')) {
    const parts = got.split('.');
    if (parts.length !== 3 || !/^\d{9,12}$/.test(parts[1]) || !/^[0-9a-f]{64}$/.test(parts[2])) return false;
    const now = nowSec !== null && nowSec !== undefined ? Math.trunc(Number(nowSec)) : Math.floor(Date.now() / 1000);
    if (Math.abs(now - Number(parts[1])) > 300) return false;
    const want = crypto.createHmac('sha256', digest).update(`shield-bypass:${parts[1]}`, 'utf8').digest();
    const gotBuf = Buffer.from(parts[2], 'hex');
    return gotBuf.length === want.length && crypto.timingSafeEqual(gotBuf, want);
  }
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(got, 'utf8').digest(), digest);
}
const SENSITIVE_QKEY_RX = /(?:^(?:code|state|nonce|sig|signature|auth|authorization|jwt|sid|session|key|apikey|api_key|pwd|passwd)$|token|secret|password|apikey|api_key)/i;
// E-mail addresses are compared in one canonical spelling (see canonicalEmail).
// Mailbox providers that deliver `name+anything@` to `name@` (sub-addressing, RFC 5233).
const SUBADDRESS_HOSTS = new Set('outlook.com hotmail.com live.com icloud.com me.com proton.me protonmail.com fastmail.com yahoo.com naver.com kakao.com daum.net'.split(' '));
// Characters typed or pasted in place of a full stop that Unicode NFKC does not already fold into one: ideographic
// full stop, hyphenation point, middle dot, katakana middle dot, Syriac supralinear and sublinear full stop.
const FULL_STOP_LOOKALIKES = /[\u3002\u2027\u00b7\u30fb\u0701\u0702]/g;

// Input bounds (identical in the Node.js, Python and Go engines). Every per-request string is cut to these
// lengths before any matching, so the cost of a request is bounded no matter what a client sends.
const MAX_PATH = 2048;
const MAX_UA = 512;
const MAX_AUTH = 4096;
const MAX_QUERY = 4096;
const MAX_EMAIL = 320;
const MAX_XFF = 1024;
const MAX_RESP_BYTES = 4 * 1024 * 1024;
const CANARY_SCAN_BYTES = 65536;
const CANARY_MAX_WINDOWS = 32;
const CANARY_MAX_CHECKS = 8; // candidates verified per request, over all headers, query and path together
const CANARY_MAX_HEADERS = 64;
const CANARY_MAX_PREFIXES = 256; // places per request where the canary prefix stands without a canary after it
const QUARANTINE_WIDE_56_AFTER = 8;  // quarantined /64s of one /56 after which the whole /56 is quarantined
const QUARANTINE_PER_SUBNET = 64;    // quarantines of one IPv4 /24, or of /64s in one IPv6 /48, at which the next one is not set (with quarantineWiden '48' the /48 is quarantined whole instead)
const CREDENTIAL_HEADER_RX = /auth|key|token|secret|passw|credential/;
const CANARY_STUFFED = '000000000000';   // stands for the nonce when a request was filled with look-alike tokens
// A planted canary: a value the operator stores where no honest client reads it (a made-up admin row, an unused
// entry of a secret store). It is a canary followed by its own name in hex, so every worker that shares the seed can
// say which one came back, without a table (the name is not readable in it). Kinds: k an API key, b a bearer token, s a session token, r a reset token.
const PLANTED_KINDS = { key: 'k', bearer: 'b', session: 's', reset: 'r' };
const PLANTED_LABEL_RX = /^[a-z0-9][a-z0-9_.-]{0,23}$/;
const PLANTED_TAIL_RX = /^(?:[0-9a-f]{2}){2,25}/;
const BASIC_RX = /^basic /i;
// A `.` or `..` segment (also when something follows a `;` in it), a doubled slash, a backslash, a control character,
// or one of them percent-encoded.
const UNSETTLED_PATH_RX = /\/\.{1,2}(?:[\/;]|$)|\/\/|\\|[\x00-\x1f\x7f]|%2f|%5c|%2e|%[01][0-9a-f]|%7f/;
const CONTROL_CHAR_RX = /[\x00-\x1f\x7f]/g;
const plainPath = (p) => p.slice(0, 120).replace(CONTROL_CHAR_RX, '?');
const ETAG_RX = /^[\x21-\x7e]{1,128}$/;

// True when the request was assembled by a web browser: it carries Sec-Fetch-Site or Origin in the form a browser
// writes them, or (`pageLoad`) Upgrade-Insecure-Requests: 1, which a browser sends with a page load, also to plain-http
// sites, where Sec-Fetch-Site is left out. A page — another site's, or the application's own script copying a value out
// of a link — can make a browser ask for any path and put a value into a URL, a cookie or a Basic credential, so such
// a request does not prove who wanted it. Requests from tools carry none of these headers.
// `pageLoad` is false where a page load cannot be the cause: a page cannot make a browser load a page with a
// credential header of its own choosing (other than Basic, through the address).
const SEC_FETCH_SITE_VALUES = new Set(['cross-site', 'same-origin', 'same-site', 'none']);
const ORIGIN_RX = /^(?:null|[a-z][a-z0-9+.-]{0,31}:\/\/[^\s\/]{1,255})$/i;
const firstValue = (v) => (typeof v === 'string' ? v : Array.isArray(v) && typeof v[0] === 'string' ? v[0] : '');
// The headers of a request as the engine reads them (lower-case name, one text per name), from whatever an
// application holds: a plain object (any letter case, a value or a list of values), a Fetch `Headers`, a `Map`, or a
// list of [name, value] pairs. null when it is none of these: "could not be read" is not "has no headers".
function plainHeaders(h) {
  if (h === null || typeof h !== 'object') return null;
  const out = {};
  let n = 0;
  const put = (k, v) => {
    if (typeof k !== 'string' || ++n > 256) return;
    const text = typeof v === 'string' ? v : Array.isArray(v) ? v.filter((x) => typeof x === 'string').join(', ') : typeof v === 'number' ? String(v) : null;
    if (text === null) return;
    const name = k.toLowerCase();
    out[name] = hasOwn(out, name) ? `${out[name]}, ${text}` : text;
  };
  if (Array.isArray(h)) {
    for (const pair of h) { if (!Array.isArray(pair) || pair.length < 2) return null; put(pair[0], pair[1]); }
  } else if (typeof h.forEach === 'function' && typeof h.get === 'function') {
    h.forEach((v, k) => put(k, v));
  } else {
    const proto = Object.getPrototypeOf(h);
    if (proto !== null && proto !== Object.prototype) return null;
    for (const k of Object.keys(h)) put(k, h[k]);
  }
  return out;
}
function sentByBrowser(headers, pageLoad = true) {
  const sfs = firstValue(headers['sec-fetch-site']);
  if (sfs && SEC_FETCH_SITE_VALUES.has(sfs.trim().toLowerCase())) return true;
  const origin = firstValue(headers.origin);
  if (origin && origin.length <= 300 && ORIGIN_RX.test(origin.trim())) return true;
  return pageLoad && firstValue(headers['upgrade-insecure-requests']).trim() === '1';
}
// A few words that say how a request was put together, for a report: the kind of Accept it carries (`ac:html`,
// `ac:json`, `ac:any`, `ac:other`), whether it has Accept-Language (`al`), fetch metadata of a browser (`sf`, or
// `sf:xsite` for a request from another site or for a part of a page: an image, a script), client hints (`ch`), and
// whether an Authorization header (`au`) or a Cookie header (`ck`) is present.
// The words come from this fixed list, joined by `|`. No value of a header is part of it.
const PAGE_PART_DESTS = new Set(['image', 'img', 'script', 'style', 'font', 'audio', 'video', 'track', 'embed', 'object']);
function headerShape(headers) {
  const bits = [];
  const ac = firstValue(headers.accept).slice(0, 512).toLowerCase();
  if (ac.includes('text/html')) bits.push('ac:html');
  else if (ac.includes('application/json')) bits.push('ac:json');
  else if (ac.includes('*/*')) bits.push('ac:any');
  else if (ac) bits.push('ac:other');
  if (headers['accept-language'] !== undefined) bits.push('al');
  const site = headers['sec-fetch-site'];
  const dest = headers['sec-fetch-dest'];
  if (site !== undefined || dest !== undefined || headers['sec-fetch-mode'] !== undefined || headers['sec-fetch-user'] !== undefined) {
    bits.push(firstValue(site).trim().toLowerCase() === 'cross-site' || PAGE_PART_DESTS.has(firstValue(dest).trim().toLowerCase()) ? 'sf:xsite' : 'sf');
  }
  if (headers['sec-ch-ua'] !== undefined || headers['sec-ch-ua-mobile'] !== undefined || headers['sec-ch-ua-platform'] !== undefined) bits.push('ch');
  if (headers.authorization !== undefined) bits.push('au');
  if (headers.cookie !== undefined) bits.push('ck');
  return bits.join('|');
}
const CDN_MARKER_HEADERS = ['cf-ray', 'cf-connecting-ip', 'cdn-loop', 'x-amz-cf-id', 'x-vercel-id', 'fastly-client-ip', 'true-client-ip', 'x-azure-fdid', 'x-akamai-edgescape'];

// Server-pushed rules are refused when they are generic enough to match ordinary traffic.
const BENIGN_UAS = [
  'mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0',
  'mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15',
  'mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0',
  'mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1',
  'mozilla/5.0 (linux; android 14; sm-s928n) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 samsungbrowser/27.0',
  'mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)',
  'mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
  'mozilla/5.0 (compatible; yeti/1.1; +https://naver.me/spd)',
  'stripe/1.0 (+https://stripe.com/docs/webhooks)',
  'mozilla/5.0+(compatible; uptimerobot/2.0; http://www.uptimerobot.com/)',
  'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
  'slackbot-linkexpanding 1.0 (+https://api.slack.com/robots)',
  'kube-probe/1.31', 'elb-healthchecker/2.0', 'googlehc/1.0',
];
const BENIGN_PATHS = [
  '/', '/index.html', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/manifest.json', '/api/', '/static/', '/assets/',
  '/_next/', '/public/', '/images/', '/css/', '/js/', '/health', '/healthz', '/login', '/logout', '/signup', '/auth/',
  '/oauth/', '/webhook', '/webhooks/', '/graphql', '/.well-known/', '/admin/', '/app/', '/docs/', '/v1/', '/v2/',
  // routes most applications have
  '/home', '/about', '/contact', '/pricing', '/blog/', '/search', '/products/', '/product/', '/cart', '/checkout',
  '/orders/', '/account/', '/accounts/', '/profile', '/settings', '/dashboard', '/users/', '/user/', '/register',
  '/password/', '/media/', '/uploads/', '/files/', '/download/', '/img/', '/fonts/', '/dist/', '/build/', '/v3/',
];
// Folders nearly every application serves from. A path rule inside one of them must name at least four characters
// of what follows, so that a rule cannot cover a whole folder with one or two letters.
const BENIGN_DIRS = BENIGN_PATHS.filter((p) => p.length > 1 && p.endsWith('/'));
const BENIGN_UAS_FOLDED = BENIGN_UAS.map((u) => u.replace(/[0-9]+/g, '0'));
const BENIGN_PATHS_BARE = new Set(BENIGN_PATHS.map((p) => (p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p)));
function underBenignDir(v) {
  for (const d of BENIGN_DIRS) {
    if (!v.startsWith(d)) continue;
    let rest = v.slice(d.length);
    // one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
    const cut = rest.indexOf('/');
    if (cut >= 0 && cut <= 3) rest = rest.slice(cut + 1);
    rest = rest.replace(/\/+$/, '');
    // ... and so is a common route below it (`/api/login`, `/app/settings`)
    if (rest.length < 4 || BENIGN_PATHS_BARE.has(`/${rest}`)) return true;
  }
  return false;
}

export function ruleIsTooBroad(kind, value) {
  const v = String(value || '').toLowerCase();
  if (kind === 'ua') {
    if (v.length < 4 || v.length > 128 || BENIGN_UAS.some((u) => u.includes(v))) return true;
    // The same test with every run of digits folded to one: a rule that names a browser by a version number
    // (`chrome/14`) matches ordinary traffic as much as one that names the browser.
    const folded = v.replace(/[0-9]+/g, '0');
    return BENIGN_UAS_FOLDED.some((u) => u.includes(folded));
  }
  if (kind === 'prefix') return v.length < 4 || v.length > 256 || !v.startsWith('/') || BENIGN_PATHS.some((p) => p.startsWith(v)) || underBenignDir(v);
  if (kind === 'decoy') {
    if (v.length < 2 || v.length > 256 || !v.startsWith('/')) return true;
    const bare = v.length > 1 && v.endsWith('/') ? v.slice(0, -1) : v;
    return BENIGN_PATHS.includes(v) || BENIGN_PATHS_BARE.has(bare) || underBenignDir(v);
  }
  return true;
}

// What a path looks like, without what it says. Segments that read like a dictionary word of a URL scheme
// (`wp-login.php`, `.env`, `api`) are kept — that is what attack probes consist of; anything else (tokens, ids,
// e-mail addresses, file names, non-ASCII text) is replaced with `~<length>`. With `words = false` every segment is.
const PATH_WORD_RX = /^\.?[a-z][a-z0-9._-]{0,23}$/;
export function shapePath(path, words = true) {
  const segs = String(path || '/').slice(0, 512).split('/');
  const out = [];
  for (let k = 0; k < segs.length && k < 12; k++) {
    const seg = segs[k];
    if (!seg) { out.push(''); continue; }
    let digits = 0;
    for (let j = 0; j < seg.length; j++) { const c = seg.charCodeAt(j); if (c >= 48 && c <= 57) digits++; }
    out.push(words && digits <= 3 && PATH_WORD_RX.test(seg) ? seg : `~${seg.length}`);
  }
  return out.join('/').slice(0, 180) || '/';
}

// One spelling per mailbox, so that a blocklist entry matches however the address was typed:
// Unicode NFKC (full-width letters, `＠`, `．` become ASCII), look-alike full stops, no white space, lower case;
// dots around the host removed; `+tag` dropped where the provider ignores it; Gmail's dots dropped and
// googlemail.com read as gmail.com. Bounded: only the first MAX_EMAIL characters are examined.
export function canonicalEmail(address) {
  const typed = (address ? String(address) : '').slice(0, MAX_EMAIL * 4);
  const text = typed.normalize('NFKC').trim().slice(0, MAX_EMAIL).replace(FULL_STOP_LOOKALIKES, '.').replace(/\s/g, '').toLowerCase();
  const split = text.lastIndexOf('@');
  if (split === -1) return text;
  let mailbox = text.substring(0, split);
  let from = split + 1;
  let to = text.length;
  while (from < to && text[from] === '.') from++;
  while (to > from && text[to - 1] === '.') to--;
  let host = text.substring(from, to);
  const gmail = host === 'gmail.com' || host === 'googlemail.com';
  const tag = mailbox.indexOf('+');
  if (tag !== -1 && (gmail || SUBADDRESS_HOSTS.has(host))) mailbox = mailbox.substring(0, tag);
  if (gmail) {
    mailbox = mailbox.split('.').join('');
    host = 'gmail.com';
  }
  return mailbox + '@' + host;
}

// SHA-256 of the canonical spelling, as lower-case hex: the form in which addresses appear in a blocklist.
export function emailHash(address) {
  return crypto.createHash('sha256').update(canonicalEmail(address)).digest('hex');
}

function cleanIp(raw) {
  if (!raw) return '';
  let s = String(raw);
  if (s.length > 256) s = s.slice(0, 256);
  s = s.split(',')[0].trim();
  if (s.startsWith('[') && s.includes(']')) s = s.slice(1, s.indexOf(']'));
  else if (s.includes('.') && s.indexOf(':') >= 0 && s.indexOf(':') === s.lastIndexOf(':')) s = s.split(':')[0];
  const zone = s.indexOf('%');
  if (zone > 0) {
    if (s.indexOf(':') < 0) return ''; // a zone identifier exists only on IPv6 addresses
    s = s.slice(0, zone);
  }
  if (s.indexOf(':') < 0) return net.isIPv4(s) ? s : '';
  if (!net.isIPv6(s)) return '';
  // IPv6 is compared in canonical form (RFC 5952), exactly as the Python and Go engines do; an IPv4-mapped
  // address is its IPv4 address however it is spelled.
  const big = ipv6ToBig(s.toLowerCase());
  if (big === null) return '';
  if ((big >> 32n) === 0xffffn) {
    const v = Number(big & 0xffffffffn);
    return `${v >>> 24}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`;
  }
  return bigToIpv6(big);
}

function bigToIpv6(big) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((big >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1; let bestLen = 0; let curStart = -1; let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (g[i] === 0) {
      if (curStart < 0) { curStart = i; curLen = 0; }
      curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else curStart = -1;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

function isProtectedIp(ip) {
  if (!ip) return true;
  if (ip === '127.0.0.1' || ip === '::1' || ip === '0.0.0.0' || ip === '::') return true;
  if (ip.startsWith('10.') || ip.startsWith('127.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)) return true;
  if (ip.indexOf(':') >= 0) return /^(?:f[cd]|fe[89ab]|ff)/.test(ip);
  return /^(?:22[4-9]|23\d)\./.test(ip);
}

// The name an address is quarantined under. A client in global unicast IPv6 space (2000::/3) holds a whole /64, so
// the quarantine names that network: `2001:db8:1:2::/64`. A Teredo address (2001:0::/32) stands for one IPv4 client
// and is named by itself, like every IPv4 address and every IPv6 address outside 2000::/3.
function quarantineKey(ip) {
  const c = ip.charCodeAt(0);
  if ((c !== 50 && c !== 51) || ip.charCodeAt(4) !== 58) return ip; // canonical text: four hex digits, the first 2 or 3
  // The first four groups of the canonical text (see cleanIp). With the last four at zero, the longest run of
  // zero groups is the one at the end, so the network is those groups without their trailing zeros, then `::`.
  const g = [];
  let at = 0;
  while (g.length < 4) {
    const colon = ip.indexOf(':', at);
    if (colon <= at) { // `::` among the first four groups: counted out the long way
      const big = ipv6ToBig(ip);
      return big === null || (big >> 96n) === 0x20010000n ? ip : `${bigToIpv6((big >> 64n) << 64n)}/64`;
    }
    g.push(ip.slice(at, colon));
    at = colon + 1;
  }
  if (g[0] === '2001' && g[1] === '0') return ip;
  let n = 4;
  while (g[n - 1] === '0') n--;
  return `${g.slice(0, n).join(':')}::/64`;
}

// What the quarantines of one neighbourhood are counted under: the /24 of an IPv4 address, the /48 of a quarantined
// IPv6 /64. '' for a name that is not counted.
function quarantineSubnet(key) {
  if (key.indexOf(':') < 0) return key.slice(0, key.lastIndexOf('.') + 1);
  if (!key.endsWith('/64')) return '';
  const big = ipv6ToBig(key.slice(0, -3));
  return big === null ? '' : `${(big >> 80n).toString(16)}/48`;
}

// The two wider names a client that holds more than one /64 can be quarantined under, written the way a /64 name is:
// the /56 (`2001:db8:1:200::/56`) and the /48 (`2001:db8:1::/48`) around the /64 named `key`. Returns [/56, /48], or
// null when `key` is not the name of a /64.
function quarantineWide(key) {
  if (!key.endsWith('::/64')) return null;
  const g = key.slice(0, -5).split(':'); // the groups up to the last one that is not zero (at most four)
  if (g.length > 4) return null;
  while (g.length < 4) g.push('0');
  const name = (groups, bits) => {
    let n = groups.length;
    while (n > 0 && groups[n - 1] === '0') n--;
    return `${groups.slice(0, n).join(':')}::/${bits}`;
  };
  const top = parseInt(g[3], 16) & 0xff00;
  return [name([g[0], g[1], g[2], top.toString(16)], 56), name([g[0], g[1], g[2]], 48)];
}

function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return p.length === 4 ? (((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0) : null;
}

function ipv6ToBig(ip) {
  let s = ip;
  const dot = s.lastIndexOf('.');
  if (dot >= 0) {
    const cut = s.lastIndexOf(':');
    const v4 = ipv4ToInt(s.slice(cut + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, cut + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || head.length + tail.length + fill !== 8) return null;
  let out = 0n;
  for (const g of [...head, ...Array(fill).fill('0'), ...tail]) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    out = (out << 16n) | BigInt(parseInt(g, 16));
  }
  return out;
}

// ---- sign-up risk (see Shield.signupRisk) ---------------------------------------------------------------------------
// The same rules, in the same order, in every engine: tests/signup_vectors.json is run by all five. Text is looked at
// as ASCII characters, one at a time and without a pattern, so the work is bounded by the lengths below.
const SIGNUP_MAX_TEXT = 200; // characters of a name or an organisation that are looked at (an e-mail: MAX_EMAIL)
const SIGNUP_MAX_ENTRIES = 4096; // networks, and counters, remembered at a time; the oldest goes first
const SIGNUP_WINDOW_S = 86400; // how long a sign-up is remembered
const SIGNUP_STAMP_S = 6 * 3600; // a time this close to now is a stamp made for this sign-up
const SIGNUP_OLD_STAMP_S = 30 * 86400; // further away than this a number of 10 or 13 digits is not read as a time
const SIGNUP_MAX_COUNTERS = 4; // counters of one mailbox that are looked at
// Words that say what is being tested. Left out on purpose, because people and organisations are called so or write so:
// test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also somebody's initials.
const SIGNUP_WORDS = new Set(['privesc']);
const SIGNUP_ROLES = new Set(['victim', 'attacker']); // count only with a number after them
const isDigit = (c) => c >= '0' && c <= '9';
const isUpper = (c) => c >= 'A' && c <= 'Z';
const isLower = (c) => c >= 'a' && c <= 'z';
const isLetter = (c) => isUpper(c) || isLower(c);

// The first `limit` characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so that it still
// belongs to its word, and any other character a space. '' for anything that is not a string.
function signupText(value, limit) {
  if (typeof value !== 'string') return '';
  let out = '';
  for (const ch of value.slice(0, limit * 2)) {
    const c = ch.codePointAt(0);
    out += c < 0x80 ? ch : c >= 0xc0 && c <= 0x23f ? 'z' : ' ';
    if (out.length === limit) break;
  }
  return out;
}

// Every run of digits in `text`, whole.
function signupRuns(text) {
  const out = [];
  let start = -1;
  for (let i = 0; i <= text.length; i++) {
    if (i < text.length && isDigit(text[i])) { if (start < 0) start = i; } else if (start >= 0) { out.push(text.slice(start, i)); start = -1; }
  }
  return out;
}

// True for a run of 5 to 8 digits that people write for other reasons than counting: a repeated group (88888, 2525,
// 606606), a sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a year (a
// student number).
function signupOrdinary(d) {
  const n = d.length;
  for (let p = 1; p <= n >> 1; p++) if (d.slice(p) === d.slice(0, n - p)) return true;
  const step = (i) => (d.charCodeAt(i) - d.charCodeAt(i - 1) + 10) % 10;
  if (step(1) === 1 || step(1) === 9) {
    let i = 2;
    while (i < n && step(i) === step(1)) i++;
    if (i === n) return true;
  }
  const month = (x) => x >= '01' && x <= '12';
  const day = (x) => x >= '01' && x <= '31';
  const year = (x) => x === '19' || x === '20';
  const a = d.slice(0, 2);
  const b = d.slice(2, 4);
  const c = d.slice(4, 6);
  if (n === 6) return (month(b) && (day(c) || day(a))) || (month(a) && day(b)) || (year(a) && month(c));
  if (n >= 7 && year(a)) return true;
  return n === 8 && year(c) && ((month(a) && day(b)) || (day(a) && month(b)));
}

// Letters and digits only, lower case.
function signupPlain(text) {
  let out = '';
  for (const c of text) if (isLetter(c) || isDigit(c)) out += c;
  return out.toLowerCase();
}

// What in `text` is test wording: '' for one of the words above, the number for a role with a number (added to `out`).
// A whole word counts. A word ends where the letters end, or where a new
// one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such parts are also read together (PrivEsc).
function signupWording(text, out) {
  const n = text.length;
  let i = 0;
  while (i < n) {
    if (!isLetter(text[i])) { i++; continue; }
    const cuts = [i];
    let e = i + 1;
    while (e < n && isLetter(text[e])) {
      if (isUpper(text[e]) && (isLower(text[e - 1]) || (e + 1 < n && isLower(text[e + 1])))) cuts.push(e);
      e++;
    }
    cuts.push(e);
    const at = e < n && isDigit(text[e]) ? e : e + 1;
    const number = at < n && isDigit(text[at]) ? signupRuns(text.slice(at))[0] : '';
    const hit = (from, to) => {
      const part = text.slice(from, to).toLowerCase();
      if (SIGNUP_WORDS.has(part)) out.add('');
      else if (number && to === e && SIGNUP_ROLES.has(part)) out.add(number);
    };
    hit(i, e);
    for (let k = 0; k + 1 < cuts.length; k++) {
      hit(cuts[k], cuts[k + 1]);
      if (k + 2 < cuts.length) hit(cuts[k], cuts[k + 2]);
    }
    i = e;
  }
  return out;
}

// `text` without the characters U+0000 to U+0020 at both ends.
function signupTrim(text) {
  let a = 0;
  let b = text.length;
  while (a < b && text[a] <= ' ') a++;
  while (b > a && text[b - 1] <= ' ') b--;
  return text.slice(a, b);
}

// One person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one text. Letters
// outside ASCII stay as they are: that is the same in every engine.
function signupMailbox(email) {
  const typed = signupTrim(Array.from(email.slice(0, MAX_EMAIL * 2)).slice(0, MAX_EMAIL).join(''));
  const at = typed.lastIndexOf('@');
  return (typed.slice(0, at).split('+', 1)[0].split('.').join('') + typed.slice(at)).replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// The address as text for the parser. '' when it holds anything but printable ASCII.
function signupIp(ip) {
  const s = typeof ip === 'string' ? signupTrim(ip.slice(0, 256)) : '';
  return /^[ -~]*$/.test(s) ? s : '';
}

// Notes that the mailbox `me` was seen under `key`, and returns how many other mailboxes were within the window
// (counted up to `keep`, the number of latest mailboxes that are kept).
function signupOthers(table, key, me, now, keep) {
  const others = (table.get(key) || []).filter((e) => e[0] !== me && Math.abs(now - e[1]) < SIGNUP_WINDOW_S);
  table.delete(key);
  for (const [k, seen] of table) {
    if (table.size < SIGNUP_MAX_ENTRIES && Math.abs(now - seen[0][1]) < SIGNUP_WINDOW_S) break;
    table.delete(k);
  }
  table.set(key, [[me, now], ...others.slice(0, keep - 1)]);
  return others.length;
}

// O(1)-per-prefix-length address set: exact addresses in a Set, IPv4 CIDRs bucketed by prefix length (at most
// 33 hash lookups per query however many ranges are loaded), IPv6 CIDRs in a short list.
class IpSet {
  constructor() {
    this.exact = new Set();
    this.v4 = new Map();
    this.v6 = [];
    this.cidrCount = 0;
  }

  get size() { return this.exact.size + this.cidrCount; }

  add(spec, { minV4 = 0, minV6 = 0, skipProtected = false } = {}) {
    const raw = String(spec || '').trim().slice(0, 64);
    if (!raw) return false;
    const slash = raw.indexOf('/');
    const ip = cleanIp(slash >= 0 ? raw.slice(0, slash) : raw);
    if (!ip || (skipProtected && isProtectedIp(ip))) return false;
    if (slash < 0) { this.exact.add(ip); return true; }
    const bitsStr = raw.slice(slash + 1);
    if (!/^\d{1,3}$/.test(bitsStr)) return false;
    const bits = Number(bitsStr);
    if (net.isIPv4(ip)) {
      if (bits > 32 || bits < minV4) return false;
      const mask = bits === 0 ? 0 : (bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0);
      let bucket = this.v4.get(bits);
      if (!bucket) { bucket = { mask, nets: new Set() }; this.v4.set(bits, bucket); }
      bucket.nets.add((ipv4ToInt(ip) & mask) >>> 0);
    } else {
      if (bits > 128 || bits < minV6) return false;
      const big = ipv6ToBig(ip);
      if (big === null) return false;
      // A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
      if (skipProtected && (big >> 125n) !== 1n) return false;
      const shift = BigInt(128 - bits);
      this.v6.push({ net: big >> shift, shift });
    }
    this.cidrCount++;
    return true;
  }

  has(ip) {
    if (!ip) return false;
    if (this.exact.has(ip)) return true;
    if (this.cidrCount === 0) return false;
    if (ip.indexOf(':') < 0) {
      if (this.v4.size === 0) return false;
      const n = ipv4ToInt(ip);
      for (const b of this.v4.values()) if (b.nets.has((n & b.mask) >>> 0)) return true;
      return false;
    }
    if (this.v6.length === 0) return false;
    const big = ipv6ToBig(ip);
    if (big === null) return false;
    return this.v6.some((c) => (big >> c.shift) === c.net);
  }
}

function buildIpSet(list, opts) {
  const set = new IpSet();
  for (const item of Array.isArray(list) ? list.slice(0, 4096) : []) set.add(item, opts);
  return set;
}

// ---- Known crawlers ------------------------------------------------------------------------------------------------
// Search engines, link-preview fetchers and AI crawlers are recognised by the address a request comes from, never by
// its User-Agent. CRAWLER_SPEC is a snapshot of the ranges each operator publishes (`src` says where; `ops` holds,
// per operator, its id, the number of published entries and the merged ranges; `dns` holds the reverse-DNS rules of the
// operators that document a reverse-then-forward lookup, `rented` and `sld` the domains that cannot be given as a
// crawler domain). It is rebuilt by tools/gen_crawlers.py and the same text is
// embedded in the Node.js, Python and Go engines. A request from one of these addresses is never refused,
// quarantined or answered with a decoy: the rule that matched is reported (`crawler_pass`) and the request goes on
// to the application. Nothing here makes a network call unless refreshCrawlerRanges() is called or DNS
// verification is switched on.
const CRAWLER_SPEC = JSON.parse("{\"date\":\"2026-12-14\",\"ops\":[[\"googlebot\",317,\"34.22.85.0/27 34.64.82.64/28 34.65.242.112/28 34.80.50.80/28 34.88.194.0/28 34.89.10.80/28 34.89.198.80/28 34.96.162.48/28 34.100.182.96/28 34.101.50.144/28 34.118.66.0/28 34.118.254.0/28 34.126.178.96/28 34.146.150.144/28 34.147.110.144/28 34.151.74.144/28 34.152.50.64/28 34.154.114.144/28 34.155.98.32/28 34.165.18.176/28 34.175.160.64/28 34.176.130.16/28 35.247.243.240/28 66.249.64.0/23 66.249.66.0/24 66.249.67.0/26 66.249.67.64/27 66.249.68.0/22 66.249.72.0/22 66.249.76.0/23 66.249.78.0/24 66.249.79.0/26 66.249.79.64/27 66.249.79.128/25 192.178.4.0/24 192.178.5.0/27 192.178.6.0/23 2001:4860:4801:2::/64 2001:4860:4801:c::/64 2001:4860:4801:f::/64 2001:4860:4801:10::/60 2001:4860:4801:20::/59 2001:4860:4801:40::/61 2001:4860:4801:48::/62 2001:4860:4801:4c::/63 2001:4860:4801:4e::/64 2001:4860:4801:50::/61 2001:4860:4801:58::/63 2001:4860:4801:60::/59 2001:4860:4801:80::/61 2001:4860:4801:88::/64 2001:4860:4801:90::/61 2001:4860:4801:a0::/61 2001:4860:4801:a8::/62 2001:4860:4801:ac::/63 2001:4860:4801:ae::/64 2001:4860:4801:b0::/62 2001:4860:4801:b4::/63 2001:4860:4801:b6::/64\"],[\"google-special\",272,\"66.249.87.0/24 66.249.89.0/24 66.249.90.0/23 66.249.92.0/24 72.14.199.0/24 74.125.148.0/23 74.125.150.0/25 74.125.150.128/26 74.125.150.192/27 74.125.151.0/24 74.125.216.0/22 108.177.2.0/24 192.178.16.0/24 192.178.17.0/27 209.85.238.0/24 2001:4860:4801:2008::/64 2001:4860:4801:200c::/63 2001:4860:4801:2010::/60 2001:4860:4801:2020::/59 2001:4860:4801:2040::/61 2001:4860:4801:2048::/62 2001:4860:4801:204c::/63 2001:4860:4801:204e::/64 2001:4860:4801:2050::/62 2001:4860:4801:2054::/63 2001:4860:4801:2056::/64 2001:4860:4801:2060::/59 2001:4860:4801:2080::/61 2001:4860:4801:2088::/64 2001:4860:4801:2090::/61 2001:4860:4801:20a0::/62 2001:4860:4801:20a4::/63 2001:4860:4801:20a6::/64 2001:4860:4801:20b0::/62 2001:4860:4801:20b4::/63 2001:4860:4801:20b6::/64\"],[\"google-fetchers\",504,\"64.233.172.0/23 66.102.6.0/23 66.102.8.0/23 66.249.80.0/22 66.249.84.0/24 66.249.85.0/25 66.249.85.128/26 66.249.88.0/24 66.249.93.0/24 74.125.208.0/24 74.125.209.0/25 74.125.209.128/26 74.125.209.192/27 74.125.210.0/24 74.125.211.0/25 74.125.212.0/24 74.125.213.0/25 74.125.214.0/23 142.250.32.0/24 142.250.33.0/25 142.250.33.128/27 172.253.180.0/26 172.253.180.64/27 172.253.181.0/24 172.253.182.0/25 172.253.182.128/27 172.253.183.0/24 192.178.8.0/25 192.178.8.128/27 192.178.9.0/24 192.178.10.0/25 192.178.10.128/27 192.178.11.0/24 192.178.12.0/25 192.178.12.128/26 192.178.12.192/27 192.178.13.0/24 192.178.14.0/27 192.178.15.0/24 2001:4860:4801:4004::/64 2001:4860:4801:4008::/63 2001:4860:4801:400f::/64 2001:4860:4801:4010::/64 2001:4860:4801:4015::/64 2001:4860:4801:4016::/63 2001:4860:4801:4018::/64 2001:4860:4801:401a::/63 2001:4860:4801:401c::/64 2001:4860:4801:4020::/61 2001:4860:4801:4028::/62 2001:4860:4801:4030::/60 2001:4860:4801:4040::/59 2001:4860:4801:4060::/61 2001:4860:4801:4068::/62 2001:4860:4801:406c::/63 2001:4860:4801:406e::/64 2001:4860:4801:4070::/60 2001:4860:4801:4080::/61 2001:4860:4801:4088::/62 2001:4860:4801:4090::/62 2001:4860:4801:4094::/63 2001:4860:4801:4096::/64 2001:4860:4801:40a0::/62 2001:4860:4801:40a4::/64 2001:4860:4801:40b0::/61 2001:4860:4801:40b8::/63 2001:4860:4801:40ba::/64 2001:4860:4801:40c0::/62 2001:4860:4801:40c4::/63 2001:4860:4801:40c6::/64 2001:4860:4801:40d0::/60 2001:4860:4801:40e0::/62 2001:4860:4801:40f0::/60 2001:4860:4801:4100::/61 2001:4860:4801:4110::/62 2001:4860:4801:4114::/64 2001:4860:4801:4120::/60 2001:4860:4801:4130::/62 2001:4860:4801:4134::/63 2001:4860:4801:4136::/64 2001:4860:4801:4140::/61 2001:4860:4801:4150::/61 2001:4860:4801:4158::/62 2001:4860:4801:415c::/63 2001:4860:4801:415e::/64 2001:4860:4801:4160::/61 2001:4860:4801:4168::/62\"],[\"google-agents\",20,\"74.125.232.0/25 136.121.16.0/24 136.121.24.0/21 136.121.40.0/21 136.122.0.0/16 2001:4860:c::/121\"],[\"bingbot\",29,\"13.66.139.0/24 13.66.144.0/24 13.67.10.16/28 13.69.66.240/28 13.71.172.224/28 20.15.133.160/27 20.36.108.32/28 20.43.120.16/28 20.74.197.0/28 20.79.107.240/28 20.125.163.80/28 40.77.139.0/25 40.77.167.0/24 40.77.177.0/24 40.77.178.0/23 40.77.188.0/22 40.77.202.0/24 40.79.131.208/28 40.79.186.176/28 51.105.67.0/28 52.130.224.112/28 52.167.144.0/24 52.231.148.0/28 65.55.210.0/24 139.217.52.0/28 157.55.39.0/24 191.233.204.224/28 199.30.24.0/23 207.46.13.0/24\"],[\"applebot\",24,\"17.166.20.0/22 17.166.24.0/23 17.166.150.0/23 17.166.152.0/22 17.166.192.48/28 17.166.232.0/22 17.166.236.0/23 17.166.240.48/28 17.166.248.48/28 17.241.193.160/27 17.241.200.160/27 17.241.208.160/27\"],[\"gptbot\",18,\"4.227.36.0/25 20.125.66.80/28 20.171.206.0/23 52.230.152.0/24 74.7.175.128/25 74.7.227.0/24 74.7.228.0/25 74.7.230.0/25 74.7.241.0/24 74.7.242.0/25 74.7.243.128/25 74.7.244.0/25 132.196.86.0/24 172.182.202.0/25 172.182.207.0/25\"],[\"oai-searchbot\",39,\"4.227.36.0/25 13.66.216.176/28 20.14.99.96/28 20.25.151.224/28 20.42.10.176/28 20.168.18.32/28 20.169.6.224/28 20.169.7.48/28 20.169.77.0/25 20.171.53.224/28 20.171.123.64/28 23.102.145.48/28 40.67.175.0/25 40.90.214.16/28 51.8.102.0/24 74.7.175.128/25 74.7.228.0/23 74.7.230.0/25 74.7.241.128/25 74.7.242.128/25 74.7.243.0/25 74.7.244.0/25 104.210.140.128/28 135.234.64.0/24 172.182.193.80/28 172.182.193.224/28 172.182.194.32/28 172.182.194.144/28 172.182.195.48/28 172.182.209.208/28 172.182.211.192/28 172.182.213.192/28 172.182.224.0/28 172.203.190.80/28 172.203.190.112/28 172.203.190.128/28\"],[\"chatgpt-user\",364,\"4.151.71.176/28 4.151.119.48/28 4.184.61.192/28 4.189.118.208/28 4.189.119.48/28 4.193.45.192/28 4.197.22.112/28 4.197.64.0/27 4.197.64.48/28 4.197.64.64/28 4.197.115.112/28 4.201.52.48/28 4.201.58.144/28 4.201.67.32/28 4.201.102.32/27 4.201.102.96/28 4.201.232.64/28 4.205.27.128/28 4.205.128.176/28 4.218.24.64/28 4.226.200.16/28 4.226.226.32/28 4.228.101.112/28 4.232.94.208/28 9.129.0.0/16 9.160.34.144/28 9.160.36.16/28 9.160.96.16/28 9.160.107.48/28 9.160.107.112/28 9.160.128.16/28 9.160.128.64/28 9.160.163.128/28 9.163.101.48/28 9.205.8.48/28 9.205.8.64/28 9.205.25.128/28 9.205.30.128/27 9.205.30.176/28 9.205.93.224/27 9.205.94.0/28 9.205.94.144/28 9.205.128.32/27 9.223.181.208/28 9.234.96.192/28 9.234.97.96/28 13.65.138.112/28 13.67.72.16/28 13.71.2.208/28 13.76.32.208/28 13.76.116.80/28 13.78.76.112/28 13.83.167.128/28 13.83.237.176/28 20.15.237.208/28 20.17.108.192/28 20.24.18.144/28 20.24.189.176/28 20.41.226.160/28 20.45.178.144/28 20.52.118.0/28 20.55.229.144/28 20.56.38.160/28 20.57.199.192/28 20.59.229.32/28 20.63.180.96/28 20.63.221.64/28 20.65.156.80/28 20.65.170.144/28 20.68.151.224/28 20.70.48.32/28 20.78.100.240/28 20.78.130.48/28 20.78.132.48/28 20.78.197.96/28 20.80.77.144/28 20.83.39.160/28 20.83.243.176/28 20.89.220.64/28 20.98.18.80/28 20.102.212.144/28 20.113.211.112/28 20.113.225.112/28 20.118.254.192/26 20.125.112.224/28 20.125.144.144/28 20.161.75.208/28 20.165.109.32/28 20.168.7.192/28 20.169.73.32/28 20.169.73.64/28 20.169.78.48/28 20.169.78.64/28 20.169.78.128/28 20.169.78.160/28 20.169.78.192/28 20.169.86.224/27 20.169.118.16/28 20.170.184.16/28 20.170.184.32/27 20.170.184.64/27 20.172.29.32/28 20.189.206.112/28 20.192.5.176/28 20.194.1.0/28 20.195.206.224/28 20.196.92.176/28 20.196.213.160/28 20.197.251.144/28 20.199.211.160/28 20.199.242.0/28 20.199.243.192/28 20.200.212.240/28 20.203.190.208/28 20.204.112.64/28 20.206.101.192/28 20.206.103.80/28 20.208.196.80/28 20.210.211.192/28 20.212.62.208/28 20.215.187.208/28 20.215.219.128/28 20.215.219.160/28 20.215.219.208/28 20.218.30.240/28 20.218.31.128/28 20.218.47.192/26 20.219.29.208/28 20.219.30.112/28 20.219.71.192/28 20.219.161.192/28 20.219.184.96/28 20.221.78.80/28 20.222.28.96/28 20.222.36.192/28 20.222.59.224/28 20.226.108.176/28 20.227.140.32/28 20.228.106.176/28 20.235.87.224/28 20.235.167.48/28 20.249.63.208/28 20.250.6.128/28 20.250.136.64/28 20.254.201.208/28 23.98.142.176/28 23.98.186.64/28 23.98.186.96/28 23.98.186.176/28 23.98.186.192/28 23.101.217.176/28 23.102.140.144/28 23.102.141.32/28 40.67.164.144/28 40.74.200.208/28 40.74.202.80/28 40.81.67.96/28 40.81.234.144/28 40.84.221.208/28 40.84.221.224/28 40.116.73.208/28 40.119.36.240/28 40.124.155.160/28 40.124.161.0/28 40.124.164.32/28 40.124.218.208/28 40.124.218.224/28 40.124.227.208/28 40.124.234.176/28 40.124.249.160/27 48.210.238.0/28 48.215.128.176/28 48.215.128.192/28 48.221.40.176/28 48.221.184.80/28 48.221.184.96/28 51.8.155.48/28 51.8.155.112/28 51.57.0.96/28 51.57.158.96/27 51.57.158.128/27 51.57.163.16/28 51.57.163.32/28 51.59.24.64/27 51.59.48.80/28 51.107.73.176/28 51.116.2.80/28 51.116.221.96/28 51.142.84.16/28 52.141.1.0/28 52.141.1.208/28 52.141.20.16/28 52.147.52.144/28 52.148.4.16/28 52.148.129.32/28 52.156.77.144/28 52.159.227.32/28 52.159.249.96/28 52.161.49.96/28 52.165.212.48/28 52.172.129.160/28 52.173.219.96/27 52.173.221.16/28 52.173.221.176/28 52.173.221.208/28 52.173.234.16/28 52.173.234.80/28 52.173.235.0/28 52.176.139.64/28 52.183.217.240/28 52.190.137.16/28 52.190.137.144/28 52.190.139.48/28 52.190.142.64/28 52.190.190.16/28 52.190.251.112/28 52.225.75.208/28 52.231.30.48/28 52.231.34.176/28 52.231.39.144/28 52.231.50.64/28 52.236.94.144/28 52.241.146.208/28 52.242.132.224/27 52.248.46.224/28 52.253.140.64/28 52.255.109.80/28 52.255.109.96/28 52.255.109.144/28 52.255.111.0/28 52.255.111.80/28 57.153.213.64/28 57.154.174.112/28 57.154.175.0/28 57.154.187.32/28 68.154.28.96/28 68.220.57.64/28 68.221.77.176/28 68.221.180.96/28 70.153.32.16/28 70.153.32.32/28 70.153.87.224/28 70.153.189.192/28 70.156.152.96/28 74.7.35.48/28 74.7.35.112/28 74.7.36.64/27 74.7.36.96/28 74.7.36.128/27 74.7.36.224/28 74.7.104.240/28 74.7.108.96/28 74.152.51.224/28 74.152.65.144/28 74.152.67.176/28 74.159.8.16/28 74.159.51.96/28 74.159.127.128/28 74.161.200.96/28 74.224.217.64/28 74.226.253.160/28 74.248.37.160/28 85.211.128.16/28 85.211.128.32/28 104.44.128.240/28 104.208.184.192/28 104.210.139.192/28 104.210.139.224/28 104.210.140.16/28 128.85.198.32/28 132.196.82.48/28 134.33.102.192/28 134.138.52.16/28 134.138.52.64/28 134.138.52.96/28 134.138.52.128/28 134.138.57.64/27 134.138.57.176/28 134.138.58.32/28 134.149.233.80/28 135.13.64.240/28 135.116.84.112/28 135.116.136.160/28 135.119.98.112/28 135.220.73.208/28 135.220.73.240/28 135.233.181.16/28 135.237.131.208/28 135.237.133.48/28 137.135.191.176/28 138.91.46.96/28 145.132.136.96/28 158.158.5.32/28 158.158.7.32/28 158.158.103.32/28 168.63.252.240/28 172.132.67.96/28 172.134.248.0/27 172.162.248.64/28 172.170.1.80/28 172.170.225.0/28 172.170.241.80/28 172.172.206.48/28 172.175.152.224/28 172.178.140.144/28 172.178.141.112/28 172.178.141.128/28 172.183.143.224/28 172.183.222.128/28 172.192.112.208/28 172.197.160.192/28 172.197.163.32/28 172.197.202.176/28 172.197.203.16/28 172.198.52.224/27 172.198.58.176/28 172.198.78.192/28 172.198.79.112/28 172.198.161.128/28 172.199.137.80/28 172.202.52.96/28 172.204.18.48/28 172.204.28.224/28 172.204.29.176/28 172.204.29.192/28 172.204.96.80/28 172.205.189.192/28 172.206.38.240/28 172.207.1.32/28 172.212.172.160/28 172.212.231.96/27 172.215.215.32/28 191.232.238.96/28 191.233.197.0/28 191.233.199.160/28 191.234.167.144/28 191.235.99.160/28 191.237.249.64/28\"],[\"oai-adsbot\",2,\"20.168.90.128/25 130.131.229.128/25\"],[\"anthropic\",15,\"34.152.124.140/32 34.153.21.190/32 34.162.27.34/32 34.162.86.102/32 34.162.90.102/32 34.162.111.78/32 34.162.153.71/32 34.162.191.81/32 34.162.230.222/32 34.162.244.71/32 34.186.252.4/32 136.79.143.251/32 136.83.20.215/32 153.61.208.192/27 216.73.216.0/22\"],[\"perplexitybot\",21,\"3.41.218.160/29 3.222.232.239/32 3.224.62.45/32 18.97.1.228/32 18.97.9.96/29 18.210.92.235/32 107.20.236.150/32\"],[\"perplexity-user\",10,\"18.97.43.80/29 34.193.163.52/32 44.208.221.197/32\"],[\"duckduckbot\",486,\"4.144.148.23/32 4.144.182.50/32 4.144.227.142/32 4.144.251.39/32 4.149.142.7/32 4.149.159.71/32 4.149.159.102/32 4.149.216.220/32 4.150.142.218/32 4.154.193.167/32 4.156.30.123/32 4.156.136.79/32 4.156.154.107/32 4.157.77.76/32 4.172.49.103/32 4.177.16.196/32 4.182.10.198/32 4.182.131.108/32 4.195.133.120/32 4.201.125.59/32 4.201.141.71/32 4.201.197.203/32 4.201.206.133/32 4.201.220.8/32 4.207.220.92/32 4.209.224.56/32 4.213.46.14/32 4.226.40.135/32 4.228.76.163/32 4.237.155.54/32 4.237.244.80/32 4.242.119.13/32 4.246.10.252/32 4.248.234.26/32 4.249.216.104/32 4.249.223.51/32 4.249.238.11/32 4.254.123.56/32 4.255.35.121/32 4.255.39.80/32 13.86.35.212/32 13.89.106.77/32 13.90.178.139/32 20.3.1.178/32 20.3.60.212/32 20.8.252.26/32 20.9.114.242/32 20.12.141.99/32 20.12.249.123/32 20.12.252.21/32 20.13.44.19/32 20.15.142.178/32 20.23.88.231/32 20.29.149.44/32 20.29.154.56/32 20.40.133.240/32 20.40.147.172/32 20.43.150.85/32 20.43.150.93/32 20.43.152.28/32 20.43.172.120/32 20.44.222.1/32 20.49.129.236/32 20.49.136.28/32 20.50.48.159/32 20.50.48.192/32 20.50.49.0/32 20.50.49.25/32 20.50.49.40/32 20.50.49.55/32 20.50.49.237/32 20.50.50.46/32 20.50.50.118/32 20.50.50.121/32 20.50.50.123/32 20.50.50.130/32 20.50.50.134/32 20.50.50.145/32 20.50.50.146/32 20.50.50.163/32 20.50.168.91/32 20.53.78.106/32 20.53.78.123/32 20.53.78.138/32 20.53.78.144/32 20.53.78.236/32 20.53.91.2/32 20.53.92.211/32 20.53.134.160/32 20.54.224.39/32 20.56.197.58/32 20.56.197.63/32 20.59.0.65/32 20.61.34.40/32 20.61.142.192/32 20.62.224.44/32 20.64.185.45/32 20.69.74.250/32 20.69.129.205/32 20.69.131.45/32 20.69.138.149/32 20.69.138.189/32 20.69.144.137/32 20.69.146.171/32 20.69.147.21/32 20.69.171.204/32 20.71.12.143/32 20.71.69.210/32 20.72.197.110/32 20.72.203.250/32 20.72.218.29/32 20.72.221.33/32 20.72.221.45/32 20.72.225.13/32 20.72.242.93/32 20.72.242.209/32 20.73.132.240/32 20.73.202.147/32 20.75.144.152/32 20.75.254.61/32 20.77.146.108/32 20.79.226.26/32 20.79.238.198/32 20.79.239.66/32 20.80.114.203/32 20.80.120.41/32 20.80.129.80/32 20.80.135.7/32 20.80.156.88/32 20.81.115.13/32 20.82.24.207/32 20.84.138.61/32 20.84.219.45/32 20.84.251.223/32 20.85.138.75/32 20.85.167.56/32 20.85.187.146/32 20.88.168.65/32 20.93.28.24/32 20.93.49.96/32 20.99.154.113/32 20.99.255.235/32 20.100.136.36/32 20.100.140.155/32 20.101.17.173/32 20.102.34.205/32 20.109.129.162/32 20.109.130.190/32 20.109.241.18/32 20.112.58.44/32 20.113.3.121/32 20.113.14.159/32 20.115.181.187/32 20.118.11.251/32 20.119.127.146/32 20.121.75.32/32 20.166.171.150/32 20.170.75.54/32 20.175.232.228/32 20.185.79.15/32 20.185.79.47/32 20.190.21.172/32 20.191.44.16/32 20.191.44.22/32 20.191.44.119/32 20.191.44.234/32 20.191.45.212/32 20.193.12.126/32 20.193.24.10/32 20.193.24.251/32 20.193.25.197/32 20.193.27.215/32 20.193.45.113/32 20.195.58.189/32 20.195.108.47/32 20.197.209.11/32 20.197.209.27/32 20.198.132.126/32 20.198.152.208/32 20.201.15.208/32 20.204.228.200/32 20.204.240.172/32 20.204.241.148/32 20.204.242.19/32 20.204.242.101/32 20.204.243.55/32 20.204.246.81/32 20.204.246.254/32 20.207.72.11/32 20.207.72.21/32 20.207.72.110/32 20.207.72.113/32 20.207.97.190/32 20.207.99.197/32 20.207.107.181/32 20.207.117.66/32 20.212.90.107/32 20.212.139.34/32 20.216.200.223/32 20.219.43.246/32 20.219.45.67/32 20.219.45.190/32 20.221.10.115/32 20.221.84.185/32 20.226.133.105/32 20.231.254.179/32 20.232.51.46/32 20.232.249.95/32 20.236.40.93/32 20.236.195.196/32 20.236.198.192/32 20.236.227.113/32 20.236.233.23/32 20.236.247.180/32 20.237.1.51/32 20.241.135.19/32 20.241.147.151/32 20.241.153.203/32 20.241.164.5/32 20.241.241.100/32 20.242.133.53/32 20.242.135.165/32 20.242.211.139/32 20.242.215.53/32 20.242.237.240/32 20.246.132.168/32 20.246.225.34/32 20.247.235.11/32 20.250.51.113/32 20.252.9.6/32 20.252.16.193/32 20.252.41.18/32 20.252.63.162/32 20.252.88.10/32 20.253.59.76/32 20.253.96.199/32 20.253.114.51/32 40.64.67.220/32 40.64.78.45/32 40.64.88.145/32 40.64.105.247/32 40.64.106.11/32 40.64.106.152/32 40.65.78.86/32 40.76.162.17/32 40.76.162.191/32 40.76.162.208/32 40.76.162.247/32 40.76.163.7/32 40.76.163.23/32 40.76.173.151/32 40.81.250.205/32 40.82.218.203/32 40.88.21.235/32 40.88.195.62/32 40.89.243.175/32 40.114.182.45/32 40.114.182.153/32 40.114.182.172/32 40.114.183.88/32 40.114.183.196/32 40.114.183.251/32 40.119.232.50/32 40.119.232.146/32 40.119.232.215/32 40.119.232.218/32 40.119.232.251/32 40.121.121.54/32 40.127.154.196/32 48.192.16.86/32 48.192.74.178/32 48.200.33.227/32 48.202.155.200/32 48.202.171.124/32 48.204.32.87/32 48.206.18.152/32 48.217.23.236/32 48.217.129.210/32 48.217.212.89/32 48.223.209.110/32 51.8.31.28/32 51.8.71.117/32 51.8.253.152/32 51.104.144.31/32 51.104.146.225/32 51.104.146.235/32 51.104.160.167/32 51.104.160.177/32 51.104.161.32/32 51.104.162.149/32 51.104.163.250/32 51.104.164.109/32 51.104.164.147/32 51.104.164.189/32 51.104.164.215/32 51.104.166.111/32 51.104.167.19/32 51.104.167.52/32 51.104.167.54/32 51.104.167.61/32 51.104.167.71/32 51.104.167.87/32 51.104.167.88/32 51.104.167.95/32 51.104.167.96/32 51.104.167.104/32 51.104.167.110/32 51.104.180.26/32 51.104.180.47/32 51.104.180.53/32 51.107.40.209/32 51.116.131.221/32 51.120.48.122/32 51.138.90.161/32 51.138.90.206/32 51.138.90.233/32 51.143.114.45/32 51.145.185.16/32 52.142.24.149/32 52.142.26.175/32 52.143.95.162/32 52.143.95.204/32 52.143.241.111/32 52.143.242.6/32 52.143.243.117/32 52.143.244.81/32 52.143.247.235/32 52.146.57.51/32 52.146.58.236/32 52.146.59.12/32 52.146.59.154/32 52.146.59.156/32 52.146.63.80/32 52.148.161.87/32 52.148.165.38/32 52.149.25.43/32 52.149.28.18/32 52.149.28.83/32 52.149.30.45/32 52.149.56.151/32 52.149.58.27/32 52.149.58.69/32 52.149.58.139/32 52.149.58.173/32 52.149.60.38/32 52.149.61.51/32 52.154.60.82/32 52.154.169.50/32 52.154.169.200/32 52.154.170.26/32 52.154.170.28/32 52.154.170.88/32 52.154.170.96/32 52.154.170.113/32 52.154.170.117/32 52.154.170.122/32 52.154.170.209/32 52.154.170.229/32 52.154.170.243/32 52.154.171.0/32 52.154.171.44/32 52.154.171.70/32 52.154.171.87/32 52.154.171.150/32 52.154.171.196/32 52.154.171.205/32 52.154.171.235/32 52.154.171.250/32 52.154.172.2/32 52.154.204.93/32 52.185.93.208/32 52.186.37.211/32 52.188.89.106/32 52.189.70.103/32 52.190.37.160/32 52.191.82.242/32 52.191.222.158/32 52.224.16.221/32 52.224.16.229/32 52.224.19.152/32 52.224.20.174/32 52.224.20.181/32 52.224.20.186/32 52.224.20.190/32 52.224.20.193/32 52.224.20.203/32 52.224.20.204/32 52.224.20.223/32 52.224.20.227/32 52.224.20.249/32 52.224.21.4/32 52.224.21.19/32 52.224.21.20/32 52.224.21.23/32 52.224.21.27/32 52.224.21.49/32 52.224.21.51/32 52.224.21.53/32 52.224.21.55/32 52.224.21.61/32 52.224.147.21/32 52.224.191.245/32 52.242.224.168/32 52.250.46.221/32 57.151.44.140/32 57.152.17.237/32 57.152.62.107/32 57.152.72.128/32 57.155.18.44/32 57.165.205.172/32 57.167.88.38/32 64.236.15.33/32 64.236.93.100/32 64.236.118.43/32 68.219.152.220/32 72.144.95.185/32 74.163.169.106/32 74.163.208.206/32 74.179.200.126/32 74.179.232.116/32 74.242.194.48/32 98.70.219.37/32 104.43.54.127/32 104.43.55.116/31 104.43.55.166/31 108.141.83.74/32 128.203.82.154/32 128.203.132.152/32 128.203.181.79/32 128.203.214.241/32 128.203.236.110/32 130.107.228.224/32 131.145.39.118/32 131.189.183.241/32 132.164.209.198/32 132.196.106.146/32 132.220.1.71/32 134.33.207.189/32 135.171.251.169/32 135.233.63.237/32 135.234.221.112/32 135.235.183.95/32 172.168.12.93/32 172.168.43.43/32 172.168.51.216/32 172.168.53.53/32 172.168.81.217/32 172.168.94.160/32 172.168.115.250/32 172.168.133.76/32 172.168.137.102/32 172.168.152.88/32 172.168.173.230/32 172.168.190.186/32 172.168.227.120/32 172.168.254.119/32 172.169.7.33/32 172.169.17.165/32 172.169.28.184/32 172.169.36.43/32 172.169.53.208/32 172.169.60.134/32 172.169.93.148/32 172.169.164.109/32 172.169.177.131/32 172.169.181.237/32 172.171.37.221/32 172.179.105.87/32 172.179.128.118/32 172.188.250.220/32 172.189.40.18/32 172.193.184.42/32 172.193.197.146/32 172.193.245.229/32 172.194.141.49/32 172.199.55.212/32 172.210.111.68/32 191.233.3.197/32 191.233.3.202/32 191.234.216.4/32 191.234.216.178/32 191.235.201.214/32 191.235.202.38/32 191.235.202.48/32\"],[\"meta\",27,\"31.13.24.0/21 31.13.64.0/18 45.64.40.0/22 57.141.0.0/19 57.141.32.0/22 57.144.0.0/14 66.220.144.0/20 69.63.176.0/20 69.171.224.0/19 74.119.76.0/22 103.4.96.0/22 129.134.0.0/16 147.75.208.0/20 157.240.0.0/16 163.70.128.0/17 163.77.128.0/17 173.252.64.0/18 179.60.192.0/22 185.60.216.0/22 185.89.216.0/22 204.15.20.0/22 2401:db00::/32 2620:0:1c00::/40 2a03:2880::/31 2a03:2887:ff2c::/47 2a03:83e1::/32 2a03:83e2::/31\"],[\"telegram\",14,\"91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24 2001:67c:4e8::/48 2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32\"],[\"discord\",20,\"34.73.62.161/32 34.74.100.84/32 34.74.113.139/32 34.75.19.245/32 34.138.20.118/32 34.138.218.50/32 34.139.115.226/32 34.148.171.212/32 35.190.130.193/32 35.196.132.85/32 35.227.34.53/32 35.227.62.178/32 35.231.24.24/32 35.231.179.220/32 35.237.4.214/32 35.237.58.227/32 35.237.169.55/32 35.243.226.206/32 104.196.23.152/32 104.196.222.45/32\"]],\"src\":{\"googlebot\":\"https://developers.google.com/static/crawling/ipranges/common-crawlers.json\",\"google-special\":\"https://developers.google.com/static/crawling/ipranges/special-crawlers.json\",\"google-fetchers\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json\",\"google-agents\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json\",\"bingbot\":\"https://www.bing.com/toolbox/bingbot.json\",\"applebot\":\"https://search.developer.apple.com/applebot.json\",\"gptbot\":\"https://openai.com/gptbot.json\",\"oai-searchbot\":\"https://openai.com/searchbot.json\",\"chatgpt-user\":\"https://openai.com/chatgpt-user.json\",\"oai-adsbot\":\"https://openai.com/adsbot.json\",\"anthropic\":\"https://claude.com/crawling/bots.json\",\"perplexitybot\":\"https://www.perplexity.ai/perplexitybot.json\",\"perplexity-user\":\"https://www.perplexity.ai/perplexity-user.json\",\"duckduckbot\":\"https://duckduckgo.com/duckduckbot.json\",\"telegram\":\"https://core.telegram.org/resources/cidr.txt\",\"discord\":\"https://cdn.discordapp.com/ipranges/discord.json\"},\"dns\":[[\"googlebot.com\",\"googlebot\",\"\"],[\"google.com\",\"google-fetchers\",\"google-proxy-\"],[\"google.com\",\"google-special\",\"rate-limited-proxy-\"],[\"search.msn.com\",\"bingbot\",\"\"],[\"applebot.apple.com\",\"applebot\",\"\"],[\"web.naver.com\",\"naver\",\"\"],[\"yandex.ru\",\"yandex\",\"\"],[\"yandex.net\",\"yandex\",\"\"],[\"yandex.com\",\"yandex\",\"\"]],\"rented\":[\"amazonaws.com\",\"amazonaws.com.cn\",\"compute.internal\",\"ec2.internal\",\"googleusercontent.com\",\"1e100.net\",\"azure.com\",\"cloudapp.net\",\"linode.com\",\"linodeusercontent.com\",\"vultr.com\",\"vultrusercontent.com\",\"choopa.net\",\"digitalocean.com\",\"digitaloceanspaces.com\",\"ondigitalocean.app\",\"ovh.net\",\"ovh.com\",\"your-server.de\",\"oraclecloud.com\",\"oraclevcn.com\",\"hwclouds-dns.com\",\"myhuaweicloud.com\",\"aliyuncs.com\",\"contaboserver.net\",\"contabo.net\",\"scw.cloud\",\"online.net\",\"poneytelecom.eu\",\"softlayer.com\",\"secureserver.net\",\"hostwindsdns.com\",\"colocrossing.com\",\"kimsufi.com\",\"ovh.ca\",\"leaseweb.com\",\"leaseweb.net\",\"scaleway.com\",\"onlinehome-server.com\",\"onlinehome-server.info\",\"hetzner.com\",\"hetzner.de\",\"hetzner.cloud\",\"comcast.net\",\"rr.com\",\"verizon.net\",\"sbcglobal.net\",\"cox.net\",\"charter.com\",\"t-ipconnect.de\",\"t-dialin.net\",\"kornet.net\",\"bbtec.net\",\"hinet.net\",\"btcentralplus.com\",\"virginm.net\",\"proxad.net\",\"wanadoo.fr\",\"uk.com\",\"us.com\",\"eu.com\",\"de.com\",\"gb.net\",\"uk.net\",\"se.net\",\"br.com\",\"cn.com\",\"jpn.com\",\"sa.com\",\"za.com\",\"ru.com\",\"co.com\",\"eu.org\",\"cloudfront.net\",\"akamaitechnologies.com\",\"akamaiedge.net\",\"fastly.net\",\"cloudflare.com\",\"cloudflare.net\",\"azureedge.net\",\"duckdns.org\",\"no-ip.com\",\"no-ip.org\",\"no-ip.biz\",\"no-ip.info\",\"noip.com\",\"ddns.net\",\"dyndns.org\",\"dyndns.com\",\"dyn.com\",\"dynu.com\",\"dynu.net\",\"hopto.org\",\"zapto.org\",\"sytes.net\",\"myftp.org\",\"servehttp.com\",\"afraid.org\",\"mooo.com\",\"changeip.com\",\"ddnss.de\",\"nip.io\",\"sslip.io\",\"xip.io\",\"traefik.me\",\"ngrok.io\",\"ngrok.app\",\"ngrok-free.app\",\"trycloudflare.com\",\"loca.lt\",\"serveo.net\",\"dynv6.net\",\"freeddns.org\"],\"sld\":[\"ac\",\"co\",\"com\",\"edu\",\"gov\",\"mil\",\"net\",\"org\"],\"sldcc\":{\"ad\":\"jp vn\",\"biz\":\"az bb cy et fj gh id in ki ls mv mw my ni nr pk pl pr ss tj tr tt ua vn zm\",\"ed\":\"ao ci cr jp\",\"es\":\"kr\",\"go\":\"ci cr id it jp ke kr th tj tz ug\",\"gob\":\"ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve\",\"gouv\":\"ci fr ht km ml sn\",\"gr\":\"it jp\",\"hs\":\"kr\",\"info\":\"az bb bd bj bo ec eg et fj gu ht hu in ke ki la ls ml mv nf ni nr pl pr ro sd tn tr tt tz ve vn zm\",\"int\":\"ar az bo ci cv in la lk mv mw ni pt tj ve vn\",\"kg\":\"kr\",\"lg\":\"jp ua\",\"ltd\":\"cy gi lk uk\",\"me\":\"bw eg in it ke kr so ss tz uk us\",\"ms\":\"it kr us\",\"ne\":\"jp ke kr tz ug us\",\"nhs\":\"uk\",\"nom\":\"ag co es fr io km mg nc ni pa pe pl ro tm ve za\",\"or\":\"at bi ci cr id it jp ke kr mu th tz ug us\",\"pe\":\"ca it kr\",\"plc\":\"ly uk\",\"police\":\"uk\",\"pp\":\"az se ua\",\"re\":\"it kr no\",\"sc\":\"cn ke kr ls tz ug us\",\"sch\":\"ae bd id ir jo lk ly ng qa sa ss uk zm\"}}");
/** Date of the built-in crawler snapshot (YYYY-MM-DD). */
export const CRAWLER_SNAPSHOT = CRAWLER_SPEC.date;
const CRAWLER_IDS = CRAWLER_SPEC.ops.map((row) => row[0]);
const CRAWLER_PUBLISHED = new Map(CRAWLER_SPEC.ops.map((row) => [row[0], row[1]]));
// A published prefix is accepted only if it is a public range no broader than this (same floor in every engine).
const CRAWLER_MIN_V4 = 12;
const CRAWLER_MIN_V6 = 24;
const CRAWLER_MAX_BYTES = 1024 * 1024;
const CRAWLER_MAX_ENTRIES = 5000;
const CRAWLER_DNS_CACHE = 4096;    // addresses remembered (verified or not)
const CRAWLER_DNS_FLYING = 8;      // lookups in progress at once
const CRAWLER_DNS_OK_MS = 86_400_000;
const CRAWLER_DNS_NO_MS = 3_600_000;
const CRAWLER_DNS_ERR_MS = 300_000;
// What an update may bring in (the same numbers in every engine). Entries are counted as written, not merged, so a
// list with overlapping entries counts higher, never lower.
const CRAWLER_GROW = 3;              // a list may not grow beyond this many times the one in use ...
const CRAWLER_GROW_ENTRIES = 128;    // ... but may always have this many entries,
const CRAWLER_GROW_V4 = 16384;       // ... this many IPv4 addresses (a /18)
const CRAWLER_GROW_V6 = 2 ** 18;     // ... and this many IPv6 /64s (four /48s)
const CRAWLER_MAX_V4 = 2 ** 21;      // one operator: at most 2,097,152 IPv4 addresses (about 0.05% of the address space)
const CRAWLER_MAX_V6 = 2 ** 40;      // one operator: at most this many IPv6 /64s (a /24)
const CRAWLER_TOTAL_V4 = 2 ** 22;    // all operators together
const CRAWLER_TOTAL_V6 = 2 ** 41;
// Domains refused for allowCrawlerDomains: names a provider hands to every customer, names anyone can register and
// point at any address, and public suffixes (see tools/gen_crawlers.py for the reasoning; one list for all engines).
const RENTED_PTR = CRAWLER_SPEC.rented;
const PUBLIC_SLD = new Set(CRAWLER_SPEC.sld);
const PUBLIC_SLD_CC = new Set(Object.entries(CRAWLER_SPEC.sldcc || {}).flatMap(([l, ccs]) => ccs.split(' ').map((cc) => `${l}.${cc}`)));
const DNS_PREFIXED = CRAWLER_SPEC.dns.filter((row) => row[2]).map((row) => row[0]);
const V4_RESERVED = [[0x00000000, 0x00ffffff], [0x0a000000, 0x0affffff], [0x64400000, 0x647fffff], [0x7f000000, 0x7fffffff], [0xa9fe0000, 0xa9feffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff], [0xe0000000, 0xffffffff]];

// One published prefix as an inclusive address range, or null when it is malformed, not public, or too broad.
function crawlerRange(text) {
  const raw = typeof text === 'string' ? text.trim() : '';
  if (!raw || raw.length > 49 || raw.indexOf('%') >= 0) return null;
  const slash = raw.indexOf('/');
  const host = slash >= 0 ? raw.slice(0, slash) : raw;
  const v4 = net.isIPv4(host);
  if (!v4 && !net.isIPv6(host)) return null;
  let bits = v4 ? 32 : 128;
  if (slash >= 0) {
    const b = raw.slice(slash + 1);
    if (!/^\d{1,3}$/.test(b)) return null;
    bits = Number(b);
  }
  if (bits > (v4 ? 32 : 128) || bits < (v4 ? CRAWLER_MIN_V4 : CRAWLER_MIN_V6)) return null;
  if (v4) {
    const span = 2 ** (32 - bits);
    const lo = Math.floor(ipv4ToInt(host) / span) * span;
    const hi = lo + span - 1;
    for (const [a, b] of V4_RESERVED) if (lo <= b && hi >= a) return null;
    return { v4: true, lo, hi, bits };
  }
  const big = ipv6ToBig(host.toLowerCase());
  if (big === null) return null;
  const span = 1n << BigInt(128 - bits);
  const lo = (big / span) * span;
  if ((lo >> 125n) !== 1n) return null; // global unicast (2000::/3) only
  return { v4: false, lo, hi: lo + span - 1n, bits };
}

// Disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range that starts first
// (then the operator listed first) names the address. Looked up by binary search.
function buildCrawlerTable(lists, skip) {
  const names = [];
  const r4 = [];
  const r6 = [];
  for (const id of Object.keys(lists)) {
    if (skip && skip.has(id)) continue;
    const k = names.push(id) - 1;
    for (const c of lists[id]) {
      const r = crawlerRange(c);
      if (r) (r.v4 ? r4 : r6).push([r.lo, r.hi, k]);
    }
  }
  const flat = (rows, one) => {
    rows.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : x[2] - y[2]));
    const lo = [];
    const hi = [];
    const op = [];
    let last = null;
    for (const [a, b, k] of rows) {
      if (last === null || a > last) { lo.push(a); hi.push(b); op.push(k); last = b; } else if (b > last) { lo.push(last + one); hi.push(b); op.push(k); last = b; }
    }
    return { lo, hi, op };
  };
  return { names, v4: flat(r4, 1), v6: flat(r6, 1n), size: r4.length + r6.length };
}

function crawlerFind(table, ip) {
  const six = ip.indexOf(':') >= 0;
  const key = six ? ipv6ToBig(ip) : ipv4ToInt(ip);
  if (key === null) return '';
  const s = six ? table.v6 : table.v4;
  let a = 0;
  let b = s.lo.length - 1;
  let at = -1;
  while (a <= b) {
    const m = (a + b) >> 1;
    if (s.lo[m] <= key) { at = m; a = m + 1; } else b = m - 1;
  }
  return at >= 0 && key <= s.hi[at] ? table.names[s.op[at]] : '';
}

let builtinCrawlerLists = null;
let builtinCrawlerTable = null;
function crawlerLists() {
  if (!builtinCrawlerLists) {
    builtinCrawlerLists = {};
    for (const [id, , ranges] of CRAWLER_SPEC.ops) builtinCrawlerLists[id] = ranges.split(' ');
  }
  return builtinCrawlerLists;
}

// A list as an operator publishes it: {"prefixes":[{"ipv4Prefix":…}|{"ipv6Prefix":…}]} or one prefix per line.
// Anything else — and any entry that is malformed, not public or too broad — rejects the whole list.
function checkCrawlerList(list) {
  if (!Array.isArray(list) || list.length === 0) throw new Error('empty list');
  if (list.length > CRAWLER_MAX_ENTRIES) throw new Error('too many entries');
  for (const c of list) if (!crawlerRange(c)) throw new Error('an entry is malformed, not public or too broad');
  return list;
}

// How much address space a list covers: IPv4 addresses and IPv6 /64s (a /48 is 65,536 of them).
function crawlerSpace(list) {
  let v4 = 0;
  let v6 = 0;
  for (const c of list) {
    const r = crawlerRange(c);
    if (!r) continue;
    if (r.v4) v4 += 2 ** (32 - r.bits); else v6 += 2 ** (64 - r.bits);
  }
  return { v4, v6 };
}

// Why a reverse-DNS domain given in allowCrawlerDomains cannot be used ('' when it can). `d` is lower-case, without
// "*." and surrounding dots.
function crawlerDomainFault(d) {
  const labels = d.split('.');
  const tld = labels[labels.length - 1];
  if (d.length < 4 || d.length > 253 || labels.length < 2) return 'not a domain name (at least two labels needed)';
  for (const l of labels) if (!l || l.length > 63 || l[0] === '-' || l[l.length - 1] === '-' || !/^[a-z0-9-]+$/.test(l)) return 'not a valid domain name';
  if (/^[0-9]+$/.test(tld)) return 'not a valid domain name';
  if (labels.length === 2 && tld.length === 2 && (PUBLIC_SLD.has(labels[0]) || PUBLIC_SLD_CC.has(d))) return 'a public suffix, shared by unrelated sites';
  for (const r of RENTED_PTR) if (d === r || d.endsWith(`.${r}`)) return `at or under ${r}, where names go to every customer or to anyone who registers one`;
  for (const r of DNS_PREFIXED) if (d === r || d.endsWith(`.${r}`)) return `${r} is recognised only by the host-name form its operator documents, which is built in`;
  let numeric = 0;
  for (const l of labels) {
    const groups = l.split('-').filter((g) => /^[0-9]+$/.test(g)).length;
    if (groups >= 4 || (groups >= 3 && l.startsWith('ip-'))) return 'a name derived from an IP address';
    numeric = /^[0-9]+$/.test(l) ? numeric + 1 : 0;
    if (numeric >= 4) return 'a name derived from an IP address';
  }
  return '';
}

function crawlerLabelFits(host, end, pre) {
  if (end <= pre.length || !host.startsWith(pre)) return false;
  for (let i = pre.length; i < end; i++) {
    const c = host.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102) || c === 45)) return false;
  }
  return true;
}

function parseCrawlerList(text) {
  const out = [];
  const t = String(text);
  if (t.trimStart().startsWith('{')) {
    const doc = JSON.parse(t);
    if (!doc || !Array.isArray(doc.prefixes)) throw new Error('no prefixes');
    for (const item of doc.prefixes.slice(0, CRAWLER_MAX_ENTRIES + 1)) {
      const c = item && (item.ipv4Prefix ?? item.ipv6Prefix);
      if (typeof c !== 'string') throw new Error('an entry has no prefix');
      out.push(c.trim());
    }
  } else {
    for (const line of t.split('\n')) {
      const c = line.trim();
      if (c && c[0] !== '#') out.push(c);
    }
  }
  return checkCrawlerList(out);
}

/** The operators in the built-in snapshot: id, number of published entries, and where the list is published. */
export function crawlerOperators() {
  return CRAWLER_IDS.map((id) => ({ id, entries: CRAWLER_PUBLISHED.get(id), url: CRAWLER_SPEC.src[id] || null }));
}

/**
 * Downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and `timeoutMs` per list).
 * Never throws: an operator whose list could not be fetched or did not validate is named in `failed`.
 * This is the only function that contacts those hosts, and nothing calls it unless you do.
 */
export async function fetchCrawlerRanges({ timeoutMs = 5000 } = {}) {
  const wait = Math.max(500, Math.min(30_000, Number(timeoutMs) || 5000));
  const ops = {};
  const failed = {};
  await Promise.all(CRAWLER_IDS.filter((id) => CRAWLER_SPEC.src[id]).map(async (id) => {
    try {
      const url = new URL(CRAWLER_SPEC.src[id]);
      if (url.protocol !== 'https:') throw new Error('https only');
      const r = await fetch(url, {
        redirect: 'error',
        signal: AbortSignal.timeout(wait),
        headers: { accept: 'application/json, text/plain', 'user-agent': `redme-shield/${SDK_VERSION} (crawler range update)` },
      });
      if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
      if (Number(r.headers.get('content-length') || 0) > CRAWLER_MAX_BYTES) throw new Error('too large');
      let txt = '';
      if (r.body && typeof r.body.getReader === 'function') {
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let total = 0;
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          total += chunk.value.byteLength;
          if (total > CRAWLER_MAX_BYTES) { reader.cancel().catch(() => {}); throw new Error('too large'); }
          txt += dec.decode(chunk.value, { stream: true });
        }
        txt += dec.decode();
      } else {
        txt = await r.text();
        if (txt.length > CRAWLER_MAX_BYTES) throw new Error('too large');
      }
      ops[id] = parseCrawlerList(txt);
    } catch (e) {
      failed[id] = String(e?.message || e?.name || e).slice(0, 80);
    }
  }));
  return { format: 1, updated: new Date().toISOString(), ops, failed };
}

// Paths the rule server tailors to one workspace (the key `tailored` of the rules document, version 1):
//   watch   paths to look at only. A request to one is passed to the application untouched, whatever other list of
//           the rule server names the path, and the middleware reports the class of status the application answered
//           with. A built-in decoy path, or one of the operator's own (`extraDecoys`), stays a decoy;
//   decoys  decoy paths that match as written (`cs: false` asks for the lower-case comparison of the other lists)
//           and only for the methods named (`m`, by default GET and HEAD).
// An entry that fails a check, or carries a field this engine does not know, is dropped by itself; a version this
// engine does not know, or a section over 16 KiB, drops the whole key. Returns a map from the lower-case path to
// `{ watch: path | null, decoys: [{ p, k, cs, m }] }`.
const TAILORED_CAP = 'td1';
const TAILORED_MAX = 64;
const TAILORED_BYTES = 16 * 1024;
const TAILORED_PATH_RX = /^\/[\x21-\x7e]{3,255}$/;
const TAILORED_METHOD_RX = /^[A-Z]{1,10}$/;
const TAILORED_METHODS = Object.freeze(['GET', 'HEAD']);
function tailoredPath(p) {
  return typeof p === 'string' && TAILORED_PATH_RX.test(p) && !/[?#%]|\/\//.test(p) && !p.endsWith('/');
}
function compileTailored(sec) {
  const out = { map: new Map(), watch: 0, decoys: 0, rejected: 0 };
  if (!isRecordObject(sec) || sec.v !== 1) return out;
  let size = TAILORED_BYTES + 1;
  try { size = Buffer.byteLength(JSON.stringify(sec)); } catch { /* not a document */ }
  if (size > TAILORED_BYTES) return out;
  const at = (p) => {
    const k = p.toLowerCase();
    let e = out.map.get(k);
    if (!e) { e = { watch: null, decoys: [] }; out.map.set(k, e); }
    return e;
  };
  for (const it of (Array.isArray(sec.watch) ? sec.watch : []).slice(0, TAILORED_MAX)) {
    // A built-in decoy path is never one to look at: nothing the rule server sends switches a built-in decoy off.
    if (!isRecordObject(it) || Object.keys(it).length !== 1 || !tailoredPath(it.p) || hasOwn(EDGE_DECOYS, it.p.toLowerCase())) { out.rejected++; continue; }
    const e = at(it.p);
    if (e.watch === null) { e.watch = it.p; out.watch++; }
  }
  for (const it of (Array.isArray(sec.decoys) ? sec.decoys : []).slice(0, TAILORED_MAX)) {
    if (!isRecordObject(it) || !tailoredPath(it.p) || ruleIsTooBroad('decoy', it.p)) { out.rejected++; continue; }
    let ok = true;
    for (const k of Object.keys(it)) if (k !== 'p' && k !== 'k' && k !== 'cs' && k !== 'm') ok = false;
    if (it.k !== undefined && typeof it.k !== 'string') ok = false;
    if (it.cs !== undefined && typeof it.cs !== 'boolean') ok = false;
    if (it.m !== undefined && !(Array.isArray(it.m) && it.m.length >= 1 && it.m.length <= 8 && it.m.every((x) => typeof x === 'string' && TAILORED_METHOD_RX.test(x)))) ok = false;
    if (!ok) { out.rejected++; continue; }
    at(it.p).decoys.push({ p: it.p, k: String(it.k || 'env').slice(0, 16), cs: it.cs !== false, m: it.m ? it.m.slice() : TAILORED_METHODS });
    out.decoys++;
  }
  return out;
}

function compileLists(doc = {}, tailored = false) {
  const block = new IpSet();
  let rejected = 0;
  for (const r of (Array.isArray(doc.ip) ? doc.ip : []).slice(0, 50000)) {
    const ip = cleanIp(r);
    if (ip && !isProtectedIp(ip)) block.exact.add(ip);
  }
  // Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
  for (const r of (Array.isArray(doc.cidr) ? doc.cidr : []).slice(0, 10000)) {
    if (!block.add(r, { minV4: 20, minV6: 48, skipProtected: true })) rejected++;
  }
  const rejectedRanges = rejected;
  const dynamicDecoys = new Map();
  if (doc.dynamic_decoys && typeof doc.dynamic_decoys === 'object') {
    for (const [k, v] of Object.entries(doc.dynamic_decoys).slice(0, 256)) {
      if (typeof k !== 'string' || !k.startsWith('/')) continue;
      if (ruleIsTooBroad('decoy', k)) { rejected++; continue; }
      dynamicDecoys.set(k.toLowerCase(), String(v || 'env').slice(0, 16));
    }
  }
  const dynamicPrefixes = [];
  for (const p of (Array.isArray(doc.dynamic_prefixes) ? doc.dynamic_prefixes : []).slice(0, 128)) {
    if (typeof p !== 'string' || !p.startsWith('/') || p.length < 3) continue;
    if (ruleIsTooBroad('prefix', p)) { rejected++; continue; }
    dynamicPrefixes.push(p.toLowerCase());
  }
  const dynamicUas = [];
  for (const u of (Array.isArray(doc.dynamic_uas) ? doc.dynamic_uas : []).slice(0, 128)) {
    if (typeof u !== 'string' || u.length < 4) continue;
    if (ruleIsTooBroad('ua', u)) { rejected++; continue; }
    dynamicUas.push(u.toLowerCase());
  }
  return {
    block,
    ips: block.exact,
    emailHashes: new Set((Array.isArray(doc.email_hash) ? doc.email_hash : []).slice(0, 50000).map((x) => String(x).toLowerCase())),
    domains: new Set((Array.isArray(doc.domain) ? doc.domain : []).slice(0, 50000).map((x) => String(x).toLowerCase())),
    dynamicDecoys,
    dynamicPrefixes,
    dynamicUas,
    // One printable line only: the notice is embedded in decoy bodies.
    serverNotice: String(doc.server_notice || '').replace(/[^\x20-\x7e]/g, ' ').slice(0, 400).trim(),
    tailored: tailored ? compileTailored(doc.tailored) : compileTailored(null),
    rejected,
    rejectedRanges,
  };
}

// ---- Signed policy -------------------------------------------------------------------------------------------------
// A paired rule server may add two keys to the rules document: `ent` (the plan of the workspace, for display) and
// `policy` (settings for optional features, one section per feature). Both are read only from a response whose
// signature was verified with the pairing secret, whatever `requireSignedLists` says. A policy is data: numbers,
// short strings and fixed choices. Nothing in it is a pattern, a URL or code. Each section is checked in full before
// it is used, and a section that fails any check is dropped as a whole, so the feature it configures stays off.
// There is no option that relaxes these checks.
const POLICY_CAP = 'p2';
const USAGE_CAP = 'usage1';
const POLICY_MAX_BYTES = 256 * 1024;   // the whole policy, as compact JSON
const POLICY_MAX_DEPTH = 8;
const POLICY_MAX_NODES = 50_000;       // values in one section
const POLICY_MAX_STRING = 4096;        // UTF-8 bytes in one string
const POLICY_MAX_INT = 2 ** 53 - 1;
const POLICY_KEY_RX = /^[A-Za-z0-9_.-]{1,64}$/;
const POLICY_NAME_RX = /^[a-z][a-z0-9_]{0,23}$/;
// Control characters (C0, DEL, C1), the Unicode line and paragraph separators, the replacement character and lone surrogates.
const POLICY_BAD_CHAR_RX = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\ufffd]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const POLICY_BAD_TEXT_RX = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029\ufffd]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const FLEET_MAX = 2000;                // addresses shared between the servers of one workspace
const FLEET_PER_SUBNET = 64;           // of them in one IPv4 /24 (the same number as the local quarantine)
const FLEET_MAX_TTL_S = 86_400;
const REFRESH_MIN_S = 15;
const REFRESH_MAX_S = 300;
const USAGE_EVERY_MS = 300_000;
const USAGE_MAX_HOSTS = 64;
const EVENT_RESERVE = 5;               // of the 20 automatic reports in a burst, kept for a replayed canary
const OFF_WORDS = ['off', '0', 'false', 'no'];

const isRecordObject = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// A whole number in [lo, hi]; JSON has one number type, so 30 and 30.0 are the same value.
const policyInt = (x, lo, hi) => typeof x === 'number' && Number.isInteger(x) && x >= lo && x <= hi;

// '' when every value in a section is well formed, else a reason code. `text` allows line breaks and tabs in strings.
function policyShapeFault(root, text = false) {
  let nodes = 0;
  const bad = text ? POLICY_BAD_TEXT_RX : POLICY_BAD_CHAR_RX;
  const walk = (v, depth) => {
    if (++nodes > POLICY_MAX_NODES) return 'too_many';
    if (v === null || typeof v === 'boolean') return '';
    if (typeof v === 'number') return Number.isFinite(v) ? '' : 'bad_number';
    if (typeof v === 'string') {
      if (v.length > POLICY_MAX_STRING || bad.test(v)) return 'bad_string';
      return Buffer.byteLength(v) > POLICY_MAX_STRING ? 'bad_string' : '';
    }
    if (typeof v !== 'object') return 'bad_type';
    if (depth >= POLICY_MAX_DEPTH) return 'too_deep';
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) { const f = walk(v[i], depth + 1); if (f) return f; }
      return '';
    }
    for (const k of Object.keys(v)) {
      if (!POLICY_KEY_RX.test(k)) return 'bad_key';
      const f = walk(v[k], depth + 1);
      if (f) return f;
    }
    return '';
  };
  return walk(root, 0);
}

// The `ent` key: which plan the workspace is on. Used for display and for the refresh interval, never to decide
// what a request gets. Returns the cleaned record, or a reason code (a string) when it is malformed.
function checkEnt(ent) {
  if (!isRecordObject(ent)) return 'bad_type';
  const shape = policyShapeFault(ent);
  if (shape) return shape;
  const names = (list, cap) => {
    const out = [];
    for (const x of Array.isArray(list) ? list.slice(0, cap) : []) if (typeof x === 'string' && POLICY_NAME_RX.test(x)) out.push(x);
    return out;
  };
  const limits = {};
  if (isRecordObject(ent.limits)) {
    for (const k of Object.keys(ent.limits).slice(0, 16)) if (POLICY_NAME_RX.test(k) && policyInt(ent.limits[k], 0, POLICY_MAX_INT)) limits[k] = ent.limits[k];
  }
  return {
    plan: typeof ent.plan === 'string' && POLICY_NAME_RX.test(ent.plan) ? ent.plan : '',
    features: names(ent.features, 32),
    limits,
    over: names(ent.over, 16),
    // Suggested seconds between rule updates, kept within 15 s .. 5 min. 0 = no suggestion.
    refreshS: typeof ent.refresh_s === 'number' && Number.isFinite(ent.refresh_s) && ent.refresh_s > 0 ? Math.max(REFRESH_MIN_S, Math.min(REFRESH_MAX_S, Math.floor(ent.refresh_s))) : 0,
  };
}

// The `fleet` section: addresses another server of the same workspace has quarantined, each with the time it ends.
// Single public addresses only: a range, a private or reserved address, a malformed entry, more than FLEET_MAX
// entries or more than FLEET_PER_SUBNET in one IPv4 /24 rejects the whole section. Entries that have already ended
// are skipped, and an end time further away than a day is cut to a day. Value: [[address, endUnixSeconds], ...].
function validateFleet(sec, now) {
  if (!isRecordObject(sec)) return { reason: 'bad_type' };
  if (sec.ttl_s !== undefined && !policyInt(sec.ttl_s, 1, FLEET_MAX_TTL_S)) return { reason: 'bad_ttl' };
  const q = sec.q === undefined ? [] : sec.q;
  if (!Array.isArray(q)) return { reason: 'bad_type' };
  if (q.length > FLEET_MAX) return { reason: 'too_many' };
  const out = [];
  const seen = new Set();
  const subnets = new Map();
  for (const row of q) {
    if (!Array.isArray(row) || row.length !== 2 || typeof row[0] !== 'string' || !policyInt(row[1], 1, POLICY_MAX_INT)) return { reason: 'bad_entry' };
    const raw = row[0];
    // Exactly one address in its canonical spelling: no range, port, zone, brackets or padding.
    if (raw.length > 45 || cleanIp(raw) !== raw) return { reason: 'bad_entry' };
    if (isProtectedIp(raw)) return { reason: 'private_address' };
    if (seen.has(raw)) return { reason: 'bad_entry' };
    seen.add(raw);
    if (raw.indexOf(':') < 0) {
      const sub = raw.slice(0, raw.lastIndexOf('.') + 1);
      const n = (subnets.get(sub) || 0) + 1;
      if (n > FLEET_PER_SUBNET) return { reason: 'subnet_cap' };
      subnets.set(sub, n);
    }
    if (row[1] <= now) continue;
    out.push([raw, Math.min(row[1], now + FLEET_MAX_TTL_S)]);
  }
  return { value: out };
}

// ---- Response check (the `dlp` policy section) ---------------------------------------------------------------------
// Looks at the text responses of the application for values that should not leave the server (an API key, a
// private key, a database password) and either counts them (`detect`) or replaces them with a made-up value of
// exactly the same length (`swap`). It is off unless the operator switches it on locally (`dlp` /
// REDME_SHIELD_DLP), and a policy can only lower what the operator chose. What to look for is described by the
// policy as plain data: a literal prefix, a character set from a fixed list, lengths. There are no patterns in a
// policy; the matchers below are fixed, and each reads a response once, left to right, with a hard length limit.
// A response is never collected: a piece is passed on as soon as it is seen, and only an unfinished candidate at
// the very end of a piece (at most a few hundred bytes) waits for the next one, for at most DLP_HOLD_MS.
// Any error, an exhausted time budget or binary content passes the response through unchanged.
const DLP_CAP = 'dlp1';
const DLP_MODES = ['off', 'detect', 'swap'];
const DLP_MAX_RULES = 64;
const DLP_PEM_MAX = 8192;          // a private key block longer than this is not looked at
const DLP_URI_SPAN = 256;          // bytes read after `scheme://` when looking for a password
const DLP_HOLD_MS = 100;           // an unfinished candidate waits this long for the next piece
const DLP_VAULT_MAX = 64;
const DLP_VAULT_MIN_LEN = 20;
const DLP_TOKEN_MAX = 512;
const DLP_CT_DEFAULT = ['text/', 'application/json', 'application/xml', 'application/x-ndjson'];
// A script, a style sheet or an SVG image served as a file is not looked at. What says so is the response: the path
// ends in the extension and the Content-Type is the one that extension stands for. The path alone decides nothing.
const DLP_STATIC_RX = /\.(m?js|css|svg)$/;
const DLP_STATIC_JS = /^(?:text|application)\/(?:x-)?(?:java|ecma)script[ \t]*(?:;|$)/;
const DLP_STATIC_CT = { js: DLP_STATIC_JS, mjs: DLP_STATIC_JS, css: /^text\/css[ \t]*(?:;|$)/, svg: /^image\/svg\+xml[ \t]*(?:;|$)/ };
// Headers that are computed from a body: they are taken off a response in which the check changed bytes.
const DLP_VALIDATORS = ['ETag', 'Content-MD5', 'Digest', 'Content-Digest', 'Repr-Digest'];
const DLP_SHAPE_RX = /^(?:\/(?:~[0-9]{1,3})?){1,12}$/;   // what a reported path looks like: `/~7/~5`
const DLP_ID_RX = /^[A-Za-z0-9_.-]{1,24}$/;
const DLP_SCHEME_RX = /^[a-z][a-z0-9+.-]{1,15}$/;
const DLP_ALPHABETS = {
  b64url: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
  alnum_dash_us: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
  b64: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
  b62: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
  hex: '0123456789abcdef',
  b32upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
};
// Extra characters a value of the set may contain although a made-up value never uses them.
const DLP_ALSO = { b64: '=', hex: 'ABCDEF' };
// Prefixes that ordinary text starts with. A rule anchored on one of them (or on a word of them with punctuation
// around it) is refused together with its whole section.
const DLP_BROAD = new Set(('http https ftp ws wss file data mailto tel javascript about blob urn bearer basic token tokens secret secrets password passwd '
  + 'apikey api_key api-key key keys auth authorization session cookie user users admin test tests null true false undefined function return class '
  + 'const import export select insert update delete from where error errors message content application text json html xml doctype script style '
  + 'width height color title name value type www com charset utf-8 static assets public private default index http: https: data: text/ id uuid '
  + 'href src link meta body head div span form input button label table image img video audio font the and for with this that '
  // names of fields and path parts that the answers of a login or an API carry
  + 'access_token refresh_token id_token token_type expires_in expires_at csrf csrftoken csrf_token xsrf xsrf_token sessionid session_id sid jwt '
  + 'nonce state code scope email username login logout account accounts profile phone address client_id client_secret redirect_uri grant_type '
  + 'api_secret secret_key access_key private_key public_key signature hash result results status success item items list page next cursor total '
  + 'count created_at updated_at timestamp description url uri path version api api/v1 api/v2 api/v3 v1 v2 v3 rest graphql oauth oauth2 callback '
  + 'redirect').split(' '));
/** The words of that table, sorted: the three engines and a paired rule server hold the same ones. */
export const DLP_BROAD_WORDS = Object.freeze([...DLP_BROAD].sort());
// What one response may cost at most, whatever a policy says: name -> lowest, fixed maximum, value in force when
// the operator names none (`dlpLimits`). A policy can lower a limit, never raise it.
const DLP_LIMITS = {
  budget_us: [100, 10000, 2000],        // processor time spent on one response, in microseconds
  max_scan: [1024, 4194304, 1048576],   // bytes of one response that are looked at
};
// The kinds of content a policy may name. An entry of a policy outside them is left out; the operator can add
// kinds locally (`dlpContentTypes`).
const DLP_CT_MAY = ['text/', 'application/json', 'application/xml', 'application/x-ndjson', 'application/ld+json', 'application/problem+json', 'application/yaml', 'application/x-yaml', 'application/xhtml+xml'];
const DLP_CT_RX = /^(?:text|application)\/[a-z0-9.+*-]{0,60}$/;
const DLP_BROAD_SCHEMES = new Set('http https ftp ftps ws wss file data mailto tel javascript about blob urn chrome git ssh'.split(' '));

const dlpTable = (chars) => { const t = new Uint8Array(256); for (let i = 0; i < chars.length; i++) t[chars.charCodeAt(i)] = 1; return t; };
const DLP_SETS = Object.fromEntries(Object.keys(DLP_ALPHABETS).map((k) => [k, dlpTable(DLP_ALPHABETS[k] + (DLP_ALSO[k] || ''))]));
const DLP_ALNUM = dlpTable(DLP_ALPHABETS.b62);
const DLP_B64 = dlpTable(DLP_ALPHABETS.b64);
// 1 lower, 2 upper, 4 digit, 8 anything else
const DLP_CLASS = (() => { const t = new Uint8Array(256).fill(8); for (let c = 97; c <= 122; c++) t[c] = 1; for (let c = 65; c <= 90; c++) t[c] = 2; for (let c = 48; c <= 57; c++) t[c] = 4; return t; })();
// Bytes after `scheme://` that end the part a password can be in.
const DLP_URI_END = (() => { const t = new Uint8Array(256); for (let c = 0; c <= 32; c++) t[c] = 1; for (let c = 127; c < 256; c++) t[c] = 1; for (const ch of '"\'<>\\`/?#') t[ch.charCodeAt(0)] = 1; return t; })();
// Bytes before a digit that rule out a card number: letters, digits and . - _ / = + # % & (a decimal, an identifier, a path, a query).
const DLP_NOT_BEFORE_CARD = (() => { const t = dlpTable(DLP_ALPHABETS.b62 + '.-_/=+#%&'); for (let c = 128; c < 256; c++) t[c] = 1; return t; })();
// Bytes a value can go on with after a piece of it was let go (see DlpEngine.release). A key block has rules of its
// own (dlpPemGo), and a card number is never followed.
const DLP_GOES_ON = (() => {
  const other = new Uint8Array(256);
  for (let c = 33; c < 127; c++) other[c] = 1;
  for (const ch of '"\'<>\\`@,;&(){}[]') other[ch.charCodeAt(0)] = 0;
  return other;
})();
// Bytes that mean the content is not text: control characters, and bytes that never occur in UTF-8.
const DLP_BINARY = (() => { const t = new Uint8Array(256); for (let c = 0; c < 32; c++) if (c !== 9 && c !== 10 && c !== 12 && c !== 13 && c !== 27) t[c] = 1; t[0xc0] = 1; t[0xc1] = 1; for (let c = 0xf5; c < 256; c++) t[c] = 1; return t; })();

/** True when a literal prefix is too common in ordinary text to anchor a response rule on. */
export function dlpAnchorIsTooBroad(anchor) {
  const a = String(anchor);
  if (a.length < 4 || a.length > 32 || !/^[\x21-\x7e]+$/.test(a)) return true;
  // A quote, a colon, a slash, a bracket, an equals sign: the prefix is shaped like a field name, a path or markup,
  // not like the start of a value.
  if (!/^[A-Za-z0-9_.+-]+$/.test(a)) return true;
  if (/^[a-z0-9]+$/.test(a) && a.length < 6) return true;
  if ((a.match(/[A-Za-z0-9]/g) || []).length < 3) return true;
  if (/^(.)\1*$/.test(a) || /^[0-9]+$/.test(a)) return true;
  if (a.startsWith('eyJ')) return true; // the start of every signed web token: never matched by shape
  const low = a.toLowerCase();
  const core = low.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '');
  return DLP_BROAD.has(low) || DLP_BROAD.has(core);
}

// The `dlp` section. Returns { value } with the cleaned section, or { reason }. A rule of a kind, action,
// character set or scheme this release does not know is left out (so later releases can add some); anything
// malformed, too many rules, a prefix that ordinary text starts with or a length outside the limits rejects the
// whole section.
function validateDlp(sec) {
  if (!isRecordObject(sec)) return { reason: 'bad_type' };
  if (!DLP_MODES.includes(sec.mode)) return { reason: 'bad_mode' };
  const out = { mode: sec.mode, ct: DLP_CT_DEFAULT.slice(), maxScan: 1048576, budgetUs: 2000, skip: [], salt: '', rules: [], dropped: 0 };
  if (sec.ct !== undefined) {
    if (!Array.isArray(sec.ct) || sec.ct.length > 16) return { reason: 'bad_ct' };
    for (const x of sec.ct) if (typeof x !== 'string' || !DLP_CT_RX.test(x)) return { reason: 'bad_ct' };
    out.ct = sec.ct.slice();
  }
  if (sec.max_scan !== undefined) { if (!policyInt(sec.max_scan, 1024, 16777216)) return { reason: 'bad_limit' }; out.maxScan = sec.max_scan; }
  if (sec.budget_us !== undefined) { if (!policyInt(sec.budget_us, 100, 50000)) return { reason: 'bad_limit' }; out.budgetUs = sec.budget_us; }
  if (sec.skip_prefixes !== undefined) {
    if (!Array.isArray(sec.skip_prefixes) || sec.skip_prefixes.length > 32) return { reason: 'bad_prefix' };
    for (const x of sec.skip_prefixes) if (typeof x !== 'string' || x.length > 128 || !/^\/[\x21-\x7e]*$/.test(x)) return { reason: 'bad_prefix' };
    out.skip = sec.skip_prefixes.map((x) => x.toLowerCase());
  }
  if (sec.salt !== undefined) { if (typeof sec.salt !== 'string' || !/^[A-Za-z0-9_.-]{0,64}$/.test(sec.salt)) return { reason: 'bad_salt' }; out.salt = sec.salt; }
  const rules = sec.rules === undefined ? [] : sec.rules;
  if (!Array.isArray(rules)) return { reason: 'bad_type' };
  if (rules.length > DLP_MAX_RULES) return { reason: 'too_many' };
  const ids = new Set();
  const anchors = new Set();
  const single = new Set();
  for (const r of rules) {
    if (!isRecordObject(r) || typeof r.id !== 'string' || !DLP_ID_RX.test(r.id) || typeof r.kind !== 'string' || typeof r.act !== 'string') return { reason: 'bad_rule' };
    if (r.class !== undefined && (typeof r.class !== 'string' || !POLICY_NAME_RX.test(r.class))) return { reason: 'bad_rule' };
    if (ids.has(r.id)) return { reason: 'dup_id' };
    ids.add(r.id);
    const rule = { id: r.id, kind: r.kind, cls: r.class || 'secret', act: r.act };
    const known = ['detect', 'swap', 'mask'].includes(r.act);
    if (r.kind === 'prefix_token' || r.kind === 'fixed_token') {
      if (typeof r.anchor !== 'string' || typeof r.charset !== 'string') return { reason: 'bad_rule' };
      if (r.anchor.length < 4 || r.anchor.length > 32 || !/^[\x21-\x7e]+$/.test(r.anchor)) return { reason: 'bad_anchor' };
      if (dlpAnchorIsTooBroad(r.anchor)) return { reason: 'broad_anchor' };
      // Lengths count the whole value, prefix included, and leave at least 8 characters after the prefix.
      const lo = r.kind === 'fixed_token' ? r.len : r.min;
      const hi = r.kind === 'fixed_token' ? r.len : r.max;
      if (!policyInt(lo, 16, DLP_TOKEN_MAX) || !policyInt(hi, lo, DLP_TOKEN_MAX) || lo < r.anchor.length + 8) return { reason: 'bad_length' };
      if (anchors.has(r.anchor)) return { reason: 'dup_anchor' };
      anchors.add(r.anchor);
      if (!known || !hasOwn(DLP_ALPHABETS, r.charset)) { out.dropped++; continue; }
      rule.anchor = r.anchor; rule.charset = r.charset; rule.min = lo; rule.max = hi;
    } else if (r.kind === 'uri_password') {
      if (!Array.isArray(r.schemes) || r.schemes.length < 1 || r.schemes.length > 16) return { reason: 'bad_rule' };
      for (const sc of r.schemes) {
        if (typeof sc !== 'string' || !DLP_SCHEME_RX.test(sc)) return { reason: 'bad_rule' };
        if (DLP_BROAD_SCHEMES.has(sc)) return { reason: 'broad_anchor' };
        if (anchors.has(`${sc}://`)) return { reason: 'dup_anchor' };
        anchors.add(`${sc}://`);
      }
      if (!known) { out.dropped++; continue; }
      rule.schemes = r.schemes.slice();
    } else if (r.kind === 'pem_block' || r.kind === 'luhn_card' || r.kind === 'vault') {
      if (single.has(r.kind)) return { reason: 'dup_rule' };
      single.add(r.kind);
      if (!known) { out.dropped++; continue; }
      // A card number is only ever counted or masked.
      if (r.kind === 'luhn_card' && r.act === 'swap') rule.act = 'mask';
    } else {
      // `checksum_id` (no scheme implemented in this release) and kinds added later.
      out.dropped++;
      continue;
    }
    out.rules.push(rule);
  }
  return { value: out };
}

// Values taken from the process environment for the `vault` rule. They are kept in this module only: nothing
// that prints, serialises or reports an engine can reach them.
const DLP_VAULTS = new WeakMap();
// A named variable is still left out when its name says the value is public or is not a secret at all (a
// publishable or site key, a client id, a name, a path, an address), or when the value starts like a publishable key.
const DLP_ENV_NOT_RX = /PUBLIC|PUBLISHABLE|SITE_?KEY|ANON|CLIENT_?ID|^(?:VITE|REACT_APP|GATSBY)_|(?:^|_)(?:ID|NAME|REALM|PATH|URL)(?:_|$)/i;
const DLP_ENV_NAME_RX = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
// `dlpEnv` / REDME_SHIELD_DLP_ENV: the names of the variables, never "all of them". Returns { names, all }.
function dlpEnvNames(v) {
  const list = Array.isArray(v) ? v : typeof v === 'string' ? envList(v) : [];
  const all = v === true || (list.length === 1 && ['1', 'true', 'on', 'yes', 'all', '*'].includes(String(list[0]).toLowerCase()));
  return { all, names: all ? [] : [...new Set(list.filter((x) => typeof x === 'string' && DLP_ENV_NAME_RX.test(x)))].slice(0, DLP_VAULT_MAX) };
}
class DlpVault {
  // `names`: the variables the operator named. `extra`: the engine's own secrets.
  constructor(env, extra, names = []) {
    this.refused = 0;
    const found = [];
    const seen = new Set();
    const take = (v) => {
      const s = String(v || '');
      if (s.length < DLP_VAULT_MIN_LEN || s.length > DLP_TOKEN_MAX || seen.has(s) || found.length >= DLP_VAULT_MAX) return;
      if (!/^[\x21-\x7e]+$/.test(s) || /^[/.~]/.test(s) || s.includes('://') || new Set(s).size < 10) return;
      seen.add(s);
      found.push(Buffer.from(s, 'latin1'));
    };
    for (const v of extra) take(v);
    for (const name of [...names].sort()) {
      const value = env[name];
      if (value === undefined || value === '') continue;
      if (DLP_ENV_NOT_RX.test(name) || /^pk_/.test(String(value))) { this.refused++; continue; }
      take(value);
    }
    DLP_VAULTS.set(this, found);
    this.size = found.length;
  }
  toJSON() { return '[vault]'; }
  toString() { return '[vault]'; }
  [Symbol.for('nodejs.util.inspect.custom')]() { return '[vault]'; }
}

// The inner loop of the response check: the next position at or after i that needs a closer look, or n. Kept apart
// and small so that it runs as fast as a byte loop can: one table lookup for nearly every byte of ordinary text.
function dlpSkip(buf, i, n, first, pair, before) {
  const fast = n - 3;
  for (; i < fast; i++) {
    const b = buf[i];
    const f = first[b];
    if (f === 0) continue;
    if (f === 1) { if (pair[(b << 8) | buf[i + 1]] !== 0) return i; continue; }
    if (f === 2) {
      // A card number starts with 2 to 6, is not part of a word, a decimal or a path, begins with four digits
      // and has a digit or a separator twelve places on.
      if (b < 50 || b > 54 || DLP_NOT_BEFORE_CARD[i > 0 ? buf[i - 1] : before] !== 0) continue;
      if ((first[buf[i + 1]] & first[buf[i + 2]] & first[buf[i + 3]] & 2) === 0) continue;
      if (i + 12 < n) { const c = buf[i + 12]; if ((first[c] & 2) === 0 && c !== 32 && c !== 45) continue; }
      return i;
    }
    return i;
  }
  for (; i < n; i++) if (first[buf[i]] !== 0) return i;
  return n;
}

const DLP_PEM_HEAD_END = Buffer.from('PRIVATE KEY-----');
const DLP_CARD_ENT = Object.freeze({ type: 'card', rule: null });
const DLP_NO = 0;
const DLP_NEED = 1;
const DLP_HIT = 2;
const DLP_PEM_BEGIN = Buffer.from('-----BEGIN ');
const DLP_PEM_END = Buffer.from('-----END ');
const DLP_PEM_LABEL = Buffer.from('PRIVATE KEY');

// The @ that ends the user name and password of an address: the first one after `colon` with a host after it (a
// name, or an address in brackets) and then the end of the address, a port, or the next host of a list. -1 when
// there is none.
const DLP_HOST = dlpTable(`${DLP_ALPHABETS.b62}._-`);
function dlpUriAt(buf, colon, j) {
  for (let p = colon + 1; p < j; p++) {
    if (buf[p] !== 64) continue;
    let q = p + 1;
    if (q < j && buf[q] === 91) {
      q++;
      while (q < j && q - p <= 49 && buf[q] !== 93 && buf[q] !== 64) q++;
      if (q >= j || buf[q] !== 93) continue;
      q++;
    } else {
      while (q < j && DLP_HOST[buf[q]]) q++;
      if (q === p + 1) continue;
    }
    if (q === j || buf[q] === 44 || buf[q] === 59) return p;
    if (buf[q] !== 58) continue;
    let r = q + 1;
    while (r < j && r - q <= 5 && buf[r] >= 48 && buf[r] <= 57) r++;
    if (r > q + 1 && (r === j || (!DLP_ALNUM[buf[r]] && buf[r] !== 64))) return p;
  }
  return -1;
}

// Key material that follows a first part that went out (see DlpEngine.release). Only lines of base64 characters are
// replaced, and a line counts only when its end has been seen: a line end (CR, LF, or the two characters \n, \r of a
// key inside a JSON string). A line shorter than DLP_PEM_LINE characters counts only as the last one, with the END
// line after it. A space, a hyphen, a dot or any other character ends the continuation, and the line it stands on
// stays as written: the sentence after an example key, an example cut short, and the END line are not key
// material. A line whose end is not in the piece waits for the next piece (`ct.waitAt`; `ct.last` when it is a short
// line that has ended), unless it is longer than any line of a key block (DLP_PEM_OPEN): then it is replaced as it
// comes. `dry` reads bytes that have gone out already: nothing waits. `letGo` reads what waited when the wait has
// ended: a line of which DLP_PEM_LINE characters have been read is replaced as far as it has come; a shorter start
// of a line, and more of a line that began as written (`ct.clear`), goes out as written, and the rest of that
// line with it. Positions of the bytes to replace are added to
// `ranges` in pairs. Returns how many bytes of `buf` were read as key material; `ct.stop` says that the
// continuation is over.
const DLP_PEM_LINE = 24;
const DLP_PEM_SHORT = 64;      // the shortest body of a key block that is looked at (and then only a whole structure)
// Whether a base64 body of `chars` characters is a whole private key in the common wrapping (PKCS#8): its first
// eight characters, `first`, say "a structure of exactly this many bytes, version 0 or 1, then the name of an
// algorithm" (version 1 is the same wrapping with room for the public key).
function dlpKeyWhole(first, chars) {
  const v = (c) => (c >= 65 && c <= 90 ? c - 65 : c >= 97 && c <= 122 ? c - 71 : c >= 48 && c <= 57 ? c + 4 : c === 43 ? 62 : 63);
  const hi = (v(first[0]) << 18) | (v(first[1]) << 12) | (v(first[2]) << 6) | v(first[3]);   // bytes 0 to 2
  const lo = (v(first[4]) << 18) | (v(first[5]) << 12) | (v(first[6]) << 6) | v(first[7]);   // bytes 3 to 5
  const len = (hi >> 8) & 0xff;
  return (hi >> 16) === 0x30 && len < 0x80 && len + 2 === Math.floor(chars * 3 / 4) && (hi & 0xff) === 0x02 && (lo === 0x010030 || lo === 0x010130);
}
const DLP_PEM_OPEN = 80;
const DLP_PEM_WAIT = 120;
function dlpPemGo(ct, buf, from, lim, final, ranges, dry = false, letGo = false) {
  let ln = ct.ln;
  let skip = ct.skip;
  let esc = ct.esc;
  let pad = ct.pad;
  let rs = -1;        // where the line being read starts in this piece, -1 when nothing of it has been read
  let cnt = 0;
  let ss = -1;        // a short line that has ended, and where it ended
  let se = -1;
  let stopAt = -1;
  ct.waitAt = -1;
  ct.stop = false;
  ct.last = false;
  for (let j = from; j < lim; j++) {
    const b = buf[j];
    let end = -1;     // this byte ends a line: where the line's characters end
    if (esc) {
      esc = false;
      if (b === 110 || b === 114) end = j > from ? j - 1 : from;
      else if (b === 47 && !pad && ss < 0) { if (rs < 0) rs = j > from ? j - 1 : j + 1; cnt++; continue; }
      else { stopAt = j > from ? j - 1 : from; break; }
    } else if (b === 92) { esc = true; continue; } else if (b === 10 || b === 13) end = j;
    if (end >= 0) {
      if (rs >= 0 && !skip) { if (ln + cnt >= DLP_PEM_LINE) ranges.push(rs, end); else { ss = rs; se = end; } }
      rs = -1; cnt = 0; ln = 0; skip = false; pad = false; ct.clear = false;
      continue;
    }
    if (ss >= 0) {
      // after a short line only the END line can follow
      if (b === 45) { ranges.push(ss, se); ss = -1; }
      stopAt = j;
      break;
    }
    if (DLP_B64[b] && !pad) { if (rs < 0) rs = j; cnt++; continue; }
    if (b === 61) { if (rs < 0) rs = j; pad = true; continue; }
    stopAt = j;
    break;
  }
  if (stopAt >= 0) {
    // not key material: the line stays as written, and the rules look at it again
    ct.stop = true;
    if (rs >= 0 && rs < stopAt) stopAt = rs;
    return ss >= 0 && ss < stopAt ? ss : stopAt;
  }
  if (lim < buf.length) {
    // the longest key that is followed has been read
    ct.stop = true;
    return rs >= 0 && !skip ? Math.min(rs, lim) : lim;
  }
  if (rs >= 0 && !skip && !dry) {
    if (letGo ? !ct.clear && ln + cnt >= DLP_PEM_LINE : ln + cnt >= DLP_PEM_OPEN) ranges.push(rs, esc ? lim - 1 : lim);
    else if (letGo) skip = true;
    else if (!final) { ct.waitAt = rs < lim ? rs : lim; esc = false; pad = false; cnt = 0; }
  } else if (ss >= 0 && !final && !letGo) { ct.waitAt = ss; ct.last = true; esc = false; }
  // What waits is never more than a line and a half: beyond that it is not a line of a key block.
  if (ct.waitAt >= 0 && lim - ct.waitAt > DLP_PEM_WAIT) { const at = ct.waitAt; ct.waitAt = -1; ct.stop = true; return at; }
  if (dry) ct.clear = ln + cnt > 0;   // the line that was being written when the wait ended began as written
  ct.ln = ln + cnt;
  ct.skip = skip;
  ct.esc = esc;
  ct.pad = pad;
  return ct.waitAt >= 0 ? ct.waitAt : lim;
}

// A policy section made ready for use. Everything that could hold a secret is in private fields.
class DlpEngine {
  #first = new Uint8Array(256);  // 1: a rule starts with this byte, 2: a digit (card numbers), 4: not text
  #byFirst = new Array(256).fill(null);
  #pair = new Uint8Array(65536);  // 1 where two bytes in a row start a rule
  #fill = new Map();
  #key;
  #pfxU;
  #canaryIn;
  #mint;
  #salt;
  #luhn = null;
  #m = { s: 0, e: 0, next: 0 };
  #pemFirst = new Uint8Array(8);   // the first characters of the body of a key block (see #pem)
  constructor(value, mode, { key, pfxU, canaryIn, mint, vault = null, envSwap = false, allow = [], limits = null, ctMay = DLP_CT_MAY }) {
    this.mode = mode;
    this.swap = mode === 'swap';
    // The lower of what the policy says and what is allowed here; a kind of content outside the allowed ones is left out.
    const lim = limits || { budget_us: DLP_LIMITS.budget_us[2], max_scan: DLP_LIMITS.max_scan[2] };
    this.ct = value.ct.filter((x) => ctMay.some((m) => x.startsWith(m)));
    this.maxScan = Math.min(value.maxScan, lim.max_scan);
    this.budgetMs = Math.min(value.budgetUs, lim.budget_us) / 1000;
    this.skip = [...new Set([...value.skip, ...allow])];
    this.rules = value.rules.length;
    this.#salt = value.salt;
    this.#key = key;
    this.#pfxU = Buffer.from(pfxU);
    this.#canaryIn = canaryIn;
    this.#mint = mint;
    const add = (bytes, type, rule, extra) => {
      const b = bytes[0];
      if (!this.#byFirst[b]) this.#byFirst[b] = [];
      this.#byFirst[b].push({ a: bytes, type, rule, ...extra });
      this.#first[b] |= 1;
      this.#pair[(b << 8) | bytes[1]] = 1;
    };
    const anchored = [];
    for (const r of value.rules) {
      // An environment value is counted; it is replaced only where the operator asked for that as well.
      if (r.kind === 'vault') { if (vault) { const vr = envSwap ? r : { ...r, act: 'detect' }; for (const v of DLP_VAULTS.get(vault) || []) add(v, 'vault', vr); } }
      else if (r.kind === 'prefix_token' || r.kind === 'fixed_token') anchored.push([Buffer.from(r.anchor), r.kind === 'fixed_token' ? 'fixed' : 'prefix', r, { set: DLP_SETS[r.charset], mixed: !['hex', 'b32upper'].includes(r.charset), canary: r.charset === 'b64url' || r.charset === 'alnum_dash_us', alpha: DLP_ALPHABETS[r.charset] }]);
      else if (r.kind === 'uri_password') for (const sc of r.schemes) anchored.push([Buffer.from(`${sc}://`), 'uri', r, {}]);
      else if (r.kind === 'pem_block') anchored.push([DLP_PEM_BEGIN, 'pem', r, {}]);
      else if (r.kind === 'luhn_card') this.#luhn = r;
    }
    // Exact values first, then the longest prefix first; the order rules were given in breaks ties.
    anchored.sort((x, y) => y[0].length - x[0].length);
    for (const [bytes, type, rule, extra] of anchored) add(bytes, type, rule, extra);
    if (this.#luhn) for (let c = 48; c <= 57; c++) this.#first[c] |= 2;
    for (let c = 0; c < 256; c++) if (DLP_BINARY[c]) this.#first[c] = 4;
  }
  toJSON() { return { mode: this.mode, rules: this.rules }; }
  [Symbol.for('nodejs.util.inspect.custom')]() { return `[dlp ${this.mode}, ${this.rules} rule(s)]`; }

  // A new response. `tail` is the last four bytes passed on (context for the checks at the start of a piece).
  begin(ip, clock = nowMs) {
    return { ip, clock, carry: null, held: null, cont: null, tail: [0, 0, 0, 0], scanned: 0, spent: 0, done: false, changed: false, found: null, partial: 0, why: '' };
  }

  // Bytes are deterministic for (salt, rule, length); the value being replaced is never an input.
  #filler(rule, len, alpha) {
    const k = `${rule.id}|${len}|${alpha.length}`;
    let out = this.#fill.get(k);
    if (out) return out;
    out = Buffer.allocUnsafe(len);
    for (let pos = 0, ctr = 0; pos < len; ctr++) {
      const blk = crypto.createHmac('sha256', this.#key).update(`${this.#salt}|${rule.id}|${len}|${ctr}`).digest();
      for (let j = 0; j < 32 && pos < len; j++) out[pos++] = alpha.charCodeAt(blk[j] % alpha.length);
    }
    if (this.#fill.size >= 256) this.#fill.clear();
    this.#fill.set(k, out);
    return out;
  }

  // Byte `k` places before position i (k >= 1), 0 when there is none.
  static #back(st, buf, i, k) {
    const p = i - k;
    if (p >= 0) return buf[p];
    return p >= -4 ? st.tail[4 + p] : 0;
  }

  #matchAnchor(buf, i, n, final, a) {
    const have = n - i;
    const len = a.length;
    const m = have < len ? have : len;
    for (let k = 1; k < m; k++) if (buf[i + k] !== a[k]) return DLP_NO;
    if (have < len) return final ? DLP_NO : DLP_NEED;
    return DLP_HIT;
  }

  #token(st, buf, i, n, final, ent) {
    const r = this.#matchAnchor(buf, i, n, final, ent.a);
    if (r !== DLP_HIT) return r;
    const set = ent.set;
    const p = DlpEngine.#back(st, buf, i, 1);
    if (DLP_ALNUM[p] || set[p]) return DLP_NO;
    const rule = ent.rule;
    const limit = i + rule.max;
    let j = i + ent.a.length;
    let classes = 0;
    while (j < n && j <= limit && set[buf[j]]) { classes |= DLP_CLASS[buf[j]]; j++; }
    if (j > limit) return DLP_NO;           // longer than any value of this rule
    if (j === n && !final) return DLP_NEED;
    if (j - i < rule.min) return DLP_NO;
    // A real key mixes letters and digits; a word or an identifier made of letters only is not one.
    if (ent.mixed && !((classes & 4) && (classes & 3))) return DLP_NO;
    const m = this.#m; m.s = i; m.e = j; m.next = j;
    return DLP_HIT;
  }

  #uri(st, buf, i, n, final, ent) {
    const r = this.#matchAnchor(buf, i, n, final, ent.a);
    if (r !== DLP_HIT) return r;
    const p = DlpEngine.#back(st, buf, i, 1);
    if (DLP_ALNUM[p] || p === 43 || p === 45 || p === 46) return DLP_NO;
    const s = i + ent.a.length;
    const stop = Math.min(n, s + DLP_URI_SPAN);
    let j = s;
    let colon = -1;
    let last = -1;
    for (; j < stop; j++) {
      const b = buf[j];
      if (DLP_URI_END[b]) break;
      if (b === 58) { if (colon < 0) colon = j; } else if (b === 64) last = j;
    }
    if (j === n && j - s < DLP_URI_SPAN && !final) return DLP_NEED;
    if (last < 0 || colon < 0 || colon > last) return DLP_NO;
    // The password ends at the @ that has a host after it. In a list of hosts a later @ belongs to another host, so
    // the first such @ is tried first; a password can hold an @ itself, so the last @ is tried after it.
    let at = dlpUriAt(buf, colon, j);
    if (at >= 0 && at !== last && !DlpEngine.#password(buf, colon, at, j, DLP_URI_SPAN)) at = -1;
    if (at < 0) { at = last; if (!DlpEngine.#password(buf, colon, at, j, 128)) return DLP_NO; }
    else if (at === last && !DlpEngine.#password(buf, colon, at, j, DLP_URI_SPAN)) return DLP_NO;
    const m = this.#m; m.s = colon + 1; m.e = at; m.next = at;
    return DLP_HIT;
  }

  // True when the bytes between `colon` and `at` read like a password: 8 to `max` bytes, no placeholder, no plain
  // word, and something after the @.
  static #password(buf, colon, at, j, max) {
    const len = at - colon - 1;
    if (at + 1 >= j || len < 8 || len > max) return false;
    const f = buf[colon + 1];
    if (f === 36 || f === 123 || f === 37 || f === 91 || f === 42 || f === 40) return false; // a placeholder: $VAR {x} %s [x] *** (x)
    if (len > 128) {
      // so long, it may be a list of hosts with a user name at its end: a port is one to five digits and then
      // anything but a letter or a digit
      let d = colon + 1;
      while (d < at && d - colon <= 6 && buf[d] >= 48 && buf[d] <= 57) d++;
      if (d > colon + 1 && d - colon <= 6 && !DLP_ALNUM[buf[d]]) return false;
    }
    if (len < 16) {
      let classes = 0;
      for (let k = colon + 1; k < at; k++) classes |= DLP_CLASS[buf[k]];
      if (classes === 1 || classes === 2 || classes === 4 || classes === 8) return false; // a plain word
    }
    return true;
  }

  #pem(st, buf, i, n, final, ent) {
    const r = this.#matchAnchor(buf, i, n, final, ent.a);
    if (r !== DLP_HIT) return r;
    let j = i + 11;
    const labelEnd = Math.min(n, j + 49);
    while (j < labelEnd && (buf[j] === 32 || (buf[j] >= 65 && buf[j] <= 90))) j++;
    if (j === n) return final ? DLP_NO : DLP_NEED;
    if (buf[j] !== 45 || j - (i + 11) < 11 || j - (i + 11) > 48) return DLP_NO;
    if (buf.compare(DLP_PEM_LABEL, 0, 11, j - 11, j) !== 0) return DLP_NO;
    for (let k = 0; k < 5; k++) {
      if (j + k >= n) return final ? DLP_NO : DLP_NEED;
      if (buf[j + k] !== 45) return DLP_NO;
    }
    const body = j + 5;
    const cap = i + DLP_PEM_MAX;
    // The end is looked for within the longest block that is looked at, never to the end of the piece.
    let e = buf.subarray(body, Math.min(n, cap + 9)).indexOf(DLP_PEM_END);
    if (e >= 0) e += body;
    if (e >= 0 && e + 9 > n) e = -1;
    if (e < 0 || e + 9 > cap) {
      if (e < 0 && n < cap && !final) {
        // Not complete yet. Give up early when what has arrived cannot be the body of a key.
        for (let k = body; k < n; k++) { const b = buf[k]; if (!(DLP_B64[b] || b === 61 || b === 10 || b === 13 || b === 92 || b === 32 || b === 45)) return DLP_NO; }
        return DLP_NEED;
      }
      return DLP_NO;
    }
    let chars = 0;
    const first = this.#pemFirst;
    for (let k = body; k < e; k++) {
      const b = buf[k];
      if (b === 92) { k++; continue; }      // an escaped line break inside a JSON string
      if (DLP_B64[b]) { if (chars < 8) first[chars] = b; chars++; }
      else if (!(b === 61 || b === 10 || b === 13 || b === 32)) return DLP_NO;
    }
    // A body of 100 characters or more is a key. A shorter one (the keys of the short curves: 64 characters) is one
    // only when it is a whole key: see dlpKeyWhole.
    if (chars < 100 && !(chars >= DLP_PEM_SHORT && dlpKeyWhole(first, chars))) return DLP_NO;
    const m = this.#m; m.s = body; m.e = e; m.next = e;
    return DLP_HIT;
  }

  #vault(st, buf, i, n, final, ent) {
    const r = this.#matchAnchor(buf, i, n, final, ent.a);
    if (r !== DLP_HIT) return r;
    const m = this.#m; m.s = i; m.e = i + ent.a.length; m.next = m.e;
    return DLP_HIT;
  }

  // A payment card number: 13 to 19 digits, alone or in groups divided by single spaces or hyphens, that passes
  // the check-digit test. A bare number in JSON (an id, a timestamp) is not looked at.
  #card(st, buf, i, n, final) {
    const first = buf[i];
    if (first < 50 || first > 54 || DLP_NOT_BEFORE_CARD[DlpEngine.#back(st, buf, i, 1)]) return DLP_NO;
    let j = i;
    let digits = 0;
    let seps = 0;
    let sepCh = 0;
    let group = 0;
    let groupsOk = true;
    let nGroups = 0;
    let sum = 0;
    let same = true;
    const ds = st.digits || (st.digits = new Uint8Array(20));
    const sizes = st.sizes || (st.sizes = new Uint8Array(8));
    const stop = Math.min(n, i + 40);
    for (; j < stop; j++) {
      const b = buf[j];
      if (b >= 48 && b <= 57) {
        if (digits >= 20) return DLP_NO;
        ds[digits++] = b - 48;
        if (b !== first) same = false;
        group++;
      } else if (b === 32 || b === 45) {
        if (j + 1 >= n) { if (!final) return DLP_NEED; break; }
        const nb = buf[j + 1];
        if (!(nb >= 48 && nb <= 57)) break;
        if (sepCh && sepCh !== b) groupsOk = false;
        sepCh = b;
        if (nGroups < 8) sizes[nGroups] = group;
        nGroups++;
        group = 0;
        seps++;
      } else break;
    }
    if (j === n && !final) return DLP_NEED;
    if (j === i + 40 && j < n) return DLP_NO;
    if (j < n) { const b = buf[j]; if (DLP_ALNUM[b] || b === 95 || b >= 128) return DLP_NO; }
    if (digits < 13 || digits > 19 || same) return DLP_NO;
    if (seps) {
      if (nGroups < 8) sizes[nGroups] = group;
      nGroups++;
      if (!groupsOk || nGroups > 5) return DLP_NO;
      let fours = true;
      for (let k = 0; k < nGroups - 1; k++) if (sizes[k] !== 4) fours = false;
      const amex = nGroups === 3 && sizes[0] === 4 && sizes[1] === 6 && (sizes[2] === 5 || sizes[2] === 4);
      if (!((fours && sizes[nGroups - 1] >= 1 && sizes[nGroups - 1] <= 4) || amex)) return DLP_NO;
    } else {
      // No separators: a number right after `:`, `,` or `[` is a JSON number, not text.
      let q = 0;
      for (let k = 1; k <= 4; k++) { q = DlpEngine.#back(st, buf, i, k); if (q !== 32 && q !== 9 && q !== 10 && q !== 13) break; }
      if (q === 58 || q === 44 || q === 91) return DLP_NO;
    }
    for (let k = digits - 1, dbl = false; k >= 0; k--, dbl = !dbl) { let d = ds[k]; if (dbl) { d *= 2; if (d > 9) d -= 9; } sum += d; }
    if (sum % 10 !== 0) return DLP_NO;
    const m = this.#m; m.s = i; m.e = j; m.next = j;
    return DLP_HIT;
  }

  // The made-up bytes for a hit, or null when the value is only counted. `out.act` says what was done.
  #replacement(st, buf, ent, rule, s, e, out) {
    const act = this.swap ? rule.act : 'detect';
    out.act = 'detect';
    if (act === 'detect') return null;
    const len = e - s;
    const type = ent ? ent.type : 'card';
    const rep = Buffer.allocUnsafe(len);
    buf.copy(rep, 0, s, e);
    if (type === 'card') {
      let seen = 0;
      let total = 0;
      for (let k = 0; k < len; k++) if (rep[k] >= 48 && rep[k] <= 57) total++;
      for (let k = 0; k < len; k++) if (rep[k] >= 48 && rep[k] <= 57) { if (seen >= 6 && seen < total - 4) rep[k] = 42; seen++; }
      out.act = 'mask';
      return rep;
    }
    if (type === 'pem') {
      const fill = act === 'mask' ? null : this.#filler(rule, len, DLP_ALPHABETS.b64);
      for (let k = 0; k < len; k++) {
        if (rep[k] === 92) { k++; continue; }
        if (DLP_B64[rep[k]]) rep[k] = fill ? fill[k] : 42;
      }
      out.act = act === 'mask' ? 'mask' : 'untracked';
      return rep;
    }
    const head = type === 'prefix' || type === 'fixed' ? ent.a.length : 0;
    const body = len - head;
    if (act === 'mask') {
      const keep = type === 'prefix' || type === 'fixed' ? 4 : 0;
      for (let k = head; k < len - keep; k++) rep[k] = 42;
      out.act = 'mask';
      return rep;
    }
    const alpha = head ? ent.alpha : DLP_ALPHABETS.b62;
    const tracked = body >= 37 && (head ? ent.canary : true);
    if (tracked) {
      const canary = Buffer.from(this.#mint(st.ip), 'latin1');
      if (canary.length !== 37) return null;
      canary.copy(rep, head);
      this.#filler(rule, body - 37, alpha).copy(rep, head + 37);
      out.act = 'swap';
    } else {
      this.#filler(rule, body, alpha).copy(rep, head);
      out.act = 'untracked';
    }
    return rep;
  }

  /**
   * One piece of a response. Returns the bytes to pass on now (possibly the very buffer that was given, never a
   * modified one: a copy is made before anything is replaced). `final` ends the response.
   */
  feed(st, chunk, final) {
    if (st.done) return chunk;
    let raw = chunk;
    try {
      const t0 = st.clock();
      let buf = chunk;
      let own = false;
      if (st.carry) { raw = buf = chunk && chunk.length ? Buffer.concat([st.carry, chunk]) : st.carry; own = true; st.carry = null; }
      if (!buf || !buf.length) return buf;
      st.held = null;
      // The first part of a value went out when the wait for the rest ended (see release). What follows of that
      // value is replaced here, so that the two parts do not add up to the value.
      let from = 0;     // bytes read as the rest of a key block: the rules below do not look at them again
      let waitAt = -1;  // a line of a key block that has only just begun waits for the next piece
      if (st.cont && st.cont.pem) {
        const ct = st.cont;
        const ranges = [];
        from = dlpPemGo(ct, buf, 0, Math.min(buf.length, ct.left), final, ranges);
        if (ranges.length) {
          if (!own) { buf = Buffer.from(buf); own = true; }
          const fill = ct.mask ? null : this.#filler(ct.rule, from, ct.alpha);
          for (let r = 0; r < ranges.length; r += 2) {
            for (let k = ranges[r]; k < ranges[r + 1]; k++) {
              if (buf[k] === 92) k++;
              else if (DLP_B64[buf[k]]) buf[k] = fill ? fill[k] : 42;
            }
          }
          st.changed = true;
        }
        ct.left -= from;
        waitAt = ct.waitAt;
        if (ct.stop || ct.left <= 0) { st.cont = null; waitAt = -1; }
      } else if (st.cont) {
        const ct = st.cont;
        const lim = Math.min(buf.length, ct.left);
        let j = 0;
        // A value the operator named is known: only its own remaining bytes are replaced.
        if (ct.rest) while (j < lim && buf[j] === ct.rest[ct.at + j]) j++;
        else while (j < lim && ct.ok[buf[j]]) j++;
        if (ct.rest) ct.at += j;
        const open = j === buf.length; // the end of the value is not in this piece
        if (j > 0 && (ct.rest ? open || ct.at === ct.rest.length : open || ct.len + j >= ct.min)) {
          if (!own) { buf = Buffer.from(buf); own = true; }
          const fill = ct.mask ? null : this.#filler(ct.rule, j, ct.alpha);
          // White space stays, and so does a backslash with the character after it (a line end inside a JSON string).
          for (let k = 0; k < j; k++) {
            if (ct.esc) { ct.esc = false; continue; }
            if (buf[k] === 92) ct.esc = true;
            else if (buf[k] > 32) buf[k] = fill ? fill[k] : 42;
          }
          st.changed = true;
        }
        ct.len += j;
        ct.left -= j;
        if (!open || ct.left <= 0) st.cont = null;
      }
      let n = buf.length;
      let asEnd = final;
      // Past the size limit the rest of the response is not looked at.
      if (st.scanned + n > this.maxScan) { n = Math.max(0, this.maxScan - st.scanned); asEnd = true; st.done = true; st.why = 'size'; }
      if (waitAt >= 0 && !st.done) n = waitAt;
      const first = this.#first;
      const byFirst = this.#byFirst;
      const pair = this.#pair;
      const last = n - 1;
      const m = this.#m;
      const act = { act: 'detect' };
      let hold = -1;
      let check = 16384;
      let looked = 0;
      for (let i = dlpSkip(buf, from, n, first, pair, st.tail[3]); i < n; i = dlpSkip(buf, i + 1, n, first, pair, st.tail[3])) {
        const b = buf[i];
        let f = first[b];
        if (f === 4) { st.done = true; st.why = 'binary'; break; }
        // The second byte of a rule; for a number, what stands before it and that four digits follow.
        if ((f & 1) && i < last && pair[(b << 8) | buf[i + 1]] === 0) f &= 2;
        if (f & 2) {
          if (i > 0 ? DLP_NOT_BEFORE_CARD[buf[i - 1]] : DLP_NOT_BEFORE_CARD[st.tail[3]]) f &= 1;
          else if (i + 3 < n && !(first[buf[i + 1]] & first[buf[i + 2]] & first[buf[i + 3]] & 2)) f &= 1;
        }
        if (f === 0) continue;
        // The time spent on this response is looked at every 16 KiB and every 32 candidates, inside a piece too.
        if (i >= check || ++looked >= 32) {
          looked = 0;
          check = i + 16384;
          if (st.spent + (st.clock() - t0) > this.budgetMs) { st.done = true; st.why = 'budget'; break; }
        }
        let res = DLP_NO;
        let ent = null;
        if (f & 1) {
          const list = byFirst[b];
          for (let k = 0; k < list.length && res === DLP_NO; k++) {
            ent = list[k];
            res = ent.type === 'vault' ? this.#vault(st, buf, i, n, asEnd, ent)
              : ent.type === 'uri' ? this.#uri(st, buf, i, n, asEnd, ent)
                : ent.type === 'pem' ? this.#pem(st, buf, i, n, asEnd, ent)
                  : this.#token(st, buf, i, n, asEnd, ent);
          }
        }
        if (res === DLP_NO && (f & 2)) { ent = null; res = this.#card(st, buf, i, n, asEnd); }
        if (res === DLP_NO) continue;
        if (res === DLP_NEED) { hold = i; st.held = ent || DLP_CARD_ENT; break; }
        const rule = ent ? ent.rule : this.#luhn;
        const s = m.s;
        const e = m.e;
        const next = m.next;
        // A value this engine issued itself (a canary from a decoy or from an earlier swap) is left alone.
        const mine = ent && ent.type !== 'pem' && buf.subarray(s, e).indexOf(this.#pfxU) >= 0 && this.#canaryIn(buf.toString('latin1', s, e)) !== '';
        if (!mine) {
          const rep = this.#replacement(st, buf, ent, rule, s, e, act);
          if (rep && rep.length === e - s) {
            if (!own) { buf = Buffer.from(buf); own = true; }
            rep.copy(buf, s);
            st.changed = true;
          } else act.act = 'detect';
          if (!st.found) st.found = new Map();
          const key = `${rule.id}|${act.act}`;
          const cur = st.found.get(key);
          if (cur) cur.n++; else st.found.set(key, { rule: rule.id, cls: rule.cls, act: act.act, n: 1 });
        }
        i = next - 1;
      }
      st.scanned += n;
      st.spent += st.clock() - t0;
      if (!st.done && st.spent > this.budgetMs) { st.done = true; st.why = 'budget'; }
      if (st.done || hold < 0) hold = !st.done && waitAt >= 0 ? waitAt : buf.length;
      if (hold < buf.length) st.carry = own ? buf.subarray(hold) : Buffer.from(buf.subarray(hold));
      const out = hold === buf.length ? buf : buf.subarray(0, hold);
      for (let k = Math.max(0, hold - 4); k < hold; k++) { st.tail[0] = st.tail[1]; st.tail[1] = st.tail[2]; st.tail[2] = st.tail[3]; st.tail[3] = buf[k]; }
      return out;
    } catch {
      st.done = true; st.why = 'error'; st.carry = null;
      return raw;
    }
  }

  // What is still waiting goes out (the next piece did not come in time). It is looked at as if the response ended
  // here, and when its rule replaces values, the rest of the value is replaced when it comes (see feed): a value
  // written in two pieces with a pause between them does not go out whole.
  release(st) {
    const c = st.carry;
    const held = st.held;
    st.carry = null;
    st.held = null;
    if (!c || !c.length) return c;
    st.partial++;
    const rule = held ? (held.rule || this.#luhn) : null;
    // The start of a line of a key block waited (see dlpPemGo, `letGo`).
    if (!held && st.cont && st.cont.pem) {
      const ct = st.cont;
      if (ct.last || st.done) st.cont = null;
      else {
        const ranges = [];
        dlpPemGo(ct, c, 0, c.length, false, ranges, false, true);
        if (ranges.length) {
          const fill = ct.mask ? null : this.#filler(ct.rule, c.length, ct.alpha);
          for (let r = 0; r < ranges.length; r += 2) {
            for (let k = ranges[r]; k < ranges[r + 1]; k++) {
              if (c[k] === 92) k++;
              else if (DLP_B64[c[k]]) c[k] = fill ? fill[k] : 42;
            }
          }
          st.changed = true;
        }
        ct.left -= c.length;
        if (ct.stop || ct.left <= 0) st.cont = null;
      }
    }
    // Digits that waited are let go as they are: whether they are a card number depends on the digits still to come.
    if (!rule || !this.swap || rule.act === 'detect' || st.done || held.type === 'card') {
      for (let k = Math.max(0, c.length - 4); k < c.length; k++) { st.tail[0] = st.tail[1]; st.tail[1] = st.tail[2]; st.tail[2] = st.tail[3]; st.tail[3] = c[k]; }
      return c;
    }
    st.carry = c;
    let out = this.feed(st, null, true);
    if (st.carry) { out = out && out.length ? Buffer.concat([out, st.carry]) : st.carry; st.carry = null; }
    st.held = null;
    // What follows is replaced only when what waited is the start of a value beyond doubt: a piece that merely ends
    // with the first characters of a rule (a hyphen, the first letter of a prefix) is ordinary text.
    if (!st.done && DlpEngine.#started(held, c)) {
      const type = held.type;
      if (type === 'pem') {
        // What waited is read once more the way what follows will be read: when it already ends in something that
        // is not key material (a sentence, the END line), nothing follows.
        // A key block is followed as far as a whole one is looked at, no further.
        const ct = { pem: true, rule, alpha: DLP_ALPHABETS.b64, mask: rule.act === 'mask', left: DLP_PEM_MAX - c.length, ln: 0, skip: false, esc: false, pad: false, clear: false, waitAt: -1, stop: false, last: false };
        dlpPemGo(ct, c, c.indexOf(DLP_PEM_HEAD_END) + 16, c.length, false, [], true);
        if (!ct.stop && !ct.last && ct.left > 0) st.cont = ct;
        return out;
      }
      st.cont = {
        rule,
        // a prefixed value goes on in the characters its rule names, nothing else
        ok: (type === 'prefix' || type === 'fixed') && held.set ? held.set : DLP_GOES_ON,
        alpha: held.alpha || DLP_ALPHABETS.b62,
        mask: rule.act === 'mask',
        len: c.length,
        min: type === 'prefix' || type === 'fixed' ? (rule.min || 0) : 0,
        // as far as the longest value of the rule goes, no further
        left: type === 'vault' ? held.a.length - c.length : type === 'uri' ? DLP_URI_SPAN : Math.max(0, (rule.max || 0) - c.length),
        rest: type === 'vault' ? held.a : null,
        esc: c.length > 0 && c[c.length - 1] === 92 && !(c.length > 1 && c[c.length - 2] === 92),
        at: c.length,
      };
    }
    return out;
  }

  // True when the bytes that waited are the start of a value of this kind beyond doubt, not text that mentions
  // one or begins like one: a key block with its first line, a line end and 32 characters of key material (small letters, capitals and digits among them); a
  // prefixed value with its prefix and eight characters of more than one kind; a value the operator named with twelve characters; an
  // address with eight characters of a password that is no plain word, port number or placeholder. A card number
  // is never taken as begun: its check digit comes last.
  static #started(held, c) {
    const type = held.type;
    if (type === 'pem') {
      let j = c.indexOf(DLP_PEM_HEAD_END);
      if (j < 11) return false;
      j += 16;
      const body = j;
      // the line end: CR, LF, or the two characters \r, \n of a key inside a JSON string
      for (;;) {
        if (c[j] === 13 || c[j] === 10) j++;
        else if (c[j] === 92 && (c[j + 1] === 110 || c[j + 1] === 114)) j += 2;
        else break;
      }
      if (j === body) return false;
      // key material mixes small letters, capitals and digits; a row of x, a hash in hex, a path or words do not
      let k = j;
      let classes = 0;
      while (k < c.length && k - j < 128 && DLP_B64[c[k]]) classes |= DLP_CLASS[c[k++]] & 7;
      return k - j >= 32 && classes === 7;
    }
    if (type === 'vault') return c.length >= 12 && c.length < held.a.length;
    if (type === 'prefix' || type === 'fixed') {
      if (c.length < held.a.length + 8) return false;
      // a word or a name in one kind of letter is not a value: two of lower case, upper case and digits are needed
      let classes = 0;
      for (let k = held.a.length; k < c.length; k++) classes |= DLP_CLASS[c[k]] & 7;
      return classes !== 0 && (classes & (classes - 1)) !== 0;
    }
    if (type === 'uri') {
      const at = c.indexOf('://');
      // a host in brackets is an IPv6 address: the colons in it divide numbers, not a user name from a password
      const colon = at < 0 || c[at + 3] === 91 ? -1 : c.indexOf(58, at + 3);
      // with the @ in what waited, the password was whole and has been looked at
      if (colon < 0 || c.indexOf(64, colon) >= 0) return false;
      const len = c.length - colon - 1;
      if (len < 8) return false;
      // a port: one to five digits and then anything but a letter or a digit (the next host of a list of hosts)
      let d = colon + 1;
      while (d < c.length && d - colon <= 6 && c[d] >= 48 && c[d] <= 57) d++;
      if (d > colon + 1 && d - colon <= 6 && d < c.length && !DLP_ALNUM[c[d]]) return false;
      const f = c[colon + 1];
      if (f === 36 || f === 123 || f === 37 || f === 91 || f === 42 || f === 40) return false;
      let classes = 0;
      for (let k = colon + 1; k < c.length; k++) classes |= DLP_CLASS[c[k]];
      return !(len < 16 && (classes === 1 || classes === 2 || classes === 4 || classes === 8));
    }
    return false;
  }
}

// ---- Follow-up pages for a quarantined client (the `maze` policy section) ---------------------------------------------
// A decoy can carry one more line: a link, signed for the address that was given the decoy. When that address
// (already quarantined by then) follows the link, it gets another made-up document with more links, and so on: a
// client that keeps following them spends its requests and its time on pages that lead nowhere. That is all this
// does. It only ever answers a request that reached this server; it connects to nothing and sends nothing anywhere.
//
// Who gets such a page: a quarantined address, alone (not narrowed to a forwarded client or a User-Agent), holding
// a link this installation signed in the last 24 hours. "Quarantined" is the local quarantine of this process, or
// the link itself while it is younger than a quarantine lasts and signed for this very address: it is only ever
// put into a decoy for an address that was quarantined in the same moment, so it says that another worker with the
// same seed holds that quarantine. Known crawlers, the allow-list, `isProtected` callers, private addresses and
// requests with the QA token never get a page, and a link that does not verify is passed to the application
// without a trace. Following a link quarantines nobody.
//
// It is off unless the operator switches it on (`maze` / REDME_SHIELD_MAZE) and the rule server sends the section,
// and a policy can only lower what the operator chose. A policy describes pages as data: a shape and a format from
// the fixed lists below, field names and field kinds. The renderers below are the only code that writes a page;
// there is no markup, script or address in a policy, and a link in a page can only point back into these pages.
// Every limit has a fixed maximum here (MAZE_LIMITS); over a limit the answer is the ordinary refusal.
const MAZE_CAP = 'maze1';
const CHAIN_CAP = 'chain1';
const MAZE_MODES = ['off', 'observe', 'on'];
const MAZE_TPL_MAX = 64;
const MAZE_FIELDS_MAX = 24;
const MAZE_WORDS_MAX = 512;
const MAZE_CENTRAL_MAX = 32;
const MAZE_SECTION_BYTES = 64 * 1024;
// name: [lowest, fixed maximum, value used when the operator names none]
const MAZE_LIMITS = {
  conc: [1, 64, 8],                    // slow downloads in progress at once
  per_ip_min: [1, 120, 30],            // pages per address per minute
  global_min: [1, 6000, 600],          // pages per process per minute
  max_bytes: [1024, 262144, 65536],    // bytes in one answer
  drip_ms: [0, 60000, 20000],          // how long a slow download may last
  drip_bps: [64, 2048, 512],           // its bytes per second
  session_reqs: [1, 2000, 400],        // pages per decoy link
};
const MAZE_LIMIT_NAMES = Object.keys(MAZE_LIMITS);
const MAZE_STARTS_PER_S = 100;         // pages per process per second, whatever the minute limit says
const MAZE_TOKEN_LEN = 47;
const MAZE_TOKEN_TTL_S = 86400;
const MAZE_TRACK = 4096;               // addresses and links counted at once
const MAZE_TOKEN_RX = /^[0-9a-f]{24}[1-4][0-9a-f]{22}$/;
const MAZE_TAIL_RX = /^\/[a-z0-9_.-]{1,40}$/;
const MAZE_NAME_RX = /^[A-Za-z0-9_.-]{1,40}$/;
const MAZE_ID_RX = /^[A-Za-z0-9_.-]{1,24}$/;
const MAZE_WORD_RX = /^[a-z]{1,16}$/;
const MAZE_SALT_RX = /^[0-9a-z]{8,32}$/;
const MAZE_TITLE_RX = /^[A-Za-z0-9 _.,:()/#+-]{1,80}$/;
const MAZE_NOTICE_RX = /^[\x20-\x7e]{0,400}$/;
const MAZE_CENTRAL_RX = /^(https:\/\/[a-z0-9](?:[a-z0-9.-]{0,98}[a-z0-9])?(?::[0-9]{1,5})?)\/c\/tr1_[0-9a-f]{10}_[0-9a-f]{8}_[0-9a-f]{8}_zc_[0-9a-f]{16}$/;
const MAZE_SHAPE_CTS = { list: ['json', 'yaml', 'xml', 'html'], kv: ['dotenv', 'ini', 'yaml', 'json', 'xml'], doc: ['html', 'json', 'yaml', 'xml'], drip: ['bin'] };
const MAZE_CTS = { json: 'application/json; charset=utf-8', dotenv: 'text/plain; charset=utf-8', yaml: 'text/plain; charset=utf-8', ini: 'text/plain; charset=utf-8', xml: 'application/xml; charset=utf-8', html: 'text/html; charset=utf-8', bin: 'application/octet-stream' };
const MAZE_STACKS = ['any', 'node', 'python', 'go', 'php', 'ruby', 'java'];
const MAZE_KINDS = ['id', 'word2', 'ts', 'int', 'link', 'canary_key', 'canary_uri', 'central', 'hex'];
const MAZE_ARG = { link: [1, 4], hex: [4, 64], int: [1, 1e9] };
const MAZE_TPL_KEYS = { list: ['fields', 'n', 'wrap', 'next'], kv: ['keys', 'title'], doc: ['fields', 'title'], drip: ['label'] };
const MAZE_BASE_KEYS = ['id', 'layer', 'ct', 'shape', 'st'];
const MAZE_SECTION_KEYS = ['mode', 'salt', 'limits', 'notice', 'tpl', 'words', 'central'];
// Path words: two of them, chosen by the installation's own key, make the path under which these pages live.
const MAZE_PATH_WORDS = ('ops svc core data sync mgmt node pool vault stage build batch queue store cache relay audit index meta state shard backup export report '
  + 'config deploy cluster service internal private system console control gateway storage archive records account billing project release runtime monitor metrics '
  + 'events tasks jobs logs bucket volume portal manage panel tools infra platform registry secrets settings staging support tenant').split(' ');
// Which decoys get the link line, and how a comment starts in each ('=' is a NAME=value line).
const MAZE_DECOY_LINK = { env: '=', aws_credentials: '# ', ci: '# ', kube: '# ', npmrc: '# ', php: '// ', sql: '-- ', ssh: '# ', git_config: '# ' };
// {W0}…{W5}: the names the decoys of this installation agree on (see Shield._decoyWorld).
const MAZE_URI_FORMS = ['postgres://{W1}:{T}@{W0}:5432/{W2}', 'redis://default:{T}@cache.internal:6379/0', 'https://{W5}:{T}@{W3}/{W4}.git', 'amqp://svc:{T}@queue.internal:5672/main'];
const MAZE_HEADERS = Object.freeze({ 'Cache-Control': 'private, no-store', 'X-Robots-Tag': 'noindex, nofollow', 'Content-Security-Policy': "default-src 'none'", 'X-Content-Type-Options': 'nosniff' });

// The length of a value as compact JSON with every character outside ASCII written as an escape: the size a
// section is measured by, the same number in every engine and on the rule server.
function mazeJsonLen(v) {
  if (v === null) return 4;
  if (typeof v === 'boolean') return v ? 4 : 5;
  if (typeof v === 'number') return String(v).length;
  if (typeof v === 'string') {
    let n = 2;
    for (let i = 0; i < v.length; i++) {
      const c = v.charCodeAt(i);
      n += c === 34 || c === 92 ? 2 : c < 32 ? (c === 8 || c === 9 || c === 10 || c === 12 || c === 13 ? 2 : 6) : c < 127 || c === 127 ? 1 : 6;
    }
    return n;
  }
  if (Array.isArray(v)) {
    let n = 2 + Math.max(0, v.length - 1);
    for (let i = 0; i < v.length; i++) n += mazeJsonLen(v[i]);
    return n;
  }
  const keys = Object.keys(v);
  let n = 2 + Math.max(0, keys.length - 1);
  for (const k of keys) n += mazeJsonLen(k) + 1 + mazeJsonLen(v[k]);
  return n;
}

// A list of [name, kind] or [name, kind, n]: '' when well formed, 'drop' when a kind is not known, else a reason.
function mazePairsFault(v) {
  if (!Array.isArray(v) || !v.length || v.length > MAZE_FIELDS_MAX) return 'bad_fields';
  const seen = new Set();
  for (const p of v) {
    if (!Array.isArray(p) || (p.length !== 2 && p.length !== 3) || typeof p[0] !== 'string' || typeof p[1] !== 'string') return 'bad_fields';
    if (!MAZE_NAME_RX.test(p[0]) || seen.has(p[0])) return 'bad_name';
    seen.add(p[0]);
    if (!MAZE_KINDS.includes(p[1])) return 'drop';
    if (p.length === 3) {
      const range = hasOwn(MAZE_ARG, p[1]) ? MAZE_ARG[p[1]] : null;
      if (!range || !policyInt(p[2], range[0], range[1])) return 'bad_fields';
    }
  }
  return '';
}

// One page description: '' when usable, 'drop' when it names a kind this release does not know (it is left out and
// the section stays), else the reason the whole section is refused.
function mazeTplFault(t) {
  if (!isRecordObject(t)) return 'bad_tpl';
  if (typeof t.id !== 'string' || !MAZE_ID_RX.test(t.id)) return 'bad_name';
  if (!policyInt(t.layer, 1, 4)) return 'bad_tpl';
  const shape = t.shape;
  const ct = t.ct;
  const st = hasOwn(t, 'st') ? t.st : 'any';
  if (typeof shape !== 'string' || typeof ct !== 'string' || typeof st !== 'string') return 'bad_tpl';
  if (!hasOwn(MAZE_SHAPE_CTS, shape) || !hasOwn(MAZE_CTS, ct) || !MAZE_STACKS.includes(st)) return 'drop';
  if (!MAZE_SHAPE_CTS[shape].includes(ct)) return 'bad_tpl';
  for (const k of Object.keys(t)) if (!MAZE_BASE_KEYS.includes(k) && !MAZE_TPL_KEYS[shape].includes(k)) return 'bad_key';
  if (shape === 'drip') return typeof t.label === 'string' && MAZE_NAME_RX.test(t.label) ? '' : 'bad_name';
  if (hasOwn(t, 'title') && (typeof t.title !== 'string' || !MAZE_TITLE_RX.test(t.title))) return 'bad_name';
  for (const k of ['wrap', 'next']) if (hasOwn(t, k) && (typeof t[k] !== 'string' || !MAZE_NAME_RX.test(t[k]))) return 'bad_name';
  const f = mazePairsFault(shape === 'kv' ? t.keys : t.fields);
  if (f) return f;
  if (shape === 'list') {
    const n = t.n;
    if (!Array.isArray(n) || n.length !== 2 || !policyInt(n[0], 1, 64) || !policyInt(n[1], 1, 64) || n[0] > n[1]) return 'bad_tpl';
  }
  if (shape === 'doc' && !hasOwn(t, 'title')) return 'bad_tpl';
  return '';
}

// The `maze` section. One fault refuses the whole section; a page description with an unknown kind is left out
// alone. A limit above this engine's fixed maximum is cut to it. Value: { mode, salt, limits, notice, tpl, words, central }.
function validateMaze(sec) {
  if (!isRecordObject(sec)) return { reason: 'bad_type' };
  for (const k of Object.keys(sec)) if (!MAZE_SECTION_KEYS.includes(k)) return { reason: 'bad_key' };
  if (mazeJsonLen(sec) > MAZE_SECTION_BYTES) return { reason: 'too_large' };
  if (sec.mode !== 'observe' && sec.mode !== 'on') return { reason: 'bad_mode' };
  if (typeof sec.salt !== 'string' || !MAZE_SALT_RX.test(sec.salt)) return { reason: 'bad_salt' };
  if (!isRecordObject(sec.limits)) return { reason: 'bad_limits' };
  const limits = {};
  for (const k of Object.keys(sec.limits)) {
    if (!hasOwn(MAZE_LIMITS, k) || !policyInt(sec.limits[k], MAZE_LIMITS[k][0], POLICY_MAX_INT)) return { reason: 'bad_limits' };
    limits[k] = Math.min(sec.limits[k], MAZE_LIMITS[k][1]);
  }
  const notice = hasOwn(sec, 'notice') ? sec.notice : '';
  if (typeof notice !== 'string' || !MAZE_NOTICE_RX.test(notice)) return { reason: 'bad_notice' };
  if (!Array.isArray(sec.tpl)) return { reason: 'bad_tpl' };
  if (sec.tpl.length > MAZE_TPL_MAX) return { reason: 'too_many' };
  const tpl = [];
  const ids = new Set();
  for (const t of sec.tpl) {
    const f = mazeTplFault(t);
    if (f === 'drop') continue;
    if (f) return { reason: f };
    if (ids.has(t.id)) return { reason: 'bad_tpl' };
    ids.add(t.id);
    const rows = t.shape === 'kv' ? t.keys : t.fields;
    tpl.push({
      id: t.id, layer: t.layer, ct: t.ct, shape: t.shape, st: hasOwn(t, 'st') ? t.st : 'any',
      title: typeof t.title === 'string' ? t.title : '', wrap: typeof t.wrap === 'string' ? t.wrap : 'items', next: typeof t.next === 'string' ? t.next : 'next',
      label: typeof t.label === 'string' ? t.label : '', n: Array.isArray(t.n) ? [t.n[0], t.n[1]] : [1, 1],
      fields: Array.isArray(rows) ? rows.map((p) => [p[0], p[1], p.length === 3 ? p[2] : 0]) : [],
    });
  }
  if (!tpl.length) return { reason: 'no_templates' };
  const words = sec.words;
  if (!Array.isArray(words) || words.length < 8 || words.length > MAZE_WORDS_MAX || words.some((w) => typeof w !== 'string' || !MAZE_WORD_RX.test(w))) return { reason: 'bad_words' };
  const central = hasOwn(sec, 'central') ? sec.central : [];
  if (!Array.isArray(central) || central.length > MAZE_CENTRAL_MAX) return { reason: 'bad_central' };
  for (const u of central) if (typeof u !== 'string' || u.length > 200 || !MAZE_CENTRAL_RX.test(u)) return { reason: 'bad_central' };
  if (new Set(central).size !== central.length) return { reason: 'bad_central' };
  return { value: { mode: sec.mode, salt: sec.salt, limits, notice, tpl, words: words.slice(), central: central.slice() } };
}

// The `chain` section: literal host-name endings, each with a leading dot, at least two labels and a first label of
// three characters or more. Used only to recognise a call-back host in a request a rule has already acted on.
const CHAIN_MAX = 64;
const CHAIN_SUFFIX_RX = /^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
function validateChain(sec) {
  if (!isRecordObject(sec)) return { reason: 'bad_type' };
  for (const k of Object.keys(sec)) if (k !== 'oast') return { reason: 'bad_key' };
  const o = hasOwn(sec, 'oast') ? sec.oast : [];
  if (!Array.isArray(o)) return { reason: 'bad_type' };
  if (o.length > CHAIN_MAX) return { reason: 'too_many' };
  for (const s of o) if (typeof s !== 'string' || s.length > 100 || !CHAIN_SUFFIX_RX.test(s) || s.slice(1).split('.')[0].length < 3) return { reason: 'bad_entry' };
  if (new Set(o).size !== o.length) return { reason: 'bad_entry' };
  return { value: { oast: o.slice() } };
}

// A host name as it may be reported: lower-case labels and a top-level name of letters, or a public IPv4 address.
const CB_HOST_RX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const CB_IPV4_RX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const CB_HOST_CHAR = (c) => (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45 || c === 46;
function cbHostOk(h) {
  if (!h || h.length > 253) return false;
  if (CB_IPV4_RX.test(h)) { const ip = cleanIp(h); return ip === h && !isProtectedIp(ip); }
  return CB_HOST_RX.test(h);
}
function cbHostAt(t, i) {
  let j = i;
  while (j < t.length && j - i <= 253 && CB_HOST_CHAR(t.charCodeAt(j))) j++;
  let h = t.slice(i, j);
  while (h.endsWith('.')) h = h.slice(0, -1);
  return cbHostOk(h) ? h : '';
}

/**
 * The call-back host named in an attack request, or null. Looked for only in the path and query of a request a
 * rule has already acted on, and only in three fixed forms: a `${jndi:<scheme>://host` lookup, a host under one of
 * the endings in `suffixes` (from the `chain` policy section), and `curl` / `wget` followed by a host right after a
 * shell separator. An ordinary parameter that carries an address (`?url=`, `?redirect_uri=`) is never read.
 * Returns { h: host, k: 'jndi' | 'oast' | 'cmdi' }.
 */
export function callbackHost(path, query = '', suffixes = []) {
  let t = `${String(path || '').slice(0, MAX_PATH)}?${String(query || '').slice(0, MAX_QUERY)}`;
  if (t.indexOf('%') >= 0) t = t.replace(/%([0-9a-fA-F]{2})/g, (m, x) => { const c = parseInt(x, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : c === 10 || c === 13 ? '\n' : m; });
  t = t.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  let i = t.indexOf('${jndi:');
  for (let n = 0; i >= 0 && n < 4; n++) {
    let j = i + 7;
    const s0 = j;
    while (j < t.length && j - s0 < 8 && t.charCodeAt(j) >= 97 && t.charCodeAt(j) <= 122) j++;
    if (j - s0 >= 2 && t.startsWith('://', j)) { const h = cbHostAt(t, j + 3); if (h) return { h, k: 'jndi' }; }
    i = t.indexOf('${jndi:', i + 7);
  }
  for (let s = 0; s < suffixes.length && s < CHAIN_MAX; s++) {
    const sfx = suffixes[s];
    let at = t.indexOf(sfx);
    for (let n = 0; at >= 0 && n < 4; n++) {
      const end = at + sfx.length;
      if (end >= t.length || !CB_HOST_CHAR(t.charCodeAt(end))) {
        let b = at;
        while (b > 0 && at - b < 200 && CB_HOST_CHAR(t.charCodeAt(b - 1))) b--;
        let h = t.slice(b, end);
        while (h.startsWith('.') || h.startsWith('-')) h = h.slice(1);
        if (h.length > sfx.length - 1 && cbHostOk(h)) return { h, k: 'oast' };
      }
      at = t.indexOf(sfx, at + 1);
    }
  }
  for (const tool of ['curl', 'wget']) {
    let at = t.indexOf(tool);
    for (let n = 0; at >= 0 && n < 4; n++) {
      let b = at;
      while (b > 0 && (t.charCodeAt(b - 1) === 32 || t.charCodeAt(b - 1) === 43)) b--;
      const lead = b > 0 ? t[b - 1] : '';
      const sep = lead === ';' || lead === '|' || lead === '`' || lead === '\n' || (lead === '(' && b > 1 && t[b - 2] === '$') || (lead === '&' && b > 1 && t[b - 2] === '&');
      let j = at + 4;
      const j0 = j;
      for (;;) {
        if (t.charCodeAt(j) === 32 || t.charCodeAt(j) === 43) j++;
        else if (t.startsWith('${ifs}', j)) j += 6;
        else if (t.startsWith('$ifs', j)) j += 4;
        else break;
      }
      if (sep && j > j0) {
        if (t.startsWith('http://', j)) j += 7; else if (t.startsWith('https://', j)) j += 8;
        const h = cbHostAt(t, j);
        if (h) return { h, k: 'cmdi' };
      }
      at = t.indexOf(tool, at + 4);
    }
  }
  return null;
}

// Numbers for a page: a small generator seeded from the installation key, the policy salt and the link, so that a
// page is the same on every worker and in every engine, and different for every installation and every link.
function mazeRng(seed) {
  let a = seed.readUInt32BE(0);
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  };
}
const mazeHex = (n, width) => n.toString(16).padStart(width, '0');
// The next `n` bytes of a slow download: four from every number, a last incomplete group cut short.
function mazeBytes(rng, n) {
  const buf = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i += 4) {
    const x = rng();
    buf[i] = x >>> 24;
    if (i + 1 < n) buf[i + 1] = (x >>> 16) & 255;
    if (i + 2 < n) buf[i + 2] = (x >>> 8) & 255;
    if (i + 3 < n) buf[i + 3] = x & 255;
  }
  return buf;
}
const mazeTextEsc = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const mazeJsonEsc = (s) => s.replace(/["\\]/g, (c) => `\\${c}`);

// Writes one page. `m` is the section in force (see Shield._mazeApply), `c` the request: { tok, stream, hb, mint,
// canary, prefix, world }. Returns null when there is no page for the link, else { id, layer, contentType, body } or, for
// a slow download, { id, layer, contentType, label, drip: { total, bps, ms, seed } }.
function mazeRender(m, c) {
  const tok = c.tok;
  const pick = m.pick[c.stream ? 1 : 0];
  const cands = pick[tok.layer];
  if (!cands.length) return null;
  const tp = cands[tok.cur % cands.length];
  const seed = c.hb(`mr|${m.salt}|${tok.head}`);
  if (tp.shape === 'drip') {
    return { id: tp.id, layer: tp.layer, contentType: MAZE_CTS.bin, label: tp.label, drip: { total: Math.min(m.lim.max_bytes, Math.floor((m.lim.drip_ms * m.lim.drip_bps) / 1000)), bps: m.lim.drip_bps, ms: m.lim.drip_ms, seed } };
  }
  const rng = mazeRng(seed);
  const words = m.words;
  const link = (layer, cur) => {
    const cc = pick[layer];
    const to = cc.length ? cc[cur % cc.length] : null;
    return `${c.prefix}${c.mint(tok, layer, cur)}${to && to.shape === 'drip' ? `/${to.label.toLowerCase()}` : ''}`;
  };
  const canary = () => c.canary(mazeHex(rng() & 0xfff, 3));
  const uri = () => { const form = MAZE_URI_FORMS[rng() % MAZE_URI_FORMS.length]; return form.replace('{T}', canary()).replace(/\{W([0-5])\}/g, (_, i) => c.world[Number(i)]); };
  // [text, is a number]
  const value = (kind, n) => {
    switch (kind) {
      case 'id': return [String(100000 + (rng() % 900000)), true];
      case 'int': return [String(rng() % ((n || 10000) + 1)), true];
      case 'word2': { const a = words[rng() % words.length]; return [`${a}-${words[rng() % words.length]}`, false]; }
      case 'ts': return [`${new Date((tok.t - (rng() % 7776000)) * 1000).toISOString().slice(0, 19)}Z`, false];
      case 'hex': { let s = ''; const want = n || 16; while (s.length < want) s += mazeHex(rng(), 8); return [s.slice(0, want), false]; }
      case 'link': { const layer = n || Math.min(tp.layer + 1, 4); return [link(layer, rng() & 0xffffff), false]; }
      case 'canary_key': return [canary(), false];
      case 'central': if (m.central.length) return [`${m.central[rng() % m.central.length]}/${tok.orig}`, false];
      // falls through: without a usable central address the field is filled like `canary_uri`
      case 'canary_uri': return [uri(), false];
      default: return ['', false];
    }
  };
  const row = (fields) => fields.map((f) => { const v = value(f[1], f[2]); return [f[0], v[0], v[1], f[1] === 'link']; });
  const ct = tp.ct;
  const notice = tp.shape === 'list' ? '' : m.notice;
  const cap = m.lim.max_bytes;
  let body = '';
  const jsonPair = (p) => `"${p[0]}":${p[2] ? p[1] : `"${p[1]}"`}`;
  const yamlPair = (p) => `${p[0]}: ${p[2] ? p[1] : `"${p[1]}"`}`;
  const xmlPair = (p, pad) => `${pad}<entry name="${p[0]}">${p[1]}</entry>\n`;
  const cell = (p) => (p[3] ? `<a href="${p[1]}" rel="nofollow">${p[1]}</a>` : p[1]);
  const htmlHead = (title) => `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>${title}</title></head><body>\n<h1>${title}</h1>\n`;
  if (tp.shape === 'list') {
    const count = tp.n[0] + (rng() % (tp.n[1] - tp.n[0] + 1));
    const items = [];
    let size = 0;
    for (let k = 0; k < count; k++) {
      const r = row(tp.fields);
      let one;
      if (ct === 'json') one = `{${r.map(jsonPair).join(',')}}`;
      else if (ct === 'yaml') one = r.map((p, x) => `${x ? '    ' : '  - '}${yamlPair(p)}\n`).join('');
      else if (ct === 'xml') one = `  <item>\n${r.map((p) => xmlPair(p, '    ')).join('')}  </item>\n`;
      else one = `<tr>${r.map((p) => `<td>${cell(p)}</td>`).join('')}</tr>\n`;
      if (k && size + one.length > cap - 512) break;
      size += one.length + 1;
      items.push(one);
    }
    const more = link(tp.layer, (tok.cur + cands.length) & 0xffffff);
    if (ct === 'json') body = `{"${tp.wrap}":[${items.join(',')}],"${tp.next}":"${more}"}\n`;
    else if (ct === 'yaml') body = `${tp.wrap}:\n${items.join('')}${tp.next}: "${more}"\n`;
    else if (ct === 'xml') body = `<?xml version="1.0" encoding="UTF-8"?>\n<list name="${tp.wrap}">\n${items.join('')}  <next name="${tp.next}">${more}</next>\n</list>\n`;
    else body = `${htmlHead(tp.wrap)}<table>\n<tr>${tp.fields.map((f) => `<th>${f[0]}</th>`).join('')}</tr>\n${items.join('')}</table>\n<p><a href="${more}" rel="nofollow">${tp.next}</a></p>\n</body></html>\n`;
  } else {
    const r = row(tp.fields);
    const names = new Set(tp.fields.map((f) => f[0]));
    if (ct === 'json') {
      const parts = [];
      if (tp.title && !names.has('title')) parts.push(`"title":"${tp.title}"`);
      if (notice && !names.has('notice')) parts.push(`"notice":"${mazeJsonEsc(notice)}"`);
      for (const p of r) parts.push(jsonPair(p));
      body = `{${parts.join(',')}}\n`;
    } else if (ct === 'yaml') body = `${tp.title ? `# ${tp.title}\n` : ''}${notice ? `# ${notice}\n` : ''}${r.map((p) => `${yamlPair(p)}\n`).join('')}`;
    else if (ct === 'dotenv') body = `${tp.title ? `# ${tp.title}\n` : ''}${notice ? `# ${notice}\n` : ''}${r.map((p) => `${p[0]}=${p[1]}\n`).join('')}`;
    else if (ct === 'ini') body = `${notice ? `; ${notice}\n` : ''}[${tp.title || 'default'}]\n${r.map((p) => `${p[0]} = ${p[1]}\n`).join('')}`;
    else if (ct === 'xml') body = `<?xml version="1.0" encoding="UTF-8"?>\n<document${tp.title ? ` title="${tp.title}"` : ''}>\n${notice ? `  <notice>${mazeTextEsc(notice)}</notice>\n` : ''}${r.map((p) => xmlPair(p, '  ')).join('')}</document>\n`;
    else body = `${htmlHead(tp.title)}${notice ? `<p>${mazeTextEsc(notice)}</p>\n` : ''}<ul>\n${r.map((p) => `<li>${p[0]}: ${cell(p)}</li>\n`).join('')}</ul>\n</body></html>\n`;
  }
  if (body.length > cap) body = body.slice(0, cap);
  return { id: tp.id, layer: tp.layer, contentType: MAZE_CTS[ct], body };
}

// The sections this engine can enforce. A handler is the only code that reads its section:
//   cap       what the engine tells the rule server it understands (sent as `x-shield-caps`);
//   enabled   (shield) => boolean: the local switch. A section that is off is neither announced nor applied;
//   validate  (section, nowUnixSeconds) => { value } | { reason }: pure, and all or nothing;
//   apply     (shield, value): put a validated value in force;
//   clear     (shield): back to the behaviour without the section;
//   usage     optional (shield) => record | null: counters for the usage report, reset by the call;
//   text      optional: strings of this section may contain line breaks and tabs.
// A section name that is not in this table is ignored without being looked at.
const POLICY_SECTIONS = {
  fleet: {
    cap: 'fleet1',
    enabled: (s) => s._fleetOn,
    validate: validateFleet,
    apply: (s, value) => s._fleetApply(value),
    clear: (s) => s._fleetClear(),
    usage: (s) => { const n = s._fleetN.window; s._fleetN.window = 0; return n ? { applied: n } : null; },
  },
  dlp: {
    cap: DLP_CAP,
    enabled: (s) => s._dlpOn,
    validate: validateDlp,
    apply: (s, value) => s._dlpApply(value),
    clear: (s) => { s._dlp = null; },
    usage: (s) => { const w = s._dlpN.win; s._dlpN.win = { scanned: 0, hits: 0, swapped: 0, skipped_budget: 0 }; return w.scanned || w.hits ? w : null; },
  },
  maze: {
    cap: MAZE_CAP,
    enabled: (s) => s._mazeOn,
    validate: validateMaze,
    apply: (s, value) => s._mazeApply(value),
    clear: (s) => { s._maze = null; },
    usage: (s) => { const w = s._mz.win; s._mz.win = { served: 0, bytes: 0, refused_cap: 0 }; return w.served || w.refused_cap ? w : null; },
  },
  chain: {
    cap: CHAIN_CAP,
    enabled: (s) => s._chainOn,
    validate: validateChain,
    apply: (s, value) => { s._chain = { oast: value.oast }; },
    clear: (s) => { s._chain = null; },
  },
};

/** The capabilities an engine of this release announces with a rule update when nothing is switched off, without the usage report. */
export const POLICY_CAPS = [POLICY_CAP, ...Object.keys(POLICY_SECTIONS).map((name) => POLICY_SECTIONS[name].cap)].join(';');

/**
 * What a rules document says about plan and policy, and which parts of it pass the checks. Pure: nothing is applied.
 * `signed` is whether the response signature was verified, `now` the time in Unix seconds, `rev` the policy revision
 * already in use (a lower one is refused), `enabled` the section names to look at (default: all known).
 * Returns { state, ent, rev, sections, rejected } with state one of
 *   'none' (no plan or policy in the document), 'unsigned' (present but ignored), 'absent' (plan only),
 *   'ok', or the reason the whole policy was refused: 'bad_type' | 'too_large' | 'bad_rev' | 'rev_rollback'.
 */
export function inspectPolicy(doc, { signed = false, now = Math.trunc(Date.now() / 1000), rev = null, enabled = null } = {}) {
  const out = { state: 'none', ent: null, rev: null, sections: {}, rejected: {} };
  if (!isRecordObject(doc)) return out;
  const hasEnt = hasOwn(doc, 'ent');
  const hasPolicy = hasOwn(doc, 'policy');
  if (!hasEnt && !hasPolicy) return out;
  if (!signed) { out.state = 'unsigned'; return out; }
  if (hasEnt) {
    const ent = checkEnt(doc.ent);
    if (typeof ent === 'string') out.rejected.ent = ent; else out.ent = ent;
  }
  if (!hasPolicy) { out.state = 'absent'; return out; }
  const policy = doc.policy;
  if (!isRecordObject(policy)) { out.state = 'bad_type'; return out; }
  let size = POLICY_MAX_BYTES + 1;
  try { size = Buffer.byteLength(JSON.stringify(policy)); } catch { /* not serialisable: too large */ }
  if (size > POLICY_MAX_BYTES) { out.state = 'too_large'; return out; }
  if (!policyInt(policy.rev, 0, POLICY_MAX_INT)) { out.state = 'bad_rev'; return out; }
  if (rev !== null && policy.rev < rev) { out.state = 'rev_rollback'; return out; }
  out.state = 'ok';
  out.rev = policy.rev;
  for (const name of Object.keys(POLICY_SECTIONS)) {
    if ((enabled && !enabled.has(name)) || !hasOwn(policy, name)) continue;
    const handler = POLICY_SECTIONS[name];
    let res;
    try {
      const shape = policyShapeFault(policy[name], handler.text === true);
      res = shape ? { reason: shape } : handler.validate(policy[name], now);
    } catch { res = { reason: 'error' }; }
    if (res && typeof res.reason === 'string') out.rejected[name] = res.reason.slice(0, 32);
    else if (res && hasOwn(res, 'value')) out.sections[name] = res.value;
    else out.rejected[name] = 'error';
  }
  return out;
}

// The registered domain of a Host header ('' for an address, a single label or anything that is not a host name).
// An approximation without a suffix list: the last two labels, or three under a country-code second-level suffix.
function registeredDomain(hostHeader) {
  let h = String(hostHeader || '');
  if (!h || h.length > 261 || h.charCodeAt(0) === 91) return '';
  const colon = h.lastIndexOf(':');
  if (colon >= 0) h = h.slice(0, colon);
  h = h.toLowerCase();
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (!h || h.length > 253 || !/^[a-z0-9.-]+$/.test(h)) return '';
  const labels = h.split('.');
  if (labels.length < 2) return '';
  for (const l of labels) if (!l || l.length > 63) return '';
  const tld = labels[labels.length - 1];
  if (!/^[a-z]/.test(tld)) return '';
  const sld = labels[labels.length - 2];
  const three = labels.length >= 3 && tld.length === 2 && (PUBLIC_SLD.has(sld) || PUBLIC_SLD_CC.has(`${sld}.${tld}`));
  return labels.slice(three ? -3 : -2).join('.');
}

const envFlag = (v) => ['1', 'true', 'on', 'yes'].includes(String(v || '').trim().toLowerCase());
const envList = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
const nowMs = () => performance.now();
const NO_STORE = Object.freeze({ 'Cache-Control': 'private, no-store' });
// What a rules request returns for "not modified", with and without a verified signature of its own.
const NOT_MODIFIED = Object.freeze({ notModified: true, signed: false });
const NOT_MODIFIED_SIGNED = Object.freeze({ notModified: true, signed: true });
// Key material is kept out of what `util.inspect` and `JSON.stringify` show of an instance.
const hidden = (obj, name, value) => Object.defineProperty(obj, name, { value, writable: true, configurable: true, enumerable: false });

export class Shield {
  constructor(opts = {}) {
    this.base = String(opts.url || 'https://redme.ai').replace(/\/+$/, '');
    this.keyId = String(opts.keyId || '').trim();
    hidden(this, '_sec', String(opts.secret || '').trim());
    // What signupRisk() remembers: keyed hashes, newest last.
    hidden(this, '_signupNets', new Map());
    hidden(this, '_signupCounters', new Map());
    // Canary key. With REDME_SHIELD_SEED (or a pairing secret) every process of the installation derives the same
    // key, so a canary handed out by one worker is recognised by all of them and after a restart. Without either,
    // the key is random per process. The seed itself is never logged, reported or exposed through stats().
    const seed = String(opts.seed ?? process.env.REDME_SHIELD_SEED ?? '').trim();
    this._seeded = seed.length >= 16;
    this._seedIgnored = seed.length > 0 && !this._seeded;
    const keyBase = this._seeded ? seed : this._sec;
    hidden(this, '_ck', keyBase ? crypto.createHmac('sha256', keyBase).update('redme-shield/v1/canary').digest() : crypto.randomBytes(32));
    {
      const b = crypto.createHmac('sha256', this._ck).update('prefix').digest();
      const az = 'abcdefghijklmnopqrstuvwxyz';
      const an = 'abcdefghijklmnopqrstuvwxyz0123456789';
      hidden(this, '_pfx', az[b[0] % 26] + an[b[1] % 36] + an[b[2] % 36] + an[b[3] % 36]);
      hidden(this, '_pfxU', `${this._pfx}_`);
      hidden(this, '_lookAlike', new RegExp(`${this._pfx}(?:_|%5[fF])[0-9a-f]{32}`));
    }
    this._issued = new Map();
    // Emergency switch: REDME_SHIELD_DISABLED=1 turns the middleware into a pass-through (no rules, no network).
    this.disabled = opts.disabled === true || envFlag(process.env.REDME_SHIELD_DISABLED);
    this.cloudEnabled = Boolean(this.base && this.keyId && this._sec) && !this.disabled;
    this.mode = opts.mode === 'observe' ? 'observe' : 'enforce';
    this.mirageMode = ['off', 'observe', 'deceive'].includes(opts.mirageMode) ? opts.mirageMode : 'deceive';
    this.trustProxy = opts.trustProxy !== false;
    const hopsRaw = opts.trustProxyHops ?? process.env.REDME_SHIELD_TRUST_PROXY_HOPS;
    this.trustProxyHops = Math.max(1, Math.min(16, Math.floor(Number(hopsRaw || 1)) || 1));
    const proxies = opts.trustedProxies ?? envList(process.env.REDME_SHIELD_TRUSTED_PROXIES);
    this._trustedProxies = Array.isArray(proxies) && proxies.length ? buildIpSet(proxies.filter((p) => p !== 'private' && p !== 'loopback')) : null;
    this._trustPrivatePeers = !this._trustedProxies || proxies.includes('private') || proxies.includes('loopback');
    this._tpHasRanges = Boolean(this._trustedProxies && this._trustedProxies.size > 0);
    this._obs = { single: 0, chain: 0, first: 0, distinct: new Set(), cdn: false, done: false };
    this._pathWords = String(opts.telemetryPaths ?? process.env.REDME_SHIELD_TELEMETRY_PATHS ?? '').trim().toLowerCase() !== 'shape';
    this.clientIpHeader = String(opts.clientIpHeader ?? process.env.REDME_SHIELD_CLIENT_IP_HEADER ?? '').trim().toLowerCase().slice(0, 64);
    // "Explicit" = the operator told us the proxy topology. Only then is a forwarded address trusted outright.
    this._explicitProxy = Boolean(this._trustedProxies || this.clientIpHeader || (hopsRaw !== undefined && hopsRaw !== null && String(hopsRaw).trim() !== ''));
    this.refreshMs = Math.max(10_000, Number(opts.refreshMs || 30_000));
    this.timeoutMs = Math.max(200, Math.min(5000, Number(opts.timeoutMs || 1500)));
    this.quarantineTtlMs = Math.max(10_000, Math.min(86_400_000, Number(opts.quarantineTtlMs || 1_800_000)));
    const stale = opts.listsMaxStaleMs ?? process.env.REDME_SHIELD_LISTS_MAX_STALE_MS;
    this.listsMaxStaleMs = stale === undefined || stale === null || stale === '' ? 86_400_000 : Math.max(0, Number(stale) || 0);
    this.requireSignedLists = opts.requireSignedLists !== false && !OFF_WORDS.includes(String(process.env.REDME_SHIELD_REQUIRE_SIGNED_LISTS ?? '').trim().toLowerCase());
    this.extraDecoys = new Map(Object.entries(opts.extraDecoys || {}).filter(([k]) => k.startsWith('/')).map(([k, v]) => [k.toLowerCase(), String(v)]));
    this._allowPaths = (opts.allowPaths ?? envList(process.env.REDME_SHIELD_ALLOW_PATHS)).filter((p) => typeof p === 'string' && p.startsWith('/')).map((p) => p.toLowerCase()).slice(0, 64);
    this._allowIps = buildIpSet(opts.allowIps ?? envList(process.env.REDME_SHIELD_ALLOW_IPS));
    this._isProtected = typeof opts.isProtected === 'function' ? opts.isProtected : null;
    this._onEvent = typeof opts.onEvent === 'function' ? opts.onEvent : null;
    this._quiet = envFlag(process.env.REDME_SHIELD_QUIET);
    this._logger = typeof opts.logger === 'function' ? opts.logger : null;
    const tt = String(opts.testToken ?? process.env.REDME_SHIELD_TEST_TOKEN ?? '');
    hidden(this, '_testDigest', tt.length >= 16 ? crypto.createHash('sha256').update(tt).digest() : null);
    const bt = String(opts.bypassToken ?? process.env.REDME_SHIELD_BYPASS_TOKEN ?? '').trim();
    hidden(this, '_bypassDigest', bt.length >= 16 ? crypto.createHash('sha256').update(bt).digest() : null);

    this._lists = compileLists({});
    this._quarantine = new Map();
    this._quarantineScoped = new Map();
    this._qSub = new Map();
    this._qSub56 = new Map();      // live /64 entries per IPv6 /56 (what `_qSub` is for the /48 and the IPv4 /24)
    this._qWide = new Map();       // quarantines of a whole /56 or /48 (see quarantineWide), name -> end time
    this._qWideSwept = -Infinity;
    this._qWideLogged = -Infinity;
    this._qSwept = -Infinity;
    this._pendingProbes = new Map();
    this._etag = '';
    this.lastError = null;
    this._sbomSentAt = 0;
    this._started = nowMs();
    this._cloud = { state: this.cloudEnabled ? 'starting' : 'off', fails: 0, pausedUntil: 0, lastOk: 0, listsOk: 0, listsExpired: false, nextRefresh: 0, signedLists: false, skewS: null, sawSigned: false, signedAt: 0, recheckMs: (45 + Math.random() * 30) * 60_000 };
    // Once the rule server has signed a rules document, this process takes no unsigned one from it any more
    // (REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 / requireSignedLists: false switches that off).
    this._signedSticky = !(opts.requireSignedLists === false || OFF_WORDS.includes(String(process.env.REDME_SHIELD_REQUIRE_SIGNED_LISTS ?? '').trim().toLowerCase()));
    this._evTokens = 20;
    this._evRefill = nowMs();
    this._evSeen = new Map();
    this._c = { requests: 0, passed: 0, blocked: 0, deceived: 0, wouldBlock: 0, likelyLegit: 0, protectedHits: 0, allowlisted: 0, tests: 0, droppedEvents: 0, sampleN: 0 };
    this._byRule = { canary: 0, quarantine: 0, blocklist: 0, ua: 0, decoy: 0 };
    this._wouldByRule = { canary: 0, quarantine: 0, blocklist: 0, ua: 0, decoy: 0 };
    this._topPaths = new Map();
    this._samples = new Float64Array(512);
    this._warned = new Set();
    this._proxySeen = new Map();
    const rawSbom = String(process.env.REDME_SHIELD_SBOM || '1').trim().toLowerCase();
    this._sbomEnabled = !['0', 'false', 'off', 'no'].includes(rawSbom);
    // Signed policy (see POLICY_SECTIONS). REDME_SHIELD_POLICY=off ignores plan and policy altogether;
    // REDME_SHIELD_FLEET=off ignores the addresses other servers of the workspace quarantined; REDME_SHIELD_USAGE=0
    // sends no request totals.
    const isOff = (v, env) => OFF_WORDS.includes(String(v ?? process.env[env] ?? '').trim().toLowerCase());
    this._fleet = new Map();
    this._fleetN = { refused: 0, window: 0 };
    const policyOn = this.cloudEnabled && !isOff(opts.policy, 'REDME_SHIELD_POLICY');
    const scopeUa = String(opts.quarantineScope ?? process.env.REDME_SHIELD_QUARANTINE_SCOPE ?? '').trim().toLowerCase() === 'ip+ua';
    // Shared quarantine names an address only. Where local quarantine was narrowed to address + User-Agent, it stays off.
    this._fleetOn = policyOn && !scopeUa && !isOff(opts.fleet, 'REDME_SHIELD_FLEET');
    // Response check (see DlpEngine): off unless switched on here. `dlp: 'detect'` counts, `dlp: 'swap'` also
    // replaces; a policy can lower this, never raise it. `dlpAllowPaths` are paths whose responses are never looked
    // at (a page that shows a user their own new key, for instance). `dlpEnv` adds the secrets found in this
    // process's environment to what is looked for. `dlpNoStore: false` leaves the caching headers of a response
    // alone when a value in it was replaced.
    {
      const want = String(opts.dlp ?? process.env.REDME_SHIELD_DLP ?? '').trim().toLowerCase();
      this._dlpCap = DLP_MODES.includes(want) ? want : 'off';
      this._dlpOn = policyOn && this._dlpCap !== 'off';
      this._dlpAllow = (opts.dlpAllowPaths ?? envList(process.env.REDME_SHIELD_DLP_ALLOW_PATHS)).filter((p) => typeof p === 'string' && p.startsWith('/')).map((p) => p.toLowerCase()).slice(0, 64);
      this._dlpNoStore = opts.dlpNoStore !== false;
      // `dlpLimits` lowers or raises what one response may cost, each within its fixed maximum (DLP_LIMITS);
      // `dlpContentTypes` adds kinds of content that a policy may name.
      const given = isRecordObject(opts.dlpLimits) ? opts.dlpLimits : {};
      const fromEnv = { budget_us: process.env.REDME_SHIELD_DLP_BUDGET_US, max_scan: process.env.REDME_SHIELD_DLP_MAX_SCAN };
      this._dlpLocal = {};
      for (const k of Object.keys(DLP_LIMITS)) {
        const [lo, hi, dflt] = DLP_LIMITS[k];
        const v = given[k] !== undefined ? given[k] : /^[0-9]{1,12}$/.test(String(fromEnv[k] ?? '').trim()) ? Number(String(fromEnv[k]).trim()) : undefined;
        this._dlpLocal[k] = policyInt(v, lo, POLICY_MAX_INT) ? Math.min(v, hi) : dflt;
      }
      this._dlpCtMay = DLP_CT_MAY.concat((opts.dlpContentTypes ?? envList(process.env.REDME_SHIELD_DLP_CONTENT_TYPES)).filter((x) => typeof x === 'string' && DLP_CT_RX.test(x)).slice(0, 16));
      // `dlpEnv`: the names of environment variables whose values are looked for as well. They are named one by
      // one; "all of them" is not taken (a public key in the environment would be treated as a secret). A value
      // found this way is counted; it is replaced only with `dlpEnvSwap` on top of `dlp: 'swap'`.
      const envGiven = dlpEnvNames(opts.dlpEnv === undefined ? String(process.env.REDME_SHIELD_DLP_ENV || '') : opts.dlpEnv === false ? '' : opts.dlpEnv);
      this._dlpEnvAll = envGiven.all;
      this._dlpEnvSwap = opts.dlpEnvSwap === undefined ? envFlag(process.env.REDME_SHIELD_DLP_ENV_SWAP) : opts.dlpEnvSwap === true;
      this._dlpVault = this._dlpOn && envGiven.names.length ? new DlpVault(process.env, [this._sec, seed], envGiven.names) : null;
      if (this._dlpCap !== 'off' && !this._dlpOn) this._log('warn', 'dlp_unpaired', `REDME_SHIELD_DLP / dlp=${this._dlpCap} is set, but this engine is not paired (or REDME_SHIELD_POLICY is off). The response check works only with the policy of a paired workspace: responses are not looked at.`);
      if (this._dlpOn && envGiven.all) this._log('warn', 'dlp_env_names', 'REDME_SHIELD_DLP_ENV / dlpEnv must name the environment variables to look for (for example STRIPE_SECRET_KEY,DATABASE_PASSWORD). "All of them" is not taken, so no environment value is looked for.');
      if (this._dlpVault && this._dlpVault.refused) this._log('warn', 'dlp_env_public', `${this._dlpVault.refused} of the variables named in REDME_SHIELD_DLP_ENV / dlpEnv look public or are not secrets (a publishable or site key, an id, a name, an address) and are not looked for.`);
      this._dlp = null;
      this._dlpN = { scanned: 0, hits: 0, swapped: 0, untracked: 0, masked: 0, partial: 0, skipped: { budget: 0, binary: 0, size: 0, error: 0, encoded: 0 }, byClass: Object.create(null), win: { scanned: 0, hits: 0, swapped: 0, skipped_budget: 0 } };
      this._dlpSeen = new Map();
    }
    // Follow-up pages (see mazeRender): off unless switched on here. `maze: 'observe'` only counts the requests
    // that would have been answered, `maze: 'on'` answers them; a policy can lower this, never raise it.
    // `mazeLimits` lowers or raises single limits, each within its fixed maximum (MAZE_LIMITS). Where quarantine is
    // narrowed to address + User-Agent nobody qualifies, so it stays off.
    {
      const want = String(opts.maze ?? process.env.REDME_SHIELD_MAZE ?? '').trim().toLowerCase();
      this._mazeCap = MAZE_MODES.includes(want) ? want : 'off';
      this._mazeOn = policyOn && this._mazeCap !== 'off' && !scopeUa;
      const given = isRecordObject(opts.mazeLimits) ? opts.mazeLimits : {};
      this._mazeLocal = {};
      for (const k of MAZE_LIMIT_NAMES) {
        const [lo, hi, dflt] = MAZE_LIMITS[k];
        this._mazeLocal[k] = policyInt(given[k], lo, POLICY_MAX_INT) ? Math.min(given[k], hi) : dflt;
      }
      this._maze = null;
      this._mz = { active: 0, served: 0, bytes: 0, refused: 0, observed: 0, rotated: 0, sess: new Map(), perIp: new Map(), minute: { t: 0, n: 0 }, second: { t: 0, n: 0 }, drips: new Set(), told: new Map(), tokens: 10, refill: 0, win: { served: 0, bytes: 0, refused_cap: 0 } };
      this._mzClock = nowMs;                       // ms, monotonic
      this._mzWall = () => Date.now() / 1000;      // Unix seconds
      this._mzStack = 'node';
    }
    // Reports that tie addresses together (see callbackHost and the `chain` section): which address a returned
    // canary had been given to, and the call-back host in an attack request. REDME_SHIELD_CHAIN=off switches it off.
    this._chainOn = policyOn && !isOff(opts.chain, 'REDME_SHIELD_CHAIN');
    this._chain = null;
    this._chainN = { callbacks: 0 };
    this._pol = { on: policyOn, enabled: new Set(), rev: null, seq: null, okAt: 0, confirmable: false, ent: null, applied: [], rejected: {}, refreshMs: 0 };
    const caps = [];
    if (policyOn) {
      caps.push(POLICY_CAP);
      for (const name of Object.keys(POLICY_SECTIONS)) if (POLICY_SECTIONS[name].enabled(this)) { this._pol.enabled.add(name); caps.push(POLICY_SECTIONS[name].cap); }
    }
    const usageOn = this.cloudEnabled && !isOff(opts.usage === false ? 'off' : opts.usage === true ? '' : opts.usage, 'REDME_SHIELD_USAGE');
    if (usageOn) caps.push(USAGE_CAP);
    // Paths the rule server tailors to this workspace (see compileTailored). REDME_SHIELD_TAILORED=off: the key is
    // not read and not announced.
    this._tailoredOn = policyOn && !isOff(opts.tailored === false ? 'off' : opts.tailored === true ? '' : opts.tailored, 'REDME_SHIELD_TAILORED');
    if (this._tailoredOn) caps.push(TAILORED_CAP);
    this._tailoredN = { observed: 0, dropped: 0 };
    this._caps = caps.join(';');
    // Request totals for the paired console: a count of requests and of distinct site names, never the names.
    this._use = { on: usageOn, inst: usageOn ? crypto.randomBytes(16).toString('hex') : '', from: Math.trunc(Date.now() / 1000), base: 0, skipped: 0, hosts: new Set(), seen: new Set(), nextAt: nowMs() + (0.2 + Math.random() * 0.8) * USAGE_EVERY_MS, sent: 0 };

    if (opts.mode !== undefined && opts.mode !== 'observe' && opts.mode !== 'enforce') {
      this._log('warn', 'bad_mode', `Unknown mode "${String(opts.mode).slice(0, 20)}" (expected "observe" or "enforce"); running in enforce mode.`);
    }
    // Settings that are only safe when the origin cannot be reached except through the declared proxy: say so once
    // at start, also when they were given in code (doctor only sees environment variables).
    if (this.clientIpHeader && !this._tpHasRanges) {
      this._log('warn', 'header_no_ranges', `clientIpHeader=${this.clientIpHeader} is set without proxy ranges in trustedProxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in trustedProxies.`);
    }
    if (this._explicitProxy && !this._trustedProxies && this.trustProxyHops >= 2) {
      this._log('warn', 'hops_multi', `trustProxyHops=${this.trustProxyHops} assumes every request passed all ${this.trustProxyHops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in trustedProxies instead.`);
    }
    const br = opts.blockResponse && typeof opts.blockResponse === 'object' ? opts.blockResponse : {};
    this._forbidden = Object.freeze({
      status: Number.isInteger(br.status) && br.status >= 400 && br.status <= 599 ? br.status : 403,
      contentType: String(br.contentType || 'text/plain; charset=utf-8').slice(0, 120),
      body: String(br.body ?? 'Forbidden').slice(0, 65536),
      headers: NO_STORE,
    });
    this._decoyNotice = String(opts.decoyNotice ?? process.env.REDME_SHIELD_DECOY_NOTICE ?? '').replace(/[^\x20-\x7e]/g, ' ').slice(0, 200).trim();
    const pick = (v, env, allowed, dflt) => { const x = String(v ?? process.env[env] ?? '').trim().toLowerCase(); return allowed.includes(x) ? x : dflt; };
    this._scannerUa = pick(opts.scannerUa, 'REDME_SHIELD_SCANNER_UA', ['off', 'observe', 'block'], 'observe');
    this._headlessUa = pick(opts.headlessUa, 'REDME_SHIELD_HEADLESS_UA', ['off', 'observe', 'block'], 'observe');
    this._neverPaths = pick(opts.neverPaths, 'REDME_SHIELD_NEVER_PATHS', ['off', 'on'], 'on') === 'on';
    this._burst = pick(opts.burst, 'REDME_SHIELD_BURST', ['off', 'observe', 'quarantine'], 'observe');
    this._burstThreshold = Math.max(10, Math.min(100000, Number(opts.burstThreshold) || 120));
    this._uaScope = pick(opts.quarantineScope, 'REDME_SHIELD_QUARANTINE_SCOPE', ['ip', 'ip+ua'], 'ip') === 'ip+ua';
    this._escalate = opts.quarantineEscalate === true || envFlag(process.env.REDME_SHIELD_QUARANTINE_ESCALATE);
    {
      // How far a quarantine widens for a client that holds more than one IPv6 /64: '56' (to the /56 only, the
      // default), '48' (to the /56, then to the /48) or 'off'.
      const raw = String(opts.quarantineWiden ?? process.env.REDME_SHIELD_QUARANTINE_WIDEN ?? '').trim().toLowerCase();
      this._widen = ['48', '56', 'off'].includes(raw) ? raw : '56';
      if (raw && this._widen !== raw) this._log('warn', 'bad_quarantine_widen', `quarantineWiden / REDME_SHIELD_QUARANTINE_WIDEN is "${raw.replace(/[^\x20-\x7e]/g, '?').slice(0, 20)}", which is none of 48, 56 and off. The default, 56, is used.`);
    }
    this._maskIps = opts.maskIps === true || envFlag(process.env.REDME_SHIELD_MASK_IPS);
    this._strikes = new Map();
    this._scannerSeen = new Map();
    this._headlessSeen = new Map();
    this._uaSig = new Map();
    this._hlSig = new Map();
    this._bursts = new Map();
    this._recent = [];
    this._vis = { minute: 0, quarantined: [], decoy: 0, canary: 0, scanner: 0, burst: 0, refused: 0, tokens: 30, refill: nowMs(), suppressed: 0, timer: null, bCanary: { tokens: 10, refill: nowMs() }, bQuarantine: { tokens: 10, refill: nowMs() }, bCrawler: { tokens: 10, refill: nowMs() } };
    this._cv = { scannerUa: 0, headlessUa: 0, bursts: 0, canarySeen: 0, decoyBrowser: 0 };
    // Known crawlers: on unless switched off (knownCrawlers: 'off' / REDME_SHIELD_CRAWLERS=off).
    {
      const off = ['off', '0', 'false', 'no'].includes(String(opts.knownCrawlers ?? process.env.REDME_SHIELD_CRAWLERS ?? '').trim().toLowerCase());
      const ids = (v) => (Array.isArray(v) ? v : []).map((x) => String(x).trim().toLowerCase()).filter(Boolean).slice(0, 64);
      const custom = buildIpSet(opts.allowCrawlerCidrs ?? envList(process.env.REDME_SHIELD_CRAWLER_CIDRS));
      const k = {
        on: !off && !this.disabled,
        skip: new Set(ids(opts.excludeCrawlers ?? envList(process.env.REDME_SHIELD_CRAWLERS_EXCLUDE))),
        custom: custom.size ? custom : null,
        lists: null, table: null, source: 'builtin', updated: CRAWLER_SPEC.date,
        passed: 0, byRule: {}, byCrawler: {}, seen: new Map(), dns: null,
      };
      this._crw = k;
      // DNS verification is opt-in: crawlerDns: true / REDME_SHIELD_CRAWLER_DNS=on, or naming a domain of your own.
      const domains = ids(opts.allowCrawlerDomains ?? envList(process.env.REDME_SHIELD_CRAWLER_DOMAINS));
      const want = opts.crawlerDns ?? (envFlag(process.env.REDME_SHIELD_CRAWLER_DNS) ? true : undefined);
      const suffixes = new Map(); // suffix -> [{ id, pre }]: a name under the suffix (and, with `pre`, of that form) is operator `id`
      const addRule = (sfx, id, pre) => {
        const rules = suffixes.get(sfx);
        if (!rules) suffixes.set(sfx, [{ id, pre }]);
        else if (!rules.some((r) => r.id === id && r.pre === pre)) rules.push({ id, pre });
      };
      for (const [sfx, id, pre] of CRAWLER_SPEC.dns) if (!k.skip.has(id)) addRule(sfx, id, pre);
      const refused = [];
      let named = 0;
      for (const raw of domains) {
        let d = raw.replace(/\.+$/, '');
        if (d.startsWith('*.')) d = d.slice(2);
        d = d.replace(/^\.+/, '');
        const why = crawlerDomainFault(d);
        if (why) refused.push(`"${raw.slice(0, 60)}" (${why})`);
        else { named++; if (!suffixes.has(d)) addRule(d, d, ''); }
      }
      if (k.on && (want === true || (want === undefined && named > 0))) {
        const r = opts.crawlerDnsResolver;
        k.dns = {
          suffixes, cache: new Map(), flying: new Map(), tokens: 20, refill: nowMs(), refused: refused.slice(0, 8),
          timeoutMs: Math.max(50, Math.min(2000, Number(opts.crawlerDnsTimeoutMs) || 300)),
          resolver: r && typeof r.reverse === 'function' && typeof r.resolve === 'function' ? r : null,
          n: { lookups: 0, verified: 0, unverified: 0, failed: 0, skipped: 0 },
        };
      }
      if (k.on && refused.length) this._log('warn', 'crawler_domain_refused', `Configuration error in allowCrawlerDomains: ignored ${refused.join('; ')}. No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.`);
      const file = String(opts.crawlersFile ?? process.env.REDME_SHIELD_CRAWLERS_FILE ?? '').trim();
      if (k.on && file) {
        try {
          const info = fs.statSync(file);
          if (!info.isFile() || info.size > 2 * CRAWLER_MAX_BYTES) throw new Error('not a regular file under 2 MB');
          const rep = this.loadCrawlerRanges(JSON.parse(fs.readFileSync(file, 'utf8')), 'file');
          if (!rep.updated.length) throw new Error(Object.values(rep.kept)[0] || 'no operator list in it');
          const kept = Object.keys(rep.kept);
          if (kept.length) this._log('warn', 'crawlers_file_partial', `Crawler ranges file: the built-in list was kept for ${kept.slice(0, 8).join(', ')} (${String(rep.kept[kept[0]]).slice(0, 80)}).`);
        } catch (e) {
          this._log('warn', 'crawlers_file', `The crawler ranges file could not be used (${String(e?.message || e).slice(0, 80)}); the built-in snapshot of ${CRAWLER_SPEC.date} stays in effect.`);
        }
      }
    }
    if (this._seedIgnored) this._log('warn', 'seed_short', 'REDME_SHIELD_SEED is shorter than 16 characters and was ignored.');
    if (!this._seeded && !this._sec && !this.disabled) {
      this._log('warn', 'no_seed', 'REDME_SHIELD_SEED is not set: canary tokens are tied to this process, so a token handed out by one worker or before a restart is not recognised by another. Run `npx redme-shield init` (it writes a seed to .env) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same for every instance.');
    }
    if (this.disabled) this._log('warn', 'disabled', 'REDME_SHIELD_DISABLED is set: every request passes through untouched.');
    if (this.cloudEnabled) {
      this.refreshNow().finally(() => {
        if (this._sbomEnabled) this.reportSbomNow().then(() => {}, () => {});
      });
      this._t1 = setInterval(() => {
        this._tick();
        // Dependency inventory: every 12 h; after a failed attempt, not again for 10 minutes.
        if (this._sbomEnabled && this._cloud.state === 'ok' && Date.now() - this._sbomSentAt >= 43200_000 && nowMs() - (this._sbomTry || -Infinity) >= 600_000) {
          this._sbomTry = nowMs();
          this.reportSbomNow().then(() => {}, () => {});
        }
      }, Math.min(this.refreshMs, 10_000));
      this._t2 = setInterval(() => { this.flushProbes().catch(() => {}); }, 3000);
      this._t1.unref?.();
      this._t2.unref?.();
    }
  }

  static fromEnv(overrides = {}) {
    const envMode = String(process.env.REDME_SHIELD_MODE || '').trim().toLowerCase();
    const envMirage = String(process.env.REDME_SHIELD_MIRAGE || '').trim().toLowerCase();
    return new Shield({
      url: process.env.REDME_SHIELD_URL || 'https://redme.ai',
      keyId: process.env.REDME_SHIELD_KEY_ID || '',
      secret: process.env.REDME_SHIELD_SECRET || '',
      ...(envMode ? { mode: envMode } : {}),
      ...(envMirage ? { mirageMode: envMirage } : {}),
      ...overrides,
    });
  }

  close() {
    clearInterval(this._t1);
    clearInterval(this._t2);
    if (this._vis?.timer) { clearTimeout(this._vis.timer); this._vis.timer = null; }
    if (this._mz) for (const stop of [...this._mz.drips]) { try { stop(); } catch { /* never break the host app */ } }
  }

  _log(level, code, msg) {
    if (this._warned.has(code)) return;
    this._warned.add(code);
    this._notify({ type: 'log', level, code, message: msg });
    if (this._quiet) return;
    try {
      if (this._logger) this._logger(level, `[redme-shield] ${msg}`, { code });
      else console.warn(`[redme-shield] ${msg}`);
    } catch { /* a logger must never break the host app */ }
  }

  _notify(evt) {
    if (!this._onEvent) return;
    try { this._onEvent(evt); } catch { /* callbacks must never break the host app */ }
  }

  _h(label) {
    return crypto.createHmac('sha256', this._ck).update(label).digest('hex');
  }

  // A canary is `<prefix>_<nonce><mac>`: the prefix and the MAC key come from the seed (different for every
  // installation), the nonce from the requester and the path (so each requester gets its own stable value, and the
  // token says nothing about when it was issued).
  _token(ip, path) {
    // While the `chain` section is in force a canary also says who it was given to (see _canaryFor).
    if (this._chain !== null && ip) return this._canaryFor(ip, path === 'dlp' ? '1' : '0', this._h(`n|${ip}|${path}`).slice(0, 3));
    const nonce = this._h(`n|${ip}|${path}`).slice(0, 12);
    if (ip) {
      if (this._issued.size >= 4096) this._issued.delete(this._issued.keys().next().value);
      this._issued.set(nonce, ip);
    }
    // A canary put into a response in place of a real value is signed under a label of its own, so that every
    // worker can tell, when it comes back, that it is one of those (reported as `kind: "dlp"`).
    return `${this._pfxU}${nonce}${this._h(`${path === 'dlp' ? 'md' : 'm'}|${nonce}`).slice(0, 20)}`;
  }

  // The mark of an address: the first 8 characters of a keyed hash. It says "the same address as before" to this
  // installation and nothing to anyone else.
  _orig(ip) {
    return this._h(`o|${ip}`).slice(0, 8);
  }

  // The second canary form, `<prefix>_<mark of the address it is given to><kind><3 characters><mac>`: any worker
  // that shares the seed can tell who received it without a table. Kinds: 0 decoy, 1 replaced value, 2 follow-up page.
  _canaryFor(ip, kind, x3) {
    const nonce = `${this._orig(ip)}${kind}${x3}`;
    // (The canaries of follow-up pages are many, and each names its receiver itself: they are not put into the table.)
    if (kind !== '2') {
      if (this._issued.size >= 4096) this._issued.delete(this._issued.keys().next().value);
      this._issued.set(nonce, ip);
    }
    return `${this._pfxU}${nonce}${this._h(`m2|${nonce}`).slice(0, 20)}`;
  }

  mintCanary(ip, kind = 'env') {
    return this._token(cleanIp(ip), String(kind || 'env').toLowerCase().slice(0, 64));
  }

  // A canary to plant in your own data: `<prefix>_<nonce><mac><kind and label, masked, in hex>` (an API key gets
  // `sk_` in front). It is derived from the seed and the label alone, so the same label gives the same value on every worker
  // and after a restart, and nothing has to be stored for it to be recognised. Throws on a label that is not
  // 1 to 24 characters of a-z, 0-9, `_`, `.`, `-`, and on an engine without a seed.
  plantCanary(label, kind = 'key') {
    const name = String(label ?? '');
    const k = hasOwn(PLANTED_KINDS, kind) ? PLANTED_KINDS[kind] : '';
    if (!PLANTED_LABEL_RX.test(name)) throw new TypeError('plantCanary: the label must be 1 to 24 characters of a-z, 0-9, "_", "." and "-", starting with a letter or a digit');
    if (!k) throw new TypeError('plantCanary: the kind must be one of key, bearer, session, reset');
    // Without a seed (or a pairing secret) the key is random per process: no other worker would know the value.
    if (!this._seeded && !this._sec) throw new Error('plantCanary: REDME_SHIELD_SEED is not set, so a planted canary would not be recognised by another worker or after a restart. Set the seed first (`npx redme-shield init --offline` writes one).');
    const plain = Buffer.from(k + name, 'latin1');
    const nonce = this._h(`pn|${k}${name}`).slice(0, 12);
    // The name is not readable in the value: it is mixed with bytes only this installation can derive.
    const pad = Buffer.from(this._h(`px|${nonce}`), 'hex');
    for (let i = 0; i < plain.length; i++) plain[i] ^= pad[i];
    return `${k === 'k' ? 'sk_' : ''}${this._pfxU}${nonce}${this._h(`mp|${nonce}`).slice(0, 20)}${plain.toString('hex')}`;
  }

  // The label of a planted canary, read from what follows it. '' when that is not the name it was made with.
  _plantedLabel(nonce, rest) {
    const m = PLANTED_TAIL_RX.exec(rest);
    if (!m) return '';
    const raw = Buffer.from(m[0], 'hex');
    const pad = Buffer.from(this._h(`px|${nonce}`), 'hex');
    for (let i = 0; i < raw.length; i++) raw[i] ^= pad[i];
    const text = raw.toString('latin1');
    if ('kbsr'.indexOf(text[0]) < 0 || !PLANTED_LABEL_RX.test(text.slice(1))) return '';
    return crypto.timingSafeEqual(Buffer.from(this._h(`pn|${text}`).slice(0, 12)), Buffer.from(nonce)) ? text.slice(1) : '';
  }

  // Searched for by position: every `<prefix>_` occurrence (up to CANARY_MAX_WINDOWS within the first
  // CANARY_SCAN_BYTES) is checked. Returns the nonce of a valid token, or ''. The nonce has 12 characters and may be
  // followed by one more: `d` a token that replaced a value in a response; `o`, `p`, `z` a token of the second form
  // (it starts with the mark of the address it was given to) from a decoy, a replaced value, a follow-up page.
  // `t` a planted canary (see plantCanary), followed by its label when the label is intact.
  _canaryIn(text, budget = { n: CANARY_MAX_WINDOWS }) {
    const t = text.length > CANARY_SCAN_BYTES ? text.slice(0, CANARY_SCAN_BYTES) : text;
    const pu = this._pfxU;
    let i = t.indexOf(pu);
    while (i >= 0 && budget.n > 0) {
      const body = t.slice(i + pu.length, i + pu.length + 32);
      const shaped = body.length === 32 && /^[0-9a-f]{32}$/.test(body);
      // A request has one budget for candidates in the form of a canary (each costs keyed hashes) and one for places
      // where only the prefix stands (each costs a comparison).
      if (shaped || budget.w === undefined) budget.n--;
      else if (--budget.w <= 0) break;
      if (shaped) {
        const nonce = body.slice(0, 12);
        const got = Buffer.from(body.slice(12));
        if (crypto.timingSafeEqual(got, Buffer.from(this._h(`m|${nonce}`).slice(0, 20)))) return nonce;
        if (crypto.timingSafeEqual(got, Buffer.from(this._h(`md|${nonce}`).slice(0, 20)))) return `${nonce}d`;
        if (crypto.timingSafeEqual(got, Buffer.from(this._h(`m2|${nonce}`).slice(0, 20)))) return `${nonce}${nonce[8] === '1' ? 'p' : nonce[8] === '2' ? 'z' : 'o'}`;
        if (crypto.timingSafeEqual(got, Buffer.from(this._h(`mp|${nonce}`).slice(0, 20)))) return `${nonce}t${this._plantedLabel(nonce, t.slice(i + pu.length + 32, i + pu.length + 82))}`;
      }
      i = t.indexOf(pu, i + pu.length);
    }
    return '';
  }

  // Which scanner signature a User-Agent carries ('' = none). Remembered per distinct string (bounded).
  _scannerSig(ua) {
    let sig = this._uaSig.get(ua);
    if (sig === undefined) {
      const m = SCANNER_UA_RX.exec(ua);
      sig = m ? m[0].toLowerCase() : '';
      if (this._uaSig.size >= 1024) this._uaSig.clear();
      if (ua.length <= 512) this._uaSig.set(ua, sig);
    }
    return sig;
  }

  _headlessSig(ua) {
    let sig = this._hlSig.get(ua);
    if (sig === undefined) {
      const m = HEADLESS_UA_RX.exec(ua);
      sig = m ? m[0].toLowerCase() : '';
      if (this._hlSig.size >= 1024) this._hlSig.clear();
      if (ua.length <= 512) this._hlSig.set(ua, sig);
    }
    return sig;
  }

  verifyCanary(text) {
    return this._canaryIn(String(text || '')) !== '';
  }

  // Where a replayed canary can arrive, and what it proves. Returns '' or { nonce, where }:
  //   where 'credential' — a header a client fills on purpose (Authorization, Proxy-Authorization, X-Api-Key and other
  //                        headers whose name says key / token / secret / auth / password / credential). Only this
  //                        quarantines the caller.
  //   'url' | 'referer' | 'header' | 'browser'
  //                      — a page on another site can make a visitor's browser send those (an image link is
  //                        enough), so the caller may be a victim: the request is refused and reported
  //                        (`canary_seen`), the address is not quarantined. 'browser' is a credential header in a
  //                        request a browser assembled (Sec-Fetch-Site or Origin present).
  //   'cookie'           — reported (`canary_seen`) and nothing else: a cookie can be planted in a visitor's browser
  //                        (from a sibling sub-domain, for instance) and would then be sent with every request, so
  //                        refusing it would lock that visitor out until the cookie is gone.
  _findCanary(headers, query, path) {
    const pfx = this._pfx;
    // One budget for the whole request: a request stuffed with look-alike tokens costs a fixed number of checks.
    const budget = { n: CANARY_MAX_CHECKS, w: CANARY_MAX_PREFIXES };
    const look = (v) => {
      if (v.indexOf(pfx) < 0) return '';
      if (v.length > CANARY_SCAN_BYTES) v = v.slice(0, CANARY_SCAN_BYTES);
      // Once the budget is spent nothing more is verified. A later value still counts when it holds a whole
      // look-alike (prefix, `_` and a body in the form of a canary); the four characters of the prefix alone,
      // which ordinary text can contain, do not.
      if (budget.n <= 0 || budget.w <= 0) return this._lookAlike.test(v) ? CANARY_STUFFED : '';
      let hit = this._canaryIn(v, budget);
      if (!hit && budget.n > 0 && v.indexOf('%5') >= 0) hit = this._canaryIn(v.replace(/%5f/gi, '_'), budget);
      // The budget is spent: the request holds eight values in the exact form of this installation's canaries that
      // are none, or its canary prefix hundreds of times. Nothing ordinary looks like that. It counts as a canary,
      // so that filling a request with look-alikes does not hide a real one behind them.
      if (!hit && (budget.n <= 0 || budget.w <= 0)) hit = CANARY_STUFFED;
      return hit;
    };
    let weak = null;
    let cookie = null;
    let n = 0;
    for (const k in headers) {
      // Past the first headers only those that hold a credential are still looked at, so that a real canary cannot
      // be pushed out of sight with a row of other headers. The two budgets above bound the work either way.
      if (++n > CANARY_MAX_HEADERS && !CREDENTIAL_HEADER_RX.test(k)) continue;
      let v = headers[k];
      if (typeof v !== 'string') { if (!Array.isArray(v)) continue; v = v.join(', '); }
      if (v.length < 37) continue;
      let hit = look(v);
      // An Authorization header can come as several credentials: several lines, or one line divided by commas.
      const auth = k === 'authorization' || k === 'proxy-authorization';
      const parts = auth && v.length <= 2048 ? v.split(',', 9) : null;
      if (!hit && parts) {
        for (let i = 0; i < parts.length && i < 8 && !hit; i++) {
          const part = parts[i].trim();
          if (!BASIC_RX.test(part)) continue;
          let dec = '';
          try { dec = Buffer.from(part.slice(6).trim(), 'base64').toString('latin1'); } catch { dec = ''; }
          if (dec) hit = look(dec);
        }
      }
      if (!hit) continue;
      if (CREDENTIAL_HEADER_RX.test(k) && k !== 'cookie' && k !== 'set-cookie') {
        // Upgrade-Insecure-Requests counts for a Basic credential only (see sentByBrowser): a header that holds
        // anything besides Basic credentials was not written by a page load.
        const basic = parts !== null && parts.length <= 8 && parts.every((x) => BASIC_RX.test(x.trim()));
        return { nonce: hit, where: sentByBrowser(headers, basic) ? 'browser' : 'credential' };
      }
      if (k === 'cookie') cookie = { nonce: hit, where: 'cookie' };
      else if (!weak) weak = { nonce: hit, where: k === 'referer' ? k : 'header' };
    }
    if (weak) return weak;
    const hit = (query && look(query)) || (path && look(path)) || '';
    if (hit) return { nonce: hit, where: 'url' };
    return cookie || '';
  }

  _qEvict(map, cap) {
    if (map.size <= cap) return;
    const now = nowMs();
    for (const [k, exp] of map) if (exp <= now) this._qDelete(map, k);
    // Still full: drop the oldest quarter (insertion order) instead of wiping every entry at once.
    let drop = map.size > cap ? Math.ceil(cap / 4) : 0;
    for (const k of map.keys()) {
      if (drop-- <= 0) break;
      this._qDelete(map, k);
    }
  }

  _qDelete(map, key) {
    if (!map.delete(key)) return;
    if (map === this._quarantine) {
      const sub = quarantineSubnet(key);
      if (!sub) return;
      const n = (this._qSub.get(sub) || 1) - 1;
      if (n > 0) this._qSub.set(sub, n); else this._qSub.delete(sub);
      if (this._qSub56.size) {
        const w = quarantineWide(key);
        const m = w === null ? 0 : (this._qSub56.get(w[0]) || 1) - 1;
        if (m > 0) this._qSub56.set(w[0], m); else if (w !== null) this._qSub56.delete(w[0]);
      }
    }
  }

  // Quarantines that have run out still stand in the table until their address comes back or the table is full.
  // They are dropped here, at most once a second, so that the count of a neighbourhood holds live quarantines only.
  _qSweep() {
    const now = nowMs();
    if (now - this._qSwept < 1000) return;
    this._qSwept = now;
    let left = 4096;
    for (const [k, exp] of this._quarantine) {
      if (exp <= now) this._qDelete(this._quarantine, k);
      if (--left <= 0) break;
    }
  }

  // `scope` narrows the quarantine to one forwarded client behind a shared address (CDN edge, corporate proxy)
  // whenever the proxy topology was not declared, so one probe can never lock out everyone behind that address.
  // Returns true when the quarantine is new (the caller then reports it).
  _quarantineIp(rawIp, ttlMs = this.quarantineTtlMs, rawScope = '') {
    const ip = cleanIp(rawIp);
    if (isProtectedIp(ip) || this._allowIps.has(ip)) return false;
    if (this._crw.on && this._crawlerOf(ip, false)) return false; // last line of defence: a known crawler is never quarantined
    const scope = rawScope ? (rawScope.charCodeAt(0) === 117 && rawScope.startsWith('ua~') ? rawScope : cleanIp(rawScope)) : '';
    const scoped = scope !== '' && scope !== ip;
    // A declared proxy stands for every client it forwards. If it came out as the client (the header named only
    // proxies), quarantining it would refuse all of them in the form they arrive in.
    if (!scoped && this._tpHasRanges && this._trustedProxies.has(ip)) {
      this._log('warn', 'proxy_not_quarantined', 'The client address of a request was one of the proxies declared in trustedProxies, so no quarantine was set for it (it would refuse everything that proxy forwards). Check the header the proxy sets: it should carry the address of the client, and clientIpHeader should name it.');
      return false;
    }
    let ttl = Math.max(1000, Math.min(86_400_000, Number(ttlMs) || this.quarantineTtlMs));
    // The address itself was tested above; from here on it goes by the name it is quarantined under (see quarantineKey).
    const name = quarantineKey(ip);
    if (this._escalate) {
      // Optional: first offence 2 minutes, second 10 minutes, then the full duration.
      const n = this._strikes.get(name) || 0;
      if (this._strikes.size >= 4096 && !n) this._strikes.delete(this._strikes.keys().next().value);
      this._strikes.set(name, n + 1);
      ttl = Math.min(ttl, n === 0 ? 120_000 : n === 1 ? 600_000 : ttl);
    }
    if (scoped) {
      const key = `${name}|${quarantineKey(scope)}`;
      const fresh = !this._qHit(this._quarantineScoped, key);
      this._qEvict(this._quarantineScoped, 2048);
      this._quarantineScoped.set(key, nowMs() + ttl);
      return fresh;
    }
    // A /56 or a /48 that is already quarantined whole: the client is quarantined, and this hit renews it.
    const wide = this._widen !== 'off' ? quarantineWide(name) : null;
    if (wide !== null && this._qWide.size) {
      for (let i = 1; i >= 0; i--) {
        if (this._qHit(this._qWide, wide[i])) { this._qWide.set(wide[i], nowMs() + ttl); return false; }
      }
    }
    const fresh = !this._qHit(this._quarantine, name);
    if (fresh) {
      // At most 64 quarantines in one IPv4 /24, and 64 quarantined /64s in one IPv6 /48. A client of IPv6 holds a
      // /64 at the least: at 8 quarantined /64s of one /56 the /56 is quarantined instead, and (only when the
      // widening is set to go as far as the /48) at 64 in one /48 the /48.
      const sub = quarantineSubnet(name);
      if (sub) {
        const at56 = () => (wide === null ? 0 : this._qSub56.get(wide[0]) || 0);
        if (at56() >= QUARANTINE_WIDE_56_AFTER || (this._qSub.get(sub) || 0) >= QUARANTINE_PER_SUBNET) this._qSweep();
        if (at56() >= QUARANTINE_WIDE_56_AFTER) return this._qStoreWide(wide[0], 56, ttl);
        const n = this._qSub.get(sub) || 0;
        if (n >= QUARANTINE_PER_SUBNET) return wide !== null && this._widen === '48' ? this._qStoreWide(wide[1], 48, ttl) : false;
        this._qSub.set(sub, n + 1);
        if (wide !== null) this._qSub56.set(wide[0], at56() + 1);
      }
      this._qEvict(this._quarantine, 4096);
    }
    this._quarantine.set(name, nowMs() + ttl);
    return fresh;
  }

  // Quarantines a whole /56 (`bits` 56) or /48 (48). The /64 entries it covers are left to run out on their own.
  _qStoreWide(name, bits, ttl) {
    this._qEvict(this._qWide, 1024);
    const now = nowMs();
    this._qWide.set(name, now + ttl);
    if (now - this._qWideLogged >= 60_000) {
      this._qWideLogged = now;
      this._warned.delete('quarantine_widened');
      this._log('warn', 'quarantine_widened', bits === 56
        ? `${QUARANTINE_WIDE_56_AFTER} quarantined IPv6 /64 networks lie in one /56, so that whole /56 is now quarantined: one client holds many /64s. quarantineWiden: 'off' (REDME_SHIELD_QUARANTINE_WIDEN) keeps every /64 apart.`
        : `${QUARANTINE_PER_SUBNET} quarantined IPv6 /64 networks lie in one /48, so that whole /48 is now quarantined: one client holds many /64s. quarantineWiden: '48' (REDME_SHIELD_QUARANTINE_WIDEN) is set; '56', the default, does not go this far.`);
    }
    return true;
  }

  // Whether the /64 named `name` lies in a /56 or /48 that is quarantined whole. Entries that have run out are dropped
  // here (all of them, at most once a second, and the one that is asked for at once).
  _qWideHit(name) {
    const now = nowMs();
    if (now - this._qWideSwept >= 1000) {
      this._qWideSwept = now;
      for (const [k, exp] of this._qWide) if (exp <= now) this._qWide.delete(k);
    }
    if (!this._qWide.size) return false;
    const wide = quarantineWide(name);
    return wide !== null && (this._qHit(this._qWide, wide[1]) || this._qHit(this._qWide, wide[0]));
  }

  // The number of /56 and /48 quarantines in force.
  _quarantineWideStats(now) {
    const live = { 56: 0, 48: 0 };
    for (const [k, exp] of this._qWide) if (exp > now) live[k.endsWith('/56') ? 56 : 48]++;
    return live;
  }

  // Lifts the local quarantine of an address: its own entry (for an IPv6 address the one of its /64, and the /56 and
  // /48 it lies in when those are quarantined whole) and the entries that name it together with a forwarded client.
  _unquarantine(ip) {
    const name = quarantineKey(ip);
    if (this._quarantine.has(name)) this._qDelete(this._quarantine, name);
    if (this._qWide.size) {
      const wide = quarantineWide(name);
      if (wide !== null) { this._qWide.delete(wide[0]); this._qWide.delete(wide[1]); }
    }
    if (this._quarantineScoped.size) for (const key of [...this._quarantineScoped.keys()]) if (key.startsWith(`${name}|`)) this._quarantineScoped.delete(key);
  }

  _qHit(map, key) {
    const exp = map.get(key);
    if (exp === undefined) return false;
    if (exp > nowMs()) return true;
    this._qDelete(map, key);
    return false;
  }

  // Whether the client named `name` (see quarantineKey) is quarantined: by its own name, or as part of a /56 or /48.
  _qHeld(name) {
    return (this._quarantine.size !== 0 && this._qHit(this._quarantine, name)) || (this._qWide.size !== 0 && this._qWideHit(name));
  }

  // Why (if at all) this address would be refused, regardless of mode: 'quarantine' | 'blocklist' | ''.
  // `fleet` is false where the shared quarantine must not apply: the address may be a shared intermediary (a
  // forwarded client is known for it), or the request carries the QA token.
  _ipRule(cip, scope, fleet = false) {
    if (!cip || isProtectedIp(cip)) {
      return scope && !isProtectedIp(scope) && this._lists.block.has(scope) ? 'blocklist' : '';
    }
    if (this._quarantine.size || this._qWide.size || (scope && this._quarantineScoped.size)) {
      const name = quarantineKey(cip);
      if (this._qHeld(name)) return 'quarantine';
      if (scope && this._quarantineScoped.size && this._qHit(this._quarantineScoped, `${name}|${quarantineKey(scope)}`)) return 'quarantine';
    }
    if (fleet && this._fleet.size && this._fleetHit(cip)) return 'fleet';
    if (this._lists.block.has(cip)) return 'blocklist';
    if (scope && !isProtectedIp(scope) && this._lists.block.has(scope)) return 'blocklist';
    return '';
  }

  _fleetHit(cip) {
    const until = this._fleet.get(cip);
    if (until === undefined) return false;
    if (until > nowMs()) return true;
    this._fleet.delete(cip);
    return false;
  }

  // Addresses quarantined by another server of the same workspace, in force until their own end time. They are
  // treated exactly like a local quarantine: the allow-list, known crawlers and `isProtected` come first.
  _fleetApply(rows) {
    const wall = Date.now() / 1000;
    const mono = nowMs();
    const next = new Map();
    for (const [ip, until] of rows) {
      if (this._allowIps.has(ip)) continue;
      next.set(ip, mono + (until - wall) * 1000);
    }
    this._fleet = next;
    if (!hasOwn(this._byRule, 'fleet')) { this._byRule.fleet = 0; this._wouldByRule.fleet = 0; }
  }

  _fleetClear() {
    if (this._fleet.size) this._fleet = new Map();
  }

  blocked({ ip = '', email = '', scope = '' } = {}) {
    if (this.disabled) return false;
    const cip = cleanIp(ip);
    let hit = false;
    if (cip && !this._allowIps.has(cip)) {
      const rule = this._ipRule(cip, scope ? cleanIp(scope) : '', !scope);
      if (rule) {
        const crawler = this._crw.on && this.mode === 'enforce' ? this._crawlerOf(cip) : '';
        if (crawler) this._crawlerPass(crawler, rule, cip, '');
        else hit = true;
      }
    }
    if (!hit && email && String(email).length <= MAX_EMAIL * 4) {
      if (this._lists.emailHashes.has(emailHash(email))) hit = true;
      else {
        const dom = canonicalEmail(email).split('@')[1] || '';
        const parts = dom.split('.').slice(-8);
        for (let i = 0; i < parts.length - 1; i++) {
          if (this._lists.domains.has(parts.slice(i).join('.'))) { hit = true; break; }
        }
      }
    }
    return this.mode === 'enforce' ? hit : false;
  }

  // The made-up facts every decoy of this installation agrees on: the name of the database host, its user and
  // database, where the repository lives, who deploys, the branch, and the moment the repository was cloned. They are
  // derived from the seed, so a client that reads several decoys finds the same server behind all of them, on
  // every worker and after a restart.
  _decoyWorld() {
    let w = this._world;
    if (w === undefined) {
      w = { words: DECOY_WORLD.map((list, i) => list[parseInt(this._h(`w|${i}`).slice(0, 2), 16) % list.length]) };
      w.t0 = 1_700_000_000 + (parseInt(this._h('w|t').slice(0, 6), 16) % 34_560_000);
      w.commit = this._h('h|#git').slice(0, 40);
      hidden(this, '_world', w);
    }
    return w;
  }

  _renderDecoy(kind, ip, path, link = false) {
    // An unknown kind (whatever its name) is answered with the default decoy.
    const k = hasOwn(DECOY_KINDS, kind) ? kind : hasOwn(LEGACY_KINDS, kind) ? LEGACY_KINDS[kind] : 'env';
    const [contentType, variants] = DECOY_KINDS[k];
    const w = this._decoyWorld();
    // One form per kind, and one secret per kind and requester: a copy of a file (`/.env.bak` beside `/.env`) reads
    // like the file, and the password of the database is the same wherever a decoy names it.
    let body = variants[parseInt(this._h(`tpl|${k}`).slice(0, 2), 16) % variants.length];
    // The files of a clone carry its date; any other file was changed later, at a time that is its own.
    const at = k.startsWith('git_') ? w.t0 : w.t0 + 3600 + (parseInt(this._h(`lm|${path}`).slice(0, 6), 16) % 7_772_400);
    const put = (mark, value) => { if (body.indexOf(mark) >= 0) body = body.split(mark).join(value()); };
    put('{T2}', () => this._token(ip, `#${k}2`));
    put('{T}', () => this._token(ip, `#${k}`));
    put('{P}', () => this._token(ip, '#db'));
    put('{G}', () => this._token(ip, '#git'));
    if (body.indexOf('{') >= 0) {
      put('{B}', () => Buffer.from(`${w.words[5]}:${this._token(ip, `#${k}`)}`).toString('base64'));
      put('{H}', () => w.commit);
      for (let i = 0; i < w.words.length; i++) put(`{W${i}}`, () => w.words[i]);
      put('{TS}', () => String(w.t0));
      put('{DT}', () => new Date(at * 1000).toISOString().slice(0, 19).replace('T', ' '));
      // Last, so that nothing in the operator's notice is taken for a placeholder.
      put('{N}', () => (this._decoyNotice && NOTICE_PREFIX[k] ? `${NOTICE_PREFIX[k]}${this._decoyNotice}\n` : ''));
    }
    // The link goes only to an address that is in the quarantine at this moment.
    if (link && this._maze !== null && hasOwn(MAZE_DECOY_LINK, k) && this._qHeld(quarantineKey(ip))) body += this._mazeLink(this._maze, k, ip, path);
    // Served the way a static file is: a validator made from the body and a modification date (the same on every
    // request and on every instance that shares the seed). `private` keeps shared caches and CDNs from storing it.
    return {
      status: 200,
      contentType,
      body,
      headers: { ETag: `"${Buffer.byteLength(body).toString(16)}-${this._h(`e|${body}`).slice(0, 16)}"`, 'Last-Modified': new Date(at * 1000).toUTCString(), 'Cache-Control': 'private, no-cache', 'X-Robots-Tag': 'noindex, nofollow' },
    };
  }

  // True when a GET or HEAD request for a decoy says it already holds this very file: its If-None-Match names the
  // validator (in a list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the date
  // of the file as it was sent. A static file server answers such a request with 304.
  _decoyHeld(method, headers, h) {
    if (!h || !h.ETag || (method !== 'GET' && method !== 'HEAD' && method !== undefined)) return false;
    const inm = firstValue(headers['if-none-match']);
    if (inm) {
      if (inm.length > 1024) return false;
      const parts = inm.split(',', 17);
      for (let i = 0; i < parts.length && i < 16; i++) {
        let v = parts[i].trim();
        if (v === '*') return true;
        if (v.startsWith('W/')) v = v.slice(2);
        if (v === h.ETag) return true;
      }
      return false;
    }
    const ims = firstValue(headers['if-modified-since']);
    return ims !== '' && ims.trim() === h['Last-Modified'];
  }

  // What happened, for the operator: bounded callbacks, a ring of recent detections and one summary line a minute.
  _seen(type, ip, path, rule, crawler = '') {
    const v = this._vis;
    const now = nowMs();
    const shownIp = this._maskIps && ip ? (ip.indexOf(':') < 0 ? ip.replace(/\.\d+$/, '.x') : `${ip.split(':').slice(0, 3).join(':')}::x`) : ip;
    const shownPath = plainPath(path); // no control characters: the path goes into the operator's logs
    if (crawler) {
      // Crawler reports have a budget of their own (10, one more every 6 s), so they cannot use up the budget of
      // other detections or fill the ring of recent ones.
      const b = v.bCrawler;
      b.tokens = Math.min(10, b.tokens + ((now - b.refill) / 6000));
      b.refill = now;
      if (b.tokens < 1) { v.suppressed++; return; }
      b.tokens -= 1;
      if (this._recent.length >= 20) this._recent.shift();
      this._recent.push({ at: new Date().toISOString(), type, ip: shownIp, path: shownPath, rule, crawler });
      this._notify({ type, ip: shownIp, path: shownPath, rule, crawler });
      return;
    }
    if (type !== 'refused') {
      if (this._recent.length >= 20) this._recent.shift();
      this._recent.push({ at: new Date().toISOString(), type, ip: shownIp, path: shownPath, rule });
      // `canary_trip` and `quarantine` each have a small budget of their own (10, one more every 6 s), so a flood
      // of cheaper events cannot keep them from the operator.
      const b = type === 'canary_trip' ? v.bCanary : type === 'quarantine' ? v.bQuarantine : v;
      const cap = b === v ? 30 : 10;
      b.tokens = Math.min(cap, b.tokens + ((now - b.refill) / (b === v ? 2000 : 6000)));
      b.refill = now;
      if (b.tokens >= 1) { b.tokens -= 1; this._notify({ type, ip: shownIp, path: shownPath, rule }); } else v.suppressed++;
    }
    if (type === 'quarantine') { if (v.quarantined.length < 5) v.quarantined.push(shownIp); v.qn = (v.qn || 0) + 1; }
    else if (type === 'decoy_hit') v.decoy++;
    else if (type === 'canary_trip') v.canary++;
    else if (type === 'canary_seen') v.seen = (v.seen || 0) + 1;
    else if (type === 'scanner_ua') v.scanner++;
    else if (type === 'burst') v.burst++;
    else v.refused++;
    this._armSummary();
  }

  _armSummary() {
    const v = this._vis;
    if (v.timer || this._quiet) return;
    v.timer = setTimeout(() => { v.timer = null; this._flushSummary(); }, 60_000);
    v.timer.unref?.();
  }

  _flushSummary() {
    const v = this._vis;
    if (!(v.qn || v.decoy || v.canary || v.seen || v.scanner || v.scannerReq || v.burst || v.refused || v.crawler)) return;
    const watching = this.mode === 'observe';
    const parts = [];
    if (v.qn) parts.push(`${v.qn} address(es) ${watching ? 'would have been quarantined' : 'quarantined'} (${v.quarantined.join(', ')}${v.qn > v.quarantined.length ? ', …' : ''})`);
    if (v.decoy) parts.push(`${v.decoy} decoy hit(s)`);
    if (v.canary) parts.push(`${v.canary} canary replay(s)`);
    if (v.seen) parts.push(`${v.seen} request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)`);
    if (v.scannerReq) parts.push(`${v.scannerReq} request(s) with a scanner User-Agent (${v.scanner} address(es) first seen this minute)`);
    if (v.burst) parts.push(`${v.burst} address(es) with a 404/401 burst`);
    if (v.refused) parts.push(`${v.refused} request(s) refused`);
    if (v.crawler) parts.push(`${v.crawler} request(s) from known crawler addresses matched a rule and were let through`);
    const line = `[redme-shield] last minute: ${parts.join(', ')}${watching ? ' (observe mode: nothing was refused)' : ''}.`;
    v.qn = 0; v.quarantined = []; v.decoy = 0; v.canary = 0; v.seen = 0; v.scanner = 0; v.scannerReq = 0; v.burst = 0; v.refused = 0; v.crawler = 0;
    try { if (this._logger) this._logger('info', line, { code: 'summary' }); else console.warn(line); } catch { /* never break the host app */ }
  }

  // 404 / 401 answers per address. Default: observe and report. Quarantine is opt-in (`burst: 'quarantine'`),
  // because a shared address or a page with broken asset links can produce the same pattern.
  // `viaBrowser`: the request was assembled by a browser (see sentByBrowser). A page can make a visitor's browser ask
  // for any number of missing paths, so such a request is counted and reported, and never moves the address
  // towards a quarantine.
  _noteStatus(status, ip, scope, path, viaBrowser = false) {
    if ((status !== 404 && status !== 401) || !ip || this._burst === 'off' || isProtectedIp(ip)) return;
    const now = nowMs();
    const name = quarantineKey(ip);
    let b = this._bursts.get(name);
    if (!b || now - b.t > 60_000) {
      if (!b && this._bursts.size >= 4096) this._bursts.delete(this._bursts.keys().next().value);
      b = { t: now, n: 0, own: 0, told: false, acted: false };
      this._bursts.set(name, b);
    }
    b.n++;
    if (!viaBrowser) b.own++;
    const tell = b.n >= this._burstThreshold && !b.told;
    const act = !viaBrowser && b.own >= this._burstThreshold && !b.acted;
    if (!tell && !act) return;
    const crawler = this._crw.on ? this._crawlerOf(ip) : '';
    if (tell) {
      b.told = true;
      if (crawler) this._crawlerPass(crawler, 'burst', ip, path);
      else { this._cv.bursts++; this._seen('burst', ip, path, 'burst'); }
    }
    if (act) {
      b.acted = true;
      if (!crawler && this._burst === 'quarantine' && this.mode === 'enforce' && !this._allowIps.has(ip)) {
        if (this._quarantineIp(ip, this.quarantineTtlMs, scope)) this._seen('quarantine', ip, path, 'burst');
      }
    }
  }

  // Trust boundary for the client address. Returns { ip, scope }:
  //   ip    — the address rules are applied to;
  //   scope — set when `ip` may be a shared intermediary (undeclared proxy/CDN); quarantine then covers only
  //           that forwarded client, and nobody else behind the shared address.
  resolveClient(peerRaw, headers = {}, frameworkIp = '') {
    const peer = cleanIp(peerRaw);
    if (!this.trustProxy) return { ip: peer, scope: '' };
    const peerTrusted = (this._trustedProxies && this._trustedProxies.has(peer)) || (this._trustPrivatePeers && (!peer || isProtectedIp(peer)));
    let xffRaw = headers['x-forwarded-for'];
    if (Array.isArray(xffRaw)) xffRaw = xffRaw.join(',');
    xffRaw = xffRaw ? String(xffRaw) : '';
    if (xffRaw.length > MAX_XFF) xffRaw = xffRaw.slice(xffRaw.length - MAX_XFF);
    // When the header holds several values (a second header line, or a proxy that appends), the last one is the
    // one the nearest proxy wrote; anything before it came with the request.
    let hdrRaw = this.clientIpHeader ? headers[this.clientIpHeader] : '';
    if (Array.isArray(hdrRaw)) hdrRaw = hdrRaw.join(',');
    hdrRaw = hdrRaw ? String(hdrRaw) : '';
    if (hdrRaw.length > MAX_XFF) hdrRaw = hdrRaw.slice(hdrRaw.length - MAX_XFF);
    let hdrIp = hdrRaw ? cleanIp(hdrRaw.slice(hdrRaw.lastIndexOf(',') + 1)) : '';
    if (hdrIp && this._tpHasRanges && this._trustedProxies.has(hdrIp)) {
      // The named header ends in one of the declared proxies (it is a list the proxies append to): the client is
      // the right-most value that is not one of them. Without such a value the header says nothing.
      hdrIp = '';
      for (let rest = hdrRaw.slice(0, Math.max(0, hdrRaw.lastIndexOf(','))), n = 0; rest && n < 16; n++) {
        const i = rest.lastIndexOf(',');
        const c = cleanIp(rest.slice(i + 1));
        rest = i < 0 ? '' : rest.slice(0, i);
        if (!c) break; // a value that is no address: what is left of it says nothing
        if (!this._trustedProxies.has(c)) { hdrIp = c; break; }
      }
      this._log('warn', 'header_holds_proxy', `${this.clientIpHeader} (clientIpHeader) ended in the address of one of the proxies declared in trustedProxies. The right-most value that is not a declared proxy was taken as the client. Name a header in which your proxy puts the client address alone, if it sets one.`);
    }

    if (!peerTrusted) {
      // Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
      let claimed = hdrIp;
      if (!claimed && xffRaw) claimed = cleanIp(xffRaw.slice(xffRaw.lastIndexOf(',') + 1));
      if (!claimed && frameworkIp) claimed = cleanIp(frameworkIp);
      if (claimed && claimed !== peer) {
        this._noteProxy(peer, claimed);
        // Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
        if (!this._explicitProxy) return { ip: peer, scope: claimed };
      }
      return { ip: peer, scope: '' };
    }
    if (hdrIp) {
      // With proxy ranges declared, the client header counts only when the hop that handed it to our own
      // (private) infrastructure is inside those ranges. Otherwise anyone who can reach the load balancer directly
      // could name an arbitrary victim in the header. Without ranges, the header is taken from any trusted peer:
      // that is only safe when the proxy overwrites it and the app is reachable through that proxy alone.
      if (!this._tpHasRanges) return { ip: hdrIp, scope: '' };
      let edge = peer && !isProtectedIp(peer) ? peer : '';
      for (let rest = xffRaw, n = 0; !edge && rest && n < 16; n++) {
        const i = rest.lastIndexOf(',');
        const c = cleanIp(rest.slice(i + 1));
        rest = i < 0 ? '' : rest.slice(0, i);
        if (c && !isProtectedIp(c)) edge = c;
      }
      if (edge && this._trustedProxies.has(edge)) return { ip: hdrIp, scope: '' };
      this._log('warn', 'header_untrusted_hop', `A request carried ${this.clientIpHeader} but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from trustedProxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.`);
    }
    if (!xffRaw) return { ip: (frameworkIp && cleanIp(frameworkIp)) || peer, scope: '' };
    if (!this._explicitProxy) {
      // Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us; it
      // is the address rules apply to, even when it is private (behind SNAT a proxy appends a private address, and
      // skipping it would promote the client-written entry to its left to an attested one). If another entry
      // precedes it, the right-most address may itself be a CDN edge, so the preceding entry narrows the scope.
      let ip = ''; let scope = '';
      for (let rest = xffRaw, n = 0; rest && n < 32; n++) {
        const i = rest.lastIndexOf(',');
        const c = cleanIp(rest.slice(i + 1));
        rest = i < 0 ? '' : rest.slice(0, i);
        if (!c) continue;
        if (!ip) ip = c;
        else {
          if (c !== ip) scope = c;
          break;
        }
      }
      if (!ip) return { ip: peer, scope: '' };
      if (scope) {
        this._obs.chain++;
        this._log('info', 'xff_chain', 'X-Forwarded-For shows more than one hop. Until trustedProxies / trustProxyHops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, declare trustedProxies: ["private"]. Run `npx redme-shield doctor` for the exact setting.');
        return { ip, scope };
      }
      if (!this._obs.done) this._observeSingleHop(ip, headers);
      return { ip, scope: '' };
    }
    const parts = [];
    for (const p of xffRaw.split(',')) { const c = cleanIp(p); if (c) parts.push(c); }
    if (!parts.length) return { ip: peer, scope: '' };

    if (this._trustedProxies) {
      let i = parts.length - 1;
      let hops = 1;
      while (i > 0 && hops < 16 && (this._trustedProxies.has(parts[i]) || (this._trustPrivatePeers && isProtectedIp(parts[i])))) { i--; hops++; }
      return this._checkResolved(parts[i]);
    }
    const idx = parts.length - this.trustProxyHops;
    if (idx < 0) {
      this._log('warn', 'xff_short', `X-Forwarded-For carries fewer entries than trustProxyHops=${this.trustProxyHops}; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.`);
      return { ip: peer, scope: '' };
    }
    return this._checkResolved(parts[idx]);
  }

  // Advice only, never applied automatically. It is given only when nothing suggests a CDN or a second proxy:
  // no multi-hop request ever, no CDN marker header ever, at least 20 different client addresses, over 10 minutes.
  // (Someone sending requests straight to the origin of a CDN-fronted site must not be able to talk the operator
  // into trustProxyHops=1, which would quarantine whole CDN edges.)
  _observeSingleHop(ip, headers) {
    const o = this._obs;
    if (!o.first) o.first = nowMs();
    if (o.distinct.size < 20 && !isProtectedIp(ip)) o.distinct.add(ip);
    if (!o.cdn) {
      for (let i = 0; i < CDN_MARKER_HEADERS.length; i++) if (headers[CDN_MARKER_HEADERS[i]] !== undefined) { o.cdn = true; break; }
    }
    if ((++o.single & 255) !== 0 || o.single < 512) return;
    if (o.cdn) {
      o.done = true;
      this._log('info', 'cdn_hint', 'Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set trustProxyHops=1 here. For strict per-address quarantine declare the CDN ranges in trustedProxies (plus "private" if a load balancer sits in between) together with clientIpHeader, and let only the CDN reach the origin.');
    } else if (o.chain > 0) {
      o.done = true;
    } else if (o.distinct.size >= 20 && nowMs() - o.first >= 600_000) {
      o.done = true;
      this._log('info', 'proxy_hint', 'Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 (or trustProxyHops: 1) for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare trustedProxies + clientIpHeader instead.');
    }
  }

  _checkResolved(ip) {
    if (isProtectedIp(ip)) {
      this._log('warn', 'client_private', 'The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. trustProxyHops is probably too high, or trustedProxies lists an address that is not a proxy.');
    }
    return { ip, scope: '' };
  }

  _noteProxy(peer, claimed) {
    if (this._warned.has('untrusted_proxy')) return;
    let seen = this._proxySeen.get(peer);
    if (!seen) {
      if (this._proxySeen.size >= 64) this._proxySeen.clear();
      seen = new Set();
      this._proxySeen.set(peer, seen);
    }
    seen.add(claimed);
    if (seen.size >= 3) {
      this._proxySeen.clear();
      this._log('warn', 'untrusted_proxy', `Requests from ${peer} carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with trustedProxies / REDME_SHIELD_TRUSTED_PROXIES, plus clientIpHeader if your CDN sets one.`);
    }
  }

  // ---- known crawlers ------------------------------------------------------------------------------------------

  // Which known crawler (if any) an address belongs to: '' or an operator id. Synchronous. Published ranges and
  // allowCrawlerCidrs are a table lookup. With DNS verification on, an address outside every range is known only
  // once its lookup has finished: the lookup is started here, in the background, and until it answers the address
  // is not a crawler. This runs only when a rule is about to act on a request, never for a request that passes.
  _crawlerOf(ip, start = true) {
    const k = this._crw;
    if (!k.on || !ip) return '';
    if (k.custom && k.custom.has(ip)) return 'custom';
    if (!k.table) {
      if (k.lists || k.skip.size) k.table = buildCrawlerTable(k.lists || crawlerLists(), k.skip);
      else k.table = builtinCrawlerTable || (builtinCrawlerTable = buildCrawlerTable(crawlerLists(), null));
    }
    const id = crawlerFind(k.table, ip);
    if (id || !k.dns || isProtectedIp(ip)) return id;
    const known = k.dns.cache.get(ip);
    if (known !== undefined && known.until > nowMs()) return known.id;
    if (start) this._crawlerDnsStart(ip);
    return '';
  }

  /** '' or the id of the known crawler this address belongs to, from what is known right now (no waiting). */
  crawlerOf(ip) {
    return this._crawlerOf(cleanIp(ip));
  }

  /** Like crawlerOf(), but waits for a DNS verification that is in progress (at most crawlerDnsTimeoutMs). */
  async verifyCrawler(ip) {
    const cip = cleanIp(ip);
    const id = this._crawlerOf(cip);
    const d = this._crw.dns;
    if (id || !d || !cip) return id;
    const flying = d.flying.get(cip);
    return flying ? flying : '';
  }

  _crawlerPass(id, rule, ip, pl) {
    const k = this._crw;
    k.passed++;
    k.byRule[rule] = (k.byRule[rule] || 0) + 1;
    k.byCrawler[id] = (k.byCrawler[id] || 0) + 1;
    this._vis.crawler = (this._vis.crawler || 0) + 1;
    this._armSummary();
    // Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
    // reported each time (within the event budget): a crawler has no reason to send one.
    if (rule !== 'canary') {
      const key = `${ip}|${rule}`;
      const now = nowMs();
      const last = k.seen.get(key);
      if (last !== undefined && now - last <= 600_000) return;
      if (k.seen.size >= 1024) k.seen.clear();
      k.seen.set(key, now);
    }
    this._seen('crawler_pass', ip, pl, rule, id);
  }

  // host name -> operator id when the name lies under an accepted suffix and, where the rule names a form, has it
  // ('' otherwise). A form is: exactly one label under the suffix, starting with the rule's prefix and followed by
  // digits, a-f and "-" only (the address written into the name).
  _crawlerDnsSuffix(host) {
    if (host.length > 253 || !/^[a-z0-9._-]+$/.test(host)) return '';
    const sfx = this._crw.dns.suffixes;
    const first = host.indexOf('.');
    for (let at = first; at > 0; at = host.indexOf('.', at + 1)) {
      const rules = sfx.get(host.slice(at + 1));
      if (!rules) continue;
      for (const r of rules) if (!r.pre || (at === first && crawlerLabelFits(host, at, r.pre))) return r.id;
    }
    return '';
  }

  // Bounded: at most CRAWLER_DNS_FLYING lookups at once and about ten new ones a second. Beyond that the address
  // is simply not verified now (the ordinary rules apply to it, exactly as without this feature).
  _crawlerDnsStart(ip) {
    const d = this._crw.dns;
    let job = d.flying.get(ip);
    if (job) return job;
    const now = nowMs();
    d.tokens = Math.min(20, d.tokens + ((now - d.refill) / 100));
    d.refill = now;
    if (d.flying.size >= CRAWLER_DNS_FLYING || d.tokens < 1) { d.n.skipped++; return null; }
    d.tokens -= 1;
    d.n.lookups++;
    job = this._crawlerDnsVerify(ip).then((r) => r, () => ({ id: '', sure: false })).then((r) => {
      d.flying.delete(ip);
      d.cache.delete(ip);
      if (d.cache.size >= CRAWLER_DNS_CACHE) d.cache.delete(d.cache.keys().next().value);
      d.cache.set(ip, { id: r.id, until: nowMs() + (r.id ? CRAWLER_DNS_OK_MS : r.sure ? CRAWLER_DNS_NO_MS : CRAWLER_DNS_ERR_MS) });
      if (r.id) {
        d.n.verified++;
        // Whatever the ordinary rules did to this address while the lookup ran is undone.
        this._unquarantine(ip);
        this._seen('crawler_verified', ip, '', String(r.host || '').slice(0, 120), r.id);
      } else if (r.sure) d.n.unverified++;
      else d.n.failed++;
      return r.id;
    });
    d.flying.set(ip, job);
    return job;
  }

  // Forward-confirmed reverse DNS: the address must have a PTR name under an accepted suffix, and that name must
  // resolve back to the same address. A PTR record alone proves nothing (whoever holds an address writes its PTR).
  // Resolves to { id, sure, host }: `sure` is false when the answer is a timeout or a resolver error.
  async _crawlerDnsVerify(ip) {
    const d = this._crw.dns;
    const six = ip.indexOf(':') >= 0;
    let own = null;
    let res = d.resolver;
    if (!res) {
      own = new dns.promises.Resolver({ timeout: d.timeoutMs, tries: 1 });
      res = { reverse: (a) => own.reverse(a), resolve: (h, fam) => (fam === 6 ? own.resolve6(h) : own.resolve4(h)) };
    }
    let timer;
    const deadline = new Promise((_, no) => {
      timer = setTimeout(() => {
        try { if (own) own.cancel(); } catch { /* already finished */ }
        no(Object.assign(new Error('deadline'), { code: 'ETIMEOUT' }));
      }, d.timeoutMs);
    });
    const work = (async () => {
      const names = await res.reverse(ip);
      let tried = 0;
      for (const raw of Array.isArray(names) ? names.slice(0, 8) : []) {
        const host = String(raw || '').toLowerCase().replace(/\.$/, '');
        const id = this._crawlerDnsSuffix(host);
        if (!id) continue;
        if (++tried > 2) break;
        const back = await res.resolve(host, six ? 6 : 4);
        for (const a of Array.isArray(back) ? back.slice(0, 64) : []) if (cleanIp(a) === ip) return { id, sure: true, host };
      }
      return { id: '', sure: true };
    })();
    try {
      return await Promise.race([work, deadline]);
    } catch (e) {
      return { id: '', sure: Boolean(e) && (e.code === 'ENOTFOUND' || e.code === 'ENODATA') };
    } finally {
      clearTimeout(timer);
      work.catch(() => {});
    }
  }

  /**
   * Replaces the ranges of the operators named in `doc` ({ ops: { id: [cidr, …] } }, as fetchCrawlerRanges() and
   * `redme-shield crawlers update` produce). An operator's list is taken only if every entry validates and it is
   * not less than half as long as the list in use; otherwise the list in use is kept and the reason reported.
   */
  loadCrawlerRanges(doc, source = 'loaded') {
    const k = this._crw;
    const rep = { updated: [], kept: {} };
    const given = doc && typeof doc === 'object' && doc.ops && typeof doc.ops === 'object' && !Array.isArray(doc.ops) ? doc.ops : null;
    if (!given) { rep.kept['*'] = 'not a crawler ranges document'; return rep; }
    const cur = k.lists || crawlerLists();
    const next = { ...cur };
    const grew = [];
    for (const id of CRAWLER_IDS) {
      if (!Object.prototype.hasOwnProperty.call(given, id)) continue;
      const list = given[id];
      try {
        if (!Array.isArray(list) || list.some((c) => typeof c !== 'string')) throw new Error('not a list of prefixes');
        checkCrawlerList(list);
        const had = k.lists ? cur[id].length : CRAWLER_PUBLISHED.get(id);
        if (list.length * 2 < had) throw new Error(`shrank from ${had} to ${list.length} entries`);
        if (list.length > Math.max(had * CRAWLER_GROW, CRAWLER_GROW_ENTRIES)) throw new Error(`grew from ${had} to ${list.length} entries`);
        const was = crawlerSpace(cur[id]);
        const now = crawlerSpace(list);
        if (now.v4 > CRAWLER_MAX_V4) throw new Error(`covers ${now.v4} IPv4 addresses, more than the ${CRAWLER_MAX_V4} allowed for one operator`);
        if (now.v6 > CRAWLER_MAX_V6) throw new Error(`covers ${Math.floor(now.v6)} IPv6 /64s, more than the ${CRAWLER_MAX_V6} allowed for one operator`);
        if (now.v4 > Math.max(was.v4 * CRAWLER_GROW, CRAWLER_GROW_V4)) throw new Error(`covers ${now.v4} IPv4 addresses, more than ${CRAWLER_GROW} times the ${was.v4} in use`);
        if (now.v6 > Math.max(was.v6 * CRAWLER_GROW, CRAWLER_GROW_V6)) throw new Error(`covers ${Math.floor(now.v6)} IPv6 /64s, more than ${CRAWLER_GROW} times the ${Math.floor(was.v6)} in use`);
        if (now.v4 > was.v4 * 1.5 && now.v4 > CRAWLER_GROW_V4) grew.push(`${id} ${was.v4} to ${now.v4} IPv4 addresses`);
        next[id] = list.map((c) => c.trim());
        rep.updated.push(id);
      } catch (e) {
        rep.kept[id] = String(e?.message || e).slice(0, 120);
      }
    }
    if (rep.updated.length) {
      let t4 = 0;
      let t6 = 0;
      for (const id of Object.keys(next)) { const sp = crawlerSpace(next[id]); t4 += sp.v4; t6 += sp.v6; }
      if (t4 > CRAWLER_TOTAL_V4 || t6 > CRAWLER_TOTAL_V6) {
        for (const id of rep.updated) rep.kept[id] = `the combined ranges would cover ${t4} IPv4 addresses and ${Math.floor(t6)} IPv6 /64s, more than the ${CRAWLER_TOTAL_V4} and ${CRAWLER_TOTAL_V6} allowed`;
        rep.updated = [];
        return rep;
      }
      k.lists = next;
      k.table = null;
      k.source = String(source).slice(0, 16);
      k.updated = typeof doc.updated === 'string' && /^[0-9T:.Z+-]{10,35}$/.test(doc.updated) ? doc.updated : new Date().toISOString();
      if (grew.length) this._log('warn', 'crawlers_list_grew', `Crawler ranges: a list grew by more than half (${grew.slice(0, 4).join('; ')}). Check that the source is the operator's own.`);
    }
    return rep;
  }

  /**
   * Opt-in: downloads the published lists now and applies them to this instance. Nothing calls this for you.
   * Resolves to { updated: [ids], kept: { id: reason } }; a list that failed, did not validate or shrank by more
   * than half leaves the ranges in use untouched.
   */
  async refreshCrawlerRanges(options) {
    if (!this._crw.on) return { updated: [], kept: { '*': 'known crawlers are switched off' } };
    const doc = await fetchCrawlerRanges(options);
    const rep = this.loadCrawlerRanges(doc, 'refreshed');
    for (const id of Object.keys(doc.failed)) rep.kept[id] = doc.failed[id];
    const refused = Object.keys(rep.kept).filter((id) => !Object.prototype.hasOwnProperty.call(doc.failed, id));
    if (refused.length) this._log('warn', 'crawlers_update_kept', `Crawler range update: the ranges in use were kept for ${refused.slice(0, 8).join(', ')} (${String(rep.kept[refused[0]]).slice(0, 100)}).`);
    return rep;
  }

  _isTest(headers) {
    if (!this._testDigest) return false;
    const got = headers['x-redme-shield-test'];
    if (!got || typeof got !== 'string' || got.length > 256) return false;
    return crypto.timingSafeEqual(crypto.createHash('sha256').update(got).digest(), this._testDigest);
  }

  _isBypass(headers) {
    if (!this._bypassDigest) return false;
    return verifyBypassToken(headers['x-redme-shield-bypass'], this._bypassDigest);
  }

  // Decides whether a matched rule may act. Protected or allow-listed callers are never blocked or deceived:
  // the hit is counted and reported instead.
  _mayAct(rule, ip, scope, pl, req, test) {
    if (test) return true;
    // Only the address established by the trust boundary (socket, or attested by a trusted proxy) can be
    // allow-listed. A forwarded *claim* (`scope`) never is: anyone can write an allow-listed address into a header.
    if (ip && this._allowIps.size && this._allowIps.has(ip)) {
      this._c.allowlisted++;
      return false;
    }
    // A known crawler (by address — a forwarded claim or a User-Agent never counts) is let through and reported.
    if (this._crw.on && ip) {
      const crawler = this._crawlerOf(ip);
      if (crawler) {
        this._crawlerPass(crawler, rule, ip, pl);
        return false;
      }
    }
    if (this._isProtected && req) {
      let prot = false;
      try { prot = this._isProtected(req) === true; } catch {
        // A failing hook protects the caller (never block on our own doubt) — and says so, because a hook that
        // always throws would silently switch enforcement off.
        prot = true;
        this._log('warn', 'hook_error', 'isProtected threw an exception; the caller was treated as protected (not blocked). Fix the hook: while it throws, matched rules do not act.');
      }
      if (prot) {
        this._c.protectedHits++;
        this._notify({ type: 'protected_hit', rule, ip, path: plainPath(pl) });
        // A protected caller is a real user: only the shape of the path leaves the process.
        this._autoEvent('protected_hit', ip, { rule, path: shapePath(pl, false) });
        return false;
      }
    }
    return true;
  }

  // What a canary that came back leads to (see _findCanary for the places). Returns true when the request is one to
  // refuse: the canary stood in a credential header, a URL or another header, and the caller is not exempt.
  _canaryUsed(canary, ip, scope, qScope, narrow, pl, q, ua, headers, req, test) {
    if (canary.where === 'cookie') {
      if (!test && this._mayAct('canary', ip, scope, pl, req, test)) {
        this._cv.canarySeen++;
        this._seen('canary_seen', ip, pl, 'cookie');
      }
      return false;
    }
    if (!this._mayAct('canary', ip, scope, pl, req, test)) return false;
    if (test) return true;
    const issued = this._issued.get(canary.nonce.slice(0, 12));
    // With the `chain` section in force a report also says which address the canary had been given to (its
    // mark, never the address), what kind of canary it is, and the call-back host if the request names one.
    const tag = canary.nonce.charAt(12);
    // A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
    const planted = tag === 't' ? `planted:${canary.nonce.slice(13) || '?'}` : '';
    let tie = null;
    if (this._chain !== null) {
      const orig = tag === 'o' || tag === 'p' || tag === 'z' ? canary.nonce.slice(0, 8) : issued ? this._orig(issued) : '';
      tie = orig ? { orig, kind: tag === 'd' || tag === 'p' ? 'dlp' : tag === 'z' ? 'maze' : 'decoy' } : {};
      const cb = this._callback(pl, q);
      if (cb) tie.cb = cb;
    }
    if (canary.where === 'credential') {
      if (this._quarantineIp(ip, Math.min(this.quarantineTtlMs * 2, 86_400_000), qScope)) this._seen('quarantine', ip, pl, 'canary');
      this._seen('canary_trip', ip, pl, planted || (issued ? `issued to ${this._maskIps ? 'a requester' : issued}` : 'canary'));
      // `kind: "dlp"`: the canary is one that replaced a value in a response of this application; `"planted"`: one
      // the operator planted (its label stays here: it is in the local event only).
      this._autoEvent('canary_trip', ip, { path: shapePath(pl, this._pathWords), ua: ua.slice(0, 160), narrow, ...(tag === 'd' || tag === 'p' ? { kind: 'dlp' } : tag === 't' ? { kind: 'planted' } : {}), ...tie });
    } else {
      // Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
      this._cv.canarySeen++;
      this._seen('canary_seen', ip, pl, planted ? `${canary.where} (${planted})` : canary.where);
      if (canary.where === 'browser') {
        // A canary in a credential header of a request a browser assembled: reported with that mark, and
        // without what ties addresses together (a visitor is not part of anything).
        if (this.cloudEnabled) {
          const sig = headerShape(headers);
          this._autoEvent('canary_seen', ip, { path: shapePath(pl, this._pathWords), where: 'browser', ua: ua.slice(0, 160), narrow: true, browser: true, ...(tag === 'd' || tag === 'p' ? { kind: 'dlp' } : tag === 't' ? { kind: 'planted' } : {}), ...(sig ? { hdr_sig: sig } : {}) });
        }
      } else if (canary.where !== 'body' && tie && tie.orig && !sentByBrowser(headers)) {
        // Otherwise reported to the rule server only when it ties two addresses together and no browser
        // assembled the request (a page can make a visitor's browser send a canary).
        this._autoEvent('canary_seen', ip, { path: shapePath(pl, this._pathWords), where: canary.where, narrow, ...tie });
      }
    }
    return true;
  }

  // For the one place the engine cannot look into: a request body. Call it where your application has just refused
  // a credential (a login, a token check): `if (shield.isDecoyCredential(password, req)) …`. It answers whether the
  // value holds a canary of this installation (one from a decoy, or one you planted). With the request as second
  // argument, the caller is treated as if the value had arrived in a credential header: a tool's address is
  // quarantined and reported; a request a browser assembled is reported only, because a page on another site can
  // make a visitor's browser submit a form. In the plain form (`{ clientIp, headers, path }`) nobody is quarantined
  // unless headers were handed in and could be read: without them (none given, an empty set, a form this engine
  // cannot read) the use is reported and that is all. Without a request nothing happens besides the answer. Never
  // throws.
  // `req` is the request object of the framework (pass it as it is), or `{ clientIp, clientScope, headers, path }`
  // as for decideRequest(); `headers` may be a plain object, a Fetch `Headers`, a `Map` or a list of pairs.
  isDecoyCredential(value, req = null) {
    try {
      if (typeof value !== 'string' || value.length < 37) return false;
      const hit = this._canaryIn(value.length > MAX_AUTH ? value.slice(0, MAX_AUTH) : value, { n: CANARY_MAX_CHECKS, w: CANARY_MAX_PREFIXES });
      if (!hit) return false;
      if (req && typeof req === 'object' && !this.disabled) {
        try {
          const read = plainHeaders(req.headers);
          const headers = read || {};
          let who = { ip: req.clientIp, scope: req.clientScope || '' };
          let raw = req.path;
          // The plain form is what the application put together; anything else is the request as it was received.
          const plain = typeof who.ip === 'string';
          if (!plain) {
            who = this.resolveClient(req.socket?.remoteAddress || '', headers, typeof req.ip === 'string' ? req.ip : '');
            raw = req.originalUrl || req.url;
          }
          raw = String(raw || '/');
          const qIdx = raw.indexOf('?');
          const pl = (qIdx >= 0 ? raw.slice(0, qIdx) : raw).slice(0, MAX_PATH).toLowerCase();
          const ip = cleanIp(who.ip);
          const scope = who.scope ? cleanIp(who.scope) : '';
          let ua = String(headers['user-agent'] || '');
          if (ua.length > MAX_UA) ua = ua.slice(0, MAX_UA);
          const qScope = scope || (this._uaScope && ua ? `ua~${this._h(`ua|${ua}`).slice(0, 10)}` : '');
          const test = this._testDigest !== null && this._isTest(headers);
          // 'body': in the plain form the headers were not handed in (or could not be read), so nothing says who sent
          // the request. A request object is the request as it was received: one without a browser's markers was
          // sent by a tool, however few headers it carries.
          const where = plain && (read === null || Object.keys(read).length === 0) ? 'body' : sentByBrowser(headers) ? 'browser' : 'credential';
          if (ip && this._canaryUsed({ nonce: hit, where }, ip, scope, qScope, Boolean(qScope) && qScope !== ip, pl, '', ua, headers, req.req || req, test)) {
            this._count('canary', pl, headers, test, this.mode === 'enforce');
          }
        } catch { /* the answer stands */ }
      }
      return true;
    } catch { return false; }
  }

  // For your own sign-up handler: does this registration look like a script that is testing the application?
  //   const risk = shield.signupRisk({ email, name, org, ip });
  //   if (risk.level === 'high') …   // ask for more before the account can do anything
  // It is advice and nothing else: nobody is blocked, nothing is logged, reported or sent, and the middleware never
  // calls it. Use `high` to ask for more (a confirmed address, a phone number, a person who looks) and `review` as a
  // note for yourself; refuse a sign-up only if you decide to. Call it once for every sign-up, after you have validated
  // the input and before the account is made, with the address of the client as your application knows it (not a raw
  // X-Forwarded-For).
  // Reasons: `timestamped_mailbox` (the mailbox holds the current Unix time; `high` on its own),
  // `timestamped_mailbox_old` (a time of the last or next 30 days), `counter_echo` (a number of the mailbox stands
  // again in the name or the organisation), `counter_shared` (another mailbox used that number within 24 hours),
  // `test_wording` (a word of security testing, "PrivEsc", or "Victim" with a number), `address_burst` (at least two
  // other mailboxes from the same IPv4 /24 or IPv6 /64 within 24 hours). Two reasons of different families (the
  // mailbox, the wording, the network) make `high`, one family makes `review`; `counter_shared` with nothing but
  // `address_burst` stays `review`. On a shared network one more reason is enough, so `high` also meets ordinary
  // people: do not refuse anybody on it alone.
  // What it remembers is kept in this process for 24 hours, at most 4,096 networks and 4,096 numbers, as keyed hashes
  // only. For tests the time can be set with a second argument, { now } (a Date, or milliseconds); a `now` among the
  // sign-up's own fields is not read. Never throws: what cannot be read counts as absent.
  signupRisk(signup, opts) {
    try {
      if (this.disabled || !signup) return { level: 'none', reasons: [] };
      const { email, name, org, ip } = signup;
      const now = opts ? opts.now : undefined;
      const ms = now instanceof Date ? now.getTime() : now;
      return this._signupJudge(email, [signupText(name, SIGNUP_MAX_TEXT), signupText(org, SIGNUP_MAX_TEXT)], cleanIp(signupIp(ip)),
        Math.floor((typeof ms === 'number' && Number.isFinite(ms) ? ms : Date.now()) / 1000));
    } catch { return { level: 'none', reasons: [] }; }
  }

  _signupJudge(email, fields, ip, now) {
    const mail = signupText(email, MAX_EMAIL);
    const local = mail.slice(0, Math.max(0, mail.lastIndexOf('@')));
    const base = local.split('+', 1)[0];
    let fresh = false;
    const stamps = new Set(); // the runs that are an old time
    const counters = new Set();
    for (const run of signupRuns(local)) {
      if (run.length === 10 || run.length === 13) {
        const away = Math.abs(now - Number(run.slice(0, 10)));
        fresh ||= away <= SIGNUP_STAMP_S;
        if (away <= SIGNUP_OLD_STAMP_S) stamps.add(run);
      } else if (run.length >= 5 && run.length <= 8 && counters.size < SIGNUP_MAX_COUNTERS && !signupOrdinary(run)) counters.add(run);
    }
    const old = !fresh && stamps.size > 0;
    const box = new Set(old ? stamps : []); // the numbers behind the reasons of the mailbox
    // A name that is simply the mailbox's own name (a nickname, or a form that fills it in) repeats nothing.
    const own = [signupPlain(local), signupPlain(base)];
    let echo = false;
    for (const f of fields) {
      if (!own.includes(signupPlain(f))) for (const run of signupRuns(f)) if (counters.has(run)) { echo = true; box.add(run); }
    }
    let shared = false;
    let burst = false;
    if (local) {
      const me = this._h(`su|m|${signupMailbox(email)}`).slice(0, 24);
      for (const c of counters) if (signupOthers(this._signupCounters, this._h(`su|c|${c}`).slice(0, 24), me, now, 2) >= 1) { shared = true; box.add(c); }
      if (!isProtectedIp(ip)) {
        const net64 = ip.includes(':') ? (ipv6ToBig(ip) >> 64n).toString(16) : ip.slice(0, ip.lastIndexOf('.'));
        burst = signupOthers(this._signupNets, this._h(`su|n|${net64}`).slice(0, 24), me, now, 3) >= 2;
      }
    }
    const words = new Set();
    for (const text of [...fields, local]) signupWording(text, words);
    const wording = words.size > 0;
    const found = [['timestamped_mailbox', fresh], ['timestamped_mailbox_old', old], ['counter_echo', echo], ['counter_shared', shared], ['test_wording', wording], ['address_burst', burst]];
    const reasons = found.filter((r) => r[1]).map((r) => r[0]);
    // Two families make high. Not a shared number and a burst alone: the same few people are behind both. And not a role
    // and the mailbox when both reasons are the same number ("victim" and its own number, repeated).
    const two = wording && box.size > 0 && new Set([...words, ...box]).size > 1;
    const high = fresh || two || (burst && (wording || old || echo));
    return { level: high ? 'high' : reasons.length ? 'review' : 'none', reasons };
  }

  _count(rule, pl, headers, test, enforced) {
    if (test) return;
    if (enforced) {
      this._byRule[rule]++;
      return;
    }
    this._c.wouldBlock++;
    this._wouldByRule[rule]++;
    // Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
    if (headers.cookie || headers.authorization) this._c.likelyLegit++;
    if (rule === 'quarantine') return; // follow-up requests of an already detected client would bury the paths that matter
    const key = pl.slice(0, 80);
    const n = this._topPaths.get(key);
    if (n !== undefined) this._topPaths.set(key, n + 1);
    else if (this._topPaths.size < 64) this._topPaths.set(key, 1);
  }

  // `_stream` is set by the middleware of this module only: it can write a response piece by piece.
  // `_long`, from the same place: the path as it was received is longer than MAX_PATH (the middleware cuts it).
  // `_watch`, from the same place: an object that is told when the path is one the rule server asked to look at.
  decideRequest({ method = 'GET', path = '/', query = '', host = '', clientIp = '', clientScope = '', headers = {}, req = null, _stream = false, _long = false, _watch = null } = {}) {
    if (this.disabled) return null;
    const c = this._c;
    const sample = (c.requests++ & 31) === 0;
    const t0 = sample ? process.hrtime.bigint() : 0n;
    let dec = null;
    try {
      dec = this._decide(method, path, query, host, clientIp, clientScope, headers || {}, req, _stream === true, _long === true, _watch);
    } finally {
      if (sample) this._samples[c.sampleN++ & 511] = Number(process.hrtime.bigint() - t0) / 1000;
    }
    return dec;
  }

  _decide(method, path, query, host, clientIp, clientScope, headers, req, stream = false, long = false, watch = null) {
    let pl = String(path || '/');
    if (pl.length > MAX_PATH) { pl = pl.slice(0, MAX_PATH); long = true; }
    const written = pl;
    pl = pl.toLowerCase();
    // A path with a `..` or `.` segment, a doubled slash or a control character is never exempt, and neither is one
    // longer than MAX_PATH (only its beginning is looked at): what the application (or a server behind it) makes
    // of such a path need not lie under the exempt prefix.
    if (this._allowPaths.length && !long && !UNSETTLED_PATH_RX.test(pl)) {
      for (let i = 0; i < this._allowPaths.length; i++) {
        if (pl.startsWith(this._allowPaths[i])) { this._c.passed++; this._use.skipped++; return null; }
      }
    }
    let ua = String(headers['user-agent'] || '');
    if (ua.length > MAX_UA) ua = ua.slice(0, MAX_UA);
    const ip = cleanIp(clientIp);
    const scope = clientScope ? cleanIp(clientScope) : '';
    const test = this._testDigest !== null && this._isTest(headers);
    if (test) this._c.tests++;
    const enforce = this.mode === 'enforce';

    // 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
    const q = String(query || '');
    const qScope = scope || (this._uaScope && ua ? `ua~${this._h(`ua|${ua}`).slice(0, 10)}` : '');
    // Reported with a hit: whether a quarantine for this request names the address alone, or the address together
    // with a forwarded client or a User-Agent. The rule server does not share a narrowed one with other servers.
    const narrow = Boolean(qScope) && qScope !== ip;
    const canary = this._findCanary(headers, q, pl);
    if (canary && this._canaryUsed(canary, ip, scope, qScope, narrow, pl, q, ua, headers, req, test)) {
      this._count('canary', pl, headers, test, enforce);
      if (enforce) { if (!test) this._c.blocked++; return this._forbidden; }
    }

    // 1b. A follow-up page for a quarantined address that follows the link out of a decoy (see _mazeGate).
    const mz = this._maze;
    if (mz !== null && pl.length >= mz.plen + MAZE_TOKEN_LEN && pl.startsWith(mz.prefix)) {
      const page = this._mazeGate(mz, method, pl, ip, scope, narrow, req, test, stream);
      if (page) return page;
    }

    // 2. Local quarantine and the paired blocklist.
    const ipRule = this._ipRule(ip, qScope, !scope && !test);
    if (ipRule && this._mayAct(ipRule, ip, scope, pl, req, test)) {
      if (ipRule === 'fleet') { this._fleetN.window++; if (enforce) this._fleetN.refused++; }
      this._count(ipRule, pl, headers, test, enforce);
      if (enforce) { if (!test) { this._c.blocked++; this._seen('refused', ip, pl, ipRule); } return this._forbidden; }
    }

    // 3. Paired User-Agent signatures.
    const uas = this._lists.dynamicUas;
    if (uas.length && ua) {
      const uaL = ua.toLowerCase();
      for (let i = 0; i < uas.length; i++) {
        if (uaL.includes(uas[i])) {
          if (this._mayAct('ua', ip, scope, pl, req, test)) {
            if (!test) this._recordProbe('ua_block', method, host, pl, q, 403, ip, ua, this.cloudEnabled ? headerShape(headers) : '');
            this._count('ua', pl, headers, test, enforce);
            if (enforce) { if (!test) this._c.blocked++; return this._forbidden; }
          }
          break;
        }
      }
    }

    // 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
    if (this._scannerUa !== 'off' && ua) {
      const m = this._scannerSig(ua);
      if (m && !test && this._mayAct('ua', ip, scope, pl, req, test)) {
        this._cv.scannerUa++;
        this._vis.scannerReq = (this._vis.scannerReq || 0) + 1;
        this._armSummary();
        // Reported once per address per 10 minutes (every request is counted): a scan must not use up the event
        // budget that decoy hits, quarantines and bursts need.
        const now = nowMs();
        const last = this._scannerSeen.get(ip);
        if (last === undefined || now - last > 600_000) {
          if (this._scannerSeen.size >= 1024) this._scannerSeen.clear();
          this._scannerSeen.set(ip, now);
          this._seen('scanner_ua', ip, pl, m);
        }
        if (this._scannerUa === 'block' && enforce) { this._c.blocked++; this._byRule.ua++; return this._forbidden; }
      }
    }

    // 3c. Explicit headless browser / automation User-Agents: observed by default; refused when `headlessUa: 'block'`.
    if (this._headlessUa !== 'off' && ua) {
      const hm = this._headlessSig(ua);
      if (hm && !test) {
        if (this._bypassDigest !== null && this._isBypass(headers)) {
          this._c.allowlisted++;
        } else if (this._mayAct('ua', ip, scope, pl, req, test)) {
          this._cv.headlessUa++;
          const now = nowMs();
          const last = this._headlessSeen.get(ip);
          if (last === undefined || now - last > 600_000) {
            if (this._headlessSeen.size >= 1024) this._headlessSeen.clear();
            this._headlessSeen.set(ip, now);
            this._seen('headless_ua', ip, pl, hm);
          }
          if (this._headlessUa === 'block' && enforce) { this._c.blocked++; this._byRule.ua++; return this._forbidden; }
        }
      }
    }

    // 4. Mirage decoys. A path the rule server asked to look at is passed on untouched, whatever else of the rule
    // server names it; a decoy path of the operator's own stays a decoy.
    const tl = this._lists.tailored.map.size ? this._lists.tailored.map.get(pl) : undefined;
    if (tl !== undefined && tl.watch !== null && !this.extraDecoys.has(pl)) {
      if (watch !== null && !test) { watch.p = tl.watch; watch.cv = written !== tl.watch; }
    } else if (this.mirageMode !== 'off') {
      let kind = this.extraDecoys.get(pl);
      let shownAs = pl;
      if (!kind && tl !== undefined) {
        const m = String(method || 'GET').toUpperCase();
        for (let i = 0; i < tl.decoys.length; i++) {
          const d = tl.decoys[i];
          if ((d.cs ? d.p === written : true) && d.m.includes(m)) { kind = d.k; shownAs = d.p; break; }
        }
      }
      if (!kind) kind = this._lists.dynamicDecoys.get(pl) || (hasOwn(EDGE_DECOYS, pl) ? EDGE_DECOYS[pl] : undefined);
      const exactDecoy = Boolean(kind);
      if (!kind) {
        const prefs = this._lists.dynamicPrefixes;
        for (let i = 0; i < prefs.length; i++) if (pl.startsWith(prefs[i])) { kind = 'env'; break; }
      }
      if (!kind && this._neverPaths) {
        kind = neverPath(pl);
        // An upload names a file of the sender's own.
        if (kind && (!/^(?:get|head|post)$/i.test(method || 'GET') || NEVER_PREVIEW_RX.test(ua) || sentByBrowser(headers))) kind = '';
      }
      if (kind && this._mayAct('decoy', ip, scope, pl, req, test)) {
        const deceive = this.mirageMode === 'deceive';
        if (!test) {
          // A request a browser assembled does not prove who wanted the file: a page on another site, or a post on
          // this one, can make a visitor's browser ask for any path (an image link is enough). Such a request gets
          // the decoy and is reported, and nobody is quarantined for it.
          const viaBrowser = sentByBrowser(headers);
          this._seen('decoy_hit', ip, pl, viaBrowser ? `${kind} (browser)` : kind);
          if (viaBrowser) this._cv.decoyBrowser++;
          else if (this._quarantineIp(ip, this.quarantineTtlMs, qScope)) this._seen('quarantine', ip, pl, 'decoy');
          const cb = this._chain !== null ? this._callback(pl, q) : null;
          // The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of
          // the path is whatever the caller asked for, so it is shaped like every other reported path.
          const shown = exactDecoy ? shownAs.slice(0, 120) : shapePath(pl, this._pathWords);
          const sig = this.cloudEnabled ? headerShape(headers) : '';
          this._autoEvent('decoy_hit', ip, { path: shown, kind, ua: ua.slice(0, 160), narrow: narrow || viaBrowser, ...(viaBrowser ? { browser: true } : {}), ...(cb ? { cb } : {}), ...(sig ? { hdr_sig: sig } : {}) });
          this._recordProbe('decoy_hit', method, host, pl, q, 200, ip, ua, sig);
        }
        this._count('decoy', pl, headers, test, deceive);
        if (deceive) { if (!test) this._c.deceived++; return this._renderDecoy(kind, ip, pl, mz !== null && !test && !narrow); }
      }
    }
    this._c.passed++;
    const u = this._use;
    if (u.on && host && u.hosts.size < USAGE_MAX_HOSTS && !u.seen.has(host)) this._usageHost(host);
    return null;
  }

  middleware() {
    return this.expressMiddleware();
  }

  expressMiddleware() {
    if (this.disabled) return (req, res, next) => next();
    return (req, res, next) => {
      try {
        const rawUrl = String(req.originalUrl || req.url || '/');
        const qIdx = rawUrl.indexOf('?');
        let pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
        if (pathname.charCodeAt(0) !== 47) {
          // absolute-form request target (http://host/path)
          const sch = pathname.indexOf('://');
          const sl = sch > 0 ? pathname.indexOf('/', sch + 3) : -1;
          pathname = sch > 0 ? (sl >= 0 ? pathname.slice(sl) : '/') : pathname;
        }
        const long = pathname.length > MAX_PATH;
        if (pathname.indexOf('%') >= 0) {
          // Same view of the path as the Python and Go engines (their servers decode it): /%2eenv is /.env
          try { pathname = decodeURIComponent(pathname.length > MAX_PATH ? pathname.slice(0, MAX_PATH) : pathname); } catch { /* keep raw */ }
        }
        const qStr = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';
        const headers = req.headers || {};
        const host = String(headers.host || '');
        const who = this.resolveClient(req.socket?.remoteAddress || '', headers, req.ip || '');
        const watch = this._lists.tailored.watch ? { p: '', cv: false } : null;
        const dec = this.decideRequest({ method: req.method, path: pathname, query: qStr, host, clientIp: who.ip, clientScope: who.scope, headers, req, _stream: true, _long: long, _watch: watch });
        if (dec) {
          const h = dec.headers;
          if (h) for (const k in h) res.setHeader(k, h[k]);
          if (dec.drip) return this._mazeDrip(req, res, dec);
          if (dec.status === 200 && this._decoyHeld(req.method, headers, h)) {
            res.statusCode = 304;
            return res.end();
          }
          res.statusCode = dec.status;
          res.setHeader('Content-Type', dec.contentType);
          if (req.method !== 'HEAD') return res.end(dec.body);
          // A HEAD answer for a decoy names the length of the body it leaves out, as a file server's does.
          if (h && h.ETag) res.setHeader('Content-Length', Buffer.byteLength(String(dec.body ?? '')));
          return res.end();
        }
        if (this._dlp !== null && req.method !== 'HEAD') this._dlpWrap(res, pathname, who.ip, headers, long);
        if (this.cloudEnabled || this._burst !== 'off') {
          res.on('finish', () => {
            const sc = res.statusCode;
            // A watched path is reported under the name the rule server gave it, and only so.
            const watched = watch !== null && watch.p !== '' && this._pathWords;
            if (watched) { try { this._recordWatch(watch, req.method, sc, who.ip, headers); } catch { /* a report never reaches the application */ } }
            if (sc !== 404 && sc !== 401) return;
            this._noteStatus(sc, who.ip, who.scope, pathname, sentByBrowser(headers));
            if (sc === 404 && this.cloudEnabled && !watched) {
              this._recordProbe('recon_404', req.method, host, pathname, qStr, 404, who.ip, String(headers['user-agent'] || ''), this.cloudEnabled ? headerShape(headers) : '');
            }
          });
        }
      } catch { /* Strict fail-open */ }
      return next();
    };
  }

  // Ordinary HTTP/1 requests are handled by middleware(). A Node server dispatches a WebSocket handshake through its
  // `upgrade` event, not the request middleware chain, so attach the same decision there explicitly. `next` is the
  // application's handshake listener; a decoy is not an HTTP document for this channel, so only refusals apply.
  upgradeMiddleware() {
    if (this.disabled) return (req, socket, head, next) => next(req, socket, head);
    return (req, socket, head, next) => {
      try {
        const rawUrl = String(req.originalUrl || req.url || '/');
        const qIdx = rawUrl.indexOf('?');
        let pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
        if (pathname.charCodeAt(0) !== 47) {
          const sch = pathname.indexOf('://');
          const sl = sch > 0 ? pathname.indexOf('/', sch + 3) : -1;
          pathname = sch > 0 ? (sl >= 0 ? pathname.slice(sl) : '/') : pathname;
        }
        const long = pathname.length > MAX_PATH;
        if (pathname.indexOf('%') >= 0) {
          try { pathname = decodeURIComponent(pathname.length > MAX_PATH ? pathname.slice(0, MAX_PATH) : pathname); } catch { /* keep raw */ }
        }
        const qStr = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';
        const headers = req.headers || {};
        const who = this.resolveClient(req.socket?.remoteAddress || socket.remoteAddress || '', headers, req.ip || '');
        const dec = this.decideRequest({ method: req.method, path: pathname, query: qStr, host: String(headers.host || ''), clientIp: who.ip, clientScope: who.scope, headers, req, _stream: false, _long: long });
        if (dec === this._forbidden) {
          const h = { ...(dec.headers || {}), 'Content-Type': dec.contentType, 'Content-Length': Buffer.byteLength(dec.body), Connection: 'close' };
          const lines = [`HTTP/1.1 ${dec.status} Forbidden`, ...Object.entries(h).map(([k, v]) => `${k}: ${v}`)];
          socket.end(`${lines.join('\r\n')}\r\n\r\n${req.method === 'HEAD' ? '' : dec.body}`, () => socket.destroy());
          return;
        }
        // A successful HTTP upgrade is not a page in which a decoy or maze can be served. Anything other than a
        // refusal therefore passes; the application still decides whether to accept the protocol and its credentials.
      } catch { /* fail open, exactly as the request middleware */ }
      return next(req, socket, head);
    };
  }

  // ---- follow-up pages ---------------------------------------------------------------------------------------------

  // A validated `maze` section comes into force at the lower of the local setting and the mode it names, with
  // every limit the lowest of the local value, the policy's and the fixed maximum.
  _mazeApply(value) {
    const mode = MAZE_MODES[Math.min(MAZE_MODES.indexOf(this._mazeCap), MAZE_MODES.indexOf(value.mode))];
    if (mode === 'off') { this._maze = null; return; }
    const lim = {};
    for (const k of MAZE_LIMIT_NAMES) lim[k] = Math.min(this._mazeLocal[k], hasOwn(value.limits, k) ? value.limits[k] : this._mazeLocal[k], MAZE_LIMITS[k][1]);
    // A central address is used only when it is on the rule server this engine is connected to.
    let origin = '';
    try { const u = new URL(this.base); origin = u.protocol === 'https:' ? u.origin.toLowerCase() : ''; } catch { origin = ''; }
    const central = origin ? value.central.filter((u) => MAZE_CENTRAL_RX.exec(u)[1] === origin) : [];
    // Which page descriptions answer a link of each layer: the layer itself, else the nearest lower one, else the
    // nearest higher one. [0] where a response cannot be written piece by piece (no slow download), [1] where it can.
    const slow = lim.drip_ms >= 1000 && Math.floor((lim.drip_ms * lim.drip_bps) / 1000) >= 1;
    const pick = [false, slow].map((stream) => {
      const out = [[], [], [], [], []];
      for (let layer = 1; layer <= 4; layer++) {
        const order = [layer];
        for (let l = layer - 1; l >= 1; l--) order.push(l);
        for (let l = layer + 1; l <= 4; l++) order.push(l);
        for (const l of order) {
          const c = value.tpl.filter((t) => t.layer === l && (t.st === 'any' || t.st === this._mzStack) && (stream || t.shape !== 'drip'));
          if (c.length) { out[layer] = c; break; }
        }
      }
      return out;
    });
    const b = crypto.createHmac('sha256', this._ck).update('maze-prefix').digest();
    const w1 = MAZE_PATH_WORDS[b[0] % MAZE_PATH_WORDS.length];
    const w2 = MAZE_PATH_WORDS[b[1] % MAZE_PATH_WORDS.length];
    const prefix = `/${w1}/${w2}/`;
    this._maze = { mode, salt: value.salt, notice: value.notice, words: value.words, central, lim, pick, slow, templates: value.tpl.length, prefix, plen: prefix.length, w1, w2, startsS: Math.min(MAZE_STARTS_PER_S, Math.ceil(lim.global_min / 6)) };
  }

  // For tests: puts a `maze` section in force the way a signed policy would, without a rule server. `mode` is the
  // local setting, `stack` the runtime mark page descriptions are chosen by. Returns { reason } when the section is
  // refused, else { mode, prefix } (mode 'off' when the local setting or the section switches it off).
  _mazeTry(section, { mode = 'on', stack = 'node', chain = null } = {}) {
    const v = validateMaze(section);
    if (v.reason) return { reason: v.reason };
    this._mazeCap = MAZE_MODES.includes(mode) ? mode : 'off';
    this._mzStack = stack;
    this._mazeApply(v.value);
    if (chain) { const c = validateChain(chain); if (c.reason) return { reason: c.reason }; this._chain = { oast: c.value.oast }; }
    return { mode: this._maze ? this._maze.mode : 'off', prefix: this._maze ? this._maze.prefix : null };
  }

  // For tests: the first `n` bytes a slow download decided by decideRequest() would send.
  _mazeDripHead(drip, n) {
    return mazeBytes(mazeRng(drip.seed), n);
  }

  // A link: `<issued (8 hex, Unix seconds)><mark of the address (8)><session (8)><layer (1)><cursor (6 hex)><mac (16)>`.
  _mazeToken(t, orig, sid, layer, cur) {
    const head = `${mazeHex(t, 8)}${orig}${sid}${layer}${mazeHex(cur, 6)}`;
    return `${head}${this._h(`mt|${head}`).slice(0, 16)}`;
  }

  _mazeParse(pl, at) {
    const seg = pl.slice(at, at + MAZE_TOKEN_LEN);
    if (!MAZE_TOKEN_RX.test(seg)) return null;
    if (pl.length > at + MAZE_TOKEN_LEN && !MAZE_TAIL_RX.test(pl.slice(at + MAZE_TOKEN_LEN))) return null;
    const head = seg.slice(0, 31);
    if (!crypto.timingSafeEqual(Buffer.from(seg.slice(31)), Buffer.from(this._h(`mt|${head}`).slice(0, 16)))) return null;
    return { t: parseInt(head.slice(0, 8), 16), orig: head.slice(8, 16), sid: head.slice(16, 24), layer: head.charCodeAt(24) - 48, cur: parseInt(head.slice(25, 31), 16), head };
  }

  // The line a decoy gets: a link signed for the address the decoy is given to, with the time it was given.
  _mazeLink(mz, k, ip, path) {
    const t = Math.trunc(this._mzWall());
    const sid = this._h(`ms|${ip}|${path}|${t}`).slice(0, 8);
    const href = `${mz.prefix}${this._mazeToken(t, this._orig(ip), sid, 1, parseInt(this._h(`mc|${sid}`).slice(0, 6), 16))}`;
    const lead = MAZE_DECOY_LINK[k];
    return lead === '=' ? `${mz.w1.toUpperCase()}_${mz.w2.toUpperCase()}_URL=${href}\n` : `${lead}${mz.w1} ${mz.w2}: ${href}\n`;
  }

  // Told to `onEvent` and reported, at most once per address in ten seconds: which link, how far, how much so far.
  // Nothing of a page is part of it. These reports have a budget of their own (10, one more a second), so that
  // they cannot use up the budget of decoy and canary reports.
  _mazeTell(kind, ip, tok, layer, sess, now, observe) {
    const N = this._mz;
    const key = `${kind}|${ip}`;
    const last = N.told.get(key);
    if (last !== undefined && now - last < 10_000) return;
    if (N.told.size >= 1024) N.told.clear();
    N.told.set(key, now);
    const shownIp = this._maskIps && ip ? (ip.indexOf(':') < 0 ? ip.replace(/\.\d+$/, '.x') : `${ip.split(':').slice(0, 3).join(':')}::x`) : ip;
    this._notify({ type: kind, ip: shownIp, session: tok.sid, layer, requests: sess ? sess.n : 0, ...(observe ? { mode: 'observe' } : {}) });
    N.tokens = Math.min(10, N.tokens + ((now - N.refill) / 1000));
    N.refill = now;
    if (N.tokens < 1 || !this.cloudEnabled || !this._cloudReady()) { if (this.cloudEnabled) this._c.droppedEvents++; return; }
    N.tokens -= 1;
    this.event(kind, { ip, detail: { orig: tok.orig, sid: tok.sid, layer, n: sess ? sess.n : 0, b: sess ? sess.b : 0, s: sess ? Math.max(0, Math.round((now - sess.t0) / 1000)) : 0, narrow: false, ...(observe ? { mode: 'observe' } : {}) } });
  }

  _mazeSession(sid, now) {
    const N = this._mz;
    let sess = N.sess.get(sid);
    if (!sess) {
      if (N.sess.size >= MAZE_TRACK) N.sess.delete(N.sess.keys().next().value);
      sess = { n: 0, b: 0, t0: now };
      N.sess.set(sid, sess);
    }
    return sess;
  }

  // Decides a request under the path of the follow-up pages. Returns a page, the ordinary refusal when a limit is
  // reached, or null: the request goes on as if this did not exist (which, for a quarantined address, is the
  // ordinary refusal one step later).
  _mazeGate(mz, method, pl, ip, scope, narrow, req, test, stream) {
    const tok = this._mazeParse(pl, mz.plen);
    if (!tok || test) return null;
    const wall = Math.trunc(this._mzWall());
    if (tok.t > wall + 300 || wall - tok.t > MAZE_TOKEN_TTL_S) return null;
    // The same order as every rule: private addresses, the allow-list, known crawlers and `isProtected` callers first.
    if (!ip || isProtectedIp(ip) || !this._mayAct('maze', ip, scope, pl, req, false)) return null;
    const N = this._mz;
    const now = this._mzClock();
    if (narrow) return null;
    const own = tok.orig === this._orig(ip);
    // Quarantined here, or (the link being this address's own and younger than a quarantine lasts) by the worker that signed it.
    const held = this._qHeld(quarantineKey(ip)) || (own && wall - tok.t < (this._escalate ? 120 : this.quarantineTtlMs / 1000));
    if (!held) {
      // Not a quarantined address. When the link was signed for another address, that is worth a report; nothing else happens.
      if (!own) { N.rotated++; this._mazeTell('maze_rotate', ip, tok, tok.layer, N.sess.get(tok.sid), now, false); }
      return null;
    }
    if (method !== 'GET' && method !== 'HEAD') return null;
    const sess = this._mazeSession(tok.sid, now);
    if (!own) { N.rotated++; this._mazeTell('maze_rotate', ip, tok, tok.layer, sess, now, false); }
    if (mz.mode !== 'on' || this.mode !== 'enforce' || this.mirageMode !== 'deceive') {
      N.observed++;
      sess.n++;
      this._mazeTell('maze_step', ip, tok, tok.layer, sess, now, true);
      return null;
    }
    // Limits, cheapest first. Over any of them: the ordinary refusal.
    const lim = mz.lim;
    const sec = N.second;
    const min = N.minute;
    if (now - sec.t >= 1000) { sec.t = now; sec.n = 0; }
    if (now - min.t >= 60_000) { min.t = now; min.n = 0; }
    let per = N.perIp.get(ip);
    if (!per || now - per.t >= 60_000) {
      if (!per && N.perIp.size >= MAZE_TRACK) N.perIp.delete(N.perIp.keys().next().value);
      per = { t: now, n: 0 };
      N.perIp.set(ip, per);
    }
    let page = null;
    if (sec.n < mz.startsS && min.n < lim.global_min && per.n < lim.per_ip_min && sess.n < lim.session_reqs) {
      page = mazeRender(mz, {
        tok, stream: stream && mz.slow, prefix: mz.prefix,
        hb: (label) => crypto.createHmac('sha256', this._ck).update(label).digest(),
        mint: (from, layer, cur) => this._mazeToken(from.t, from.orig, from.sid, layer, cur),
        canary: (x3) => this._canaryFor(ip, '2', x3),
        world: this._decoyWorld().words,
      });
    }
    if (page && page.drip && method === 'GET' && N.active >= lim.conc) page = null;
    if (!page) { N.refused++; N.win.refused_cap++; return this._forbidden; }
    sec.n++; min.n++; per.n++; sess.n++;
    const bytes = page.drip ? page.drip.total : Buffer.byteLength(page.body);
    sess.b += bytes;
    N.served++; N.win.served++;
    if (!page.drip) { N.bytes += bytes; N.win.bytes += bytes; }
    this._mazeTell('maze_step', ip, tok, page.layer, sess, now, false);
    if (page.drip) return { status: 200, contentType: page.contentType, body: '', headers: { ...MAZE_HEADERS, 'Content-Disposition': `attachment; filename="${page.label}"` }, drip: page.drip };
    return { status: 200, contentType: page.contentType, body: page.body, headers: MAZE_HEADERS };
  }

  // A slow download: one piece a second, written from a timer, so nothing waits and no worker is held. A piece is
  // written only when the previous one has left the buffer; the timer and the count are released the moment the
  // connection closes, and the response is cut off shortly after the time limit whatever the client does.
  _mazeDrip(req, res, dec) {
    const N = this._mz;
    const d = dec.drip;
    res.statusCode = dec.status;
    res.setHeader('Content-Type', dec.contentType);
    if (req.method === 'HEAD' || d.total <= 0) return res.end();
    const rng = mazeRng(d.seed);
    let sent = 0;
    let timer = null;
    let stalled = false;
    let over = false;
    const finish = (how) => {
      if (over) return;
      over = true;
      if (timer) clearTimeout(timer);
      clearTimeout(limit);
      N.active--;
      N.drips.delete(stop);
      res.removeListener('close', onClose);
      res.removeListener('drain', onDrain);
      try { if (how === 'end') res.end(); else if (how === 'cut') res.destroy(); } catch { /* the connection is gone */ }
    };
    const stop = () => finish('cut');
    const onClose = () => finish('gone');
    const arm = () => { timer = setTimeout(step, 1000); timer.unref?.(); };
    const onDrain = () => { if (stalled && !over) { stalled = false; arm(); } };
    const step = () => {
      timer = null;
      if (over) return;
      try {
        if (res.destroyed || res.writableEnded) return finish('gone');
        const n = Math.min(d.bps, d.total - sent);
        const buf = mazeBytes(rng, n);
        sent += n;
        N.bytes += n; N.win.bytes += n;
        const flowing = res.write(buf);
        if (sent >= d.total) return finish('end');
        if (flowing) arm(); else stalled = true;
      } catch { finish('cut'); }
    };
    const limit = setTimeout(() => finish('cut'), d.ms + 2000);
    limit.unref?.();
    N.active++;
    N.drips.add(stop);
    res.on('close', onClose);
    res.on('drain', onDrain);
    step();
    return undefined;
  }

  // The call-back host in an attack request (see callbackHost), counted.
  _callback(pl, q) {
    let cb = null;
    try { cb = callbackHost(pl, q, this._chain.oast); } catch { cb = null; }
    if (cb) this._chainN.callbacks++;
    return cb;
  }

  _dlpBuild(value, mode, vault, envSwap = this._dlpEnvSwap) {
    if (!this._dlpKey) Object.defineProperty(this, '_dlpKey', { value: crypto.createHmac('sha256', this._ck).update('redme-shield/v1/dlp-fill').digest(), enumerable: false });
    return new DlpEngine(value, mode, { key: this._dlpKey, pfxU: this._pfxU, canaryIn: (t) => this._canaryIn(t), mint: (ip) => this.mintCanary(ip, 'dlp'), vault, envSwap, allow: this._dlpAllow, limits: this._dlpLocal, ctMay: this._dlpCtMay });
  }

  // The words a report holds about the headers of a request: for tests.
  _headerShape(headers) { return headerShape(headers); }

  // Runs the response check over `pieces` (strings or Buffers) the way the middleware does, without a server: for
  // tests. `section` is a `dlp` policy section as the rule server sends it, `mode` the local setting. Returns
  // { reason } when the section is refused, else { out: Buffer[], hits, why, partial }.
  _dlpTry(section, pieces, { mode = 'swap', ip = '', env = null, envNames = null, envSwap = true, clock, releaseAfter = [] } = {}) {
    const v = validateDlp(section);
    if (v.reason) return { reason: v.reason };
    const eff = DLP_MODES[Math.min(DLP_MODES.indexOf(mode), DLP_MODES.indexOf(v.value.mode))];
    if (eff === 'off') return { out: pieces.map((p) => Buffer.from(p)), hits: [], why: 'off', partial: 0 };
    const eng = this._dlpBuild(v.value, eff, env ? new DlpVault(env, [], envNames || Object.keys(env).filter((k) => /KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL/i.test(k))) : null, envSwap);
    const st = eng.begin(ip, clock);
    const out = [];
    const hits = [];
    const note = () => { if (st.found) { for (const h of st.found.values()) hits.push(h); st.found = null; } };
    pieces.forEach((p, idx) => {
      out.push(eng.feed(st, Buffer.isBuffer(p) ? p : Buffer.from(p), false));
      note();
      if (releaseAfter.includes(idx)) { const c = eng.release(st); if (c) out.push(c); }
    });
    const last = eng.feed(st, null, true);
    if (last && last.length) out.push(last);
    note();
    return { out, hits, why: st.why, partial: st.partial };
  }

  // A validated `dlp` section comes into force at the lower of the local setting and the mode it names.
  _dlpApply(value) {
    let mode = DLP_MODES[Math.min(DLP_MODES.indexOf(this._dlpCap), DLP_MODES.indexOf(value.mode))];
    // An engine that only observes changes no response: values are counted, never replaced.
    if (mode === 'swap' && this.mode !== 'enforce') mode = 'detect';
    this._dlp = mode === 'off' ? null : this._dlpBuild(value, mode, this._dlpVault);
  }

  // What a response check found: counted, told to `onEvent` and reported, at most once per rule and path shape
  // in ten minutes. Neither the value nor the address the response went to is part of any of it.
  _dlpNote(st, pl, status) {
    const N = this._dlpN;
    let shape = shapePath(pl, false);
    if (!DLP_SHAPE_RX.test(shape)) shape = '/';
    const now = nowMs();
    for (const h of st.found.values()) {
      N.hits += h.n; N.win.hits += h.n;
      if (h.act === 'swap') { N.swapped += h.n; N.win.swapped += h.n; } else if (h.act === 'untracked') { N.untracked += h.n; N.win.swapped += h.n; } else if (h.act === 'mask') N.masked += h.n;
      N.byClass[h.cls] = (N.byClass[h.cls] || 0) + h.n;
      const key = `${h.rule}|${h.act}|${shape}`;
      let e = this._dlpSeen.get(key);
      if (!e) {
        if (this._dlpSeen.size >= 256) this._dlpSeen.clear();
        e = { at: -Infinity, n: 0 };
        this._dlpSeen.set(key, e);
      }
      e.n += h.n;
      if (now - e.at < 600_000) continue;
      e.at = now;
      const n = Math.min(e.n, 1_000_000);
      e.n = 0;
      this._notify({ type: 'dlp_hit', class: h.cls, rule: h.rule, act: h.act, n, path: plainPath(pl), status });
      if (!this.cloudEnabled) continue;
      this._evTokens = Math.min(20, this._evTokens + ((now - this._evRefill) / 1000));
      this._evRefill = now;
      if (this._evTokens < 1 + EVENT_RESERVE || !this._cloudReady()) { this._c.droppedEvents++; continue; }
      this._evTokens -= 1;
      this.event('dlp_hit', { detail: { class: h.cls, rule: h.rule, act: h.act, n, status, path: shape } });
    }
    st.found = null;
  }

  // Puts the response check between the application and the socket for one response. Whether the response is
  // looked at is decided once, when its first body bytes arrive and the headers are final. Everything here fails
  // open: whatever goes wrong, the application's bytes are written as they are.
  _dlpWrap(res, pathname, ip, headers, long = false) {
    const eng = this._dlp;
    const pl = (pathname.length > MAX_PATH ? pathname.slice(0, MAX_PATH) : pathname).toLowerCase();
    // As with allowPaths, a path that is not settled (see UNSETTLED_PATH_RX) or was cut is under no prefix.
    if (eng.skip.length && !long && pathname.length <= MAX_PATH && !UNSETTLED_PATH_RX.test(pl)) {
      for (let i = 0; i < eng.skip.length; i++) if (pl.startsWith(eng.skip[i])) return;
    }
    if (this._testDigest !== null && this._isTest(headers)) return;
    const ext = DLP_STATIC_RX.exec(pl);
    const fileType = ext ? DLP_STATIC_CT[ext[1]] : null;
    const ow = res.write;
    const oe = res.end;
    const oh = res.writeHead;
    if (typeof ow !== 'function' || typeof oe !== 'function') return;
    const N = this._dlpN;
    let st = null;     // null: not decided yet, false: this response is not looked at
    let given = null;  // headers handed straight to writeHead
    let timer = null;
    let ending = false; // end() was called: a write() that end itself makes carries bytes that were already looked at
    const header = (name) => {
      let v = given ? given[name] : undefined;
      if (v === undefined && typeof res.getHeader === 'function') v = res.getHeader(name);
      return v === undefined || v === null ? '' : String(v).toLowerCase();
    };
    const decide = () => {
      st = false;
      const sc = res.statusCode;
      if (!(sc >= 200) || sc === 204 || sc === 206 || sc === 304) return;
      const ct = header('content-type');
      if (!ct || (fileType !== null && fileType.test(ct)) || !eng.ct.some((p) => ct.startsWith(p)) || /charset=["']?(?:utf-?16|utf-?32|ucs)/.test(ct)) return;
      const ce = header('content-encoding');
      // Compressed by the application (a compression middleware mounted after this one): not looked at, and counted.
      if (ce && ce !== 'identity') { N.skipped.encoded++; return; }
      if (header('content-range') || header('content-disposition').startsWith('attachment')) return;
      st = eng.begin(ip);
      N.scanned++; N.win.scanned++;
    };
    const toBuf = (chunk, enc) => {
      if (typeof chunk === 'string') return Buffer.from(chunk, typeof enc === 'string' && Buffer.isEncoding(enc) ? enc : 'utf8');
      if (Buffer.isBuffer(chunk)) return chunk;
      return chunk instanceof Uint8Array ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength) : null;
    };
    const after = () => {
      try {
        if (st.found) this._dlpNote(st, pl, res.statusCode);
        if (st.changed && !st.noted) {
          st.noted = true;
          // A response with a made-up value in it is for this client only, and a validator computed from the body
          // the application wrote no longer describes the bytes that go out (it would also tell values apart that
          // were replaced by the same text). Possible while the headers are not out yet.
          if (!res.headersSent) {
            if (this._dlpNoStore) res.setHeader('Cache-Control', 'private, no-store');
            for (const name of DLP_VALIDATORS) res.removeHeader(name);
          }
        }
        if (st.done && !st.counted) { st.counted = true; if (st.why === 'budget') N.win.skipped_budget++; if (hasOwn(N.skipped, st.why)) N.skipped[st.why]++; }
      } catch { /* never break the host app */ }
    };
    const letGo = (self) => {
      try { const c = eng.release(st); st.done = true; if (c && c.length) ow.call(self, c); } catch { /* never break the host app */ }
    };
    const onTime = () => {
      timer = null;
      try {
        if (!st || res.writableEnded || res.destroyed) return;
        const c = eng.release(st);
        if (c && c.length) { N.partial++; ow.call(res, c); }
      } catch { /* never break the host app */ }
    };
    if (typeof oh === 'function') {
      res.writeHead = function writeHead(...a) {
        try {
          const h = typeof a[1] === 'string' ? a[2] : a[1];
          if (h && typeof h === 'object') {
            given = Object.create(null);
            if (!Array.isArray(h)) for (const k of Object.keys(h)) given[k.toLowerCase()] = h[k];
            else if (Array.isArray(h[0])) for (const kv of h) given[String(kv[0]).toLowerCase()] = kv[1];
            else for (let i = 0; i + 1 < h.length; i += 2) given[String(h[i]).toLowerCase()] = h[i + 1];
          }
        } catch { given = null; }
        return oh.apply(this, a);
      };
    }
    res.write = function write(chunk, enc, cb) {
      if (ending) return ow.apply(this, arguments);
      let out = null;
      try {
        if (st === null) decide();
        if (st && !st.done) {
          if (timer) { clearTimeout(timer); timer = null; }
          const buf = toBuf(chunk, enc);
          if (buf) {
            out = eng.feed(st, buf, false);
            after();
            if (st.carry) { timer = setTimeout(onTime, DLP_HOLD_MS); if (timer.unref) timer.unref(); }
          } else letGo(this);
        }
      } catch { /* the bytes below are the application's own */ }
      if (out === null) return ow.apply(this, arguments);
      return ow.call(this, out, typeof enc === 'function' ? enc : cb);
    };
    res.end = function end(chunk, enc, cb) {
      let out = null;
      let used = false;
      ending = true;
      try {
        if (st === null) decide();
        if (st && !st.done) {
          if (timer) { clearTimeout(timer); timer = null; }
          let data = chunk;
          let done = cb;
          if (typeof data === 'function') { done = data; data = null; } else if (typeof enc === 'function') done = enc;
          const buf = data === null || data === undefined ? null : toBuf(data, enc);
          if (buf || data === null || data === undefined) {
            out = eng.feed(st, buf, true);
            used = true;
            cb = done;
            after();
          } else letGo(this);
        }
      } catch { /* the bytes below are the application's own */ }
      if (!used) return oe.apply(this, arguments);
      return out && out.length ? oe.call(this, out, cb) : oe.call(this, cb);
    };
  }

  // A snapshot for dashboards, `npx redme-shield doctor`, and the observe -> enforce decision.
  stats() {
    const n = Math.min(this._c.sampleN, 512);
    const sorted = Array.from(this._samples.subarray(0, n)).sort((a, b) => a - b);
    const pick = (p) => (n ? Number(sorted[Math.min(n - 1, Math.floor(n * p))].toFixed(2)) : null);
    const cl = this._cloud;
    const now = nowMs();
    return {
      sdk: `node/${SDK_VERSION}`,
      mode: this.mode,
      mirageMode: this.mirageMode,
      disabled: this.disabled,
      uptimeS: Math.round((now - this._started) / 1000),
      requests: this._c.requests,
      passed: this._c.passed,
      blocked: this._c.blocked,
      deceived: this._c.deceived,
      byRule: { ...this._byRule },
      observe: {
        wouldBlock: this._c.wouldBlock,
        byRule: { ...this._wouldByRule },
        topPaths: [...this._topPaths.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([p, k]) => ({ path: p.replace(CONTROL_CHAR_RX, '?'), n: k })),
        likelyLegit: this._c.likelyLegit,
        likelyLegitPct: this._c.wouldBlock ? Number(((this._c.likelyLegit / this._c.wouldBlock) * 100).toFixed(1)) : 0,
      },
      recent: this._recent.slice(),
      scannerUa: this._cv.scannerUa,
      headlessUa: this._cv.headlessUa,
      canarySeen: this._cv.canarySeen,
      decoyBrowser: this._cv.decoyBrowser, // decoys given to a request a browser sent (nobody was quarantined for it)
      bursts: this._cv.bursts,
      suppressedEvents: this._vis.suppressed,
      canary: { seeded: this._seeded || Boolean(this._sec) },
      protectedHits: this._c.protectedHits,
      allowlisted: this._c.allowlisted,
      testRequests: this._c.tests,
      overhead: { samples: n, p50Us: pick(0.5), p99Us: pick(0.99), maxUs: n ? Number(sorted[n - 1].toFixed(2)) : null },
      quarantine: { ips: this._quarantine.size, scoped: this._quarantineScoped.size, ttlMs: this.quarantineTtlMs },
      quarantineWide: this._quarantineWideStats(now),
      fleet: { enabled: this._fleetOn, addresses: this._fleet.size, refused: this._fleetN.refused },
      dlp: {
        enabled: this._dlpOn, local: this._dlpCap, mode: this._dlp ? this._dlp.mode : 'off', rules: this._dlp ? this._dlp.rules : 0,
        envValues: this._dlpVault ? this._dlpVault.size : 0, envNamesRefused: this._dlpVault ? this._dlpVault.refused : 0, envNeedsNames: this._dlpEnvAll, envSwap: this._dlpEnvSwap, responses: this._dlpN.scanned, hits: this._dlpN.hits, swapped: this._dlpN.swapped,
        swappedUntracked: this._dlpN.untracked, masked: this._dlpN.masked, partial: this._dlpN.partial, skipped: { ...this._dlpN.skipped }, byClass: { ...this._dlpN.byClass },
      },
      maze: {
        enabled: this._mazeOn, local: this._mazeCap, mode: this._maze ? this._maze.mode : 'off', templates: this._maze ? this._maze.templates : 0,
        prefix: this._maze ? this._maze.prefix : null, limits: this._maze ? { ...this._maze.lim } : { ...this._mazeLocal },
        served: this._mz.served, bytes: this._mz.bytes, refusedCap: this._mz.refused, observed: this._mz.observed, rotations: this._mz.rotated, active: this._mz.active, sessions: this._mz.sess.size,
      },
      chain: { enabled: this._chainOn, active: this._chain !== null, suffixes: this._chain ? this._chain.oast.length : 0, callbacks: this._chainN.callbacks },
      crawlers: this._crawlerStats(),
      clientIp: { observed: { singleHop: this._obs.single, chain: this._obs.chain, distinctClients: this._obs.distinct.size, cdnHeaders: this._obs.cdn }, explicit: this._explicitProxy, trustProxy: this.trustProxy, hops: this.trustProxyHops, trustedProxies: this._trustedProxies ? this._trustedProxies.size : 0, header: this.clientIpHeader || null },
      cloud: {
        enabled: this.cloudEnabled,
        state: cl.state,
        consecutiveFailures: cl.fails,
        pausedForMs: cl.pausedUntil > now ? Math.round(cl.pausedUntil - now) : 0,
        lastOkAgoS: cl.lastOk ? Math.round((now - cl.lastOk) / 1000) : null,
        listsAgeS: cl.listsOk ? Math.round((now - cl.listsOk) / 1000) : null,
        listsExpired: cl.listsExpired,
        signedLists: cl.signedLists,
        clockSkewS: cl.skewS,
        rejectedRules: this._lists.rejected,
        droppedEvents: this._c.droppedEvents,
        policy: this._policyStats(),
        usage: { enabled: this._use.on, reports: this._use.sent },
        tailored: { enabled: this._tailoredOn, watch: this._lists.tailored.watch, decoys: this._lists.tailored.decoys, rejected: this._lists.tailored.rejected, observed: this._tailoredN.observed },
      },
      warnings: [...this._warned].filter((c) => c !== 'rules_rejected'), // that one is a note, counted in cloud.rejectedRules
    };
  }

  _crawlerStats() {
    const k = this._crw;
    const d = k.dns;
    return {
      enabled: k.on,
      snapshot: CRAWLER_SPEC.date,
      source: k.source,
      updated: k.updated,
      operators: CRAWLER_IDS.filter((id) => !k.skip.has(id)),
      customRanges: k.custom ? k.custom.size : 0,
      passed: k.passed,
      byRule: { ...k.byRule },
      byCrawler: { ...k.byCrawler },
      dns: d ? { enabled: true, suffixes: [...d.suffixes].flatMap(([sfx, rules]) => rules.map((r) => (r.pre ? `${r.pre}*.${sfx}` : sfx))), refused: [...d.refused], timeoutMs: d.timeoutMs, cached: d.cache.size, inProgress: d.flying.size, ...d.n } : { enabled: false },
    };
  }

  _recordProbe(stage, method, host, path, query, statusCode, clientIp, ua, sig = '') {
    if (!this.cloudEnabled) return;
    const now = Math.trunc(Date.now() / 1000);
    const cip = cleanIp(clientIp);
    if (cip && isProtectedIp(cip)) return; // loopback, private and link-local clients (local tests, health checks) are not reported
    const pClean = shapePath(path, this._pathWords);
    const key = `${Math.floor(now / 60)}|${cip}|${stage}|${method}|${pClean}|${statusCode}`;
    const cur = this._pendingProbes.get(key);
    if (cur) { cur.n++; return; }
    if (this._pendingProbes.size >= 256) this._pendingProbes.delete(this._pendingProbes.keys().next().value);
    const qKeys = String(query || '').slice(0, 1024).split('&').slice(0, 16)
      .filter((kv) => kv.indexOf('=') > 0) // a bare `?value` is data, not a key name
      .map((kv) => kv.split('=')[0].trim().toLowerCase().slice(0, 32))
      .filter((k) => /^[a-z_][a-z0-9_.[\]-]*$/.test(k) && (k.match(/\d/g) || []).length <= 3 && !SENSITIVE_QKEY_RX.test(k));
    this._pendingProbes.set(key, {
      ts: now, n: 1, ip: cip, stage, method: String(method || 'GET').slice(0, 10),
      host: String(host || '').slice(0, 120), path: pClean, query_keys: qKeys,
      status_code: Number(statusCode || 0), ua: String(ua || '').slice(0, 180),
      ...(sig ? { hdr_sig: sig } : {}),
    });
  }

  // What the application answered on a path the rule server asked to look at: the path as the server wrote it
  // (never as it was requested), whether the request differed from it in letter case, the method and the class of
  // the status. One line per address, method, path and class a minute; such lines take at most a quarter of the
  // queue. An installation that sends no path words (`telemetryPaths: 'shape'`) sends none of these.
  _recordWatch(watch, method, status, clientIp, headers) {
    if (!this.cloudEnabled || !this._pathWords) return;
    const cip = cleanIp(clientIp);
    if (!cip || isProtectedIp(cip)) return;
    const sc = Number(status) || 0;
    const [cls, code] = sc >= 200 && sc < 300 ? ['2xx', 200] : sc >= 300 && sc < 400 ? ['3xx', 300] : sc === 401 || sc === 403 ? ['auth', 401] : sc === 404 ? ['404', 404] : ['other', 500];
    const now = Math.trunc(Date.now() / 1000);
    const m = String(method || 'GET').toUpperCase().slice(0, 10);
    const key = `${Math.floor(now / 60)}|${cip}|decoy_observe|${m}|${watch.p}|${cls}|${watch.cv ? 1 : 0}`;
    const cur = this._pendingProbes.get(key);
    if (cur) { cur.n++; return; }
    let held = 0;
    for (const it of this._pendingProbes.values()) if (it.stage === 'decoy_observe') held++;
    if (held >= 64) { this._tailoredN.dropped++; return; }
    if (this._pendingProbes.size >= 256) this._pendingProbes.delete(this._pendingProbes.keys().next().value);
    const sig = headerShape(headers);
    this._tailoredN.observed++;
    this._pendingProbes.set(key, {
      ts: now, n: 1, ip: cip, stage: 'decoy_observe', method: m, path: watch.p, cv: watch.cv === true,
      status_class: cls, status_code: code, ua: String(firstValue(headers['user-agent']) || '').slice(0, 180),
      ...(sig ? { hdr_sig: sig } : {}),
    });
  }

  _cloudReady() {
    const cl = this._cloud;
    return this.cloudEnabled && nowMs() >= cl.pausedUntil && cl.state !== 'degraded' && cl.state !== 'auth_failed';
  }

  _cloudOk() {
    const cl = this._cloud;
    const was = cl.state;
    cl.fails = 0;
    cl.lastOk = nowMs();
    cl.state = 'ok';
    if (was === 'degraded' || was === 'auth_failed') {
      this._warned.delete('cloud_degraded');
      this._warned.delete('cloud_auth');
      this._warned.delete('cloud_recovered');
      this._log('info', 'cloud_recovered', 'Cloud connection recovered; rule updates and telemetry resumed.');
      this._notify({ type: 'cloud_recovered' });
    }
  }

  _cloudFail(kind, detail) {
    const cl = this._cloud;
    if (kind === 'rate_limited') {
      // Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure.
      cl.pausedUntil = nowMs() + detail;
      this._notify({ type: 'cloud_paused', ms: detail });
      return;
    }
    if (kind === 'auth') {
      if (cl.state !== 'auth_failed') {
        cl.state = 'auth_failed';
        const skew = cl.skewS !== null && Math.abs(cl.skewS) > 120 ? ` This host's clock differs from the server by ${cl.skewS}s, which invalidates request signatures.` : '';
        this._log('warn', 'cloud_auth', `Cloud rejected the signed request (HTTP ${detail}). Local rules stay active; rule updates and telemetry are paused.${skew} Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with \`npx redme-shield doctor\`.`);
        this._notify({ type: 'cloud_degraded', reason: 'auth' });
      }
      cl.fails++;
      return;
    }
    cl.fails++;
    if (cl.fails >= 3 && cl.state !== 'degraded') {
      cl.state = 'degraded';
      this._warned.delete('cloud_recovered');
      this._log('warn', 'cloud_degraded', `Cloud unreachable (${detail}). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.`);
      this._notify({ type: 'cloud_degraded', reason: String(detail) });
    }
  }

  // `caps` adds the capability header (rule updates only). `aux` marks a call whose outcome must not change the
  // connection state: a failed usage report never pauses rule updates or events.
  async _signedCall(method, path, bodyStr = '', etag = '', { probe = false, caps = false, aux = false } = {}) {
    if (!probe && nowMs() < this._cloud.pausedUntil) throw new Error('CLOUD_PAUSED');
    const ts = `${Math.trunc(Date.now() / 1000)}`;
    const nonce = crypto.randomBytes(16).toString('hex');
    const bodyHash = crypto.createHash('sha256').update(bodyStr).digest('hex');
    const sig = crypto.createHmac('sha256', this._sec).update(`${ts}\n${nonce}\n${method}\n${path}\n${bodyHash}`).digest('hex');
    const headers = {
      'content-type': 'application/json',
      'x-shield-key': this.keyId,
      'x-shield-ts': ts,
      'x-shield-nonce': nonce,
      'x-shield-sig': sig,
      'user-agent': `redmeshield-node/${VERSION} sdk/${SDK_VERSION}`,
    };
    if (etag) headers['if-none-match'] = etag;
    if (caps && this._caps) headers['x-shield-caps'] = this._caps;
    let r;
    try {
      r = await fetch(`${this.base}${path}`, {
        method,
        headers,
        body: method === 'POST' ? bodyStr : undefined,
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      if (!aux) this._cloudFail('network', String(e?.name || e?.message || 'network').slice(0, 40));
      throw e;
    }
    if (aux && !r.ok) throw new Error(`HTTP_${r.status}`);
    const srvDate = Date.parse(r.headers.get('date') || '');
    if (Number.isFinite(srvDate)) this._cloud.skewS = Math.round((Date.now() - srvDate) / 1000);
    if (r.status === 429 || (r.status === 503 && r.headers.get('retry-after'))) {
      const ra = Number(r.headers.get('retry-after'));
      this._cloudFail('rate_limited', Math.max(1000, Math.min(300_000, (Number.isFinite(ra) && ra > 0 ? ra : 30) * 1000)));
      throw new Error(`HTTP_${r.status}`);
    }
    if (r.status === 401 || r.status === 403) {
      this._cloudFail('auth', r.status);
      throw new Error(`HTTP_${r.status}`);
    }
    if (r.status === 304) {
      // Not modified. It confirms the rules in use only when it answers a version this engine asked about and,
      // where rules documents are signed, carries a signature of its own (over the nonce, the status and an empty body).
      if (!etag) { if (!aux) this._cloudFail('http', 'unexpected 304'); throw new Error('UNEXPECTED_304'); }
      const sig304 = String(r.headers.get('x-shield-resp-sig') || '');
      let ok304 = false;
      if (sig304) {
        const want = crypto.createHmac('sha256', this._sec).update(`resp\n${nonce}\n304\n${crypto.createHash('sha256').update('').digest('hex')}`).digest('hex');
        ok304 = sig304.length === want.length && crypto.timingSafeEqual(Buffer.from(sig304), Buffer.from(want));
        if (!ok304) { if (!aux) this._cloudFail('http', 'bad response signature'); throw new Error('BAD_RESPONSE_SIGNATURE'); }
      }
      this._cloudOk();
      return ok304 ? NOT_MODIFIED_SIGNED : NOT_MODIFIED;
    }
    if (!r.ok) {
      if (r.status >= 500) this._cloudFail('http', `HTTP ${r.status}`);
      throw new Error(`HTTP_${r.status}`);
    }
    if (Number(r.headers.get('content-length') || 0) > MAX_RESP_BYTES) throw new Error('RESPONSE_TOO_LARGE');
    let txt = '';
    if (r.body && typeof r.body.getReader === 'function') {
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let total = 0;
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        total += chunk.value.byteLength;
        if (total > MAX_RESP_BYTES) { reader.cancel().catch(() => {}); throw new Error('RESPONSE_TOO_LARGE'); }
        txt += dec.decode(chunk.value, { stream: true });
      }
      txt += dec.decode();
    } else {
      txt = await r.text();
      if (txt.length > MAX_RESP_BYTES) throw new Error('RESPONSE_TOO_LARGE');
    }
    // Optional response authentication (servers that send it): HMAC over our nonce + status + body hash.
    const rsig = String(r.headers.get('x-shield-resp-sig') || '');
    let signed = false;
    if (rsig) {
      const want = crypto.createHmac('sha256', this._sec).update(`resp\n${nonce}\n${r.status}\n${crypto.createHash('sha256').update(txt).digest('hex')}`).digest('hex');
      if (rsig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(rsig), Buffer.from(want))) {
        if (!aux) this._cloudFail('http', 'bad response signature');
        throw new Error('BAD_RESPONSE_SIGNATURE');
      }
      signed = true;
    }
    let doc;
    try { doc = JSON.parse(txt); } catch (e) {
      if (!aux) this._cloudFail('http', 'invalid JSON in response');
      throw e;
    }
    // A rules document is a JSON object. Any other value (null, a number, a list) is a malformed answer like the
    // one above: it confirms nothing.
    if (method === 'GET' && !isRecordObject(doc)) {
      if (!aux) this._cloudFail('http', 'invalid JSON in response');
      throw new Error('INVALID_RESPONSE');
    }
    if (!aux) this._cloudOk();
    if (doc && typeof doc === 'object') Object.defineProperty(doc, '__signed', { value: signed, enumerable: false });
    return doc;
  }

  // Automatic telemetry (decoy / canary hits) is coalesced per address and budgeted, so a probe flood can never
  // turn this process into a request cannon or exhaust the workspace's cloud rate limit.
  _autoEvent(kind, ip, detail) {
    if (!this.cloudEnabled || (ip && isProtectedIp(ip))) return; // nothing is reported about loopback, private and link-local clients
    const now = nowMs();
    const key = `${kind}|${ip}`;
    const last = this._evSeen.get(key);
    if (last !== undefined && now - last < 10_000) return;
    if (this._evSeen.size >= 1024) this._evSeen.clear();
    this._evSeen.set(key, now);
    this._evTokens = Math.min(20, this._evTokens + ((now - this._evRefill) / 1000));
    this._evRefill = now;
    // The last EVENT_RESERVE tokens are kept for the report of a replayed canary, so that a flood of other reports
    // cannot use up its budget.
    if (this._evTokens < (kind === 'canary_trip' ? 1 : 1 + EVENT_RESERVE) || !this._cloudReady()) { this._c.droppedEvents++; return; }
    this._evTokens -= 1;
    this.event(kind, { ip, detail });
  }

  event(kind, { ip = '', account = {}, detail = {} } = {}) {
    if (!this.cloudEnabled) return;
    if (!this._cloudReady()) { this._c.droppedEvents++; return; }
    const payload = JSON.stringify({
      kind: String(kind).slice(0, 64),
      ip: cleanIp(ip) || null,
      account,
      detail,
      sdk: `node/${VERSION}`,
    });
    this._signedCall('POST', '/v1/events', payload).catch((e) => { this.lastError = String(e.message || e); });
  }

  _tick() {
    const cl = this._cloud;
    const now = nowMs();
    if (this.listsMaxStaleMs > 0 && cl.listsOk && !cl.listsExpired && now - cl.listsOk > this.listsMaxStaleMs) {
      // Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
      this._lists = compileLists({});
      this._etag = '';
      cl.listsExpired = true;
      this._log('warn', 'lists_expired', `No rule update for ${Math.round(this.listsMaxStaleMs / 3600_000)}h: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).`);
      this._notify({ type: 'lists_expired' });
      this._policyDrop();
    }
    // A policy nobody confirmed for that long goes the same way, also while rule updates still arrive.
    const p = this._pol;
    if (this.listsMaxStaleMs > 0 && (p.rev !== null || p.ent) && now - p.okAt > this.listsMaxStaleMs) {
      this._policyDrop();
      this._etag = '';
    }
    if (this._use.on && now >= this._use.nextAt) this._usageFlush().catch(() => {});
    if (now >= cl.nextRefresh && now >= cl.pausedUntil) this.refreshNow().catch(() => {});
  }

  // Plan and policy are forgotten: every optional feature a policy configured is off, the built-in rules go on.
  _policyDrop() {
    const p = this._pol;
    for (const name of p.enabled) { try { POLICY_SECTIONS[name].clear(this); } catch { /* never break the host app */ } }
    p.rev = null; p.seq = null; p.ent = null; p.applied = []; p.rejected = {}; p.refreshMs = 0; p.confirmable = false;
  }

  _policyNote(rejected) {
    const p = this._pol;
    for (const name of Object.keys(rejected)) {
      if (p.rejected[name] === rejected[name]) continue;
      this._notify({ type: 'policy_rejected', section: name, reason: rejected[name] });
      this._log('info', 'policy_rejected', `A policy section from the rule server did not pass the local checks and was not applied (${name}: ${rejected[name]}). The feature it configures stays off; everything else works as before.`);
    }
    p.rejected = rejected;
  }

  // Takes plan and policy from a rules document. Only a document whose response signature was verified can add,
  // change or confirm them. An unsigned policy body may mean the server's policy changed, so it does not confirm
  // the old one. A document without policy data, when unsigned lists are allowed, leaves it confirmable by 304.
  _policyAccept(doc, signed) {
    const p = this._pol;
    if (!p.on) return;
    const r = inspectPolicy(doc, { signed, rev: p.rev, enabled: p.enabled });
    if (r.state === 'unsigned' || (r.state === 'none' && !signed)) {
      p.confirmable = r.state === 'none' && !this.requireSignedLists;
      if (r.state === 'unsigned') this._log('info', 'policy_unsigned', 'The rule server sent plan or policy data in a response without a valid signature; it was ignored.');
      return;
    }
    const now = nowMs();
    const rejected = { ...r.rejected };
    p.ent = r.ent;
    p.refreshMs = r.ent && r.ent.refreshS ? r.ent.refreshS * 1000 : 0;
    if (r.ent && r.ent.over.length) this._log('info', 'plan_over', `The workspace is over a limit of its plan (${r.ent.over.join(', ')}). Protection is not affected.`);
    if (r.state === 'rev_rollback') {
      // An older policy than the one in force: not applied, and it does not confirm the one in force either.
      rejected.policy = r.state;
      p.confirmable = false;
      this._policyNote(rejected);
      return;
    }
    if (r.state === 'ok') p.rev = r.rev; else if (r.state !== 'none' && r.state !== 'absent') rejected.policy = r.state;
    const applied = [];
    for (const name of p.enabled) {
      const handler = POLICY_SECTIONS[name];
      try {
        if (hasOwn(r.sections, name)) { handler.apply(this, r.sections[name]); applied.push(name); } else handler.clear(this);
      } catch {
        try { handler.clear(this); } catch { /* never break the host app */ }
        rejected[name] = 'error';
      }
    }
    p.applied = applied;
    p.okAt = now;
    p.confirmable = true;
    if (this._dlpOn && !applied.includes('dlp') && !hasOwn(rejected, 'dlp')) this._log('info', 'dlp_no_policy', `REDME_SHIELD_DLP / dlp=${this._dlpCap} is set, but the policy of the workspace holds no response rules right now (its plan, or a setting in the console): responses are not looked at.`);
    this._policyNote(rejected);
  }

  _policyStats() {
    const p = this._pol;
    const e = p.ent;
    return {
      enabled: p.on,
      caps: this._caps,
      plan: e ? e.plan : null,
      features: e ? [...e.features] : [],
      limits: e ? { ...e.limits } : {},
      over: e ? [...e.over] : [],
      refreshS: p.refreshMs ? p.refreshMs / 1000 : null,
      rev: p.rev,
      sections: [...p.applied],
      rejected: { ...p.rejected },
    };
  }

  _usageHost(host) {
    const u = this._use;
    if (host.length > 261) return;
    if (u.seen.size < 256) u.seen.add(host);
    const d = registeredDomain(host);
    if (d) u.hosts.add(d);
  }

  // One report per five minutes, only when there is something to say. Sent once: a report that fails is dropped,
  // never retried or added to the next one, and a failure changes nothing else.
  async _usageFlush() {
    const u = this._use;
    if (!u.on) return false;
    const now = Math.trunc(Date.now() / 1000);
    u.nextAt = nowMs() + USAGE_EVERY_MS;
    const total = this._c.requests - u.skipped;
    // `dlp_local`: what the operator allows the response check to do here (off, detect or swap).
    const doc = { inst: u.inst, from: u.from, to: now, req: Math.max(0, total - u.base), hosts: u.hosts.size, dlp_local: this._dlpCap };
    u.from = now; u.base = total; u.hosts = new Set(); u.seen = new Set();
    let extra = false;
    for (const name of this._pol.enabled) {
      const handler = POLICY_SECTIONS[name];
      let part = null;
      try { part = handler.usage ? handler.usage(this) : null; } catch { part = null; }
      if (part) { doc[name] = part; extra = true; }
    }
    doc.policy_rejected = Object.keys(this._pol.rejected).slice(0, 8).map((s) => ({ s, r: this._pol.rejected[s] }));
    if (!(doc.req > 0 || extra || doc.policy_rejected.length) || !this._cloudReady()) return false;
    try {
      await this._signedCall('POST', '/v1/usage', JSON.stringify(doc), '', { aux: true });
      u.sent++;
      return true;
    } catch (e) {
      // A rule server that does not know this call: ask again in six hours, not every five minutes.
      if (/^HTTP_(404|405|501)$/.test(String(e?.message))) u.nextAt = nowMs() + 21_600_000;
      return false;
    }
  }

  async refreshNow() {
    if (!this.cloudEnabled) return false;
    const cl = this._cloud;
    let ok = false;
    let unconfirmed = false;
    try {
      const doc = await this._signedCall('GET', '/v1/lists', '', this._etag, { probe: nowMs() >= cl.pausedUntil, caps: true });
      if (doc !== NOT_MODIFIED && doc !== NOT_MODIFIED_SIGNED) {
        if (!doc.__signed && (this.requireSignedLists || (this._signedSticky && cl.sawSigned))) throw new Error('UNSIGNED_LISTS_REJECTED');
        if (doc.__signed) { cl.sawSigned = true; cl.signedAt = nowMs(); }
        // A document older than the one in use is refused as a whole. `seq` rises with every document the rule
        // server builds; the mark is taken from signed documents only and is forgotten with the lists.
        const seq = policyInt(doc.seq, 0, POLICY_MAX_INT) ? doc.seq : null;
        if (seq !== null && this._pol.seq !== null && seq < this._pol.seq) throw new Error('STALE_LISTS_REJECTED');
        if (seq !== null && doc.__signed) this._pol.seq = seq;
        // Tailored paths are taken from a signed document only, whatever `requireSignedLists` says.
        this._lists = compileLists(doc, this._tailoredOn && Boolean(doc.__signed));
        // The version comes back in a request header: anything that is not a short printable token is not kept.
        this._etag = typeof doc.version === 'string' && ETAG_RX.test(doc.version) ? doc.version : '';
        cl.signedLists = Boolean(doc.__signed);
        this._policyAccept(doc, Boolean(doc.__signed));
        if (this._lists.rejected) this._log('info', 'rules_rejected', `${this._lists.rejected} rule(s) from the cloud were not applied locally: ${this._lists.rejectedRanges} address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, ${this._lists.rejected - this._lists.rejectedRanges} path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.`);
      } else {
        // Not modified. Where rules documents are signed, an unsigned "not modified" confirms nothing: the rules in
        // use keep their age, and after an hour without a signed answer the whole document is asked for again.
        // Whether this answer was signed is taken from this answer alone.
        const signed304 = doc === NOT_MODIFIED_SIGNED;
        const mustSign = this.requireSignedLists || (this._signedSticky && cl.sawSigned);
        if (mustSign && !signed304) {
          if (nowMs() - cl.signedAt > cl.recheckMs) { this._etag = ''; cl.recheckMs = (45 + Math.random() * 30) * 60_000; }
          unconfirmed = true;
        } else {
          if (signed304) cl.signedAt = nowMs();
          if (signed304 || this._pol.confirmable) this._pol.okAt = nowMs(); // the policy in force is still the server's
        }
      }
      if (!unconfirmed) cl.listsOk = nowMs();
      if (cl.listsExpired && !unconfirmed) { cl.listsExpired = false; this._warned.delete('lists_expired'); }
      this.lastError = null;
      ok = true;
    } catch (e) {
      this.lastError = String(e.message || e);
      if (this.lastError === 'UNSIGNED_LISTS_REJECTED') this._log('warn', 'unsigned_lists', 'The rule server answered without a valid signature; the update was not applied and the rules in use stay in force. Rules documents must be signed unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 (requireSignedLists: false) is set.');
      if (this.lastError === 'STALE_LISTS_REJECTED') this._log('info', 'stale_lists', 'The rule server answered with a rules document older than the one in use; it was not applied.');
    }
    // Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
    const every = this._pol.refreshMs || this.refreshMs;
    const backoff = cl.fails > 0 ? Math.min(300_000, this.refreshMs * 2 ** Math.min(cl.fails, 6)) : every;
    cl.nextRefresh = nowMs() + backoff * (cl.fails > 0 ? 0.75 + Math.random() * 0.5 : 1) - 50;
    return ok;
  }

  async flushProbes() {
    if (!this.cloudEnabled || this._pendingProbes.size === 0) return 0;
    if (!this._cloudReady()) return 0;
    const items = [...this._pendingProbes.values()].slice(0, 100);
    this._pendingProbes.clear();
    try {
      await this._signedCall('POST', '/v1/probes', JSON.stringify({ items }));
      return items.length;
    } catch {
      return 0;
    }
  }

  collectRuntimeSbom(startDir) {
    return collectRuntimeSbom(startDir);
  }

  async reportSbomNow() {
    if (!this.cloudEnabled || !this._sbomEnabled) return false;
    try {
      const inventory = await collectRuntimeSbomAsync();
      await this._signedCall('POST', '/v1/sbom', JSON.stringify(inventory));
      this._sbomSentAt = Date.now();
      return true;
    } catch (e) {
      this.lastError = `sbom: ${e.message || e}`;
      return false;
    }
  }
}

// ---- Dependency inventory ------------------------------------------------------------------------------------------
// What the app runs on: names and versions of its npm packages, read from package.json, package-lock.json and, when
// there is no lockfile, node_modules. Only names and versions that read like names and versions are kept; files are
// read only if they are regular files below a size limit (a symbolic link in place of a manifest is skipped); at
// most INVENTORY_MAX packages are reported. Any failure ends the walk and reports what was found so far.

const INVENTORY_MAX = 600;
const MANIFEST_LIMIT = 512 * 1024;
const PACKAGE_MANIFEST_LIMIT = 256 * 1024;
const LOCK_LIMIT_BLOCKING = 4 * 1024 * 1024;
// JSON.parse cannot yield: a 4 MB lockfile stalls the event loop for about 10 ms. The periodic (non-blocking) path
// therefore reads lockfiles up to 1 MB and otherwise walks node_modules, pausing between reads.
const LOCK_LIMIT_YIELDING = 1024 * 1024;
const NAME_PART_RX = /^[a-z0-9._-]+$/;
const UNSAFE_KEYS = ['__proto__', 'constructor', 'prototype'];
// A version is sent only if it reads like one. Lockfiles (v1 in particular) may hold a URL or git spec in the
// version field, credentials included: such values, and anything with control characters, are never reported.
const PKG_VERSION_RX = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;

function looksLikeVersion(v) {
  return typeof v === 'string' && PKG_VERSION_RX.test(v) && /\d/.test(v);
}

function looksLikePackageName(n) {
  if (typeof n !== 'string' || n === '' || n.length > 140 || n.indexOf('..') >= 0) return false;
  const parts = n.split('/');
  if (parts.length > 2) return false;
  const leaf = parts[parts.length - 1];
  if (leaf.length > 100 || !NAME_PART_RX.test(leaf)) return false;
  if (parts.length === 2) {
    const scope = parts[0];
    if (scope[0] !== '@' || scope.length < 2 || scope.length > 65 || !NAME_PART_RX.test(scope.slice(1))) return false;
  }
  return !UNSAFE_KEYS.includes(n) && !UNSAFE_KEYS.includes(leaf);
}

const isRecord = (x) => x !== null && typeof x === 'object';

// The walk itself, written once for both callers. It never touches the file system: it yields a request
// ({ want: 'json', file, limit } | { want: 'dir', dir } | { want: 'pause' }) and is resumed with the answer
// (parsed JSON or null | array of Dirent | nothing). Returns Map<name, version>.
function* inventoryWalk(startDir, lockLimit) {
  const found = new Map();
  const keep = (nameIn, versionIn) => {
    if (found.size >= INVENTORY_MAX) return;
    const n = String(nameIn || '').trim().toLowerCase();
    const v = String(versionIn || '').trim();
    if (found.has(n) || !looksLikePackageName(n) || !looksLikeVersion(v)) return;
    found.set(n, v);
  };

  // 1. The nearest package.json, at most two levels above the working directory.
  let root = path.resolve(startDir);
  let manifest = null;
  for (let level = 0; level < 3 && !manifest; level++) {
    manifest = yield { want: 'json', file: path.join(root, 'package.json'), limit: MANIFEST_LIMIT };
    if (manifest) break;
    const up = path.dirname(root);
    if (up === root) return found;
    root = up;
  }
  if (!isRecord(manifest)) return found;
  const modules = path.join(root, 'node_modules');
  const lock = yield { want: 'json', file: path.join(root, 'package-lock.json'), limit: lockLimit };
  const lockPackages = isRecord(lock) && isRecord(lock.packages) ? lock.packages : null;

  // 2. Declared dependencies: the locked version, else the installed one, else the declared one if it is exact enough.
  for (const section of ['dependencies', 'optionalDependencies']) {
    if (!isRecord(manifest[section])) continue;
    for (const declared of Object.keys(manifest[section])) {
      const n = String(declared || '').trim().toLowerCase();
      if (!looksLikePackageName(n)) continue;
      let v = '';
      const locked = lockPackages ? lockPackages[`node_modules/${n}`] : null;
      if (isRecord(locked) && locked.version) {
        v = String(locked.version).trim();
      } else {
        const installed = yield { want: 'json', file: path.join(modules, ...n.split('/'), 'package.json'), limit: PACKAGE_MANIFEST_LIMIT };
        if (isRecord(installed) && typeof installed.version === 'string') v = installed.version.trim();
      }
      const range = manifest[section][declared];
      if (!v && typeof range === 'string') {
        const exact = range.trim().replace(/^[~^>=<\s]+/, '').match(/^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
        if (exact) v = exact[1];
      }
      keep(n, v);
    }
  }

  // 3. Everything the lockfile lists for production (v2/v3 `packages`, else v1 `dependencies`).
  let fromLock = 0;
  if (lockPackages) {
    for (const where of Object.keys(lockPackages)) {
      if (fromLock >= INVENTORY_MAX) break;
      const entry = lockPackages[where];
      const cut = where.lastIndexOf('node_modules/');
      if (cut < 0 || !isRecord(entry) || entry.dev === true || typeof entry.version !== 'string') continue;
      const n = where.slice(cut + 13);
      if (!n) continue;
      keep(n, entry.version);
      fromLock++;
    }
  } else if (isRecord(lock) && isRecord(lock.dependencies)) {
    for (const n of Object.keys(lock.dependencies)) {
      if (fromLock >= INVENTORY_MAX) break;
      const entry = lock.dependencies[n];
      if (!isRecord(entry) || entry.dev === true || typeof entry.version !== 'string') continue;
      keep(n, entry.version);
      fromLock++;
    }
  }
  if (fromLock > 0 || found.size >= INVENTORY_MAX) return found;

  // 4. No usable lockfile: what is installed, one level (two for scopes).
  const installedHere = function* (dir, prefix) {
    const entries = (yield { want: 'dir', dir }) || [];
    let seen = 0;
    for (const e of entries) {
      if (found.size >= INVENTORY_MAX) return;
      if ((!prefix && e.name[0] === '.') || !(e.isDirectory() || e.isSymbolicLink())) continue;
      if (!prefix && ++seen % 25 === 0) yield { want: 'pause' };
      if (!prefix && e.name[0] === '@') {
        yield* installedHere(path.join(dir, e.name), `${e.name}/`);
        continue;
      }
      const pkg = yield { want: 'json', file: path.join(dir, e.name, 'package.json'), limit: PACKAGE_MANIFEST_LIMIT };
      if (isRecord(pkg) && pkg.version) keep(prefix + e.name, pkg.version);
    }
  };
  yield* installedHere(modules, '');
  return found;
}

// A manifest is read only when it is a regular file (not a link) no larger than `limit`.
function jsonNow(file, limit) {
  try {
    const info = fs.lstatSync(file);
    return info.isFile() && !info.isSymbolicLink() && info.size <= limit ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
  } catch {
    return null;
  }
}

async function jsonLater(file, limit) {
  try {
    const info = await fs.promises.lstat(file);
    return info.isFile() && !info.isSymbolicLink() && info.size <= limit ? JSON.parse(await fs.promises.readFile(file, 'utf8')) : null;
  } catch {
    return null;
  }
}

function inventoryDocument(found) {
  let uid = -1;
  try { if (typeof process.getuid === 'function') uid = Number(process.getuid()); } catch { uid = -1; }
  const names = Array.from(found.keys()).sort().slice(0, INVENTORY_MAX);
  return {
    running_as_root: uid === 0,
    runtime_info: { sdk: `node/${VERSION}`, runtime: `node/${String(process.version || '').replace(/^v/, '').slice(0, 24)}`, uid },
    packages: names.map((name) => ({ ecosystem: 'npm', name, version: found.get(name) })),
  };
}

// Non-blocking: used by the running engine (start-up and every 12 hours).
export async function collectRuntimeSbomAsync(startDir = process.cwd()) {
  let found = new Map();
  try {
    const walk = inventoryWalk(startDir, LOCK_LIMIT_YIELDING);
    let step = walk.next();
    while (!step.done) {
      const ask = step.value;
      let answer;
      if (ask.want === 'json') answer = await jsonLater(ask.file, ask.limit);
      else if (ask.want === 'dir') answer = await fs.promises.readdir(ask.dir, { withFileTypes: true }).catch(() => null);
      else await new Promise((resume) => setImmediate(resume));
      step = walk.next(answer);
    }
    found = step.value;
  } catch { /* report nothing rather than fail the app */ }
  return inventoryDocument(found);
}

// Blocking: for scripts and the CLI.
export function collectRuntimeSbom(startDir = process.cwd()) {
  let found = new Map();
  try {
    const walk = inventoryWalk(startDir, LOCK_LIMIT_BLOCKING);
    let step = walk.next();
    while (!step.done) {
      const ask = step.value;
      let answer;
      if (ask.want === 'json') answer = jsonNow(ask.file, ask.limit);
      else if (ask.want === 'dir') { try { answer = fs.readdirSync(ask.dir, { withFileTypes: true }); } catch { answer = null; } }
      step = walk.next(answer);
    }
    found = step.value;
  } catch { /* report nothing rather than fail the app */ }
  return inventoryDocument(found);
}

export function redmeShield(opts = {}) {
  const shield = Shield.fromEnv(opts);
  const mw = shield.expressMiddleware();
  mw.shield = shield;
  return mw;
}

export default Shield;
