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
// Which engine this is: 'pro' (commercial, delivered from the Redme console) or 'oss' (MIT, from the public registries).
export const EDITION = 'oss';
export const SDK_VERSION = '7.4.1';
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
const NEVER_SHOWN_RX = /^\/_next\/data\/[^\/]+\/(?:[^\/.][^\/]*\/)*[^\/.][^\/]*\.json$|^\/(?:[^\/]+\/){0,3}(?:api\/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)\/|^\/[^\/]+\/[^\/]+\/(?:-\/)?(?:raw|blob|src|browse|edit|tree|commits?)\/|\/-\/(?:raw|blob|blame|edit|tree|commits?)\/|\/repos\/[^\/]+\/[^\/]+\/(?:raw|media|contents|archive)\/|\/(?:contents|repository\/files)\/|\/v[0-9]+\/objects?\/|\/\.env\.(?:example|sample|dist|template)(?:;[^\/]*|(?:%20|[ \t])*)$|\/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)(?:;[^\/]*|(?:%20|[ \t])*)$/;
const NEVER_FILES = [
  ['env', /\/\.env(?:[0-9]+|[._-][a-z0-9_.-]*)?~?(?:;[^\/]*|(?:%20|[ \t])*)$|^\/\.env\/+$/],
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
// An expression that breaks out of a query, or that a template or a logger would run. Whole ones only: a search for `credit union select 10,000` is ordinary.
const NEVER_PAYLOAD_RX = /(?:'|%27)(?:%20|\+|[ \t])*(?:or|and)(?:%20|\+|[ \t])*(?:'|%27)[0-9]+(?:'|%27)(?:%20|\+|[ \t])*(?:=|%3d)(?:%20|\+|[ \t])*(?:'|%27)[0-9]+(?:$|\/|(?:%20|\+|[ \t]){0,4}(?:--|#|%23))|(?:'|%27)(?:%20|\+|[ \t])*(?:or|and)(?:%20|\+|[ \t])+[0-9]+(?:%20|\+|[ \t])*(?:=|%3d)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:--|#|%23)|(?:[0-9]|(?:'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}union(?:%20|\+|[ \t])+(?:all(?:%20|\+|[ \t])+)?select(?:%20|\+|[ \t])+(?:null(?:(?:,|%2c)|-)|@@|[0-9]{1,2}(?:,|%2c)[0-9]{1,2}(?:[^0-9]|$)|(?:group_concat|concat|version|database|load_file)(?:\(|%28))|(?:;|%3b|(?:'|%27)|(?:\)|%29)|\|\||%7c%7c)(?:%20|\+|[ \t])*(?:(?:select|and|or)(?:%20|\+|[ \t])+)?pg_sleep(?:%20|\+|[ \t])*(?:\(|%28)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\)|%29)(?:%20|\+|[ \t])*(?:--|#|%23)|(?:;|%3b|(?:[0-9]|(?:'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}(?:and|or)(?:%20|\+|[ \t]){1,4})benchmark(?:%20|\+|[ \t])*(?:\(|%28)(?:%20|\+|[ \t])*[0-9]{6,}(?:%20|\+|[ \t])*(?:,|%2c)(?:%20|\+|[ \t])*(?:md5|sha1|sha2|encode|rand|now|user|version)(?:\(|%28)|(?:;|%3b|(?:[0-9]|(?:'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}(?:and|or)(?:%20|\+|[ \t]){1,4})(?:extractvalue|updatexml)(?:%20|\+|[ \t])*(?:\(|%28)[a-z0-9@ ]{0,20}(?:,|%2c)(?:%20|\+|[ \t])*(?:group_)?concat(?:\(|%28)|(?:;|%3b|(?:'|%27)|(?:\)|%29))(?:%20|\+|[ \t])*waitfor(?:%20|\+|[ \t])+delay(?:%20|\+|[ \t])+(?:'|%27)(?:[0-9:.]|%3a)+(?:'|%27)(?:%20|\+|[ \t])*(?:--|#|%23)|(?:\{\{|%7b%7b)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\*|%2a)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\}\}|%7d%7d)|(?:\$|%24)(?:\{|%7b)(?:%20|\+|[ \t])*jndi(?::|%3a)(?:ldaps?|rmi|dns|iiop|corba|nds|nis|https?)(?::|%3a)/;
// A path without one of these characters, or one of these words, holds none of them.
const NEVER_SIGN_RX = /[ \t'%+({]/;
const NEVER_WORD_RX = /'|%27|union|pg_sleep|benchmark|extractvalue|updatexml|waitfor|\{\{|%7b%7b|jndi/;
// `..` twice in a row on the way to a file of the system: wrong wherever in the application it starts.
const NEVER_TWICE_RX = /(?:\.\.(?:[\/\\]|%2f|%5c)){2}/;
const NEVER_SYSTEM_RX = /(?:[\/\\]|%2f|%5c)(?:etc(?:[\/\\]|%2f|%5c)(?:passwd|shadow)-?$|proc(?:[\/\\]|%2f|%5c)self(?:[\/\\]|%2f|%5c)|(?:win|boot)\.ini$)/;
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
  if (NEVER_SIGN_RX.test(pl) && NEVER_WORD_RX.test(pl) && NEVER_PAYLOAD_RX.test(pl) && !NEVER_SHOWN_RX.test(pl)) return 'env';
  if (!NEVER_HINT_RX.test(pl)) return '';
  if (NEVER_ANYWHERE_RX.test(pl) || (NEVER_CLIMB_RX.test(pl) && climbsOut(pl))
    || (NEVER_TWICE_RX.test(pl) && NEVER_SYSTEM_RX.test(pl) && !NEVER_SHOWN_RX.test(pl))) return 'env';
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
// What must not reach a terminal or a log viewer from a request: C0 and C1 control characters, line and paragraph
// separators, the marks that turn the reading direction, and half of a surrogate pair (it is not text).
const CONTROL_CHAR_RX = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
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
// A program that opens what it was sent and has none of the headers above: a mail program, the preview a chat application
// makes on the phone, the browser inside an app, a browser from before Sec-Fetch-Site. Somebody else's message or page
// chose the address, so the request proves as little as a browser's. Not taken for one: a tool that goes by its own name,
// a robot that calls from servers, and a desktop Chrome or Firefox of today without Accept-Language, which the real ones
// always send. Of the ones that only have a browser's name, the request must also ask for what a browser asks for when it
// shows a page or an image: scanners take such names from a list. (A desktop Chrome or Firefox that loads a page has the
// headers above, so without them only an image counts.) Only the first 512 characters of each header are read.
const READER_WORDS = ['ms-office', 'msoffice', 'microsoft office', 'microsoft outlook', 'thunderbird/', 'facebot twitterbot', 'whatsapp/', 'microsoft teams', 'viber', 'cfnetwork/', 'dalvik/', 'okhttp/', '(dart:io)'];
const NOT_READER_WORDS = ['bot/', 'bot;', 'bot)', 'bot ', 'crawl', 'spider', 'compatible;', 'headless', 'phantomjs', 'webdriver', 'python', 'curl/', 'zgrab', 'scan'];
function readerProgram(headers) {
  const ua = firstValue(headers['user-agent']).slice(0, 512).toLowerCase();
  if (!ua) return false;
  for (const w of READER_WORDS) if (ua.includes(w)) return true;
  if (!ua.startsWith('mozilla/') || !(ua.includes('applewebkit/') || ua.includes('gecko/') || ua.includes('trident/'))) return false;
  const accept = firstValue(headers['accept']).slice(0, 512).toLowerCase();
  if (!accept.includes('text/html') && !accept.includes('image/')) return false;
  const msie = ua.includes('compatible; msie ') && ua.includes('trident/7.');
  for (const w of NOT_READER_WORDS) if (ua.includes(w) && !(msie && w === 'compatible;')) return false;
  if (ua.includes('mobile') || ua.includes('android')) return true;
  for (const name of ['chrome/', 'firefox/']) {
    const i = ua.indexOf(name);
    if (i >= 0 && accept.includes('text/html')) return false;
    if (i >= 0 && Number(/^\d{0,3}/.exec(ua.slice(i + name.length))[0]) >= 90) return firstValue(headers['accept-language']) !== '';
  }
  return true;
}
// The request may have been made for somebody who did not choose its address: reported, and nobody is quarantined.
const chosenByOthers = (headers) => sentByBrowser(headers) || readerProgram(headers);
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
// `ip:own`, one more word of the same list, on reports of unknown paths only: the address in the line is the client's own.
// Either nothing in the request says that a proxy handed it on, or the operator declared the proxies and exactly one
// address was handed on. Without the word the address may belong to a CDN, and others may be behind it. A mark of a CDN
// that the operator has not named (clientIpHeader) withholds it: a proxy behind that CDN may hand on the CDN's address.
const HANDED_ON_HEADERS = ['x-forwarded-for', 'forwarded', 'x-real-ip', 'x-client-ip', 'via'];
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

// An expression that a database, a template or a page would run, in a name. It never makes `high`.
const SIGNUP_PAYLOAD_RX = /\{\{[ \t]*[0-9]+[ \t]*\*[ \t]*[0-9]+[ \t]*\}\}|\$\{[ \t]*(?:jndi:|[0-9]+[ \t]*\*[ \t]*[0-9]+[ \t]*\})|<[ \t]*(?:script|iframe|svg|img|object|embed)(?:[ \t\/>]|$)|(?:^|[^a-z0-9_])on(?:error|load)[ \t]*=|javascript:[a-z]|['\"][ \t]*(?:or|and)(?:[ \t]+['\"]?|['\"])[0-9a-z]+['\"]?[ \t]*=[ \t]*['\"]?[0-9a-z]|union[ \t]+(?:all[ \t]+)?select[ \t]+(?:null(?:,|-|$)|@@|\*[ \t]+from|[0-9]{1,2},[0-9]{1,2}(?:[^0-9]|$))|pg_sleep[ \t]*\([ \t]*[0-9]/;
const signupPayload = (text) => SIGNUP_PAYLOAD_RX.test(text.replace(/[A-Z]/g, (c) => c.toLowerCase()));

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
// to the application (`asked` names the operators for which this is narrower, see _mayAct). Nothing here makes a network call unless refreshCrawlerRanges() is called or DNS
// verification is switched on.
const CRAWLER_SPEC = JSON.parse("{\"date\":\"2026-12-31\",\"ops\":[[\"googlebot\",317,\"34.22.85.0/27 34.64.82.64/28 34.65.242.112/28 34.80.50.80/28 34.88.194.0/28 34.89.10.80/28 34.89.198.80/28 34.96.162.48/28 34.100.182.96/28 34.101.50.144/28 34.118.66.0/28 34.118.254.0/28 34.126.178.96/28 34.146.150.144/28 34.147.110.144/28 34.151.74.144/28 34.152.50.64/28 34.154.114.144/28 34.155.98.32/28 34.165.18.176/28 34.175.160.64/28 34.176.130.16/28 35.247.243.240/28 66.249.64.0/23 66.249.66.0/24 66.249.67.0/26 66.249.67.64/27 66.249.68.0/22 66.249.72.0/22 66.249.76.0/23 66.249.78.0/24 66.249.79.0/26 66.249.79.64/27 66.249.79.128/25 192.178.4.0/24 192.178.5.0/27 192.178.6.0/23 2001:4860:4801:2::/64 2001:4860:4801:c::/64 2001:4860:4801:f::/64 2001:4860:4801:10::/60 2001:4860:4801:20::/59 2001:4860:4801:40::/61 2001:4860:4801:48::/62 2001:4860:4801:4c::/63 2001:4860:4801:4e::/64 2001:4860:4801:50::/61 2001:4860:4801:58::/63 2001:4860:4801:60::/59 2001:4860:4801:80::/61 2001:4860:4801:88::/64 2001:4860:4801:90::/61 2001:4860:4801:a0::/61 2001:4860:4801:a8::/62 2001:4860:4801:ac::/63 2001:4860:4801:ae::/64 2001:4860:4801:b0::/62 2001:4860:4801:b4::/63 2001:4860:4801:b6::/64\"],[\"google-special\",272,\"66.249.87.0/24 66.249.89.0/24 66.249.90.0/23 66.249.92.0/24 72.14.199.0/24 74.125.148.0/23 74.125.150.0/25 74.125.150.128/26 74.125.150.192/27 74.125.151.0/24 74.125.216.0/22 108.177.2.0/24 192.178.16.0/24 192.178.17.0/27 209.85.238.0/24 2001:4860:4801:2008::/64 2001:4860:4801:200c::/63 2001:4860:4801:2010::/60 2001:4860:4801:2020::/59 2001:4860:4801:2040::/61 2001:4860:4801:2048::/62 2001:4860:4801:204c::/63 2001:4860:4801:204e::/64 2001:4860:4801:2050::/62 2001:4860:4801:2054::/63 2001:4860:4801:2056::/64 2001:4860:4801:2060::/59 2001:4860:4801:2080::/61 2001:4860:4801:2088::/64 2001:4860:4801:2090::/61 2001:4860:4801:20a0::/62 2001:4860:4801:20a4::/63 2001:4860:4801:20a6::/64 2001:4860:4801:20b0::/62 2001:4860:4801:20b4::/63 2001:4860:4801:20b6::/64\"],[\"google-fetchers\",504,\"64.233.172.0/23 66.102.6.0/23 66.102.8.0/23 66.249.80.0/22 66.249.84.0/24 66.249.85.0/25 66.249.85.128/26 66.249.88.0/24 66.249.93.0/24 74.125.208.0/24 74.125.209.0/25 74.125.209.128/26 74.125.209.192/27 74.125.210.0/24 74.125.211.0/25 74.125.212.0/24 74.125.213.0/25 74.125.214.0/23 142.250.32.0/24 142.250.33.0/25 142.250.33.128/27 172.253.180.0/26 172.253.180.64/27 172.253.181.0/24 172.253.182.0/25 172.253.182.128/27 172.253.183.0/24 192.178.8.0/25 192.178.8.128/27 192.178.9.0/24 192.178.10.0/25 192.178.10.128/27 192.178.11.0/24 192.178.12.0/25 192.178.12.128/26 192.178.12.192/27 192.178.13.0/24 192.178.14.0/27 192.178.15.0/24 2001:4860:4801:4004::/64 2001:4860:4801:4008::/63 2001:4860:4801:400f::/64 2001:4860:4801:4010::/64 2001:4860:4801:4015::/64 2001:4860:4801:4016::/63 2001:4860:4801:4018::/64 2001:4860:4801:401a::/63 2001:4860:4801:401c::/64 2001:4860:4801:4020::/61 2001:4860:4801:4028::/62 2001:4860:4801:4030::/60 2001:4860:4801:4040::/59 2001:4860:4801:4060::/61 2001:4860:4801:4068::/62 2001:4860:4801:406c::/63 2001:4860:4801:406e::/64 2001:4860:4801:4070::/60 2001:4860:4801:4080::/61 2001:4860:4801:4088::/62 2001:4860:4801:4090::/62 2001:4860:4801:4094::/63 2001:4860:4801:4096::/64 2001:4860:4801:40a0::/62 2001:4860:4801:40a4::/64 2001:4860:4801:40b0::/61 2001:4860:4801:40b8::/63 2001:4860:4801:40ba::/64 2001:4860:4801:40c0::/62 2001:4860:4801:40c4::/63 2001:4860:4801:40c6::/64 2001:4860:4801:40d0::/60 2001:4860:4801:40e0::/62 2001:4860:4801:40f0::/60 2001:4860:4801:4100::/61 2001:4860:4801:4110::/62 2001:4860:4801:4114::/64 2001:4860:4801:4120::/60 2001:4860:4801:4130::/62 2001:4860:4801:4134::/63 2001:4860:4801:4136::/64 2001:4860:4801:4140::/61 2001:4860:4801:4150::/61 2001:4860:4801:4158::/62 2001:4860:4801:415c::/63 2001:4860:4801:415e::/64 2001:4860:4801:4160::/61 2001:4860:4801:4168::/62\"],[\"google-agents\",20,\"74.125.232.0/25 136.121.16.0/24 136.121.24.0/21 136.121.40.0/21 136.122.0.0/16 2001:4860:c::/121\"],[\"bingbot\",29,\"13.66.139.0/24 13.66.144.0/24 13.67.10.16/28 13.69.66.240/28 13.71.172.224/28 20.15.133.160/27 20.36.108.32/28 20.43.120.16/28 20.74.197.0/28 20.79.107.240/28 20.125.163.80/28 40.77.139.0/25 40.77.167.0/24 40.77.177.0/24 40.77.178.0/23 40.77.188.0/22 40.77.202.0/24 40.79.131.208/28 40.79.186.176/28 51.105.67.0/28 52.130.224.112/28 52.167.144.0/24 52.231.148.0/28 65.55.210.0/24 139.217.52.0/28 157.55.39.0/24 191.233.204.224/28 199.30.24.0/23 207.46.13.0/24\"],[\"applebot\",24,\"17.166.20.0/22 17.166.24.0/23 17.166.150.0/23 17.166.152.0/22 17.166.192.48/28 17.166.232.0/22 17.166.236.0/23 17.166.240.48/28 17.166.248.48/28 17.241.193.160/27 17.241.200.160/27 17.241.208.160/27\"],[\"gptbot\",18,\"4.227.36.0/25 20.125.66.80/28 20.171.206.0/23 52.230.152.0/24 74.7.175.128/25 74.7.227.0/24 74.7.228.0/25 74.7.230.0/25 74.7.241.0/24 74.7.242.0/25 74.7.243.128/25 74.7.244.0/25 132.196.86.0/24 172.182.202.0/25 172.182.207.0/25\"],[\"oai-searchbot\",39,\"4.227.36.0/25 13.66.216.176/28 20.14.99.96/28 20.25.151.224/28 20.42.10.176/28 20.168.18.32/28 20.169.6.224/28 20.169.7.48/28 20.169.77.0/25 20.171.53.224/28 20.171.123.64/28 23.102.145.48/28 40.67.175.0/25 40.90.214.16/28 51.8.102.0/24 74.7.175.128/25 74.7.228.0/23 74.7.230.0/25 74.7.241.128/25 74.7.242.128/25 74.7.243.0/25 74.7.244.0/25 104.210.140.128/28 135.234.64.0/24 172.182.193.80/28 172.182.193.224/28 172.182.194.32/28 172.182.194.144/28 172.182.195.48/28 172.182.209.208/28 172.182.211.192/28 172.182.213.192/28 172.182.224.0/28 172.203.190.80/28 172.203.190.112/28 172.203.190.128/28\"],[\"chatgpt-user\",364,\"4.151.71.176/28 4.151.119.48/28 4.184.61.192/28 4.189.118.208/28 4.189.119.48/28 4.193.45.192/28 4.197.22.112/28 4.197.64.0/27 4.197.64.48/28 4.197.64.64/28 4.197.115.112/28 4.201.52.48/28 4.201.58.144/28 4.201.67.32/28 4.201.102.32/27 4.201.102.96/28 4.201.232.64/28 4.205.27.128/28 4.205.128.176/28 4.218.24.64/28 4.226.200.16/28 4.226.226.32/28 4.228.101.112/28 4.232.94.208/28 9.129.0.0/16 9.160.34.144/28 9.160.36.16/28 9.160.96.16/28 9.160.107.48/28 9.160.107.112/28 9.160.128.16/28 9.160.128.64/28 9.160.163.128/28 9.163.101.48/28 9.205.8.48/28 9.205.8.64/28 9.205.25.128/28 9.205.30.128/27 9.205.30.176/28 9.205.93.224/27 9.205.94.0/28 9.205.94.144/28 9.205.128.32/27 9.223.181.208/28 9.234.96.192/28 9.234.97.96/28 13.65.138.112/28 13.67.72.16/28 13.71.2.208/28 13.76.32.208/28 13.76.116.80/28 13.78.76.112/28 13.83.167.128/28 13.83.237.176/28 20.15.237.208/28 20.17.108.192/28 20.24.18.144/28 20.24.189.176/28 20.41.226.160/28 20.45.178.144/28 20.52.118.0/28 20.55.229.144/28 20.56.38.160/28 20.57.199.192/28 20.59.229.32/28 20.63.180.96/28 20.63.221.64/28 20.65.156.80/28 20.65.170.144/28 20.68.151.224/28 20.70.48.32/28 20.78.100.240/28 20.78.130.48/28 20.78.132.48/28 20.78.197.96/28 20.80.77.144/28 20.83.39.160/28 20.83.243.176/28 20.89.220.64/28 20.98.18.80/28 20.102.212.144/28 20.113.211.112/28 20.113.225.112/28 20.118.254.192/26 20.125.112.224/28 20.125.144.144/28 20.161.75.208/28 20.165.109.32/28 20.168.7.192/28 20.169.73.32/28 20.169.73.64/28 20.169.78.48/28 20.169.78.64/28 20.169.78.128/28 20.169.78.160/28 20.169.78.192/28 20.169.86.224/27 20.169.118.16/28 20.170.184.16/28 20.170.184.32/27 20.170.184.64/27 20.172.29.32/28 20.189.206.112/28 20.192.5.176/28 20.194.1.0/28 20.195.206.224/28 20.196.92.176/28 20.196.213.160/28 20.197.251.144/28 20.199.211.160/28 20.199.242.0/28 20.199.243.192/28 20.200.212.240/28 20.203.190.208/28 20.204.112.64/28 20.206.101.192/28 20.206.103.80/28 20.208.196.80/28 20.210.211.192/28 20.212.62.208/28 20.215.187.208/28 20.215.219.128/28 20.215.219.160/28 20.215.219.208/28 20.218.30.240/28 20.218.31.128/28 20.218.47.192/26 20.219.29.208/28 20.219.30.112/28 20.219.71.192/28 20.219.161.192/28 20.219.184.96/28 20.221.78.80/28 20.222.28.96/28 20.222.36.192/28 20.222.59.224/28 20.226.108.176/28 20.227.140.32/28 20.228.106.176/28 20.235.87.224/28 20.235.167.48/28 20.249.63.208/28 20.250.6.128/28 20.250.136.64/28 20.254.201.208/28 23.98.142.176/28 23.98.186.64/28 23.98.186.96/28 23.98.186.176/28 23.98.186.192/28 23.101.217.176/28 23.102.140.144/28 23.102.141.32/28 40.67.164.144/28 40.74.200.208/28 40.74.202.80/28 40.81.67.96/28 40.81.234.144/28 40.84.221.208/28 40.84.221.224/28 40.116.73.208/28 40.119.36.240/28 40.124.155.160/28 40.124.161.0/28 40.124.164.32/28 40.124.218.208/28 40.124.218.224/28 40.124.227.208/28 40.124.234.176/28 40.124.249.160/27 48.210.238.0/28 48.215.128.176/28 48.215.128.192/28 48.221.40.176/28 48.221.184.80/28 48.221.184.96/28 51.8.155.48/28 51.8.155.112/28 51.57.0.96/28 51.57.158.96/27 51.57.158.128/27 51.57.163.16/28 51.57.163.32/28 51.59.24.64/27 51.59.48.80/28 51.107.73.176/28 51.116.2.80/28 51.116.221.96/28 51.142.84.16/28 52.141.1.0/28 52.141.1.208/28 52.141.20.16/28 52.147.52.144/28 52.148.4.16/28 52.148.129.32/28 52.156.77.144/28 52.159.227.32/28 52.159.249.96/28 52.161.49.96/28 52.165.212.48/28 52.172.129.160/28 52.173.219.96/27 52.173.221.16/28 52.173.221.176/28 52.173.221.208/28 52.173.234.16/28 52.173.234.80/28 52.173.235.0/28 52.176.139.64/28 52.183.217.240/28 52.190.137.16/28 52.190.137.144/28 52.190.139.48/28 52.190.142.64/28 52.190.190.16/28 52.190.251.112/28 52.225.75.208/28 52.231.30.48/28 52.231.34.176/28 52.231.39.144/28 52.231.50.64/28 52.236.94.144/28 52.241.146.208/28 52.242.132.224/27 52.248.46.224/28 52.253.140.64/28 52.255.109.80/28 52.255.109.96/28 52.255.109.144/28 52.255.111.0/28 52.255.111.80/28 57.153.213.64/28 57.154.174.112/28 57.154.175.0/28 57.154.187.32/28 68.154.28.96/28 68.220.57.64/28 68.221.77.176/28 68.221.180.96/28 70.153.32.16/28 70.153.32.32/28 70.153.87.224/28 70.153.189.192/28 70.156.152.96/28 74.7.35.48/28 74.7.35.112/28 74.7.36.64/27 74.7.36.96/28 74.7.36.128/27 74.7.36.224/28 74.7.104.240/28 74.7.108.96/28 74.152.51.224/28 74.152.65.144/28 74.152.67.176/28 74.159.8.16/28 74.159.51.96/28 74.159.127.128/28 74.161.200.96/28 74.224.217.64/28 74.226.253.160/28 74.248.37.160/28 85.211.128.16/28 85.211.128.32/28 104.44.128.240/28 104.208.184.192/28 104.210.139.192/28 104.210.139.224/28 104.210.140.16/28 128.85.198.32/28 132.196.82.48/28 134.33.102.192/28 134.138.52.16/28 134.138.52.64/28 134.138.52.96/28 134.138.52.128/28 134.138.57.64/27 134.138.57.176/28 134.138.58.32/28 134.149.233.80/28 135.13.64.240/28 135.116.84.112/28 135.116.136.160/28 135.119.98.112/28 135.220.73.208/28 135.220.73.240/28 135.233.181.16/28 135.237.131.208/28 135.237.133.48/28 137.135.191.176/28 138.91.46.96/28 145.132.136.96/28 158.158.5.32/28 158.158.7.32/28 158.158.103.32/28 168.63.252.240/28 172.132.67.96/28 172.134.248.0/27 172.162.248.64/28 172.170.1.80/28 172.170.225.0/28 172.170.241.80/28 172.172.206.48/28 172.175.152.224/28 172.178.140.144/28 172.178.141.112/28 172.178.141.128/28 172.183.143.224/28 172.183.222.128/28 172.192.112.208/28 172.197.160.192/28 172.197.163.32/28 172.197.202.176/28 172.197.203.16/28 172.198.52.224/27 172.198.58.176/28 172.198.78.192/28 172.198.79.112/28 172.198.161.128/28 172.199.137.80/28 172.202.52.96/28 172.204.18.48/28 172.204.28.224/28 172.204.29.176/28 172.204.29.192/28 172.204.96.80/28 172.205.189.192/28 172.206.38.240/28 172.207.1.32/28 172.212.172.160/28 172.212.231.96/27 172.215.215.32/28 191.232.238.96/28 191.233.197.0/28 191.233.199.160/28 191.234.167.144/28 191.235.99.160/28 191.237.249.64/28\"],[\"oai-adsbot\",2,\"20.168.90.128/25 130.131.229.128/25\"],[\"anthropic\",15,\"34.152.124.140/32 34.153.21.190/32 34.162.27.34/32 34.162.86.102/32 34.162.90.102/32 34.162.111.78/32 34.162.153.71/32 34.162.191.81/32 34.162.230.222/32 34.162.244.71/32 34.186.252.4/32 136.79.143.251/32 136.83.20.215/32 153.61.208.192/27 216.73.216.0/22\"],[\"perplexitybot\",21,\"3.41.218.160/29 3.222.232.239/32 3.224.62.45/32 18.97.1.228/32 18.97.9.96/29 18.210.92.235/32 107.20.236.150/32\"],[\"perplexity-user\",10,\"18.97.43.80/29 34.193.163.52/32 44.208.221.197/32\"],[\"duckduckbot\",486,\"4.144.148.23/32 4.144.182.50/32 4.144.227.142/32 4.144.251.39/32 4.149.142.7/32 4.149.159.71/32 4.149.159.102/32 4.149.216.220/32 4.150.142.218/32 4.154.193.167/32 4.156.30.123/32 4.156.136.79/32 4.156.154.107/32 4.157.77.76/32 4.172.49.103/32 4.177.16.196/32 4.182.10.198/32 4.182.131.108/32 4.195.133.120/32 4.201.125.59/32 4.201.141.71/32 4.201.197.203/32 4.201.206.133/32 4.201.220.8/32 4.207.220.92/32 4.209.224.56/32 4.213.46.14/32 4.226.40.135/32 4.228.76.163/32 4.237.155.54/32 4.237.244.80/32 4.242.119.13/32 4.246.10.252/32 4.248.234.26/32 4.249.216.104/32 4.249.223.51/32 4.249.238.11/32 4.254.123.56/32 4.255.35.121/32 4.255.39.80/32 13.86.35.212/32 13.89.106.77/32 13.90.178.139/32 20.3.1.178/32 20.3.60.212/32 20.8.252.26/32 20.9.114.242/32 20.12.141.99/32 20.12.249.123/32 20.12.252.21/32 20.13.44.19/32 20.15.142.178/32 20.23.88.231/32 20.29.149.44/32 20.29.154.56/32 20.40.133.240/32 20.40.147.172/32 20.43.150.85/32 20.43.150.93/32 20.43.152.28/32 20.43.172.120/32 20.44.222.1/32 20.49.129.236/32 20.49.136.28/32 20.50.48.159/32 20.50.48.192/32 20.50.49.0/32 20.50.49.25/32 20.50.49.40/32 20.50.49.55/32 20.50.49.237/32 20.50.50.46/32 20.50.50.118/32 20.50.50.121/32 20.50.50.123/32 20.50.50.130/32 20.50.50.134/32 20.50.50.145/32 20.50.50.146/32 20.50.50.163/32 20.50.168.91/32 20.53.78.106/32 20.53.78.123/32 20.53.78.138/32 20.53.78.144/32 20.53.78.236/32 20.53.91.2/32 20.53.92.211/32 20.53.134.160/32 20.54.224.39/32 20.56.197.58/32 20.56.197.63/32 20.59.0.65/32 20.61.34.40/32 20.61.142.192/32 20.62.224.44/32 20.64.185.45/32 20.69.74.250/32 20.69.129.205/32 20.69.131.45/32 20.69.138.149/32 20.69.138.189/32 20.69.144.137/32 20.69.146.171/32 20.69.147.21/32 20.69.171.204/32 20.71.12.143/32 20.71.69.210/32 20.72.197.110/32 20.72.203.250/32 20.72.218.29/32 20.72.221.33/32 20.72.221.45/32 20.72.225.13/32 20.72.242.93/32 20.72.242.209/32 20.73.132.240/32 20.73.202.147/32 20.75.144.152/32 20.75.254.61/32 20.77.146.108/32 20.79.226.26/32 20.79.238.198/32 20.79.239.66/32 20.80.114.203/32 20.80.120.41/32 20.80.129.80/32 20.80.135.7/32 20.80.156.88/32 20.81.115.13/32 20.82.24.207/32 20.84.138.61/32 20.84.219.45/32 20.84.251.223/32 20.85.138.75/32 20.85.167.56/32 20.85.187.146/32 20.88.168.65/32 20.93.28.24/32 20.93.49.96/32 20.99.154.113/32 20.99.255.235/32 20.100.136.36/32 20.100.140.155/32 20.101.17.173/32 20.102.34.205/32 20.109.129.162/32 20.109.130.190/32 20.109.241.18/32 20.112.58.44/32 20.113.3.121/32 20.113.14.159/32 20.115.181.187/32 20.118.11.251/32 20.119.127.146/32 20.121.75.32/32 20.166.171.150/32 20.170.75.54/32 20.175.232.228/32 20.185.79.15/32 20.185.79.47/32 20.190.21.172/32 20.191.44.16/32 20.191.44.22/32 20.191.44.119/32 20.191.44.234/32 20.191.45.212/32 20.193.12.126/32 20.193.24.10/32 20.193.24.251/32 20.193.25.197/32 20.193.27.215/32 20.193.45.113/32 20.195.58.189/32 20.195.108.47/32 20.197.209.11/32 20.197.209.27/32 20.198.132.126/32 20.198.152.208/32 20.201.15.208/32 20.204.228.200/32 20.204.240.172/32 20.204.241.148/32 20.204.242.19/32 20.204.242.101/32 20.204.243.55/32 20.204.246.81/32 20.204.246.254/32 20.207.72.11/32 20.207.72.21/32 20.207.72.110/32 20.207.72.113/32 20.207.97.190/32 20.207.99.197/32 20.207.107.181/32 20.207.117.66/32 20.212.90.107/32 20.212.139.34/32 20.216.200.223/32 20.219.43.246/32 20.219.45.67/32 20.219.45.190/32 20.221.10.115/32 20.221.84.185/32 20.226.133.105/32 20.231.254.179/32 20.232.51.46/32 20.232.249.95/32 20.236.40.93/32 20.236.195.196/32 20.236.198.192/32 20.236.227.113/32 20.236.233.23/32 20.236.247.180/32 20.237.1.51/32 20.241.135.19/32 20.241.147.151/32 20.241.153.203/32 20.241.164.5/32 20.241.241.100/32 20.242.133.53/32 20.242.135.165/32 20.242.211.139/32 20.242.215.53/32 20.242.237.240/32 20.246.132.168/32 20.246.225.34/32 20.247.235.11/32 20.250.51.113/32 20.252.9.6/32 20.252.16.193/32 20.252.41.18/32 20.252.63.162/32 20.252.88.10/32 20.253.59.76/32 20.253.96.199/32 20.253.114.51/32 40.64.67.220/32 40.64.78.45/32 40.64.88.145/32 40.64.105.247/32 40.64.106.11/32 40.64.106.152/32 40.65.78.86/32 40.76.162.17/32 40.76.162.191/32 40.76.162.208/32 40.76.162.247/32 40.76.163.7/32 40.76.163.23/32 40.76.173.151/32 40.81.250.205/32 40.82.218.203/32 40.88.21.235/32 40.88.195.62/32 40.89.243.175/32 40.114.182.45/32 40.114.182.153/32 40.114.182.172/32 40.114.183.88/32 40.114.183.196/32 40.114.183.251/32 40.119.232.50/32 40.119.232.146/32 40.119.232.215/32 40.119.232.218/32 40.119.232.251/32 40.121.121.54/32 40.127.154.196/32 48.192.16.86/32 48.192.74.178/32 48.200.33.227/32 48.202.155.200/32 48.202.171.124/32 48.204.32.87/32 48.206.18.152/32 48.217.23.236/32 48.217.129.210/32 48.217.212.89/32 48.223.209.110/32 51.8.31.28/32 51.8.71.117/32 51.8.253.152/32 51.104.144.31/32 51.104.146.225/32 51.104.146.235/32 51.104.160.167/32 51.104.160.177/32 51.104.161.32/32 51.104.162.149/32 51.104.163.250/32 51.104.164.109/32 51.104.164.147/32 51.104.164.189/32 51.104.164.215/32 51.104.166.111/32 51.104.167.19/32 51.104.167.52/32 51.104.167.54/32 51.104.167.61/32 51.104.167.71/32 51.104.167.87/32 51.104.167.88/32 51.104.167.95/32 51.104.167.96/32 51.104.167.104/32 51.104.167.110/32 51.104.180.26/32 51.104.180.47/32 51.104.180.53/32 51.107.40.209/32 51.116.131.221/32 51.120.48.122/32 51.138.90.161/32 51.138.90.206/32 51.138.90.233/32 51.143.114.45/32 51.145.185.16/32 52.142.24.149/32 52.142.26.175/32 52.143.95.162/32 52.143.95.204/32 52.143.241.111/32 52.143.242.6/32 52.143.243.117/32 52.143.244.81/32 52.143.247.235/32 52.146.57.51/32 52.146.58.236/32 52.146.59.12/32 52.146.59.154/32 52.146.59.156/32 52.146.63.80/32 52.148.161.87/32 52.148.165.38/32 52.149.25.43/32 52.149.28.18/32 52.149.28.83/32 52.149.30.45/32 52.149.56.151/32 52.149.58.27/32 52.149.58.69/32 52.149.58.139/32 52.149.58.173/32 52.149.60.38/32 52.149.61.51/32 52.154.60.82/32 52.154.169.50/32 52.154.169.200/32 52.154.170.26/32 52.154.170.28/32 52.154.170.88/32 52.154.170.96/32 52.154.170.113/32 52.154.170.117/32 52.154.170.122/32 52.154.170.209/32 52.154.170.229/32 52.154.170.243/32 52.154.171.0/32 52.154.171.44/32 52.154.171.70/32 52.154.171.87/32 52.154.171.150/32 52.154.171.196/32 52.154.171.205/32 52.154.171.235/32 52.154.171.250/32 52.154.172.2/32 52.154.204.93/32 52.185.93.208/32 52.186.37.211/32 52.188.89.106/32 52.189.70.103/32 52.190.37.160/32 52.191.82.242/32 52.191.222.158/32 52.224.16.221/32 52.224.16.229/32 52.224.19.152/32 52.224.20.174/32 52.224.20.181/32 52.224.20.186/32 52.224.20.190/32 52.224.20.193/32 52.224.20.203/32 52.224.20.204/32 52.224.20.223/32 52.224.20.227/32 52.224.20.249/32 52.224.21.4/32 52.224.21.19/32 52.224.21.20/32 52.224.21.23/32 52.224.21.27/32 52.224.21.49/32 52.224.21.51/32 52.224.21.53/32 52.224.21.55/32 52.224.21.61/32 52.224.147.21/32 52.224.191.245/32 52.242.224.168/32 52.250.46.221/32 57.151.44.140/32 57.152.17.237/32 57.152.62.107/32 57.152.72.128/32 57.155.18.44/32 57.165.205.172/32 57.167.88.38/32 64.236.15.33/32 64.236.93.100/32 64.236.118.43/32 68.219.152.220/32 72.144.95.185/32 74.163.169.106/32 74.163.208.206/32 74.179.200.126/32 74.179.232.116/32 74.242.194.48/32 98.70.219.37/32 104.43.54.127/32 104.43.55.116/31 104.43.55.166/31 108.141.83.74/32 128.203.82.154/32 128.203.132.152/32 128.203.181.79/32 128.203.214.241/32 128.203.236.110/32 130.107.228.224/32 131.145.39.118/32 131.189.183.241/32 132.164.209.198/32 132.196.106.146/32 132.220.1.71/32 134.33.207.189/32 135.171.251.169/32 135.233.63.237/32 135.234.221.112/32 135.235.183.95/32 172.168.12.93/32 172.168.43.43/32 172.168.51.216/32 172.168.53.53/32 172.168.81.217/32 172.168.94.160/32 172.168.115.250/32 172.168.133.76/32 172.168.137.102/32 172.168.152.88/32 172.168.173.230/32 172.168.190.186/32 172.168.227.120/32 172.168.254.119/32 172.169.7.33/32 172.169.17.165/32 172.169.28.184/32 172.169.36.43/32 172.169.53.208/32 172.169.60.134/32 172.169.93.148/32 172.169.164.109/32 172.169.177.131/32 172.169.181.237/32 172.171.37.221/32 172.179.105.87/32 172.179.128.118/32 172.188.250.220/32 172.189.40.18/32 172.193.184.42/32 172.193.197.146/32 172.193.245.229/32 172.194.141.49/32 172.199.55.212/32 172.210.111.68/32 191.233.3.197/32 191.233.3.202/32 191.234.216.4/32 191.234.216.178/32 191.235.201.214/32 191.235.202.38/32 191.235.202.48/32\"],[\"naver\",36,\"110.93.146.32/29 110.93.150.21/32 110.93.150.22/31 110.93.150.24/29 110.93.150.32/27 110.93.150.64/26 110.93.150.128/26 110.93.150.192/28 110.93.150.208/29 110.93.150.216/30 110.93.150.220/32 114.111.32.21/32 114.111.32.22/31 114.111.32.24/29 114.111.32.32/27 114.111.32.64/26 114.111.32.128/26 114.111.32.192/28 114.111.32.208/29 114.111.32.216/30 114.111.32.220/32 125.209.235.167/32 125.209.235.168/29 125.209.235.176/29 125.209.235.184/31 125.209.235.186/32 211.249.46.21/32 211.249.46.22/31 211.249.46.24/29 211.249.46.32/27 211.249.46.64/26 211.249.46.128/26 211.249.46.192/28 211.249.46.208/29 211.249.46.216/30 211.249.46.220/32\"],[\"ccbot\",5,\"3.41.188.32/29 18.97.9.168/29 18.97.14.80/29 18.97.14.88/30 2600:1f28:365:8000::/56\"],[\"amazonbot\",524,\"3.81.253.213/32 3.89.170.186/32 3.89.176.255/32 3.90.73.206/32 3.91.138.117/32 3.92.253.216/32 3.93.98.99/32 3.93.211.16/32 3.93.253.174/32 3.94.40.182/32 3.94.46.239/32 3.94.156.104/32 3.94.157.25/32 3.94.199.128/32 3.208.47.73/32 3.208.146.193/32 3.208.156.9/32 3.208.224.218/32 3.209.156.113/32 3.209.174.110/32 3.210.29.96/32 3.210.114.189/32 3.210.223.61/32 3.211.105.134/32 3.211.181.86/32 3.212.86.97/32 3.212.205.90/32 3.212.219.113/32 3.213.46.222/32 3.213.85.234/32 3.213.106.226/32 3.213.213.161/32 3.214.176.44/32 3.215.59.93/32 3.215.221.125/32 3.216.13.10/32 3.216.86.144/32 3.216.227.216/32 3.217.82.254/32 3.217.171.106/32 3.217.190.160/32 3.217.211.204/32 3.218.35.239/32 3.218.103.254/32 3.219.80.71/32 3.219.81.66/32 3.220.70.171/32 3.220.148.166/32 3.221.50.71/32 3.221.156.96/32 3.221.222.168/32 3.221.244.28/32 3.222.85.38/32 3.222.190.107/32 3.223.61.36/32 3.223.134.5/32 3.223.181.32/32 3.223.245.78/32 3.224.104.67/32 3.224.191.210/32 3.224.205.25/32 3.224.215.150/32 3.224.220.101/32 3.225.9.97/32 3.225.12.172/32 3.225.45.252/32 3.226.34.98/32 3.226.106.93/32 3.226.115.242/32 3.227.180.70/32 3.228.111.48/32 3.228.140.40/32 3.229.2.217/32 3.229.95.193/32 3.229.164.203/32 3.230.54.110/32 3.230.69.161/32 3.230.224.6/32 3.231.193.38/32 3.232.39.98/32 3.232.82.72/32 3.232.102.111/32 3.235.215.92/32 18.204.89.56/32 18.204.152.114/32 18.205.91.101/32 18.205.127.11/32 18.205.173.53/32 18.205.213.231/32 18.206.47.187/32 18.207.79.144/32 18.207.89.138/32 18.208.11.93/32 18.209.137.234/32 18.209.201.119/32 18.210.58.238/32 18.211.39.188/32 18.211.148.239/32 18.211.242.14/32 18.213.27.222/32 18.213.70.100/32 18.213.102.186/32 18.213.191.165/32 18.213.240.226/32 18.214.124.6/32 18.214.138.148/32 18.214.186.220/32 18.214.238.178/32 18.214.251.19/32 18.215.24.66/32 18.215.49.176/32 18.215.77.19/32 18.215.112.101/32 18.232.11.247/32 18.232.12.157/32 18.232.36.1/32 18.233.24.238/32 18.235.81.246/32 18.235.158.19/32 23.20.178.124/32 23.21.119.232/32 23.21.148.226/32 23.21.175.228/32 23.21.179.27/32 23.21.179.120/32 23.21.204.95/32 23.21.207.129/32 23.21.210.40/32 23.21.225.190/32 23.21.227.240/32 23.21.228.180/32 23.21.250.48/32 23.22.35.162/32 23.22.59.87/32 23.22.105.143/32 23.22.146.41/32 23.23.99.55/32 23.23.103.31/32 23.23.104.107/32 23.23.137.202/32 23.23.169.144/32 23.23.180.225/32 23.23.212.212/32 23.23.213.182/32 23.23.214.190/32 23.23.224.159/32 34.192.67.98/32 34.192.125.239/32 34.193.2.57/32 34.194.14.255/32 34.194.95.99/32 34.194.165.45/32 34.194.226.74/32 34.194.233.48/32 34.195.60.66/32 34.195.248.30/32 34.196.6.199/32 34.196.114.170/32 34.196.237.236/32 34.197.28.78/32 34.199.252.22/32 34.200.133.183/32 34.202.88.37/32 34.202.210.13/32 34.203.111.15/32 34.204.150.196/32 34.205.163.103/32 34.205.170.13/32 34.206.193.60/32 34.206.212.24/32 34.206.249.188/32 34.224.9.144/32 34.224.132.215/32 34.225.24.180/32 34.225.87.80/32 34.225.138.57/32 34.225.243.131/32 34.226.56.197/32 34.226.89.140/32 34.227.156.153/32 34.227.234.246/32 34.230.124.21/32 34.231.45.47/32 34.231.77.232/32 34.231.118.144/32 34.231.130.193/32 34.231.156.59/32 34.231.181.240/32 34.232.103.129/32 34.232.249.216/32 34.233.114.237/32 34.233.171.240/32 34.233.219.155/32 34.234.121.216/32 34.234.197.175/32 34.234.200.207/32 34.234.206.30/32 34.235.173.180/32 34.235.239.240/32 34.236.41.241/32 34.236.89.150/32 34.236.91.13/32 34.236.135.14/32 34.236.185.101/32 34.236.189.117/32 34.238.45.183/32 34.239.85.139/32 34.239.197.197/32 35.153.86.200/32 35.153.218.211/32 35.168.238.50/32 35.169.102.85/32 35.169.119.108/32 35.169.240.53/32 35.170.205.140/32 35.171.117.160/32 35.171.141.42/32 35.171.173.150/32 35.172.91.0/32 35.172.125.172/32 35.173.18.61/32 35.173.38.202/32 35.173.88.80/32 35.174.141.243/32 35.174.150.32/32 35.174.253.85/32 44.193.102.198/32 44.193.115.232/32 44.194.134.53/32 44.194.139.149/32 44.195.50.71/32 44.195.145.102/32 44.196.118.6/32 44.197.76.210/32 44.198.154.81/32 44.205.74.196/32 44.205.120.22/32 44.205.180.155/32 44.205.192.249/32 44.206.65.8/32 44.206.93.215/32 44.206.213.217/32 44.207.69.106/32 44.207.207.36/32 44.207.252.58/32 44.208.193.63/32 44.208.220.225/32 44.208.223.68/32 44.209.35.147/32 44.209.80.115/32 44.209.89.189/32 44.209.187.99/32 44.210.204.255/32 44.210.213.220/32 44.212.106.171/32 44.212.131.50/32 44.212.145.46/32 44.212.232.231/32 44.213.36.21/32 44.213.202.136/32 44.214.19.8/32 44.214.224.199/32 44.215.61.66/32 44.215.168.29/32 44.215.210.112/32 44.215.231.15/32 44.215.235.20/32 44.215.239.33/32 44.216.172.204/32 44.217.177.142/32 44.217.255.167/32 44.218.6.93/32 44.218.79.142/32 44.218.170.184/32 44.219.74.122/32 44.220.2.97/32 44.221.37.41/32 44.221.105.234/32 44.221.180.179/32 44.221.227.90/32 44.222.9.101/32 44.223.115.10/32 44.223.116.149/32 44.223.116.180/32 44.223.193.255/32 44.223.232.55/32 50.16.72.185/32 50.16.216.166/32 50.16.247.74/32 50.16.248.61/32 50.17.193.48/32 50.19.78.178/32 50.19.79.213/32 50.19.102.70/32 50.19.221.48/32 52.0.41.164/32 52.0.63.151/32 52.0.105.244/32 52.0.218.219/32 52.1.75.30/32 52.1.106.130/32 52.1.157.90/32 52.2.4.213/32 52.2.11.133/32 52.2.58.41/32 52.2.63.204/32 52.2.83.227/32 52.2.191.202/32 52.3.26.180/32 52.3.102.51/32 52.3.104.214/32 52.3.127.170/32 52.3.155.146/32 52.3.156.186/32 52.4.76.156/32 52.4.128.0/32 52.4.213.199/32 52.4.229.9/32 52.4.238.8/32 52.5.232.250/32 52.5.233.62/32 52.5.242.243/32 52.6.5.24/32 52.6.89.179/32 52.6.97.88/32 52.6.232.201/32 52.7.13.143/32 52.7.33.248/32 52.20.88.157/32 52.20.98.185/32 52.21.26.34/32 52.21.50.209/32 52.21.62.139/32 52.22.64.232/32 52.22.87.224/32 52.23.112.144/32 52.44.148.203/32 52.44.174.136/32 52.44.229.124/32 52.45.15.233/32 52.45.29.57/32 52.45.77.169/32 52.45.92.83/32 52.45.194.165/32 52.54.15.103/32 52.54.95.127/32 52.54.157.23/32 52.54.249.218/32 52.55.208.70/32 52.70.123.241/32 52.70.138.176/32 52.70.209.13/32 52.70.240.171/32 52.71.46.142/32 52.71.203.206/32 52.71.216.196/32 52.71.218.25/32 52.73.6.26/32 52.73.142.41/32 52.200.54.136/32 52.200.58.199/32 52.200.93.170/32 52.200.142.199/32 52.200.251.20/32 52.201.9.130/32 52.201.155.215/32 52.202.52.82/32 52.202.233.37/32 52.203.65.83/32 52.203.68.145/32 52.203.152.231/32 52.203.237.170/32 52.204.37.237/32 52.204.71.8/32 52.204.81.148/32 52.204.89.12/32 52.204.174.139/32 52.204.253.129/32 52.205.113.104/32 52.205.141.124/32 52.205.222.214/32 52.207.47.227/32 54.80.73.122/32 54.80.185.200/32 54.81.191.5/32 54.83.23.103/32 54.83.56.1/32 54.83.180.239/32 54.83.240.58/32 54.84.93.8/32 54.84.102.81/32 54.84.147.79/32 54.84.161.62/32 54.84.169.196/32 54.84.250.51/32 54.85.7.119/32 54.85.109.140/32 54.85.126.86/32 54.86.59.155/32 54.87.62.248/32 54.87.95.7/32 54.88.84.219/32 54.89.90.224/32 54.90.8.255/32 54.90.244.132/32 54.91.122.193/32 54.92.171.106/32 54.144.42.14/32 54.144.185.255/32 54.145.82.217/32 54.146.67.173/32 54.147.80.137/32 54.147.136.146/32 54.147.182.90/32 54.147.238.89/32 54.152.30.242/32 54.152.163.42/32 54.156.55.147/32 54.156.124.2/32 54.156.234.172/32 54.156.248.117/32 54.157.84.74/32 54.157.99.244/32 54.158.139.192/32 54.159.18.27/32 54.159.98.248/32 54.161.238.223/32 54.162.69.192/32 54.163.136.244/32 54.163.169.168/32 54.164.106.236/32 54.166.104.83/32 54.166.126.132/32 54.166.181.246/32 54.167.32.123/32 54.167.81.78/32 54.174.244.224/32 54.197.82.195/32 54.197.102.71/32 54.197.114.76/32 54.197.178.107/32 54.198.33.233/32 54.204.12.115/32 54.204.62.163/32 54.205.205.14/32 54.209.6.230/32 54.209.100.30/32 54.210.152.179/32 54.210.155.69/32 54.211.195.14/32 54.221.203.24/32 54.225.81.20/32 54.225.98.148/32 54.225.148.123/32 54.225.181.161/32 54.225.199.17/32 54.226.117.47/32 54.235.125.129/32 54.235.158.162/32 54.235.172.96/32 54.235.172.108/32 54.235.191.179/32 54.236.227.238/32 54.243.63.52/32 75.101.156.93/32 98.80.89.155/32 98.80.130.239/32 98.82.38.120/32 98.82.39.241/32 98.82.40.168/32 98.82.59.253/32 98.82.63.147/32 98.82.66.172/32 98.82.70.65/32 98.82.88.135/32 98.82.107.102/32 98.82.214.73/32 98.83.8.142/32 98.83.10.183/32 98.83.72.38/32 98.83.94.113/32 98.83.101.133/32 98.83.177.42/32 98.83.178.66/32 98.83.226.125/32 98.84.60.17/32 98.84.70.201/32 98.84.131.195/32 98.84.184.80/32 98.84.200.43/32 100.24.149.244/32 100.24.167.60/32 100.25.120.246/32 100.27.153.9/32 100.28.44.58/32 100.28.49.152/32 100.28.57.133/32 100.28.118.16/32 100.28.133.214/32 100.28.204.82/32 100.29.34.97/32 100.29.48.32/32 100.29.63.24/32 100.29.107.38/32 100.29.128.75/32 100.29.155.89/32 100.29.160.53/32 100.29.164.142/32 100.29.164.178/32 100.51.173.237/32 107.20.25.33/32 107.20.181.148/32 107.20.224.184/32 107.20.255.194/32 107.22.208.39/32 107.23.62.75/32 184.72.84.154/32 184.72.95.195/32 184.73.35.182/32 184.73.47.24/32 184.73.68.20/32 184.73.167.217/32 184.73.195.18/32 184.73.239.35/32\"],[\"amzn-searchbot\",512,\"3.82.67.224/32 3.82.90.168/32 3.83.75.212/32 3.85.141.163/32 3.89.17.222/32 3.89.155.158/32 3.90.92.205/32 3.90.117.221/32 3.92.140.162/32 3.94.185.94/32 3.208.113.39/32 3.209.71.33/32 3.210.117.45/32 3.210.238.203/32 3.210.239.195/32 3.211.100.186/32 3.211.143.75/32 3.212.138.251/32 3.212.155.47/32 3.213.253.252/32 3.214.51.149/32 3.214.235.2/32 3.214.252.9/32 3.215.155.189/32 3.215.205.141/32 3.217.34.58/32 3.217.161.64/32 3.218.37.5/32 3.219.6.124/32 3.219.192.9/32 3.221.56.120/32 3.221.61.12/32 3.221.116.68/32 3.221.167.25/32 3.222.19.80/32 3.222.127.245/32 3.222.196.181/32 3.223.42.33/32 3.223.100.234/32 3.223.139.87/32 3.223.242.201/32 3.224.45.108/32 3.224.73.194/32 3.224.123.189/32 3.224.216.148/32 3.225.111.192/32 3.225.200.77/32 3.226.3.62/32 3.226.50.226/32 3.226.139.230/32 3.226.196.238/32 3.227.142.177/32 3.227.227.6/32 3.228.151.92/32 3.229.67.114/32 3.229.72.127/32 3.229.219.29/32 3.230.59.35/32 3.230.253.54/32 3.231.178.162/32 3.233.189.187/32 3.234.13.59/32 3.234.28.73/32 3.234.152.213/32 13.216.102.104/32 13.216.187.148/32 13.216.196.168/32 13.219.54.187/32 13.219.170.211/32 13.222.91.251/32 13.223.109.92/32 13.223.163.204/32 13.223.222.73/32 18.204.69.251/32 18.204.90.3/32 18.205.13.0/32 18.205.140.254/32 18.205.180.59/32 18.206.50.226/32 18.206.69.92/32 18.206.202.183/32 18.208.43.113/32 18.209.135.224/32 18.209.142.234/32 18.209.178.202/32 18.210.115.131/32 18.210.225.20/32 18.213.133.4/32 18.213.249.250/32 18.214.84.4/32 18.214.124.101/32 18.214.125.232/32 18.214.206.100/32 18.215.42.159/32 18.215.99.115/32 18.215.135.45/32 18.233.44.129/32 18.233.214.108/32 18.233.235.66/32 18.235.234.69/32 23.20.194.146/32 23.21.72.195/32 23.21.115.175/32 23.21.214.230/32 23.21.254.26/32 23.22.4.24/32 23.22.245.96/32 23.23.97.185/32 23.23.169.169/32 23.23.188.58/32 23.23.201.125/32 23.23.214.73/32 34.192.94.60/32 34.192.213.30/32 34.192.224.176/32 34.193.28.138/32 34.193.176.214/32 34.194.81.161/32 34.194.96.61/32 34.194.196.150/32 34.194.236.194/32 34.195.79.160/32 34.195.90.205/32 34.195.194.181/32 34.196.127.79/32 34.196.221.51/32 34.197.25.140/32 34.197.27.62/32 34.197.240.80/32 34.197.246.201/32 34.198.117.140/32 34.198.223.196/32 34.199.2.135/32 34.199.111.130/32 34.200.178.28/32 34.200.190.72/32 34.201.89.57/32 34.201.229.234/32 34.203.29.230/32 34.203.33.121/32 34.204.31.92/32 34.204.82.126/32 34.204.234.171/32 34.206.13.250/32 34.206.160.62/32 34.206.189.108/32 34.207.31.244/32 34.207.190.20/32 34.224.5.130/32 34.224.104.19/32 34.224.135.86/32 34.225.204.15/32 34.225.241.157/32 34.226.171.86/32 34.226.176.13/32 34.227.210.84/32 34.227.211.218/32 34.228.0.97/32 34.228.124.71/32 34.229.55.190/32 34.231.198.5/32 34.232.233.214/32 34.233.191.178/32 34.234.21.24/32 34.234.177.179/32 34.234.221.209/32 34.235.221.79/32 34.236.65.219/32 34.236.163.131/32 34.237.37.16/32 34.238.12.204/32 34.238.63.49/32 34.238.66.168/32 34.238.132.4/32 34.239.87.171/32 34.239.90.1/32 34.239.253.240/32 35.168.48.89/32 35.168.75.176/32 35.168.147.87/32 35.168.181.24/32 35.169.1.17/32 35.169.2.39/32 35.169.74.227/32 35.170.104.4/32 35.170.123.50/32 35.171.77.201/32 35.172.188.13/32 35.173.101.225/32 35.174.28.56/32 35.175.132.11/32 44.193.34.148/32 44.194.47.12/32 44.194.124.103/32 44.194.165.181/32 44.195.217.176/32 44.196.83.48/32 44.197.254.236/32 44.198.66.156/32 44.198.230.203/32 44.199.62.58/32 44.199.112.216/32 44.199.145.199/32 44.205.208.84/32 44.206.81.21/32 44.206.127.11/32 44.206.217.175/32 44.207.64.241/32 44.208.239.245/32 44.209.121.79/32 44.209.167.138/32 44.210.41.97/32 44.210.169.22/32 44.210.170.50/32 44.210.179.109/32 44.210.189.34/32 44.210.225.188/32 44.211.6.49/32 44.212.207.23/32 44.213.228.74/32 44.215.74.155/32 44.215.99.191/32 44.215.171.38/32 44.216.177.139/32 44.217.64.212/32 44.217.164.115/32 44.217.204.19/32 44.217.221.211/32 44.217.237.69/32 44.218.56.203/32 44.218.61.226/32 44.219.225.200/32 44.219.225.212/32 44.221.129.95/32 44.221.203.99/32 44.221.241.220/32 44.223.253.120/32 50.17.88.23/32 50.19.173.230/32 52.0.207.54/32 52.3.30.234/32 52.3.193.39/32 52.3.251.73/32 52.4.189.224/32 52.4.251.246/32 52.5.12.245/32 52.5.20.105/32 52.5.113.11/32 52.6.24.217/32 52.6.54.116/32 52.6.171.10/32 52.6.216.48/32 52.6.231.0/32 52.7.126.210/32 52.7.171.101/32 52.7.225.39/32 52.7.227.80/32 52.7.249.12/32 52.20.27.34/32 52.20.85.108/32 52.20.158.171/32 52.21.93.114/32 52.21.99.253/32 52.21.133.215/32 52.22.52.60/32 52.44.115.134/32 52.45.83.81/32 52.45.194.99/32 52.54.130.150/32 52.70.37.172/32 52.70.95.48/32 52.70.226.93/32 52.71.16.223/32 52.71.205.86/32 52.71.243.5/32 52.72.227.157/32 52.73.35.133/32 52.200.125.80/32 52.200.202.121/32 52.201.26.95/32 52.201.77.2/32 52.202.30.225/32 52.202.160.12/32 52.202.182.148/32 52.203.139.107/32 52.203.235.174/32 52.204.1.121/32 52.205.16.194/32 52.206.29.234/32 52.206.59.229/32 52.206.116.153/32 52.206.129.89/32 52.206.188.45/32 52.207.6.18/32 54.81.2.245/32 54.81.15.167/32 54.81.32.142/32 54.81.126.112/32 54.82.2.214/32 54.83.58.194/32 54.83.126.221/32 54.83.172.18/32 54.84.71.94/32 54.84.160.219/32 54.85.38.148/32 54.85.95.196/32 54.87.255.90/32 54.88.236.97/32 54.89.16.186/32 54.89.45.9/32 54.89.69.250/32 54.89.70.93/32 54.90.18.3/32 54.90.28.43/32 54.90.227.223/32 54.92.148.34/32 54.145.34.70/32 54.145.161.111/32 54.146.71.85/32 54.147.229.64/32 54.157.89.253/32 54.157.138.252/32 54.157.208.183/32 54.158.133.188/32 54.159.237.70/32 54.161.25.53/32 54.161.157.185/32 54.162.54.187/32 54.163.22.228/32 54.163.123.236/32 54.165.95.216/32 54.165.171.73/32 54.165.202.67/32 54.166.24.13/32 54.166.70.223/32 54.167.5.166/32 54.167.94.112/32 54.167.133.42/32 54.167.188.181/32 54.172.92.66/32 54.172.176.34/32 54.173.160.86/32 54.173.161.122/32 54.174.161.242/32 54.204.10.196/32 54.204.159.166/32 54.204.189.191/32 54.205.6.162/32 54.205.7.250/32 54.205.137.236/32 54.209.33.199/32 54.209.59.28/32 54.209.139.3/32 54.210.16.158/32 54.210.51.122/32 54.224.159.224/32 54.225.220.226/32 54.226.54.148/32 54.227.95.204/32 54.227.122.71/32 54.234.109.91/32 54.234.227.173/32 54.235.183.179/32 54.235.187.99/32 54.236.146.97/32 54.236.251.98/32 54.237.229.245/32 54.242.155.65/32 54.243.78.23/32 54.243.119.155/32 54.243.128.188/32 54.243.172.250/32 54.243.185.76/32 72.44.45.175/32 75.101.144.251/32 98.80.83.102/32 98.82.61.199/32 98.82.68.7/32 98.82.238.39/32 98.83.194.21/32 98.84.86.216/32 98.84.185.30/32 98.84.242.117/32 98.85.153.239/32 98.85.191.237/32 98.86.33.14/32 98.86.38.110/32 98.86.69.65/32 98.86.101.20/32 98.86.133.40/32 98.86.217.46/32 98.87.203.235/32 98.87.218.210/32 98.88.3.219/32 98.88.4.160/32 98.88.43.210/32 98.88.67.17/32 98.88.114.29/32 98.88.146.174/32 98.88.186.79/32 98.88.234.184/32 98.88.240.41/32 98.89.74.239/32 98.89.89.208/32 98.89.110.216/32 98.89.176.131/32 98.89.191.68/32 98.89.198.186/32 98.89.238.137/32 98.89.254.223/32 98.89.255.185/32 98.90.1.201/32 98.90.53.3/32 98.90.53.72/32 98.90.93.167/32 98.90.129.48/32 98.90.132.132/32 98.90.144.220/32 98.90.155.195/32 98.90.166.177/32 98.90.171.206/32 98.90.212.161/32 98.91.3.186/32 98.91.81.246/32 98.91.91.18/32 98.91.104.211/32 98.91.120.100/32 98.91.142.137/32 98.91.147.104/32 98.91.150.214/32 98.91.160.54/32 98.94.126.135/32 98.94.137.118/32 98.94.149.8/32 98.94.158.230/32 98.94.164.245/32 98.94.174.49/32 98.94.174.228/32 98.94.182.242/32 98.94.188.12/32 98.94.193.28/32 98.94.196.171/32 98.94.202.176/32 98.94.203.213/32 98.94.208.188/32 98.94.209.71/32 98.94.216.122/32 98.94.225.199/32 98.94.228.253/32 98.94.237.222/32 98.94.246.215/32 98.94.252.84/32 98.94.253.137/32 98.95.1.231/32 98.95.7.71/32 98.95.20.69/32 98.95.23.214/32 98.95.23.228/32 98.95.34.178/32 98.95.37.200/32 98.95.38.161/32 98.95.39.39/32 98.95.44.247/32 98.95.49.54/32 98.95.55.232/32 98.95.56.98/32 98.95.56.240/32 98.95.62.182/32 98.95.65.140/32 98.95.74.218/32 98.95.89.44/32 98.95.91.59/32 98.95.100.253/32 98.95.104.207/32 98.95.106.159/32 98.95.110.94/32 98.95.120.52/32 98.95.126.63/32 98.95.129.148/32 98.95.130.0/32 98.95.145.11/32 98.95.148.56/32 98.95.150.125/32 98.95.156.127/32 98.95.161.76/32 98.95.161.103/32 98.95.162.121/32 98.95.174.52/32 98.95.175.92/32 100.24.190.202/32 100.25.17.231/32 100.25.30.152/32 100.25.127.167/32 100.25.153.201/32 100.26.122.24/32 100.27.85.243/32 100.28.152.127/32 100.29.59.194/32 100.29.157.182/32 100.48.0.143/32 107.20.21.185/32 107.20.124.65/32 107.20.132.237/32 107.20.164.28/32 107.20.195.185/32 107.21.9.54/32 107.21.62.197/32 107.22.145.162/32 107.23.25.176/32 174.129.228.153/32 184.72.137.83/32 184.73.154.145/32\"],[\"mistral-index\",2,\"20.240.192.194/32 135.225.57.92/32\"],[\"mistral-user\",4,\"20.240.160.1/32 20.240.160.161/32 20.240.194.83/32 51.12.243.114/32\"],[\"meta\",27,\"31.13.24.0/21 31.13.64.0/18 45.64.40.0/22 57.141.0.0/19 57.141.32.0/22 57.144.0.0/14 66.220.144.0/20 69.63.176.0/20 69.171.224.0/19 74.119.76.0/22 103.4.96.0/22 129.134.0.0/16 147.75.208.0/20 157.240.0.0/16 163.70.128.0/17 163.77.128.0/17 173.252.64.0/18 179.60.192.0/22 185.60.216.0/22 185.89.216.0/22 204.15.20.0/22 2401:db00::/32 2620:0:1c00::/40 2a03:2880::/31 2a03:2887:ff2c::/47 2a03:83e1::/32 2a03:83e2::/31\"],[\"telegram\",14,\"91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24 2001:67c:4e8::/48 2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32\"],[\"discord\",20,\"34.73.62.161/32 34.74.100.84/32 34.74.113.139/32 34.75.19.245/32 34.138.20.118/32 34.138.218.50/32 34.139.115.226/32 34.148.171.212/32 35.190.130.193/32 35.196.132.85/32 35.227.34.53/32 35.227.62.178/32 35.231.24.24/32 35.231.179.220/32 35.237.4.214/32 35.237.58.227/32 35.237.169.55/32 35.243.226.206/32 104.196.23.152/32 104.196.222.45/32\"]],\"src\":{\"googlebot\":\"https://developers.google.com/static/crawling/ipranges/common-crawlers.json\",\"google-special\":\"https://developers.google.com/static/crawling/ipranges/special-crawlers.json\",\"google-fetchers\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json\",\"google-agents\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json\",\"bingbot\":\"https://www.bing.com/toolbox/bingbot.json\",\"applebot\":\"https://search.developer.apple.com/applebot.json\",\"gptbot\":\"https://openai.com/gptbot.json\",\"oai-searchbot\":\"https://openai.com/searchbot.json\",\"chatgpt-user\":\"https://openai.com/chatgpt-user.json\",\"oai-adsbot\":\"https://openai.com/adsbot.json\",\"anthropic\":\"https://claude.com/crawling/bots.json\",\"perplexitybot\":\"https://www.perplexity.ai/perplexitybot.json\",\"perplexity-user\":\"https://www.perplexity.ai/perplexity-user.json\",\"duckduckbot\":\"https://duckduckgo.com/duckduckbot.json\",\"naver\":\"https://searchadvisor.naver.com/doc/naverbot.json\",\"ccbot\":\"https://index.commoncrawl.org/ccbot.json\",\"amazonbot\":\"https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json\",\"amzn-searchbot\":\"https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json\",\"mistral-index\":\"https://mistral.ai/mistralai-index-ips.json\",\"mistral-user\":\"https://mistral.ai/mistralai-user-ips.json\",\"telegram\":\"https://core.telegram.org/resources/cidr.txt\",\"discord\":\"https://cdn.discordapp.com/ipranges/discord.json\"},\"asked\":[\"google-fetchers\",\"google-agents\",\"chatgpt-user\",\"perplexity-user\",\"mistral-user\"],\"dns\":[[\"googlebot.com\",\"googlebot\",\"\"],[\"google.com\",\"google-fetchers\",\"google-proxy-\"],[\"google.com\",\"google-special\",\"rate-limited-proxy-\"],[\"search.msn.com\",\"bingbot\",\"\"],[\"applebot.apple.com\",\"applebot\",\"\"],[\"web.naver.com\",\"naver\",\"\"],[\"crawl.commoncrawl.org\",\"ccbot\",\"\"],[\"yandex.ru\",\"yandex\",\"\"],[\"yandex.net\",\"yandex\",\"\"],[\"yandex.com\",\"yandex\",\"\"]],\"rented\":[\"amazonaws.com\",\"amazonaws.com.cn\",\"compute.internal\",\"ec2.internal\",\"googleusercontent.com\",\"1e100.net\",\"azure.com\",\"cloudapp.net\",\"linode.com\",\"linodeusercontent.com\",\"vultr.com\",\"vultrusercontent.com\",\"choopa.net\",\"digitalocean.com\",\"digitaloceanspaces.com\",\"ondigitalocean.app\",\"ovh.net\",\"ovh.com\",\"your-server.de\",\"oraclecloud.com\",\"oraclevcn.com\",\"hwclouds-dns.com\",\"myhuaweicloud.com\",\"aliyuncs.com\",\"contaboserver.net\",\"contabo.net\",\"scw.cloud\",\"online.net\",\"poneytelecom.eu\",\"softlayer.com\",\"secureserver.net\",\"hostwindsdns.com\",\"colocrossing.com\",\"kimsufi.com\",\"ovh.ca\",\"leaseweb.com\",\"leaseweb.net\",\"scaleway.com\",\"onlinehome-server.com\",\"onlinehome-server.info\",\"hetzner.com\",\"hetzner.de\",\"hetzner.cloud\",\"comcast.net\",\"rr.com\",\"verizon.net\",\"sbcglobal.net\",\"cox.net\",\"charter.com\",\"t-ipconnect.de\",\"t-dialin.net\",\"kornet.net\",\"bbtec.net\",\"hinet.net\",\"btcentralplus.com\",\"virginm.net\",\"proxad.net\",\"wanadoo.fr\",\"uk.com\",\"us.com\",\"eu.com\",\"de.com\",\"gb.net\",\"uk.net\",\"se.net\",\"br.com\",\"cn.com\",\"jpn.com\",\"sa.com\",\"za.com\",\"ru.com\",\"co.com\",\"eu.org\",\"cloudfront.net\",\"akamaitechnologies.com\",\"akamaiedge.net\",\"fastly.net\",\"cloudflare.com\",\"cloudflare.net\",\"azureedge.net\",\"duckdns.org\",\"no-ip.com\",\"no-ip.org\",\"no-ip.biz\",\"no-ip.info\",\"noip.com\",\"ddns.net\",\"dyndns.org\",\"dyndns.com\",\"dyn.com\",\"dynu.com\",\"dynu.net\",\"hopto.org\",\"zapto.org\",\"sytes.net\",\"myftp.org\",\"servehttp.com\",\"afraid.org\",\"mooo.com\",\"changeip.com\",\"ddnss.de\",\"nip.io\",\"sslip.io\",\"xip.io\",\"traefik.me\",\"ngrok.io\",\"ngrok.app\",\"ngrok-free.app\",\"trycloudflare.com\",\"loca.lt\",\"serveo.net\",\"dynv6.net\",\"freeddns.org\"],\"sld\":[\"ac\",\"co\",\"com\",\"edu\",\"gov\",\"mil\",\"net\",\"org\"],\"sldcc\":{\"ad\":\"jp vn\",\"biz\":\"az bb cy et fj gh id in ki ls mv mw my ni nr pk pl pr ss tj tr tt ua vn zm\",\"ed\":\"ao ci cr jp\",\"es\":\"kr\",\"go\":\"ci cr id it jp ke kr th tj tz ug\",\"gob\":\"ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve\",\"gouv\":\"ci fr ht km ml sn\",\"gr\":\"it jp\",\"hs\":\"kr\",\"info\":\"az bb bd bj bo ec eg et fj gu ht hu in ke ki la ls ml mv nf ni nr pl pr ro sd tn tr tt tz ve vn zm\",\"int\":\"ar az bo ci cv in la lk mv mw ni pt tj ve vn\",\"kg\":\"kr\",\"lg\":\"jp ua\",\"ltd\":\"cy gi lk uk\",\"me\":\"bw eg in it ke kr so ss tz uk us\",\"ms\":\"it kr us\",\"ne\":\"jp ke kr tz ug us\",\"nhs\":\"uk\",\"nom\":\"ag co es fr io km mg nc ni pa pe pl ro tm ve za\",\"or\":\"at bi ci cr id it jp ke kr mu th tz ug us\",\"pe\":\"ca it kr\",\"plc\":\"ly uk\",\"police\":\"uk\",\"pp\":\"az se ua\",\"re\":\"it kr no\",\"sc\":\"cn ke kr ls tz ug us\",\"sch\":\"ae bd id ir jo lk ly ng qa sa ss uk zm\"}}");
/** Date of the built-in crawler snapshot (YYYY-MM-DD). */
export const CRAWLER_SNAPSHOT = CRAWLER_SPEC.date;
const CRAWLER_IDS = CRAWLER_SPEC.ops.map((row) => row[0]);
// Operators that fetch what a person asks them to, at that moment (see _mayAct).
const CRAWLER_ASKED = new Set(CRAWLER_SPEC.asked);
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

// ---- Throw-away mailbox providers ------------------------------------------------------------------------------------
// The names are the rule server's (`GET /v1/lists/disposable_domains.txt`, one host name a line). The rules document says
// which list is current: `disposable_sha`, the first 20 hex digits of its SHA-256. The text is fetched when that changes
// and used only if it is that text. Read by isDisposable() and signupRisk(), never by the middleware.
const MAIL_LIST_PATH = '/v1/lists/disposable_domains.txt';
const MAIL_LIST_RETRY_MS = 600_000;
const MAIL_LIST_SHA_RX = /^[0-9a-f]{20}$/;
const MAIL_LIST_HOST_RX = /^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){1,8}$/;
const MAIL_LIST_MAX = 50000;

/** The host names of a mail list, or null when the text is not the one `sha` names. */
function readMailList(text, sha) {
  if (crypto.createHash('sha256').update(text).digest('hex').slice(0, 20) !== sha) return null;
  const hosts = new Set();
  for (const line of text.split('\n')) {
    const h = line.trim().toLowerCase();
    if (h.length <= 253 && MAIL_LIST_HOST_RX.test(h) && hosts.size < MAIL_LIST_MAX) hosts.add(h);
  }
  return hosts;
}

function compileLists(doc = {}) {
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
const REFRESH_MIN_S = 15;
const REFRESH_MAX_S = 300;
const USAGE_EVERY_MS = 300_000;
const USAGE_MAX_HOSTS = 64;
const EVENT_RESERVE = 5;               // of the 20 automatic reports in a burst, kept for a replayed canary
const OFF_WORDS = ['off', '0', 'false', 'no'];
// A REDME_SHIELD_* name that is none of these does nothing: said once, so that nobody relies on a misspelt setting, or on one of
// another edition. The names of all engines are here (one .env often serves several), the same in each (tests/test_settings.mjs).
const SETTINGS = new Set((
  'ALLOW_IPS ALLOW_PATHS BACKGROUND BURST BYPASS_TOKEN CACHE CLIENT_IP_HEADER CONFIG CRAWLERS CRAWLERS_EXCLUDE ' +
  'CRAWLERS_FILE CRAWLER_CIDRS CRAWLER_DNS CRAWLER_DOMAINS DECOY_NOTICE DISABLED HEADLESS_UA KEY_ID LISTS_MAX_STALE_MS ' +
  'MASK_IPS MIRAGE MODE NEVER_PATHS PATH POLICY PRESET QUARANTINE_ESCALATE QUARANTINE_SCOPE QUARANTINE_WIDEN QUIET ' +
  'REQUIRE_SIGNED_LISTS SBOM SCANNER_UA SECRET SEED STATE_DIR STATE_MAX STORE TELEMETRY_PATHS TEST_TOKEN TRUSTED_PROXIES ' +
  'TRUST_PROXY TRUST_PROXY_HOPS URL USAGE'
).split(' '));
function unknownSettings(env) {
  try {
    return Object.keys(env).filter((k) => /^REDME_SHIELD_[A-Za-z0-9_]{1,40}$/.test(k) && !SETTINGS.has(k.slice(13))
      && k !== 'REDME_SHIELD_DLP' && k !== 'REDME_SHIELD_MAZE'
      && !['', ...OFF_WORDS].includes(String(env[k]).trim().toLowerCase())).sort().slice(0, 10);
  } catch { return []; }   // a notice never keeps an application from starting
}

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
    this._mail = { hosts: new Set(), sha: '', want: '', next: -Infinity }; // see readMailList
    this._quarantine = new Map();
    this._quarantineScoped = new Map();
    this._qSub = new Map();
    this._qSub56 = new Map();      // live /64 entries per IPv6 /56 (what `_qSub` is for the /48 and the IPv4 /24)
    this._qWide = new Map();       // quarantines of a whole /56 or /48 (see quarantineWide), name -> end time
    this._qWideSwept = -Infinity;
    this._qWideLogged = -Infinity;
    this._qEvicted = 0;
    this._qEvictLogged = -Infinity;
    this._qSwept = -Infinity;
    this._pendingProbes = new Map();
    this._reconProbes = 0;         // how many of them are `recon_404`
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
    this._c = { requests: 0, passed: 0, blocked: 0, deceived: 0, wouldBlock: 0, likelyLegit: 0, protectedHits: 0, allowlisted: 0, tests: 0, droppedEvents: 0, droppedProbes: 0, sampleN: 0 };
    this._byRule = { canary: 0, quarantine: 0, blocklist: 0, ua: 0, decoy: 0 };
    this._wouldByRule = { canary: 0, quarantine: 0, blocklist: 0, ua: 0, decoy: 0 };
    this._topPaths = new Map();
    this._samples = new Float64Array(512);
    this._warned = new Set();
    this._proxySeen = new Map();
    const rawSbom = String(process.env.REDME_SHIELD_SBOM || '1').trim().toLowerCase();
    this._sbomEnabled = !['0', 'false', 'off', 'no'].includes(rawSbom);
    // Signed policy. REDME_SHIELD_POLICY=off ignores plan and policy altogether; REDME_SHIELD_USAGE=0 sends no request totals.
    const isOff = (v, env) => OFF_WORDS.includes(String(v ?? process.env[env] ?? '').trim().toLowerCase());
    const policyOn = this.cloudEnabled && !isOff(opts.policy, 'REDME_SHIELD_POLICY');
    // Settings of the commercial engine do nothing here. Said once, so that nobody believes a feature is on.
    const other = ['REDME_SHIELD_DLP', 'REDME_SHIELD_MAZE'].filter((k) => !['', ...OFF_WORDS].includes(String(process.env[k] ?? '').trim().toLowerCase()));
    for (const k of ['dlp', 'dlpEnv', 'dlpEnvSwap', 'dlpAllowPaths', 'dlpLimits', 'dlpContentTypes', 'maze', 'mazeLimits', 'fleet', 'chain', 'tailored']) {
      if (opts[k] && !['', ...OFF_WORDS].includes(String(opts[k]).trim().toLowerCase())) other.push(k);
    }
    if (other.length) this._log('warn', 'pro_engine', `${other.join(', ')} is set, but this is the open-source engine, which does not have that feature. It is part of the Redme Shield Pro engine (Pro and Ultra plans): run \`npx redme-shield init\` to install it.`);
    this._pol = { on: policyOn, enabled: new Set(), rev: null, seq: null, okAt: 0, confirmable: false, ent: null, applied: [], rejected: {}, refreshMs: 0 };
    const caps = [];
    if (policyOn) {
      caps.push(POLICY_CAP);
      for (const name of Object.keys(POLICY_SECTIONS)) if (POLICY_SECTIONS[name].enabled(this)) { this._pol.enabled.add(name); caps.push(POLICY_SECTIONS[name].cap); }
    }
    const usageOn = this.cloudEnabled && !isOff(opts.usage === false ? 'off' : opts.usage === true ? '' : opts.usage, 'REDME_SHIELD_USAGE');
    if (usageOn) caps.push(USAGE_CAP);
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
    const unknown = unknownSettings(process.env);
    if (unknown.length) this._log('warn', 'setting_unknown', `${unknown.join(', ')} ${unknown.length > 1 ? 'are' : 'is'} set, but this engine has no such setting, so it does nothing. Check the spelling, and which edition and version the setting belongs to.`);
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
    const nonce = this._h(`n|${ip}|${path}`).slice(0, 12);
    if (ip) {
      if (this._issued.size >= 4096) this._issued.delete(this._issued.keys().next().value);
      this._issued.set(nonce, ip);
    }
    return `${this._pfxU}${nonce}${this._h(`m|${nonce}`).slice(0, 20)}`;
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
  // followed by one more:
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
        return { nonce: hit, where: sentByBrowser(headers, basic) || (basic && readerProgram(headers)) ? 'browser' : 'credential' };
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
    let evicted = 0;
    for (const k of map.keys()) {
      if (drop-- <= 0) break;
      this._qDelete(map, k);
      evicted++;
    }
    if (evicted > 0) {
      const table = map === this._quarantine ? 'ips' : map === this._qWide ? 'wide' : 'scoped';
      this._qEvicted += evicted;
      if (now - this._qEvictLogged >= 300_000) {
        this._qEvictLogged = now;
        this._warned.delete('quarantine_evicted');
        this._log('warn', 'quarantine_evicted', `Quarantine table (${table}) reached its capacity (${cap}); ${evicted} live entries were evicted to keep memory bounded.`);
        this._notify({ type: 'quarantine_evicted', count: evicted, table });
      }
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
  _ipRule(cip, scope) {
    if (!cip || isProtectedIp(cip)) {
      return scope && !isProtectedIp(scope) && this._lists.block.has(scope) ? 'blocklist' : '';
    }
    if (this._quarantine.size || this._qWide.size || (scope && this._quarantineScoped.size)) {
      const name = quarantineKey(cip);
      if (this._qHeld(name)) return 'quarantine';
      if (scope && this._quarantineScoped.size && this._qHit(this._quarantineScoped, `${name}|${quarantineKey(scope)}`)) return 'quarantine';
    }
    if (this._lists.block.has(cip)) return 'blocklist';
    if (scope && !isProtectedIp(scope) && this._lists.block.has(scope)) return 'blocklist';
    return '';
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

  _renderDecoy(kind, ip, path) {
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

  // Is `who.ip` the client's own address for certain (see HANDED_ON_HEADERS)?
  _ownAddress(headers, who, peerRaw) {
    if (!who.ip || who.scope) return false;
    const has = (n) => headers[n] !== undefined;
    if (!HANDED_ON_HEADERS.some(has) && !CDN_MARKER_HEADERS.some(has) && !(this.clientIpHeader && has(this.clientIpHeader))) return true;
    if (!this._explicitProxy || who.ip === cleanIp(peerRaw)) return false;
    const named = this.clientIpHeader;
    const known = (n) => n === named || (n === 'cdn-loop' && CDN_MARKER_HEADERS.includes(named) && !String(headers[n]).includes(',')) || (n === 'cf-ray' && named === 'cf-connecting-ip');
    if (has('via') || CDN_MARKER_HEADERS.some((n) => has(n) && !known(n))) return false;
    const v = headers[named || 'x-forwarded-for'];
    const only = Array.isArray(v) ? v.join(',') : String(v ?? '');
    return only.length <= 64 && !only.includes(',') && cleanIp(only) === who.ip;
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

  // The id of the operator when this address belongs to one that fetches what people ask for, '' otherwise.
  _askedBy(ip) {
    const id = this._crw.on && ip ? this._crawlerOf(ip, false) : '';
    return id && CRAWLER_ASKED.has(id) ? id : '';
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
    // One exception: an operator that fetches whatever a person asks for (CRAWLER_ASKED) says nothing about who asked.
    // Its address is never quarantined, but this one request gets the decoy it asked for, or the refusal a replayed
    // canary leads to.
    if (this._crw.on && ip) {
      const crawler = this._crawlerOf(ip);
      if (crawler && !(CRAWLER_ASKED.has(crawler) && (rule === 'decoy' || rule === 'canary'))) {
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
    const tag = canary.nonce.charAt(12);
    // A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
    const planted = tag === 't' ? `planted:${canary.nonce.slice(13) || '?'}` : '';
    if (this._askedBy(ip)) narrow = true;
    if (canary.where === 'credential') {
      if (this._quarantineIp(ip, Math.min(this.quarantineTtlMs * 2, 86_400_000), qScope)) this._seen('quarantine', ip, pl, 'canary');
      this._seen('canary_trip', ip, pl, planted || (issued ? `issued to ${this._maskIps ? 'a requester' : issued}` : 'canary'));
      // `kind: "planted"`: a canary the operator planted (its label stays here: it is in the local event only).
      this._autoEvent('canary_trip', ip, { path: shapePath(pl, this._pathWords), ua: ua.slice(0, 160), narrow, ...(tag === 't' ? { kind: 'planted' } : {}) });
    } else {
      // Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
      this._cv.canarySeen++;
      this._seen('canary_seen', ip, pl, planted ? `${canary.where} (${planted})` : canary.where);
      if (canary.where === 'browser') {
        // A canary in a credential header of a request a browser assembled: reported with that mark.
        if (this.cloudEnabled) {
          const sig = headerShape(headers);
          this._autoEvent('canary_seen', ip, { path: shapePath(pl, this._pathWords), where: 'browser', ua: ua.slice(0, 160), narrow: true, browser: true, ...(tag === 't' ? { kind: 'planted' } : {}), ...(sig ? { hdr_sig: sig } : {}) });
        }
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
  // other mailboxes from the same IPv4 /24 or IPv6 /64 within 24 hours).
  // `injection_payload` (an expression such as {{7*7}} in a name) and `disposable_mailbox` (see isDisposable) are notes:
  // `review`, never part of `high`.
  // Two reasons of different families (the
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

  // Is this the address of a throw-away mailbox? The names come from the rule server, so without a paired workspace, and
  // until the first rule update, the answer is false. Advice for your own code: nothing is blocked. Never throws.
  isDisposable(email) {
    try {
      const hosts = this._mail.hosts;
      if (this.disabled || !hosts.size || !email || String(email).length > MAX_EMAIL * 4) return false;
      const canon = canonicalEmail(email);
      const parts = canon.slice(canon.lastIndexOf('@') + 1).split('.').slice(-8);
      if (canon.indexOf('@') < 0) return false;
      for (let i = 0; i < parts.length - 1; i++) if (hosts.has(parts.slice(i).join('.'))) return true;
    } catch { /* not an address */ }
    return false;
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
    const payload = [...fields, local].some(signupPayload);
    const found = [['timestamped_mailbox', fresh], ['timestamped_mailbox_old', old], ['counter_echo', echo], ['counter_shared', shared], ['test_wording', wording], ['address_burst', burst], ['injection_payload', payload], ['disposable_mailbox', this.isDisposable(email)]];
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
  decideRequest({ method = 'GET', path = '/', query = '', host = '', clientIp = '', clientScope = '', headers = {}, req = null, _stream = false, _long = false } = {}) {
    if (this.disabled) return null;
    const c = this._c;
    const sample = (c.requests++ & 31) === 0;
    const t0 = sample ? process.hrtime.bigint() : 0n;
    let dec = null;
    try {
      dec = this._decide(method, path, query, host, clientIp, clientScope, headers || {}, req, _stream === true, _long === true);
    } finally {
      if (sample) this._samples[c.sampleN++ & 511] = Number(process.hrtime.bigint() - t0) / 1000;
    }
    return dec;
  }

  _decide(method, path, query, host, clientIp, clientScope, headers, req, stream = false, long = false) {
    let pl = String(path || '/');
    if (pl.length > MAX_PATH) { pl = pl.slice(0, MAX_PATH); long = true; }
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
    let narrow = Boolean(qScope) && qScope !== ip;
    const canary = this._findCanary(headers, q, pl);
    if (canary && this._canaryUsed(canary, ip, scope, qScope, narrow, pl, q, ua, headers, req, test)) {
      this._count('canary', pl, headers, test, enforce);
      if (enforce) { if (!test) this._c.blocked++; return this._forbidden; }
    }

    // 2. Local quarantine and the paired blocklist.
    const ipRule = this._ipRule(ip, qScope);
    if (ipRule && this._mayAct(ipRule, ip, scope, pl, req, test)) {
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

    // 4. Mirage decoys.
    if (this.mirageMode !== 'off') {
      let kind = this.extraDecoys.get(pl);
      if (!kind) kind = this._lists.dynamicDecoys.get(pl) || (hasOwn(EDGE_DECOYS, pl) ? EDGE_DECOYS[pl] : undefined);
      const exactDecoy = Boolean(kind);
      if (!kind) {
        const prefs = this._lists.dynamicPrefixes;
        for (let i = 0; i < prefs.length; i++) if (pl.startsWith(prefs[i])) { kind = 'env'; break; }
      }
      if (!kind && this._neverPaths) {
        kind = neverPath(pl);
        // An upload names a file of the sender's own.
        if (kind && (!/^(?:get|head|post)$/i.test(method || 'GET') || NEVER_PREVIEW_RX.test(ua) || chosenByOthers(headers))) kind = '';
      }
      if (kind && this._mayAct('decoy', ip, scope, pl, req, test)) {
        const deceive = this.mirageMode === 'deceive';
        if (!test) {
          // A request a browser (or a mail program, a chat preview) assembled does not prove who wanted the file: a page on another site, or a post on
          // this one, can make a visitor's browser ask for any path (an image link is enough). Such a request gets
          // the decoy and is reported, and nobody is quarantined for it.
          const viaBrowser = chosenByOthers(headers);
          // The same goes for a service that fetches what people ask it to: nobody is quarantined for that either.
          const askedBy = viaBrowser ? '' : this._askedBy(ip);
          this._seen('decoy_hit', ip, pl, viaBrowser ? `${kind} (browser)` : askedBy ? `${kind} (${askedBy})` : kind);
          if (askedBy) narrow = true;
          if (viaBrowser) this._cv.decoyBrowser++;
          else if (!askedBy && this._quarantineIp(ip, this.quarantineTtlMs, qScope)) this._seen('quarantine', ip, pl, 'decoy');
          // The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of
          // the path is whatever the caller asked for, so it is shaped like every other reported path.
          const shown = exactDecoy ? pl.slice(0, 120) : shapePath(pl, this._pathWords);
          const sig = this.cloudEnabled ? headerShape(headers) : '';
          this._autoEvent('decoy_hit', ip, { path: shown, kind, ua: ua.slice(0, 160), narrow: narrow || viaBrowser, ...(viaBrowser ? { browser: true } : {}), ...(sig ? { hdr_sig: sig } : {}) });
          this._recordProbe('decoy_hit', method, host, pl, q, 200, ip, ua, sig);
        }
        this._count('decoy', pl, headers, test, deceive);
        if (deceive) { if (!test) this._c.deceived++; return this._renderDecoy(kind, ip, pl); }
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
        const dec = this.decideRequest({ method: req.method, path: pathname, query: qStr, host, clientIp: who.ip, clientScope: who.scope, headers, req, _stream: true, _long: long });
        if (dec) {
          const h = dec.headers;
          if (h) for (const k in h) res.setHeader(k, h[k]);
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
        if (this.cloudEnabled || this._burst !== 'off') {
          res.on('finish', () => {
            const sc = res.statusCode;
            if (sc !== 404 && sc !== 401) return;
            this._noteStatus(sc, who.ip, who.scope, pathname, chosenByOthers(headers));
            if (sc === 404 && this.cloudEnabled) {
              const own = this._ownAddress(headers, who, req.socket?.remoteAddress || '');
              const sig = headerShape(headers);
              this._recordProbe('recon_404', req.method, host, pathname, qStr, 404, who.ip, String(headers['user-agent'] || ''), own ? `${sig}${sig && '|'}ip:own` : sig);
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
        // A successful HTTP upgrade is not a page in which a decoy can be served. Anything other than a
        // refusal therefore passes; the application still decides whether to accept the protocol and its credentials.
      } catch { /* fail open, exactly as the request middleware */ }
      return next(req, socket, head);
    };
  }

  // The words a report holds about the headers of a request: for tests.
  _headerShape(headers) { return headerShape(headers); }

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
      quarantine: { ips: this._quarantine.size, scoped: this._quarantineScoped.size, ttlMs: this.quarantineTtlMs, evictions: this._qEvicted },
      quarantineWide: this._quarantineWideStats(now),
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
        droppedProbes: this._c.droppedProbes,
        mailList: this._mail.hosts.size,
        policy: this._policyStats(),
        usage: { enabled: this._use.on, reports: this._use.sent },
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

  // Room for one more report in the queue (256 lines). When it is full, reports of unknown paths (`recon_404`) keep a
  // quarter of it and the rest keeps three quarters: a flood of one kind never pushes the other one out. A report of
  // the kind that is over its part is dropped; otherwise it takes the place of the oldest one of the other kind.
  _probeRoom(stage) {
    const recon = stage === 'recon_404';
    if (this._pendingProbes.size >= 256) {
      this._c.droppedProbes++;
      if (recon ? this._reconProbes >= 64 : this._reconProbes <= 64) return false;
      for (const [k, v] of this._pendingProbes) {
        if ((v.stage === 'recon_404') === recon) continue;
        this._pendingProbes.delete(k);
        if (!recon) this._reconProbes--;
        break;
      }
    }
    if (recon) this._reconProbes++;
    return true;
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
    if (!this._probeRoom(stage)) return;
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
  async _signedCall(method, path, bodyStr = '', etag = '', { probe = false, caps = false, aux = false, text = false } = {}) {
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
        const sigBuf = Buffer.from(sig304, 'utf8'), wantBuf = Buffer.from(want, 'utf8');
        ok304 = sigBuf.length === wantBuf.length && crypto.timingSafeEqual(sigBuf, wantBuf);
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
      const sigBuf = Buffer.from(rsig, 'utf8'), wantBuf = Buffer.from(want, 'utf8');
      if (sigBuf.length !== wantBuf.length || !crypto.timingSafeEqual(sigBuf, wantBuf)) {
        if (!aux) this._cloudFail('http', 'bad response signature');
        throw new Error('BAD_RESPONSE_SIGNATURE');
      }
      signed = true;
    }
    if (text) return txt;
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
    if (r.ent && ['pro', 'ultra'].includes(r.ent.plan)) this._log('warn', 'pro_engine_plan', `The plan of the workspace (${r.ent.plan}) has features that this open-source engine does not have. Run \`npx redme-shield init\` to install the Redme Shield Pro engine; your code stays the same.`);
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
    const doc = { inst: u.inst, from: u.from, to: now, req: Math.max(0, total - u.base), hosts: u.hosts.size };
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
        this._lists = compileLists(doc);
        // The version comes back in a request header: anything that is not a short printable token is not kept.
        this._etag = typeof doc.version === 'string' && ETAG_RX.test(doc.version) ? doc.version : '';
        cl.signedLists = Boolean(doc.__signed);
        if (doc.__signed && typeof doc.disposable_sha === 'string' && MAIL_LIST_SHA_RX.test(doc.disposable_sha)) this._mail.want = doc.disposable_sha;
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
    if (ok) await this._refreshMailList();
    // Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
    const every = this._pol.refreshMs || this.refreshMs;
    const backoff = cl.fails > 0 ? Math.min(300_000, this.refreshMs * 2 ** Math.min(cl.fails, 6)) : every;
    cl.nextRefresh = nowMs() + backoff * (cl.fails > 0 ? 0.75 + Math.random() * 0.5 : 1) - 50;
    return ok;
  }

  // Fetches the list of throw-away mailbox providers when the rules document names another one. A failure changes
  // nothing else: the list in use stays, and the next attempt is made after ten minutes.
  async _refreshMailList() {
    const m = this._mail;
    if (!m.want || m.want === m.sha || nowMs() < m.next) return;
    m.next = nowMs() + MAIL_LIST_RETRY_MS;
    try {
      const want = m.want;
      const hosts = readMailList(await this._signedCall('GET', MAIL_LIST_PATH, '', '', { aux: true, text: true }), want);
      if (hosts === null) return;
      m.hosts = hosts;
      m.sha = want;
      m.next = -Infinity;
    } catch { /* tried again later */ }
  }

  async flushProbes() {
    if (!this.cloudEnabled || this._pendingProbes.size === 0) return 0;
    if (!this._cloudReady()) return 0;
    const all = [...this._pendingProbes.values()];
    this._pendingProbes.clear();
    this._reconProbes = 0;
    let items = all;
    if (all.length > 100) {
      // One call carries 100 lines: a quarter of them is for unknown paths when there are that many.
      const recon = all.filter((p) => p.stage === 'recon_404');
      const rest = all.filter((p) => p.stage !== 'recon_404').slice(0, 100 - Math.min(recon.length, 25));
      items = rest.concat(recon.slice(0, 100 - rest.length));
      this._c.droppedProbes += all.length - items.length;
    }
    try {
      await this._signedCall('POST', '/v1/probes', JSON.stringify({ items }));
      return items.length;
    } catch {
      this._c.droppedProbes += items.length;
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

// What each event becomes in a SIEM: [severity, category, type]. Categories and types are pairs that the Elastic Common
// Schema 8.11 allows together. An event that is not listed is a notice (3, configuration, info).
const ECS_KINDS = new Map([
  ['canary_trip', [12, 'intrusion_detection', 'info']],
  ['quarantine', [10, 'intrusion_detection', 'info']],
  ['quarantine_evicted', [10, 'intrusion_detection', 'info']],
  ['decoy_hit', [8, 'intrusion_detection', 'info']],
  ['canary_seen', [8, 'intrusion_detection', 'info']],
  ['burst', [8, 'intrusion_detection', 'info']],
  ['refused', [6, 'intrusion_detection', 'denied']],
  ['scanner_ua', [6, 'intrusion_detection', 'info']],
  ['headless_ua', [6, 'intrusion_detection', 'info']],
  ['protected_hit', [6, 'intrusion_detection', 'info']],
  ['policy_rejected', [6, 'configuration', 'info']],
  ['lists_expired', [6, 'configuration', 'info']],
  ['cloud_degraded', [6, 'configuration', 'info']],
  ['crawler_pass', [3, 'web', 'access']],
  ['crawler_verified', [3, 'web', 'access']],
]);

function ecsText(v, maxLen = 120) {
  if (typeof v !== 'string') return '';
  return Array.from(v.slice(0, maxLen * 2)).slice(0, maxLen).join('').replace(CONTROL_CHAR_RX, '?').replace(/^ +| +$/g, '');
}

/**
 * An `onEvent` / `stats().recent` entry as an Elastic Common Schema (ECS 8.11.0) document with a Wazuh level.
 * Nothing is sent or written: hand the result to the log shipper you already have.
 */
export function formatEcs(event, options = {}) {
  const ev = event && typeof event === 'object' ? event : {};
  const opts = options && typeof options === 'object' ? options : {};
  const action = ecsText(ev.type, 64).toLowerCase().replace(/[^a-z0-9_.-]/g, '') || 'log';
  const [severity, category, type] = ECS_KINDS.get(action) || [3, 'configuration', 'info'];
  const doc = {
    '@timestamp': ecsText(opts.at, 64) || ecsText(ev.at, 64) || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    ecs: { version: '8.11.0' },
    event: {
      kind: category === 'intrusion_detection' ? 'alert' : 'event',
      category: [category],
      type: [type],
      module: 'redme_shield',
      dataset: 'redme_shield.event',
      action,
      severity,
    },
    rule: { id: ecsText(ev.rule) || ecsText(ev.code) || action, ruleset: 'redme-shield' },
  };
  // `source.ip` only takes an address; a masked one (`maskIps`) goes to `source.address` alone.
  const address = ecsText(ev.ip, 64);
  if (address) doc.source = net.isIP(address) && !address.includes('%') ? { address, ip: address } : { address };
  const path = ecsText(ev.path);
  if (path) doc.url = { path };
  const host = ecsText(opts.host, 128);
  if (host) doc.host = { name: host };
  const service = ecsText(opts.service, 128);
  if (service) doc.service = { name: service };
  const message = ecsText(ev.message, 240);
  if (message) doc.message = message;
  const own = { edition: EDITION, sdk_version: SDK_VERSION };
  if (Number.isInteger(ev.count) && ev.count > 0) own.count = ev.count;
  for (const [k, n] of [['crawler', 64], ['table', 32], ['section', 64], ['reason', 120]]) {
    const v = ecsText(ev[k], n);
    if (v) own[k] = v;
  }
  doc.redme_shield = own;
  doc.wazuh_rule_level = severity;
  doc.tags = ['redme-shield', `redme-shield-${action}`];
  return doc;
}

export function redmeShield(opts = {}) {
  const shield = Shield.fromEnv(opts);
  const mw = shield.expressMiddleware();
  mw.shield = shield;
  return mw;
}

export default Shield;
