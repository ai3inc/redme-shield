"""Redme Shield CLI for Python projects: `python -m redme_shield <command>` (installed as `redme-shield`).

    pip install redme-shield
    python -m redme_shield init                 # seed + browser pairing with Shield Pro / Ultra, keys written to .env
    python -m redme_shield init --offline       # seed only; no network call
    python -m redme_shield status
    python -m redme_shield doctor [--json] [--offline]
    python -m redme_shield crawlers [list | check <ip> [--dns] | update [--out <file>]]
    python -m redme_shield canary <label> [--kind key|bearer|session|reset]   # a canary to plant in your own data

Standard library only. The pairing protocol, the way .env is written and the messages are the same as in the
Node.js CLI (`npx redme-shield`). Secrets are written to .env and never printed. The code that touches .env, the
pairing server's address and its answers lives in the engine module (`redmeshield`), which the copied single file
`python3 redmeshield.py init` uses as well.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime

import redmeshield as _eng

VERSION = _eng.SDK_VERSION
DEFAULT_BASE = "https://redme.ai"
SELF = "python -m redme_shield"
SYMLINK_NOTE = ".env is a symbolic link and was left untouched. Set the values in the file it points to."

TAGLINE = "open-source AI hacking shield"
OFFLINE_NAME = "Redme Shield (MIT Open-Source Edge)"
PRO_DIR = "redme-shield-pro"
PRO_MAX_BYTES = 8 * 1024 * 1024

ENV_KEYS = (
    "REDME_SHIELD_URL", "REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED", "REDME_SHIELD_MODE", "REDME_SHIELD_MIRAGE", "REDME_SHIELD_DISABLED",
    "REDME_SHIELD_TRUSTED_PROXIES", "REDME_SHIELD_CLIENT_IP_HEADER", "REDME_SHIELD_TRUST_PROXY_HOPS", "REDME_SHIELD_ALLOW_PATHS",
    "REDME_SHIELD_ALLOW_IPS", "REDME_SHIELD_SBOM", "REDME_SHIELD_TEST_TOKEN", "REDME_SHIELD_LISTS_MAX_STALE_MS", "REDME_SHIELD_REQUIRE_SIGNED_LISTS",
    "REDME_SHIELD_CRAWLERS", "REDME_SHIELD_CRAWLERS_FILE", "REDME_SHIELD_CRAWLER_DOMAINS", "REDME_SHIELD_QUARANTINE_WIDEN",
    "REDME_SHIELD_POLICY", "REDME_SHIELD_DLP", "REDME_SHIELD_MAZE", "REDME_SHIELD_FLEET", "REDME_SHIELD_QUARANTINE_SCOPE",
)

PROXY_GUIDE = (
    "No proxy (clients connect straight to the app): nothing to set. The socket address is used.",
    "Exactly one reverse proxy / load balancer on a private address that appends X-Forwarded-For (nginx, AWS ALB, a Kubernetes ingress) and NO CDN or other proxy in front of it: REDME_SHIELD_TRUST_PROXY_HOPS=1",
    "Two or more of your own private-address proxies in a row, each appending the address it saw, with no CDN and nothing in front that rewrites source addresses (SNAT, Docker bridge, externalTrafficPolicy: Cluster): REDME_SHIELD_TRUSTED_PROXIES=private",
    "Cloudflare straight to the app: REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip",
    "Cloudflare in front of a load balancer (ALB, nginx): REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip (the header is then taken only from requests that came through those ranges)",
    "Managed platforms that hand the app one client-address header (see the platform docs for its name): REDME_SHIELD_CLIENT_IP_HEADER=<that header>. Then check shield.stats().warnings in the running app.",
    "In every case: let only your CDN / proxy reach the origin (firewall or security group), and make the proxy append to or overwrite X-Forwarded-For (nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;). A client-address header declared without proxy ranges, and REDME_SHIELD_TRUST_PROXY_HOPS of 2 or more, trust whoever can connect to the proxy in front of the app — someone who reaches it directly can name any address as the client.",
)

ENV_LOAD_NOTE = "The engine reads REDME_SHIELD_* from the process environment, not from .env: load the file before the app starts (`uvicorn --env-file .env …` or `load_dotenv()`, both from python-dotenv, `set -a; . ./.env; set +a`), or set the same names on your platform."


# ---- helpers shared in behaviour with the Node.js and Go CLIs (tests/cli_vectors.json) --------------------------------

sanitize_slug = _eng._cli_sanitize_slug
printable = _eng._cli_printable
check_base_url = _eng._cli_check_base_url
clean_env_val = _eng._cli_clean_env_val
env_ignored = _eng._env_ignored
upsert_env_file = _eng._cli_upsert_env_file  # (state, notes): 'written' | 'symlink'; a write error is raised
ensure_seed = _eng._ensure_seed


def lock_paired_url(base: str, paired_url) -> str:
    """The URL written to .env stays on the origin the pairing was started with."""
    if paired_url:
        try:
            if check_base_url(str(paired_url)) == check_base_url(base):
                return check_base_url(base)
        except ValueError:
            pass
    return base


def format_cloud_tier(raw) -> str:
    t = str(raw or "").lower()
    if "ultra" in t or "plus" in t:
        return "Redme Shield Ultra (traces attackers and sends takedown reports)"
    if "enterprise" in t:
        return "Redme Shield Ultra / Enterprise"
    if "pro" in t or "cloud" in t:
        return "Redme Shield Pro (live rule updates and leak protection)"
    # Any other plan is shown as the rule server names it: a workspace that has not paid is not called Pro.
    if t == "free":
        return "Free (connected; Shield Pro and Shield Ultra add the paid features)"
    return str(raw) if t else "not reported by the rule server"


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _read_small(path: str, limit: int = 512 * 1024):
    # One descriptor, no link followed, no waiting for a pipe: what was looked at is what is read.
    try:
        return _text(_eng._cli_read_regular(path, False, limit)[0])
    except OSError:
        return None


def detect_project(cwd: str) -> dict:
    """The framework of the Python project in `cwd`, from its dependency files (nothing is imported or run)."""
    txt = "\n".join(_read_small(os.path.join(cwd, f)) or "" for f in ("pyproject.toml", "requirements.txt")).lower()
    fw, kind = "Python (ASGI / FastAPI)", "asgi"
    if "fastapi" in txt:
        fw, kind = "Python (FastAPI)", "fastapi"
    elif "django" in txt or os.path.isfile(os.path.join(cwd, "manage.py")):
        fw, kind = "Python (Django ASGI/WSGI)", "django"
    elif "flask" in txt:
        fw, kind = "Python (Flask WSGI)", "flask"
    elif "starlette" in txt:
        fw, kind = "Python (Starlette)", "starlette"
    return {"stack": "python", "framework": fw, "kind": kind, "slug": os.path.basename(os.path.abspath(cwd))}


def mount_guide(kind: str) -> dict:
    """The line to add, and where. Nothing in the project is edited."""
    if kind == "django":
        return {"where": "Django: in wsgi.py (or asgi.py), around the application object",
                "lines": ["from redmeshield import ShieldWSGIMiddleware   # asgi.py: ShieldMiddleware", "application = ShieldWSGIMiddleware(get_wsgi_application())"]}
    if kind == "flask":
        return {"where": "Flask: where the app object is created",
                "lines": ["from redmeshield import ShieldWSGIMiddleware", "app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)"]}
    name = "FastAPI" if kind == "fastapi" else "Starlette" if kind == "starlette" else "ASGI (FastAPI, Starlette)"
    return {"where": f"{name}: where the app object is created", "lines": ["from redmeshield import ShieldMiddleware", "app.add_middleware(ShieldMiddleware)"]}


def _print_mount_guide(kind: str, out) -> None:
    g = mount_guide(kind)
    out(f"\nAdd this to your application — {g['where']}:")
    for ln in g["lines"]:
        out(f"  {ln}")
    out(f"  {ENV_LOAD_NOTE}\n")


# ---- network ----------------------------------------------------------------------------------------------------------

_post_json = _eng._cli_post_json
_open_browser = _eng._cli_open_browser


# ---- arguments --------------------------------------------------------------------------------------------------------

# The commands this CLI knows. Anything else is refused before a file is written or a connection is made.
COMMANDS = ("init", "status", "doctor", "selfcheck", "selftest", "crawlers", "canary")


def parse_args(argv: list) -> dict:
    o = {"cmd": "", "argc": len(argv), "help": False, "version": False, "bad": "", "app": "", "url": os.environ.get("REDME_SHIELD_URL") or DEFAULT_BASE,
         "url_explicit": False, "offline": False, "open_browser": True, "json": False, "rest": [], "out": "", "kind": "", "dns": False}

    def bad(msg: str) -> None:
        if not o["bad"]:
            o["bad"] = msg

    i = 0
    while i < len(argv):
        a = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if not a.startswith("-") and i == 0:
            o["cmd"] = a
        elif a in ("--standalone", "--offline"):
            o["offline"] = True
        elif a == "--no-browser":
            o["open_browser"] = False
        elif a == "--json":
            o["json"] = True
        elif a in ("--app", "--url", "--out", "--kind"):
            if not nxt:
                bad(f"Option {a} needs a value.")
            elif a == "--kind":
                o["kind"] = nxt
            elif a == "--app":
                o["app"] = nxt.lower()
            elif a == "--url":
                o["url"] = nxt
                o["url_explicit"] = True
            else:
                o["out"] = nxt
            i += 1
        elif a == "--dns":
            o["dns"] = True
        elif a in ("-h", "--help"):
            o["help"] = True
        elif a in ("-v", "-V", "--version"):
            o["version"] = True
        elif a.startswith("-"):
            bad(f"Unknown option: {printable(a, 40)}.")
        else:
            o["rest"].append(a)
        i += 1
    if o["cmd"] == "help":
        o["help"] = True
    if o["cmd"] == "version":
        o["version"] = True
    o["url"] = re.sub(r"/+$", "", str(o["url"] or DEFAULT_BASE))
    return o


# ---- commands ---------------------------------------------------------------------------------------------------------

def _help(out) -> int:
    out(f"Redme Shield CLI v{VERSION} — {TAGLINE}\n")
    out("Plans:")
    out("  Open source   $0, free forever                       Stopping common scans")
    out("  Shield Pro    $49/mo · $490/yr (2 months free)       Live services that handle customer data")
    out("  Shield Ultra  $199/mo · $1,990/yr (2 months free)    Attacks that keep coming back")
    out("  Latest prices: https://redme.ai")
    out("\nCommands:")
    out(f"  {SELF} init                        Write a seed to .env + pair Shield Pro / Ultra in the browser")
    out(f"  {SELF} init --offline              The engine only (100% offline, 0 keys)")
    out(f"  {SELF} status                      Check the engine & .env Shield Pro / Ultra status")
    out(f"  {SELF} doctor [--json] [--offline] Check install, client-IP trust, secrets, clock, rule server & overhead")
    out(f"  {SELF} selftest                    Show decoy, quarantine and crawler pass-through on the engine, in-process")
    out(f"  {SELF} crawlers                    List the known-crawler operators built into the engine (offline)")
    out(f"  {SELF} crawlers check <ip> [--dns] Which known crawler an address belongs to (--dns: also reverse DNS)")
    out(f"  {SELF} crawlers update [--out f]   Download the published ranges now and write a ranges file (opt-in)")
    out(f"  {SELF} canary <label> [--kind k]   A canary to plant in your own data: key (default), bearer, session or reset")
    out("\nCloud connection: see https://redme.ai")
    return 0


def _banner(out) -> None:
    out(f"\n[Redme] Redme Shield v{VERSION} — {TAGLINE}")
    out("   Forged across 748,000+ weekly live AI hacking attempts · Open source → Shield Pro → Shield Ultra\n")


def _init(o: dict, cwd: str, io: dict) -> int:
    out = io["out"]
    det = detect_project(cwd)
    app_slug = sanitize_slug(o["app"] or det["slug"])
    env_path = os.path.join(cwd, ".env")
    _banner(out)
    if not o["offline"]:
        o["url"] = check_base_url(o["url"])
    out(f"  ✓ Detected stack : {det['framework']} (app: {app_slug})")
    out(f"  ✓ Installed Edge : redme-shield {VERSION} (pip package ready, 0 dependencies)")

    # Pairing issues a key that has to be stored in .env: that is checked now, before anything is started, so that a
    # key which was issued is never lost to a write error afterwards.
    if not o["offline"]:
        kind, why = _eng._cli_check_env_writable(env_path)
        if kind == "symlink":
            out(f"  ! {SYMLINK_NOTE}")
            out("  ! Pairing was not started: a key would have nowhere to go. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET in the file the link points to, or run this command where the real file is.")
            return 1
        if kind != "ok":
            out(f"  ✗ .env cannot be updated here ({why}). Pairing was not started, so no key was issued. Fix the permissions of .env or of this folder, then run init again.")
            return 1

    env_notes: list = []
    seed_state = ensure_seed(env_path, env_notes)
    if seed_state == "created":
        out("  ✓ Installation seed : REDME_SHIELD_SEED written to .env — keep it secret, use the same value on every instance")
    elif seed_state == "symlink":
        out(f"  ! {SYMLINK_NOTE} REDME_SHIELD_SEED: 32+ random characters, the same on every instance.")
    elif seed_state == "failed":
        out("  ! Could not write REDME_SHIELD_SEED to .env — set it yourself (32+ random characters, same on every instance).")
    for n in env_notes:
        out(f"  ! {n}")

    if o["offline"]:
        out(f"\n✓ {OFFLINE_NAME} is ready — 100% Offline Mode.")
        out(f"  Connect to Redme Cloud anytime: {SELF} init (plans and prices: https://redme.ai)")
        _print_mount_guide(det["kind"], out)
        return 0

    opener = io["opener"]
    status, sess = _post_json(opener, f"{o['url']}/api/shield/cli/start", {"product": app_slug, "stack": "python"})
    if status < 200 or status > 299:
        raise RuntimeError(f"Could not start CLI pairing (HTTP {status})")
    if not all(isinstance(sess.get(k), str) for k in ("device_code", "poll_secret", "authorize_url")):
        raise RuntimeError("Could not start CLI pairing (unexpected answer from the server).")

    out("\n  -> Pair with Redme Shield Pro / Ultra (Zero Copy-Paste Browser OAuth)")
    out(f"     Verification Code : {printable(sess.get('user_code'), 40)}")
    out(f"     Authorization URL : {printable(sess['authorize_url'], 600)}")
    if o["open_browser"]:
        approval = _eng._cli_same_origin_address(sess["authorize_url"], o["url"])
        if not approval:
            out(f"     ! The approval address is not on {o['url']}, so your browser was not opened. Open it only if you trust it.")
        elif io["open_browser"](approval):
            out('     Opened your browser automatically — click "Authorize" once to finish.')

    deadline = io["clock"]() + _eng._cli_seconds(sess.get("expires_in"), 600.0)
    interval = max(1.5, _eng._cli_seconds(sess.get("interval"), 2.0, 60.0))
    io["write"]("     Waiting for browser approval ")
    paired = None
    while io["clock"]() < deadline:
        io["sleep"](interval)
        status, body = _post_json(opener, f"{o['url']}/api/shield/cli/poll", {"device_code": sess["device_code"], "poll_secret": sess["poll_secret"]})
        if status in (404, 410):
            io["write"]("\n")
            raise RuntimeError("CLI pairing session expired.")
        if 300 <= status < 400:
            io["write"]("\n")
            raise RuntimeError(f"The server answered the pairing request with a redirect, which is not followed (HTTP {status}).")
        if body.get("status") == "approved" and isinstance(body.get("key_id"), str) and isinstance(body.get("secret"), str) and body["key_id"] and body["secret"]:
            if not _eng._cli_valid_paired_key(body["key_id"], body["secret"]):
                io["write"]("\n")
                raise RuntimeError("The server sent a key in a format this release does not accept, so nothing was written. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET yourself.")
            paired = body
            break
        io["write"](".")
    io["write"]("\n")
    if paired is None:
        raise RuntimeError("Timed out waiting for browser authorization.")

    safe_url = lock_paired_url(o["url"], paired.get("url"))
    try:
        state, notes = upsert_env_file(env_path, {"REDME_SHIELD_URL": safe_url, "REDME_SHIELD_KEY_ID": paired["key_id"], "REDME_SHIELD_SECRET": paired["secret"]})
    except OSError:
        raise RuntimeError(_eng._WRITE_FAILED) from None
    if state == "symlink":
        out(f"\n  ! {SYMLINK_NOTE}")
        out(f"    REDME_SHIELD_URL={safe_url}  REDME_SHIELD_KEY_ID={printable(paired['key_id'], 80)}  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>")
        return 1
    for n in notes:
        if n not in env_notes:
            out(f"  ! {n}")

    out("\n[Redme] Paired with Redme Cloud — Zero Copy-Paste")
    out(f"  • Active Plan : {format_cloud_tier(printable(paired.get('brain_tier'), 40))}")
    out(f"  • Key ID     : {printable(paired['key_id'], 80)}")
    out("  • Secret     : written to .env (not shown)")
    out(f"  • Live SOC   : {safe_url}/app?tab=shield")
    _offer_pro_engine(paired.get("pro_engine"), o["url"], cwd, io)
    _print_mount_guide(det["kind"], out)
    return 0


# ---- the Pro engine of a workspace on a paid plan ---------------------------------------------------------------------

def pro_engine_file(offer, base: str):
    """The Python file of the Pro engine a paired server offers, or None when it offers none or describes it in a form
    this release does not accept: a plain file name, an address on `base` itself, a size and a SHA-256."""
    files = offer.get("files") if isinstance(offer, dict) else None
    f = files.get("python") if isinstance(files, dict) else None
    if not isinstance(f, dict) or not all(isinstance(v, str) for v in (offer.get("version"), f.get("name"), f.get("url"), f.get("sha256"))):
        return None
    url = _eng._cli_same_origin_address(f["url"], base)
    size = f.get("size")
    if not url or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", offer["version"]) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,119}", f["name"]) or not f["name"].endswith(".whl"):
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) or type(size) is not int or not 1 <= size <= PRO_MAX_BYTES:
        return None
    return {"version": offer["version"], "name": f["name"], "url": url, "sha256": f["sha256"], "size": size}


def fetch_pro_engine(opener, file: dict, cwd: str) -> str:
    """Downloads that file, checks it, and writes it to redme-shield-pro/ of the project. Raises RuntimeError, and writes
    nothing, when it is not the file that was described."""
    req = urllib.request.Request(file["url"], headers={"user-agent": f"redme-shield-cli/{VERSION}"})
    try:
        with opener.open(req, timeout=60) as r:
            status = getattr(r, "status", 200)
            data = r.read(file["size"] + 1) if status == 200 else b""
    except urllib.error.HTTPError as e:
        status = e.code
        e.close()
    except (OSError, ValueError, http.client.HTTPException) as e:  # also an answer that broke off half-way
        raise RuntimeError(type(e).__name__) from None
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    if len(data) > file["size"]:
        raise RuntimeError("the file is larger than announced")
    if len(data) != file["size"] or hashlib.sha256(data).hexdigest() != file["sha256"]:
        raise RuntimeError("the file does not match its SHA-256")
    folder = os.path.join(cwd, PRO_DIR)
    try:
        if not os.path.lexists(folder):
            os.mkdir(folder)
        if os.path.islink(folder) or not os.path.isdir(folder):
            raise RuntimeError(f"{PRO_DIR} is not a folder")
        _eng._cli_replace_file(os.path.join(folder, file["name"]), data, 0o644)
    except OSError:
        raise RuntimeError("the file cannot be written") from None
    return f"{PRO_DIR}/{file['name']}"


def _offer_pro_engine(offer, base: str, cwd: str, io: dict) -> None:
    """A workspace on a paid plan gets the engine that has the features of the plan. Nothing here undoes the pairing: when
    it does not work out, the open-source engine goes on protecting the app and the reason is printed."""
    out = io["out"]
    if not offer:
        return
    again = f"Get it in the console ({base}/app?tab=shield), or run {SELF} init again."
    file = pro_engine_file(offer, base)
    if file is None:
        out(f"\n  ! Your plan includes the Redme Shield Pro engine, but its download was not described in a form this release accepts. {again}")
        return
    try:
        rel = fetch_pro_engine(io["opener"], file, cwd)
    except RuntimeError as e:
        out(f"\n  ! The Redme Shield Pro engine was not downloaded ({printable(str(e), 120)}). The features of your plan are not active yet. {again}")
        return
    out(f"\n  ✓ Redme Shield Pro engine {file['version']} : {rel} ({(file['size'] + 512) // 1024} KB, SHA-256 checked)")
    out(f"    Commit this file, and copy the folder {PRO_DIR}/ in your Dockerfile before the dependencies are installed. It replaces the open-source package; your code stays the same.")
    out("    Install it:")
    out(f"      pip install --force-reinstall ./{rel}")
    out(f"      # requirements.txt, in place of redme-shield:  ./{rel}")


def _status(cwd: str, io: dict) -> int:
    out = io["out"]
    det = detect_project(cwd)
    _banner(out)
    txt = _read_small(os.path.join(cwd, ".env"), 1024 * 1024) or ""
    has_key = bool(re.search(r"^REDME_SHIELD_KEY_ID=", txt, re.M) and re.search(r"^REDME_SHIELD_SECRET=", txt, re.M))
    out(f"  Stack       : {det['framework']}")
    out(f"  Edge Engine : ✓ Installed (pip: redme-shield {VERSION})")
    out("  Pro / Ultra : " + ("✓ Paired in .env" if has_key else f"Offline MIT mode (run '{SELF} init' to pair Shield Pro / Ultra)") + "\n")
    return 0


def _read_settings(cwd: str):
    settings: dict = {}
    env_file = None
    p = os.path.join(cwd, ".env")
    try:
        raw, st = _eng._cli_read_regular(p, False, 1024 * 1024)
        env_file = {"mode": st.st_mode & 0o777}
        for ln in re.split(r"\r?\n", _text(raw)):
            eq = ln.find("=")
            if eq < 1:
                continue
            k = re.sub(r"^export[ \t]+", "", ln[:eq].strip())
            if k not in ENV_KEYS:
                continue
            v = ln[eq + 1:].strip()
            if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
                v = v[1:-1]
            settings[k] = {"value": v, "from": ".env"}
    except OSError:
        pass
    for k in ENV_KEYS:
        if os.environ.get(k):
            settings[k] = {"value": os.environ[k], "from": "environment"}
    return settings, env_file


def _platform_hint() -> str:
    e = os.environ
    if e.get("VERCEL"):
        return "vercel"
    if e.get("FLY_APP_NAME"):
        return "fly"
    if e.get("DYNO"):
        return "heroku"
    if e.get("K_SERVICE"):
        return "cloudrun"
    if e.get("AWS_EXECUTION_ENV") or e.get("ECS_CONTAINER_METADATA_URI_V4"):
        return "aws"
    if e.get("KUBERNETES_SERVICE_HOST"):
        return "kubernetes"
    return ""


def _overhead(crawler_domains: list) -> dict:
    """Timing and a functional self-test on the installed engine, in-process, with REDME_SHIELD_* unset."""
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REDME_SHIELD_")}
    os.environ["REDME_SHIELD_QUIET"] = "1"
    try:
        s = _eng.Shield()
        ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        hdr = {"host": "app.example.com", "user-agent": ua, "cookie": "sid=abc"}
        reqs = [("/api/orders", f"id={i}", f"198.51.{i >> 8}.{i & 255}") for i in range(512)]
        for i in range(5000):
            p, q, ip = reqs[i & 511]
            s.decide_request("GET", p, q, "app.example.com", ip, hdr)
        n = 20000
        t = [0] * n
        clock = time.perf_counter_ns
        for i in range(n):
            p, q, ip = reqs[i & 511]
            t0 = clock()
            s.decide_request("GET", p, q, "app.example.com", ip, hdr)
            t[i] = clock() - t0
        t.sort()
        checks = []
        d = s.decide_request("GET", "/.env", "", "app.example.com", "203.0.113.10", {})
        checks.append(("decoy path answers with a canary", bool(d and d[0] == 200 and re.search(rb"[a-z][a-z0-9]{3}_[0-9a-f]{32}", d[2]))))
        checks.append(("ordinary request passes", s.decide_request("GET", "/api/orders", "", "", "198.51.100.7", {}) is None))
        again = s.decide_request("GET", "/api/orders", "", "", "203.0.113.10", {})
        checks.append(("prober is refused afterwards", bool(again and again[0] == 403)))
        forged = s.mint_canary("198.51.100.8", "env")[:-4] + "0000"
        checks.append(("forged canary is ignored", s.decide_request("GET", "/api", "", "", "198.51.100.8", {"authorization": f"Bearer {forged}"}) is None))
        refused = []
        if crawler_domains:
            refused = _eng.Shield(allow_crawler_domains=crawler_domains, crawler_dns=True, logger=lambda *a, **k: None).stats()["crawlers"].get("dns", {}).get("refused", [])
        return {"sdk": _eng.SDK_VERSION, "n": n, "p50Us": round(t[n >> 1] / 1000, 2), "p99Us": round(t[int(n * 0.99)] / 1000, 2), "checks": checks,
                "snapshot": _eng.CRAWLER_SNAPSHOT, "operators": len(_eng.crawler_operators()), "refused": list(refused)}
    finally:
        os.environ.pop("REDME_SHIELD_QUIET", None)
        os.environ.update(saved)


def _plan_row(add, doc, signed):
    """What the rule server says about the plan of the workspace and its optional policy, checked the way the engine
    checks it. Nothing is printed when the server sends neither. Returns the names of the policy sections the engine
    would apply, or None when that is not known."""
    inspect = getattr(_eng, "inspect_policy", None)
    if inspect is None:
        return None
    r = inspect(doc, signed=signed is True)
    if r["state"] == "none":
        return [] if signed is True else None
    if r["state"] == "unsigned":
        add("warn", "plan", "The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.")
        return None
    refused = dict(r["rejected"])
    if r["state"] not in ("ok", "absent"):
        refused["policy"] = r["state"]
    bad = [f"{k} ({refused[k]})" for k in sorted(refused)]
    got = sorted(r["sections"])
    plan = r["ent"]["plan"] if r["ent"] and r["ent"]["plan"] else "not named"
    add("warn" if bad else "info", "plan", f"Plan: {plan}. Policy sections received: {', '.join(got) or 'none'}."
        + (f" Not applied (failed a local check): {', '.join(bad)}." if bad else ""))
    return got


_OFF_WORDS = ("off", "0", "false", "no")


def _feature_rows(add, get, paired: bool, sections) -> None:
    """Settings of the commercial engine do nothing in this one, so they are said out loud."""
    set_here = [k for k in ("REDME_SHIELD_DLP", "REDME_SHIELD_MAZE") if get(k).strip().lower() not in ("", *_OFF_WORDS)]
    if set_here:
        add("warn", "features", f"{', '.join(set_here)} is set, but this is the open-source engine, which does not have that feature.", f"Run `{SELF} init` to install the Redme Shield Pro engine (Pro and Ultra plans), or remove the setting.")


def _probe_cloud(opener, url: str, key_id: str, secret: str) -> dict:
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    bh = hashlib.sha256(b"").hexdigest()
    sig = hmac.new(secret.encode("utf-8"), f"{ts}\n{nonce}\nGET\n/v1/lists\n{bh}".encode("utf-8"), hashlib.sha256).hexdigest()
    headers = {"x-shield-key": key_id, "x-shield-ts": ts, "x-shield-nonce": nonce, "x-shield-sig": sig, "user-agent": "redme-shield-cli-doctor"}
    caps = getattr(_eng, "POLICY_CAPS", "")
    if caps:
        headers["x-shield-caps"] = caps
    req = urllib.request.Request(f"{url}/v1/lists", method="GET", headers=headers)
    started = time.monotonic()
    doc = None
    signed = None
    try:
        with opener.open(req, timeout=6) as r:
            status = getattr(r, "status", 200)
            headers = r.headers
            raw = r.read(4 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        status, headers, raw = e.code, e.headers, b""
        e.close()
    ms = round((time.monotonic() - started) * 1000)
    skew = None
    try:
        if headers.get("date"):
            skew = round(time.time() - parsedate_to_datetime(headers.get("date")).timestamp())
    except (TypeError, ValueError):
        skew = None
    if 200 <= status <= 299:
        rsig = headers.get("x-shield-resp-sig")
        if rsig:
            want = hmac.new(secret.encode("utf-8"), f"resp\n{nonce}\n{status}\n{hashlib.sha256(raw).hexdigest()}".encode("utf-8"), hashlib.sha256).hexdigest()
            # Compared as bytes: a header value that is not ASCII is an invalid signature, not an error.
            signed = hmac.compare_digest(str(rsig).encode("utf-8", "replace"), want.encode("ascii"))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            doc = None
    return {"status": status, "ms": ms, "skew": skew, "doc": doc if isinstance(doc, dict) else None, "signed": signed, "other_sig": 200 <= status <= 299 and bool(headers.get("x-shield-sig")), "retry_after": headers.get("retry-after")}


def _version_older(a: str, b: str) -> bool:
    def key(v):
        return [int(x) for x in re.findall(r"\d+", v)[:3]]
    return key(a) < key(b)


def _doctor(o: dict, cwd: str, io: dict) -> int:
    rows = []

    def add(level, area, msg, fix=""):
        rows.append({"level": level, "area": area, "msg": msg, "fix": fix})

    settings, env_file = _read_settings(cwd)

    def get(k):
        return settings.get(k, {}).get("value", "")

    # 1. Runtime & install
    ok_rt = sys.version_info >= (3, 9)
    add("ok" if ok_rt else "fail", "runtime", f"Python {sys.version.split()[0]}", "" if ok_rt else "Python 3.9 or newer is required.")
    # The engine this command runs is the one installed with the package (see redme_shield/__init__.py). A copy named
    # redmeshield.py in the current folder is not that engine: an application started here imports the copy instead.
    engine_file = getattr(_eng, "__file__", "") or ""
    add("ok", "install", f"Engine {VERSION} (pip package)")
    copy_path = os.path.join(cwd, "redmeshield.py")
    copy = _read_small(copy_path, 2 * 1024 * 1024)
    if copy is not None and os.path.realpath(copy_path) != os.path.realpath(engine_file):
        m = re.search(r"SDK_?VERSION\s*=\s*[\"']([0-9]+\.[0-9]+\.[0-9]+)[\"']", copy)
        ver = m.group(1) if m else None
        packaged = _read_small(engine_file, 2 * 1024 * 1024)
        same = packaged is not None and hashlib.sha256(copy.encode("utf-8")).hexdigest() == hashlib.sha256(packaged.encode("utf-8")).hexdigest()
        which = f"version {ver}" if ver else "a version without a version marker (older than 6.1.0)"
        add("warn", "install", f"A copy of the engine ({which}) sits in this folder as redmeshield.py{' (identical to the installed package)' if same else ''}: an application started here can import that copy instead of the installed package ({VERSION}).",
            "Delete redmeshield.py to use the installed package, or replace it with the current file.")

    # 2. Secrets
    paired = bool(get("REDME_SHIELD_KEY_ID") and get("REDME_SHIELD_SECRET"))
    if env_file:
        loose = os.name != "nt" and (env_file["mode"] & 0o077) != 0
        # A warning, not a failure: init leaves the mode of an existing .env as it was, and an application that runs as
        # another account may need to read it.
        add("warn" if loose else "ok", "secrets", f".env permissions {env_file['mode']:03o}", "chmod 600 .env (or chmod 640 and the application's group, if it runs as another account)" if loose else "")
        gi = _read_small(os.path.join(cwd, ".gitignore"), 256 * 1024) or ""
        ignored = bool(re.search(r"^\s*/?\.env\*?\s*$", gi, re.M))
        add("ok" if ignored else "warn", "secrets", ".env is git-ignored" if ignored else ".env is not listed in .gitignore", "" if ignored else "Add `.env` to .gitignore.")
    add("info", "pairing", f"Paired (key id from {settings['REDME_SHIELD_KEY_ID']['from']}; secret present, not shown)" if paired else "Not paired: running as the offline open-source engine (no network calls).")
    if get("REDME_SHIELD_KEY_ID") and not re.match(r"^sk_[a-z0-9-]{2,40}_[0-9a-f]{12}$", get("REDME_SHIELD_KEY_ID")):
        add("warn", "pairing", "REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).", f"Re-run `{SELF} init`.")

    only_file = [k for k in ("REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED") if settings.get(k, {}).get("from") == ".env"]
    if only_file:
        add("warn", "env-load", f"{', '.join(only_file)}: set in .env but not in the environment this command runs in. The engine reads the process environment only — an application started the same way runs without these values (not paired, no seed).", ENV_LOAD_NOTE)

    seed_len = len(get("REDME_SHIELD_SEED"))
    if seed_len >= 16:
        add("ok", "seed", f"Installation seed present (from {settings['REDME_SHIELD_SEED']['from']}; not shown): canaries survive restarts and are shared by every worker that has the same value."
            " Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).")
    elif paired:
        add("info", "seed", "No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every instance of this key).")
    else:
        add("warn", "seed", "REDME_SHIELD_SEED is shorter than 16 characters and is ignored." if seed_len else "No REDME_SHIELD_SEED: canary tokens are tied to one process (lost on restart, not shared between workers).",
            f"Run `{SELF} init --offline` (writes a seed to .env) or set REDME_SHIELD_SEED to 32+ random characters, identical on every instance.")

    # 3. Mode & switches
    mode = (get("REDME_SHIELD_MODE") or "enforce").lower()
    mirage = (get("REDME_SHIELD_MIRAGE") or "deceive").lower()
    if get("REDME_SHIELD_DISABLED").lower() in ("1", "true", "on", "yes"):
        add("warn", "mode", "REDME_SHIELD_DISABLED is set: the middleware passes every request through.", "Unset it to re-enable protection.")
    else:
        add("info", "mode", f"mode={printable(mode, 20)}, mirage={printable(mirage, 20)}" + (" — nothing is refused; read shield.stats().observe before switching to enforce." if mode == "observe" else ""))
    add("info", "rollback", "One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through), then restart.")
    widen = get("REDME_SHIELD_QUARANTINE_WIDEN").strip().lower()
    if widen == "48":
        add("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.", "Unset it to stop at the /56 (the default).")
    elif widen == "off":
        add("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.", "Unset it to quarantine a whole /56 once a client is seen to hold many /64 networks (the default).")
    elif widen and widen != "56":
        add("warn", "quarantine", f"REDME_SHIELD_QUARANTINE_WIDEN={printable(widen, 20)} is not 48, 56 or off; the engine uses the default (56).", "Set it to 48, 56 or off.")

    # 4. Client address trust
    hops, proxies, hdr = get("REDME_SHIELD_TRUST_PROXY_HOPS"), get("REDME_SHIELD_TRUSTED_PROXIES"), get("REDME_SHIELD_CLIENT_IP_HEADER")
    plat = _platform_hint()
    if hops or proxies or hdr:
        n_px = len(proxies.split(","))
        parts = [x for x in (hops and f"hops={printable(hops, 20)}", proxies and f"trusted proxies={n_px} entr{'y' if n_px == 1 else 'ies'}", hdr and f"header={printable(hdr, 64)}") if x]
        add("ok", "client-ip", f"Proxy topology declared ({', '.join(parts)}): forwarded addresses are trusted only from those proxies; quarantine is strict per client.")
        if hops.isdigit() and int(hops) >= 2:
            add("warn", "client-ip", f"REDME_SHIELD_TRUST_PROXY_HOPS={printable(hops, 20)} assumes every request passed all {printable(hops, 20)} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).",
                "Restrict the origin to your CDN ranges, or declare REDME_SHIELD_TRUSTED_PROXIES with those ranges instead.")
        if hdr and not proxies:
            add("warn", "client-ip", f"REDME_SHIELD_CLIENT_IP_HEADER={printable(hdr, 64)} is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.",
                "Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.")
        if hops and not re.match(r"^[1-9]\d?$", hops):
            add("fail", "client-ip", "REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.", "Set it to the number of proxies in front of the app.")
        if (hops or hdr) and detect_project(cwd)["kind"] not in ("fastapi", "starlette"):
            add("info", "wsgi", "Under a WSGI server a header sent as X_Forwarded_For cannot be told from X-Forwarded-For (both arrive as HTTP_X_FORWARDED_FOR), and the same holds for the header named in REDME_SHIELD_CLIENT_IP_HEADER.",
                "Make the proxy in front of the app drop request header names that contain an underscore (nginx does by default: underscores_in_headers off).")
    else:
        add("warn", "client-ip", "Proxy topology not declared. Default in effect: the socket address is used for direct clients; behind a private-address peer, the right-most X-Forwarded-For entry (the one that proxy appended) is used; and whenever that address could be a shared proxy or CDN edge, quarantine is narrowed to the individual forwarded client so nobody else behind it is locked out. Known limit of this default: a prober can escape the LOCAL quarantine by adding a forged X-Forwarded-For entry (decoys, canary detection and paired blocklists still apply).",
            "Declare the topology for strict per-address quarantine — with exactly one proxy and no CDN in front of it, REDME_SHIELD_TRUST_PROXY_HOPS=1 restores the 6.0 behaviour. A running app logs a one-time \"proxy_hint\" (or \"cdn_hint\" when it sees CDN headers) once it has observed enough traffic." + (f" Detected platform: {plat}." if plat else ""))
        if get("REDME_SHIELD_ALLOW_IPS"):
            add("warn", "client-ip", "REDME_SHIELD_ALLOW_IPS is matched only against the socket address or an address attested by your own proxy hops — never against an address a client wrote into a header. Behind an undeclared CDN the allow-list will therefore not match its clients.", "Declare the topology so allow-listed clients are recognised.")
        for line in PROXY_GUIDE:
            add("info", "client-ip", line)

    # 5. Cloud link, clock, rule signature
    sections = None
    if paired and not o["offline"]:
        # A key is signed for the address that was set in the same place as the key: a .env in a checkout must not choose
        # where a key from the environment goes (and the other way round). --url is the person's own choice.
        key_from = settings["REDME_SHIELD_SECRET"]["from"] if settings["REDME_SHIELD_KEY_ID"]["from"] == settings["REDME_SHIELD_SECRET"]["from"] else ""
        url_set = settings.get("REDME_SHIELD_URL")
        target = o["url"] if o["url_explicit"] else ""
        if not target:
            if url_set and url_set["from"] == key_from:
                target = url_set["value"]
            else:
                target = DEFAULT_BASE
                if url_set:
                    where = ("in the .env file" if key_from == ".env" else "in the environment") if key_from else "split between the environment and .env"
                    add("warn", "cloud", f"REDME_SHIELD_URL is set in {url_set['from']}, but the key is {where}: this check used {target}. A key is only sent to an address that is set in the same place as the key.",
                        "Set the address and the key in the same place, or pass --url.")
        try:
            base = check_base_url(re.sub(r"/+$", "", target))
        except ValueError as e:
            add("warn", "cloud", f"Rule server address refused: {printable(e, 200)} Nothing was sent.")
            base = ""
        if base:
            try:
                c = _probe_cloud(io["opener"], base, get("REDME_SHIELD_KEY_ID"), get("REDME_SHIELD_SECRET"))
                if c["skew"] is not None:
                    off = abs(c["skew"]) > 120
                    add("fail" if off else "ok", "clock", f"Clock differs from the server by {c['skew']}s", "Fix NTP on this host: signed requests are rejected when the clock is off." if off else "")
                if c["status"] == 200:
                    d = c["doc"] or {}

                    def cnt(k):
                        return len(d[k]) if isinstance(d.get(k), (list, dict)) else 0
                    add("ok", "cloud", f"Rule server reachable in {c['ms']} ms (HTTP 200): {cnt('ip')} addresses, {cnt('cidr')} ranges, {cnt('dynamic_decoys') + cnt('dynamic_prefixes')} decoy rules, {cnt('dynamic_uas')} agent signatures.")
                    if c["signed"] is True:
                        add("ok", "rule-signature", "Rule update carries a valid response signature.")
                    elif c["signed"] is False:
                        add("fail", "rule-signature", "Rule update carries an INVALID response signature.")
                    else:
                        add("warn", "rule-signature", "The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules."
                            + (" The server did send an x-shield-sig header; this release does not verify that format." if c["other_sig"] else "") + " The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set.")
                    sections = _plan_row(add, d, c["signed"])
                elif c["status"] == 429:
                    ra = printable(c["retry_after"], 12)
                    add("warn", "cloud", f"Rule server answered 429 (rate limited{f', retry after {ra}s' if ra else ''}). This is not an outage: local rules stay enforced and the engine waits.")
                elif c["status"] in (401, 403):
                    add("fail", "cloud", f"Rule server rejected the credentials (HTTP {c['status']}).", f"Check the key pair (or the clock, above); re-run `{SELF} init` to re-pair.")
                else:
                    add("warn", "cloud", f"Rule server answered HTTP {c['status']} in {c['ms']} ms. Local rules stay enforced.")
            except Exception as e:  # noqa: BLE001 - reported as a warning
                add("warn", "cloud", f"Rule server unreachable ({type(e).__name__[:60]}). Local rules stay enforced; the engine retries with backoff.")
    elif paired:
        add("info", "cloud", "Skipped (--offline).")
    _feature_rows(add, get, paired, sections)

    # 6. Overhead + functional self-test (the installed Python engine, in-process, no sockets)
    perf = None
    try:
        perf = _overhead([x.strip() for x in get("REDME_SHIELD_CRAWLER_DOMAINS").split(",") if x.strip()])
        for name, ok in perf["checks"]:
            add("ok" if ok else "fail", "self-test", name)
        add("ok", "overhead", f"Python engine {perf['sdk']}: p50 {perf['p50Us']} µs, p99 {perf['p99Us']} µs added per ordinary request on this machine ({perf['n']} in-process calls). A running app reports its own numbers through shield.stats().overhead.")
        if perf["refused"]:
            add("warn", "crawlers", f"REDME_SHIELD_CRAWLER_DOMAINS: ignored {printable('; '.join(perf['refused']), 400)}. No crawler is recognised through an ignored entry.", "Use a domain you control, or the domain of a crawler operator that documents its host names.")
        if perf["snapshot"]:
            off = (get("REDME_SHIELD_CRAWLERS") or "").strip().lower() in ("off", "0", "false", "no")
            days = int((time.time() - _utc_midnight(perf["snapshot"])) // 86400)
            file = get("REDME_SHIELD_CRAWLERS_FILE")
            if off:
                add("info", "crawlers", "Known crawlers are switched off (REDME_SHIELD_CRAWLERS=off): search engines, link previews and AI crawlers are treated like any other client.")
            elif days > 180 and not file:
                add("warn", "crawlers", f"The built-in crawler ranges are {days} days old (snapshot of {perf['snapshot']}). A crawler that moved to new addresses since then is treated like any other client.", f"Upgrade the package, or run `{SELF} crawlers update` and set REDME_SHIELD_CRAWLERS_FILE.")
            else:
                add("info", "crawlers", f"Known crawlers: {perf['operators']} operators recognised by source address (snapshot of {perf['snapshot']}{', plus REDME_SHIELD_CRAWLERS_FILE' if file else ''}). They are never refused, quarantined or given a decoy; `{SELF} crawlers` lists them.")
    except Exception as e:  # noqa: BLE001 - reported as a warning
        add("warn", "overhead", f"Could not run the engine self-test ({str(e)[:80]}).", "Reinstall the package: pip install -U redme-shield")

    fails = sum(1 for r in rows if r["level"] == "fail")
    warns = sum(1 for r in rows if r["level"] == "warn")
    out = io["out"]
    if o["json"]:
        out(json.dumps({"ok": fails == 0, "cli": VERSION, "stack": "python", "fails": fails, "warns": warns, "checks": rows,
                        "overhead": perf and {"p50Us": perf["p50Us"], "p99Us": perf["p99Us"], "n": perf["n"]}}, indent=2, ensure_ascii=False))
    else:
        out(f"Redme Shield doctor (CLI {VERSION}, python)\n")
        tag = {"ok": "[ ok ]", "warn": "[warn]", "fail": "[FAIL]", "info": "[info]"}
        for r in rows:
            out(f"{tag[r['level']]} {r['area']:<14} {r['msg']}")
            if r["fix"]:
                out(f"{' ' * 22}-> {r['fix']}")
        out(f"\n{fails} failed, {warns} warning(s). {'Fix the failed checks above.' if fails else 'No blocking problem found.'}")
    return 0 if fails == 0 else 1


def _selftest(io: dict) -> int:
    """What the engine does to a prober, an ordinary client, a known crawler and a local client, in-process."""
    out = io["out"]
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REDME_SHIELD_")}
    os.environ["REDME_SHIELD_QUIET"] = "1"
    fails = 0
    try:
        s = _eng.Shield()

        def hit(path, ip):
            d = s.decide_request("GET", path, "", "app.example.com", ip, {})
            return (d[0], d[2]) if d else (0, b"")

        out(f"Redme Shield selftest (Python engine {VERSION}, in-process: no socket, no network, your application is not touched)\n")

        def row(n, what, want, ok):
            nonlocal fails
            fails += 0 if ok else 1
            out(f"  {'[ ok ]' if ok else '[FAIL]'} {n}. {what:<44} -> {want}")

        st, body = hit("/.env", "203.0.113.10")
        row(1, "GET /.env   from 203.0.113.10", "200, a decoy carrying a canary", st == 200 and bool(re.search(rb"[a-z][a-z0-9]{3}_[0-9a-f]{32}", body)))
        row(2, "GET /       from 203.0.113.10", "403, refused: the address is quarantined", hit("/", "203.0.113.10")[0] == 403)
        row(3, "GET /       from 198.51.100.7", "reaches the application", hit("/", "198.51.100.7")[0] == 0)
        st = hit("/.env", "66.249.66.1")[0]
        row(4, "GET /.env   from 66.249.66.1 (Googlebot range)", "reaches the application: known crawlers are never given a decoy", st == 0 and hit("/", "66.249.66.1")[0] == 0)
        st = hit("/.env", "127.0.0.1")[0]
        row(5, "GET /.env   from 127.0.0.1, then GET /", "decoy, then the application: loopback and private addresses are never refused", st == 200 and hit("/", "127.0.0.1")[0] == 0)
    finally:
        os.environ.pop("REDME_SHIELD_QUIET", None)
        os.environ.update(saved)
    if fails:
        out(f"\n{fails} step(s) failed.")
        return 1
    out("\nAll steps behaved as designed.")
    out("Against your running application, curl from the same machine shows step 5 (a decoy every time, no 403). To see steps 1 and 2,")
    out("name a documentation address in the header a local proxy would add:")
    out("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8000/.env    # 200 decoy")
    out("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8000/        # 403")
    return 0


def _utc_midnight(day: str) -> float:
    import calendar
    return float(calendar.timegm(time.strptime(day, "%Y-%m-%d")))


def _crawlers(o: dict, cwd: str, io: dict) -> int:
    out = io["out"]
    sub = o["rest"][0] if o["rest"] else "list"
    quiet = {"logger": lambda *a, **k: None}
    if sub == "list":
        ops = _eng.crawler_operators()
        if o["json"]:
            out(json.dumps({"snapshot": _eng.CRAWLER_SNAPSHOT, "operators": ops}, indent=2))
            return 0
        out(f"Known crawlers — built-in snapshot of {_eng.CRAWLER_SNAPSHOT} (recognised by source address, never by User-Agent)\n")
        for op in ops:
            out(f"  {op['id']:<16} {op['entries']:>5} published entries   {op['url'] or '(snapshot only: no list file is published)'}")
        out(f"\nSwitch off: REDME_SHIELD_CRAWLERS=off · leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,…> · newer ranges: `{SELF} crawlers update`.")
        return 0
    if sub == "check":
        ip = o["rest"][1] if len(o["rest"]) > 1 else ""
        file = o["out"] or os.environ.get("REDME_SHIELD_CRAWLERS_FILE") or ""
        s = _eng.Shield(crawler_dns=o["dns"], crawlers_file=file or None, known_crawlers="allow", **quiet)
        cid = s.verify_crawler(ip) if o["dns"] else s.crawler_of(ip)
        if o["json"]:
            out(json.dumps({"ip": ip, "crawler": cid or None, "dns": o["dns"], "snapshot": _eng.CRAWLER_SNAPSHOT, "source": s.stats()["crawlers"]["source"]}, indent=2))
        elif cid:
            out(f'{ip}: known crawler "{cid}"')
        else:
            out(f"{ip}: not a known crawler" + (" (published ranges and reverse DNS)" if o["dns"] else " (published ranges; add --dns to also try reverse DNS)"))
        return 0 if cid else 1
    if sub == "update":
        target = os.path.abspath(os.path.join(cwd, o["out"] or "redme-shield-crawlers.json"))
        if not o["json"]:
            out("Downloading the ranges each operator publishes (https, no redirects, 1 MB and 5 s per list)…")
        fetched = io["fetch_ranges"]()
        # The same checks the engine applies when it starts: a list that would not be taken is not written.
        rep = _eng.Shield(known_crawlers="allow", **quiet).load_crawler_ranges(fetched, "update")
        ops = {cid: fetched["ops"][cid] for cid in rep["updated"]}
        failed = dict(fetched.get("failed") or {})
        failed.update(rep["kept"])
        if not ops:
            if o["json"]:
                out(json.dumps({"ok": False, "written": None, "failed": failed}, indent=2))
            else:
                io["err"](f"No list could be used ({'; '.join(f'{k}: {v}' for k, v in failed.items())}). Nothing was written.")
            return 1
        if os.path.islink(target):
            raise RuntimeError(f"{target} is a symbolic link; it was left untouched. Choose another --out path.")
        _eng._cli_replace_file(target, (json.dumps({"format": 1, "updated": fetched.get("updated"), "ops": ops}, separators=(",", ":")) + "\n").encode("utf-8"), 0o644)
        if o["json"]:
            out(json.dumps({"ok": True, "written": target, "updated": list(ops), "failed": failed}, indent=2))
            return 0
        for cid in ops:
            out(f"  updated  {cid:<16} {len(ops[cid])} entries")
        for cid, why in failed.items():
            out(f"  kept     {cid:<16} built-in list stays in use ({why})")
        out(f"\nWrote {target}\nPoint the engine at it and restart: REDME_SHIELD_CRAWLERS_FILE={target}")
        out("The engine validates the file again when it starts and keeps its built-in list for any operator whose list is missing, invalid, less than half or more than three times as long, or covers far more address space.")
        return 0
    io["err"]("Usage: redme-shield crawlers [list | check <ip> [--dns] | update [--out <file>]]")
    return 2


def _refusal(o: dict) -> str:
    """Why the command line is not run, or an empty string when it is."""
    if o["bad"]:
        return o["bad"]
    if not o["cmd"]:
        return "No command given: the command comes first." if o["argc"] else ""
    if o["cmd"] not in COMMANDS:
        return f"Unknown command: {printable(o['cmd'], 40)}."
    return ""


def run(argv=None, cwd=None, io=None) -> int:
    """Runs one command and returns the exit code. `io` lets tests replace the network, the clock and the output; it
    is not a public interface."""
    o = parse_args(list(sys.argv[1:] if argv is None else argv))
    cwd = cwd or os.getcwd()

    def _out(line=""):
        print(line)

    def _write(text):
        sys.stdout.write(text)
        sys.stdout.flush()

    full = {"out": _out, "err": lambda line: print(line, file=sys.stderr), "write": _write, "opener": _eng._OPENER, "sleep": time.sleep,
            "clock": time.monotonic, "open_browser": _open_browser, "fetch_ranges": _eng.fetch_crawler_ranges}
    full.update(io or {})
    # Help and version answer first, whatever else was typed. Everything that is not a command of this tool is refused
    # here, before a file is written or a connection is made.
    if o["version"] and not o["help"]:
        full["out"](VERSION)
        return 0
    refusal = "" if o["help"] else _refusal(o)
    if refusal:
        full["err"](f"{refusal} Run `{SELF} --help`.")
        return 2
    if o["help"] or not o["cmd"]:
        return _help(full["out"])
    if o["cmd"] == "crawlers":
        return _crawlers(o, cwd, full)
    if o["cmd"] == "canary":
        return _canary(o, cwd, full)
    if o["cmd"] in ("doctor", "selfcheck"):
        return _doctor(o, cwd, full)
    if o["cmd"] == "status":
        return _status(cwd, full)
    if o["cmd"] == "selftest":
        return _selftest(full)
    if o["cmd"] == "init":
        return _init(o, cwd, full)
    full["err"](f"Unknown command: {printable(o['cmd'], 40)}. Run `{SELF} --help`.")
    return 2


CANARY_KINDS = {"key": "an API key", "bearer": "a bearer token", "session": "a session token", "reset": "a reset token"}


def _canary(o: dict, cwd: str, io: dict) -> int:
    """`canary`: a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is
    derived from the installation seed and the label, so nothing is stored, written or sent: the engines of this
    installation recognise it because they hold the same seed. The value goes to standard output, the notes to
    standard error."""
    out, err = io["out"], io["err"]
    label = o["rest"][0] if len(o["rest"]) == 1 else ""
    kind = o["kind"] or "key"
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,23}", label) or kind not in CANARY_KINDS:
        err("Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]\n"
            '  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, "_", "." and "-".')
        return 2
    settings, _ = _read_settings(cwd)
    seed = settings.get("REDME_SHIELD_SEED", {"value": "", "from": ""})
    secret = {"value": "", "from": ""}
    derived = "REDME_SHIELD_SEED"
    if len(seed["value"].strip()) < 16:
        # Without a seed the engines derive their canary key from the pairing secret.
        seed = {"value": "", "from": ""}
        secret = settings.get("REDME_SHIELD_SECRET", secret)
        derived = "REDME_SHIELD_SECRET"
    if not seed["value"] and not secret["value"]:
        err("No REDME_SHIELD_SEED in the environment or in .env: without it an engine would not recognise the value after a restart.\n"
            f"Run `{SELF} init --offline` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).")
        return 1
    place = (seed["from"] or secret["from"]).replace("environment", "the environment")
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REDME_SHIELD_")}
    os.environ["REDME_SHIELD_QUIET"] = "1"
    try:
        value = _eng.Shield(seed=seed["value"].strip(), secret=secret["value"].strip()).plant_canary(label, kind)
    finally:
        os.environ.pop("REDME_SHIELD_QUIET", None)
        os.environ.update(saved)
    if o["json"]:
        out(json.dumps({"label": label, "kind": kind, "value": value, "derived_from": derived, "read_from": place}, separators=(",", ":")))
        return 0
    out(value)
    err(f'\nA canary to plant: "{label}" ({CANARY_KINDS[kind]}), derived from {derived} ({place}). Nothing was stored or sent.')
    err("  • Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.")
    err("  • Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.")
    err(f"  • When it comes back you are told `planted:{label}` (on_event, stats()[\"recent\"], the log). The value itself is never logged or reported.")
    err("  • The engines must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.")
    err("  • To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.")
    return 0


def main(argv=None) -> None:
    try:
        code = run(argv)
    except KeyboardInterrupt:
        code = 130
    except Exception as e:  # noqa: BLE001 - one line, no traceback, no secret
        print(f"\n✗ {printable(e, 300)}", file=sys.stderr)
        code = 1
    raise SystemExit(code)


if __name__ == "__main__":
    main()
