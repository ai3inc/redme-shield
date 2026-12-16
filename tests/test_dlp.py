"""Response check (Python). Pure in-process: no sockets are opened. The ASGI and WSGI middlewares are called the way a
server calls them, and the rule server is a stubbed opener that signs its answers with a made-up pairing secret.
Every key, prefix and number in these tests is made up."""
import asyncio
import copy
import json
import os
import pickle
import pprint
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from test_policy import RuleServer  # noqa: E402  (also clears REDME_SHIELD_* and puts the engine on the path)
import redmeshield as rs  # noqa: E402
from redmeshield import Shield, ShieldMiddleware, ShieldWSGIMiddleware, dlp_anchor_is_too_broad, inspect_policy  # noqa: E402

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, "dlp_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
with open(os.path.join(HERE, "dlp_normal_samples.json"), encoding="utf-8") as _fh:
    NORMAL = json.load(_fh)
KEY = "zz-test-Ab3dEf6hIj9kLmNoPqRsTuVwXyZ0123456789_-abcd"
BODY = ('{"key":"%s"}' % KEY).encode()
LOCAL = Shield(seed=V["seed"])
# Every check in this file runs on a clock that stands still unless a test brings its own: the time limit of a response
# is a matter of the clock, and a busy machine must not end a check early.
_REAL_BEGIN = rs._DlpEngine.begin
rs._DlpEngine.begin = lambda self, ip, clock=None: _REAL_BEGIN(self, ip, clock or (lambda: 0.0))


def pieces(c):
    if "hex" in c:
        return [bytes.fromhex(c["hex"])]
    if "parts" in c:
        return ["".join(t * n for t, n in c["parts"]).encode()]
    if "pieces" in c:
        return [p.encode() for p in c["pieces"]]
    body = c["body"]
    if c.get("canary"):
        body = body.replace("{CANARY}", LOCAL.mint_canary(V["ip"], "env"))
    return [body.encode()]


def run(c, parts):
    t = [0.0]

    def clock():
        t[0] += c["clock_step_us"] / 1e6
        return t[0]

    # A clock that stands still unless the case brings its own (the one that tests the time budget does): a slow
    # machine never ends a check early.
    pol = dict(V["policy"], budget_us=50000)
    pol.update(c.get("policy") or {})
    return LOCAL._dlp_try(pol, parts, mode=c.get("mode", "swap"), ip=V["ip"], env=V["env"] if c.get("env") else None,
                          clock=clock if c.get("clock_step_us") else (lambda: 0.0), release_after=c.get("release_after", ()))


def totals(hits):
    m = {}
    for h in hits:
        k = (h["rule"], h["act"]) if isinstance(h, dict) else (h[0], h[1])
        m[k] = m.get(k, 0) + (h["n"] if isinstance(h, dict) else h[2])
    return m


class TestVectors(unittest.TestCase):
    def test_scan_vectors(self):
        for c in V["scan"]:
            with self.subTest(c["name"]):
                parts = pieces(c)
                whole = b"".join(parts)
                e = c["expect"]
                want = whole if e.get("same") else bytes.fromhex(e["out_hex"]) if "out_hex" in e else e["out"].encode()
                r = run(c, parts)
                out = b"".join(r["out"])
                self.assertEqual(len(out), len(whole), "the length never changes")
                self.assertEqual(out, want)
                self.assertEqual(totals(r["hits"]), totals(e["hits"]))
                self.assertEqual(r["why"], e["why"])
                self.assertEqual(r["partial"], e["partial"])
                if c["split"] != "all":
                    continue
                for i in range(len(whole) + 1):
                    r2 = run(c, [whole[:i], whole[i:]])
                    self.assertEqual(b"".join(r2["out"]), want, f"cut at {i}")
                    self.assertEqual(totals(r2["hits"]), totals(e["hits"]), f"cut at {i}")
                r3 = run(c, [whole[i:i + 1] for i in range(len(whole))])
                self.assertEqual(b"".join(r3["out"]), want, "one byte at a time")

    def test_broad_prefixes(self):
        for anchor, broad in V["broad"]:
            self.assertEqual(dlp_anchor_is_too_broad(anchor), broad, anchor)

    def test_the_table_of_broad_words_is_the_shared_one(self):
        self.assertEqual(sorted(rs._DLP_BROAD), V["broad_words"])
        self.assertGreaterEqual(len(V["broad_words"]), 180)
        # A prefix shaped like a field name, a path or markup is refused whatever the word in it.
        for a in ('"zzMadeUpField":"', "'zzfield':'", "/zz/made/up/", "zzfield=", "zz:made:", "<zzmade>", "{zzmade", "zzmade&x", "zz@made", "zz,made"):
            self.assertTrue(dlp_anchor_is_too_broad(a), a)

    def test_any_cutting_gives_the_bytes_of_the_uncut_response(self):
        seed = [7]

        def rnd(n):
            seed[0] = (seed[0] * 1103515245 + 12345) & 0x7FFFFFFF
            return seed[0] % n

        env = V["env"]
        pem = "-----BEGIN PRIVATE KEY-----\n" + "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7zzTESTzz" * 3 + "\n-----END PRIVATE KEY-----\n"
        bits = [KEY, KEY[:30], "zz-test-", "zz-te", "ZZKYABCDEFGH234567AB", "ZZKYABCDEFGH234567ABCD", "zzdb://app:S3cretPassw0rd!x@db", "zzdb://app:", "zzcache://u@h",
                "4111 1111 1111 1111", '"4111111111111111"', "4111 1111", " 5500-0000-0000-0004 ", env["ZZ_APP_SECRET"], env["ZZ_APP_SECRET"][:25], env["ZZ_SIGNING_TOKEN"],
                "zzm_AbCdEfGh0123456789AbCdEf", "zzd-0123456789abcdef0123456789abcdef", pem, pem[:80], "-----BEGIN ", "-----", " ", "\n", '":"', ",", ": ", '{"a":',
                "lorem ipsum ", "0123456789", "z", "-", "Z", "Q", "안녕", "=", "/", "https://example.com/x?y=1 "]
        c = {"env": True}
        for rnd_round in range(200):
            body = "".join(bits[rnd(len(bits))] for _ in range(3 + rnd(14)))
            whole = body.encode()
            want = b"".join(run(c, [whole])["out"])
            self.assertEqual(len(want), len(whole))
            for t in range(4):
                parts = []
                at = 0
                while at < len(whole):
                    n = 1 + rnd(3 if t == 0 else 40)
                    parts.append(whole[at:at + n])
                    at += n
                self.assertEqual(b"".join(run(c, parts)["out"]), want, f"round {rnd_round}: {body!r} cut as {[len(p) for p in parts]}")

    def test_ordinary_responses_nothing_found_nothing_changed(self):
        self.assertGreaterEqual(len(NORMAL["samples"]), 20)
        for s in NORMAL["samples"]:
            whole = s["body"].encode()
            r = run({"env": True}, [whole])
            self.assertEqual(r["hits"], [], s["name"])
            self.assertEqual(r["why"], "", s["name"])
            self.assertEqual(b"".join(r["out"]), whole, s["name"])
            if len(r["out"]) == 1:
                self.assertIs(r["out"][0], whole, "an untouched piece is passed on as the very object that came in")
            parts = [whole[i:i + 97] for i in range(0, len(whole), 97)]
            r2 = run({"env": True}, parts)
            self.assertEqual(r2["hits"], [], s["name"])
            self.assertEqual(b"".join(r2["out"]), whole, s["name"])


def engine(section=None, mode="swap", vault=None, shield=LOCAL):
    return shield._dlp_build(rs._validate_dlp(dict(section or V["policy"], budget_us=50000))["value"], mode, vault)


class TestEngine(unittest.TestCase):
    def test_a_piece_without_a_candidate_goes_out_at_once_and_whole(self):
        eng = engine()
        st = eng.begin(V["ip"])
        event = b'data: {"delta":"hello"}\n\n'
        for _ in range(1000):
            self.assertIs(eng.feed(st, event, False), event)
            self.assertEqual(st.carry, b"")
        out = eng.feed(st, ("data: " + KEY[:20]).encode(), False)
        self.assertEqual(out, b"data: ")
        self.assertEqual(st.carry, KEY[:20].encode())
        held = 0
        for _ in range(40):
            eng.feed(st, b"Ab3dEf6hIj9kLmNoPqRsTuVwXyZ012", False)
            held = max(held, len(st.carry))
        self.assertLessEqual(held, 512)
        st2 = eng.begin(V["ip"])
        eng.feed(st2, b"-----BEGIN PRIVATE KEY-----\n", False)
        held = 0
        for _ in range(400):
            eng.feed(st2, b"MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7\n", False)
            held = max(held, len(st2.carry))
        self.assertLessEqual(held, 8192)
        self.assertEqual(st2.carry, b"", "a block that grows past the limit is let go")

    def test_a_made_up_value_says_nothing_about_the_value_it_replaces(self):
        a = b"".join(run({}, [("k=%s " % KEY).encode()])["out"]).decode()
        other = "zz-test-9z8Y7x6W5v4U3t2S1r0QpOnMlKjIhGfEdCbA_-zyxw0"
        self.assertEqual(len(other), len(KEY))
        b = b"".join(run({}, [("k=%s " % other).encode()])["out"]).decode()
        self.assertEqual(a, b)
        self.assertTrue(LOCAL.verify_canary(a))
        elsewhere = Shield(seed="zz-another-installation-seed-000")
        c = b"".join(elsewhere._dlp_try(V["policy"], [("k=%s " % KEY).encode()], ip=V["ip"])["out"]).decode()
        self.assertNotEqual(a, c)

    def test_environment_values_cannot_be_printed_or_serialised(self):
        secret = V["env"]["ZZ_APP_SECRET"]
        os.environ["ZZ_APP_SECRET"] = secret
        h = RuleServer(dlp="swap", dlp_env=["ZZ_APP_SECRET"], dlp_env_swap=True, seed=V["seed"])
        try:
            s = h.s
            self.assertGreaterEqual(s.stats()["dlp"]["env_values"], 1)
            s._dlp_apply(rs._validate_dlp(V["policy"])["value"])
            seen = [json.dumps(s.stats()), repr(s), str(s), repr(s.__dict__), pprint.pformat(vars(s), depth=12), repr(s._dlp), repr(s._dlp_vault), str(s._dlp_vault),
                    repr(s._dlp._by_first), json.dumps(h.events, default=repr), repr(s._pol)]
            for text in seen:
                self.assertNotIn(secret, text)
                self.assertNotIn(secret[4:24], text)
            for obj in (s._dlp, s._dlp_vault):
                with self.assertRaises(TypeError):
                    pickle.dumps(obj)
                with self.assertRaises(TypeError):
                    copy.deepcopy(obj)
                self.assertFalse(hasattr(obj, "__dict__"))
            body = ('{"a":"%s"}' % secret).encode()
            out = wsgi(s, body=body)
            self.assertNotIn(secret.encode(), out["body"])
            self.assertEqual(len(out["body"]), len(body))
        finally:
            h.restore()
            del os.environ["ZZ_APP_SECRET"]


# ---- the middlewares, called the way a server calls them --------------------------------------------------------------

_REV = [1]


def dlp_doc(**over):
    _REV[0] += 1
    pol = dict(V["policy"], budget_us=50000)   # tests that are about the time budget name a smaller one
    pol.update(over)
    return {"version": f"v{_REV[0]}", "seq": 1000 + _REV[0], "ent": {"plan": "pro", "features": ["dlp"]}, "policy": {"rev": _REV[0], "dlp": pol}}


def wsgi(shield, path="/api/me", method="GET", body=BODY, status="200 OK", ctype="application/json", extra=(), headers=None, how="list", environ_extra=None):
    """One request through the WSGI middleware. `how`: list | generator | write | file."""
    closed = []
    sent = {"status": None, "headers": None, "calls": 0, "written": []}

    def app(environ, start_response):
        hs = ([("Content-Type", ctype)] if ctype else []) + list(extra)
        parts = body if isinstance(body, list) else [body]
        if how == "list":
            start_response(status, hs + [("Content-Length", str(sum(len(p) for p in parts)))])
            return parts
        if how == "write":
            write = start_response(status, hs)
            for p in parts:
                write(p)
            return []
        if how == "file":
            start_response(status, hs)
            return environ["wsgi.file_wrapper"](parts)

        class Gen:
            def __init__(self):
                self.it = None

            def __iter__(self):
                start_response(status, hs)   # a generator application: the headers come with the first piece
                self.it = iter(parts)
                return self

            def __next__(self):
                return next(self.it)

            def close(self):
                closed.append(True)

        return Gen()

    def start_response(st, hs, exc_info=None):
        sent["status"], sent["headers"] = st, list(hs)
        sent["calls"] += 1
        return sent["written"].append

    class FileWrapper:
        def __init__(self, parts):
            self.parts = parts

        def __iter__(self):
            return iter(self.parts)

    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "HTTP_HOST": "app.example.com", "REMOTE_ADDR": V["ip"], "wsgi.file_wrapper": FileWrapper}
    for k, v in (headers or {}).items():
        environ["HTTP_" + k.upper().replace("-", "_")] = v
    environ.update(environ_extra or {})
    resp = ShieldWSGIMiddleware(app, shield)(environ, start_response)
    out = []
    first_at = None
    for piece in resp:
        if first_at is None:
            first_at = sent["calls"]
        out.append(piece)
    if hasattr(resp, "close"):
        resp.close()
    return {"status": sent["status"], "headers": dict((k.lower(), v) for k, v in sent["headers"] or []), "body": b"".join(sent["written"]) + b"".join(out),
            "pieces": out, "resp": resp, "closed": closed, "calls": sent["calls"]}


def asgi(shield, path="/api/me", method="GET", messages=None, headers=None, body=BODY, status=200, ctype=b"application/json", extra=(), length=True, pause=None):
    """One request through the ASGI middleware. Returns the messages the server was sent, with the time of each."""
    sent = []

    async def app(scope, receive, send):
        if messages is not None:
            for m in messages:
                if callable(m):
                    await m()
                else:
                    await send(m)
            return
        hs = ([(b"content-type", ctype)] if ctype else []) + list(extra)
        parts = body if isinstance(body, list) else [body]
        if length:
            hs.append((b"content-length", str(sum(len(p) for p in parts)).encode()))
        await send({"type": "http.response.start", "status": status, "headers": hs})
        for i, p in enumerate(parts):
            if pause and i:
                await asyncio.sleep(pause)
            await send({"type": "http.response.body", "body": p, "more_body": i < len(parts) - 1})

    async def send(msg):
        sent.append((time.perf_counter(), msg))

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {"type": "http", "method": method, "path": path, "query_string": b"", "client": (V["ip"], 1234),
             "headers": [(b"host", b"app.example.com")] + [(k.encode(), v.encode()) for k, v in (headers or {}).items()]}

    async def go():
        await ShieldMiddleware(app, shield)(scope, receive, send)
        await asyncio.sleep(0)

    asyncio.run(go())
    start = next((m for _, m in sent if m["type"] == "http.response.start"), None)
    return {"sent": sent, "status": start and start["status"], "headers": {bytes(k).decode().lower(): bytes(v).decode() for k, v in (start or {}).get("headers", [])},
            "body": b"".join(m.get("body", b"") for _, m in sent if m["type"] == "http.response.body"), "order": [m["type"] for _, m in sent]}


class Paired(unittest.TestCase):
    def paired(self, over=None, **kw):
        kw.setdefault("dlp", "swap")
        kw.setdefault("seed", V["seed"])
        kw.setdefault("dlp_limits", {"budget_us": 10000})   # room for a slow machine; the tests about limits name their own
        h = RuleServer(**kw)
        self.addCleanup(h.restore)
        h.doc = dlp_doc(**(over or {}))
        h.s.refresh_now()
        return h

    def sent_events(self, h):
        out = []
        while not h.s._q.empty():
            out.append(h.s._q.get_nowait())
        return out


class TestSwitches(Paired):
    def test_switched_on_without_a_paired_workspace_or_without_rules_from_it_the_engine_says_so_once(self):
        ev = []
        s = Shield(seed=V["seed"], dlp="detect", on_event=ev.append)
        said = [e for e in ev if e.get("type") == "log" and e.get("code") == "dlp_unpaired"]
        self.assertEqual(len(said), 1)
        self.assertIn("dlp=detect is set, but this engine is not paired", said[0]["message"])
        self.assertEqual((s.stats()["dlp"]["enabled"], s.stats()["dlp"]["local"]), (False, "detect"))
        none = []
        Shield(seed=V["seed"], on_event=none.append)
        self.assertFalse(any(e.get("code") == "dlp_unpaired" for e in none), "nothing is said when the check is off")
        # Paired, and the policy of the workspace holds no response rules.
        h = RuleServer(seed=V["seed"], dlp="swap")
        self.addCleanup(h.restore)
        for rev in (1, 2):
            h.doc = {"version": f"n{rev}", "ent": {"plan": "free", "features": []}, "policy": {"rev": rev}}
            self.assertTrue(h.s.refresh_now())
        self.assertEqual(len([e for e in h.events if e.get("code") == "dlp_no_policy"]), 1, "once")
        self.assertFalse(any(e.get("code") == "dlp_unpaired" for e in h.events))
        ok = self.paired()
        self.assertFalse(any(e.get("code") == "dlp_unpaired" for e in ok.events))

    def test_off_by_default(self):
        h = RuleServer(seed=V["seed"])
        self.addCleanup(h.restore)
        h.doc = dlp_doc()
        h.s.refresh_now()
        self.assertEqual(h.list_headers[0].get("x-shield-caps"), "p2;fleet1;chain1;usage1;td1")
        self.assertIsNone(h.s._dlp)
        st = h.s.stats()
        self.assertEqual((st["dlp"]["enabled"], st["dlp"]["local"], st["dlp"]["mode"]), (False, "off", "off"))
        self.assertEqual(st["cloud"]["policy"]["sections"], [])
        self.assertEqual(wsgi(h.s)["body"], BODY)
        self.assertEqual(asgi(h.s)["body"], BODY)
        r = wsgi(h.s)
        self.assertIs(type(r["resp"]), list, "the application's own return value")

    def test_the_lower_of_the_local_setting_and_the_policy(self):
        for local, policy, want in (("swap", "swap", "swap"), ("detect", "swap", "detect"), ("swap", "detect", "detect"), ("swap", "off", "off"), ("detect", "detect", "detect")):
            h = self.paired({"mode": policy}, dlp=local)
            self.assertEqual(h.list_headers[0].get("x-shield-caps"), "p2;fleet1;dlp1;chain1;usage1;td1")
            self.assertEqual(h.s.stats()["dlp"]["mode"], want, (local, policy))
            for call in (wsgi, asgi):
                r = call(h.s)
                self.assertEqual(r["body"] == BODY, want != "swap", (local, policy, call.__name__))
                self.assertEqual(r["headers"]["content-length"], str(len(BODY)))
            self.assertEqual(h.s.stats()["dlp"]["hits"], 0 if want == "off" else 2)
        for env in ("detect", "swap"):
            os.environ["REDME_SHIELD_DLP"] = env
            try:
                h = RuleServer()
                self.addCleanup(h.restore)
                self.assertEqual(h.s.stats()["dlp"]["local"], env)
            finally:
                del os.environ["REDME_SHIELD_DLP"]
        off = RuleServer(dlp="swap", policy="off")
        self.addCleanup(off.restore)
        self.assertFalse(off.s.stats()["dlp"]["enabled"])

    def test_an_unsigned_or_refused_policy_never_reaches_a_response(self):
        h = RuleServer(dlp="swap", seed=V["seed"])
        self.addCleanup(h.restore)
        h.sign = False
        h.doc = dlp_doc()
        h.s.refresh_now()
        self.assertIsNone(h.s._dlp)
        self.assertEqual(wsgi(h.s)["body"], BODY)
        h.sign = True
        h.doc = dlp_doc(rules=[{"id": "x", "kind": "prefix_token", "anchor": '"key":"z', "charset": "b64url", "min": 16, "max": 200, "act": "swap"},
                               {"id": "y", "kind": "prefix_token", "anchor": "the ", "charset": "b64url", "min": 16, "max": 200, "act": "swap"}])
        h.s.refresh_now()
        self.assertIsNone(h.s._dlp)
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"]["dlp"], "broad_anchor")
        text = b"the quick brown fox jumps over the lazy dog 0123456789"
        self.assertEqual(wsgi(h.s, body=text, ctype="text/plain")["body"], text)

    def test_the_policy_goes_when_it_is_withdrawn(self):
        h = self.paired()
        self.assertNotEqual(wsgi(h.s)["body"], BODY)
        _REV[0] += 1
        h.doc = {"version": "v-none", "seq": 999999, "ent": {"plan": "free", "features": []}, "policy": {"rev": _REV[0]}}
        h.s.refresh_now()
        self.assertIsNone(h.s._dlp)
        self.assertEqual(wsgi(h.s)["body"], BODY)


class TestResponses(Paired):
    def test_a_replaced_value_keeps_the_length_and_comes_back_as_a_canary(self):
        h = self.paired()
        for call in (wsgi, asgi):
            r = call(h.s)
            self.assertNotEqual(r["body"], BODY)
            self.assertEqual(len(r["body"]), len(BODY))
            self.assertEqual(r["headers"]["content-length"], str(len(BODY)))
            self.assertEqual(r["headers"]["cache-control"], "private, no-store")
            fake = json.loads(r["body"])["key"]
            self.assertTrue(fake.startswith("zz-test-") and len(fake) == len(KEY))
        dec = h.s.decide_request("GET", "/api/data", "", "app.example.com", "45.7.7.7", {"authorization": "Bearer " + fake})
        self.assertEqual(dec[0], 403)
        self.assertTrue(h.s.blocked(ip="45.7.7.7"))
        self.assertTrue(any(e["type"] == "canary_trip" for e in h.events))
        # The report says that the canary is one that replaced a value in a response; any other canary does not.
        h.s.decide_request("GET", "/api/data", "", "app.example.com", "45.7.7.8", {"authorization": "Bearer " + h.s.mint_canary("45.1.1.1", "env")})
        trips = [(e["ip"], e["detail"].get("kind"), ",".join(sorted(e["detail"]))) for e in self.sent_events(h) if e["kind"] == "canary_trip"]
        self.assertEqual(trips, [("45.7.7.7", "dlp", "kind,narrow,path,ua"), ("45.7.7.8", None, "narrow,path,ua")])
        again = wsgi(h.s, body=r["body"])
        self.assertEqual(again["body"], r["body"])
        self.assertEqual(h.s.stats()["dlp"]["hits"], 2)

    def test_caching_headers(self):
        h = self.paired(dlp_no_store=False)
        for call, extra in ((wsgi, [("Cache-Control", "public, max-age=60")]), (asgi, [(b"cache-control", b"public, max-age=60")])):
            r = call(h.s, extra=extra)
            self.assertNotEqual(r["body"], BODY)
            self.assertEqual(r["headers"]["cache-control"], "public, max-age=60")
        h2 = self.paired()
        for call, extra in ((wsgi, [("Cache-Control", "public, max-age=60")]), (asgi, [(b"cache-control", b"public, max-age=60")])):
            r = call(h2.s, extra=extra)
            self.assertEqual(r["headers"]["cache-control"], "private, no-store", "replaced: for this client only")
            d = call(h2.s, body=b"nothing here", ctype="text/plain" if call is wsgi else b"text/plain", extra=extra)
            self.assertEqual(d["headers"]["cache-control"], "public, max-age=60", "nothing replaced: the headers are the application's")
            self.assertEqual(d["body"], b"nothing here")
        # A streamed response (no Content-Length): its headers go out at once and are never changed.
        r = asgi(h2.s, body=[b"a=", KEY.encode(), b" "], ctype=b"text/plain", length=False)
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertNotIn("cache-control", r["headers"])
        self.assertEqual(r["order"][0], "http.response.start")

    def test_responses_that_are_not_looked_at(self):
        h = self.paired({"skip_prefixes": ["/Downloads/"]}, dlp_allow_paths=["/account/keys"], test_token="zz-test-token-0123456789")
        cases = [
            ("an image", {"ctype": "image/png"}),
            ("no content type", {"ctype": ""}),
            ("a type the policy does not name", {"ctype": "application/octet-stream"}),
            ("compressed by the application", {"extra": [("Content-Encoding", "gzip")]}),
            ("a part of a file", {"status": "206 Partial Content", "extra": [("Content-Range", "bytes 0-58/100")]}),
            ("a download", {"extra": [("Content-Disposition", 'attachment; filename="export.json"')]}),
            ("UTF-16 text", {"ctype": "text/html; charset=utf-16"}),
            ("a path the operator excluded", {"path": "/account/keys/new"}),
            ("a path the policy excludes", {"path": "/downloads/report"}),
            ("a static file", {"path": "/assets/app.3f9a.js", "ctype": "text/javascript"}),
            ("a request with the test token", {"headers": {"x-redme-shield-test": "zz-test-token-0123456789"}}),
            ("a HEAD request", {"method": "HEAD"}),
        ]
        for name, c in cases:
            self.assertEqual(wsgi(h.s, **c)["body"], BODY, name)
            a = dict(c)
            if "ctype" in a:
                a["ctype"] = a["ctype"].encode()
            if "status" in a:
                a["status"] = int(a["status"][:3])
            if "extra" in a:
                a["extra"] = [(k.lower().encode(), v.encode()) for k, v in a["extra"]]
            self.assertEqual(asgi(h.s, **a)["body"], BODY, name + " (ASGI)")
        self.assertEqual(h.s.stats()["dlp"]["hits"], 0)
        self.assertEqual(h.s.stats()["dlp"]["responses"], 0)
        # (An `Upgrade` header of the request decides nothing: whoever sends the request could switch the check off with it.)
        for c in ({}, {"ctype": "text/html; charset=utf-8"}, {"ctype": "text/event-stream"}, {"extra": [("Content-Encoding", "identity")]}, {"status": "500 Internal Server Error"},
                  {"headers": {"upgrade": "websocket", "connection": "Upgrade"}}, {"headers": {"upgrade": "x"}}):
            self.assertNotEqual(wsgi(h.s, **c)["body"], BODY, str(c))
        for hdrs in ({"upgrade": "websocket", "connection": "Upgrade"}, {"upgrade": "x"}):
            self.assertNotEqual(asgi(h.s, headers=hdrs)["body"], BODY, str(hdrs) + " (ASGI)")
        # What the engine answers itself (a decoy) does not pass through the check.
        r = wsgi(h.s, path="/.env")
        self.assertEqual(h.s.stats()["dlp"]["responses"], 9)
        self.assertNotIn(b"key", r["body"][:5])

    def test_wsgi_shapes(self):
        h = self.paired()
        # A list stays a list of the same length (a server may take its length for the size of the response).
        r = wsgi(h.s)
        self.assertIs(type(r["resp"]), list)
        self.assertEqual(len(r["resp"]), 1)
        r = wsgi(h.s, body=[b'{"key":"', KEY.encode(), b'"}'])
        self.assertEqual(len(r["resp"]), 3)
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(BODY))
        # A generator: piece by piece, close() passed on, headers given when the first piece is asked for.
        r = wsgi(h.s, body=[b'{"key":"' + KEY[:20].encode(), KEY[20:].encode() + b'"}', b"\n"], how="generator")
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(BODY) + 1)
        self.assertEqual(r["closed"], [True])
        self.assertEqual(r["pieces"][0], b'{"key":"', "what stands before a candidate does not wait")
        # The legacy write() callable and a file handed to the server are passed through untouched.
        r = wsgi(h.s, how="write")
        self.assertEqual(r["body"], BODY)
        r = wsgi(h.s, how="file")
        self.assertEqual(r["body"], BODY)
        self.assertEqual(type(r["resp"]).__name__, "FileWrapper", "the server still sees its own file wrapper")
        # An application that fails after the headers: the exception is the application's, and close() still runs.
        def boom(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])

            def gen():
                yield b"a=" + KEY[:20].encode()
                raise RuntimeError("application error")
            return gen()

        resp = ShieldWSGIMiddleware(boom, h.s)({"REQUEST_METHOD": "GET", "PATH_INFO": "/x", "REMOTE_ADDR": V["ip"]}, lambda *a: (lambda data: None))
        got = [next(resp)]
        with self.assertRaises(RuntimeError):
            next(resp)
        resp.close()
        self.assertEqual(got, [b"a="])

    def test_asgi_stream_every_event_leaves_when_it_is_sent(self):
        h = self.paired()
        log = []
        seen_after = []

        async def run_stream():
            async def app(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
                seen_after.append(len(log))
                for i in range(200):
                    await send({"type": "http.response.body", "body": b'data: {"delta":" token%d"}\n\n' % i, "more_body": True})
                    seen_after.append(len(log))
                # A key spread over three events is still replaced.
                await send({"type": "http.response.body", "body": b"data: " + KEY[:11].encode(), "more_body": True})
                await send({"type": "http.response.body", "body": KEY[11:30].encode(), "more_body": True})
                await send({"type": "http.response.body", "body": KEY[30:].encode() + b"\n\n", "more_body": True})
                await send({"type": "http.response.body", "body": b"data: [DONE]\n\n", "more_body": False})

            async def send(msg):
                log.append(msg)

            scope = {"type": "http", "method": "GET", "path": "/v1/stream", "query_string": b"", "client": (V["ip"], 1), "headers": []}
            await ShieldMiddleware(app, h.s)(scope, None, send)

        asyncio.run(run_stream())
        # After every send of the application, the server had received exactly one more message, with the same bytes.
        self.assertEqual(seen_after, list(range(1, 202)))
        self.assertEqual(log[1]["body"], b'data: {"delta":" token0"}\n\n')
        body = b"".join(m.get("body", b"") for m in log[1:])
        self.assertNotIn(KEY.encode(), body)
        self.assertIn(b"data: zz-test-", body)
        self.assertTrue(body.endswith(b"data: [DONE]\n\n"))
        self.assertEqual(log[-1]["more_body"], False)
        self.assertEqual(h.s.stats()["dlp"]["swapped"], 1)

    def test_asgi_an_unfinished_candidate_is_let_go_after_100_ms(self):
        h = self.paired()
        log = []

        async def run_stream():
            async def app(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"The key starts with " + KEY[:12].encode(), "more_body": True})
                await asyncio.sleep(1.5)   # long after the 100 ms, however busy the machine is
                await send({"type": "http.response.body", "body": b" and that is all", "more_body": False})

            async def send(msg):
                log.append((time.perf_counter(), msg))

            scope = {"type": "http", "method": "GET", "path": "/v1/stream", "query_string": b"", "client": (V["ip"], 1), "headers": []}
            await ShieldMiddleware(app, h.s)(scope, None, send)
            await asyncio.sleep(0.15)

        asyncio.run(run_stream())
        bodies = [(t, m["body"]) for t, m in log if m["type"] == "http.response.body"]
        self.assertEqual([b for _, b in bodies], [b"The key starts with ", KEY[:12].encode(), b" and that is all"])
        waited = bodies[1][0] - bodies[0][0]
        self.assertTrue(0.09 <= waited < 1.4, waited)
        self.assertEqual([m.get("more_body") for _, m in log[1:]], [True, True, False])
        self.assertEqual(h.s.stats()["dlp"]["partial"], 1)
        self.assertEqual(len(log), 4, "nothing is sent after the response has ended")

    def test_a_key_in_two_pieces_with_the_hold_ending_between_does_not_go_out_whole(self):
        first = b"a=" + KEY[:30].encode()          # `zz-test-` and 22 more: short of the 40 a key has, so the wait ends with it as it is
        second = KEY[30:].encode() + b" "
        whole = first + second
        # ASGI: the 100 ms timer ends the wait (the pause is long after it, however busy the machine is).
        h = self.paired()
        r = asgi(h.s, body=[first, second], ctype=b"text/plain", length=False, pause=0.5)
        self.assertEqual(r["order"], ["http.response.start", "http.response.body", "http.response.body", "http.response.body"])
        sent = [m["body"] for _, m in r["sent"] if m["type"] == "http.response.body"]
        self.assertEqual(sent[:2], [b"a=", KEY[:30].encode()], "the first part went out when the timer ended the wait")
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(whole))
        self.assertTrue(r["body"].startswith(first))
        self.assertNotEqual(sent[2][:21], KEY[30:].encode(), "what follows of the value is replaced when it comes")
        self.assertEqual(sent[2][21:], b" ")
        self.assertEqual(h.s.stats()["dlp"]["partial"], 1)
        # WSGI: nothing is sent between two pieces, so the held part joins the next piece (no timer, no release)...
        h = self.paired()
        r = wsgi(h.s, body=[first, second], how="generator", ctype="text/plain")
        self.assertEqual(r["pieces"][0], b"a=")
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(whole))
        self.assertEqual(h.s.stats()["dlp"]["swapped"], 1)
        # ...and when the hold does end between two pieces (here the engine is made to let go before the second piece
        # is looked at, as the timer does in ASGI) the wrapper passes on what was let go and the replaced rest.
        real_feed = rs._DlpEngine.feed

        def feed_after_the_hold_ended(eng, st, chunk, final):
            let_go = eng.release(st) if st.carry and chunk and not final else b""
            return let_go + real_feed(eng, st, chunk, final)

        rs._DlpEngine.feed = feed_after_the_hold_ended
        self.addCleanup(setattr, rs._DlpEngine, "feed", real_feed)
        h = self.paired()
        r = wsgi(h.s, body=[first, second], how="generator", ctype="text/plain")
        self.assertEqual(r["pieces"][0], b"a=")
        self.assertTrue(r["pieces"][1].startswith(KEY[:30].encode()))
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(whole))
        self.assertNotEqual(r["body"][len(first):len(first) + 21], KEY[30:].encode())
        self.assertTrue(r["body"].endswith(b" "))

    def test_asgi_ordinary_text_after_a_piece_that_ends_with_a_hyphen_is_left_as_it_is(self):
        # A piece that merely ends with the first character of a rule (here `-`, as in `-----BEGIN`) waits 100 ms; when
        # the wait ends, what comes next is ordinary text and is not touched, whatever the policy replaces.
        for ctype, first, second in ((b"text/plain", b"Our method is state-", b"of the art."),
                                     (b"application/json", b'{"delta":-', b"12345}"),
                                     (b"text/event-stream", b'data: {"t":"-----BEGIN', b' the game"}\n\n'),
                                     (b"text/plain", b"see zz-test-lear", b"ning materials today"),
                                     (b"text/plain", b"card 4111 1111 11", b"11 1111 next")):
            with self.subTest(first=first):
                h = self.paired()
                r = asgi(h.s, body=[first, second], ctype=ctype, length=False, pause=0.5)
                sent = [m["body"] for _, m in r["sent"] if m["type"] == "http.response.body"]
                self.assertEqual(len(sent), 3, "the wait ended between the two pieces")
                self.assertEqual(r["body"], first + second)
                self.assertEqual(h.s.stats()["dlp"]["partial"], 1)
                self.assertEqual(h.s.stats()["dlp"]["hits"], 0)

    def test_what_follows_of_a_value_that_was_let_go_is_replaced_within_limits(self):
        def out_of(parts):
            r = run({"release_after": [0]}, parts)
            self.assertEqual(r["partial"], 1)
            return r["out"], b"".join(r["out"])

        # The rest is replaced as far as the longest value of the rule goes (200 bytes with the 20 that went out); the
        # text here is longer than that.
        rest = b"A1" * 400
        _, got = out_of([b"a=zz-test-Ab3dEf6hIj9k", rest])
        self.assertEqual(len(got), 22 + len(rest))
        self.assertEqual(got[:22], b"a=zz-test-Ab3dEf6hIj9k")
        self.assertEqual(got[22 + 180:], rest[180:])
        self.assertGreater(sum(1 for a, b in zip(got[22:22 + 180], rest) if a != b), 140)
        # A key block: line ends and backslashes inside the rest stay, the end line is not touched.
        line = b"MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7zzTESTzzAbCd"
        body = b"BKYwggSiAgEAAoIBAQC7zzTESTzzAbCd\r\n" + line + b"\\n" + line + b"\nQkLm\n"
        end = b"-----END PRIVATE KEY-----\n"
        _, got = out_of([b"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASC", body + end])
        rest_out = got[len(b"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASC"):]
        self.assertEqual(len(rest_out), len(body + end))
        self.assertTrue(rest_out.endswith(end))
        kept = [k for k, b in enumerate(body) if b in (10, 13, 92)]
        self.assertEqual(len(kept), 5)
        for k in kept:
            self.assertEqual(rest_out[k], body[k], k)
        self.assertGreater(sum(1 for k, b in enumerate(body) if k not in kept and rest_out[k] != b), 0.8 * (len(body) - len(kept)))
        # In a JSON string a line end is a backslash and a letter: both stay, also where the cut is between them (the
        # rest then starts with the letter) - but not after a backslash that is itself escaped.
        head = b'{"k":"-----BEGIN PRIVATE KEY-----\\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSi'
        rest = b"n" + line + b"\\n" + line + b'\\nQkLm\\n-----END PRIVATE KEY-----\\n"}'
        _, got = out_of([head + b"\\", rest])
        part = rest[:rest.index(b"-")]
        rest_out = got[len(head) + 1:]
        self.assertEqual(len(rest_out), len(rest))
        self.assertEqual(rest_out[len(part):], rest[len(part):])
        kept = {k for k, b in enumerate(part) if b == 92 or k == 0 or part[k - 1] == 92}
        self.assertEqual(len(kept), 7)
        for k in kept:
            self.assertEqual(rest_out[k], part[k], k)
        self.assertGreater(sum(1 for k in range(len(part)) if k not in kept and rest_out[k] != part[k]), 0.8 * (len(part) - len(kept)))
        # A backslash that is itself escaped is not a line end and not key material: nothing follows it.
        _, got = out_of([head + b"\\\\", rest])
        self.assertEqual(got, head + b"\\\\" + rest)
        # Key material goes on only in whole lines: a sentence after an example key, the END line and a short line
        # that is not the last one stay as written.
        first = b"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASC"
        for rest, cut in ((b"BKYwggSi\nSave it as key.pem.\n", 8), (b"BKYwggSi\nDone\nand more\n", 8), (b"BKYwggSi... (truncated)\n", 0), (b"\nAPI_KEY=AbCd\n", 0)):
            _, got = out_of([first, rest])
            self.assertEqual(got[len(first) + cut:], rest[cut:], rest)
            self.assertEqual(got[len(first):len(first) + cut] != rest[:cut], cut > 0, rest)
        _, got = out_of([first + b"BKYwggSi\n-----", b"END PRIVATE KEY-----\n"])
        self.assertEqual(got, first + b"BKYwggSi\n-----END PRIVATE KEY-----\n")
        # A value that is only masked is masked in the rest too, whole.
        _, got = out_of([b"zzm_AbCdEfGh01", b"23456789AbCdEf and on"])
        self.assertEqual(got, b"zzm_AbCdEfGh01" + b"*" * 14 + b" and on")
        # A rule that only counts changes nothing in the rest, and neither does a rest that ends the value short of a key.
        _, got = out_of([b"zzd-0123456789abcdef", b"0123456789abcdef0123 "])
        self.assertEqual(got, b"zzd-0123456789abcdef0123456789abcdef0123 ")
        _, got = out_of([b"a=zz-test-Ab3d", b"Ef6h and the text goes on"])
        self.assertEqual(got, b"a=zz-test-Ab3dEf6h and the text goes on")
        # Whatever goes wrong while the wait is ended, what was held goes out as it is, the check stops, and nothing is raised.
        eng = engine()
        st = eng.begin(V["ip"])
        eng.feed(st, b"a=zz-test-Ab3dEf6hIj9k", False)
        st.held = object()
        self.assertEqual(eng.release(st), b"zz-test-Ab3dEf6hIj9k")
        self.assertTrue(st.done)
        self.assertEqual((st.why, st.carry, st.cont), ("error", b"", None))

    def test_text_without_a_value_comes_out_unchanged_however_it_is_cut_and_wherever_the_wait_ends(self):
        # Text without any value in it, cut at random places with the wait ending after every piece, must come out as
        # it went in. The words below are the ones that begin like a value. The seed is fixed: every run checks the same
        # texts (the generator is the one of the Node.js test, so the texts are the same there).
        seed = [0x2f6e2b1]

        def rnd(n):
            seed[0] = (seed[0] * 1103515245 + 12345) & 0xFFFFFFFF
            return (seed[0] >> 8) % n

        words = ["The", "file", "starts", "with", "-----BEGIN PRIVATE KEY-----", "and", "then", "base64", "lines", "follow.", "state-of-the-art",
                 '{"delta":-12345}', "- milk", "$ ls -la", "zz-test-plan", "zz-", "zz-testing", "ZZKY", "ZZKYoto", "zzm_", "zzdb://localhost:5432/app",
                 "zzcache://cache-1:6379", "zzdb://app:${DB_PASSWORD}@db/x", "zzdb://app:password@db/x", "order 5500 0000 0000 0004 1234", "2024 1215 0930 1122",
                 "4111", "1111 1111", 'data: {"t":"-"}\n\n', "-----BEGIN", "-----BEGIN PRIVATE KEY-----\nis the first line", "PRIVATE KEY-----", "-----END PRIVATE KEY-----",
                 "Qw3rTy", "Qw3rTy-zz", "Qw3rTy-zz-violin", "eyJhbGciOi", "\\n", '"', ",", ".", "\n", "키 머리 줄", "sk-learn", "token", "s", "z"]
        # Words are divided as in text: glued together, the ones above would add up to something that is a value in all but length.
        seps = [" ", " ", " ", "\n", ", ", '": "', ". ", "/", "\t", "="]
        policy = dict(V["policy"], budget_us=50000, rules=[dict(r, act="mask" if r["kind"] == "luhn_card" else "swap") if r["act"] == "detect" else r for r in V["policy"]["rules"]])

        def scan(parts, release_after):
            return LOCAL._dlp_try(policy, parts, mode="swap", ip=V["ip"], env=V["env"], clock=lambda: 0.0, release_after=release_after)

        texts = 4000
        checked = 0
        for _ in range(texts):
            text = ""
            for _w in range(3 + rnd(10)):
                text += words[rnd(len(words))] + seps[rnd(len(seps))]
            whole = text.encode()
            if b"".join(scan([whole], ())["out"]) != whole:
                continue   # the words happened to add up to a value
            parts = []
            at = 0
            while at < len(whole):
                n = 1 + rnd(24)
                parts.append(whole[at:at + n])
                at += n
            res = scan(parts, tuple(range(len(parts))))
            self.assertEqual(b"".join(res["out"]).decode("latin1"), whole.decode("latin1"), f"changed: {[p.decode('utf-8', 'replace') for p in parts]}")
            checked += 1
        self.assertGreater(checked, texts * 0.75, f"only {checked} texts were checked")

    def test_asgi_other_messages_and_failures_pass(self):
        h = self.paired()
        # A message kind the check does not know, and a body that is not bytes.
        r = asgi(h.s, messages=[{"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain"), (b"content-length", b"3")]},
                                {"type": "http.response.zerocopysend", "file": 3}])
        self.assertEqual(r["order"], ["http.response.start", "http.response.zerocopysend"])
        r = asgi(h.s, body=[bytearray(b"a="), memoryview(KEY.encode()), b" "], ctype=b"text/plain")
        self.assertNotIn(KEY.encode(), r["body"])
        self.assertEqual(len(r["body"]), len(KEY) + 3)
        # An application that raises after the start message: the start message still reaches the server.
        async def boom():
            raise RuntimeError("application error")

        with self.assertRaises(RuntimeError):
            asgi(h.s, messages=[{"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain"), (b"content-length", b"3")]}, boom])

    def test_fail_open(self):
        h = self.paired({"budget_us": 2000})
        eng = h.s._dlp
        real = type(eng).begin
        n = [0]

        def clock():
            n[0] += 1
            if n[0] > 2:
                raise RuntimeError("boom")
            return 0.0

        body = [("a=%s " % KEY).encode(), ("b=%s " % KEY).encode(), ("c=%s " % KEY).encode()]
        try:
            rs._DlpEngine.begin = lambda self, ip, _clock=None: real(self, ip, clock)
            for call, ct in ((wsgi, "text/plain"), (asgi, b"text/plain")):
                n[0] = 0
                r = call(h.s, body=list(body), ctype=ct, **({"how": "generator"} if call is wsgi else {}))
                self.assertTrue(r["body"].endswith(body[1] + body[2]), call.__name__)
                self.assertEqual(len(r["body"]), sum(len(b) for b in body))
            self.assertEqual(h.s.stats()["dlp"]["skipped"]["error"], 2)

            def broken(self, ip, _clock=None):
                raise RuntimeError("boom")

            rs._DlpEngine.begin = broken
            for call, ct in ((wsgi, "text/plain"), (asgi, b"text/plain")):
                self.assertEqual(call(h.s, body=list(body), ctype=ct)["body"], b"".join(body))
            t = [0.0]

            def slow():
                t[0] += 0.0025
                return t[0]

            rs._DlpEngine.begin = lambda self, ip, _clock=None: real(self, ip, slow)
            r = asgi(h.s, body=list(body), ctype=b"text/plain")
            self.assertFalse(r["body"].startswith(body[0]))
            self.assertTrue(r["body"].endswith(body[1] + body[2]))
            self.assertEqual(h.s.stats()["dlp"]["skipped"]["budget"], 1)
        finally:
            rs._DlpEngine.begin = real


class TestReports(Paired):
    def test_a_policy_cannot_raise_what_one_response_may_cost(self):
        big = {"budget_us": 50000, "max_scan": 16777216,
               "ct": ["text/", "application/json", "application/octet-stream", "application/javascript", "application/zz-made-up"]}

        def have(h):
            return (round(h.s._dlp.budget_s * 1e6), h.s._dlp.max_scan, h.s._dlp.ct)

        # Nothing named locally: 2 ms and 1 MiB, and only kinds of content that carry text.
        h = self.paired(big, dlp_limits=None)
        self.assertEqual(have(h), (2000, 1048576, ("text/", "application/json")))
        # The value is past the first mebibyte of the response: it leaves as the application wrote it. (The clock
        # stands still, so that it is the size and not the time that ends the check.)
        far = b"x" * 1048576 + b" " + KEY.encode() + b" "
        real = rs._DlpEngine.begin
        try:
            rs._DlpEngine.begin = lambda self, ip, _clock=None: real(self, ip, lambda: 0.0)
            self.assertEqual(wsgi(h.s, path="/big", ctype="text/plain", body=far)["body"], far)
        finally:
            rs._DlpEngine.begin = real
        self.assertEqual(h.s.stats()["dlp"]["skipped"]["size"], 1)
        # An octet-stream is not looked at although the policy names it.
        self.assertEqual(wsgi(h.s, path="/bin", ctype="application/octet-stream")["body"], BODY)
        self.assertNotEqual(wsgi(h.s)["body"], BODY)
        # A policy that asks for less is followed.
        self.assertEqual(have(self.paired({"budget_us": 500, "max_scan": 4096, "ct": ["application/json"]}, dlp_limits=None)), (500, 4096, ("application/json",)))
        # Raised locally: the lower of the local value and the policy, each cut to its fixed maximum.
        h = self.paired(big, dlp_limits={"budget_us": 5000, "max_scan": 2097152}, dlp_content_types=["application/zz-made-up", "image/png", 7])
        self.assertEqual(have(h), (5000, 2097152, ("text/", "application/json", "application/zz-made-up")))
        self.assertEqual(have(self.paired(big, dlp_limits={"budget_us": 10 ** 9, "max_scan": 10 ** 12}))[:2], (10000, 4194304))
        self.assertEqual(have(self.paired({"budget_us": 1000, "max_scan": 1048576}, dlp_limits={"budget_us": 3000, "max_scan": 8192}))[:2], (1000, 8192))
        # Not a whole number, or below the lowest value: the default stays.
        self.assertEqual(have(self.paired(big, dlp_limits={"budget_us": 1.5, "max_scan": "many"}))[:2], (2000, 1048576))
        env = {"REDME_SHIELD_DLP_BUDGET_US": "7000", "REDME_SHIELD_DLP_MAX_SCAN": "3000000", "REDME_SHIELD_DLP_CONTENT_TYPES": "application/zz-made-up, not a type"}
        os.environ.update(env)
        try:
            self.assertEqual(have(self.paired(big, dlp_limits=None)), (7000, 3000000, ("text/", "application/json", "application/zz-made-up")))
        finally:
            for k in env:
                del os.environ[k]

    def test_environment_values_only_named_never_public_and_only_counted_unless_asked(self):
        env = {n: v for n, v, _ in V["env_names"] if v}
        names = [n for n, _, _ in V["env_names"]]
        body = "\n".join('%s: "%s"' % (n.lower(), v) for n, v, _ in V["env_names"]).encode()
        still = lambda: 0.0  # noqa: E731
        # Every name is given, and replacing is asked for: only the values that may be taken change.
        r = LOCAL._dlp_try(V["policy"], [body], ip=V["ip"], env=env, env_names=names, env_swap=True, clock=still)
        out = b"".join(r["out"])
        for name, value, taken in V["env_names"]:
            if value:
                self.assertEqual(value.encode() in out, not taken, name)
        self.assertEqual(len(out), len(body))
        # Not asked to replace: counted, and not one byte changes.
        r = LOCAL._dlp_try(V["policy"], [body], ip=V["ip"], env=env, env_names=names, env_swap=False, clock=still)
        self.assertEqual(b"".join(r["out"]), body)
        self.assertEqual(sum(h["n"] for h in r["hits"]), sum(1 for e in V["env_names"] if e[2]))
        self.assertTrue(all(h["act"] == "detect" for h in r["hits"]))
        # No name given: nothing is taken, whatever the variables are called.
        r = LOCAL._dlp_try(V["policy"], [body], ip=V["ip"], env=env, env_names=[], env_swap=True, clock=still)
        self.assertEqual((b"".join(r["out"]), r["hits"]), (body, []))
        # "All of them" is not a list of names: nothing is taken and the engine says so.
        os.environ.update(env)
        try:
            for everything in (True, "1", "true", "all", ["1"]):
                h = self.paired(dlp_env=everything, dlp_env_swap=True)
                st = h.s.stats()["dlp"]
                self.assertEqual((st["env_values"], st["env_needs_names"]), (0, True), everything)
                self.assertTrue(any(e.get("type") == "log" and e.get("code") == "dlp_env_names" and "must name" in e.get("message", "") for e in h.events))
                self.assertEqual(wsgi(h.s, path="/page", ctype="text/plain", body=body)["body"], body)
            os.environ["REDME_SHIELD_DLP_ENV"] = ",".join(names)
            h = self.paired()
            st = h.s.stats()["dlp"]
            self.assertEqual((st["env_names_refused"], st["env_needs_names"], st["env_swap"]), (sum(1 for e in V["env_names"] if e[1] and not e[2]), False, False))
            self.assertEqual(wsgi(h.s, path="/page", ctype="text/plain", body=body)["body"], body, "named, not asked to replace: unchanged")
            self.assertGreaterEqual(h.s.stats()["dlp"]["hits"], 4)
        finally:
            os.environ.pop("REDME_SHIELD_DLP_ENV", None)
            for k in env:
                del os.environ[k]

    def test_the_time_limit_ends_the_check_inside_a_single_piece(self):
        # 400 unfinished candidates in one piece of a few kilobytes; the clock moves a millisecond each time it is read.
        many = b"zz-test-Ab3 " * 400
        t = [0.0]

        def clock():
            t[0] += 0.001
            return t[0]

        tail = ("k=%s " % KEY).encode()
        r = LOCAL._dlp_try(dict(V["policy"], budget_us=2000), [many, tail], ip=V["ip"], clock=clock)
        self.assertEqual(r["why"], "budget")
        self.assertTrue(b"".join(r["out"]).endswith(tail), "what follows leaves as the application wrote it")
        # A megabyte of lines that each start a key block and never end one, in one piece: nothing found, nothing
        # changed, and the time limit stops it after a handful of looks at the clock (half a millisecond per look).
        heads = b"-----BEGIN A PRIVATE KEY-----\n" * 34953
        reads = [0]

        def half_ms():
            reads[0] += 1
            return reads[0] * 0.0005

        r = LOCAL._dlp_try(dict(V["policy"], budget_us=2000), [heads], ip=V["ip"], clock=half_ms)
        self.assertEqual(b"".join(r["out"]), heads)
        self.assertEqual(r["why"], "budget")
        self.assertLessEqual(reads[0], 8)
        r = LOCAL._dlp_try(V["policy"], [heads[:200000]], ip=V["ip"], clock=lambda: 0.0)
        self.assertEqual((b"".join(r["out"]), r["hits"]), (heads[:200000], []))

    def test_an_engine_that_only_observes_replaces_nothing_and_compressed_responses_are_counted(self):
        h = self.paired({"mode": "swap"}, mode="observe")
        self.assertEqual(h.s.stats()["dlp"]["mode"], "detect")
        self.assertEqual(wsgi(h.s)["body"], BODY)
        self.assertEqual(h.s.stats()["dlp"]["hits"], 1)
        h = self.paired({"mode": "swap"})
        self.assertEqual(wsgi(h.s, extra=[("Content-Encoding", "gzip")])["body"], BODY)
        self.assertEqual(wsgi(h.s, extra=[("Content-Encoding", "br")])["body"], BODY)
        self.assertEqual((h.s.stats()["dlp"]["skipped"]["encoded"], h.s.stats()["dlp"]["hits"]), (2, 0))

    def test_what_is_reported(self):
        h = self.paired()
        body = ('{"key":"%s","card":"4111 1111 1111 1111","db":"zzdb://app:S3cretPassw0rd!x@db.internal/x"}' % KEY).encode()
        for i in range(5):
            wsgi(h.s, path="/customers/cust-%d/secrets" % (90210 + i), body=body)
        sent = [e for e in self.sent_events(h) if e["kind"] == "dlp_hit"]
        self.assertEqual(len(sent), 3, "one report per rule and path shape, not one per response")
        for e in sent:
            self.assertIsNone(e["ip"])
            self.assertEqual(sorted(e["detail"]), ["act", "class", "n", "path", "rule", "status"])
            self.assertEqual(e["detail"]["path"], "/~9/~10/~7")
            self.assertEqual((e["detail"]["status"], e["detail"]["n"]), (200, 1))
            # The whole report, as the rule server takes it: these keys and no others, no address, no account.
            self.assertEqual(sorted(e), ["account", "detail", "ip", "kind", "sdk"])
            self.assertEqual(e["account"], {})
            self.assertRegex(e["detail"]["class"], r"^[a-z][a-z0-9_]{0,23}$")
        self.assertEqual(sorted((e["detail"]["rule"], e["detail"]["class"], e["detail"]["act"]) for e in sent), [("t1", "api_key", "swap"), ("t4", "db_uri", "untracked"), ("t5", "card", "mask")])
        told = [e for e in h.events if e["type"] == "dlp_hit"]
        self.assertEqual(len(told), 3)
        self.assertEqual(sorted(told[0]), ["act", "class", "n", "path", "rule", "status", "type"])
        self.assertEqual(told[0]["path"], "/customers/cust-90210/secrets")
        st = h.s.stats()["dlp"]
        self.assertEqual((st["responses"], st["hits"], st["swapped"], st["swapped_untracked"], st["masked"]), (5, 15, 5, 5, 5))
        self.assertEqual(st["by_class"], {"api_key": 5, "card": 5, "db_uri": 5})
        h.s._usage_flush()
        self.assertEqual(h.usage[0]["dlp"], {"scanned": 5, "hits": 15, "swapped": 10, "skipped_budget": 0})
        wire = json.dumps([sent, h.usage, told[1:], h.s.stats()])
        for leak in (KEY, "Ab3dEf6h", "4111 1111", "S3cret", "db.internal"):
            self.assertNotIn(leak, wire)
        for leak in ("cust-9021", V["ip"]):
            self.assertNotIn(leak, json.dumps([sent, h.usage]))
        h.s._usage_flush()
        self.assertEqual(len(h.usage), 1, "nothing to say, nothing sent")
        # A path that has no shape the rule server knows is reported as "/".
        wsgi(h.s, path="/" + "a/" * 40 + "x", body=BODY)
        odd = [e for e in self.sent_events(h) if e["kind"] == "dlp_hit"]
        self.assertEqual(len(odd), 1)
        self.assertRegex(odd[0]["detail"]["path"], r"^(?:/(?:~[0-9]{1,3})?){1,12}$")

    def test_hit_reports_say_whether_the_quarantine_was_narrowed(self):
        h = RuleServer()
        self.addCleanup(h.restore)
        h.s.refresh_now()
        h.s.decide_request("GET", "/.env", "", "", "45.5.5.5", {})
        h.s.decide_request("GET", "/.env", "", "", "45.6.6.6", {}, client_scope="45.6.6.99")
        tok = h.s.mint_canary("45.5.5.5", "env")
        h.s.decide_request("GET", "/x", "", "", "45.5.5.7", {"authorization": "Bearer " + tok})
        h.s.decide_request("GET", "/x", "", "", "45.6.6.7", {"authorization": "Bearer " + tok}, client_scope="45.6.6.98")
        got = [(e["kind"], e["ip"], e["detail"]["narrow"]) for e in self.sent_events(h) if e["kind"] in ("decoy_hit", "canary_trip")]
        self.assertEqual(got, [("decoy_hit", "45.5.5.5", False), ("decoy_hit", "45.6.6.6", True), ("canary_trip", "45.5.5.7", False), ("canary_trip", "45.6.6.7", True)])
        ua = RuleServer(quarantine_scope="ip+ua")
        self.addCleanup(ua.restore)
        ua.s.refresh_now()
        ua.s.decide_request("GET", "/.env", "", "", "45.5.5.5", {"user-agent": "curl/8"})
        self.assertIs(next(e for e in self.sent_events(ua) if e["kind"] == "decoy_hit")["detail"]["narrow"], True)

    def test_same_sequence_number_accepted_lower_refused(self):
        h = RuleServer()
        self.addCleanup(h.restore)
        h.doc = {"version": "a", "seq": 500, "ip": ["45.1.1.1"]}
        self.assertTrue(h.s.refresh_now())
        h.doc = {"version": "b", "seq": 500, "ip": ["45.1.1.2"]}
        self.assertTrue(h.s.refresh_now())
        self.assertTrue(h.s.blocked(ip="45.1.1.2"))
        h.doc = {"version": "c", "seq": 499, "ip": ["45.1.1.3"]}
        self.assertFalse(h.s.refresh_now())
        self.assertFalse(h.s.blocked(ip="45.1.1.3"))

    def test_policy_vectors_carry_the_cleaned_section(self):
        with open(os.path.join(HERE, "policy_vectors.json"), encoding="utf-8") as fh:
            pv = json.load(fh)
        n = 0
        for c in pv["policy"]:
            e = c["expect"]
            if "dlp" not in e:
                continue
            n += 1
            sec = inspect_policy(c["doc"], signed=True)["sections"]["dlp"]
            self.assertEqual({"mode": sec["mode"], "rules": ["%s:%s:%s" % (x["id"], x["kind"], x["act"]) for x in sec["rules"]], "dropped": sec["dropped"]}, e["dlp"], c["name"])
        self.assertGreater(n, 15)


class TestWhatSwitchesTheCheckOff(Paired):
    """The path of a request alone never switches the check off, and a replaced body keeps no validator of the old one."""

    def test_a_static_extension_counts_only_with_the_content_type_it_stands_for(self):
        h = self.paired()
        n = 0
        for path in ("/api/me/", "/api/me/x.png", "/api/me/a.css", "/api/me/.js", "/api/me/app.mjs", "/api/me/logo.svg", "/api/me/app.js.map", "/api/me/f.woff2", "/api/me/x.pdf"):
            for call, ctypes in ((wsgi, ("application/json", "text/html; charset=utf-8")), (asgi, (b"application/json", b"text/html; charset=utf-8"))):
                for ct in ctypes:
                    r = call(h.s, path=path, ctype=ct)
                    n += 1
                    self.assertNotIn(KEY.encode(), r["body"], f"{path} {ct}")
                    self.assertEqual(len(r["body"]), len(BODY))
        self.assertEqual(h.s.stats()["dlp"]["responses"], n)
        self.assertEqual(h.s.stats()["dlp"]["swapped"], n)
        # a real style sheet, script or SVG image is left alone and not counted as looked at
        real = (("/a.css", "text/css"), ("/a.css", "text/css; charset=utf-8"), ("/A.CSS", "Text/CSS"), ("/assets/app.3f9a.js", "text/javascript"),
                ("/assets/app.js", "application/javascript; charset=utf-8"), ("/m/x.mjs", "application/x-javascript"), ("/m/x.js", "text/ecmascript"),
                ("/img/logo.svg", "image/svg+xml"))
        h2 = self.paired(dlp_content_types=["image/svg+xml"], over={"content_types": ["text/", "application/json", "application/javascript", "application/x-javascript", "image/svg+xml"]})
        for path, ct in real:
            self.assertEqual(wsgi(h2.s, path=path, ctype=ct)["body"], BODY, f"{path} {ct}")
            self.assertEqual(asgi(h2.s, path=path, ctype=ct.encode())["body"], BODY, f"{path} {ct} (ASGI)")
        self.assertEqual(h2.s.stats()["dlp"]["responses"], 0)
        # the type of another extension, or of none, is no exemption
        for path, ct in (("/a.css", "text/javascript"), ("/a.js", "text/css"), ("/a.css", "text/css-x"), ("/a.css", "text/plain"), ("/a.js/", "text/javascript"),
                         ("/a.map", "application/json"), ("/x", "text/css"), ("/" + "a" * 2100 + ".css", "text/css")):
            self.assertNotEqual(wsgi(h2.s, path=path, ctype=ct)["body"], BODY, f"{path[:30]} {ct}")
            self.assertNotEqual(asgi(h2.s, path=path, ctype=ct.encode())["body"], BODY, f"{path[:30]} {ct} (ASGI)")

    def test_an_excluded_path_that_is_not_settled_is_looked_at(self):
        h = self.paired({"skip_prefixes": ["/Downloads/"]}, dlp_allow_paths=["/account/keys"])
        for path in ("/account/keys/new", "/account/keys/a;b", "/downloads/report", "/DOWNLOADS/x%20y"):
            self.assertEqual(wsgi(h.s, path=path)["body"], BODY, path)
            self.assertEqual(asgi(h.s, path=path)["body"], BODY, path + " (ASGI)")
        self.assertEqual(h.s.stats()["dlp"]["responses"], 0)
        for path in ("/account/keys/../../api/me", "/account/keys/..;/api/me", "/account/keys/.;x/me", "/account/keys/%2e%2e/api/me", "/account/keys//x", "/account/keys/x%00",
                     "/account/keys/x\x00", "/account/keys/%1f", "/account/keys/%7F", "/downloads/..;/api/me", "/account/keys/" + "a" * 2100, "/downloads/" + "a" * 2038 + "/../x"):
            self.assertNotEqual(wsgi(h.s, path=path)["body"], BODY, repr(path[:50]))
            self.assertNotEqual(asgi(h.s, path=path)["body"], BODY, repr(path[:50]) + " (ASGI)")

    def test_a_changed_body_does_not_keep_a_validator_of_the_old_one(self):
        card = b'{"pan":"4111111111111111","name":"A. Person"}'
        names = ("ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest")
        for kw in ({}, {"dlp_no_store": False}):
            h = self.paired(**kw)
            for call in (wsgi, asgi):
                for body in (BODY, card):
                    extra = [(n, '"v-%d"' % i) for i, n in enumerate(names)] + [("Last-Modified", "Mon, 14 Dec 2026 00:00:00 GMT"), ("X-Request-Id", "r1")]
                    if call is asgi:
                        extra = [(k.lower().encode(), v.encode()) for k, v in extra]
                    r = call(h.s, body=body, extra=extra)
                    self.assertNotEqual(r["body"], body)
                    self.assertEqual(len(r["body"]), len(body))
                    for n in names:
                        self.assertNotIn(n.lower(), r["headers"], f"{n} {kw}")
                    self.assertEqual((r["headers"]["x-request-id"], r["headers"]["content-type"], r["headers"]["content-length"]), ("r1", "application/json", str(len(body))))
                    self.assertEqual(r["headers"].get("cache-control"), None if kw else "private, no-store")
                    # the same response without a value: every header is the application's
                    plain = b'{"note":"nothing to replace in this one"}'
                    r = call(h.s, body=plain, extra=extra)
                    self.assertEqual(r["body"], plain)
                    for i, n in enumerate(names):
                        self.assertEqual(r["headers"][n.lower()], '"v-%d"' % i)
                    self.assertNotIn("cache-control", r["headers"])
        # detect only: nothing is changed, nothing is taken off
        d = self.paired(dlp="detect")
        r = wsgi(d.s, extra=[("ETag", '"v-0"')])
        self.assertEqual((r["body"], r["headers"]["etag"]), (BODY, '"v-0"'))


if __name__ == "__main__":
    unittest.main()
