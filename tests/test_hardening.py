"""6.1.0 hardening tests (Python). Pure in-process: no sockets are opened; cloud calls use a stubbed opener."""
import re
import email.message
import hashlib
import hmac
import io
import json
import os
import sys
import time
import unittest
import urllib.error

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]
os.environ["REDME_SHIELD_QUIET"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import redmeshield as rs  # noqa: E402
from redmeshield import Shield, ShieldWSGIMiddleware, canonical_email, email_hash, rule_is_too_broad  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)


def mk_shield(cfg=None, **extra):
    cfg = cfg or {}
    kw = dict(extra)
    for src, dst in (("mode", "mode"), ("mirage_mode", "mirage_mode"), ("trust_proxy_hops", "trust_proxy_hops"),
                     ("trusted_proxies", "trusted_proxies"), ("client_ip_header", "client_ip_header"),
                     ("allow_paths", "allow_paths"), ("allow_ips", "allow_ips"), ("test_token", "test_token"), ("seed", "seed"),
                     ("decoy_notice", "decoy_notice"), ("scanner_ua", "scanner_ua"), ("quarantine_scope", "quarantine_scope")):
        if cfg.get(src):
            kw[dst] = cfg[src]
    if cfg.get("trust_proxy") is False:
        kw["trust_proxy"] = False
    if cfg.get("disabled"):
        kw["disabled"] = True
    if cfg.get("block_status"):
        kw["block_response"] = {"status": cfg["block_status"], "body": cfg["block_body"]}
    if cfg.get("protected_header"):
        key = "HTTP_" + cfg["protected_header"].upper().replace("-", "_")
        kw["is_protected"] = lambda environ: bool(environ.get(key))
    return Shield(**kw)


class FakeResp:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body if isinstance(body, bytes) else body.encode()
        self.headers = email.message.Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    """Stands in for urllib: handler(req) returns (status, body, headers) or raises."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append(req)
        status, body, headers = self.handler(req)
        if status >= 300:
            msg = email.message.Message()
            for k, v in (headers or {}).items():
                msg[k] = v
            raise urllib.error.HTTPError(req.full_url, status, "err", msg, io.BytesIO(body.encode() if isinstance(body, str) else body))
        return FakeResp(status, body, headers)


def cloud_shield(handler, **kw):
    """A paired Shield without background threads, wired to a stub transport."""
    events = []
    s = Shield(on_event=events.append, **kw)
    s.cloud_enabled, s.key_id, s._sec = True, "sk_test_000000000000", "shs_test"
    s._cloud["state"] = "starting"
    op = FakeOpener(handler)
    rs._OPENER = op
    return s, op, events


def with_lists(s, lists):
    saved = rs._OPENER
    saved_state = (s.cloud_enabled, s.key_id, s._sec)
    rs._OPENER = FakeOpener(lambda req: (200, json.dumps(dict(version="v-test", **lists)), {}))
    s.cloud_enabled, s.key_id, s._sec = True, "sk_test_000000000000", "shs_test"
    try:
        assert s.refresh_now() is True, s.last_error
    finally:
        rs._OPENER = saved
        s.cloud_enabled, s.key_id, s._sec = saved_state


TOKEN_RX = r"[a-z][a-z0-9]{3}_[0-9a-f]{32}"


def call(wsgi, step, bodies):
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": step["path"], "QUERY_STRING": step.get("query", ""),
           "HTTP_HOST": "app.example.com", "REMOTE_ADDR": step["peer"]}
    for k, v in (step.get("headers") or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    import base64
    import re
    pad = "x" * step.get("canary_pad", 0)
    if "canary_from" in step:
        tok = re.search(TOKEN_RX, bodies[step["canary_from"]]).group(0)
        where = step.get("canary_in")
        if where == "basic":
            env["HTTP_AUTHORIZATION"] = "Basic " + base64.b64encode(f"ci:{tok}".encode()).decode()
        elif where == "cookie":
            env["HTTP_COOKIE"] = f"theme=dark; session={tok}; x=1"
        elif where == "header":
            env["HTTP_X_INTERNAL_TOKEN"] = tok
        elif where == "query_encoded":
            env["QUERY_STRING"] = "next=%2Fhome&key=" + tok.replace("_", "%5F")
        elif where == "referer":
            env["HTTP_REFERER"] = f"https://forum.example/t?x={tok}"
        elif where == "plain_header":
            env["HTTP_X_REQUEST_NOTE"] = tok
        elif where == "path":
            env["PATH_INFO"] = f"{step['path']}/{tok}.png"
        else:
            env["HTTP_AUTHORIZATION"] = "Bearer " + pad + " " + tok
    if "canary_query_from" in step:
        env["QUERY_STRING"] = "q=" + pad + "&k=" + re.search(TOKEN_RX, bodies[step["canary_query_from"]]).group(0)
    cap = {}
    body = b"".join(wsgi(env, lambda st, hdrs, exc=None: cap.update(status=st, headers=dict(hdrs))))
    if body == b"APP-OK":
        return "pass", "", cap.get("headers", {})
    return int(cap["status"].split(" ")[0]), body.decode(), cap.get("headers", {})


def _app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"APP-OK"]


class TestSharedVectors(unittest.TestCase):
    def setUp(self):
        self._opener = rs._OPENER

    def tearDown(self):
        rs._OPENER = self._opener

    def test_canonical_email(self):
        for c in V["canonical_email"]:
            self.assertEqual(canonical_email(c["in"]), c["out"], c["in"])
            self.assertEqual(email_hash(c["in"]), c["sha256"], c["in"])

    def test_rules_too_broad(self):
        for c in V["rules_too_broad"]:
            self.assertEqual(rule_is_too_broad(c["kind"], c["value"]), c["broad"], f"{c['kind']}:{c['value']}")

    def test_client_ip_trust_boundary(self):
        for c in V["client_ip"]:
            ip, scope = mk_shield(c["config"]).resolve_client(c["peer"], c["headers"])
            self.assertEqual((ip, scope), (c["ip"], c["scope"]), c["name"])

    def test_scenarios(self):
        for sc in V["scenarios"]:
            with self.subTest(sc["name"]):
                s = mk_shield(sc.get("config"))
                if sc.get("lists"):
                    with_lists(s, sc["lists"])
                wsgi = ShieldWSGIMiddleware(_app, shield=s)
                bodies = []
                for i, step in enumerate(sc["steps"]):
                    t0 = time.perf_counter()
                    got, body, hdrs = call(wsgi, step, bodies)
                    ms = (time.perf_counter() - t0) * 1000
                    bodies.append(body)
                    self.assertEqual(got, step["want"], f"step {i} {step['peer']} {step['path'][:40]}")
                    if step["want"] == 200:
                        if not step.get("no_token"):
                            self.assertRegex(body, TOKEN_RX)
                        self.assertTrue(hdrs.get("ETag") and hdrs.get("Last-Modified"), "a decoy is served like a static file")
                        self.assertEqual(hdrs.get("Cache-Control"), "private, no-cache")
                        self.assertEqual(hdrs.get("X-Robots-Tag"), "noindex, nofollow")
                        self.assertTrue("rms1_" not in body and "83b4d270" not in body)
                    if step["want"] == 403:
                        if not step.get("custom_403"):
                            self.assertEqual(body, "Forbidden")
                        self.assertEqual(hdrs.get("Cache-Control"), "private, no-store")
                    if step.get("body_not_contains"):
                        self.assertNotIn(step["body_not_contains"], body)
                    if step.get("body_contains"):
                        self.assertIn(step["body_contains"], body)
                    if sc.get("max_ms_per_step"):
                        self.assertLess(ms, sc["max_ms_per_step"], f"step {i}")
                st = s.stats()
                exp = sc.get("stats") or {}
                if "would_block_min" in exp:
                    self.assertGreaterEqual(st["observe"]["would_block"], exp["would_block_min"])
                if "blocked" in exp:
                    self.assertEqual(st["blocked"], exp["blocked"])
                if "protected_hits_min" in exp:
                    self.assertGreaterEqual(st["protected_hits"], exp["protected_hits_min"])
                if "test_requests" in exp:
                    self.assertEqual(st["test_requests"], exp["test_requests"])
                if "scanner_ua_min" in exp:
                    self.assertGreaterEqual(st["scanner_ua"], exp["scanner_ua_min"])
                if "canary_seen" in exp:
                    self.assertEqual(st["canary_seen"], exp["canary_seen"])


class TestCloudResilience(unittest.TestCase):
    def setUp(self):
        self._opener = rs._OPENER

    def tearDown(self):
        rs._OPENER = self._opener

    @staticmethod
    def _lists_ok(req):
        if req.full_url.endswith("/v1/lists"):
            return 200, json.dumps({"version": "v1", "ip": ["198.51.100.9"], "dynamic_uas": ["sqlmap"]}), {}
        return 200, '{"verdict":"allow"}', {}

    def test_rate_limit_is_not_an_outage(self):
        mode = {"m": "ok"}

        def handler(req):
            if mode["m"] == "429":
                return 429, '{"error":"rate_limited"}', {"Retry-After": "7"}
            return self._lists_ok(req)

        s, op, _ = cloud_shield(handler)
        self.assertTrue(s.refresh_now())
        self.assertTrue(s.blocked(ip="198.51.100.9"))
        mode["m"] = "429"
        for _ in range(10):
            s._cloud["paused_until"] = 0.0
            s.refresh_now()
        st = s.stats()
        self.assertEqual(st["cloud"]["consecutive_failures"], 0, '429 must never count towards "cloud is down"')
        self.assertNotEqual(st["cloud"]["state"], "degraded")
        self.assertTrue(5.0 < st["cloud"]["paused_for_s"] <= 7.0)
        self.assertTrue(s.blocked(ip="198.51.100.9"), "received rules stay enforced while rate limited")
        self.assertEqual(s.decide_request("GET", "/.env", client_ip="203.0.113.10")[0], 200)
        n = len(op.calls)
        t0 = time.perf_counter()
        verdict = s.event("signup", ip="198.51.100.9", wait=True)
        self.assertLess(time.perf_counter() - t0, 0.05, "a paused cloud never stalls the caller")
        self.assertEqual(verdict, {"verdict": "block", "fail_open": True, "local": True}, "local rules still answer while the cloud cannot")
        self.assertEqual(s.event("signup", ip="203.0.113.77", wait=True)["verdict"], "allow")
        self.assertEqual(len(op.calls), n, "no cloud call is made while the server asked us to wait")

    def test_outage_degrades_announces_and_recovers(self):
        up = {"v": True}

        def handler(req):
            if not up["v"]:
                raise urllib.error.URLError("connection refused")
            return self._lists_ok(req)

        s, op, events = cloud_shield(handler)
        self.assertTrue(s.refresh_now())
        up["v"] = False
        for _ in range(3):
            s.refresh_now()
        self.assertEqual(s.stats()["cloud"]["state"], "degraded")
        self.assertTrue(any(e["type"] == "cloud_degraded" for e in events))
        self.assertTrue(s.blocked(ip="198.51.100.9"))
        self.assertEqual(s.decide_request("GET", "/api", client_ip="203.0.113.1", headers={"User-Agent": "sqlmap/1.8"})[0], 403)
        self.assertEqual(s.decide_request("GET", "/.env", client_ip="203.0.113.10")[0], 200)
        n = len(op.calls)
        for i in range(50):
            s.decide_request("GET", "/.env", client_ip=f"203.0.114.{i}")
        self.assertEqual(s._q.qsize(), 0, "no telemetry piles up while the cloud is down")
        self.assertEqual(len(op.calls), n)
        self.assertEqual(s.event("signup", ip="198.51.100.9", wait=True)["verdict"], "block")
        up["v"] = True
        self.assertTrue(s.refresh_now())
        self.assertEqual(s.stats()["cloud"]["state"], "ok")
        self.assertTrue(any(e["type"] == "cloud_recovered" for e in events))

    def test_probe_flood_is_coalesced_and_budgeted(self):
        s, op, _ = cloud_shield(self._lists_ok)
        self.assertTrue(s.refresh_now())
        for i in range(5000):
            s.decide_request("GET", "/.env", client_ip=f"11.{(i >> 8) & 255}.{i & 255}.7")
        for _ in range(5000):
            s.decide_request("GET", "/.env", client_ip="203.0.113.10")
        self.assertLessEqual(s._q.qsize(), 21, "10,000 decoy hits may queue at most the burst budget")
        self.assertGreater(s.stats()["cloud"]["dropped_events"], 4000)

    def test_stale_lists_expire(self):
        s, op, events = cloud_shield(self._lists_ok, lists_max_stale=60.0)
        self.assertTrue(s.refresh_now())
        self.assertTrue(s.blocked(ip="198.51.100.9"))
        s._cloud["lists_ok"] -= 120.0
        s._expire_lists_if_stale()
        self.assertFalse(s.blocked(ip="198.51.100.9"))
        self.assertTrue(s.stats()["cloud"]["lists_expired"])
        self.assertTrue(any(e["type"] == "lists_expired" for e in events))
        self.assertEqual(s.decide_request("GET", "/.env", client_ip="203.0.113.10")[0], 200)
        self.assertTrue(s.refresh_now())
        self.assertTrue(s.blocked(ip="198.51.100.9"))

    def test_response_signature(self):
        flags = {"tamper": False, "sign": True}

        def handler(req):
            body = json.dumps({"version": str(time.time()), "ip": ["198.51.100.9"]})
            headers = {}
            if flags["sign"]:
                nonce = req.get_header("X-shield-nonce")
                headers["x-shield-resp-sig"] = hmac.new(b"shs_test", f"resp\n{nonce}\n200\n{hashlib.sha256(body.encode()).hexdigest()}".encode(), hashlib.sha256).hexdigest()
            return 200, body.replace("198.51.100.9", "198.51.100.8") if flags["tamper"] else body, headers

        s, op, _ = cloud_shield(handler, require_signed_lists=True)
        self.assertTrue(s.refresh_now(), s.last_error)
        self.assertTrue(s.stats()["cloud"]["signed_lists"])
        flags["tamper"] = True
        self.assertFalse(s.refresh_now())
        self.assertFalse(s.blocked(ip="198.51.100.8"), "a tampered update is never applied")
        flags.update(tamper=False, sign=False)
        self.assertFalse(s.refresh_now())
        self.assertIn("unsigned_lists_rejected", s.last_error)

    def test_auth_failure_and_clock_skew(self):
        from email.utils import formatdate
        s, op, _ = cloud_shield(lambda req: (401, '{"error":"bad_signature"}', {"Date": formatdate(time.time() - 900, usegmt=True)}))
        self.assertFalse(s.refresh_now())
        st = s.stats()
        self.assertEqual(st["cloud"]["state"], "auth_failed")
        self.assertLess(abs(st["cloud"]["clock_skew_s"] - 900), 5)
        self.assertEqual(s.decide_request("GET", "/.env", client_ip="203.0.113.10")[0], 200)

    def test_fingerprint_user_agent(self):
        s, op, _ = cloud_shield(self._lists_ok)
        s.refresh_now()
        self.assertEqual(rs.VERSION, "6-oss")
        self.assertEqual(op.calls[0].get_header("User-agent"), f"redmeshield-py/6-oss sdk/{rs.SDK_VERSION}")

    def test_telemetry_redacts_long_path_segments_and_secret_query_keys(self):
        s = Shield()
        s.cloud_enabled = True
        s._record_probe("recon_404", "GET", "app.example.com", "/reset-password/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc/confirm", "token=abc&page=2&api_key=x", 404, "203.0.113.9", "UA")
        item = list(s._pending_probes.values())[0]
        self.assertEqual(item["path"], "/reset-password/~52/confirm")
        self.assertEqual(item["query_keys"], ["page"])
        self.assertNotIn("eyJ", json.dumps(item))

    def test_local_clients_are_not_reported_and_unapplied_rules_are_an_info_line(self):
        def handler(req):
            if req.full_url.endswith("/v1/lists"):
                return 200, json.dumps({"version": "v1", "cidr": ["198.51.0.0/16", "10.0.0.0/8", "203.0.113.0/24"], "dynamic_uas": ["mozilla/5.0"]}), {}
            return 200, "{}", {}

        s, op, events = cloud_shield(handler)
        self.assertTrue(s.refresh_now())
        note = [e for e in events if e.get("type") == "log" and e.get("code") == "rules_rejected"]
        self.assertEqual(len(note), 1)
        self.assertEqual(note[0]["level"], "info")
        self.assertRegex(note[0]["message"], r"^3 rule\(s\) from the cloud were not applied locally: 2 address range\(s\) broader than /20 \(IPv4\) or /48 \(IPv6\) or covering private addresses, 1 path or User-Agent rule\(s\) broad enough to match ordinary traffic\.")
        self.assertNotIn("rules_rejected", s.stats()["warnings"])
        self.assertEqual(s.stats()["cloud"]["rejected_rules"], 3)
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.9.9", "169.254.1.1", "::1", "fd00::7"):
            self.assertEqual(s.decide_request("GET", "/.env", client_ip=ip)[0], 200)
        self.assertEqual(len(s._pending_probes), 0)
        self.assertTrue(s._q.empty())
        s.decide_request("GET", "/.env", client_ip="8.8.4.4")
        self.assertEqual([it["ip"] for it in s._pending_probes.values()], ["8.8.4.4"])
        self.assertFalse(s._q.empty())

    def test_only_shapes_leave_the_process(self):
        sent = []

        def handler(req):
            if req.full_url.endswith(("/v1/probes", "/v1/events")):
                sent.append(json.loads(req.data))
            return self._lists_ok(req)

        s, op, _ = cloud_shield(handler, is_protected=lambda r: True)
        self.assertTrue(s.refresh_now())
        for p, q in (("/reset/AbCdEf0123456789xyzAbCdEf01234", ""), ("/verify", "jane.doe@example.com"), ("/v", "AbCdEf0123456789xyz"),
                     ("/invite/ABCD-EFGH-JKLM", "page=1"), ("/files/홍길동_주민등록등본.pdf", ""), ("/users/jane.doe@example.com/profile", ""),
                     ("/wp-login.php", "a=1"), ("/v/123456", "")):
            s._record_probe("recon_404", "GET", "h.example", p, q, 404, "8.8.4.4", "UA")
        s.decide_request("GET", "/account/reset/TOK64_abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv", client_ip="198.51.100.9", req={})
        items = list(s._pending_probes.values())
        while not s._q.empty():
            items.append(s._q.get_nowait())
        blob = json.dumps(items, ensure_ascii=False)
        for leak in ("AbCdEf", "jane", "example.com", "ABCD", "홍길동", "123456", "TOK64", "abcdefghij"):
            self.assertNotIn(leak, blob)
        paths = [it.get("path") or it.get("detail", {}).get("path") for it in items]
        self.assertIn("/wp-login.php", paths)
        self.assertIn("/reset/~30", paths)
        self.assertIn("/~7/~5/~64", paths)
        self.assertEqual([it["query_keys"] for it in items if it.get("query_keys")], [["page"], ["a"]])

    def test_broken_200_body_is_a_failure(self):
        s, op, _ = cloud_shield(lambda req: (200, '{"version":', {}))
        for _ in range(3):
            self.assertFalse(s.refresh_now())
        self.assertEqual(s.stats()["cloud"]["state"], "degraded")

    def test_stale_cache_file_is_ignored(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            tf.write('{"ip":["203.0.113.9"]}')
            cpath = tf.name
        try:
            self.assertTrue(Shield(cache_path=cpath).blocked(ip="203.0.113.9"))
            old = time.time() - 3 * 86400
            os.utime(cpath, (old, old))
            self.assertFalse(Shield(cache_path=cpath).blocked(ip="203.0.113.9"), "a cache nobody refreshed for days must not keep blocking")
        finally:
            os.unlink(cpath)


class TestASGI(unittest.TestCase):
    """The ASGI middleware driven in-process (no server, no sockets)."""

    @staticmethod
    def _run(mw, path, peer, headers=None):
        import asyncio
        sent = []

        async def app_send(msg):
            sent.append(msg)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": "http", "method": "GET", "path": path, "query_string": b"", "client": (peer, 40000),
                 "headers": [(k.encode(), v.encode()) for k, v in (headers or {}).items()]}
        asyncio.run(mw(scope, receive, app_send))
        start = next(m for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return start["status"], body, dict(start.get("headers") or [])

    def test_asgi_decoy_passthrough_scoped_quarantine_and_protected_hook(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"APP-OK"})

        s = Shield(is_protected=lambda scope: any(k == b"x-verified" for k, _ in scope["headers"]))
        mw = rs.ShieldMiddleware(app, shield=s)
        self.assertEqual(self._run(mw, "/api/ping", "198.51.100.21")[1], b"APP-OK")
        code, body, hdrs = self._run(mw, "/.env", "10.0.0.7", {"x-forwarded-for": "198.51.100.1, 104.16.0.1", "host": "app.io"})
        self.assertEqual(code, 200)
        self.assertRegex(body.decode(), TOKEN_RX)
        self.assertTrue(hdrs.get(b"etag") and hdrs.get(b"last-modified"))
        # another user behind the same CDN edge is not refused; the prober is
        self.assertEqual(self._run(mw, "/api/ping", "10.0.0.7", {"x-forwarded-for": "198.51.100.2, 104.16.0.1"})[1], b"APP-OK")
        self.assertEqual(self._run(mw, "/api/ping", "10.0.0.7", {"x-forwarded-for": "198.51.100.1, 104.16.0.1"})[0], 403)
        # a protected caller reaches the app even on a decoy path
        self.assertEqual(self._run(mw, "/.env", "203.0.113.90", {"x-verified": "1"})[1], b"APP-OK")
        self.assertGreaterEqual(s.stats()["protected_hits"], 1)

    def test_asgi_merges_repeated_header_lines(self):
        """A proxy that adds X-Forwarded-For as a NEW line must resolve the same client as in Node.js, Go and WSGI."""
        import asyncio

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"APP-OK"})

        for cfg in ({"trust_proxy_hops": 2}, {"trusted_proxies": ["private", "1.1.1.0/24"]}):
            s = Shield(**cfg)
            with_lists(s, {"ip": ["203.0.113.66"]})
            mw = rs.ShieldMiddleware(app, shield=s)
            sent = []

            async def send(msg):
                sent.append(msg)

            scope = {"type": "http", "method": "GET", "path": "/login", "query_string": b"", "client": ("10.0.0.7", 1),
                     "headers": [(b"x-forwarded-for", b"203.0.113.66"), (b"x-forwarded-for", b"1.1.1.1")]}
            asyncio.run(mw(scope, None, send))
            self.assertEqual(sent[0]["status"], 403, cfg)
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/login", "REMOTE_ADDR": "10.0.0.7", "HTTP_X_FORWARDED_FOR": "203.0.113.66, 1.1.1.1"}
            cap = {}
            b"".join(ShieldWSGIMiddleware(_app, shield=s)(env, lambda st, h, e=None: cap.update(status=st)))
            self.assertTrue(cap["status"].startswith("403"), cfg)

    def test_asgi_disabled_and_non_http_pass_through(self):
        import asyncio
        calls = []

        async def app(scope, receive, send):
            calls.append(scope["type"])

        mw = rs.ShieldMiddleware(app, shield=Shield(disabled=True))
        asyncio.run(mw({"type": "http", "path": "/.env", "headers": [], "client": ("203.0.113.1", 1)}, None, None))
        mw2 = rs.ShieldMiddleware(app, shield=Shield())
        asyncio.run(mw2({"type": "websocket", "path": "/.env", "headers": []}, None, None))
        self.assertEqual(calls, ["http", "websocket"])


class TestEffectiveness(unittest.TestCase):
    """Effectiveness review R1-R13 (same behaviour as the Node.js and Go engines)."""

    def test_seeded_values_are_byte_identical_across_engines(self):
        sv = V["seeded"]
        s = Shield(seed=sv["seed"])
        self.assertEqual(s._pfx, sv["prefix"])
        for c in sv["cases"]:
            d = Shield(seed=sv["seed"]).decide_request("GET", c["path"], client_ip=c["ip"])
            self.assertEqual(hashlib.sha256(d[2]).hexdigest(), c["body_sha256"], c["path"])
            self.assertEqual(d[1], c["content_type"])
            self.assertEqual(dict(d.headers)["ETag"], c["etag"])
            self.assertEqual(dict(d.headers)["Last-Modified"], c["last_modified"])
        self.assertEqual(s.mint_canary("203.0.113.10", "env"), sv["mint_env_203_0_113_10"])

    def test_seed_survives_restart_and_workers(self):
        import re
        a = Shield(seed="the-same-seed-on-every-instance-01")
        tok = re.search(TOKEN_RX, a.decide_request("GET", "/.env", client_ip="203.0.113.10")[2].decode()).group(0)
        for _ in range(4):
            w = Shield(seed="the-same-seed-on-every-instance-01")
            self.assertEqual(w.decide_request("GET", "/api", client_ip="198.51.100.9", headers={"Authorization": f"Bearer {tok}"})[0], 403)
        self.assertFalse(Shield(seed="another-installation-seed-000000").verify_canary(tok))
        self.assertFalse(Shield().verify_canary(Shield().mint_canary("203.0.113.10")))
        warn = []
        Shield(on_event=lambda e: warn.append(e.get("code")))
        self.assertIn("no_seed", warn)
        self.assertNotIn("the-same-seed", json.dumps(a.stats()))
        self.assertTrue(a.stats()["canary"]["seeded"])
        self.assertEqual(a.mint_canary("203.0.113.10", "/.env"), a.mint_canary("203.0.113.10", "/.env"))
        self.assertNotEqual(a.mint_canary("203.0.113.11", "/.env"), a.mint_canary("203.0.113.10", "/.env"))

    def test_conditional_request_and_stock_refusal(self):
        s = Shield(seed="unit-test-seed-0123456789")
        w = ShieldWSGIMiddleware(_app, shield=s)
        cap = {}
        b"".join(w({"REQUEST_METHOD": "GET", "PATH_INFO": "/.env", "REMOTE_ADDR": "203.0.113.10"}, lambda st, h, e=None: cap.update(st=st, h=dict(h))))
        self.assertEqual(sorted(cap["h"]), ["Cache-Control", "Content-Length", "Content-Type", "ETag", "Last-Modified", "X-Robots-Tag"])
        cap2 = {}
        w2 = ShieldWSGIMiddleware(_app, shield=Shield(seed="unit-test-seed-0123456789"))
        b"".join(w2({"REQUEST_METHOD": "GET", "PATH_INFO": "/.env", "REMOTE_ADDR": "203.0.113.10", "HTTP_IF_NONE_MATCH": cap["h"]["ETag"]}, lambda st, h, e=None: cap2.update(st=st)))
        self.assertTrue(cap2["st"].startswith("304"))
        cap3 = {}
        b"".join(w({"REQUEST_METHOD": "GET", "PATH_INFO": "/api", "REMOTE_ADDR": "203.0.113.10"}, lambda st, h, e=None: cap3.update(st=st, h=dict(h))))
        self.assertEqual((cap3["st"], sorted(cap3["h"])), ("403 Forbidden", ["Cache-Control", "Content-Length", "Content-Type"]))

    def test_operator_visibility(self):
        events, lines = [], []
        os.environ.pop("REDME_SHIELD_QUIET", None)
        try:
            s = Shield(seed="unit-test-seed-0123456789", on_event=events.append, logger=lambda lvl, msg, meta: lines.append((meta["code"], msg)))
        finally:
            os.environ["REDME_SHIELD_QUIET"] = "1"
        s.decide_request("GET", "/.env", client_ip="203.0.113.10")
        for i in range(500):
            s.decide_request("GET", f"/probe-{i}", client_ip="203.0.113.10")
        for i in range(200):
            s.decide_request("GET", "/.env", client_ip=f"198.51.{i}.7")
        # After that flood, a canary replayed in a credential header still reaches the operator (budget of its own).
        s.decide_request("GET", "/api", client_ip="192.0.2.77", headers={"Authorization": "Bearer " + s.mint_canary("203.0.113.10", "env")})
        types = [e["type"] for e in events]
        self.assertIn("decoy_hit", types)
        self.assertIn("quarantine", types)
        self.assertIn("canary_trip", types)
        self.assertLessEqual(len([t for t in types if t != "log"]), 52)
        self.assertGreater(s.stats()["suppressed_events"], 300)
        self.assertEqual(len(s.stats()["recent"]), 20)
        t = s._vis["timer"]
        if t is not None:
            t.cancel()
        s._flush_summary()
        summary = [m for c, m in lines if c == "summary"][0]
        self.assertRegex(summary, r"last minute: 202 address\(es\) quarantined \(203\.0\.113\.10, .*…\), 201 decoy hit\(s\), 1 canary replay\(s\), 500 request\(s\) refused")
        m = Shield(seed="unit-test-seed-0123456789", mask_ips=True)
        m.decide_request("GET", "/.env", client_ip="203.0.113.10")
        self.assertEqual(m.stats()["recent"][0]["ip"], "203.0.113.x")
        o = Shield(mode="observe", mirage_mode="observe")
        o.decide_request("GET", "/.env", client_ip="203.0.113.10")
        for i in range(300):
            o.decide_request("GET", f"/noise-{i}.tar.bz2", client_ip="203.0.113.10")
        self.assertEqual([p["path"] for p in o.stats()["observe"]["top_paths"]], ["/.env"])

    def test_burst_is_observed_and_quarantined_only_on_opt_in(self):
        def app404(environ, start_response):
            start_response("404 Not Found" if environ.get("WANT") != "200" else "200 OK", [("Content-Type", "text/plain")])
            return [b"APP"]

        def hit(w, ip, want="404"):
            cap = {}
            b"".join(w({"REQUEST_METHOD": "GET", "PATH_INFO": "/nope", "REMOTE_ADDR": ip, "WANT": want}, lambda st, h, e=None: cap.update(st=st)))
            return cap["st"]

        ev = []
        s = Shield(seed="unit-test-seed-0123456789", on_event=lambda e: ev.append(e["type"]))
        w = ShieldWSGIMiddleware(app404, shield=s)
        for _ in range(300):
            self.assertTrue(hit(w, "203.0.113.10").startswith("404"), "observe: never refused")
        for _ in range(300):
            hit(w, "203.0.113.11", "200")
        self.assertEqual(ev.count("burst"), 1)
        self.assertEqual(s.stats()["bursts"], 1)
        s2 = Shield(seed="unit-test-seed-0123456789", burst="quarantine", burst_threshold=50)
        w2 = ShieldWSGIMiddleware(app404, shield=s2)
        self.assertEqual(sum(1 for _ in range(200) if hit(w2, "203.0.113.10").startswith("404")), 50)
        self.assertTrue(hit(w2, "203.0.113.12").startswith("404"))

    def test_scanner_ua_cannot_starve_important_events(self):
        ev = []
        s = Shield(seed="unit-test-seed-0123456789", on_event=lambda e: ev.append(e["type"]))
        h = {"User-Agent": "feroxbuster/2.10.4"}
        for i in range(400):
            s.decide_request("GET", f"/dir-{i}", client_ip="203.0.113.10", headers=h)
        s.decide_request("GET", "/wp-config.php", client_ip="203.0.113.10", headers=h)
        self.assertEqual(ev.count("scanner_ua"), 1)
        self.assertIn("decoy_hit", ev)
        self.assertIn("quarantine", ev)
        self.assertEqual(s.stats()["scanner_ua"], 401)

    def test_cli_writes_a_seed_once_and_never_prints_it(self):
        import contextlib, io, os, stat, tempfile
        from redmeshield import _ensure_seed
        old = os.environ.pop("REDME_SHIELD_SEED", None)
        try:
            with tempfile.TemporaryDirectory() as d:
                env = os.path.join(d, ".env")
                with open(env, "w") as f:
                    f.write("KEEP=1")
                os.chmod(env, 0o644)
                before_mode = 0o644
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    self.assertEqual(_ensure_seed(env), "created")
                    first = open(env).read()
                    self.assertEqual(_ensure_seed(env), "present")
                self.assertEqual(open(env).read(), first)
                self.assertTrue(first.startswith("KEEP=1\n"))
                seed = re.search(r'REDME_SHIELD_SEED="([0-9a-f]{64})"', first).group(1)
                self.assertNotIn(seed, out.getvalue())
                self.assertEqual(stat.S_IMODE(os.stat(env).st_mode), before_mode, "an existing .env keeps its mode")
                from redmeshield import _env_open_note
                self.assertEqual(bool(_env_open_note(env)), bool(before_mode & 0o044))
                fresh = os.path.join(d, "fresh", ".env")
                os.mkdir(os.path.dirname(fresh))
                self.assertEqual(_ensure_seed(fresh), "created")
                self.assertEqual(stat.S_IMODE(os.stat(fresh).st_mode), 0o600, "a new .env is owner-only")
                self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [], "no temporary file is left behind")
                # A symbolic link is left alone, and so is what it points to.
                target = os.path.join(d, "shared.env")
                with open(target, "w") as f:
                    f.write("OTHER=1\n")
                link = os.path.join(d, "link", ".env")
                os.mkdir(os.path.dirname(link))
                os.symlink(target, link)
                self.assertEqual(_ensure_seed(link), "symlink")
                self.assertEqual(open(target).read(), "OTHER=1\n")
                from redmeshield import _env_ignored
                self.assertFalse(_env_ignored(env))
                with open(os.path.join(d, ".gitignore"), "w") as f:
                    f.write("node_modules\n.env\n")
                self.assertTrue(_env_ignored(env))
        finally:
            if old is not None:
                os.environ["REDME_SHIELD_SEED"] = old

    def test_blocked_by_email_hash_and_by_domain(self):
        s = Shield()
        s._lists = dict(s._lists, email_hash={email_hash("First.Last+x@googlemail.com")}, domain={"bad.example"})
        self.assertTrue(s.blocked(email="firstlast@gmail.com"))
        self.assertTrue(s.blocked(email="someone@mail.bad.example"))
        self.assertFalse(s.blocked(email="someone@good.example"))

    def test_c2_summary_counts_what_it_names(self):
        lines = []
        os.environ.pop("REDME_SHIELD_QUIET", None)
        try:
            s = Shield(seed="unit-test-seed-0123456789", mode="observe", mirage_mode="observe",
                       logger=lambda lvl, msg, meta: lines.append(msg) if meta.get("code") == "summary" else None)
        finally:
            os.environ["REDME_SHIELD_QUIET"] = "1"
        for i in range(40):
            s.decide_request("GET", f"/dir-{i}", client_ip="203.0.113.10" if i < 30 else "203.0.113.11", headers={"User-Agent": "feroxbuster/2.10.4"})
        s.decide_request("GET", "/.env", client_ip="203.0.113.12")
        t = s._vis["timer"]
        if t is not None:
            t.cancel()
        s._flush_summary()
        self.assertRegex(lines[0], r"40 request\(s\) with a scanner User-Agent \(2 address\(es\) first seen this minute\)")
        self.assertRegex(lines[0], r"1 address\(es\) would have been quarantined")
        self.assertIn("observe mode: nothing was refused", lines[0])

    def test_escalating_quarantine_starts_short(self):
        s = Shield(seed="unit-test-seed-0123456789", quarantine_escalate=True)
        s.decide_request("GET", "/.env", client_ip="203.0.113.10")
        left = s._local_quarantine["203.0.113.10"] - time.monotonic()
        self.assertTrue(100 < left <= 120, left)


class TestBoundsAndStats(unittest.TestCase):
    def test_stats_overhead_and_observe_summary(self):
        s = Shield(mode="observe", mirage_mode="observe")
        wsgi = ShieldWSGIMiddleware(_app, shield=s)
        for i in range(4000):
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/.env" if i % 100 == 0 else "/api/x", "REMOTE_ADDR": f"203.0.113.{i % 250}"}
            if i % 200 == 0:
                env["HTTP_COOKIE"] = "sid=1"
            b"".join(wsgi(env, lambda *a, **k: None))
        st = s.stats()
        self.assertEqual(st["requests"], 4000)
        self.assertGreaterEqual(st["overhead"]["samples"], 100)
        self.assertGreater(st["overhead"]["p50_us"], 0)
        self.assertGreaterEqual(st["observe"]["would_block"], 40)
        self.assertGreaterEqual(len(st["observe"]["top_paths"]), 1)
        self.assertEqual(st["blocked"], 0)

    def test_quarantine_store_bounded(self):
        s = Shield(quarantine_ttl=10.0)
        for i in range(6000):
            s._quarantine_ip(f"{20 + (i % 150)}.{(i >> 8) & 255}.{i & 255}.9")
        self.assertTrue(2000 < len(s._local_quarantine) <= 4097)
        t = Shield()
        for i in range(200):
            t._quarantine_ip(f"203.0.113.{i}")
        self.assertEqual(len(t._local_quarantine), 64, "one /24 can never be quarantined wholesale")
        u = Shield()
        u._quarantine_ip("203.0.113.10")
        u._local_quarantine["203.0.113.10"] = time.monotonic() - 1
        self.assertFalse(u.blocked(ip="203.0.113.10"))
        self.assertEqual(len(u._q_sub), 0)

    def test_adversarial_input_stays_linear(self):
        s = Shield()
        wsgi = ShieldWSGIMiddleware(_app, shield=s)
        big = 1_000_000
        shapes = {
            "dots": "a@" + "." * big + "x", "spaces": "a@b.co" + " " * big + "x", "ats": "@" * big, "plus": "+" * big + "@gmail.com",
            "unicode": "a@" + "．" * big, "idna": "a@" + "é" * big + ".com", "labels": "a@" + "x." * (big // 2) + "com",
        }
        for name, val in shapes.items():
            t0 = time.perf_counter()
            s.blocked(email=val)
            canonical_email(val)
            s.is_disposable(val)
            self.assertLess((time.perf_counter() - t0) * 1000, 150, f"email shape {name}")
        reqs = [
            {"PATH_INFO": "/" + "%2e" * (big // 3)}, {"QUERY_STRING": "a=1&" * (big // 4)}, {"HTTP_USER_AGENT": "rms1_" * (big // 5)},
            {"HTTP_AUTHORIZATION": "Bearer " + "rms1_aaaaaaaa_" * (big // 14)}, {"HTTP_X_FORWARDED_FOR": "1.1.1.1," * (big // 8)},
            {"HTTP_COOKIE": "a=b; " * (big // 5)}, {"PATH_INFO": "/" + "A" * big + "/.env"},
        ]
        for i, extra in enumerate(reqs):
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/x", "REMOTE_ADDR": "203.0.113.9"}
            env.update(extra)
            t0 = time.perf_counter()
            body = b"".join(wsgi(env, lambda *a, **k: None))
            self.assertEqual(body, b"APP-OK", f"request shape {i}")
            self.assertLess((time.perf_counter() - t0) * 1000, 100, f"request shape {i}")

    def test_single_proxy_advice_cannot_be_induced(self):
        def run(prep, **kw):
            logs = []
            s = Shield(on_event=lambda e: logs.append(e) if e["type"] == "log" else None, **kw)
            prep(s)
            return s, [e["code"] for e in logs], logs

        def single(s, n, mk=lambda i: f"198.51.{i >> 8}.{i & 255}", **extra):
            for i in range(n):
                s.resolve_client("10.0.0.7", dict({"x-forwarded-for": mk(i)}, **extra))

        def age(s):
            s._obs["first"] -= 601.0

        s, codes, logs = run(lambda s: (single(s, 300), age(s), single(s, 800)))
        self.assertIn("proxy_hint", codes)
        self.assertIn("ONLY IF no CDN or other proxy", [e for e in logs if e["code"] == "proxy_hint"][0]["message"])
        self.assertFalse(s.stats()["client_ip"]["explicit"], "advice only, never applied")

        def cdn_site(s):
            for i in range(20):
                s.resolve_client("10.0.0.5", {"x-forwarded-for": f"192.0.2.{i}, 198.51.100.7"})
            single(s, 300, lambda i: "203.0.113.66")
            age(s)
            single(s, 2000, lambda i: "203.0.113.66")
        self.assertNotIn("proxy_hint", run(cdn_site)[1], "one chained request ever is enough to withhold the advice")
        self.assertNotIn("proxy_hint", run(lambda s: (single(s, 300, lambda i: "203.0.113.66"), age(s), single(s, 2000, lambda i: "203.0.113.66")))[1])
        self.assertNotIn("proxy_hint", run(lambda s: single(s, 3000))[1], "not before ten minutes of observation")
        _, codes, _ = run(lambda s: (single(s, 1, **{"cf-ray": "8a1b2c3d4e5f-ICN"}), single(s, 300), age(s), single(s, 800)))
        self.assertNotIn("proxy_hint", codes)
        self.assertIn("cdn_hint", codes)
        self.assertNotIn("proxy_hint", run(lambda s: single(s, 1200), trust_proxy_hops=1)[1])

    def test_risky_settings_in_code_are_called_out_at_start(self):
        def codes(**kw):
            logs = []
            Shield(seed="unit-test-seed-0123456789", on_event=lambda e: logs.append(e["code"]) if e["type"] == "log" else None, **kw)
            return logs
        self.assertIn("header_no_ranges", codes(client_ip_header="cf-connecting-ip"))
        self.assertIn("header_no_ranges", codes(client_ip_header="x-real-ip", trusted_proxies=["private"]))
        self.assertNotIn("header_no_ranges", codes(client_ip_header="cf-connecting-ip", trusted_proxies=["private", "104.16.0.0/13"]))
        self.assertIn("hops_multi", codes(trust_proxy_hops=2))
        self.assertEqual(codes(trust_proxy_hops=1), [])
        self.assertEqual(codes(), [])

    def test_telemetry_paths_shape_sends_no_words(self):
        s = Shield(telemetry_paths="shape")
        s.cloud_enabled = True
        s._record_probe("recon_404", "GET", "h", "/u/johnsmith/orders", "a=1", 404, "8.8.4.4", "UA")
        self.assertEqual(list(s._pending_probes.values())[0]["path"], "/~1/~9/~6")

    def test_idna_on_overlong_label_is_skipped(self):
        t0 = time.perf_counter()
        for _ in range(200):
            canonical_email("a@" + "\u00e9" * 300 + ".com")
        self.assertLess((time.perf_counter() - t0) / 200 * 1e6, 300, "per-call cost in microseconds")
        self.assertEqual(canonical_email("user@b\u00fccher.example"), "user@xn--bcher-kva.example")

    def test_sbom_reports_only_names_and_versions_that_read_like_ones(self):
        import importlib.metadata as im

        class D:
            def __init__(self, n, v):
                self.metadata, self.version = {"Name": n}, v

        fake = [D("fastapi", "0.115.0"), D("Evil\nName", "1.0"), D("urlver", "https://u:SECRETTOKEN@host/p.tgz"), D("ctl", "1.0\x00"), D("Pydantic_Core", "2.23.4")]
        orig = im.distributions
        im.distributions = lambda: fake
        try:
            doc = rs.collect_runtime_sbom()
        finally:
            im.distributions = orig
        self.assertEqual([(p["name"], p["version"]) for p in doc["packages"]], [("fastapi", "0.115.0"), ("pydantic-core", "2.23.4")])
        self.assertNotIn("SECRETTOKEN", json.dumps(doc))
        self.assertEqual(set(doc), {"running_as_root", "runtime_info", "packages"})

    def test_large_lists_lookup_is_flat(self):
        s = Shield()
        with_lists(s, {
            "ip": [f"203.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(50000)],
            "cidr": [f"45.{(i >> 8) & 255}.{i & 255}.0/24" for i in range(10000)],
        })
        self.assertTrue(s.blocked(ip="45.3.7.200"))
        self.assertFalse(s.blocked(ip="46.3.7.200"))
        t0 = time.perf_counter()
        for i in range(5000):
            s.blocked(ip=f"198.51.{i & 255}.{(i >> 8) & 255}")
        us = (time.perf_counter() - t0) * 1e6 / 5000
        self.assertLess(us, 60, f"lookup took {us:.1f}us/op")


if __name__ == "__main__":
    unittest.main()
