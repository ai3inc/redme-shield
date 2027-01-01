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
from unittest import mock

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
                     ("decoy_notice", "decoy_notice"), ("scanner_ua", "scanner_ua"), ("never_paths", "never_paths"), ("quarantine_scope", "quarantine_scope")):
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


def resp_sig(req, body, secret=b"shs_test"):
    """The signature the real rule server puts on a 200 answer (the nonce is the one of the request)."""
    raw = body if isinstance(body, bytes) else body.encode()
    return hmac.new(secret, f"resp\n{req.get_header('X-shield-nonce')}\n200\n{hashlib.sha256(raw).hexdigest()}".encode(), hashlib.sha256).hexdigest()


def signing(handler):
    """The rule server of these tests signs its rules documents, as the real one does, unless the handler signs (or
    leaves out the signature) itself: `sign=False` in `cloud_shield`."""
    def signed(req):
        status, body, headers = handler(req)
        if status == 200 and "/v1/lists" in req.full_url and not any(str(k).lower() == "x-shield-resp-sig" for k in (headers or {})):
            headers = dict(headers or {}, **{"x-shield-resp-sig": resp_sig(req, body)})
        return status, body, headers
    return signed


def cloud_shield(handler, sign=True, **kw):
    """A paired Shield without background threads, wired to a stub transport."""
    events = []
    s = Shield(on_event=events.append, **kw)
    s.cloud_enabled, s.key_id, s._sec = True, "sk_test_000000000000", "shs_test"
    s._cloud["state"] = "starting"
    op = FakeOpener(signing(handler) if sign else handler)
    rs._OPENER = op
    return s, op, events


def with_lists(s, lists):
    saved = rs._OPENER
    saved_state = (s.cloud_enabled, s.key_id, s._sec)
    rs._OPENER = FakeOpener(signing(lambda req: (200, json.dumps(dict(version="v-test", **lists)), {})))
    s.cloud_enabled, s.key_id, s._sec = True, "sk_test_000000000000", "shs_test"
    try:
        assert s.refresh_now() is True, s.last_error
    finally:
        rs._OPENER = saved
        s.cloud_enabled, s.key_id, s._sec = saved_state


TOKEN_RX = r"[a-z][a-z0-9]{3}_[0-9a-f]{32}"


def call(wsgi, step, bodies, s=None):
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": step["path"], "QUERY_STRING": step.get("query", ""),
           "HTTP_HOST": "app.example.com", "REMOTE_ADDR": step["peer"]}
    for k, v in (step.get("headers") or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    import base64
    import re
    pad = "x" * step.get("canary_pad", 0)
    if "canary_from" in step or step.get("planted"):
        tok = s.plant_canary(*step["planted"]) if step.get("planted") else re.search(TOKEN_RX, bodies[step["canary_from"]]).group(0)
        where = step.get("canary_in")
        # A request filled with look-alike tokens: the first 5 characters of the token and one hex digit repeated 32
        # times, joined by spaces. In X-Pad (read before Authorization, so the order of the headers matters) or in the
        # same header as the real one.
        fakes = " ".join(tok[:5] + format(i, "x") * 32 for i in range(step.get("canary_stuff", 0)))
        if fakes and step.get("canary_stuff_in") != "same":
            env["HTTP_X_PAD"] = fakes
        if where == "basic":
            env["HTTP_AUTHORIZATION"] = "Basic " + base64.b64encode(f"ci:{tok}".encode()).decode()
        elif where in ("bearer_after_basic", "bearer_after_basic_lines"):   # a WSGI server hands over one joined value
            env["HTTP_AUTHORIZATION"] = "Basic " + base64.b64encode(b"ci:pw").decode() + ", Bearer " + tok
        elif where == "basic_after_basic":
            env["HTTP_AUTHORIZATION"] = "Basic " + base64.b64encode(b"ci:pw").decode() + ", Basic " + base64.b64encode(f"ci:{tok}".encode()).decode()
        elif where == "basic_before_bearer":
            env["HTTP_AUTHORIZATION"] = "Basic " + base64.b64encode(f"ci:{tok}".encode()).decode() + ", Bearer abc"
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
        if fakes and step.get("canary_stuff_in") == "same":
            env["HTTP_AUTHORIZATION"] = f"Bearer {fakes} {tok}"
        if step.get("canary_also") == "plain_header":
            env["HTTP_X_REQUEST_NOTE"] = tok
        if step.get("canary_also") == "query":
            env["QUERY_STRING"] = f"next={tok}"
    if "canary_query_from" in step:
        env["QUERY_STRING"] = "q=" + pad + "&k=" + re.search(TOKEN_RX, bodies[step["canary_query_from"]]).group(0)
    if step.get("canary_junk"):
        # N headers `x-junk-<i>: 1` in front of every other header (the engine reads them in the order they were sent).
        env = {**{f"HTTP_X_JUNK_{i}": "1" for i in range(step["canary_junk"])}, **env}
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

    def test_the_words_that_say_how_a_request_was_put_together(self):
        for c in V["header_shape"]:
            self.assertEqual(rs._header_shape(c["headers"]), c["want"], c["headers"])

    def test_what_a_reported_path_looks_like(self):
        for c in V["shape_path"]:
            self.assertEqual(rs.shape_path(c["in"], c.get("words") is not False), c["out"], c["in"])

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
                    got, body, hdrs = call(wsgi, step, bodies, s)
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

        s, op, _ = cloud_shield(handler, sign=False)   # signed rules documents are the default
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


def paired_shield(**kw):
    """An engine that is paired (made-up credentials, nothing is sent anywhere) without its background threads."""
    class _NoThread:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

    saved = rs.threading.Thread
    rs.threading.Thread = _NoThread
    try:
        return Shield(url="https://rules.invalid", key_id="sk_test_000000000000", secret=kw.pop("secret", "shs_test"), **kw)
    finally:
        rs.threading.Thread = saved


CACHE_MAGIC = b"redme-shield-cache 2 "


def cache_blob(doc, signed=True, at=None, secret="shs_test"):
    """A saved copy of the rules as the engine writes it: a MAC made with the pairing secret, a line end, then the
    payload (whether the document was signed, when it was saved, the document)."""
    payload = json.dumps({"signed": signed, "at": int(time.time()) if at is None else at, "doc": doc}, separators=(",", ":")).encode()
    return CACHE_MAGIC + hmac.new(secret.encode(), b"redme-shield lists cache\n" + payload, hashlib.sha256).hexdigest().encode() + b"\n" + payload


class TestListsCache(unittest.TestCase):
    """The saved copy of the rules: written without following a link, tied to the pairing secret, read only by a paired
    engine from a regular file that group and others cannot write."""

    DOC = {"version": "v1", "ip": ["203.0.113.9"]}

    def setUp(self):
        import shutil
        import tempfile
        self._opener = rs._OPENER
        self.tmp = tempfile.mkdtemp(prefix="rms-cache-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "lists.json")

    def tearDown(self):
        rs._OPENER = self._opener

    def put(self, blob, mode=0o600, path=None):
        path = path or self.path
        with open(path, "wb") as fh:
            fh.write(blob)
        os.chmod(path, mode)

    def loads(self, **kw):
        return paired_shield(cache_path=self.path, **kw).blocked(ip="203.0.113.9")

    def test_a_paired_engine_writes_the_saved_copy_and_a_new_one_uses_it_until_it_is_stale(self):
        def handler(req):
            body = json.dumps(dict(self.DOC, ent={"plan": "pro"}, policy={"rev": 1}))
            nonce = req.get_header("X-shield-nonce")
            sig = hmac.new(b"shs_test", f"resp\n{nonce}\n200\n{hashlib.sha256(body.encode()).hexdigest()}".encode(), hashlib.sha256).hexdigest()
            return 200, body, {"x-shield-resp-sig": sig}

        s, op, _ = cloud_shield(handler, cache_path=self.path)
        self.assertTrue(s.refresh_now(), s.last_error)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["lists.json"], "no temporary file is left behind")
        st = os.lstat(self.path)
        self.assertEqual(st.st_mode & 0o777, 0o600)
        with open(self.path, "rb") as fh:
            raw = fh.read()
        self.assertTrue(raw.startswith(CACHE_MAGIC))
        self.assertNotIn(b"policy", raw)
        self.assertNotIn(b"pro", raw, "plan and policy are never kept on disk")
        self.assertTrue(self.loads())
        # The age is the one inside the MAC: touching the file does not make it younger or older.
        old = time.time() - 3 * 86400
        os.utime(self.path, (old, old))
        self.assertTrue(self.loads(), "the modification time decides nothing")
        self.put(cache_blob(self.DOC, at=int(old)))
        self.assertFalse(self.loads(), "a cache nobody refreshed for days must not keep blocking")
        self.put(cache_blob(self.DOC, at=int(time.time()) + 3 * 86400))
        self.assertFalse(self.loads(), "a date far ahead is not believed")
        self.put(cache_blob(self.DOC, at=True))
        self.assertFalse(self.loads())

    def test_an_engine_that_is_not_paired_never_reads_it(self):
        self.put(cache_blob(self.DOC))
        self.assertTrue(self.loads())
        self.assertFalse(Shield(cache_path=self.path).blocked(ip="203.0.113.9"))
        self.put(json.dumps(self.DOC).encode())  # a plain document, as older versions wrote it
        self.assertFalse(Shield(cache_path=self.path).blocked(ip="203.0.113.9"))

    def test_a_file_in_the_old_form_a_wrong_secret_or_a_changed_byte_is_ignored_without_an_error(self):
        events = []
        self.put(json.dumps(self.DOC).encode())
        self.assertFalse(self.loads(on_event=events.append))
        self.put(cache_blob(self.DOC, secret="shs_other"))
        self.assertFalse(self.loads(on_event=events.append))
        good = cache_blob(self.DOC)
        for blob in (good.replace(b"203.0.113.9", b"203.0.113.8"), good[:-1], good + b" ", good[:len(CACHE_MAGIC) + 10], b"", CACHE_MAGIC, b"\xff" * 300,
                     good.replace(b"redme-shield-cache 2", b"redme-shield-cache 1", 1)):
            self.put(blob)
            self.assertFalse(paired_shield(cache_path=self.path, on_event=events.append).blocked(ip="203.0.113.9"))
            self.assertFalse(paired_shield(cache_path=self.path, on_event=events.append).blocked(ip="203.0.113.8"))
        self.assertEqual([e for e in events if e.get("type") == "log" and e.get("level") == "error"], [])
        self.put(good)
        self.assertTrue(self.loads(), "and the right one is read")

    def test_the_file_must_be_a_regular_file_that_group_and_others_cannot_write(self):
        good = cache_blob(self.DOC)
        for mode in (0o666, 0o662, 0o620, 0o602, 0o660):
            self.put(good, mode)
            self.assertFalse(self.loads(), f"mode {mode:o}")
        for mode in (0o600, 0o644, 0o640, 0o400):
            self.put(good, mode)
            self.assertTrue(self.loads(), f"mode {mode:o}")
        # A link is not followed, even to a good file.
        os.unlink(self.path)
        real = os.path.join(self.tmp, "real.json")
        self.put(good, 0o600, real)
        os.symlink(real, self.path)
        self.assertFalse(self.loads())
        os.unlink(self.path)
        os.mkdir(self.path)
        self.assertFalse(self.loads(), "a folder")

    def test_by_default_only_a_copy_of_a_signed_document_is_used(self):
        self.put(cache_blob(self.DOC, signed=False))
        self.assertFalse(self.loads())
        self.assertFalse(self.loads(require_signed_lists=True))
        self.assertTrue(self.loads(require_signed_lists=False), "the operator switched the requirement off")
        self.put(cache_blob(self.DOC, signed=True))
        self.assertTrue(self.loads())
        self.assertTrue(self.loads(require_signed_lists=False))
        # Whether it was signed cannot be changed by whoever can write the file: it is inside what the MAC covers.
        self.put(cache_blob(self.DOC, signed=False).replace(b'"signed":false', b'"signed":true'))
        self.assertFalse(self.loads())
        self.assertFalse(self.loads(require_signed_lists=False))

    def test_an_unsigned_answer_is_kept_as_unsigned(self):
        s, op, _ = cloud_shield(lambda req: (200, json.dumps(self.DOC), {}), sign=False, require_signed_lists=False, cache_path=self.path)
        self.assertTrue(s.refresh_now(), s.last_error)
        self.assertTrue(self.loads(require_signed_lists=False))
        self.assertFalse(self.loads())
        self.assertFalse(self.loads(require_signed_lists=True))

    def test_writing_never_follows_a_link_at_the_destination_or_at_the_old_temporary_name(self):
        victim = os.path.join(self.tmp, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("do not touch\n")
        os.symlink(victim, self.path)                        # at the destination
        os.symlink(victim, self.path + ".part")               # at the name the old code used for its temporary file
        os.symlink(victim, self.path + ".tmp")
        mode_before = os.stat(victim).st_mode
        s, op, _ = cloud_shield(lambda req: (200, json.dumps(self.DOC), {}), cache_path=self.path)
        self.assertTrue(s.refresh_now(), s.last_error)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "do not touch\n")
        self.assertEqual(os.stat(victim).st_mode, mode_before)
        self.assertFalse(os.path.islink(self.path), "the link was replaced, not written through")
        self.assertTrue(os.path.isfile(self.path))
        self.assertTrue(self.loads())
        self.assertEqual(sorted(n for n in os.listdir(self.tmp) if n not in ("victim.txt", "lists.json")), ["lists.json.part", "lists.json.tmp"], "only the planted names remain")
        # The temporary name is random and made exclusively without following a link: a name that is taken is never used.
        rs_token = rs.secrets.token_hex
        rs.secrets.token_hex = lambda n=32: "0" * (2 * n)
        try:
            planted = os.path.join(self.tmp, ".lists.json." + "0" * 16 + ".part")
            os.symlink(victim, planted)
            self.assertTrue(s.refresh_now(), "a failed cache write is not a failed update")
        finally:
            rs.secrets.token_hex = rs_token
        with open(victim) as fh:
            self.assertEqual(fh.read(), "do not touch\n")

    def test_a_hard_linked_destination_is_replaced_not_written_into(self):
        victim = os.path.join(self.tmp, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("do not touch\n")
        os.link(victim, self.path)
        s, op, _ = cloud_shield(lambda req: (200, json.dumps(self.DOC), {}), cache_path=self.path)
        self.assertTrue(s.refresh_now(), s.last_error)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "do not touch\n")
        self.assertTrue(self.loads())

    def test_a_cache_that_cannot_be_written_does_not_fail_the_update(self):
        s, op, events = cloud_shield(lambda req: (200, json.dumps(self.DOC), {}), cache_path=os.path.join(self.tmp, "no-such-folder", "lists.json"))
        self.assertTrue(s.refresh_now(), s.last_error)
        self.assertTrue(s.blocked(ip="203.0.113.9"), "the rules received are in force")
        self.assertEqual(s.stats()["cloud"]["consecutive_failures"], 0)
        self.assertTrue(any(e.get("code") == "cache_write" for e in events))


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

    @staticmethod
    def _ws(mw, path, peer, headers=None):
        """A WebSocket handshake through the middleware. Returns (messages sent to the server, receive calls, scopes the
        application got)."""
        import asyncio
        sent, got, seen = [], [], []

        async def app(scope, receive, send):
            seen.append(scope)

        async def app_send(msg):
            sent.append(msg)

        async def receive():
            got.append(1)
            return {"type": "websocket.connect"}

        scope = {"type": "websocket", "path": path, "query_string": b"", "client": (peer, 40000), "subprotocols": [],
                 "headers": [(k.encode(), v.encode()) for k, v in (headers or {}).items()]}
        mw.app = app
        asyncio.run(mw(scope, receive, app_send))
        return sent, got, seen, scope

    def test_a_websocket_gets_the_address_rules_a_refusal_closes_the_handshake_and_everything_else_reaches_the_application(self):
        s = Shield(seed="unit-test-seed-0123456789")
        mw = rs.ShieldMiddleware(None, shield=s)
        closed = [{"type": "websocket.close", "code": 1008}]
        # A scanner takes a decoy over http and is quarantined: its WebSocket connection is refused, as its http request is.
        self.assertEqual(self._run(rs.ShieldMiddleware(None, shield=s), "/.env", "203.0.113.50")[0], 200)
        sent, got, seen, _ = self._ws(mw, "/chat", "203.0.113.50")
        self.assertEqual((sent, got, seen), (closed, [1], []), "refused: the connect message was awaited, the application never saw it")
        # The same decision as for http: another address, a path that is not a decoy, passes untouched.
        sent, got, seen, scope = self._ws(mw, "/chat", "203.0.113.51", {"host": "app.example.com"})
        self.assertEqual((sent, got), ([], []))
        self.assertEqual(len(seen), 1)
        self.assertIs(seen[0], scope)
        # A decoy path over WebSocket is not answered with a decoy: it reaches the application; the address is
        # treated as for an http request (quarantined, since nothing says a browser sent it).
        sent, got, seen, _ = self._ws(mw, "/.env", "203.0.113.52")
        self.assertEqual((sent, got, len(seen)), ([], [], 1))
        self.assertEqual(self._ws(mw, "/chat", "203.0.113.52")[0], closed)
        # A browser handshake carries Origin: the decoy path quarantines nobody, as for http.
        self.assertEqual(self._ws(mw, "/.env", "203.0.113.53", {"origin": "https://forum.example"})[0], [])
        self.assertEqual(self._ws(mw, "/chat", "203.0.113.53")[0], [])
        # A second path of the same address and the query string take the same route.
        self.assertEqual(self._ws(mw, "/socket.io/", "203.0.113.50")[0], closed)
        self.assertEqual(s.stats()["blocked"], 3)

    def test_a_websocket_follows_the_client_address_the_http_path_would_use(self):
        s = Shield(seed="unit-test-seed-0123456789", trusted_proxies=["private"], client_ip_header="x-real-ip")
        mw = rs.ShieldMiddleware(None, shield=s)
        self.assertEqual(self._run(rs.ShieldMiddleware(None, shield=s), "/.env", "10.0.0.7", {"x-real-ip": "198.51.100.77, 198.51.100.78"})[0], 200)
        # the last value is the one that counts, for http and for a WebSocket
        self.assertEqual(self._ws(mw, "/chat", "10.0.0.7", {"x-real-ip": "198.51.100.1, 198.51.100.78"})[0], [{"type": "websocket.close", "code": 1008}])
        self.assertEqual(self._ws(mw, "/chat", "10.0.0.7", {"x-real-ip": "198.51.100.78, 198.51.100.1"})[0], [])
        # a header line that is repeated is one list, the last line holds the last value
        import asyncio
        scope = {"type": "websocket", "path": "/chat", "query_string": b"", "client": ("10.0.0.7", 1),
                 "headers": [(b"x-real-ip", b"198.51.100.1"), (b"x-real-ip", b"198.51.100.78")]}
        sent = []

        async def app_send(msg):
            sent.append(msg)

        async def receive():
            return {"type": "websocket.connect"}

        asyncio.run(mw(scope, receive, app_send))
        self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}])

    def test_a_websocket_is_not_refused_when_the_engine_is_off_observing_protected_allowed_or_failing(self):
        import asyncio
        # off, or only observing
        for kw in ({"disabled": True}, {"mode": "observe"}):
            s = Shield(seed="unit-test-seed-0123456789", **kw)
            s._quarantine_ip("203.0.113.60", 600)
            self.assertEqual(self._ws(rs.ShieldMiddleware(None, shield=s), "/chat", "203.0.113.60")[0], [], kw)
        # a caller the application vouches for, an address on the allow list, a path that is exempt
        s = Shield(seed="unit-test-seed-0123456789", is_protected=lambda scope: any(k == b"x-verified" for k, _ in scope["headers"]),
                   allow_ips=["203.0.113.62"], allow_paths=["/healthz"])
        for ip in ("203.0.113.61", "203.0.113.62", "203.0.113.63"):
            s._quarantine_ip(ip, 600)
        mw = rs.ShieldMiddleware(None, shield=s)
        self.assertEqual(self._ws(mw, "/chat", "203.0.113.61", {"x-verified": "1"})[0], [])
        self.assertEqual(self._ws(mw, "/chat", "203.0.113.62")[0], [])
        self.assertEqual(self._ws(mw, "/healthz", "203.0.113.63")[0], [])
        self.assertEqual(self._ws(mw, "/healthz/../chat", "203.0.113.63")[0], [{"type": "websocket.close", "code": 1008}])
        # whatever goes wrong while deciding, the application gets the connection
        s = Shield(seed="unit-test-seed-0123456789")
        s._quarantine_ip("203.0.113.64", 600)
        mw = rs.ShieldMiddleware(None, shield=s)

        def boom(*a, **k):
            raise RuntimeError("induced")

        s.decide_request = boom
        sent, got, seen, _ = self._ws(mw, "/chat", "203.0.113.64")
        self.assertEqual((sent, got, len(seen)), ([], [], 1))
        del s.decide_request
        s._resolve = boom
        self.assertEqual(len(self._ws(mw, "/chat", "203.0.113.64")[2]), 1)
        del s._resolve
        # a scope with nothing in it
        async def app(scope, receive, send):
            seen.append(scope)

        seen = []
        asyncio.run(rs.ShieldMiddleware(app, shield=s)({"type": "websocket"}, None, None))
        self.assertEqual(len(seen), 1)

    def test_a_refused_websocket_never_raises_into_the_server(self):
        import asyncio
        s = Shield(seed="unit-test-seed-0123456789")
        s._quarantine_ip("203.0.113.70", 600)
        calls = []

        async def app(scope, receive, send):
            calls.append(scope)

        mw = rs.ShieldMiddleware(app, shield=s)
        scope = {"type": "websocket", "path": "/chat", "query_string": b"", "client": ("203.0.113.70", 1), "headers": []}

        async def gone_receive():
            raise ConnectionError("client went away")

        async def gone_send(msg):
            raise ConnectionError("client went away")

        async def disconnect():
            return {"type": "websocket.disconnect"}

        sent = []

        async def ok_send(msg):
            sent.append(msg)

        asyncio.run(mw(scope, gone_receive, ok_send))
        asyncio.run(mw(scope, disconnect, ok_send))
        self.assertEqual(sent, [], "nothing to answer when the client is already gone")

        async def other():
            return {"type": "http.request", "body": b""}

        asyncio.run(mw(scope, other, ok_send))
        self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}], "whatever the first message is, it is answered with a close")
        del sent[:]

        async def connect():
            return {"type": "websocket.connect"}

        asyncio.run(mw(scope, connect, gone_send))
        self.assertEqual(calls, [], "the application is not called after a refusal, whatever happens")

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

    def test_one_client_finds_the_same_made_up_server_behind_every_decoy(self):
        import re
        sv = V["seeded"]
        oc = sv["one_client"]
        # observe: the client is not refused after its first decoy, so it can read them all
        s = Shield(seed=sv["seed"], mode="observe")

        def get(path, ip=oc["ip"], sh=s):
            d = sh.decide_request("GET", path, client_ip=ip)
            return d[2].decode(), dict(d.headers), tuple(d)

        for f in oc["files"]:
            body, hdr, whole = get(f["path"])
            for t in f["texts"]:
                self.assertIn(t, body, f["path"])
            self.assertEqual(hashlib.sha256(body.encode()).hexdigest(), f["body_sha256"], f["path"])
            self.assertEqual(hdr["ETag"], f["etag"])
            self.assertEqual(hdr["Last-Modified"], f["last_modified"])
            # the same file again, and from another worker of the installation: the same bytes and validators
            self.assertEqual(get(f["path"]), (body, hdr, whole))
            self.assertEqual(get(f["path"], sh=Shield(seed=sv["seed"], mode="observe")), (body, hdr, whole))
            # what the validator says about the body is true
            self.assertEqual(int(hdr["ETag"][1:].split("-")[0], 16), len(body.encode()))
        for group in oc["same_body"]:
            got = [get(p) for p in group]
            self.assertEqual(len({g[0] for g in got}), 1, group)
            self.assertEqual(len({g[1]["ETag"] for g in got}), 1, "one body, one validator")
        self.assertEqual(len({get(p)[1]["Last-Modified"] for p in oc["same_date"]}), 1, "the files of a clone carry one date")
        other = get("/.env", "198.51.100.45")[0]
        self.assertNotEqual(other, get("/.env")[0])
        for t in oc["files"][0]["texts"][1:]:
            self.assertIn(t, other)
        for p in ("/.env", "/wp-config.php", "/.aws/credentials"):
            toks = re.findall(TOKEN_RX, get(p)[0])
            self.assertEqual(len(set(toks)), len(toks), p)

    def test_a_planted_canary_is_the_same_value_in_every_engine_and_says_which_one_it_is(self):
        sv = V["seeded"]
        s = Shield(seed=sv["seed"])
        for c in sv["planted"]:
            self.assertEqual(s.plant_canary(c["label"], c["kind"]), c["value"])
            self.assertTrue(s.verify_canary(c["value"]))
            self.assertTrue(s.is_decoy_credential(c["value"]))
            core = c["value"][3:] if c["kind"] == "key" else c["value"]
            self.assertEqual(s._canary_in(c["value"]), core[5:17] + "t" + c["label"])
            self.assertFalse(Shield(seed="another-installation-seed-000000").is_decoy_credential(c["value"]))
        for label, kind in sv["planted_refused"]:
            with self.assertRaises(ValueError, msg=f"{label}/{kind}"):
                s.plant_canary(label, kind)
        for bad in (None, 7, b"crm-admin"):
            with self.assertRaises(ValueError):
                s.plant_canary(bad)
        self.assertEqual(s.plant_canary("crm-admin"), sv["planted"][0]["value"], "an API key is the default kind")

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
    def test_past_the_first_headers_only_those_that_hold_a_credential_are_still_looked_at(self):
        s = Shield(seed="unit-test-seed-0123456789")
        tok = s.mint_canary("203.0.113.77", "/.env")
        junk = {f"x-junk-{i}": "1" for i in range(70)}
        # a credential header behind 70 other headers is found, and is the one that proves who sent it
        self.assertEqual(s._find_canary({**junk, "x-api-key": tok}, "", "/api")[1], "credential")
        self.assertEqual(s._find_canary({**junk, "authorization": f"Bearer {tok}"}, "", "/api")[1], "credential")
        # another header behind them is not looked at (it was only ever a weak sign); in front of them it is
        self.assertIsNone(s._find_canary({**junk, "x-request-note": tok}, "", "/api"))
        self.assertEqual(s._find_canary({"x-request-note": tok, **junk}, "", "/api")[1], "header")
        # a request of 5000 headers costs the same few checks: only the credential-named ones past the first 64 are read
        many = {f"x-junk-{i}": "1" for i in range(5000)}
        many["x-secret-note"] = tok
        self.assertEqual(s._find_canary(many, "", "/api")[1], "credential")

    def test_the_table_of_issued_canaries_is_changed_under_the_lock_and_stays_bounded(self):
        import threading
        for chain in (False,):
            s = Shield(seed="unit-test-seed-0123456789")
            for i in range(4096):
                s._issued[f"n{i:011d}"] = "203.0.113.1"
            done = threading.Event()

            def mint():
                s.mint_canary("203.0.113.77", "env")
                done.set()

            with s._lock:
                t = threading.Thread(target=mint, daemon=True)
                t.start()
                self.assertFalse(done.wait(0.3), f"a canary was issued while the lock was held (chain={chain})")
                self.assertEqual(len(s._issued), 4096)
            t.join(5)
            self.assertTrue(done.is_set())
            self.assertEqual(len(s._issued), 4096, "the oldest entry made room")
            self.assertNotIn("n00000000000", s._issued)
        # Many threads at once: no error, and the table never grows past its bound.
        s = Shield(seed="unit-test-seed-0123456789")
        errors = []
        old = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)

        def work(k):
            try:
                for i in range(3000):
                    s.mint_canary(f"203.0.{k}.{i % 250}", f"/p{i}")
            except Exception as e:  # pragma: no cover - the point of the test
                errors.append(repr(e))

        try:
            ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
        finally:
            sys.setswitchinterval(old)
        self.assertEqual(errors, [])
        self.assertLessEqual(len(s._issued), 4096)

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


class TestBrowserMarker(unittest.TestCase):
    """What marks a request as a browser's: headers in the form a browser writes them, not any value."""

    def test_the_forms_a_browser_writes(self):
        sent = rs._sent_by_browser
        for v in ("cross-site", "same-origin", "same-site", "none", "Same-Site", " NONE "):
            self.assertTrue(sent({"sec-fetch-site": v}), v)
        for v in ("", "anything", "yes", "1", "same-site, none", "cross_site"):
            self.assertFalse(sent({"sec-fetch-site": v}), v)
        self.assertTrue(sent({"sec-fetch-site": ["same-origin", "x"]}), "the first value of a repeated header")
        self.assertFalse(sent({"sec-fetch-site": ["x", "same-origin"]}))
        for v in ("null", "NULL", "https://app.example.com", "http://localhost:8080", "HTTP://X", "chrome-extension://abcdef", "  https://app.example.com  ", "https://[::1]:3000", "null "):
            self.assertTrue(sent({"origin": v}), v)
        for v in ("", "x", "https://", "://x", "1http://x", "https:/x", "https://a b", "https://a\tb", "https://a/b", "nullx", "h" * 33 + "://x"):
            self.assertFalse(sent({"origin": v}), repr(v))
        self.assertTrue(sent({"origin": "https://" + "a" * 255}), "a host of 255 characters")
        self.assertFalse(sent({"origin": "https://" + "a" * 256}), "a host of 256 characters")
        self.assertFalse(sent({"origin": "https://" + "a" * 295}), "longer than any Origin")
        self.assertTrue(sent({"upgrade-insecure-requests": "1"}))
        self.assertTrue(sent({"upgrade-insecure-requests": " 1 "}))
        for v in ("", "0", "11", "true", "yes"):
            self.assertFalse(sent({"upgrade-insecure-requests": v}), v)
        self.assertFalse(sent({"upgrade-insecure-requests": "1"}, False), "not where a page load cannot be the cause")
        self.assertTrue(sent({"upgrade-insecure-requests": "1", "origin": "null"}, False))
        self.assertTrue(sent({"sec-fetch-site": "none"}, False))
        self.assertFalse(sent({}))
        self.assertFalse(sent({"origin": 5, "sec-fetch-site": None}))


class _Later:
    """Moves the engine's clock forward without sleeping."""

    def __init__(self):
        self.by = 0.0
        self._real = time.monotonic
        self._patch = mock.patch.object(rs.time, "monotonic", lambda: self._real() + self.by)

    def __enter__(self):
        self._patch.start()
        return self

    def __exit__(self, *a):
        self._patch.stop()


def _decoy(s, ip, path="/.env", headers=None):
    d = s.decide_request("GET", path, "", "app.example.com", ip, headers or {})
    return d[0] if d else "pass"


def _spread(i, host=5):
    """The i-th of 64 /64 networks of 2001:db8:7::/48 that lie eight in each of eight /56s."""
    return f"2001:db8:7:{(i // 8) * 0x100 + i % 8:x}::{host}"


class TestQuarantineNames(unittest.TestCase):
    """An IPv6 client in global unicast space is quarantined by its /64, and the count per /24 or /48 holds live
    quarantines only."""

    def test_one_address_of_a_64_quarantines_the_64_and_reports_name_the_address(self):
        ev = []
        s = Shield(seed="unit-test-seed-0123456789", on_event=ev.append)
        self.assertEqual(_decoy(s, "2001:db8:1:2::1"), 200)
        for i in range(2, 201):
            ip = f"2001:db8:1:2:{i:x}:0:a:{i:x}"
            self.assertEqual(_decoy(s, ip, "/login"), 403, ip)
            self.assertEqual(_decoy(s, ip), 403, ip)
            self.assertTrue(s.blocked(ip=ip))
        self.assertEqual(list(s._local_quarantine), ["2001:db8:1:2::/64"])
        self.assertEqual(s.stats()["quarantine"]["ips"], 1)
        # another /64, also one that differs in the last bit of the network part
        for ip in ("2001:db8:1:3::1", "2001:db8:1:1::1", "2001:db8:2:2::1", "203.0.113.9"):
            self.assertEqual(_decoy(s, ip, "/login"), "pass", ip)
            self.assertFalse(s.blocked(ip=ip))
        q = [e for e in ev if e["type"] == "quarantine"]
        self.assertEqual([e["ip"] for e in q], ["2001:db8:1:2::1"], "one quarantine, named by the address that caused it")
        self.assertEqual(s.stats()["recent"][0]["ip"], "2001:db8:1:2::1")

    def test_at_most_64_networks_of_one_48_where_nothing_is_widened(self):
        # `off`: a /48 holds 64 quarantined /64s, however they lie, and the 65th is not quarantined.
        s = Shield(seed="unit-test-seed-0123456789", quarantine_widen="off")
        for i in range(64):
            self.assertEqual(_decoy(s, f"2001:db8:7:{i:x}::5"), 200)
            self.assertTrue(s.blocked(ip=f"2001:db8:7:{i:x}::9"))
        self.assertEqual(_decoy(s, "2001:db8:7:ffff::5"), 200)
        self.assertFalse(s.blocked(ip="2001:db8:7:ffff::5"), "the 65th /64 of one /48 is not quarantined")
        self.assertEqual(_decoy(s, "2001:db8:7:ffff::5", "/login"), "pass")
        self.assertEqual(len(s._local_quarantine), 64)
        self.assertEqual(s._q_sub, {"2001:db8:7::/48": 64})
        self.assertEqual(s._wide_quarantine, {})
        _decoy(s, "2001:db8:8::5")
        self.assertTrue(s.blocked(ip="2001:db8:8::5"), "another /48")

    def test_one_hit_from_each_of_65_56s_of_one_48_leaves_the_rest_of_it_alone_unless_widen_is_48(self):
        def run(**kw):
            s = Shield(seed="unit-test-seed-0123456789", **kw)
            for r in range(65):
                self.assertEqual(_decoy(s, f"2001:db8:7:{r * 0x100 + 1:x}::1"), 200)
            return s
        for kw in ({}, {"quarantine_widen": "56"}):
            s = run(**kw)
            self.assertEqual(_decoy(s, "2001:db8:7:c809::5", "/login"), "pass", "an address of the /48 that took no decoy passes")
            self.assertEqual(_decoy(s, "2001:db8:7:301::7", "/login"), 403, "a /64 that did is refused")
            self.assertEqual(s._wide_quarantine, {})
            self.assertEqual(len(s._local_quarantine), 64, "the 65th /64 is not quarantined")
        s = run(quarantine_widen="48")
        self.assertEqual(_decoy(s, "2001:db8:7:c809::5", "/login"), 403, "with 48 the whole /48 is refused")
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:7::/48"])

    def test_at_most_64_networks_of_one_48_by_default_where_only_the_56_step_is_taken(self):
        # The default (`56`): the /56 step is taken (see TestQuarantineWiden), the /48 step is not: the 65th /64 of a
        # /48 whose /56s hold 8 each is not quarantined.
        s = Shield(seed="unit-test-seed-0123456789")
        self.assertEqual(s._widen, "56")
        for i in range(64):
            self.assertEqual(_decoy(s, _spread(i)), 200)
            self.assertTrue(s.blocked(ip=_spread(i, 9)))
        self.assertEqual(_decoy(s, "2001:db8:7:ffff::5"), 200)
        self.assertFalse(s.blocked(ip="2001:db8:7:ffff::5"), "the 65th /64 of one /48 is not quarantined")
        self.assertEqual(_decoy(s, "2001:db8:7:ffff::5", "/login"), "pass")
        self.assertEqual(len(s._local_quarantine), 64)
        self.assertEqual(s._q_sub["2001:db8:7::/48"], 64)
        self.assertEqual(s._wide_quarantine, {})

    def test_lifting_the_quarantine_of_one_address_lifts_its_64(self):
        s = Shield(seed="unit-test-seed-0123456789")
        _decoy(s, "2001:db8:1:2::1")
        s._quarantine_ip("2001:db8:1:2::1", scope="198.51.100.4")
        self.assertTrue(s.blocked(ip="2001:db8:1:2::77"))
        a = rs._parse_ip("2001:db8:1:2::abc")
        s._unquarantine(a, str(a))
        self.assertFalse(s.blocked(ip="2001:db8:1:2::1"))
        self.assertFalse(s.blocked(ip="2001:db8:1:2::77"))
        self.assertEqual((len(s._local_quarantine), len(s._scoped_quarantine), s._q_sub), (0, 0, {}))
        self.assertEqual(_decoy(s, "2001:db8:1:2::77", "/login"), "pass")
        # the same for an IPv4 address (as before)
        _decoy(s, "203.0.113.9")
        b = rs._parse_ip("203.0.113.9")
        s._unquarantine(b, str(b))
        self.assertFalse(s.blocked(ip="203.0.113.9"))

    def test_addresses_outside_global_unicast_space_keep_a_name_of_their_own(self):
        s = Shield(seed="unit-test-seed-0123456789")
        for first, second in (("64:ff9b::c000:201", "64:ff9b::c000:202"),      # NAT64
                              ("2001:0:1:2::5", "2001:0:1:2::6"),              # Teredo
                              ("4000::5", "4000::6"),                           # outside 2000::/3
                              ("203.0.113.5", "203.0.113.6"),
                              ("::ffff:198.51.100.5", "::ffff:198.51.100.6")):  # IPv4-mapped: the IPv4 address
            self.assertEqual(_decoy(s, first), 200)
            self.assertTrue(s.blocked(ip=first), first)
            self.assertFalse(s.blocked(ip=second), second)
            self.assertEqual(_decoy(s, second, "/login"), "pass", second)
        self.assertTrue(s.blocked(ip="198.51.100.5"))
        self.assertNotIn("/64", "".join(s._local_quarantine))
        # private and link-local addresses are never quarantined
        for ip in ("fd00::1", "fd12:3456:789a:1::1", "fe80::1", "::1", "10.1.2.3"):
            self.assertEqual(_decoy(s, ip), 200)
            self.assertFalse(s.blocked(ip=ip), ip)
            self.assertEqual(_decoy(s, ip, "/login"), "pass", ip)
        self.assertEqual(len(s._local_quarantine), 5)

    def test_the_name_of_a_64_is_its_canonical_network_address(self):
        import ipaddress
        import random
        rnd = random.Random(642)
        for i in range(4000):
            hi = (1 << 61) | rnd.getrandbits(61)
            if i % 3 == 0:
                hi &= ~(0xFFFF << (16 * rnd.randrange(3)))      # a zero group somewhere
            if i % 7 == 0:
                hi &= ~0xFFFFFFFF
            a = ipaddress.IPv6Address((hi << 64) | rnd.getrandbits(64))
            want = str(a) if (hi >> 32) == 0x20010000 else str(ipaddress.ip_network((hi << 64, 64)))
            self.assertEqual(rs._q_key(a, str(a)), want)
        for ip, want in (("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"), ("2001:DB8::1", "2001:db8::/64"), ("2001:db8:0:1::1", "2001:db8:0:1::/64"),
                         ("2a00:0:0:1::1", "2a00:0:0:1::/64"), ("2000::1", "2000::/64"), ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:ffff:ffff:ffff::/64"),
                         ("2002:c000:204::1", "2002:c000:204::/64"), ("2001:0:1:2::5", "2001:0:1:2::5"), ("2001:1::5", "2001:1::/64"),
                         ("64:ff9b::c000:201", "64:ff9b::c000:201"), ("fd00::1", "fd00::1"), ("4000::1", "4000::1"), ("1fff::1", "1fff::1"), ("203.0.113.5", "203.0.113.5")):
            a = rs._parse_ip(ip)
            self.assertEqual(rs._q_key(a, str(a)), want, ip)
        self.assertEqual([rs._q_net(k) for k in ("2001:db8:1:2::/64", "2001:db8::/64", "203.0.113.5", "64:ff9b::c000:201")], ["2001:db8:1::/48", "2001:db8::/48", "203.0.113.", ""])

    def test_an_allowed_address_inside_a_quarantined_64_still_passes(self):
        s = Shield(seed="unit-test-seed-0123456789", allow_ips=["2001:db8:1:2::50"])
        _decoy(s, "2001:db8:1:2::1")
        self.assertEqual(_decoy(s, "2001:db8:1:2::50", "/login"), "pass")
        self.assertEqual(_decoy(s, "2001:db8:1:2::51", "/login"), 403)

    def test_a_narrowed_quarantine_names_the_64_of_the_forwarded_client(self):
        s = Shield(seed="unit-test-seed-0123456789")
        self.assertTrue(s._quarantine_ip("198.51.100.7", scope="2001:db8:5:6::1"))
        self.assertTrue(s.blocked(ip="198.51.100.7", scope="2001:db8:5:6::99"))
        self.assertFalse(s.blocked(ip="198.51.100.7", scope="2001:db8:5:7::1"))
        self.assertFalse(s.blocked(ip="198.51.100.7"))
        self.assertFalse(s._quarantine_ip("198.51.100.7", scope="2001:db8:5:6::2"), "the same /64: nothing new")

    def test_the_count_of_a_24_holds_live_quarantines_only(self):
        with _Later() as clock:
            s = Shield(seed="unit-test-seed-0123456789")
            for i in range(64):
                _decoy(s, f"203.0.113.{i}")
            self.assertEqual(sum(s.blocked(ip=f"203.0.113.{i}") for i in range(64)), 64)
            _decoy(s, "203.0.113.200")
            self.assertFalse(s.blocked(ip="203.0.113.200"), "while the 64 are live, the 65th is not quarantined")
            self.assertEqual(s._q_sub["203.0.113."], 64)
            clock.by = s.quarantine_ttl + 5
            self.assertEqual(_decoy(s, "203.0.113.201"), 200)
            self.assertTrue(s.blocked(ip="203.0.113.201"), "the 64 are over: a new address of the /24 is quarantined")
            self.assertEqual(_decoy(s, "203.0.113.201", "/login"), 403)
            self.assertEqual(s._q_sub["203.0.113."], 1)
            self.assertEqual(len(s._local_quarantine), 1)
            # a replayed canary in a credential header, from yet another address of that /24
            tok = s.mint_canary("203.0.113.201")
            s.decide_request("GET", "/api", "", "h", "203.0.113.202", {"authorization": "Bearer " + tok})
            self.assertTrue(s.blocked(ip="203.0.113.202"))

    def test_the_count_of_a_48_holds_live_quarantines_only(self):
        for widen in ("off", "56"):
            with _Later() as clock:
                s = Shield(seed="unit-test-seed-0123456789", quarantine_widen=widen)
                for i in range(64):
                    _decoy(s, f"2001:db8:7:{i:x}::5" if widen == "off" else _spread(i))
                _decoy(s, "2001:db8:7:100::5" if widen == "off" else "2001:db8:7:ffff::5")
                self.assertFalse(s.blocked(ip="2001:db8:7:100::5" if widen == "off" else "2001:db8:7:ffff::5"))
                clock.by = s.quarantine_ttl + 5
                _decoy(s, "2001:db8:7:101::5" if widen == "off" else "2001:db8:7:1ff::5")
                self.assertTrue(s.blocked(ip="2001:db8:7:101::9" if widen == "off" else "2001:db8:7:1ff::9"), widen)
                self.assertEqual(s._q_sub["2001:db8:7::/48"], 1, widen)
                self.assertEqual(s._q_sub, {"2001:db8:7::/48": 1} if widen == "off" else {"2001:db8:7::/48": 1, "2001:db8:7:100::/56": 1})

    def test_the_table_is_looked_through_at_most_once_a_second(self):
        with _Later() as clock:
            s = Shield(seed="unit-test-seed-0123456789", quarantine_ttl=10.0)
            for i in range(64):
                s._quarantine_ip(f"203.0.113.{i}")
            s._quarantine_ip("203.0.113.100")          # at the limit: looked through, nothing is over
            clock.by = 0.5
            s._local_quarantine["203.0.113.0"] = 0.0   # over, and not yet seen to be
            self.assertFalse(s._quarantine_ip("203.0.113.101"), "within the same second the limit refuses as before")
            clock.by = 1.6
            self.assertTrue(s._quarantine_ip("203.0.113.102"))
            self.assertEqual(s._q_sub["203.0.113."], 64)

    def test_a_burst_is_counted_for_the_64(self):
        s = Shield(seed="unit-test-seed-0123456789", burst="quarantine", burst_threshold=50)
        for i in range(50):
            a = rs._parse_ip(f"2001:db8:9:9::{i + 1:x}")
            s._note_status(404, a, None, "/nope")
        self.assertTrue(s.blocked(ip="2001:db8:9:9::ffff"))
        self.assertFalse(s.blocked(ip="2001:db8:9:a::1"))


def _in56(r, j, host=1):
    """An address in the j-th /64 of the r-th /56 of 2001:db8:1::/48."""
    return f"2001:db8:1:{r * 0x100 + j:x}::{host:x}"


def _widened(ev, code="quarantine_widened"):
    return [e for e in ev if e["type"] == "log" and e["code"] == code]


class TestQuarantineWiden(unittest.TestCase):
    """A client that holds more than a /64 is quarantined as a whole: its /56 once 8 of that /56's /64s are
    quarantined, its /48 once 64 of that /48's /64s are."""

    SEED = "unit-test-seed-0123456789"

    def test_nine_64_networks_of_one_56_quarantine_the_56(self):
        ev, sent = [], []
        s = Shield(seed=self.SEED, on_event=ev.append)
        s._auto_event = lambda kind, ip, detail: sent.append((kind, ip, detail))
        for j in range(8):
            self.assertEqual(_decoy(s, _in56(2, j)), 200)
            self.assertEqual(_decoy(s, _in56(2, j, 9), "/login"), 403, "each of the 8 is refused afterwards")
        self.assertEqual(s._wide_quarantine, {})
        self.assertEqual(_decoy(s, _in56(2, 8)), 200, "the 9th takes a decoy: it is answered with the decoy")
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:200::/56"])
        self.assertEqual(len(s._local_quarantine), 8, "the 9th /64 is named by the /56, not by itself")
        for j in (9, 100, 255):                     # /64s never seen, and addresses of the /64 that took the 9th decoy
            for host in (1, 0xabcd):
                ip = _in56(2, j, host)
                self.assertEqual(_decoy(s, ip, "/login"), 403, ip)
                self.assertTrue(s.blocked(ip=ip), ip)
        self.assertEqual(_decoy(s, _in56(2, 8, 77), "/login"), 403)
        # a /56 beside it, the same /56 of another /48, the /56 before it, and the same network in another /48
        for ip in (_in56(3, 0), _in56(1, 255), _in56(0, 0), "2001:db8:2:200::1", "2001:db8::1:200:0:0:1"):
            self.assertEqual(_decoy(s, ip, "/login"), "pass", ip)
            self.assertFalse(s.blocked(ip=ip), ip)
        # reports: the address that caused it, as always; no network name anywhere
        q = [e for e in ev if e["type"] == "quarantine"]
        self.assertEqual([e["ip"] for e in q][-1], _in56(2, 8))
        self.assertEqual(len(q), 9)
        self.assertTrue(all(set(e) == set(q[0]) for e in q), "the quarantine event has the fields it had")
        self.assertEqual([x[1] for x in sent if x[0] == "decoy_hit"][-1], _in56(2, 8))
        self.assertNotIn("/56", json.dumps(sent, default=str))
        self.assertNotIn("/56", json.dumps([e for e in ev if e["type"] != "log"], default=str))
        self.assertEqual(s.stats()["quarantine_wide"], {"56": 1, "48": 0})
        self.assertEqual(s.stats()["quarantine"]["ips"], 8)

    def test_a_56_of_eight_and_a_48_of_sixty_four_are_counted_without_the_wide_entries(self):
        s = Shield(seed=self.SEED, quarantine_widen="48")
        for r in range(8):
            for j in range(20):
                self.assertEqual(_decoy(s, _in56(r, j, 5)), 200 if j <= 8 else 403, (r, j))
        # a /56 that was widened adds 8 to the count of its /48 and no more
        self.assertEqual(len(s._wide_quarantine), 8)
        self.assertEqual(s._q_sub["2001:db8:1::/48"], 64)
        self.assertEqual(s.stats()["quarantine_wide"], {"56": 8, "48": 0})
        self.assertEqual(_decoy(s, _in56(8, 0, 5)), 200)
        self.assertEqual(set(s._wide_quarantine), {"2001:db8:1::/56", "2001:db8:1::/48"} | {f"2001:db8:1:{r}00::/56" for r in range(1, 8)})
        self.assertEqual(s.stats()["quarantine_wide"], {"56": 8, "48": 1})
        for ip in (_in56(8, 1), _in56(200, 3), "2001:db8:1:ffff:ffff:ffff:ffff:ffff", "2001:db8:1::"):
            self.assertEqual(_decoy(s, ip, "/login"), 403, ip)
        self.assertEqual(s._q_sub["2001:db8:1::/48"], 64, "wide entries are not counted")
        self.assertEqual(_decoy(s, "2001:db8:2::1", "/login"), "pass", "another /48")
        self.assertEqual(_decoy(s, "2001:db9:1::1", "/login"), "pass", "another /32")

    def test_a_client_that_holds_a_whole_48_is_quarantined_as_a_whole(self):
        s = Shield(seed=self.SEED, quarantine_widen="48")
        for i in range(64):
            self.assertEqual(_decoy(s, _spread(i)), 200)
        self.assertEqual(s._wide_quarantine, {}, "no /56 holds more than 8")
        self.assertEqual(s._q_sub["2001:db8:7::/48"], 64)
        self.assertEqual(_decoy(s, "2001:db8:7:ffff::5"), 200, "the 65th /64 takes a decoy")
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:7::/48"])
        for ip in ("2001:db8:7:ffff::1", "2001:db8:7:abcd::77", "2001:db8:7::1", "2001:db8:7:8000:1:2:3:4", "2001:db8:7:1ff::9"):
            self.assertEqual(_decoy(s, ip, "/login"), 403, ip)
            self.assertTrue(s.blocked(ip=ip), ip)
        for ip in ("2001:db8:8::5", "2001:db8:6:ffff::5", "2001:db8::1", "2001:db9:7::1"):
            self.assertEqual(_decoy(s, ip, "/login"), "pass", ip)
        self.assertEqual(s.stats()["quarantine_wide"], {"56": 0, "48": 1})
        self.assertEqual(s._q_sub["2001:db8:7::/48"], 64)
        self.assertEqual(len(s._local_quarantine), 64)

    def test_the_56_step_alone(self):
        s = Shield(seed=self.SEED, quarantine_widen="56")
        for j in range(9):
            self.assertEqual(_decoy(s, _in56(2, j)), 200)
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:200::/56"])
        self.assertEqual(_decoy(s, _in56(2, 99), "/login"), 403)
        self.assertEqual(_decoy(s, _in56(3, 99), "/login"), "pass")
        # the /48 step is not taken: the 65th /64 of a /48 is not quarantined, as before
        t = Shield(seed=self.SEED, quarantine_widen="56")
        for i in range(64):
            _decoy(t, _spread(i))
        self.assertEqual(_decoy(t, "2001:db8:7:ffff::5"), 200)
        self.assertEqual(_decoy(t, "2001:db8:7:ffff::5", "/login"), "pass")
        self.assertEqual(_decoy(t, "2001:db8:7:abcd::5", "/login"), "pass")
        self.assertEqual(t._wide_quarantine, {})

    def test_nothing_is_widened_when_it_is_off(self):
        s = Shield(seed=self.SEED, quarantine_widen="off")
        for j in range(12):
            self.assertEqual(_decoy(s, _in56(2, j)), 200)
        self.assertEqual(_decoy(s, _in56(2, 12, 7), "/login"), "pass", "a /64 that never took a decoy")
        self.assertEqual(_decoy(s, _in56(2, 3, 7), "/login"), 403, "the /64 of an address that did")
        self.assertEqual(s._wide_quarantine, {})
        self.assertEqual(s._q_sub, {"2001:db8:1::/48": 12}, "counted per /48 only, as before")
        self.assertEqual(s.stats()["quarantine_wide"], {"56": 0, "48": 0})

    def test_the_option_and_the_environment_variable(self):
        def widen(**kw):
            return Shield(seed=self.SEED, **kw)._widen
        self.assertEqual(widen(), "56")
        for v in ("48", "56", "off"):
            self.assertEqual(widen(quarantine_widen=v), v)
        self.assertEqual(widen(quarantine_widen=" OFF "), "off")
        self.assertEqual(widen(quarantine_widen=56), "56")
        for v in ("48", "off"):
            with mock.patch.dict(os.environ, {"REDME_SHIELD_QUARANTINE_WIDEN": v}):
                self.assertEqual(widen(), v)
                self.assertEqual(widen(quarantine_widen="56"), "56", "the option comes before the environment")
        with mock.patch.dict(os.environ, {"REDME_SHIELD_QUARANTINE_WIDEN": "off"}):
            s = Shield(seed=self.SEED)
            for j in range(12):
                _decoy(s, _in56(2, j))
            self.assertEqual(s._wide_quarantine, {})
        # a value that is none of the three is the default, said once
        ev = []
        with mock.patch.dict(os.environ, {"REDME_SHIELD_QUARANTINE_WIDEN": "wide\x1b[2J"}):
            s = Shield(seed=self.SEED, on_event=ev.append)
        self.assertEqual(s._widen, "56")
        w = _widened(ev, "bad_quarantine_widen")
        self.assertEqual([(e["level"]) for e in w], ["warn"])
        self.assertNotIn("\x1b", w[0]["message"])
        ev = []
        Shield(seed=self.SEED, quarantine_widen="narrow", on_event=ev.append)
        Shield(seed=self.SEED, on_event=ev.append)
        Shield(seed=self.SEED, quarantine_widen="", on_event=ev.append)
        self.assertEqual(len(_widened(ev, "bad_quarantine_widen")), 1, "unset and empty are the default without a word")

    def test_a_wide_quarantine_runs_out_and_a_new_hit_from_inside_renews_it(self):
        with _Later() as clock:
            s = Shield(seed=self.SEED)
            ttl = s.quarantine_ttl
            for j in range(9):
                _decoy(s, _in56(2, j))
            inside = _in56(2, 77)
            self.assertEqual(_decoy(s, inside, "/login"), 403)
            clock.by = ttl - 100
            self.assertEqual(_decoy(s, inside, "/login"), 403, "still there")
            self.assertTrue(s.blocked(ip=inside))
            self.assertEqual(s.stats()["quarantine_wide"], {"56": 1, "48": 0})
            clock.by = ttl + 5                       # asking again, being refused, does not extend it
            self.assertEqual(_decoy(s, inside, "/login"), "pass", "the range passes again")
            self.assertFalse(s.blocked(ip=_in56(2, 200)))
            self.assertEqual(s._wide_quarantine, {})
        with _Later() as clock:
            s = Shield(seed=self.SEED)
            ttl = s.quarantine_ttl
            for j in range(9):
                _decoy(s, _in56(2, j))
            clock.by = ttl - 100
            self.assertFalse(s._quarantine_ip(_in56(2, 33)), "a new hit from inside: nothing new, and the quarantine runs on")
            self.assertEqual(len(s._local_quarantine), 8)
            clock.by = 2 * ttl - 110
            self.assertEqual(_decoy(s, _in56(2, 99), "/login"), 403)
            clock.by = 2 * ttl - 90
            self.assertEqual(_decoy(s, _in56(2, 99), "/login"), "pass")
        with _Later() as clock:
            # a replayed canary is such a hit as well, and it counts twice as long
            s = Shield(seed=self.SEED)
            ttl = s.quarantine_ttl
            tok = s.mint_canary("198.51.100.9")
            for j in range(9):
                _decoy(s, _in56(2, j))
            clock.by = ttl - 100
            self.assertEqual(_decoy(s, _in56(2, 40), "/api", {"authorization": "Bearer " + tok}), 403)
            clock.by = 3 * ttl - 110
            self.assertEqual(_decoy(s, _in56(2, 99), "/login"), 403)
            clock.by = 3 * ttl - 90
            self.assertEqual(_decoy(s, _in56(2, 99), "/login"), "pass")

    def test_a_wide_48_runs_out_and_is_renewed_the_same_way(self):
        with _Later() as clock:
            s = Shield(seed=self.SEED, quarantine_widen="48")
            ttl = s.quarantine_ttl
            for i in range(64):
                _decoy(s, _spread(i))
            _decoy(s, "2001:db8:7:ffff::5")
            clock.by = ttl - 100
            self.assertFalse(s._quarantine_ip("2001:db8:7:aaaa::1"))
            clock.by = 2 * ttl - 110
            self.assertEqual(_decoy(s, "2001:db8:7:cccc::1", "/login"), 403)
            clock.by = 2 * ttl - 90
            self.assertEqual(_decoy(s, "2001:db8:7:cccc::1", "/login"), "pass")
            self.assertEqual(s.stats()["quarantine_wide"], {"56": 0, "48": 0})

    def test_allow_listed_crawler_and_protected_callers_pass_inside_a_wide_quarantine(self):
        s = Shield(seed=self.SEED, quarantine_widen="48", allow_ips=[_in56(2, 50, 7)], allow_crawler_cidrs=["2001:db8:1:260::/64"],
                   is_protected=lambda req: req == "vip")
        for j in range(9):
            _decoy(s, _in56(2, j))
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:200::/56"])
        before = (dict(s._q_sub), dict(s._wide_quarantine))
        self.assertEqual(_decoy(s, _in56(2, 50, 8), "/login"), 403, "control: the same /64, another address")
        self.assertEqual(_decoy(s, _in56(2, 50, 7), "/login"), "pass", "allow-listed")
        self.assertFalse(s.blocked(ip=_in56(2, 50, 7)))
        self.assertEqual(_decoy(s, _in56(2, 0x60, 5), "/login"), "pass", "a known crawler")
        self.assertEqual(_decoy(s, _in56(2, 0x60, 5), "/.env"), "pass")
        self.assertFalse(s.blocked(ip=_in56(2, 0x60, 5)))
        self.assertIsNone(s.decide_request("GET", "/login", "", "h", _in56(2, 70), {}, req="vip"), "is_protected")
        self.assertEqual(s.decide_request("GET", "/login", "", "h", _in56(2, 70), {}, req="other")[0], 403)
        self.assertEqual(s.stats()["protected_hits"], 1)
        self.assertEqual((dict(s._q_sub), dict(s._wide_quarantine)), before, "none of that moved a count or an entry")
        # the same inside a wide /48
        t = Shield(seed=self.SEED, quarantine_widen="48", allow_ips=["2001:db8:7:4242::7"], allow_crawler_cidrs=["2001:db8:7:4343::/64"])
        for i in range(64):
            _decoy(t, _spread(i))
        _decoy(t, "2001:db8:7:ffff::5")
        self.assertEqual(list(t._wide_quarantine), ["2001:db8:7::/48"])
        self.assertEqual(_decoy(t, "2001:db8:7:4242::7", "/login"), "pass")
        self.assertEqual(_decoy(t, "2001:db8:7:4343::9", "/login"), "pass")
        self.assertEqual(_decoy(t, "2001:db8:7:4242::8", "/login"), 403)

    def test_lifting_one_address_lifts_the_wide_quarantine_it_is_in(self):
        s = Shield(seed=self.SEED, quarantine_widen="48")
        for r in (2, 3):
            for j in range(9):
                _decoy(s, _in56(r, j))
        self.assertEqual(sorted(s._wide_quarantine), ["2001:db8:1:200::/56", "2001:db8:1:300::/56"])
        a = rs._parse_ip(_in56(2, 150, 0xabc))
        s._unquarantine(a, str(a))
        self.assertFalse(s.blocked(ip=_in56(2, 151)))
        self.assertEqual(_decoy(s, _in56(2, 152), "/login"), "pass")
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:300::/56"], "the one beside it stays")
        self.assertTrue(s.blocked(ip=_in56(3, 151)))
        self.assertTrue(s.blocked(ip=_in56(2, 1)), "the /64s that were quarantined on their own run out by themselves")
        # a /48
        t = Shield(seed=self.SEED, quarantine_widen="48")
        for i in range(64):
            _decoy(t, _spread(i))
        _decoy(t, "2001:db8:7:ffff::5")
        self.assertEqual(list(t._wide_quarantine), ["2001:db8:7::/48"])
        b = rs._parse_ip("2001:db8:7:4444::1")
        t._unquarantine(b, str(b))
        self.assertEqual(t._wide_quarantine, {})
        self.assertEqual(_decoy(t, "2001:db8:7:5555::1", "/login"), "pass")
        self.assertEqual(t.stats()["quarantine_wide"], {"56": 0, "48": 0})

    def test_only_what_quarantines_today_feeds_the_counts(self):
        def untouched(s):
            self.assertEqual((s._local_quarantine, s._q_sub, s._wide_quarantine), ({}, {}, {}))
        # decoy hits a browser assembled: 200 /64s of one /48, 40 /56s
        s = Shield(seed=self.SEED)
        browser = {"sec-fetch-site": "cross-site"}
        for i in range(200):
            self.assertEqual(_decoy(s, f"2001:db8:3:{(i % 40) * 0x100 + i // 40:x}::5", headers=browser), 200)
        untouched(s)
        self.assertEqual(s.stats()["decoy_browser"], 200)
        for k in range(40):
            self.assertEqual(_decoy(s, f"2001:db8:3:{k * 0x100 + 0xee:x}::9", "/login"), "pass")
        self.assertEqual(_decoy(s, "2001:db8:3:ffff::9", "/login"), "pass")
        # control: the same without the browser marks does quarantine
        for j in range(9):
            _decoy(s, f"2001:db8:3:{j:x}::5")
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:3::/56"])
        # a burst of 404s a browser assembled, under burst: quarantine
        b = Shield(seed=self.SEED, burst="quarantine", burst_threshold=10)
        for j in range(40):
            for _ in range(20):
                b._note_status(404, rs._parse_ip(f"2001:db8:4:{j:x}::1"), None, "/nope", browser=True)
        untouched(b)
        c = Shield(seed=self.SEED, burst="quarantine", burst_threshold=10)
        for j in range(12):
            for _ in range(10):
                c._note_status(404, rs._parse_ip(f"2001:db8:4:{j:x}::1"), None, "/nope")
        self.assertEqual(list(c._wide_quarantine), ["2001:db8:4::/56"], "control: the same from tools")
        # observe mode: a burst is only reported
        o = Shield(seed=self.SEED, burst="quarantine", burst_threshold=10, mode="observe")
        for j in range(12):
            for _ in range(10):
                o._note_status(404, rs._parse_ip(f"2001:db8:4:{j:x}::1"), None, "/nope")
        untouched(o)
        # allow-listed addresses and known crawlers
        for kw in ({"allow_ips": ["2001:db8:5::/48"]}, {"allow_crawler_cidrs": ["2001:db8:5::/48"]}):
            t = Shield(seed=self.SEED, **kw)
            for i in range(200):
                self.assertEqual(_decoy(t, f"2001:db8:5:{(i % 40) * 0x100 + i // 40:x}::5"), "pass")
                self.assertFalse(t._quarantine_ip(f"2001:db8:5:{i:x}::5"))
            untouched(t)
        # a quarantine that names a forwarded client or a User-Agent as well is not widened
        u = Shield(seed=self.SEED)
        for j in range(1, 41):
            self.assertTrue(u._quarantine_ip("198.51.100.7", scope=f"2001:db8:1:{j:x}::1"))
            self.assertTrue(u._quarantine_ip(f"2001:db8:1:{j:x}::1", scope="ua~0123456789"))
        self.assertEqual((len(u._scoped_quarantine), u._local_quarantine, u._q_sub, u._wide_quarantine), (80, {}, {}, {}))
        self.assertTrue(u.blocked(ip="198.51.100.7", scope="2001:db8:1:5::99"))
        self.assertFalse(u.blocked(ip="2001:db8:1:9::7"))

    def test_strikes_stay_keyed_by_the_64(self):
        s = Shield(seed=self.SEED, quarantine_escalate=True)
        for j in range(9):
            _decoy(s, _in56(2, j))
        self.assertEqual(len(s._strikes), 9)
        self.assertTrue(all(k.endswith("::/64") for k in s._strikes), list(s._strikes))
        self.assertEqual(s._strikes["2001:db8:1:208::/64"], 1)
        left = s._wide_quarantine["2001:db8:1:200::/56"] - time.monotonic()
        self.assertTrue(100 < left <= 120, left)

    def test_a_wide_quarantine_is_said_once_a_minute_without_an_address(self):
        for mask in (False, True):
            with _Later() as clock:
                ev = []
                s = Shield(seed=self.SEED, quarantine_widen="48", on_event=ev.append, mask_ips=mask)
                for j in range(9):
                    _decoy(s, _in56(2, j))
                w = _widened(ev)
                self.assertEqual([e["level"] for e in w], ["warn"])
                self.assertIn("/56", w[0]["message"])
                for j in range(9):
                    _decoy(s, _in56(3, j))
                self.assertEqual(len(_widened(ev)), 1, "a second one within the minute is not said again")
                clock.by = 61
                for i in range(64):
                    _decoy(s, _spread(i))
                _decoy(s, "2001:db8:7:ffff::5")
                w = _widened(ev)
                self.assertEqual(len(w), 2, "a minute later, the /48 step is said")
                self.assertIn("/48", w[-1]["message"])
                clock.by = 130
                for j in range(9):
                    _decoy(s, _in56(4, j))
                w = _widened(ev)
                self.assertEqual(len(w), 3)
                for e in w:
                    self.assertNotRegex(e["message"], r"2001|db8|[0-9a-f]+:[0-9a-f]*:")

    def test_the_lookups_cost_nothing_extra_while_no_network_is_quarantined(self):
        s = Shield(seed=self.SEED)
        calls = []
        real = rs._q_wide_names
        with mock.patch.object(rs, "_q_wide_names", lambda a: (calls.append(1), real(a))[1]):
            _decoy(s, _in56(2, 0))
            del calls[:]
            for i in range(50):
                self.assertEqual(_decoy(s, _in56(2, 0, 9), "/login"), 403)
                self.assertEqual(_decoy(s, _in56(2, 1 + i), "/login"), "pass")
                self.assertEqual(_decoy(s, f"203.0.113.{i}", "/login"), "pass")
            self.assertEqual(calls, [])
            for j in range(1, 9):
                _decoy(s, _in56(2, j))
            self.assertEqual(len(s._wide_quarantine), 1)
            del calls[:]
            self.assertEqual(_decoy(s, _in56(2, 200), "/login"), 403)
            self.assertTrue(calls)

    def test_the_names_of_the_wider_networks_are_canonical(self):
        import ipaddress
        import random
        rnd = random.Random(643)
        for i in range(4000):
            hi = (1 << 61) | rnd.getrandbits(61)
            if i % 3 == 0:
                hi &= ~(0xFFFF << (16 * rnd.randrange(3)))
            if i % 7 == 0:
                hi &= ~0xFFFFFFFF
            a = ipaddress.IPv6Address((hi << 64) | rnd.getrandbits(64))
            if (hi >> 32) == 0x20010000:
                self.assertEqual(rs._q_wide_names(a), ())
                continue
            want = tuple(str(ipaddress.ip_network(((hi >> (64 - n)) << (128 - n), n))) for n in (56, 48))
            self.assertEqual(rs._q_wide_names(a), want, str(a))
            self.assertEqual((rs._q_net(rs._q_key(a, str(a))), rs._q_net(rs._q_key(a, str(a)), 56)), (want[1], want[0]))
        for ip, want in (("2001:db8:1:2ab:3::4", ("2001:db8:1:200::/56", "2001:db8:1::/48")), ("2001:db8:0:1::1", ("2001:db8::/56", "2001:db8::/48")),
                         ("2a00:0:0:ffff::1", ("2a00:0:0:ff00::/56", "2a00::/48"))):
            self.assertEqual(rs._q_wide_names(rs._parse_ip(ip)), want, ip)
        for ip in ("203.0.113.5", "2001:0:1:2::5", "4000::5", "64:ff9b::c000:201", "fd00::1", "::ffff:198.51.100.5"):
            self.assertEqual(rs._q_wide_names(rs._parse_ip(ip)), (), ip)

    def test_in_observe_mode_a_wide_quarantine_refuses_nobody(self):
        s = Shield(seed=self.SEED, mode="observe")
        for j in range(9):
            self.assertEqual(_decoy(s, _in56(2, j)), 200)
        self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:200::/56"], "kept, as the /64 entries are, to tell what would have been refused")
        self.assertEqual(_decoy(s, _in56(2, 99), "/login"), "pass")
        self.assertFalse(s.blocked(ip=_in56(2, 99)))
        st = s.stats()
        self.assertEqual((st["blocked"], st["observe"]["by_rule"]["quarantine"]), (0, 1))

    def test_the_count_of_a_56_holds_live_quarantines_only(self):
        with _Later() as clock:
            s = Shield(seed=self.SEED)
            for j in range(8):
                _decoy(s, _in56(2, j))
            self.assertEqual(s._q_sub["2001:db8:1:200::/56"], 8)
            clock.by = s.quarantine_ttl + 5
            self.assertEqual(_decoy(s, _in56(2, 8)), 200, "the 8 are over: the 9th /64 is one of its own")
            self.assertEqual(s._wide_quarantine, {})
            self.assertEqual(s._q_sub, {"2001:db8:1::/48": 1, "2001:db8:1:200::/56": 1})
            self.assertTrue(s.blocked(ip=_in56(2, 8, 5)))
            self.assertFalse(s.blocked(ip=_in56(2, 9)))
            for j in range(9, 16):
                _decoy(s, _in56(2, j))
            self.assertEqual(s._q_sub["2001:db8:1:200::/56"], 8)
            self.assertEqual(s._wide_quarantine, {})
            _decoy(s, _in56(2, 16))
            self.assertEqual(list(s._wide_quarantine), ["2001:db8:1:200::/56"], "8 live ones, and one more")
            self.assertEqual(len(s._local_quarantine), 8)



class TestADeclaredProxyIsNotQuarantined(unittest.TestCase):
    """With proxy ranges declared, a client that resolves to an address inside them is a proxy standing for the client
    (the header named only proxies). Quarantining it would refuse everything that proxy forwards."""

    SEED = "unit-test-seed-0123456789"
    PROXIES = ["203.0.113.0/24", "2001:db8:aa::/48"]

    def test_an_address_inside_a_declared_range_is_not_quarantined(self):
        ev = []
        s = Shield(seed=self.SEED, trusted_proxies=self.PROXIES, on_event=ev.append, quarantine_escalate=True)
        self.assertFalse(s._quarantine_ip("203.0.113.9"))
        self.assertFalse(s._quarantine_ip("203.0.113.200", 60))
        self.assertFalse(s._quarantine_ip("2001:db8:aa:1::5"))
        self.assertEqual((s._local_quarantine, s._q_sub, s._wide_quarantine, s._scoped_quarantine, s._strikes), ({}, {}, {}, {}, {}))
        w = _widened(ev, "proxy_not_quarantined")
        self.assertEqual([e["level"] for e in w], ["warn"], "said once")
        self.assertIn("trusted_proxies", w[0]["message"])
        self.assertNotRegex(w[0]["message"], r"203\.0\.113|2001:db8")
        # control: addresses outside the ranges are quarantined as before
        for ip in ("198.51.100.9", "203.0.114.9", "2001:db8:ab::1", "2001:db8:a:1::1"):
            self.assertTrue(s._quarantine_ip(ip), ip)
        self.assertEqual(len(s._local_quarantine), 4)

    def test_without_declared_ranges_nothing_changes(self):
        for kw in ({}, {"trusted_proxies": ["private"]}, {"trusted_proxies": ["loopback"]}, {"trust_proxy_hops": 1}, {"client_ip_header": "cf-connecting-ip"}):
            s = Shield(seed=self.SEED, **kw)
            self.assertTrue(s._quarantine_ip("203.0.113.9"), kw)
            self.assertTrue(s._quarantine_ip("2001:db8:aa:1::5"), kw)

    def test_what_a_proxy_forwards_is_not_refused_after_a_decoy_hit(self):
        ev, sent = [], []
        s = Shield(seed=self.SEED, trusted_proxies=self.PROXIES, on_event=ev.append)
        s._auto_event = lambda kind, ip, detail: sent.append((kind, ip))
        ip, scope = s.resolve_client("203.0.113.10", {})
        self.assertEqual((ip, scope), ("203.0.113.10", ""), "the header named no client: the connecting proxy stands for it")
        d = s.decide_request("GET", "/.env", "", "app.example.com", ip, {})
        self.assertEqual(d[0], 200, "the decoy is given as before")
        tok = re.search(rb"[a-z][a-z0-9]{3}_[0-9a-f]{32}", d[2]).group(0).decode()
        self.assertIn(("decoy_hit", "203.0.113.10"), sent, "and reported as before")
        self.assertIsNone(s.decide_request("GET", "/", "", "app.example.com", ip, {}), "the next request is not refused")
        self.assertIsNone(s.decide_request("GET", "/", "", "app.example.com", "203.0.113.11", {}))
        self.assertEqual([e for e in ev if e["type"] == "quarantine"], [])
        # a replayed canary is refused and reported as before, and still quarantines nobody
        d = s.decide_request("GET", "/api", "", "app.example.com", ip, {"authorization": "Bearer " + tok})
        self.assertEqual(d[0], 403)
        self.assertIn(("canary_trip", "203.0.113.10"), sent)
        self.assertEqual([e["type"] for e in ev if e["type"] in ("canary_trip", "quarantine")], ["canary_trip"])
        self.assertIsNone(s.decide_request("GET", "/", "", "app.example.com", ip, {}))
        self.assertEqual(s._local_quarantine, {})
        # control: the same from a client outside the ranges, and with no ranges declared
        for t, who in ((s, "198.51.100.10"), (Shield(seed=self.SEED), "203.0.113.10")):
            self.assertEqual(t.decide_request("GET", "/.env", "", "app.example.com", who, {})[0], 200)
            self.assertEqual(t.decide_request("GET", "/", "", "app.example.com", who, {})[0], 403, who)

    def test_a_burst_from_a_declared_proxy_is_not_quarantined_either(self):
        s = Shield(seed=self.SEED, trusted_proxies=self.PROXIES, burst="quarantine", burst_threshold=10)
        for ip in ("203.0.113.10", "198.51.100.10"):
            for _ in range(20):
                s._note_status(404, rs._parse_ip(ip), None, "/nope")
        self.assertFalse(s.blocked(ip="203.0.113.10"))
        self.assertTrue(s.blocked(ip="198.51.100.10"))

    def test_a_quarantine_that_names_a_forwarded_client_is_untouched(self):
        s = Shield(seed=self.SEED, trusted_proxies=self.PROXIES)
        self.assertTrue(s._quarantine_ip("203.0.113.10", scope="198.51.100.77"))
        self.assertTrue(s.blocked(ip="203.0.113.10", scope="198.51.100.77"))
        self.assertFalse(s.blocked(ip="203.0.113.10"))
        self.assertTrue(s._quarantine_ip("203.0.113.11", scope="ua~0123456789"))
        self.assertTrue(s._quarantine_ip("2001:db8:aa:1::5", scope="ua~0123456789"))
        self.assertEqual(len(s._scoped_quarantine), 3)
        self.assertEqual(s._local_quarantine, {})


class TestExemptPaths(unittest.TestCase):
    def test_a_path_that_is_not_settled_is_never_exempt(self):
        s = Shield(seed="unit-test-seed-0123456789", allow_paths=["/health/"])
        ip = "203.0.113.40"
        self.assertEqual(_decoy(s, ip), 200)
        for path in ("/health/ok", "/health/a;b", "/health/a;b/c", "/health/.well-known", "/health/..a", "/HEALTH/x%20y", "/health/" + "a" * 2040):
            self.assertEqual(_decoy(s, ip, path), "pass", path[:60])
        for path in ("/health/" + "a" * 2100 + "/../../admin", "/health/" + "a" * 2041, "/health/..;/admin", "/health/..;jsessionid=1/admin", "/health/.;x/admin",
                     "/health/x/..;", "/health/%2e%2e;/admin", "/health/%2E;/admin", "/health/x%00", "/health/x%00/../admin", "/health/x\x00y", "/health/x\ty",
                     "/health/%0a", "/health/%1F", "/health/%7f", "/health/%7F", "/health/x\x7f", "/health/../admin", "/health//x", "/health/x%2fy"):
            self.assertEqual(_decoy(s, ip, path), 403, repr(path[:60]))
        self.assertEqual(_decoy(s, "203.0.113.41", "/health/..;/admin"), "pass", "an address that is not quarantined")


class TestLookAlikes(unittest.TestCase):
    """Eight look-alike tokens use up the budget of a request. What is read after that counts only when it holds a
    complete look-alike; the four characters of the prefix alone do not."""

    def setUp(self):
        self.s = Shield(seed="unit-test-seed-0123456789")
        self.fakes = "; ".join(f"c{i}={self.s._pfx_u}{format(i, 'x') * 32}" for i in range(8))

    def ask(self, ip, headers, path="/api/items"):
        return _decoy(self.s, ip, path, headers)

    def test_a_bare_prefix_after_the_budget_is_spent_is_not_a_canary(self):
        s, p = self.s, self.s._pfx
        self.assertEqual(self.ask("203.0.113.50", {"cookie": self.fakes, "authorization": f"Bearer xx{p}yy" + "z" * 40}), "pass")
        self.assertFalse(s.blocked(ip="203.0.113.50"))
        self.assertEqual(self.ask("203.0.113.50", {"cookie": self.fakes, "x-api-key": f"{p}-0123456789abcdef0123456789abcdef-{p}"}), "pass")
        self.assertEqual(self.ask("203.0.113.51", {"cookie": self.fakes}, f"/files/{p}report-2026-final-version-of-the-year.pdf"), "pass")
        self.assertEqual(_decoy(s, "203.0.113.51", "/files", {"cookie": self.fakes}), "pass")
        d = s.decide_request("GET", "/search", f"q={p}&page=2&sort=" + "a" * 40, "h", "203.0.113.51", {"cookie": self.fakes})
        self.assertIsNone(d)
        self.assertFalse(s.blocked(ip="203.0.113.51"))
        self.assertEqual(s.stats()["blocked"], 0)
        self.assertEqual(s.stats()["canary_seen"], 5, "the cookie is reported, as before")

    def test_a_complete_look_alike_after_the_budget_is_spent_still_counts(self):
        s = self.s
        real = s.mint_canary("203.0.113.60")
        self.assertEqual(self.ask("203.0.113.52", {"cookie": self.fakes, "authorization": "Bearer " + real}), 403)
        self.assertTrue(s.blocked(ip="203.0.113.52"), "a real canary behind eight look-alikes: as in 6.4.1")
        self.assertEqual(self.ask("203.0.113.53", {"cookie": self.fakes, "authorization": "Bearer " + s._pfx_u + "9" * 32}), 403)
        self.assertTrue(s.blocked(ip="203.0.113.53"))
        self.assertEqual(self.ask("203.0.113.54", {"cookie": self.fakes, "authorization": "Bearer " + s._pfx + "%5F" + "9" * 32}), 403)
        self.assertEqual(self.ask("203.0.113.55", {"cookie": self.fakes}, f"/files/{s._pfx_u}{'9' * 32}"), 403)
        self.assertFalse(s.blocked(ip="203.0.113.55"), "in a URL: refused, nobody quarantined")
        # the value during whose reading the budget ran out counts, as before
        self.assertEqual(self.ask("203.0.113.56", {"authorization": "Bearer " + self.fakes}), 403)
        self.assertTrue(s.blocked(ip="203.0.113.56"))

    def test_without_look_alikes_nothing_changed(self):
        s, p = self.s, self.s._pfx
        self.assertEqual(self.ask("203.0.113.57", {"authorization": f"Bearer xx{p}yy" + "z" * 40}), "pass")
        self.assertEqual(self.ask("203.0.113.57", {"cookie": "a=1", "authorization": "Bearer " + s.mint_canary("203.0.113.60")}), 403)
        self.assertTrue(s.blocked(ip="203.0.113.57"))


class TestBurstAndBrowsers(unittest.TestCase):
    def test_requests_a_browser_assembled_are_reported_and_quarantine_nobody(self):
        def app404(environ, start_response):
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"APP"]

        def hit(w, ip, **hdr):
            cap = {}
            b"".join(w(dict({"REQUEST_METHOD": "GET", "PATH_INFO": "/nope", "REMOTE_ADDR": ip}, **hdr), lambda st, h, e=None: cap.update(st=st)))
            return cap["st"][:3]

        ev = []
        s = Shield(seed="unit-test-seed-0123456789", burst="quarantine", on_event=lambda e: ev.append(e["type"]))
        w = ShieldWSGIMiddleware(app404, shield=s)
        self.assertEqual([hit(w, "203.0.113.70", HTTP_SEC_FETCH_SITE="cross-site") for _ in range(120)].count("404"), 120)
        self.assertEqual((ev.count("burst"), ev.count("quarantine"), s.stats()["bursts"]), (1, 0, 1))
        self.assertFalse(s.blocked(ip="203.0.113.70"))
        self.assertEqual(hit(w, "203.0.113.70", HTTP_ORIGIN="https://other.example"), "404")
        # the same 120 without the mark of a browser: quarantined, as before
        got = [hit(w, "203.0.113.71") for _ in range(130)]
        self.assertEqual((got.count("404"), got.count("403")), (120, 10))
        self.assertEqual((ev.count("burst"), ev.count("quarantine")), (2, 1))
        # an address whose browser requests were counted is quarantined once it sends 120 of the other kind itself
        got = [hit(w, "203.0.113.70") for _ in range(125)]
        self.assertEqual((got.count("404"), got.count("403")), (120, 5))
        # the default (observe) reports and refuses nothing, with or without the mark
        ev2 = []
        o = Shield(seed="unit-test-seed-0123456789", on_event=lambda e: ev2.append(e["type"]))
        wo = ShieldWSGIMiddleware(app404, shield=o)
        self.assertEqual([hit(wo, "203.0.113.72", HTTP_SEC_FETCH_SITE="same-origin") for _ in range(200)].count("404"), 200)
        self.assertEqual(ev2.count("burst"), 1)


class TestClientHeaderOfProxies(unittest.TestCase):
    def test_the_named_header_never_resolves_to_a_declared_proxy(self):
        s = Shield(seed="unit-test-seed-0123456789", client_ip_header="x-forwarded-for", trusted_proxies=["private", "203.0.113.0/24"])
        r = s.resolve_client
        self.assertEqual(r("10.0.0.5", {"x-forwarded-for": "198.51.100.9, 203.0.113.7"}), ("198.51.100.9", ""))
        self.assertIn("header_proxy_value", s.stats()["warnings"])
        self.assertEqual(r("10.0.0.5", {"x-forwarded-for": "192.0.2.1, 198.51.100.9, 203.0.113.8, 203.0.113.7"}), ("198.51.100.9", ""))
        self.assertEqual(r("10.0.0.5", {"x-forwarded-for": "198.51.100.9,not-an-address, 203.0.113.7"}), ("198.51.100.9", ""))
        # one visitor takes a decoy; the next one through the same edge is not refused
        w = ShieldWSGIMiddleware(_app, shield=s)

        def visit(client, path):
            return call(w, {"path": path, "peer": "10.0.0.5", "headers": {"x-forwarded-for": f"{client}, 203.0.113.7"}}, {})[0]
        self.assertEqual(visit("198.51.100.9", "/.env"), 200)
        self.assertEqual(visit("198.51.100.9", "/"), 403)
        self.assertEqual(visit("198.51.100.10", "/"), "pass")
        self.assertFalse(s.blocked(ip="203.0.113.7"))
        # nothing but proxies in the header: as if it were absent (X-Forwarded-For is then read the declared way)
        t = Shield(seed="unit-test-seed-0123456789", client_ip_header="x-client", trusted_proxies=["private", "203.0.113.0/24"])
        self.assertEqual(t.resolve_client("10.0.0.5", {"x-client": "203.0.113.8, 203.0.113.7", "x-forwarded-for": "198.51.100.20, 203.0.113.7"}), ("198.51.100.20", ""))
        self.assertEqual(t.resolve_client("10.0.0.5", {"x-client": "203.0.113.7"}), ("10.0.0.5", ""))

    def test_a_header_that_holds_the_client_alone_and_a_setting_without_ranges_are_read_as_before(self):
        s = Shield(seed="unit-test-seed-0123456789", client_ip_header="cf-connecting-ip", trusted_proxies=["private", "203.0.113.0/24"])
        self.assertEqual(s.resolve_client("10.0.0.5", {"cf-connecting-ip": "198.51.100.9", "x-forwarded-for": "198.51.100.9, 203.0.113.7"}), ("198.51.100.9", ""))
        self.assertNotIn("header_proxy_value", s.stats()["warnings"])
        n = Shield(seed="unit-test-seed-0123456789", client_ip_header="x-forwarded-for", trusted_proxies=["private"])
        self.assertEqual(n.resolve_client("10.0.0.5", {"x-forwarded-for": "198.51.100.9, 203.0.113.7"}), ("203.0.113.7", ""))
        self.assertNotIn("header_proxy_value", n.stats()["warnings"])


class TestRulesAnswers(unittest.TestCase):
    """A rules answer counts only when it is a signed document or a signed "not modified"."""

    def setUp(self):
        self._opener = rs._OPENER

    def tearDown(self):
        rs._OPENER = self._opener

    def server(self, **kw):
        state = {"mode": "doc", "body": "null"}

        def handler(req):
            nonce = req.get_header("X-shield-nonce")
            if state["mode"] == "doc":
                body = json.dumps({"version": "v1", "ip": ["198.51.100.9"]})
                return 200, body, {"x-shield-resp-sig": resp_sig(req, body)}
            if state["mode"] in ("304", "304-unsigned"):
                sig = hmac.new(b"shs_test", f"resp\n{nonce}\n304\n{hashlib.sha256(b'').hexdigest()}".encode(), hashlib.sha256).hexdigest()
                return 304, "", {"x-shield-resp-sig": sig} if state["mode"] == "304" else {}
            if state["mode"] == "signed-body":
                return 200, state["body"], {"x-shield-resp-sig": resp_sig(req, state["body"])}
            return 200, state["body"], {}
        s, op, _ = cloud_shield(handler, sign=False, **kw)
        return s, state

    def test_a_200_whose_body_is_not_an_object_confirms_nothing(self):
        for kw in ({}, {"require_signed_lists": False}):
            with _Later() as clock:
                s, state = self.server(**kw)
                self.assertTrue(s.refresh_now())
                clock.by = 100.0
                state["mode"] = "304"
                self.assertTrue(s.refresh_now(), "a signed not-modified confirms the rules")
                at = s._cloud["lists_ok"]
                self.assertEqual(s.stats()["cloud"]["lists_age_s"], 0)
                for i, body in enumerate(("null", "0", "false", '""', "[]", "[{}]", "1.5", "")):
                    clock.by = 200.0 + i * 100
                    for mode in ("unsigned-body", "signed-body"):
                        if mode == "signed-body" and body == "":
                            continue
                        state["mode"], state["body"] = mode, body
                        self.assertFalse(s.refresh_now(), f"{mode} {body!r} {kw}")
                        self.assertEqual(s._cloud["lists_ok"], at, f"{mode} {body!r}: the rules keep their age")
                self.assertGreaterEqual(s.stats()["cloud"]["lists_age_s"], 800)
                self.assertTrue(s.blocked(ip="198.51.100.9"), "the rules in use stay in force")

    def test_whether_a_not_modified_was_signed_is_a_matter_of_that_answer(self):
        with _Later() as clock:
            s, state = self.server()
            self.assertTrue(s.refresh_now())
            state["mode"] = "304"
            clock.by = 100.0
            self.assertTrue(s.refresh_now())
            at = s._cloud["lists_ok"]
            state["mode"] = "304-unsigned"
            clock.by = 200.0
            s.refresh_now()
            self.assertEqual(s._cloud["lists_ok"], at, "an unsigned not-modified after a signed one confirms nothing")
            state["mode"] = "304"
            clock.by = 300.0
            self.assertTrue(s.refresh_now())
            self.assertGreater(s._cloud["lists_ok"], at)

    def test_a_signature_header_that_is_not_ascii_is_a_bad_signature(self):
        s, op, _ = cloud_shield(lambda req: (200, '{"version":"v1"}', {"x-shield-resp-sig": "é" * 64}), sign=False)
        self.assertFalse(s.refresh_now())
        self.assertIn("bad_response_signature", s.last_error)


class TestReportBudget(unittest.TestCase):
    def setUp(self):
        self._opener = rs._OPENER

    def tearDown(self):
        rs._OPENER = self._opener

    def test_a_flood_of_decoy_reports_leaves_room_for_a_canary_replay(self):
        s, op, _ = cloud_shield(lambda req: (200, json.dumps({"version": "v1"}), {}))
        self.assertTrue(s.refresh_now())
        for i in range(40):
            self.assertEqual(_decoy(s, f"11.{i}.7.7"), 200)
        kinds = [s._q.get_nowait()["kind"] for _ in range(s._q.qsize())]
        self.assertTrue(14 <= kinds.count("decoy_hit") <= 16, kinds.count("decoy_hit"))
        self.assertGreaterEqual(s.stats()["cloud"]["dropped_events"], 24)
        tok = s.mint_canary("11.0.7.7")
        self.assertEqual(_decoy(s, "12.0.7.7", "/api", {"authorization": "Bearer " + tok}), 403)
        self.assertEqual([s._q.get_nowait()["kind"] for _ in range(s._q.qsize())], ["canary_trip"])
        # the reserve is five reports, and it is for canary replays only
        for i in range(1, 8):
            _decoy(s, f"12.{i}.7.7", "/api", {"authorization": "Bearer " + tok})
        _decoy(s, "13.0.7.7")
        kinds = [s._q.get_nowait()["kind"] for _ in range(s._q.qsize())]
        self.assertEqual(set(kinds), {"canary_trip"})
        self.assertTrue(4 <= len(kinds) <= 5, len(kinds))


class TestEventPaths(unittest.TestCase):
    def test_a_path_in_an_event_holds_no_control_characters(self):
        ev = []
        s = Shield(seed="unit-test-seed-0123456789", on_event=ev.append, is_protected=lambda req: req == "member")
        tok = s.mint_canary("203.0.113.80")
        path = "/a\x00b\x1b[2J\r\nc\x7fd/café"
        self.assertEqual(_decoy(s, "203.0.113.81", path, {"referer": "https://forum.example/?t=" + tok}), 403)
        s.decide_request("GET", path, "", "h", "203.0.113.82", {"referer": "https://forum.example/?t=" + tok}, req="member")
        want = "/a?b?[2j??c?d/café"
        seen = [e for e in ev if e["type"] in ("canary_seen", "protected_hit")]
        self.assertEqual([e["path"] for e in seen], [want, want])
        self.assertEqual([r["path"] for r in s.stats()["recent"]], [want])
        self.assertEqual(rs._event_path("/plain/path"), "/plain/path")
        self.assertEqual(len(rs._event_path("/" + "\x01" * 300)), 120)


class TestAnsweredRequestsStayAnswered(unittest.TestCase):
    """Once the engine has decided to answer a request itself, the application is not called for it."""

    @staticmethod
    def asgi(s, path, peer, fail_send=True, headers=None):
        import asyncio
        called, sent = [], []

        async def app(scope, receive, send):
            called.append(scope["path"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"APP"})

        async def send(msg):
            if fail_send and not called:
                raise RuntimeError("connection lost")
            sent.append(msg)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": "http", "method": "GET", "path": path, "query_string": b"", "client": (peer, 40000),
                 "headers": [(k.encode(), v.encode()) for k, v in (headers or {}).items()]}
        asyncio.run(rs.ShieldMiddleware(app, shield=s)(scope, receive, send))
        return called, sent

    def test_asgi_a_refusal_or_a_decoy_that_cannot_be_sent_does_not_reach_the_application(self):
        s = Shield(seed="unit-test-seed-0123456789")
        self.assertEqual(self.asgi(s, "/.env", "203.0.113.90"), ([], []), "a decoy")
        self.assertTrue(s.blocked(ip="203.0.113.90"))
        self.assertEqual(self.asgi(s, "/account", "203.0.113.90"), ([], []), "a refusal")
        etag = dict(s.decide_request("GET", "/.env", "", "h", "203.0.113.91").headers)["ETag"]
        self.assertEqual(self.asgi(s, "/.env", "203.0.113.92", headers={"if-none-match": etag}), ([], []), "a not-modified decoy")
        # control: the same requests when the answer can be sent, and an ordinary request
        called, sent = self.asgi(s, "/account", "203.0.113.90", fail_send=False)
        self.assertEqual((called, sent[0]["status"]), ([], 403))
        called, sent = self.asgi(s, "/account", "203.0.113.99")
        self.assertEqual((called, sent[0]["status"], sent[1]["body"]), (["/account"], 200, b"APP"))

    def test_asgi_a_decision_that_fails_still_passes_the_request_on(self):
        s = Shield(seed="unit-test-seed-0123456789")
        s.decide_request = mock.Mock(side_effect=RuntimeError("boom"))
        called, sent = self.asgi(s, "/account", "203.0.113.93", fail_send=False)
        self.assertEqual((called, sent[0]["status"]), (["/account"], 200))

    def test_wsgi_the_same(self):
        s = Shield(seed="unit-test-seed-0123456789")
        called = []

        def app(environ, start_response):
            called.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"APP"]

        def broken(status, headers, exc_info=None):
            raise RuntimeError("connection lost")

        w = ShieldWSGIMiddleware(app, shield=s)
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/.env", "REMOTE_ADDR": "203.0.113.94"}
        self.assertRaises(RuntimeError, w, dict(env), broken)
        self.assertRaises(RuntimeError, w, dict(env, PATH_INFO="/account"), broken)
        self.assertEqual(called, [])
        cap = {}
        self.assertEqual(b"".join(w(dict(env, PATH_INFO="/account"), lambda st, h, e=None: cap.update(st=st))), b"Forbidden")
        self.assertEqual(b"".join(w(dict(env, REMOTE_ADDR="203.0.113.95", PATH_INFO="/account"), lambda st, h, e=None: cap.update(st=st))), b"APP")
        s.decide_request = mock.Mock(side_effect=RuntimeError("boom"))
        self.assertEqual(b"".join(w(dict(env, PATH_INFO="/other"), lambda st, h, e=None: cap.update(st=st))), b"APP", "a decision that fails passes the request on")
        self.assertEqual(called, ["/account", "/other"])


class TestProbeReportAddress(unittest.TestCase):
    """What is reported about a request that ended in 404 names the address the decisions for that request used."""

    def run_404(self, environ, **kw):
        s = paired_shield(seed="unit-test-seed-0123456789", **kw)
        records, resolved = [], []
        s._record_probe = lambda *args: records.append(args)
        real = s._resolve

        def resolve(*args):
            # a second resolution of the same request would be told apart from the first
            resolved.append(real(*args))
            return resolved[-1] if len(resolved) == 1 else (rs._parse_ip("192.0.2.200"), None)
        s._resolve = resolve

        def app(env, start_response):
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"no"]
        b"".join(ShieldWSGIMiddleware(app, shield=s)(dict({"REQUEST_METHOD": "GET", "PATH_INFO": "/missing", "QUERY_STRING": ""}, **environ), lambda *a: None))
        return records, resolved

    def test_wsgi_the_address_is_resolved_once(self):
        records, resolved = self.run_404({"REMOTE_ADDR": "10.0.0.7", "HTTP_X_FORWARDED_FOR": "203.0.113.77, 198.51.100.42"})
        self.assertEqual(len(resolved), 1)
        self.assertEqual(str(resolved[0][0]), "198.51.100.42")
        self.assertEqual([(r[0], r[6]) for r in records], [("recon_404", "198.51.100.42")])
        # control: one plain address, reported as before
        records, resolved = self.run_404({"REMOTE_ADDR": "198.51.100.42"})
        self.assertEqual((len(resolved), [(r[0], r[6]) for r in records]), (1, [("recon_404", "198.51.100.42")]))
        records, resolved = self.run_404({"REMOTE_ADDR": "10.0.0.7", "HTTP_X_FORWARDED_FOR": "198.51.100.42"}, trust_proxy_hops=1)
        self.assertEqual((len(resolved), [r[6] for r in records]), (1, ["198.51.100.42"]))

    def test_asgi_the_address_is_resolved_once(self):
        import asyncio
        s = paired_shield(seed="unit-test-seed-0123456789")
        records, n = [], []
        s._record_probe = lambda *args: records.append(args)
        real = s._resolve
        s._resolve = lambda *args: (n.append(1), real(*args))[1]

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b"no"})

        async def send(msg):
            pass

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": "http", "method": "GET", "path": "/missing", "query_string": b"", "client": ("10.0.0.7", 40000),
                 "headers": [(b"x-forwarded-for", b"203.0.113.77, 198.51.100.42")]}
        asyncio.run(rs.ShieldMiddleware(app, shield=s)(scope, receive, send))
        self.assertEqual((len(n), [(r[0], r[6]) for r in records]), (1, [("recon_404", "198.51.100.42")]))


class ReportQueueAndLogTests(unittest.TestCase):
    def test_a_flood_of_one_kind_never_pushes_the_other_out(self):
        def decoy(s, i):
            s._record_probe("decoy_hit", "GET", "app.test", "/.env", "", 200, f"198.51.{i >> 8}.{i & 255}", "curl/8")

        def recon(s, i):
            s._record_probe("recon_404", "GET", "app.test", "/wp-login.php", "", 404, f"203.0.{i >> 8}.{i & 255}", "curl/8")

        def count(items, stage):
            return sum(1 for p in items if p["stage"] == stage)

        s = paired_shield(seed="unit-test-seed-0123456789")
        for i in range(10):
            decoy(s, i)
        for i in range(1000):
            recon(s, i)
        self.assertEqual(count(s._pending_probes.values(), "decoy_hit"), 10)
        self.assertEqual(s.stats()["cloud"]["dropped_probes"], 754)
        items = s._drain_probes()
        self.assertEqual((len(items), count(items, "decoy_hit")), (100, 10))
        self.assertEqual(s.stats()["cloud"]["dropped_probes"], 754 + 156)
        s = paired_shield(seed="unit-test-seed-0123456789")
        for i in range(1000):
            decoy(s, i)
        for i in range(200):
            recon(s, i)
        self.assertEqual((len(s._pending_probes), count(s._pending_probes.values(), "recon_404"), s._recon_probes), (256, 64, 64))
        items = s._drain_probes()
        self.assertEqual((len(items), count(items, "recon_404"), s._recon_probes), (100, 25, 0))
        s = paired_shield(seed="unit-test-seed-0123456789")
        for i in range(300):
            recon(s, i)
        for i in range(300):
            decoy(s, i)
        self.assertEqual((count(s._pending_probes.values(), "recon_404"), count(s._pending_probes.values(), "decoy_hit")), (64, 192))

    def test_live_quarantine_eviction_visibility_and_rate_limit(self):
        events, logs = [], []

        def on_ev(ev):
            # Must never deadlock when calling stats() inside on_event
            _ = s.stats()
            events.append(ev)

        s = rs.Shield(seed="unit-test-seed-0123456789", on_event=on_ev, logger=lambda lv, msg, meta: logs.append(meta["code"]))
        exp = time.monotonic() + 600.0
        for i in range(2049):
            s._scoped_quarantine[f"198.51.100.1|203.0.{i // 250}.{(i % 250) + 1}"] = exp
        self.assertEqual(s.stats()["quarantine"]["evictions"], 0)
        s._quarantine_ip("198.51.100.1", 600.0, "198.51.100.99")
        self.assertEqual(s.stats()["quarantine"]["evictions"], 512)
        ev_list = [e for e in events if e.get("type") == "quarantine_evicted"]
        self.assertEqual(ev_list, [{"type": "quarantine_evicted", "count": 512, "table": "scoped"}])
        self.assertTrue(any(e.get("type") == "log" and e.get("code") == "quarantine_evicted" for e in events))
        # Second immediate eviction increments counter without spamming events
        for i in range(600):
            s._scoped_quarantine[f"198.51.100.2|203.1.{i // 250}.{(i % 250) + 1}"] = exp
        s._quarantine_ip("198.51.100.2", 600.0, "198.51.100.98")
        self.assertEqual(s.stats()["quarantine"]["evictions"], 1024)
        self.assertEqual(len([e for e in events if e.get("type") == "quarantine_evicted"]), 1)

    def test_no_control_or_direction_character_reaches_the_operator(self):
        events = []
        s = rs.Shield(mode="observe", mirage_mode="observe", on_event=events.append)
        dirty = "/app/\u009b31m\u202e\u2066\u061c\r\n/.env"
        s.decide_request("GET", dirty, client_ip="198.51.100.10", headers={"user-agent": "curl/8.0"})
        ev = next(e for e in events if e.get("type") == "decoy_hit")
        self.assertEqual(ev["path"], "/app/?31m?????/.env")
        self.assertEqual(s.stats()["recent"][0]["path"], "/app/?31m?????/.env")
        self.assertEqual(s.stats()["observe"]["top_paths"][0]["path"], "/app/?31m?????/.env")

    def test_format_ecs_shared_vectors(self):
        import redme_shield
        self.assertIs(redme_shield.format_ecs, rs.format_ecs)
        with open(os.path.join(os.path.dirname(__file__), "ecs_vectors.json"), encoding="utf-8") as fh:
            cases = json.load(fh)["cases"]
        for c in cases:
            want = {**c["expect"], "redme_shield": {"edition": rs.EDITION, "sdk_version": rs.SDK_VERSION, **c["expect"]["redme_shield"]}}
            self.assertEqual(rs.format_ecs(c["event"], **c["options"]), want, c["name"])
        for odd in (None, "x", 7, {"type": 5, "path": {}, "ip": [], "count": True}):
            self.assertEqual(rs.format_ecs(odd)["event"]["action"], "log")
        # half of a surrogate pair cannot be written as UTF-8: it must not cost the whole log line
        json.dumps(rs.format_ecs({"type": "decoy_hit", "path": "/a\udce2b"}), ensure_ascii=False).encode("utf-8")


class TestUnknownSettings(unittest.TestCase):
    def test_a_misspelt_setting_is_named_once_and_its_value_never(self):
        from unittest import mock
        from redmeshield import Shield as Engine
        seen = []
        env = {"REDME_SHIELD_MOED": "observe-me", "REDME_SHIELD_ALOW_IPS": "203.0.113.5", "REDME_SHIELD_STATE_DIR": "/x", "REDME_SHIELD_NO_SUCH": "off", "REDME_SHIELD_EMPTY": ""}
        with mock.patch.dict(os.environ, env):
            Engine(seed="test-seed-not-real-0123456789abcdef", on_event=seen.append)
        got = [e["message"] for e in seen if e.get("code") == "setting_unknown"]
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].startswith("REDME_SHIELD_ALOW_IPS, REDME_SHIELD_MOED are set, but"), got)
        self.assertNotIn("observe-me", got[0])


if __name__ == "__main__":
    unittest.main()
