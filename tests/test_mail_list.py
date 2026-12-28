"""The list of throw-away mailbox providers: is_disposable() and the `disposable_mailbox` reason of signup_risk() (Python).
No socket is opened. tests/mail_vectors.json is shared with the Node.js, Go, PHP and Ruby tests."""
import asyncio
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from test_hardening import cloud_shield, rs  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "mail_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
SHA = hashlib.sha256(V["list"].encode()).hexdigest()[:20]
PATH = "/v1/lists/disposable_domains.txt"


class TestMailList(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, rs, "_OPENER", rs._OPENER)

    def connected(self, sign=True, kw=None, **change):
        srv = {"doc": {"version": "v1", "disposable_sha": SHA}, "text": V["list"], "status": 200, "asked": 0, **change}

        def handler(req):
            if req.full_url.endswith(PATH):
                srv["asked"] += 1
                self.assertTrue(req.get_header("X-shield-sig"))
                return srv["status"], srv["text"], {}
            if req.full_url.endswith("/v1/lists"):
                return 200, json.dumps(srv["doc"]), {}
            return 200, "{}", {}
        s, _, _ = cloud_shield(handler, sign=sign, **(kw or {}))
        return s, srv

    def test_shared_addresses(self):
        s, srv = self.connected()
        self.assertTrue(s.refresh_now())
        self.assertEqual(s.stats()["cloud"]["mail_list"], V["count"])
        for a in V["listed"]:
            self.assertIs(s.is_disposable(a), True, a)
        for a in V["not_listed"]:
            self.assertIs(s.is_disposable(a), False, a)
        s.refresh_now()
        self.assertEqual(srv["asked"], 1, "the same list is not fetched again")

    def test_signup_risk_gives_a_note_never_part_of_high(self):
        s, _ = self.connected()
        s.refresh_now()
        s._signup_clock = lambda: 1580000000
        self.assertEqual(s.signup_risk(email="kim@throwaway.example", ip="203.0.113.1"), {"level": "review", "reasons": ["disposable_mailbox"]})
        self.assertEqual(s.signup_risk(email="lee@burner.example", name="{{7*7}}", ip="198.51.100.1"),
                         {"level": "review", "reasons": ["injection_payload", "disposable_mailbox"]})
        self.assertEqual(s.signup_risk(email="kim@one.example", ip="192.0.2.1"), {"level": "none", "reasons": []})

    def test_another_list_replaces_it_and_a_document_that_names_none_leaves_it(self):
        s, srv = self.connected()
        s.refresh_now()
        srv["doc"] = {"version": "v2"}
        s.refresh_now()
        self.assertEqual(s.stats()["cloud"]["mail_list"], V["count"])
        srv.update(doc={"version": "v3", "disposable_sha": hashlib.sha256(V["next"].encode()).hexdigest()[:20]}, text=V["next"])
        s.refresh_now()
        self.assertEqual(s.stats()["cloud"]["mail_list"], V["next_count"])
        self.assertTrue(s.is_disposable("a@other.example"))
        self.assertFalse(s.is_disposable("a@throwaway.example"))

    def test_what_is_not_the_named_text_is_not_used_and_the_connection_stays_as_it_is(self):
        for change in ({"text": V["list"] + "extra.example\n"}, {"status": 500}, {"status": 403}, {"status": 404}):
            s, srv = self.connected(**change)
            self.assertTrue(s.refresh_now())
            self.assertTrue(s.refresh_now())
            self.assertEqual(srv["asked"], 1, "one attempt in ten minutes")
            c = s.stats()["cloud"]
            self.assertEqual((c["state"], c["consecutive_failures"], c["mail_list"]), ("ok", 0, 0), str(change)[:40])
            self.assertFalse(s.is_disposable("a@throwaway.example"))
            s._mail["next"] = float("-inf")  # ten minutes later
            srv.update(text=V["list"], status=200)
            s.refresh_now()
            self.assertEqual(s.stats()["cloud"]["mail_list"], V["count"])

    def test_an_unsigned_document_and_a_malformed_name_of_a_list_fetch_nothing(self):
        s, srv = self.connected(sign=False, kw={"require_signed_lists": False})
        self.assertTrue(s.refresh_now())
        self.assertEqual(srv["asked"], 0)
        for v in (None, 1, "", "ABCDEF0123456789abcd", "a" * 64, "a" * 20 + "\n", ["a" * 20], {}):
            s, srv = self.connected(doc={"version": "v1", "disposable_sha": v})
            self.assertTrue(s.refresh_now())
            self.assertEqual(srv["asked"], 0, repr(v))

    def test_the_saved_copy_of_the_rules_names_the_list_too(self):
        with tempfile.TemporaryDirectory() as d:
            kw = {"cache_path": os.path.join(d, "lists.json")}
            s, _ = self.connected(kw=kw)
            s.refresh_now()
            s, srv = self.connected(kw=kw, doc={"version": "v1"})
            s._cache_load()
            s.refresh_now()
            self.assertEqual((srv["asked"], s.stats()["cloud"]["mail_list"]), (1, V["count"]))

    def test_a_404_report_says_whether_the_address_is_the_clients_own(self):
        with open(os.path.join(os.path.dirname(__file__), "own_address_vectors.json"), encoding="utf-8") as fh:
            cases = json.load(fh)["cases"]
        names = {"trustProxyHops": "trust_proxy_hops", "trustedProxies": "trusted_proxies", "clientIpHeader": "client_ip_header", "trustProxy": "trust_proxy"}

        async def go(mw, c):
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(_m):
                pass
            hdr = [(k.encode(), v.encode()) for k, v in {"host": "app.example.com", "accept": "*/*", **c["headers"]}.items()]
            await mw({"type": "http", "method": "GET", "path": "/nothing-here", "query_string": b"", "headers": hdr, "client": (c["peer"], 1)}, receive, send)

        async def asgi(_scope, _receive, send):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        def wsgi(_env, start):
            start("404 Not Found", [])
            return [b""]
        for c in cases:
            kw = {names[k]: v for k, v in c["opts"].items()}
            for kind in ("asgi", "wsgi"):
                s, _, _ = cloud_shield(lambda req: (200, "{}", {}), **kw)
                if kind == "asgi":
                    asyncio.run(go(rs.ShieldMiddleware(asgi, shield=s), c))
                else:
                    env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/nothing-here", "QUERY_STRING": "", "HTTP_HOST": "app.example.com", "HTTP_ACCEPT": "*/*", "REMOTE_ADDR": c["peer"]}
                    env.update({"HTTP_" + k.upper().replace("-", "_"): v for k, v in c["headers"].items()})
                    list(rs.ShieldWSGIMiddleware(wsgi, shield=s)(env, lambda *a, **k: None))
                sigs = [p.get("hdr_sig") for p in s._pending_probes.values()]
                self.assertEqual(sigs, ["ac:any|ip:own" if c["own"] else "ac:any"], f"{kind}: {c['name']}")

    def test_false_without_a_paired_workspace_and_for_any_input(self):
        self.assertIs(rs.Shield().is_disposable("a@throwaway.example"), False)
        s, _ = self.connected()
        s.refresh_now()

        class Hostile:
            def __str__(self):
                raise RuntimeError("no")
        for v in (None, 0, 1.5, True, [], {}, Hostile(), "\0", "\ud800@\udfff", "@" * 1000000, "a@" + "b." * 500000, "a@" + "." * 1200):
            self.assertIs(s.is_disposable(v), False)


if __name__ == "__main__":
    unittest.main()
