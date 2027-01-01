"""The open-source edition only: what it says about settings it does not act on, that a policy section it does not know
changes nothing, and short forms of the policy checks. Pure in-process: no sockets are opened."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

from test_policy import PolicyCase, get, plan_doc, status  # sets up the import path and a quiet environment

from redmeshield import POLICY_CAPS, Shield, ShieldMiddleware, ShieldWSGIMiddleware  # noqa: E402

PRO_STATS = ("fleet", "dlp", "maze", "chain")


def logged(events, code):
    return [e for e in events if e.get("type") == "log" and e.get("code") == code]


class TestSettingsOfTheCommercialEngine(unittest.TestCase):
    def shield(self, env=None, **kw):
        events = []
        with mock.patch.dict(os.environ, env or {}):
            s = Shield(on_event=events.append, **kw)
        return s, logged(events, "pro_engine")

    def test_an_environment_setting_that_is_not_off_is_said_once(self):
        for name in ("REDME_SHIELD_DLP", "REDME_SHIELD_MAZE"):
            s, got = self.shield({name: "on"})
            self.assertEqual([e["level"] for e in got], ["warn"], name)
            self.assertIn(f"{name} is set", got[0]["message"])
            self.assertIn("python -m redme_shield init", got[0]["message"])
            self.assertEqual([k for k in PRO_STATS if k in s.stats()], [])
        both = self.shield({"REDME_SHIELD_DLP": "swap", "REDME_SHIELD_MAZE": "observe"})[1]
        self.assertIn("REDME_SHIELD_DLP, REDME_SHIELD_MAZE is set", both[0]["message"])

    def test_an_environment_setting_that_is_off_or_empty_says_nothing(self):
        for word in ("", "off", "0", "false", "no", " OFF "):
            self.assertEqual(self.shield({"REDME_SHIELD_DLP": word, "REDME_SHIELD_MAZE": word})[1], [], repr(word))

    def test_any_other_setting_this_engine_does_not_have_is_named(self):
        events = []
        with mock.patch.dict(os.environ, {"REDME_SHIELD_MOED": "1", "REDME_SHIELD_NO_SUCH": "off", "REDME_SHIELD_DLP": "on"}):
            Shield(on_event=events.append)
        got = logged(events, "setting_unknown")
        self.assertEqual([e["message"].split(",")[0] for e in got], ["REDME_SHIELD_MOED is set"])

    def test_constructor_options_do_not_stop_the_application_and_are_said(self):
        for kw in ({"maze": "on"}, {"dlp": "swap"}, {"chain": "on", "fleet": True}):
            s, got = self.shield(**kw)
            self.assertEqual(len(got), 1, kw)
            for name in kw:
                self.assertIn(name, got[0]["message"])
            self.assertIsNone(s.decide_request("GET", "/account", "", "", "45.1.2.3"), kw)
            self.assertEqual(s.decide_request("GET", "/.env", "", "", "45.1.2.3")[0], 200, kw)
        self.assertEqual(self.shield(dlp=None, maze="off", fleet=False, tailored="off", dlp_no_store=True)[1], [])
        events = []
        ShieldWSGIMiddleware(None, shield=Shield.from_env(maze="on", on_event=events.append))
        self.assertEqual(len(logged(events, "pro_engine")), 1)


    def test_a_misspelt_option_stops_the_start(self):
        for kw, near in (({"moode": "observe"}, "mode"), ({"allow_ip": ["198.51.100.7"]}, "allow_ips"), ({"trusted_proxys": ["private"]}, "trusted_proxies")):
            with self.assertRaisesRegex(TypeError, f"Did you mean '{near}'"):
                Shield(**kw)
        with self.assertRaises(TypeError):
            Shield(zzzz=1)


class TestPolicyOfAPaidPlan(PolicyCase):
    def test_a_pro_or_ultra_plan_is_said_once_and_no_other(self):
        for plan, want in (("pro", 1), ("ultra", 1), ("free", 0)):
            h = self.server()
            h.doc = {"version": "a", "ent": {"plan": plan}}
            self.assertTrue(h.s.refresh_now())
            h.doc = {"version": "b", "ent": {"plan": plan}}
            self.assertTrue(h.s.refresh_now())
            got = logged(h.events, "pro_engine_plan")
            self.assertEqual(len(got), want, plan)
            if want:
                self.assertEqual(got[0]["level"], "warn")
                self.assertIn(f"({plan})", got[0]["message"])
                self.assertIn("python -m redme_shield init", got[0]["message"])
            h.restore()

    def test_an_unsigned_plan_is_not_taken(self):
        h = self.server(require_signed_lists=False)
        h.sign = False
        h.doc = plan_doc(1, ["45.1.2.3"])
        self.assertTrue(h.s.refresh_now())
        p = h.s.stats()["cloud"]["policy"]
        self.assertEqual((p["plan"], p["rev"], p["sections"], p["refresh_s"]), (None, None, [], None))
        self.assertEqual(logged(h.events, "pro_engine_plan"), [])
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403, "the lists of that document are in force")

    def test_sections_this_engine_does_not_have_change_nothing(self):
        def answers(policy):
            h = self.server(seed="seed-0123456789abcdef0123456789")
            h.doc = {"version": "v", "seq": 1, "ent": {"plan": "free"}, "policy": policy}
            self.assertTrue(h.s.refresh_now())
            out = []
            for path, ip in (("/account", "45.1.2.3"), ("/.env", "45.1.2.4"), ("/account", "45.1.2.4")):
                d = get(h.s, ip, path=path)
                out.append((tuple(d), d.headers) if d else None)
            st = h.s.stats()
            res = (out, st["by_rule"], st["cloud"]["policy"]["caps"], st["cloud"]["policy"]["sections"], st["cloud"]["policy"]["rejected"], st["cloud"]["policy"]["rev"])
            h.restore()
            return res

        sections = {"later1": {"names": ["45.1.2.3"]}, "later2": {"mode": "on"}, "later3": []}
        with_them = answers(dict(sections, rev=3))
        self.assertEqual(with_them, answers({"rev": 3}))
        self.assertIsNone(with_them[0][0])
        self.assertEqual(with_them[2:], ("p2;usage1", [], {}, 3))
        self.assertEqual(POLICY_CAPS, "p2")

    def test_a_policy_that_fails_its_check_is_reported_once_and_comes_back(self):
        h = self.server()
        h.doc = {"version": "bad", "seq": 1, "policy": "on"}
        h.s.refresh_now()
        h.s.refresh_now()
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"], {"policy": "bad_type"})
        self.assertEqual(len([e for e in h.events if e.get("type") == "policy_rejected"]), 1)
        self.assertEqual(len(logged(h.events, "policy_rejected")), 1)
        h.doc = plan_doc(2, ["45.7.7.7"])
        h.s.refresh_now()
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"], {})
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rev"], 2)


class TestOtherKeysOfTheRulesDocument(PolicyCase):
    def test_an_unknown_key_is_ignored(self):
        h = self.server(seed="seed-0123456789abcdef0123456789")
        h.doc = {"version": "v", "later4": {"paths": ["/made-up/zz.bak", "/Team/Deploy.yml"]}}
        self.assertTrue(h.s.refresh_now())
        self.assertIsNone(get(h.s, "45.1.2.3", path="/made-up/zz.bak"))
        self.assertIsNone(get(h.s, "45.1.2.3", path="/Team/Deploy.yml"))
        self.assertNotIn("later4", h.s.stats()["cloud"])
        self.assertEqual(h.list_headers[0]["x-shield-caps"], "p2;usage1")
        self.assertEqual(status(get(h.s, "45.1.2.4", path="/.env")), 200, "the built-in decoys are what they were")

    def test_a_404_is_reported_in_its_shape_only(self):
        h = self.server()

        def app(environ, start_response):
            start_response("404 Not Found", [])
            return [b""]

        mw = ShieldWSGIMiddleware(app, shield=h.s)
        for path in ("/Team/Deploy.yml", "/users/Jane.Doe", "/invite/Zzab-Cdef", "/reset/zzAb3xYz9QwErT", "/wp-login.php"):
            mw({"REQUEST_METHOD": "GET", "PATH_INFO": path, "REMOTE_ADDR": "45.9.11.1"}, lambda *a: None)
        got = [(x["stage"], x["path"]) for x in h.s._pending_probes.values()]
        self.assertEqual(got, [("recon_404", p) for p in ("/~4/~10", "/users/~8", "/invite/~9", "/reset/~14", "/wp-login.php")])


class TestMiddlewareStreamsUntouched(PolicyCase):
    """The response of the application reaches the server as it was given, with and without status reporting."""

    def shields(self):
        yield Shield(seed="seed-0123456789abcdef0123456789")
        yield self.server(seed="seed-0123456789abcdef0123456789").s

    def test_wsgi(self):
        body = iter([b"one", b"two"])
        started = []

        def app(environ, start_response):
            start_response("404 Not Found", [("Content-Type", "text/plain"), ("Content-Length", "6"), ("ETag", '"x"')])
            return body

        for s in self.shields():
            mw = ShieldWSGIMiddleware(app, shield=s)
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/account", "REMOTE_ADDR": "45.1.2.3"}
            started.clear()
            self.assertIs(mw(env, lambda *a: started.append(a)), body)
            self.assertEqual(started[0][:2], ("404 Not Found", [("Content-Type", "text/plain"), ("Content-Length", "6"), ("ETag", '"x"')]))

    def test_wsgi_decoy_head_and_not_modified(self):
        mw = ShieldWSGIMiddleware(lambda e, s: self.fail("the application is not called"), shield=Shield(seed="seed-0123456789abcdef0123456789"))
        got = []

        def ask(method, **extra):
            # Marked as sent by a browser from another site: it gets the decoy and nobody is quarantined for it.
            env = dict({"REQUEST_METHOD": method, "PATH_INFO": "/.env", "REMOTE_ADDR": "45.1.2.4", "HTTP_SEC_FETCH_SITE": "cross-site"}, **extra)
            body = b"".join(mw(env, lambda status_line, headers, exc_info=None: got.append((status_line, dict(headers)))))
            return got[-1][0], got[-1][1], body

        _, headers, body = ask("GET")
        self.assertEqual(int(headers["Content-Length"]), len(body))
        self.assertEqual(ask("HEAD")[2], b"")
        self.assertEqual(ask("GET", HTTP_IF_NONE_MATCH=headers["ETag"])[::2], ("304 Not Modified", b""))

    def test_asgi(self):
        messages = [{"type": "http.response.start", "status": 401, "headers": [(b"content-length", b"6")]},
                    {"type": "http.response.body", "body": b"one", "more_body": True},
                    {"type": "http.response.body", "body": b"two"}]

        async def app(scope, receive, send):
            for m in messages:
                await send(m)

        async def ask(mw, method="GET", path="/account", headers=()):
            sent = []

            async def receive():
                return {"type": "http.request"}

            async def send(m):
                sent.append(m)

            await mw({"type": "http", "method": method, "path": path, "query_string": b"", "headers": list(headers), "client": ("45.1.2.5", 1)}, receive, send)
            return sent

        for s in self.shields():
            sent = asyncio.run(ask(ShieldMiddleware(app, shield=s)))
            self.assertEqual(len(sent), 3)
            self.assertTrue(all(a is b for a, b in zip(sent, messages)))
        mw = ShieldMiddleware(app, shield=Shield(seed="seed-0123456789abcdef0123456789"))
        browser = [(b"sec-fetch-site", b"cross-site")]  # gets the decoy, and nobody is quarantined for it
        first = asyncio.run(ask(mw, path="/.env", headers=browser))
        etag = dict(first[0]["headers"])[b"etag"]
        self.assertEqual(asyncio.run(ask(mw, "HEAD", "/.env", browser))[1]["body"], b"")
        self.assertEqual(asyncio.run(ask(mw, "GET", "/.env", browser + [(b"if-none-match", etag)]))[0]["status"], 304)


class TestDoctor(unittest.TestCase):
    def test_a_setting_of_the_commercial_engine_is_named(self):
        from redme_shield import cli

        def rows(env):
            lines = []
            hooks = {"out": lambda line="": lines.append(str(line)), "err": lambda line: lines.append(str(line)), "write": lines.append}
            with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env):
                cli.run(["doctor", "--json", "--offline"], d, hooks)
            out = "\n".join(lines)
            return [(c["level"], c["msg"]) for c in json.loads(out[out.index("{"):])["checks"] if c["area"] == "features"]

        self.assertEqual(rows({}), [])
        self.assertEqual(rows({"REDME_SHIELD_DLP": "off"}), [])
        got = rows({"REDME_SHIELD_MAZE": "on"})
        self.assertEqual([level for level, _ in got], ["warn"])
        self.assertIn("REDME_SHIELD_MAZE is set", got[0][1])
        both = rows({"REDME_SHIELD_DLP": "swap", "REDME_SHIELD_MAZE": "on"})
        self.assertEqual([level for level, _ in both], ["warn"])
        self.assertIn("REDME_SHIELD_DLP, REDME_SHIELD_MAZE is set", both[0][1])


if __name__ == "__main__":
    unittest.main()
