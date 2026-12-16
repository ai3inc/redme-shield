"""Paths a rule server tailors to one workspace (the key `tailored` of the rules document), planted canaries seen by
the application, and how a decoy answers a conditional request (Python). Pure in-process: no sockets are opened; the
rule server is a stubbed opener. tests/tailored_vectors.json is shared with the Node.js and Go tests."""
import asyncio
import copy
import json
import os
import re
import unittest

from test_policy import RuleServer  # noqa: E402  (also clears REDME_SHIELD_* and puts the engine on the path)
import redmeshield as rs  # noqa: E402
from redmeshield import Shield, ShieldMiddleware, ShieldWSGIMiddleware  # noqa: E402

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, "tailored_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
TOKEN_RX = r"[a-z][a-z0-9]{3}_[0-9a-f]{32}"


def _message(h):
    import email.message
    m = email.message.Message()
    for k, v in h.items():
        m[k] = v
    return m


def generate(tailored, gen):
    """The large inputs of the shared vectors, built the same way in every language."""
    if not gen:
        return tailored
    t = copy.deepcopy(tailored)
    if gen.get("long_paths"):
        t["watch"] = [{"p": "/" + "a" * (n - 1)} for n in gen["long_paths"]]
    if gen.get("watch_count"):
        t["watch"] = [{"p": f"/made-up/w{i}.yml"} for i in range(gen["watch_count"])]
    if gen.get("decoy_count"):
        t["decoys"] = [{"p": f"/made-up/d{i}.bak", "k": "env"} for i in range(gen["decoy_count"])]
    if gen.get("pad_bytes"):
        t["zz_pad"] = "a" * gen["pad_bytes"]
    return t


def connected(doc, **kw):
    """An engine connected to a rule server that answers with `doc`, signed."""
    h = RuleServer(seed=V["seed"], **kw)
    h.doc = dict({"version": "v-test"}, **doc)
    assert h.s.refresh_now() is True, h.s.last_error
    return h


def wsgi_request(mw_for, step):
    """One request through the WSGI middleware, in front of an application that answers `app`."""
    app_status = step.get("app", 404)
    called = []

    def app(environ, start_response):
        called.append(1)
        start_response(f"{app_status} X", [("X-App", "1")])
        return [f"app:{app_status}".encode()]

    env = {"REQUEST_METHOD": step.get("method", "GET"), "PATH_INFO": step["path"], "QUERY_STRING": "", "HTTP_HOST": "app.example.com", "REMOTE_ADDR": step["peer"]}
    for k, v in (step.get("headers") or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    got = {}

    def start_response(status, headers, exc_info=None):
        got["status"] = int(status.split(" ", 1)[0])
        got["headers"] = list(headers)

    body = b"".join(mw_for(app)(env, start_response))
    return {"passed": bool(called), "status": got["status"], "body": body, "hdr": {k.lower(): v for k, v in got["headers"]}, "raw": got["headers"]}


def asgi_request(mw_for, step):
    """The same through the ASGI middleware."""
    app_status = step.get("app", 404)
    called = []

    async def app(scope, receive, send):
        called.append(1)
        await send({"type": "http.response.start", "status": app_status, "headers": [(b"x-app", b"1")]})
        await send({"type": "http.response.body", "body": f"app:{app_status}".encode()})

    sent = []

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    headers = [(b"host", b"app.example.com")] + [(k.encode(), v.encode()) for k, v in (step.get("headers") or {}).items()]
    scope = {"type": "http", "method": step.get("method", "GET"), "path": step["path"], "query_string": b"", "headers": headers, "client": (step["peer"], 1234)}
    asyncio.run(mw_for(app)(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    raw = [(k.decode(), v.decode()) for k, v in start["headers"]]
    return {"passed": bool(called), "status": start["status"], "body": body, "hdr": {k.lower(): v for k, v in raw}, "raw": raw}


ADAPTERS = (("wsgi", wsgi_request, ShieldWSGIMiddleware), ("asgi", asgi_request, ShieldMiddleware))


class TestTailoredCompile(unittest.TestCase):
    def test_what_is_kept(self):
        for c in V["compile"]:
            with self.subTest(c["name"]):
                h = connected({} if c["tailored"] is None else {"tailored": generate(c["tailored"], c.get("gen"))})
                try:
                    t = h.s.stats()["cloud"]["tailored"]
                    self.assertEqual({k: t[k] for k in ("watch", "decoys", "rejected")}, {k: c[k] for k in ("watch", "decoys", "rejected")})
                finally:
                    h.restore()

    def test_a_version_given_as_true_or_as_a_fraction_is_not_version_1(self):
        for v in (True, 1.5, "1", None, [1]):
            self.assertEqual(rs._compile_tailored({"v": v, "watch": [{"p": "/Team/Deploy.yml"}]})["watch"], 0, repr(v))
        self.assertEqual(rs._compile_tailored({"v": 1, "watch": [{"p": "/Team/Deploy.yml"}]})["watch"], 1)
        self.assertEqual(rs._compile_tailored(json.loads('{"v": 1.0, "watch": [{"p": "/Team/Deploy.yml"}]}'))["watch"], 1, "1.0 is the number 1, as in the other engines")


class TestTailoredScenarios(unittest.TestCase):
    def test_scenarios(self):
        for sc in V["scenarios"]:
            for name, request, mw_class in ADAPTERS:
                with self.subTest(f"{name}: {sc['name']}"):
                    cfg = sc.get("config") or {}
                    h = connected(sc["lists"], **{k: cfg[k] for k in ("tailored", "telemetry_paths", "test_token", "extra_decoys") if k in cfg})
                    try:
                        mw_for = lambda app: mw_class(app, shield=h.s)  # noqa: E731
                        for i, step in enumerate(sc["steps"]):
                            r = request(mw_for, step)
                            where = f"step {i} {step.get('method')} {step['path']}"
                            if step["want"] == "pass":
                                app_status = step.get("app", 404)
                                self.assertTrue(r["passed"], where)
                                self.assertEqual((r["status"], r["body"], r["raw"]), (app_status, f"app:{app_status}".encode(), [("X-App" if name == "wsgi" else "x-app", "1")]),
                                                 f"{where}: the application's answer, and nothing added to it")
                            else:
                                self.assertFalse(r["passed"], where)
                                self.assertEqual(r["status"], step["want"], where)
                                if step.get("body_contains") and step.get("method") != "HEAD":
                                    self.assertIn(step["body_contains"], r["body"].decode(), where)
                        queued = list(h.s._pending_probes.values())
                        lines = [it for it in queued if it["stage"] == "decoy_observe"]
                        for it in lines:
                            self.assertEqual(sorted(k for k in it if k != "hdr_sig"), ["cv", "ip", "method", "n", "path", "stage", "status_class", "status_code", "ts", "ua"])
                        self.assertEqual([{k: v for k, v in it.items() if k not in ("ts", "ua")} for it in lines], sc["reports"])
                        for stage, path, sig in sc.get("probes_have") or []:
                            it = next((x for x in queued if x["stage"] == stage and x["path"] == path), None)
                            self.assertIsNotNone(it, f"{stage} {path}: {[(x['stage'], x['path']) for x in queued]}")
                            self.assertEqual(it.get("hdr_sig", ""), sig, f"{stage} {path}")
                        self.assertEqual(sorted(h.s._local_quarantine), sorted(sc["quarantined"]))
                        everything = json.dumps(queued) + json.dumps([[p, str(hd)] for p, hd in h.other]) + json.dumps([json.loads(c) for c in h.bodies])
                        for t in sc.get("never_sent") or []:
                            self.assertNotIn(t, everything)
                        self.assertEqual(h.s.stats()["cloud"]["tailored"]["observed"], len(sc["reports"]))
                    finally:
                        h.restore()


class TestTailoredSwitches(unittest.TestCase):
    def test_the_capability_is_announced_unless_switched_off_and_an_old_rule_server_changes_nothing(self):
        h = connected({})
        try:
            self.assertIn("td1", h.list_headers[0]["x-shield-caps"].split(";"))
            self.assertEqual(h.s.stats()["cloud"]["tailored"], {"enabled": True, "watch": 0, "decoys": 0, "rejected": 0, "observed": 0})
            r = wsgi_request(lambda app: ShieldWSGIMiddleware(app, shield=h.s), {"peer": "45.9.20.1", "path": "/Team/Deploy.yml", "app": 200})
            self.assertTrue(r["passed"])
            self.assertEqual(len(h.s._pending_probes), 0, "a rule server that sends no such key gets no such report")
        finally:
            h.restore()
        for kw in ({"tailored": "off"}, {"tailored": False}, {"policy": "off"}):
            h = connected({"tailored": {"v": 1, "watch": [{"p": "/Team/Deploy.yml"}]}}, **kw)
            try:
                self.assertNotIn("td1", (h.list_headers[0].get("x-shield-caps") or "").split(";"), kw)
                self.assertEqual(h.s.stats()["cloud"]["tailored"]["watch"], 0)
            finally:
                h.restore()
        os.environ["REDME_SHIELD_TAILORED"] = "off"
        try:
            h = connected({})
            try:
                self.assertNotIn("td1", h.list_headers[0]["x-shield-caps"].split(";"))
            finally:
                h.restore()
        finally:
            del os.environ["REDME_SHIELD_TAILORED"]

    def test_an_unsigned_rules_document_brings_none_and_they_go_when_the_rules_document_goes(self):
        h = connected({"tailored": {"v": 1, "watch": [{"p": "/Team/Deploy.yml"}], "decoys": [{"p": "/made-up/zz.bak", "k": "env"}]}})
        try:
            t = h.s.stats()["cloud"]["tailored"]
            self.assertEqual((t["watch"], t["decoys"]), (1, 1))
            h.sign = False
            h.doc = {"version": "v-unsigned", "tailored": {"v": 1, "watch": [{"p": "/made-up/other.yml"}]}}
            self.assertFalse(h.s.refresh_now())
            self.assertIn("/team/deploy.yml", h.s._lists["tailored"]["map"])
            self.assertNotIn("/made-up/other.yml", h.s._lists["tailored"]["map"])
            h.s._cloud["lists_ok"] = rs.time.monotonic() - h.s.lists_max_stale - 10
            h.s._expire_lists_if_stale()
            self.assertEqual(h.s._lists["tailored"]["map"], {})
            self.assertTrue(wsgi_request(lambda app: ShieldWSGIMiddleware(app, shield=h.s), {"peer": "45.9.21.1", "path": "/made-up/zz.bak"})["passed"])
        finally:
            h.restore()

    def test_where_unsigned_rule_updates_are_allowed_an_unsigned_document_still_brings_no_tailored_paths(self):
        h = connected({}, require_signed_lists=False)
        try:
            h.sign = False
            h.doc = {"version": "v-unsigned", "ip": ["45.9.22.9"], "dynamic_decoys": {"/made-up/old.bak": "env"},
                     "tailored": {"v": 1, "watch": [{"p": "/Team/Deploy.yml"}], "decoys": [{"p": "/made-up/zz.bak", "k": "env"}]}}
            self.assertTrue(h.s.refresh_now(), "the unsigned document is taken, as this installation allows")
            self.assertTrue(h.s.blocked(ip="45.9.22.9"), "its block list is in force")
            t = h.s.stats()["cloud"]["tailored"]
            self.assertEqual((t["watch"], t["decoys"]), (0, 0), "its tailored paths are not")
            mw_for = lambda app: ShieldWSGIMiddleware(app, shield=h.s)  # noqa: E731
            self.assertTrue(wsgi_request(mw_for, {"peer": "45.9.22.1", "path": "/made-up/zz.bak"})["passed"])
            self.assertTrue(wsgi_request(mw_for, {"peer": "45.9.22.1", "path": "/Team/Deploy.yml"})["passed"])
            self.assertEqual([x for x in h.s._pending_probes.values() if x["stage"] == "decoy_observe"], [])
            self.assertEqual(wsgi_request(mw_for, {"peer": "45.9.22.2", "path": "/made-up/old.bak"})["status"], 200, "the decoy paths of the other lists work as before")
        finally:
            h.restore()

    def test_reports_of_watched_paths_take_at_most_a_quarter_of_the_queue(self):
        h = connected({"tailored": {"v": 1, "watch": [{"p": f"/made-up/w{i}.yml"} for i in range(64)]}})
        try:
            mw_for = lambda app: ShieldWSGIMiddleware(app, shield=h.s)  # noqa: E731
            for k in range(3):
                for i in range(64):
                    wsgi_request(mw_for, {"peer": f"45.9.{30 + k}.{i + 1}", "path": f"/made-up/w{i}.yml"})
            lines = list(h.s._pending_probes.values())
            self.assertEqual(sum(1 for x in lines if x["stage"] == "decoy_observe"), 64)
            self.assertEqual(sum(1 for x in lines if x["stage"] == "recon_404"), 0, "the 404 of a watched path is one line, not two")
            wsgi_request(mw_for, {"peer": "45.9.40.1", "path": "/made-up/nothing-here"})
            self.assertEqual(sum(1 for x in h.s._pending_probes.values() if x["stage"] == "recon_404"), 1, "other reports still find room")
        finally:
            h.restore()

    def test_without_the_middleware_a_watched_path_is_passed_on_and_nothing_is_reported(self):
        h = connected({"dynamic_decoys": {"/team/deploy.yml": "env"}, "tailored": {"v": 1, "watch": [{"p": "/Team/Deploy.yml"}]}})
        try:
            self.assertIsNone(h.s.decide_request("GET", "/team/deploy.yml", client_ip="45.9.50.1"))
            self.assertEqual(len(h.s._pending_probes), 0)
            self.assertEqual(len(h.s._local_quarantine), 0)
        finally:
            h.restore()

    def test_an_ordinary_request_is_answered_the_same_with_and_without_tailored_paths_in_force(self):
        h = connected({"tailored": {"v": 1, "watch": [{"p": "/Team/Deploy.yml"}], "decoys": [{"p": "/made-up/zz.bak", "k": "env"}]}})
        plain = Shield(seed=V["seed"])
        try:
            for name, request, mw_class in ADAPTERS:
                for method, path, app in (("GET", "/", 200), ("POST", "/api/orders", 201), ("GET", "/Team/Other.yml", 200), ("GET", "/static/app.js", 304),
                                          ("DELETE", "/api/orders/7", 204), ("GET", "/missing", 404)):
                    step = {"peer": "45.9.60.1", "method": method, "path": path, "app": app, "headers": {"authorization": "Bearer zz", "cookie": "sid=1"}}
                    x = request(lambda a: mw_class(a, shield=h.s), step)
                    y = request(lambda a: mw_class(a, shield=plain), step)
                    self.assertEqual(x, y, f"{name} {method} {path}")
                    self.assertEqual((x["passed"], x["status"], x["body"]), (True, app, f"app:{app}".encode()))
        finally:
            h.restore()


TOOL = {"Host": "app.example.com", "User-Agent": "made-up-tool/1.0"}


class _Mapping:
    """A mapping that is no dict, as the header objects of web frameworks are."""

    def __init__(self, d):
        self._d = dict(d)

    def items(self):
        return self._d.items()

    def __len__(self):
        return len(self._d)


class TestIsDecoyCredential(unittest.TestCase):
    def test_headers_in_whatever_form_the_application_holds_them_are_read_and_a_browser_is_never_taken_for_a_tool(self):
        browser = {"Host": "app.example.com", "Origin": "https://other.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "application/x-www-form-urlencoded"}

        def forms(h):
            return {
                "names as a browser writes them": h,
                "lower-case names": {k.lower(): v for k, v in h.items()},
                "UPPER-CASE names": {k.upper(): v for k, v in h.items()},
                "a list of values per name": {k: [v] for k, v in h.items()},
                "a mapping that is no dict": _Mapping(h),
                "a list of pairs": list(h.items()),
                "pairs of bytes": [(k.encode(), v.encode()) for k, v in h.items()],
                "an email.message.Message": _message(h),
            }

        for name, headers in forms(browser).items():
            events = []
            s = Shield(seed=V["seed"], on_event=events.append)
            self.assertTrue(s.is_decoy_credential(s.plant_canary("a"), {"client_ip": "45.9.73.1", "headers": headers, "path": "/login"}), name)
            self.assertEqual(len(s._local_quarantine), 0, f"{name}: a form a browser submitted quarantines nobody")
            self.assertEqual([(e["type"], e["rule"]) for e in events if e["type"] != "log"], [("canary_seen", "browser (planted:a)")], name)
        for name, headers in forms(TOOL).items():
            s = Shield(seed=V["seed"])
            self.assertTrue(s.is_decoy_credential(s.plant_canary("a"), {"client_ip": "45.9.73.2", "headers": headers, "path": "/login"}), name)
            self.assertTrue(s.blocked(ip="45.9.73.2"), f"{name}: a tool is quarantined")

    def test_in_the_plain_form_without_headers_that_could_be_read_the_use_is_reported_and_nobody_is_quarantined(self):
        cases = {"no headers given": None, "an empty dict": {}, "an empty mapping": _Mapping({}), "an empty list": [], "a number": 7, "text": "origin: x",
                 "an object": object(), "a list that holds no pairs": ["origin", "x"], "values that are no text": {"origin": {}, "host": None}}
        for name, headers in cases.items():
            events = []
            s = Shield(seed=V["seed"], on_event=events.append)
            req = {"client_ip": "45.9.74.1", "path": "/login"}
            if name != "no headers given":
                req["headers"] = headers
            self.assertTrue(s.is_decoy_credential(s.plant_canary("a"), req), name)
            self.assertEqual(len(s._local_quarantine), 0, f"{name}: nobody is quarantined")
            self.assertEqual([(e["type"], e["ip"], e["rule"]) for e in events if e["type"] != "log"], [("canary_seen", "45.9.74.1", "body (planted:a)")], name)
            self.assertIsNone(s.decide_request("GET", "/", client_ip="45.9.74.1"), name)

    def test_a_request_object_is_the_request_as_it_was_received_and_a_tool_is_quarantined_however_few_headers_it_sent(self):
        # What a tool can send to stay under the count of headers: nothing but a length (HTTP/1.0), or nothing at all.
        cases = {
            "WSGI, only a length": {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "SERVER_PROTOCOL": "HTTP/1.0", "CONTENT_LENGTH": "25", "CONTENT_TYPE": "", "REMOTE_ADDR": "45.9.76.1"},
            "WSGI, nothing at all": {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "REMOTE_ADDR": "45.9.76.1"},
            "ASGI, only a length": {"type": "http", "http_version": "1.0", "method": "POST", "path": "/login", "headers": [(b"content-length", b"25")], "client": ("45.9.76.1", 1)},
            "ASGI, nothing at all": {"type": "http", "method": "POST", "path": "/login", "headers": [], "client": ("45.9.76.1", 1)},
        }
        for name, req in cases.items():
            events = []
            s = Shield(seed=V["seed"], on_event=events.append)
            self.assertTrue(s.is_decoy_credential(s.plant_canary("a"), req), name)
            self.assertTrue(s.blocked(ip="45.9.76.1"), f"{name}: quarantined")
            self.assertEqual([(e["type"], e["rule"]) for e in events if e["type"] != "log"], [("quarantine", "canary"), ("canary_trip", "planted:a")], name)
        # A browser's form through the same kind of object is still reported only.
        s = Shield(seed=V["seed"])
        self.assertTrue(s.is_decoy_credential(s.plant_canary("a"), {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "REMOTE_ADDR": "45.9.76.2", "HTTP_ORIGIN": "https://other.example"}))
        self.assertEqual(len(s._local_quarantine), 0)

    def test_the_hook_for_protected_callers_is_asked_in_the_plain_form_too(self):
        s = Shield(seed=V["seed"], is_protected=lambda req: bool(req.get("headers", {}).get("X-Session")))
        value = s.plant_canary("a")
        self.assertTrue(s.is_decoy_credential(value, {"client_ip": "45.9.71.3", "headers": dict(TOOL, **{"X-Session": "1"}), "path": "/login"}))
        self.assertFalse(s.blocked(ip="45.9.71.3"))
        self.assertTrue(s.is_decoy_credential(value, {"client_ip": "45.9.71.4", "headers": TOOL, "path": "/login"}))
        self.assertTrue(s.blocked(ip="45.9.71.4"), "control: a caller the hook does not protect")

    def test_an_engine_without_a_seed_makes_no_value_as_the_command_line_makes_none(self):
        with self.assertRaisesRegex(RuntimeError, "REDME_SHIELD_SEED is not set"):
            Shield().plant_canary("crm-admin")
        with self.assertRaisesRegex(RuntimeError, "REDME_SHIELD_SEED is not set"):
            Shield(seed="short").plant_canary("crm-admin")
        paired = Shield(secret="shs_made_up_pairing_secret_0123456789")
        self.assertTrue(Shield(secret="shs_made_up_pairing_secret_0123456789").is_decoy_credential(paired.plant_canary("crm-admin")))

    def test_a_tool_that_submits_a_planted_canary_is_quarantined_and_reported_with_the_label_never_with_the_value(self):
        events = []
        s = Shield(seed=V["seed"], on_event=events.append)
        value = s.plant_canary("crm-admin", "key")
        environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "QUERY_STRING": "next=/", "HTTP_HOST": "app.example.com", "HTTP_USER_AGENT": "made-up-tool/1.0", "REMOTE_ADDR": "45.9.70.1"}
        self.assertFalse(s.is_decoy_credential("correct horse battery staple", environ))
        self.assertFalse(s.blocked(ip="45.9.70.1"))
        del events[:]
        self.assertTrue(s.is_decoy_credential(value, environ))
        self.assertEqual(s.decide_request("GET", "/", client_ip="45.9.70.1")[0], 403)
        self.assertEqual([(e["type"], e["ip"], e["path"], e["rule"]) for e in events if e["type"] != "log"],
                         [("quarantine", "45.9.70.1", "/login", "canary"), ("canary_trip", "45.9.70.1", "/login", "planted:crm-admin")])
        self.assertNotIn(value, json.dumps(events) + json.dumps(s.stats(), default=str), "the value is in no event and no statistic")
        self.assertEqual(s.stats()["by_rule"]["canary"], 1)
        # an ASGI scope, a plain dict, and request objects of frameworks
        scope = {"type": "http", "method": "POST", "path": "/api/token", "headers": [(b"host", b"app.example.com")], "client": ("45.9.70.2", 1)}
        s2 = Shield(seed=V["seed"])
        self.assertTrue(s2.is_decoy_credential(value, scope))
        self.assertTrue(s2.blocked(ip="45.9.70.2"))
        self.assertTrue(s2.is_decoy_credential(value, {"client_ip": "45.9.70.3", "headers": TOOL, "path": "/api/token"}))
        self.assertTrue(s2.blocked(ip="45.9.70.3"))

        class Like:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        flask_like = Like(environ=dict(environ, REMOTE_ADDR="45.9.70.4"))
        django_like = Like(META=dict(environ, REMOTE_ADDR="45.9.70.5"))
        starlette_like = Like(scope=dict(scope, client=("45.9.70.6", 1)))
        for obj, ip in ((flask_like, "45.9.70.4"), (django_like, "45.9.70.5"), (starlette_like, "45.9.70.6")):
            self.assertTrue(s2.is_decoy_credential(value, obj))
            self.assertTrue(s2.blocked(ip=ip), ip)
        # a canary taken from a decoy counts as well
        s3 = Shield(seed=V["seed"])
        from_decoy = re.search(TOKEN_RX, s3.decide_request("GET", "/.env", client_ip="45.9.70.7")[2].decode()).group(0)
        self.assertTrue(s3.is_decoy_credential(from_decoy, {"client_ip": "45.9.70.8", "headers": TOOL, "path": "/login"}))
        self.assertTrue(s3.blocked(ip="45.9.70.8"))

    def test_nobody_is_quarantined_for_a_form_a_browser_submitted_for_a_protected_caller_or_when_no_request_is_given(self):
        events = []
        s = Shield(seed=V["seed"], on_event=events.append, allow_ips=["45.9.71.9"], is_protected=lambda environ: bool(environ.get("HTTP_X_SESSION")))
        value = s.plant_canary("reset-row", "reset")

        def req(ip, **headers):
            return dict({"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "HTTP_HOST": "app.example.com", "REMOTE_ADDR": ip}, **headers)

        self.assertTrue(s.is_decoy_credential(value))
        self.assertTrue(s.is_decoy_credential(value, None))
        self.assertEqual([e for e in events if e["type"] != "log"], [], "without a request nothing happens besides the answer")
        for headers in ({"HTTP_ORIGIN": "https://other.example"}, {"HTTP_SEC_FETCH_SITE": "same-origin"}, {"HTTP_UPGRADE_INSECURE_REQUESTS": "1"}):
            self.assertTrue(s.is_decoy_credential(value, req("45.9.71.1", **headers)))
            self.assertFalse(s.blocked(ip="45.9.71.1"), headers)
        self.assertEqual([(e["type"], e["rule"]) for e in events if e["type"] != "log"], [("canary_seen", "browser (planted:reset-row)")] * 3)
        self.assertEqual(s.stats()["canary_seen"], 3)
        self.assertTrue(s.is_decoy_credential(value, req("45.9.71.9")))
        self.assertTrue(s.is_decoy_credential(value, req("45.9.71.2", HTTP_X_SESSION="1")))
        self.assertTrue(s.is_decoy_credential(value, req("10.0.0.7")))
        self.assertTrue(s.is_decoy_credential(value, req("127.0.0.1")))
        self.assertEqual(len(s._local_quarantine), 0)

    def test_never_raises_costs_nothing_for_a_value_without_the_prefix_and_does_nothing_on_a_disabled_engine(self):
        s = Shield(seed=V["seed"])
        calls = []
        real = s._h
        s._h = lambda label: (calls.append(label), real(label))[1]
        for v in (None, 7, {}, [], "", "x" * 36, "x" * 100_000, b"bytes" * 20, s._pfx + "-not-the-form-" + "0" * 40):
            self.assertFalse(s.is_decoy_credential(v, {"client_ip": "45.9.72.1", "headers": TOOL, "path": "/"}))
        self.assertEqual(calls, [], "no keyed hash for a value without the prefix and the form")
        self.assertFalse(s.is_decoy_credential(s._pfx_u + "0" * 32))
        self.assertEqual(len(calls), 4, "a look-alike costs the four checks of one candidate")
        s._h = real
        value = s.plant_canary("a")
        for bad in (7, "x", [], {"headers": 7}, {"headers": None, "client_ip": None}, {"REQUEST_METHOD": "GET", "REMOTE_ADDR": object()}, {"type": "http", "headers": [(1, 2)]}, object()):
            self.assertIsInstance(s.is_decoy_credential(value, bad), bool)
        self.assertEqual(len(s._local_quarantine), 0)
        off = Shield(seed=V["seed"], disabled=True)
        self.assertTrue(off.is_decoy_credential(off.plant_canary("a"), {"client_ip": "45.9.72.2", "headers": TOOL, "path": "/"}))
        self.assertEqual(len(off._local_quarantine), 0)
        observe = Shield(seed=V["seed"], mode="observe")
        self.assertTrue(observe.is_decoy_credential(observe.plant_canary("a"), {"client_ip": "45.9.72.3", "headers": TOOL, "path": "/"}))
        self.assertIsNone(observe.decide_request("GET", "/", client_ip="45.9.72.3"), "observe: reported, nobody refused")
        self.assertGreaterEqual(observe.stats()["observe"]["would_block"], 1)

    def test_an_ordinary_request_costs_no_keyed_hash_for_this(self):
        s = Shield(seed=V["seed"])
        value = s.plant_canary("crm-admin", "bearer")
        calls = []
        real = s._h
        s._h = lambda label: (calls.append(label), real(label))[1]
        s._find_canary({"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.made-up-signature-0123456789", "cookie": "sid=0123456789abcdef0123456789abcdef0123456789"}, "page=2", "/api/orders")
        self.assertEqual(calls, [])
        self.assertEqual(s._find_canary({"authorization": "Bearer " + value}, "", "/api"), (value[5:17] + "tcrm-admin", "credential"))
        self.assertLessEqual(len(calls), 6)


class TestDecoyHeaders(unittest.TestCase):
    def test_a_decoy_and_its_headers_agree(self):
        for name, request, mw_class in ADAPTERS:
            s = Shield(seed=V["seed"], mode="observe")
            mw_for = lambda app: mw_class(app, shield=s)  # noqa: E731

            def get(path, headers=None, method="GET"):
                return request(mw_for, {"peer": "45.9.80.1", "method": method, "path": path, "headers": headers or {}})

            for path in ("/.env", "/.git/config", "/backup.sql", "/.docker/config.json", "/wp-config.php"):
                with self.subTest(f"{name} {path}"):
                    full = get(path)
                    self.assertEqual(full["status"], 200)
                    self.assertEqual(sorted(full["hdr"]), ["cache-control", "content-length", "content-type", "etag", "last-modified", "x-robots-tag"])
                    self.assertEqual(int(full["hdr"]["etag"][1:].split("-")[0], 16), len(full["body"]), "the validator names the size of the body")
                    self.assertEqual(int(full["hdr"]["content-length"]), len(full["body"]))
                    if full["hdr"]["content-type"].startswith("application/json"):
                        json.loads(full["body"])
                    self.assertEqual(get(path), full, "the same request again: the same answer")
                    head = get(path, method="HEAD")
                    self.assertEqual((head["status"], head["body"], head["hdr"]), (200, b"", full["hdr"]), "HEAD: the headers of GET, the length included")
                    etag = full["hdr"]["etag"]
                    for inm in (etag, "W/" + etag, f'"zz", {etag}', f'"zz" , W/{etag} , "yy"', "*"):
                        for method in ("GET", "HEAD"):
                            r = get(path, {"if-none-match": inm}, method)
                            self.assertEqual((r["status"], r["body"]), (304, b""), f"{method} {inm}")
                            self.assertEqual((r["hdr"]["etag"], r["hdr"]["last-modified"], r["hdr"].get("content-type"), r["hdr"].get("content-length")), (etag, full["hdr"]["last-modified"], None, None))
                    for inm in ('"zz"', etag[:-2], etag[:-1] + '0"', '"' + "z" * 2000 + '", ' + etag):
                        self.assertEqual(get(path, {"if-none-match": inm})["status"], 200, inm)
                    self.assertEqual(get(path, {"if-modified-since": full["hdr"]["last-modified"]})["status"], 304)
                    self.assertEqual(get(path, {"if-modified-since": "Thu, 01 Jan 1970 00:00:00 GMT"})["status"], 200)
                    self.assertEqual(get(path, {"if-modified-since": full["hdr"]["last-modified"], "if-none-match": '"zz"'})["status"], 200, "If-None-Match decides when both are sent")
                    self.assertEqual(get(path, {"if-none-match": etag}, "POST")["status"], 200, "only GET and HEAD are conditional")
                    ranged = get(path, {"range": "bytes=0-9"})
                    self.assertEqual((ranged["status"], ranged["body"], ranged["hdr"].get("accept-ranges"), ranged["hdr"].get("content-range")), (200, full["body"], None, None))
            self.assertEqual(s.decide_request("GET", "/.env", client_ip="45.9.80.1", headers={"if-none-match": "*"})[0], 200)


if __name__ == "__main__":
    unittest.main()
