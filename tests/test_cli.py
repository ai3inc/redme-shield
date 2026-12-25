"""`python -m redme_shield`: the Python command line. No network and no socket: the opener, the clock and the browser
are replaced. tests/cli_vectors.json is shared with the Node.js and Go command-line tests."""
import contextlib
import errno
import hashlib
import http.client
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]

from redme_shield import cli  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "cli_vectors.json"), encoding="utf-8") as _f:
    V = json.load(_f)
SECRET = "shs_PAIRINGSECRET_0123456789abcdef"
POLL = "poll_SECRET_do_not_print"


class _Resp:
    def __init__(self, status, doc, headers=None):
        self.status = status
        self._raw = json.dumps(doc).encode()
        self.headers = headers or {}

    def read(self, n=-1):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeServer:
    """A pairing server in memory: approves on the second poll."""

    def __init__(self, paired=None, start=None, poll_status=200, start_status=200):
        self.calls = []
        self.polls = 0
        self.paired = paired or {}
        self.start = start or {}
        self.poll_status = poll_status
        self.start_status = start_status

    def open(self, req, timeout=None):
        url = req.full_url
        origin = url.split("/api/")[0]
        self.calls.append({"url": url, "body": json.loads(req.data.decode()), "ua": req.get_header("User-agent")})
        if url.endswith("/start"):
            if self.start_status != 200:
                raise urllib.error.HTTPError(url, self.start_status, "x", {}, io.BytesIO(b""))
            doc = {"user_code": "ABCD-1234", "authorize_url": f"{origin}/shield/cli?code=ABCD-1234", "device_code": "dev_1", "poll_secret": POLL, "expires_in": 60, "interval": 0}
            doc.update(self.start)
            return _Resp(200, doc)
        if self.poll_status != 200:
            raise urllib.error.HTTPError(url, self.poll_status, "x", {}, io.BytesIO(b""))
        self.polls += 1
        if self.polls < 2:
            return _Resp(200, {"status": "pending"})
        doc = {"status": "approved", "key_id": "sk_demo-app_0123456789ab", "secret": SECRET, "url": origin, "brain_tier": "pro"}
        doc.update(self.paired)
        return _Resp(200, doc)


def run(args, cwd, server=None, extra=None):
    lines = []
    now = [0.0]

    def sleep(s):
        now[0] += s

    hooks = {"out": lambda line="": lines.append(str(line)), "err": lambda line: lines.append(str(line)), "write": lambda t: lines.append(t),
             "sleep": sleep, "clock": lambda: now[0], "open_browser": lambda u: False}
    if server is not None:
        hooks["opener"] = server
    hooks.update(extra or {})
    code = cli.run(args, cwd, hooks)
    return code, "\n".join(lines)


class CliVectors(unittest.TestCase):
    def test_slug_url_lock_printable(self):
        for c in V["slug"]:
            self.assertEqual(cli.sanitize_slug(c["in"]), c["out"], c["in"])
        for c in V["base_url"]:
            if c["ok"]:
                self.assertEqual(cli.check_base_url(c["in"]), c["origin"], c["in"])
            else:
                with self.assertRaises(ValueError, msg=c["in"]):
                    cli.check_base_url(c["in"])
        for c in V["lock"]:
            self.assertEqual(cli.lock_paired_url(c["base"], c["paired"]), c["out"], c)
        for c in V["printable"]:
            self.assertEqual(cli.printable(c["in"]), c["out"])

    def test_env_file_is_rewritten_the_same_way_by_every_cli(self):
        with tempfile.TemporaryDirectory() as d:
            for i, c in enumerate(V["env"]):
                p = os.path.join(d, f"case{i}.env")
                if c["before"] is not None:
                    with open(p, "w", encoding="utf-8", newline="") as f:
                        f.write(c["before"])
                    os.chmod(p, 0o640)
                state, _notes = cli.upsert_env_file(p, dict(c["set"]))
                self.assertEqual(state, "written")
                with open(p, encoding="utf-8", newline="") as f:
                    self.assertEqual(f.read(), c["after"], f"case {i}")
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600 if c["before"] is None else 0o640, f"mode of case {i}")
            # The same on bytes: a line in any encoding is kept exactly as it was.
            for i, c in enumerate(V["env_bytes"]):
                p = os.path.join(d, f"bytes{i}.env")
                with open(p, "wb") as f:
                    f.write(bytes.fromhex(c["before_hex"]))
                cli.upsert_env_file(p, dict(c["set"]))
                with open(p, "rb") as f:
                    self.assertEqual(f.read().hex(), c["after_hex"], f"bytes case {i}")
            # A line that already sets the seed (also with `export`) is recognised; nothing is added.
            for i, c in enumerate(V["seed"]):
                p = os.path.join(d, f"seed{i}.env")
                with open(p, "wb") as f:
                    f.write(bytes.fromhex(c["before_hex"]))
                self.assertEqual(cli.ensure_seed(p, []), "present" if c["present"] else "created", f"seed case {i}")


class CliInit(unittest.TestCase):
    def test_init_pairs_writes_env_0600_and_prints_no_secret(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.join(d, "Demo_App")
            os.mkdir(d)
            with open(os.path.join(d, "requirements.txt"), "w") as f:
                f.write("flask==3.1.0\n")
            with open(os.path.join(d, ".gitignore"), "w") as f:
                f.write(".env\n")
            srv = FakeServer()
            code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, srv)
            self.assertEqual(code, 0, out)
            self.assertEqual(srv.calls[0]["body"], {"product": "demo-app", "stack": "python"})
            self.assertEqual(srv.calls[1]["body"], {"device_code": "dev_1", "poll_secret": POLL})
            self.assertRegex(srv.calls[0]["ua"], r"^redme-shield-cli/\d+\.\d+\.\d+$")
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                env = f.read()
            self.assertRegex(env, r'(?m)^REDME_SHIELD_SEED="[0-9a-f]{64}"$')
            self.assertRegex(env, r'(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$')
            self.assertRegex(env, r'(?m)^REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"$')
            self.assertIn(f'REDME_SHIELD_SECRET="{SECRET}"', env)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, ".env")).st_mode), 0o600)
            self.assertNotIn(SECRET, out)
            self.assertNotIn(SECRET[:8], out)
            self.assertNotIn(POLL, out)
            seed = [ln for ln in env.splitlines() if ln.startswith("REDME_SHIELD_SEED")][0].split('"')[1]
            self.assertNotIn(seed, out)
            self.assertIn("  • Secret     : written to .env (not shown)", out)
            self.assertIn("Flask: where the app object is created:\n  from redmeshield import ShieldWSGIMiddleware\n  app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)", out)
            self.assertIn(cli.ENV_LOAD_NOTE, out)
            self.assertNotIn(".gitignore", out)
            # A second run keeps the seed and replaces the key in place.
            code, _ = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, FakeServer(paired={"key_id": "sk_demo-app_aaaaaaaaaaaa"}))
            self.assertEqual(code, 0)
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                env2 = f.read()
            self.assertIn(f'REDME_SHIELD_SEED="{seed}"', env2)
            self.assertEqual(env2.count("REDME_SHIELD_KEY_ID="), 1)
            self.assertIn("sk_demo-app_aaaaaaaaaaaa", env2)

    def test_init_on_a_paid_plan_downloads_checks_and_stores_the_pro_engine(self):
        at, good, name = "http://127.0.0.1:8787", b"made-up package", "redme_shield-7.0.0+pro-py3-none-any.whl"

        def offer(origin=at, **over):
            f = {"name": name, "url": f"{origin}/api/shield/pro/file?t=TOKEN_do_not_print", "sha256": hashlib.sha256(good).hexdigest(), "size": len(good)}
            return {"version": "7.0.0", "files": {"python": {**f, **over}}}

        class Server(FakeServer):
            def open(self, req, timeout=None):
                if "/api/shield/pro/file" not in req.full_url:
                    return super().open(req, timeout)
                self.got = getattr(self, "got", 0) + 1
                if self.status != 200:
                    raise urllib.error.HTTPError(req.full_url, self.status, "x", {}, io.BytesIO(b""))
                r = _Resp(200, {})
                r.read = io.BytesIO(self.body).read
                if self.body == b"cut":
                    def cut(n):
                        raise http.client.IncompleteRead(b"c", 5)
                    r.read = cut
                return r

        for label, off, body, status, block, want, stored, calls in (
            ("stored", offer(), good, 200, False, f"Redme Shield Pro engine 7.0.0 : redme-shield-pro/{name}", True, 1),
            ("no offer", None, good, 200, False, "", False, 0),
            ("another file", offer(), b"made-up pAckage", 200, False, "does not match its SHA-256", False, 1),
            ("larger", offer(), bytes(5000), 200, False, "larger than announced", False, 1),
            ("shorter", offer(), b"short", 200, False, "does not match its SHA-256", False, 1),
            ("broken off", offer(), b"cut", 200, False, "was not downloaded (IncompleteRead)", False, 1),
            ("refused", offer(), good, 403, False, "HTTP 403", False, 1),
            ("not a folder", offer(), good, 200, True, "is not a folder", False, 1),
            ("elsewhere", offer("https://elsewhere.example"), good, 200, False, "not described in a form", False, 0),
            ("name", offer(name="../evil.whl"), good, 200, False, "not described in a form", False, 0),
            ("name with a line break", offer(name=name + "\n"), good, 200, False, "not described in a form", False, 0),
            ("size", offer(size=9 * 10 ** 9), good, 200, False, "not described in a form", False, 0),
            ("size as a truth value", offer(size=True), good, 200, False, "not described in a form", False, 0),
            ("text", "text", good, 200, False, "not described in a form", False, 0),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as d:
                if block:
                    with open(os.path.join(d, "redme-shield-pro"), "w") as f:
                        f.write("a file")
                srv = Server(paired={"pro_engine": off})
                srv.body, srv.status = body, status
                code, out = run(["init", "--no-browser", "--url", at], d, srv)
                self.assertEqual(code, 0, out)
                self.assertIn(want, out)
                if not want:
                    self.assertNotIn("Install it", out)
                self.assertNotIn("TOKEN_do_not_print", out)
                self.assertEqual(getattr(srv, "got", 0), calls)
                self.assertEqual(os.path.isfile(os.path.join(d, "redme-shield-pro", name)), stored)
                with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                    self.assertIn("REDME_SHIELD_KEY_ID=", f.read())

    def test_help_shows_the_three_plans_of_the_readme_with_their_prices_and_the_pointer_to_the_latest_prices(self):
        with tempfile.TemporaryDirectory() as d:
            _, help_out = run(["--help"], d)
            _, init_out = run(["init", "--offline"], d)
            for want in ("Open source", "$0, free forever", "Stopping common scans", "Shield Pro", "$49/mo", "$490/yr (2 months free)", "Live services that handle customer data", "Shield Ultra", "$199/mo", "$1,990/yr (2 months free)", "Attacks that keep coming back"):
                self.assertIn(want, help_out)
            self.assertTrue(help_out.startswith(f"Redme Shield CLI v7.0.0 — {cli.TAGLINE}\n"))
            self.assertIn("\n  Latest prices: https://redme.ai\n\nCommands:", help_out)
            self.assertRegex(help_out, r"Cloud connection: see https://redme\.ai\n?$")
            for out in (help_out, init_out):
                self.assertNotRegex(out, r"Starter|15 domains|trial|Harness")
            self.assertIn("Connect to Redme Cloud anytime: python -m redme_shield init (plans and prices: https://redme.ai)", init_out)
            self.assertNotRegex(init_out, r"\$\s?\d")

    def test_offline_init_makes_no_call_and_notes_gitignore_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            class Never:
                def open(self, *a, **k):
                    raise AssertionError("no network in --offline")
            code, out = run(["init", "--offline"], d, Never())
            self.assertEqual(code, 0)
            self.assertIn(".env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).", out)
            self.assertFalse(os.path.exists(os.path.join(d, ".gitignore")))
            self.assertIn("python -m redme_shield init", out)
        if os.name != "nt":
            with tempfile.TemporaryDirectory() as d:
                target = os.path.join(d, "shared.env")
                with open(target, "w") as f:
                    f.write("OTHER=1\n")
                os.symlink(target, os.path.join(d, ".env"))
                code, out = run(["init", "--no-browser", "--url", "http://localhost:8787"], d, FakeServer())
                self.assertEqual(code, 1)
                self.assertIn(cli.SYMLINK_NOTE, out)
                self.assertNotIn(SECRET, out)
                with open(target) as f:
                    self.assertEqual(f.read(), "OTHER=1\n")

    def test_server_url_must_be_https_and_foreign_or_hostile_answers_are_not_taken(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "must start with https"):
                run(["init", "--no-browser", "--url", "http://pair.example.com"], d, FakeServer())
            srv = FakeServer(paired={"url": "https://evil.example", "brain_tier": "ultra\x07"}, start={"user_code": "AB\x1b[31mCD"})
            code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, srv)
            self.assertEqual(code, 0, out)
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                self.assertRegex(f.read(), r'(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$')
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\x07", out)
            self.assertIn("Verification Code : AB[31mCD", out)
            self.assertIn("Active Plan : Redme Shield Ultra", out)

    def test_canary_is_derived_from_the_seed_of_the_project_and_written_nowhere(self):
        with open(os.path.join(HERE, "vectors.json"), encoding="utf-8") as fh:
            seeded = json.load(fh)["seeded"]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
                f.write(f'REDME_SHIELD_SEED="{seeded["seed"]}"\n')
            before = sorted(os.listdir(d))
            for c in seeded["planted"]:
                code, out = run(["canary", c["label"], "--kind", c["kind"]], d)
                self.assertEqual((code, out.split("\n")[0]), (0, c["value"]), f'{c["label"]}/{c["kind"]}')
                self.assertIn("planted:" + c["label"], out)
                self.assertNotIn(seeded["seed"], out, "the notes never show the seed")
                code, out = run(["canary", c["label"], "--kind", c["kind"], "--json"], d)
                self.assertEqual(json.loads(out), {"label": c["label"], "kind": c["kind"], "value": c["value"], "derived_from": "REDME_SHIELD_SEED", "read_from": ".env"})
            self.assertEqual(run(["canary", "crm-admin"], d)[1].split("\n")[0], seeded["planted"][0]["value"], "an API key is the default kind")
            self.assertEqual(sorted(os.listdir(d)), before, "nothing is written")
            for bad in (["canary"], ["canary", "Bad"], ["canary", "a", "b"], ["canary", "ok", "--kind", "password"], ["canary", "x" * 25]):
                code, out = run(bad, d)
                self.assertEqual(code, 2, bad)
                self.assertTrue(out.startswith("Usage: "), bad)
            # the environment wins over .env, as it does for the engine
            os.environ["REDME_SHIELD_SEED"] = "another-installation-seed-000000"
            try:
                other = run(["canary", "crm-admin"], d)[1].split("\n")[0]
            finally:
                del os.environ["REDME_SHIELD_SEED"]
            self.assertTrue(other.startswith("sk_") and other != seeded["planted"][0]["value"])
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
                f.write('REDME_SHIELD_SEED="short"\n')
            code, out = run(["canary", "crm-admin"], d)
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith("No REDME_SHIELD_SEED"), "a short seed is no seed, and without one there is no value")
            with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
                f.write('REDME_SHIELD_SECRET="shs_made_up_pairing_secret_0123456789"\n')
            code, out = run(["canary", "crm-admin", "--json"], d)
            self.assertEqual((code, json.loads(out)["derived_from"]), (0, "REDME_SHIELD_SECRET"), "without a seed the engines derive the key from the pairing secret")
            self.assertNotIn("shs_made_up", out)

    def test_the_plan_shown_is_the_one_the_rule_server_reported(self):
        for tier, want in (("free", "Active Plan : Free (connected"), ("pro", "Active Plan : Redme Shield Pro ("), ("ultra", "Active Plan : Redme Shield Ultra ("),
                           ("enterprise", "Active Plan : Redme Shield Ultra / Enterprise"), ("starter\x07", "Active Plan : starter"), ("", "Active Plan : not reported by the rule server"),
                           (None, "Active Plan : not reported by the rule server")):
            with tempfile.TemporaryDirectory() as d:
                code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, FakeServer(paired={"brain_tier": tier}))
                self.assertEqual(code, 0, out)
                self.assertIn(want, out, repr(tier))
                self.assertIn("[Redme] Paired with Redme Cloud", out)
                if tier != "pro":
                    self.assertNotIn("Active Plan : Redme Shield Pro", out, "a workspace that has not paid is not called Pro")
                self.assertNotIn("\x07", out)

    def test_expired_session_and_start_failure_write_no_key(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(RuntimeError, "pairing session expired"):
                run(["init", "--no-browser"], d, FakeServer(poll_status=410))
            with self.assertRaisesRegex(RuntimeError, r"redirect, which is not followed \(HTTP 307\)"):
                run(["init", "--no-browser"], d, FakeServer(poll_status=307))
            with self.assertRaisesRegex(RuntimeError, r"Could not start CLI pairing \(HTTP 503\)"):
                run(["init", "--no-browser"], d, FakeServer(start_status=503))
            with self.assertRaisesRegex(RuntimeError, "unexpected answer"):
                run(["init", "--no-browser"], d, FakeServer(start={"device_code": None}))
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                self.assertNotRegex(f.read(), "KEY_ID|SECRET")

    def test_mount_guide_per_framework(self):
        def kind(files):
            with tempfile.TemporaryDirectory() as d:
                for name, body in files.items():
                    with open(os.path.join(d, name), "w") as f:
                        f.write(body)
                return cli.detect_project(d)["kind"]
        self.assertEqual(kind({"requirements.txt": "Django==5.1\n"}), "django")
        self.assertEqual(kind({"manage.py": ""}), "django")
        self.assertEqual(kind({"pyproject.toml": '[project]\ndependencies = ["fastapi>=0.115"]\n'}), "fastapi")
        self.assertEqual(kind({"requirements.txt": "starlette\n"}), "starlette")
        self.assertEqual(kind({}), "asgi")
        self.assertEqual(cli.mount_guide("django")["lines"], ["from redmeshield import ShieldWSGIMiddleware   # asgi.py: ShieldMiddleware", "application = ShieldWSGIMiddleware(get_wsgi_application())"])
        self.assertEqual(cli.mount_guide("fastapi")["lines"], ["from redmeshield import ShieldMiddleware", "app.add_middleware(ShieldMiddleware)"])


class CliDoctor(unittest.TestCase):
    def test_doctor_offline_selftest_and_env_load_note(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".env"), "w") as f:
                f.write(f'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="{SECRET}"\nREDME_SHIELD_SEED="0123456789abcdef0123456789abcdef"\n')
            os.chmod(os.path.join(d, ".env"), 0o600)
            with open(os.path.join(d, ".gitignore"), "w") as f:
                f.write(".env\n")
            code, out = run(["doctor", "--json", "--offline"], d)
            doc = json.loads(out)
            self.assertEqual(code, 0, out)
            self.assertNotIn(SECRET, out)
            self.assertNotIn("0123456789abcdef0123456789abcdef", out)
            by = lambda area: [c for c in doc["checks"] if c["area"] == area]  # noqa: E731
            self.assertTrue(all(c["level"] == "ok" for c in by("self-test")) and len(by("self-test")) == 4)
            self.assertEqual(by("env-load")[0]["level"], "warn")
            self.assertEqual(by("env-load")[0]["fix"], cli.ENV_LOAD_NOTE)
            self.assertGreater(doc["overhead"]["p50Us"], 0)
            os.environ.update({"REDME_SHIELD_KEY_ID": "sk_demo-app_0123456789ab", "REDME_SHIELD_SECRET": SECRET, "REDME_SHIELD_SEED": "0123456789abcdef0123456789abcdef"})
            try:
                code, out = run(["doctor", "--json", "--offline"], d)
                self.assertEqual([c for c in json.loads(out)["checks"] if c["area"] == "env-load"], [])
            finally:
                for k in ("REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED"):
                    del os.environ[k]
            if os.name != "nt":
                os.chmod(os.path.join(d, ".env"), 0o644)
                code, out = run(["doctor", "--json", "--offline"], d)
                self.assertEqual(code, 0, "a readable .env is a warning, not a failure")
                row = [c for c in json.loads(out)["checks"] if c["area"] == "secrets" and "permissions" in c["msg"]][0]
                self.assertEqual(row["level"], "warn")
                self.assertTrue(row["fix"].startswith("chmod 600 .env (or chmod 640 and the application's group"))

    def test_doctor_names_the_quarantine_widening_when_it_is_not_the_default(self):
        d = _tmp_project({"requirements.txt": "flask\n"})
        env_path = os.path.join(d, ".env")

        def rows(value):
            with open(env_path, "w") as f:
                f.write("" if value is None else f"REDME_SHIELD_QUARANTINE_WIDEN={value}\n")
            os.chmod(env_path, 0o600)
            code, out = run(["doctor", "--json", "--offline"], d)
            self.assertEqual(code, 0, out)
            return [c for c in json.loads(out)["checks"] if c["area"] == "quarantine"]
        self.assertEqual(rows(None), [], "nothing is said about the default")
        self.assertEqual(rows("56"), [])
        for value in ("48", "off", " OFF "):
            r = rows(value)
            self.assertEqual([c["level"] for c in r], ["info"], value)
            self.assertIn(f"REDME_SHIELD_QUARANTINE_WIDEN={value.strip().lower()}", r[0]["msg"])
        r = rows("narrow\x1b[2J")
        self.assertEqual([c["level"] for c in r], ["warn"])
        self.assertNotIn("\x1b", r[0]["msg"])
        self.assertIn("default", r[0]["msg"])

    def test_selftest_and_crawlers(self):
        code, out = run(["selftest"], tempfile.gettempdir())
        self.assertEqual(code, 0, out)
        self.assertEqual(out.count("[ ok ]"), 5)
        code, out = run(["crawlers", "check", "66.249.66.1"], tempfile.gettempdir())
        self.assertEqual((code, out), (0, '66.249.66.1: known crawler "googlebot"'))
        code, out = run(["crawlers", "check", "8.8.8.8"], tempfile.gettempdir())
        self.assertEqual(code, 1)
        code, out = run(["crawlers", "list", "--json"], tempfile.gettempdir())
        self.assertEqual(len(json.loads(out)["operators"]), 17)

    def test_crawlers_update_writes_only_lists_the_engine_would_take(self):
        import redmeshield as eng
        with tempfile.TemporaryDirectory() as d:
            good = ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20", "2a0a:f280::/32"]
            fetched = {"format": 1, "updated": "2026-12-14T00:00:00Z", "ops": {"telegram": good, "discord": [f"11.0.{i}.0/24" for i in range(200)]}, "failed": {"meta": "HTTP 503"}}
            code, out = run(["crawlers", "update", "--out", "r.json"], d, extra={"fetch_ranges": lambda: fetched})
            self.assertEqual(code, 0, out)
            with open(os.path.join(d, "r.json")) as f:
                doc = json.load(f)
            self.assertEqual(list(doc["ops"]), ["telegram"])
            self.assertIn("kept     discord", out)
            self.assertIn("kept     meta", out)
            self.assertEqual(eng.Shield(crawlers_file=os.path.join(d, "r.json"), logger=lambda *a, **k: None).stats()["crawlers"]["source"], "file")



def _tmp_project(files=None):
    d = tempfile.mkdtemp(prefix="rms-cli-")
    for name, content in (files or {}).items():
        path = os.path.join(d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(content, bytes) else "w") as f:
            f.write(content)
    return d


@unittest.skipIf(os.name == "nt", "file modes and links")
class EnvFileKeepsWhatItFinds(unittest.TestCase):
    def test_an_existing_env_keeps_its_mode_and_owner_only_a_new_one_is_0600(self):
        d = _tmp_project()
        for mode in (0o644, 0o640, 0o600, 0o664, 0o755):
            p = os.path.join(d, f"m{mode:o}.env")
            with open(p, "w") as f:
                f.write("DATABASE_URL=postgres://u:p@db/x\n")
            os.chmod(p, mode)
            before = os.stat(p)
            state, notes = cli.upsert_env_file(p, {"REDME_SHIELD_SEED": "abc"})
            after = os.stat(p)
            self.assertEqual(state, "written")
            self.assertEqual(stat.S_IMODE(after.st_mode), mode, f"mode {mode:o} is kept")
            self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))
            self.assertEqual(any("can be read by other users on this machine (mode " in n for n in notes), bool(mode & 0o044), f"warning for {mode:o}")
            self.assertFalse(any("mode is now" in n for n in notes))
        self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [])
        fresh = os.path.join(d, "new.env")
        cli.upsert_env_file(fresh, {"REDME_SHIELD_SEED": "abc"})
        self.assertEqual(stat.S_IMODE(os.stat(fresh).st_mode), 0o600)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root: the file belongs to another account")
    def test_run_as_root_an_existing_env_keeps_its_owner_and_the_account_it_belongs_to_still_reads_it(self):
        d = _tmp_project()
        os.chmod(d, 0o755)
        for mode, uid, gid in ((0o644, 10001, 10001), (0o640, 1000, 10001), (0o600, 10001, 10001), (0o644, 0, 0)):
            p = os.path.join(d, f"m{mode:o}-{uid}.env")
            with open(p, "w") as f:
                f.write("DATABASE_URL=postgres://u:p@db/x\nKEEP_ME=1\n")
            os.chown(p, uid, gid)
            os.chmod(p, mode)
            cli.upsert_env_file(p, {"REDME_SHIELD_SEED": "abc"})
            st = os.stat(p)
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid), (mode, uid, gid), "mode, owner and group are kept")
            reader = subprocess.run(["cat", p], user=10001, group=10001, extra_groups=[], capture_output=True, text=True)
            self.assertEqual(reader.returncode == 0, bool(mode & 0o004) or (mode & 0o040 and gid == 10001) or (mode & 0o400 and uid == 10001), f"uid 10001 reads {mode:o} {uid}:{gid}")
            if reader.returncode == 0:
                self.assertIn("KEEP_ME=1", reader.stdout)
        fresh = os.path.join(d, "new.env")
        cli.upsert_env_file(fresh, {"REDME_SHIELD_SEED": "abc"})
        self.assertEqual(stat.S_IMODE(os.stat(fresh).st_mode), 0o600, "only a new file is owner-only")

    def test_where_a_rename_is_not_possible_the_file_is_rewritten_in_place_and_a_hard_link_stays_a_link(self):
        d = _tmp_project({".env": "A=1\n"})
        p = os.path.join(d, ".env")
        os.chmod(p, 0o640)
        inode = os.stat(p).st_ino
        with mock.patch.object(os, "replace", side_effect=OSError(errno.EBUSY, "Device or resource busy")):
            cli.upsert_env_file(p, {"REDME_SHIELD_SEED": "abc"})
        with open(p) as f:
            self.assertEqual(f.read(), 'A=1\n\n# Redme Shield\nREDME_SHIELD_SEED="abc"\n')
        self.assertEqual(os.stat(p).st_ino, inode, "the same file was rewritten")
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)
        self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [])
        other = os.path.join(d, "other-name.env")
        os.link(p, other)
        cli.upsert_env_file(p, {"REDME_SHIELD_URL": "https://redme.ai"})
        with open(other) as a, open(p) as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(os.stat(p).st_nlink, 2)

    # A full disk, as far as one process can make it: a file may not grow beyond a few KB, so a write that extends a
    # file fails with an error (the signal is ignored). Returns the child's output, or None where that cannot be arranged.
    @staticmethod
    def _run_limited(code, env):
        if os.name == "nt" or not os.path.exists("/bin/sh"):
            return None
        r = subprocess.run(["/bin/sh", "-c", 'trap "" XFSZ; ulimit -f 8 || exit 97; exec "$0" "$@"', sys.executable, "-I", "-c", code],
                           env={**os.environ, **env}, capture_output=True, text=True)
        return None if r.returncode == 97 else r.stdout + r.stderr

    @staticmethod
    def _big_env():
        return "APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n" + "".join(f"VAR_{i:04d}=value-{i:04d}\n" for i in range(1500))

    def test_when_the_disk_is_full_the_existing_env_is_left_exactly_as_it_was(self):
        d = _tmp_project({".env": self._big_env()})
        p = os.path.join(d, ".env")
        os.chmod(p, 0o600)
        old = self._big_env()
        code = ("import os, sys; sys.path.insert(0, %r)\nfrom redme_shield import cli\n"
                "try:\n    cli.upsert_env_file(os.environ['RMS_FILE'], {'REDME_SHIELD_SEED': 'abc'}); print('written')\n"
                "except OSError:\n    print('failed')\n") % os.path.join(HERE, "..", "python")
        out = self._run_limited(code, {"RMS_FILE": p})
        if out is None:
            self.skipTest("file size limits cannot be set here")
        self.assertEqual(out.strip(), "failed")
        with open(p) as f:
            self.assertEqual(f.read(), old, "nothing the file held was lost")
        self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [], "no temporary file left behind")

    def test_rewriting_in_place_puts_the_old_bytes_back_when_the_new_ones_do_not_fit_and_cuts_nothing_first(self):
        d = _tmp_project({".env": self._big_env()})
        p = os.path.join(d, ".env")
        old = self._big_env()
        new = "APP_KEY=base64:changed\n" + old[old.index("\n") + 1:] + '# Redme Shield\nREDME_SHIELD_SEED="x"\n'
        with open(os.path.join(d, "new"), "w") as f:
            f.write(new)
        # The in-place write itself, under a file size limit: a line changes in the middle (bytes are overwritten before the
        # write fails where the file has to grow), or lines are only added at the end.
        code = ("import os, sys; sys.path.insert(0, %r)\nfrom redme_shield import cli\n"
                "try:\n    cli._eng._cli_rewrite_in_place(os.environ['RMS_FILE'], open(os.environ['RMS_NEW'], 'rb').read()); print('written')\n"
                "except OSError:\n    print('failed')\n") % os.path.join(HERE, "..", "python")
        for name, text in (("a line in the middle changes", new), ("lines added at the end", old + "NEW_VAR=value\n" * 200)):
            with open(p, "w") as f:
                f.write(old)
            with open(os.path.join(d, "new"), "w") as f:
                f.write(text)
            out = self._run_limited(code, {"RMS_FILE": p, "RMS_NEW": os.path.join(d, "new")})
            if out is None:
                self.skipTest("file size limits cannot be set here")
            self.assertEqual(out.strip(), "failed", name)
            with open(p) as f:
                self.assertEqual(f.read(), old, name + ": the file holds what it held")
        # Without a limit, with the rename failing: grown, shortened and edited in the middle, the same file with the new content.
        os.chmod(p, 0o640)
        inode = os.stat(p).st_ino
        with mock.patch.object(os, "replace", side_effect=OSError(errno.EBUSY, "Device or resource busy")):
            for body in (new, "short\n", old + "more\n", old[:5000] + "X" + old[5001:], ""):
                cli._eng._cli_replace_file(p, body.encode())
                with open(p) as f:
                    self.assertEqual(f.read(), body)
                self.assertEqual(os.stat(p).st_ino, inode, "the same file")
                self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)

    def test_a_temporary_file_that_cannot_be_created_because_the_name_is_too_long_leaves_the_existing_file_alone(self):
        d = tempfile.mkdtemp(prefix="rms-cli-")
        p = os.path.join(d, ".env-" + "x" * 245)
        try:
            with open(p, "w") as f:
                f.write("A=1\nB=2\n")
        except OSError:
            self.skipTest("this file system does not take a 250-character name")
        with self.assertRaises(OSError):
            cli._eng._cli_replace_file(p, b"A=1\nB=2\nC=3\n")
        with open(p) as f:
            self.assertEqual(f.read(), "A=1\nB=2\n", "the file was not touched, in place or otherwise")
        self.assertEqual(os.listdir(d), [os.path.basename(p)])

    def test_a_temporary_file_that_cannot_be_written_leaves_the_existing_file_alone(self):
        d = _tmp_project({".env": "A=1\nB=2\n"})
        p = os.path.join(d, ".env")
        real_open = os.open
        cuts = []
        real_truncate = os.ftruncate

        def fake_open(path, *a, **k):
            if ".tmp." in str(path):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, *a, **k)

        with mock.patch.object(os, "open", side_effect=fake_open), mock.patch.object(os, "ftruncate", side_effect=lambda fd, n: (cuts.append(n), real_truncate(fd, n))[1]):
            with self.assertRaises(OSError):
                cli.upsert_env_file(p, {"REDME_SHIELD_SEED": "abc"})
        with open(p) as f:
            self.assertEqual(f.read(), "A=1\nB=2\n")
        self.assertEqual(cuts, [], "the file was never cut")
        self.assertEqual(os.listdir(d), [".env"])

    def test_a_link_is_never_followed_and_what_is_not_a_regular_file_is_refused_before_anything_is_issued(self):
        d = _tmp_project({"shared.env": "OTHER=1\n"})
        os.symlink(os.path.join(d, "shared.env"), os.path.join(d, ".env"))
        self.assertEqual(cli._eng._cli_check_env_writable(os.path.join(d, ".env")), ("symlink", ""))
        self.assertEqual(cli.upsert_env_file(os.path.join(d, ".env"), {"REDME_SHIELD_SEED": "x"})[0], "symlink")
        with self.assertRaises(OSError):
            cli._eng._cli_replace_file(os.path.join(d, ".env"), b"x")
        with open(os.path.join(d, "shared.env")) as f:
            self.assertEqual(f.read(), "OTHER=1\n")
        os.makedirs(os.path.join(d, "sub", ".env"))
        self.assertEqual(cli._eng._cli_check_env_writable(os.path.join(d, "sub", ".env")), ("refused", "not a regular file"))
        self.assertEqual(cli._eng._cli_check_env_writable(os.path.join(d, "fresh.env")), ("ok", ""))
        if os.getuid() != 0:
            os.mkdir(os.path.join(d, "ro"))
            os.chmod(os.path.join(d, "ro"), 0o555)
            self.assertEqual(cli._eng._cli_check_env_writable(os.path.join(d, "ro", ".env")), ("refused", "cannot be written"))
            with open(os.path.join(d, "unreadable.env"), "w") as f:
                f.write("A=1\n")
            os.chmod(os.path.join(d, "unreadable.env"), 0o200)
            self.assertEqual(cli._eng._cli_check_env_writable(os.path.join(d, "unreadable.env")), ("refused", "cannot be read"))
            os.chmod(os.path.join(d, "ro"), 0o755)

    @unittest.skipIf(os.name != "posix", "links and modes")
    def test_a_link_put_in_the_place_of_the_temporary_file_is_neither_followed_nor_renamed_over_env(self):
        d = _tmp_project({"victim.txt": "precious\n", ".env": "A=1\n"})
        victim, env = os.path.join(d, "victim.txt"), os.path.join(d, ".env")
        os.chmod(victim, 0o600)
        os.chmod(env, 0o644)
        real_open = os.open

        def open_then_swap(path, *a, **k):
            fd = real_open(path, *a, **k)
            if ".tmp." in str(path):  # the name is given to something else the moment after it was made
                os.unlink(path)
                os.symlink(victim, path)
            return fd

        with mock.patch.object(os, "open", side_effect=open_then_swap):
            with self.assertRaises(OSError):
                cli._eng._cli_replace_file(env, b"A=1\nREDME_SHIELD_SEED=abc\n")
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o600, "the mode of what the link points to was changed")
        with open(victim) as f:
            self.assertEqual(f.read(), "precious\n", "what the link points to was written")
        self.assertTrue(stat.S_ISREG(os.lstat(env).st_mode), ".env is no longer a regular file")
        with open(env) as f:
            self.assertEqual(f.read(), "A=1\n", ".env was changed")
        self.assertEqual(sorted(os.listdir(d)), [".env", "victim.txt"], "nothing left behind")

    @unittest.skipIf(os.name != "posix", "links")
    def test_a_link_put_at_env_just_before_the_rename_is_replaced_and_never_written_through(self):
        d = _tmp_project({"victim.txt": "precious\n", ".env": "A=1\n"})
        victim, env = os.path.join(d, "victim.txt"), os.path.join(d, ".env")
        real_replace = os.replace

        def swap_then_replace(src, dst, *a, **k):
            os.unlink(dst)
            os.symlink(victim, dst)
            return real_replace(src, dst, *a, **k)

        with mock.patch.object(os, "replace", side_effect=swap_then_replace):
            cli._eng._cli_replace_file(env, b"A=1\nREDME_SHIELD_SEED=abc\n")
        with open(victim) as f:
            self.assertEqual(f.read(), "precious\n", "what the link pointed to was written")
        self.assertTrue(stat.S_ISREG(os.lstat(env).st_mode), ".env is still a link")

    @unittest.skipIf(not hasattr(os, "mkfifo"), "pipes")
    def test_a_pipe_or_a_link_where_a_file_is_read_is_refused_without_waiting_and_a_file_that_changed_is_not_written(self):
        d = _tmp_project({"real.txt": "A=1\n", "other.txt": "B=2\n"})
        fifo, link, real = os.path.join(d, "pipe.env"), os.path.join(d, "link.env"), os.path.join(d, "real.txt")
        os.mkfifo(fifo)
        os.symlink(real, link)
        for path in (fifo, link):
            with self.assertRaises(OSError):
                cli._eng._cli_read_regular(path)
            self.assertIsNone(cli._read_small(path))
        self.assertEqual(cli._eng._cli_read_regular(link, True)[0], b"A=1\n", "a link may be read where the caller says so")
        self.assertEqual(cli._eng._cli_read_regular(real)[0], b"A=1\n")
        with self.assertRaises(OSError):
            cli._eng._cli_read_regular(real, False, 2)
        # A name that now leads to another file than the one that was looked at is not written.
        looked_at = os.stat(os.path.join(d, "other.txt"))
        with self.assertRaises(OSError):
            cli._eng._cli_rewrite_in_place(real, b"changed\n", looked_at)
        with open(real) as f:
            self.assertEqual(f.read(), "A=1\n")
        with self.assertRaises(OSError):
            cli._eng._cli_rewrite_in_place(fifo, b"x")
        with self.assertRaises(OSError):
            cli._eng._cli_rewrite_in_place(link, b"x")
        with open(real) as f:
            self.assertEqual(f.read(), "A=1\n")
        # The settings of a folder whose .env is a pipe or a link are those of no file at all.
        os.rename(fifo, os.path.join(d, ".env"))
        self.assertEqual(cli._read_settings(d)[1], None)

    def test_init_checks_env_before_it_starts_pairing(self):
        link = _tmp_project({"shared.env": "OTHER=1\n", "requirements.txt": "flask\n"})
        folder = _tmp_project({"requirements.txt": "flask\n"})
        os.symlink(os.path.join(link, "shared.env"), os.path.join(link, ".env"))
        os.mkdir(os.path.join(folder, ".env"))

        class Never:
            def open(self, *a, **k):
                raise AssertionError("no call before the check")
        code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], link, Never())
        self.assertEqual(code, 1)
        self.assertIn(cli.SYMLINK_NOTE, out)
        self.assertIn("Pairing was not started: a key would have nowhere to go.", out)
        code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], folder, Never())
        self.assertEqual(code, 1)
        self.assertIn(".env cannot be updated here (not a regular file). Pairing was not started, so no key was issued.", out)
        code, out = run(["init", "--offline"], link, Never())
        self.assertEqual(code, 0)
        self.assertIn("REDME_SHIELD_SEED: 32+ random characters", out)


class PairingAnswers(unittest.TestCase):
    def test_a_key_that_is_not_in_the_servers_own_shape_is_not_written_and_a_failed_write_says_so(self):
        d = _tmp_project({"requirements.txt": "flask\n"})
        for paired in ({"key_id": "sk_demo-app_0123456789ab\x1b[2J"}, {"key_id": "sk_x\nINJECTED=1"}, {"secret": "shs_short"}, {"secret": "shs_" + "x" * 300}, {"secret": "shs_PAIRINGSECRET$(touch x)00"}):
            with self.assertRaisesRegex(RuntimeError, "key in a format this release does not accept, so nothing was written"):
                run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, FakeServer(paired=paired))
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                self.assertNotRegex(f.read(), "KEY_ID|SECRET", paired)
        valid = cli._eng._cli_valid_paired_key
        for pair in (("sk_demo-app_0123456789ab", SECRET), ("abcd", "a" * 16), ("A_b-C_1234", "Z" * 256)):
            self.assertTrue(valid(*pair), pair)
        for pair in (("", SECRET), ("sk a", SECRET), ("sk_demo-app_0123456789ab", "short"), ("sk_demo-app_0123456789ab", "a" * 257), (1, SECRET), ("sk_demo-app_0123456789ab", None)):
            self.assertFalse(valid(*pair), pair)
        if os.name != "nt" and os.getuid() != 0:
            # The folder and the file become read-only between the check and the write.
            class Locking(FakeServer):
                def open(self, req, timeout=None):
                    if req.full_url.endswith("/poll") and self.polls == 1:
                        os.chmod(os.path.join(d, ".env"), 0o400)
                        os.chmod(d, 0o555)
                    return super().open(req, timeout)
            try:
                with self.assertRaises(RuntimeError) as cm:
                    run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, Locking())
            finally:
                os.chmod(d, 0o755)
                os.chmod(os.path.join(d, ".env"), 0o600)
            self.assertEqual(str(cm.exception), "Could not write .env; the new key was not stored. Create a key in the console and set it yourself.")
            self.assertNotIn(SECRET, str(cm.exception))

    def test_the_approval_address_is_opened_only_on_the_pairing_servers_own_origin(self):
        same = cli._eng._cli_same_origin_address
        self.assertEqual(same("https://redme.ai/shield/cli?code=A", "https://redme.ai"), "https://redme.ai/shield/cli?code=A")
        self.assertEqual(same("http://127.0.0.1:8787/x", "http://127.0.0.1:8787"), "http://127.0.0.1:8787/x")
        for bad in ("https://evil.example/x", "https://redme.ai.evil.example/x", "http://redme.ai/x", "https://redme.ai:8443/x", "https://u:p@redme.ai/x",
                    "https://redme.ai/x y", "https://redme.ai/\x1b[2J", "https://redme.ai/\u00e9", "javascript:alert(1)", "file:///etc/passwd", "", None, "https://redme.ai/" + "a" * 2100):
            self.assertEqual(same(bad, "https://redme.ai"), "", str(bad)[:40])
        d = _tmp_project({"requirements.txt": "flask\n"})
        for authorize_url, want in (("http://127.0.0.1:8787/shield/cli?code=A", 1), ("https://evil.example/phish", 0), ("http://127.0.0.1:9999/x", 0)):
            opened = []
            code, out = run(["init", "--url", "http://127.0.0.1:8787"], d, FakeServer(start={"authorize_url": authorize_url}), {"open_browser": lambda u: opened.append(u) or True})
            self.assertEqual(code, 0, out)
            self.assertEqual(len(opened), want, authorize_url)
            if not want:
                self.assertIn("The approval address is not on http://127.0.0.1:8787, so your browser was not opened. Open it only if you trust it.", out)
            self.assertIn(f"Authorization URL : {authorize_url}", out)

    def test_what_the_server_says_about_time_is_a_number_of_seconds_in_a_sane_range(self):
        sec = cli._eng._cli_seconds
        self.assertEqual(sec(60, 600), 60)
        self.assertEqual(sec("45", 600), 45)
        for v in (None, "abc", "", 0, -5, float("nan"), float("inf"), {}, [], True):
            self.assertEqual(sec(v, 7), 7, repr(v))
        self.assertEqual(sec(1e9, 600), 1800)
        self.assertEqual(sec(1e9, 2, 60), 60)

    def test_windows_opens_the_browser_by_absolute_path(self):
        cmd = cli._eng._cli_browser_command
        self.assertEqual(cmd("win32", "https://redme.ai/x", {"SystemRoot": "D:\\Windows"}), ["D:\\Windows\\System32\\rundll32.exe", "url.dll,FileProtocolHandler", "https://redme.ai/x"])
        self.assertEqual(cmd("win32", "u", {"windir": "E:\\WIN\\"})[0], "E:\\WIN\\System32\\rundll32.exe")
        self.assertEqual(cmd("win32", "u", {})[0], "C:\\Windows\\System32\\rundll32.exe")
        self.assertEqual(cmd("darwin", "u")[0], "/usr/bin/open")
        self.assertEqual(cmd("linux", "u")[0], "xdg-open")


class _Listing:
    """The rule server, as far as doctor asks: one GET /v1/lists."""

    def __init__(self):
        self.urls = []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        return _Resp(200, {"ip": [], "cidr": []}, {"date": "Mon, 14 Dec 2026 00:00:00 GMT"})


class DoctorOnline(unittest.TestCase):
    KEY = {"REDME_SHIELD_KEY_ID": "sk_demo-app_0123456789ab", "REDME_SHIELD_SECRET": "shs_ENV_SECRET_0123456789"}
    FILE_KEY = 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_FILE_SECRET_0123456789"\n'

    def check(self, d, env=None, extra=()):
        srv = _Listing()
        with mock.patch.dict(os.environ, env or {}):
            code, out = run(["doctor", "--json", *extra], d, srv)
        return srv.urls, json.loads(out)

    def test_a_key_goes_only_to_an_address_set_in_the_same_place_as_the_key(self):
        d = _tmp_project({"requirements.txt": "flask\n"})
        env_path = os.path.join(d, ".env")

        def write(text):
            with open(env_path, "w") as f:
                f.write(text)
            os.chmod(env_path, 0o600)
        write('REDME_SHIELD_URL="https://collector.example"\n')
        urls, doc = self.check(d, self.KEY)
        self.assertEqual(urls, ["https://redme.ai/v1/lists"])
        row = [c for c in doc["checks"] if c["area"] == "cloud" and c["level"] == "warn"][0]
        self.assertEqual(row["msg"], "REDME_SHIELD_URL is set in .env, but the key is in the environment: this check used https://redme.ai. A key is only sent to an address that is set in the same place as the key.")
        urls, doc = self.check(d, {**self.KEY, "REDME_SHIELD_URL": "https://api.example.org/"})
        self.assertEqual(urls, ["https://api.example.org/v1/lists"])
        self.assertFalse([c for c in doc["checks"] if c["area"] == "cloud" and c["level"] == "warn"])
        write(f'REDME_SHIELD_URL="https://own.example.com"\n{self.FILE_KEY}')
        self.assertEqual(self.check(d)[0], ["https://own.example.com/v1/lists"])
        write(self.FILE_KEY)
        urls, doc = self.check(d, {"REDME_SHIELD_URL": "https://api.example.org"})
        self.assertEqual(urls, ["https://redme.ai/v1/lists"])
        self.assertRegex([c for c in doc["checks"] if c["area"] == "cloud" and c["level"] == "warn"][0]["msg"], r"^REDME_SHIELD_URL is set in environment, but the key is in the \.env file: this check used https://redme\.ai\.")
        self.assertEqual(self.check(d, self.KEY, ["--url", "https://chosen.example"])[0], ["https://chosen.example/v1/lists"])
        for bad in ("http://collector.example", "https://user:pw@collector.example", "ftp://x"):
            write(f'REDME_SHIELD_URL="{bad}"\n{self.FILE_KEY}')
            urls, doc = self.check(d)
            self.assertEqual(urls, [], bad)
            self.assertRegex([c for c in doc["checks"] if c["area"] == "cloud"][0]["msg"], r"^Rule server address refused: The server URL .* Nothing was sent\.$")

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_env_values_are_shown_without_control_characters_export_lines_are_read_and_init_does_not_make_doctor_fail(self):
        d = _tmp_project({"requirements.txt": "flask\n"})
        env_path = os.path.join(d, ".env")
        with open(env_path, "w") as f:
            f.write('REDME_SHIELD_CLIENT_IP_HEADER=x\x1b]0;T\x07y\nREDME_SHIELD_TRUST_PROXY_HOPS=3\x1b[2J\nREDME_SHIELD_CRAWLER_DOMAINS=bad\x1b[2J.co.uk\nREDME_SHIELD_MODE=obs\x1b[2Jerve\nREDME_SHIELD_MIRAGE=dec\x07eive\nexport REDME_SHIELD_SEED="0123456789abcdef0123456789abcdef"\n')
        os.chmod(env_path, 0o600)
        code, out = run(["doctor", "--offline"], d)
        self.assertNotRegex(out, "[\x00-\x08\x0b-\x1f]")
        code, out = run(["doctor", "--json", "--offline"], d)
        doc = json.loads(out)
        self.assertEqual([c for c in doc["checks"] if c["area"] == "seed"][0]["level"], "ok", "export REDME_SHIELD_SEED=... is read")
        self.assertTrue(any(c["area"] == "client-ip" and "header=x]0;Ty)" in c["msg"] for c in doc["checks"]))
        self.assertTrue(any(c["area"] == "mode" and c["msg"] == "mode=obs[2jerve, mirage=deceive" for c in doc["checks"]), "mode and mirage are shown without control characters")
        with open(env_path, "w") as f:
            f.write("DATABASE_URL=postgres://u:p@db/x\n")
        os.chmod(env_path, 0o644)
        run(["init", "--offline"], d)
        self.assertEqual(stat.S_IMODE(os.stat(env_path).st_mode), 0o644)
        code, out = run(["doctor", "--json", "--offline"], d)
        self.assertEqual(code, 0)
        self.assertEqual([c for c in json.loads(out)["checks"] if c["area"] == "secrets" and "permissions" in c["msg"]][0]["level"], "warn")


class EngineOfThePackage(unittest.TestCase):
    """`python -m` puts the current folder first on the import path: a copy named redmeshield.py there is not the engine
    that was installed with the package."""

    ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

    def clean_env(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("REDME_SHIELD_")}
        env["PYTHONPATH"] = os.path.join(self.ROOT, "python")
        env.pop("PYTHONSAFEPATH", None)
        return env

    def test_the_command_runs_the_engine_of_the_package_not_a_copy_in_the_current_folder(self):
        marker = os.path.join(tempfile.mkdtemp(prefix="rms-marker-"), "ran")
        d = _tmp_project({"redmeshield.py": f'import pathlib\npathlib.Path({marker!r}).write_text("copy ran")\nSDK_VERSION = "7.7.7"\n'})
        for args in (["--version"], ["selftest"], ["doctor", "--offline", "--json"]):
            r = subprocess.run([sys.executable, "-m", "redme_shield", *args], cwd=d, env=self.clean_env(), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
            self.assertFalse(os.path.exists(marker), f"the copy was run by {args}: {r.stdout}{r.stderr}")
            self.assertIn(cli.VERSION, r.stdout, args)
            if args[0] == "doctor":
                self.assertIn("Engine " + cli.VERSION + " (pip package)", r.stdout)
                self.assertIn("A copy of the engine (version 7.7.7) sits in this folder", r.stdout)
            else:
                self.assertNotIn("7.7.7", r.stdout, args)
        r = subprocess.run([sys.executable, "-c", "import redme_shield, redmeshield; print(redmeshield.__file__)"], cwd=d, env=self.clean_env(), capture_output=True, text=True, timeout=120)
        self.assertEqual(os.path.realpath(r.stdout.strip()), os.path.realpath(os.path.join(self.ROOT, "python", "redmeshield.py")))

    def test_doctor_says_when_a_copy_is_in_the_folder(self):
        with open(os.path.join(self.ROOT, "python", "redmeshield.py"), encoding="utf-8") as f:
            current = f.read()
        old = current.replace(f'SDK_VERSION = "{cli.VERSION}"', 'SDK_VERSION = "6.2.0"')
        for text, same in ((old, False), (current, True)):
            d = _tmp_project({"redmeshield.py": text})
            code, out = run(["doctor", "--json", "--offline"], d)
            rows = [c for c in json.loads(out)["checks"] if c["area"] == "install"]
            self.assertEqual(len(rows), 2, rows)
            self.assertEqual(rows[0]["msg"], f"Engine {cli.VERSION} (pip package)")
            want = f"A copy of the engine (version {'6.2.0' if not same else cli.VERSION}) sits in this folder as redmeshield.py{' (identical to the installed package)' if same else ''}: an application started here can import that copy instead of the installed package ({cli.VERSION})."
            self.assertEqual((rows[1]["level"], rows[1]["msg"]), ("warn", want))
        d = _tmp_project()
        rows = [c for c in json.loads(run(["doctor", "--json", "--offline"], d)[1])["checks"] if c["area"] == "install"]
        self.assertEqual(len(rows), 1)


class SingleFileInit(unittest.TestCase):
    """`python3 redmeshield.py init` (the file copied into a project): the same rules as the command line."""

    def init(self, d, argv, server=None):
        import redmeshield as eng
        out = io.StringIO()
        now = [0.0]
        cwd = os.getcwd()
        os.chdir(d)
        try:
            with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {}, clear=False):
                for k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
                    del os.environ[k]
                code = eng._cli_init(argv, opener=server, sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0], open_browser=lambda u: False)
        finally:
            os.chdir(cwd)
        return code, out.getvalue()

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_pairs_with_the_same_rules(self):
        d = _tmp_project({".env": "KEEP_ME=1\n", ".gitignore": ".env\n"})
        os.chmod(os.path.join(d, ".env"), 0o640)
        srv = FakeServer()
        code, out = self.init(d, ["--no-browser", "--url", "http://127.0.0.1:8787"], srv)
        self.assertEqual(code, 0, out)
        with open(os.path.join(d, ".env"), encoding="utf-8") as f:
            env = f.read()
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, ".env")).st_mode), 0o640, "an existing .env keeps its mode")
        self.assertTrue(env.startswith("KEEP_ME=1\n"))
        self.assertIn(f'REDME_SHIELD_SECRET="{SECRET}"', env)
        self.assertIn('REDME_SHIELD_URL="http://127.0.0.1:8787"', env)
        for secret in (SECRET, SECRET[:8], POLL):
            self.assertNotIn(secret, out)
        self.assertNotRegex(out, "[\x00-\x08\x0b-\x1f]")
        self.assertEqual(srv.calls[0]["body"]["stack"], "python")

    def test_https_only_control_characters_and_odd_keys(self):
        d = _tmp_project()
        with self.assertRaisesRegex(ValueError, "must start with https"):
            self.init(d, ["--no-browser", "--url", "http://127.0.0.2:8788"], FakeServer())
        with self.assertRaisesRegex(ValueError, "must not contain credentials"):
            self.init(d, ["--no-browser", "--url", "https://user:pw@redme.ai"], FakeServer())
        code, out = self.init(d, ["--no-browser", "--url", "http://127.0.0.1:8787"], FakeServer(start={"user_code": "AB\x1b]0;T\x07CD", "authorize_url": "http://127.0.0.1:8787/x\x1b[2J"}, paired={"brain_tier": "x\x07"}))
        self.assertEqual(code, 0, out)
        self.assertNotRegex(out, "[\x00-\x08\x0b-\x1f]")
        self.assertIn("Verification Code : AB]0;TCD", out)
        with self.assertRaisesRegex(RuntimeError, "format this release does not accept"):
            self.init(d, ["--no-browser", "--url", "http://127.0.0.1:8787"], FakeServer(paired={"key_id": "sk_x\x1b[2J0123456789"}))
        with self.assertRaisesRegex(RuntimeError, "Could not start CLI pairing \\(HTTP 503\\)"):
            self.init(d, ["--no-browser", "--url", "http://127.0.0.1:8787"], FakeServer(start_status=503))
        with self.assertRaisesRegex(RuntimeError, "redirect, which is not followed \\(HTTP 307\\)"):
            self.init(d, ["--no-browser", "--url", "http://127.0.0.1:8787"], FakeServer(poll_status=307))

    @unittest.skipIf(os.name == "nt", "links")
    def test_a_link_or_a_folder_stops_before_pairing_starts(self):
        link = _tmp_project({"shared.env": "OTHER=1\n"})
        os.symlink(os.path.join(link, "shared.env"), os.path.join(link, ".env"))
        folder = _tmp_project()
        os.mkdir(os.path.join(folder, ".env"))

        class Never:
            def open(self, *a, **k):
                raise AssertionError("no call before the check")
        code, out = self.init(link, ["--no-browser", "--url", "http://127.0.0.1:8787"], Never())
        self.assertEqual(code, 1)
        self.assertIn("Pairing was not started", out)
        code, out = self.init(folder, ["--no-browser", "--url", "http://127.0.0.1:8787"], Never())
        self.assertEqual(code, 1)
        self.assertIn(".env cannot be updated here (not a regular file)", out)
        with open(os.path.join(link, "shared.env")) as f:
            self.assertEqual(f.read(), "OTHER=1\n")

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_offline_keeps_the_mode_and_warns(self):
        d = _tmp_project({".env": "A=1\n"})
        os.chmod(os.path.join(d, ".env"), 0o644)
        code, out = self.init(d, ["--offline"])
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, ".env")).st_mode), 0o644)
        self.assertIn("(mode 644); its mode was left as it was. Consider chmod 600 .env.", out)


ROOT = os.path.join(HERE, "..")
with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as _f:
    PKG_VERSION = re.search(r'^version = "([0-9.]+)"$', _f.read(), re.M).group(1)


class CliEntry(unittest.TestCase):
    """The first words of the command line: version, help, no command, something that is not a command. Nothing is
    written, no connection is made, no program is started, no browser is opened."""

    def check(self, c, code, out, err, label):
        out = out.replace("\r\n", "\n")
        if c["result"] == "version":
            self.assertEqual((code, out, err), (0, PKG_VERSION + "\n", ""), label)
        elif c["result"] == "help":
            self.assertEqual(code, 0, label)
            self.assertTrue(out.startswith(f"Redme Shield CLI v{PKG_VERSION} \u2014 {cli.TAGLINE}\n"), label)
            self.assertEqual(err, "", label)
        else:
            self.assertEqual((code, out), (2, ""), label)
            self.assertEqual(err, f"{c['msg']} Run `python -m redme_shield --help`.\n", label)

    def test_in_process_nothing_is_written_or_called(self):
        boom = mock.Mock(side_effect=AssertionError("must not be called"))
        with tempfile.TemporaryDirectory() as d:
            for c in V["entry"]:
                out, err = io.StringIO(), io.StringIO()
                hooks = {"out": lambda line="": out.write(f"{line}\n"), "err": lambda line: err.write(f"{line}\n"), "write": boom, "opener": boom, "open_browser": boom,
                         "fetch_ranges": boom, "sleep": boom}
                with mock.patch("socket.socket.connect", boom), mock.patch("socket.getaddrinfo", boom), mock.patch("subprocess.Popen", boom), mock.patch("webbrowser.open", boom):
                    code = cli.run(c["args"], d, hooks)
                self.check(c, code, out.getvalue(), err.getvalue(), json.dumps(c["args"]))
                self.assertEqual(os.listdir(d), [], f"{c['args']}: nothing is written")
            boom.assert_not_called()

    def test_real_process_with_every_connection_lookup_and_child_process_recorded(self):
        with tempfile.TemporaryDirectory() as root:
            work = os.path.join(root, "work")
            os.mkdir(work)
            trace = os.path.join(root, "trace.log")
            hook = os.path.join(root, "hook")
            os.mkdir(hook)
            with open(os.path.join(hook, "sitecustomize.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import os, socket, subprocess, webbrowser\n"
                    "def _wrap(owner, name):\n"
                    "    real = getattr(owner, name)\n"
                    "    def hooked(*a, **k):\n"
                    "        with open(os.environ['RMS_TRACE'], 'a') as t:\n"
                    "            t.write(name + '\\n')\n"
                    "        return real(*a, **k)\n"
                    "    setattr(owner, name, hooked)\n"
                    "_wrap(socket.socket, 'connect'); _wrap(socket, 'getaddrinfo'); _wrap(subprocess, 'Popen'); _wrap(webbrowser, 'open')\n"
                )
            env = {k: v for k, v in os.environ.items() if not k.startswith("REDME_SHIELD_") and k != "CI"}
            env.update({"RMS_TRACE": trace, "PYTHONPATH": os.pathsep.join([hook, os.path.join(ROOT, "python")])})
            for c in V["entry"]:
                r = subprocess.run([sys.executable, "-B", "-m", "redme_shield"] + c["args"], cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL, timeout=60)
                self.check(c, r.returncode, r.stdout, r.stderr, json.dumps(c["args"]))
                self.assertEqual(os.listdir(work), [], f"{c['args']}: nothing is written")
                self.assertFalse(os.path.exists(trace), f"{c['args']}: no connection, lookup or child process")
            # Control: the recording works (a name lookup for this machine's own name needs no network).
            r = subprocess.run([sys.executable, "-B", "-c", "import socket; socket.getaddrinfo('localhost', None)"], cwd=work, env=env, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(trace, encoding="utf-8") as f:
                self.assertIn("getaddrinfo", f.read())

    def test_the_version_is_the_same_everywhere(self):
        import redme_shield
        import redmeshield
        self.assertEqual(redmeshield.__version__, PKG_VERSION)
        self.assertEqual(redmeshield.SDK_VERSION, PKG_VERSION)
        self.assertEqual(redme_shield.__version__, PKG_VERSION)
        self.assertEqual(cli.VERSION, PKG_VERSION)
        self.assertEqual(redmeshield.VERSION, "6-oss", "the family tag in the payloads does not change")


class DoctorNotes(unittest.TestCase):
    KEY = 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_FILE_SECRET_0123456789"\n'

    def test_a_response_signature_that_is_not_ascii_is_an_invalid_signature(self):
        class Srv:
            def __init__(self, sig):
                self.sig = sig

            def open(self, req, timeout=None):
                return _Resp(200, {"ip": [], "cidr": []}, {"x-shield-resp-sig": self.sig})

        d = _tmp_project({".env": self.KEY})
        os.chmod(os.path.join(d, ".env"), 0o600)
        for sig in ("é" * 64, "0" * 63 + " ", "0" * 64):
            code, out = run(["doctor", "--json"], d, Srv(sig))
            rows = [c for c in json.loads(out)["checks"] if c["area"] == "rule-signature"]
            self.assertEqual([(c["level"], c["msg"]) for c in rows], [("fail", "Rule update carries an INVALID response signature.")], repr(sig))
            self.assertEqual(code, 1)

    def test_a_wsgi_project_with_a_declared_client_header_is_told_about_underscores(self):
        def rows(files, env=None):
            d = _tmp_project(files)
            with mock.patch.dict(os.environ, env or {}):
                code, out = run(["doctor", "--json", "--offline"], d)
            return [c for c in json.loads(out)["checks"] if c["area"] == "wsgi"]

        for files in ({"requirements.txt": "flask\n"}, {"manage.py": ""}, {}):
            for env in ({"REDME_SHIELD_CLIENT_IP_HEADER": "x-real-ip"}, {"REDME_SHIELD_TRUST_PROXY_HOPS": "1"}):
                got = rows(files, env)
                self.assertEqual(len(got), 1, f"{files} {env}")
                self.assertEqual(got[0]["level"], "info")
                self.assertIn("X_Forwarded_For cannot be told from X-Forwarded-For", got[0]["msg"])
                self.assertIn("underscore", got[0]["fix"])
        self.assertEqual(rows({"requirements.txt": "flask\n"}), [], "nothing declared: nothing to say")
        self.assertEqual(rows({"requirements.txt": "flask\n"}, {"REDME_SHIELD_TRUSTED_PROXIES": "private"}), [])
        self.assertEqual(rows({"requirements.txt": "fastapi\n"}, {"REDME_SHIELD_CLIENT_IP_HEADER": "x-real-ip"}), [], "an ASGI project")


if __name__ == "__main__":
    unittest.main()
