"""`python -m redme_shield`: the Python command line. No network and no socket: the opener, the clock and the browser
are replaced. tests/cli_vectors.json is shared with the Node.js and Go command-line tests."""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.error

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
                    self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600, f"mode of case {i}")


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
            srv = FakeServer(paired={"url": "https://evil.example", "key_id": "sk_demo-app_0123456789ab\x1b[2J", "brain_tier": "ultra\x07"}, start={"user_code": "AB\x1b[31mCD"})
            code, out = run(["init", "--no-browser", "--url", "http://127.0.0.1:8787"], d, srv)
            self.assertEqual(code, 0, out)
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                self.assertRegex(f.read(), r'(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$')
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\x07", out)
            self.assertIn("Verification Code : AB[31mCD", out)
            self.assertIn("Active Plan : Redme Shield Ultra", out)

    def test_expired_session_and_start_failure_write_no_key(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(RuntimeError, "pairing session expired"):
                run(["init", "--no-browser"], d, FakeServer(poll_status=410))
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
                self.assertEqual(code, 1)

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


if __name__ == "__main__":
    unittest.main()
