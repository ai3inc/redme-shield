"""signup_risk(): what an application can ask about a registration (Python). Pure in-process. tests/signup_vectors.json
is shared with the Node.js, Go, PHP and Ruby tests."""
import contextlib
import io
import json
import os
import random
import sys
import threading
import time
import unittest
from unittest import mock

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]
os.environ["REDME_SHIELD_QUIET"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import redmeshield as rs  # noqa: E402
from redmeshield import Shield  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "signup_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
NOW = V["now"]
NONE = {"level": "none", "reasons": []}


class TestSignupRisk(unittest.TestCase):
    def test_shared_vectors(self):
        for sc in V["scenarios"]:
            s = Shield(seed="unit-test-seed-0123456789abcdef")
            for i, st in enumerate(sc["steps"]):
                got = s.signup_risk(now=NOW + st.get("dt", 0), **{k: st[k] for k in ("email", "name", "org", "ip") if k in st})
                self.assertEqual(got, st["want"], f"{sc['name']} [{i}]")

    def test_odd_input_never_raises_and_is_bounded(self):
        s = Shield()

        class Hostile:
            def __str__(self):
                raise RuntimeError("no")
        big = ("a1" * 500_000, "1" * 1_000_000, "A" * 1_000_000, "aB" * 500_000, "@" * 1_000_000, "\x00" * 1_000_000, "\ud800" * 1_000_000, "victim " * 150_000)
        for v in (None, 0, 1.5, float("nan"), True, b"idor", [], {}, ["IDOR"], object(), Hostile(), "\x00", "\ud800@\udfff", "", "@", *big):
            t0 = time.perf_counter()
            for kw in ({"email": v}, {"name": v}, {"org": v}, {"ip": v}, {"email": v, "name": v, "org": v, "ip": v, "now": v}):
                self.assertEqual(s.signup_risk(**kw)["level"], "none", repr(v)[:40])
            self.assertLess(time.perf_counter() - t0, 0.5, repr(v)[:40])
        rnd = random.Random(7)
        alphabet = "aZ09@+._- \x00\u00e9\uac00\ud800\U0001f600"
        for _ in range(3000):
            a, b, c = ("".join(rnd.choice(alphabet) for _ in range(rnd.randrange(40))) for _ in range(3))
            self.assertIn(s.signup_risk(email=a, name=b, org=c, ip="203.0.113.1")["level"], ("none", "review", "high"))

    def test_without_now_the_clock_of_the_machine_counts(self):
        for now in (None, "x", float("inf"), True):
            self.assertEqual(Shield().signup_risk(email=f"u{int(time.time())}@one.example", now=now)["reasons"], ["timestamped_mailbox"])

    def test_an_error_inside_answers_none(self):
        s = Shield()
        with mock.patch.object(s, "_h", side_effect=RuntimeError("no")):
            self.assertEqual(s.signup_risk(email="j41550idor1797000000@one.example", name="IDOR", now=NOW), NONE)

    def test_the_memory_is_bounded_and_holds_keyed_hashes_only(self):
        s = Shield()
        n = rs._SIGNUP_MAX_ENTRIES + 200
        for i in range(n):
            s.signup_risk(email=f"box{30_000_000 + i * 7}x@one.example", name="Person Example", org="Org Example", ip=f"198.{i >> 8 & 255}.{i & 255}.9", now=NOW)
        self.assertLessEqual(len(s._signup_nets), rs._SIGNUP_MAX_ENTRIES)
        self.assertEqual(len(s._signup_counters), rs._SIGNUP_MAX_ENTRIES)
        for table in (s._signup_nets, s._signup_counters):
            for key, seen in table.items():
                self.assertRegex(key, r"^[0-9a-f]{24}$")
                self.assertLessEqual(len(seen), 3)
                for who, at in seen:
                    self.assertRegex(who, r"^[0-9a-f]{24}$")
                    self.assertEqual(at, NOW)
        # The oldest went first, and a day later everything that is looked at is gone.
        self.assertEqual(s.signup_risk(email="other30000000@one.example", now=NOW), NONE)
        self.assertEqual(s.signup_risk(email=f"other{30_000_000 + (n - 1) * 7}@one.example", now=NOW)["reasons"], ["counter_shared"])
        s.signup_risk(email="late41637@one.example", ip="203.0.113.9", now=NOW + 86400)
        self.assertEqual((len(s._signup_nets), len(s._signup_counters)), (1, 1))
        # One network keeps the latest three mailboxes, however many ask.
        for i in range(500):
            s.signup_risk(email=f"p{i}@one.example", ip="203.0.113.9", now=NOW + 86400)
        self.assertEqual([len(x) for x in s._signup_nets.values()], [3])

    def test_it_only_answers(self):
        events, sent = [], []
        s = Shield(seed="unit-test-seed-0123456789abcdef", on_event=events.append, logger=lambda *a: sent.append(a))
        before = s.stats()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            for i in range(5):
                self.assertEqual(s.signup_risk(email=f"j41550x{NOW}@one.example", name="IDOR 41550", ip="203.0.113.7", now=NOW)["level"], "high")
        self.assertEqual((events, sent, out.getvalue()), ([], [], ""))
        self.assertFalse(s.blocked(ip="203.0.113.7"))
        after = s.stats()
        for k in ("uptime_s", "latency_us", "overhead_us"):
            before.pop(k, None)
            after.pop(k, None)
        self.assertEqual(before, after)

    def test_the_kill_switch(self):
        self.assertEqual(Shield(disabled=True).signup_risk(email=f"u{NOW}@one.example", name="IDOR", now=NOW), NONE)
        self.assertEqual(Shield(mode="observe").signup_risk(email=f"u{NOW}@one.example", now=NOW)["level"], "high")

    def test_threads(self):
        s = Shield()
        errors = []

        def run(k):
            try:
                for i in range(300):
                    s.signup_risk(email=f"t{k}x{41000 + i}@one.example", ip=f"203.0.{i % 9}.1", now=NOW)
            except Exception as e:  # pragma: no cover
                errors.append(e)
        ts = [threading.Thread(target=run, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(s.signup_risk(email="last@one.example", ip="203.0.1.7", now=NOW)["reasons"], ["address_burst"])


if __name__ == "__main__":
    unittest.main()
