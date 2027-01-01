"""6.2.0 known-crawler tests (Python). Pure in-process: no sockets are opened, no DNS query is sent;
the resolver and the URL opener are stubbed."""
import email.message
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.error

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]
os.environ["REDME_SHIELD_QUIET"] = "1"
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "python"))
import redmeshield as rs  # noqa: E402
from redmeshield import Shield, CRAWLER_SNAPSHOT, crawler_operators, fetch_crawler_ranges  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "crawler_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
with open(os.path.join(os.path.dirname(__file__), "crawler_policy.json"), encoding="utf-8") as _fh:
    P = json.load(_fh)
G = V["sample"]["googlebot"]
HOSTING = "203.0.113.9"  # not in any published crawler range
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def hit(s, ip, path="/.env", headers=None):
    d = s.decide_request("GET", path, "", "app.example.com", ip, headers or {})
    return d[0] if d else "pass"


def blocks(n, bits):
    """n IPv4 prefixes of one size, from 11.0.0.0 up (public, never private or reserved)."""
    step = 1 << (32 - bits)
    return [f"{(11 * 2 ** 24 + i * step) >> 24 & 255}.{(11 * 2 ** 24 + i * step) >> 16 & 255}.{(11 * 2 ** 24 + i * step) >> 8 & 255}.{(11 * 2 ** 24 + i * step) & 255}/{bits}" for i in range(n)]


def literal(rel, rx):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        line = re.search(rx, fh.read(), re.M).group(0)
    return json.loads(line[line.index('"'):line.rindex('"') + 1])


class Resolver:
    """ptr: ip -> [names] | "hang"; fwd: host -> [addresses]. A missing key is a definite "does not exist"."""

    def __init__(self, ptr=None, fwd=None, hang=None):
        self.ptr, self.fwd, self.log, self.hang = ptr or {}, fwd or {}, [], hang or threading.Event()

    def reverse(self, ip):
        self.log.append(f"ptr {ip}")
        v = self.ptr.get(ip)
        if v is None:
            raise LookupError("nx")
        if v == "hang":
            self.hang.wait(5)
            return []
        return v

    def resolve(self, host, family):
        self.log.append(f"fwd{family} {host}")
        if host not in self.fwd:
            raise LookupError("nx")
        return self.fwd[host]


def patient(shield):
    """The time allowed for a DNS answer is taken off the clock: a resolver of these tests answers at once or hangs until
    it is released, so how busy the machine is decides nothing. Returns the shield."""
    shield._crw["dns"]["timeout"] = 3600.0
    return shield


def overdue(shield):
    """Every lookup that is still running has now run past the time allowed (as if that time had passed)."""
    with shield._crw_lock:
        for job in shield._crw["dns"]["flying"].values():
            job["t0"] -= 2 * shield._crw["dns"]["timeout"]


def settled(shield, what=lambda d: not d["flying"]):
    """Waits until `what` holds for the DNS state (a thread has to get its turn; nothing is measured)."""
    d = shield._crw["dns"]
    for _ in range(12000):
        if what(d):
            return True
        time.sleep(0.005)
    return False


class Resp:
    def __init__(self, body, status=200):
        self.status = status
        self.headers = email.message.Message()
        self._io = io.BytesIO(body if isinstance(body, bytes) else body.encode())

    def read(self, n=-1):
        return self._io.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Opener:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def open(self, req, timeout=None):
        self.calls.append((req, timeout))
        out = self.answer(req.full_url)
        if isinstance(out, Exception):
            raise out
        status, body = out
        if status != 200:
            raise urllib.error.HTTPError(req.full_url, status, "err", None, io.BytesIO(b""))
        return Resp(body)


def prefixes(*items):
    return 200, json.dumps({"creationTime": "x", "prefixes": [{("ipv6Prefix" if ":" in c else "ipv4Prefix"): c} for c in items]})


class CrawlerTests(unittest.TestCase):
    def setUp(self):
        self._opener = rs._OPENER

    def tearDown(self):
        rs._OPENER = self._opener
        for k in [k for k in os.environ if k.startswith("REDME_SHIELD_CRAWLER")]:
            del os.environ[k]

    def test_one_snapshot_in_all_three_engines(self):
        node = literal("node/redme-shield.mjs", r"^const CRAWLER_SPEC = JSON\.parse\(.*\);$")
        py = literal("python/redmeshield.py", r"^_CRAWLER_SPEC = json\.loads\(.*\)$")
        go = literal("go/redme_shield.go", r"^const crawlerSpecJSON = .*$")
        self.assertEqual(node, py)
        self.assertEqual(node, go)
        self.assertEqual(hashlib.sha256(py.encode()).hexdigest(), V["spec_sha256"])
        self.assertEqual(CRAWLER_SNAPSHOT, V["date"])
        self.assertEqual([o["id"] for o in crawler_operators()], V["operators"])
        self.assertTrue(all(o["url"] is None or o["url"].startswith("https://") for o in crawler_operators()))

    def test_shared_vectors_lookup(self):
        s = Shield()
        for c in V["lookup"]:
            self.assertEqual(s.crawler_of(c["ip"]), c["want"], c["ip"])

    def test_every_operator_passes_and_is_reported(self):
        for op, ip in V["sample"].items():
            if op in V["asked"]:
                continue  # the next test
            events = []
            s = Shield(on_event=events.append)
            self.assertEqual(hit(s, ip, "/.env", {"user-agent": "anything"}), "pass", op)
            self.assertEqual(hit(s, ip, "/api/orders"), "pass", op)
            self.assertFalse(s.blocked(ip=ip))
            st = s.stats()
            self.assertEqual((st["quarantine"]["ips"], st["deceived"], st["crawlers"]["passed"]), (0, 0, 1))
            self.assertEqual(st["crawlers"]["by_rule"], {"decoy": 1})
            self.assertEqual(st["crawlers"]["by_crawler"], {op: 1})
            ev = [e for e in events if e["type"] == "crawler_pass"]
            self.assertEqual(len(ev), 1)
            self.assertEqual({k: ev[0][k] for k in ("ip", "rule", "crawler", "path")}, {"ip": ip, "rule": "decoy", "crawler": op, "path": "/.env"})
            self.assertEqual(st["recent"][-1]["crawler"], op)

    def test_a_service_that_fetches_what_people_ask_for(self):
        """The decoy for that request, never a quarantine of its address."""
        for op in V["asked"]:
            ip, events = V["sample"][op], []
            s = Shield(seed="crawler-test-seed-0123456789", on_event=events.append)
            tok = re.search(r"[a-z][a-z0-9]{3}_[0-9a-f]{32}", s.decide_request("GET", "/.env", "", "", "198.51.100.40", {})[2].decode()).group(0)
            self.assertEqual(hit(s, ip, "/.env"), 200, op)
            self.assertEqual(hit(s, ip, "/"), "pass", op)
            self.assertEqual(hit(s, ip, "/api/admin", {"authorization": f"Bearer {tok}"}), 403, op)
            self.assertEqual(hit(s, ip, "/pricing"), "pass", op)
            self.assertFalse(s.blocked(ip=ip))
            self.assertNotIn(ip, s._local_quarantine)
            self.assertEqual([e["rule"] for e in events if e["type"] == "decoy_hit" and e["ip"] == ip], [f"env ({op})"])
            self.assertEqual([e for e in events if e["type"] == "quarantine" and e["ip"] == ip], [])
            s._lists["block"].add(ip)  # on the shared blocklist it still passes: many people share it
            self.assertEqual(hit(s, ip, "/"), "pass", op)
            x = Shield(exclude_crawlers=[op])
            self.assertEqual((hit(x, ip, "/.env"), hit(x, ip, "/")), (200, 403), op)

    def test_crawler_user_agent_outside_the_ranges_gets_nothing(self):
        s = Shield()
        for i, ua in enumerate((GOOGLEBOT_UA, "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "facebookexternalhit/1.1",
                                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "ClaudeBot/1.0",
                                "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")):
            ip = f"203.0.113.{10 + i}"
            self.assertEqual(hit(s, ip, "/.env", {"user-agent": ua}), 200, ua)
            self.assertEqual(hit(s, ip, "/", {"user-agent": ua}), 403, ua)
        self.assertEqual(s.stats()["crawlers"]["passed"], 0)

    def test_forwarded_claim_is_not_an_address(self):
        s = Shield()
        ip, scope = s.resolve_client("203.0.113.10", {"x-forwarded-for": G})
        self.assertEqual((ip, scope), ("203.0.113.10", G))
        d = s.decide_request("GET", "/.env", "", "", ip, {}, client_scope=scope)
        self.assertEqual(d[0], 200)
        self.assertEqual(s.stats()["crawlers"]["passed"], 0)
        t = Shield(trusted_proxies=["10.0.0.0/8"])
        ip2, scope2 = t.resolve_client("10.0.0.5", {"x-forwarded-for": f"198.51.100.1, {G}"})
        self.assertEqual((ip2, scope2), (G, ""))
        self.assertIsNone(t.decide_request("GET", "/.env", "", "", ip2, {}, client_scope=scope2))

    def test_blocklist_quarantine_and_burst_do_not_apply(self):
        s = Shield(burst="quarantine", burst_threshold=10, require_signed_lists=False)
        rs._OPENER = Opener(lambda url: (200, json.dumps({"version": "v1", "ip": [G, HOSTING], "cidr": [V["sample"]["bingbot"] + "/32"]})))
        s.cloud_enabled, s.key_id, s._sec = True, "sk_test_000000000000", "shs_test"
        try:
            self.assertTrue(s.refresh_now(), s.last_error)
        finally:
            s.cloud_enabled = False
        self.assertEqual(hit(s, HOSTING, "/"), 403)
        self.assertTrue(s.blocked(ip=HOSTING))
        self.assertEqual(hit(s, G, "/"), "pass")
        self.assertEqual(hit(s, V["sample"]["bingbot"], "/"), "pass")
        self.assertFalse(s.blocked(ip=G))
        self.assertFalse(s._quarantine_ip(G))
        self.assertEqual(len(s._local_quarantine), 0)
        for ip in (G, "198.51.100.30"):
            a = rs._parse_ip(ip)
            for _ in range(30):
                s._note_status(404, a, None, "/missing")
        self.assertFalse(s.blocked(ip=G))
        self.assertTrue(s.blocked(ip="198.51.100.30"))
        st = s.stats()
        self.assertEqual(st["bursts"], 1)
        self.assertTrue(st["crawlers"]["by_rule"]["blocklist"] >= 2 and st["crawlers"]["by_rule"]["burst"] == 1)

    def test_replayed_canary_from_a_crawler_address(self):
        events = []
        s = Shield(seed="crawler-test-seed-0123456789", on_event=events.append)
        body = s.decide_request("GET", "/.env", "", "", "198.51.100.40", {})[2].decode()
        tok = re.search(r"[a-z][a-z0-9]{3}_[0-9a-f]{32}", body).group(0)
        for _ in range(3):
            self.assertEqual(hit(s, G, "/api/admin", {"authorization": f"Bearer {tok}"}), "pass")
        self.assertNotIn(G, s._local_quarantine)
        self.assertEqual(len([e for e in events if e["type"] == "crawler_pass" and e["rule"] == "canary"]), 3)
        self.assertEqual(len([e for e in events if e["type"] == "canary_trip"]), 0)
        self.assertEqual(hit(s, "198.51.100.41", "/api/admin", {"authorization": f"Bearer {tok}"}), 403)
        self.assertEqual(hit(s, "198.51.100.41", "/"), 403)
        self.assertEqual(hit(s, "198.51.100.42", "/", {"cookie": f"sid={tok}"}), "pass")

    def test_switches(self):
        for off in ("off", False):
            s = Shield(known_crawlers=off)
            self.assertEqual(hit(s, G), 200)
            self.assertEqual(hit(s, G, "/"), 403)
            self.assertEqual(s.crawler_of(G), "")
            self.assertFalse(s.stats()["crawlers"]["enabled"])
        os.environ["REDME_SHIELD_CRAWLERS"] = "off"
        self.assertEqual(hit(Shield.from_env(), G), 200)
        del os.environ["REDME_SHIELD_CRAWLERS"]
        ex = Shield(exclude_crawlers=["GoogleBot"])
        self.assertEqual(hit(ex, G), 200)
        self.assertEqual(hit(ex, V["sample"]["bingbot"]), "pass")
        self.assertNotIn("googlebot", ex.stats()["crawlers"]["operators"])
        os.environ["REDME_SHIELD_CRAWLERS_EXCLUDE"] = "bingbot, applebot"
        e2 = Shield.from_env()
        self.assertEqual(hit(e2, V["sample"]["bingbot"]), 200)
        self.assertEqual(hit(e2, G), "pass")
        cu = Shield(allow_crawler_cidrs=["203.0.113.0/24", "2001:db8:77::/48"])
        self.assertEqual(cu.crawler_of("203.0.113.200"), "custom")
        self.assertEqual(hit(cu, "203.0.113.200"), "pass")
        self.assertEqual(hit(cu, "2001:db8:77::5"), "pass")
        self.assertEqual(hit(cu, "198.51.100.50"), 200)
        self.assertEqual(Shield(disabled=True).crawler_of(G), "")

    def test_passing_requests_never_reach_the_table_and_nothing_goes_out(self):
        op = Opener(lambda url: OSError("no network in tests"))
        rs._OPENER = op
        s = Shield()
        seen = []
        real = s._crawler_of
        s._crawler_of = lambda *a, **k: (seen.append(1), real(*a, **k))[1]
        for i in range(2000):
            hit(s, G if i % 2 else f"198.51.{i % 250}.{i % 200}", f"/api/orders/{i}", {"user-agent": GOOGLEBOT_UA, "cookie": "sid=abc"})
        self.assertEqual(seen, [])
        self.assertIsNone(s._crw["table"])
        self.assertIsNone(s._crw["dns"])
        self.assertEqual(op.calls, [])
        self.assertEqual(s.stats()["crawlers"]["dns"], {"enabled": False})

    # ---- DNS verification (opt-in) -------------------------------------------------------------------------------

    def test_dns_forward_confirmed_then_undone(self):
        yeti = "198.51.100.60"
        events = []
        r = Resolver({yeti: ["crawl.198-51-100-60.web.naver.com."]}, {"crawl.198-51-100-60.web.naver.com": ["198.51.100.61", yeti]})
        s = patient(Shield(crawler_dns=True, on_event=events.append, crawler_dns_resolver=r))
        self.assertEqual(hit(s, yeti), 200)
        self.assertEqual(s.verify_crawler(yeti), "naver")
        self.assertNotIn(yeti, s._local_quarantine)
        self.assertEqual(hit(s, yeti), "pass")
        self.assertEqual(hit(s, yeti, "/"), "pass")
        self.assertEqual(s.crawler_of(yeti), "naver")
        self.assertEqual(r.log, [f"ptr {yeti}", "fwd4 crawl.198-51-100-60.web.naver.com"])
        ev = next(e for e in events if e["type"] == "crawler_verified")
        self.assertEqual((ev["ip"], ev["crawler"], ev["rule"]), (yeti, "naver", "crawl.198-51-100-60.web.naver.com"))
        d = s.stats()["crawlers"]["dns"]
        self.assertEqual((d["lookups"], d["verified"], d["cached"]), (1, 1, 1))

    def test_dns_the_answer_comes_after_the_quarantine_is_lifted(self):
        bot, name = "198.51.100.61", "crawl-1.googlebot.com"
        s = patient(Shield(crawler_dns=True, crawler_dns_resolver=Resolver({bot: [name]}, {name: [bot]})))
        s._quarantine_ip(bot)
        got = []
        with s._lock:                                                   # the lookup can answer and cannot lift the quarantine yet
            s.crawler_of(bot)
            self.assertTrue(settled(s, lambda d: bot in d["cache"]))
            t = threading.Thread(target=lambda: got.append(s.verify_crawler(bot)))
            t.start()
            t.join(0.1)
            self.assertEqual(got, [], "answered while the address was still quarantined")
        t.join(30)
        self.assertEqual(got, ["googlebot"])
        self.assertEqual(hit(s, bot, "/"), "pass")

    def test_dns_no_quarantine_is_left_on_a_verified_crawler(self):
        # Three requests on a decoy while the lookup ends, at a slightly different moment each round. Another crawler of the
        # same /64, not verified yet, is not refused for what the first one was quarantined for.
        bot, near, name = "2001:4860:4801:9::1", "2001:4860:4801:9::2", "crawl-1.googlebot.com"
        was = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            for i in range(1500):
                r = Resolver({bot: [name]}, {name: [bot]})
                r.reverse = lambda ip, wait=(i % 60) * 25e-6, ask=r.reverse: (time.sleep(wait), ask(ip))[1]
                s = patient(Shield(crawler_dns=True, crawler_dns_resolver=r))
                th = [threading.Thread(target=hit, args=(s, bot)) for _ in range(3)]
                for t in th:
                    t.start()
                for t in th:
                    t.join()
                self.assertEqual(s.verify_crawler(bot), "googlebot")
                self.assertEqual((dict(s._local_quarantine), hit(s, near, "/")), ({}, "pass"), f"round {i}")
        finally:
            sys.setswitchinterval(was)

    def test_dns_ptr_alone_proves_nothing(self):
        cases = {
            "198.51.100.70": (["crawl-66-249-66-1.googlebot.com"], {"crawl-66-249-66-1.googlebot.com": ["66.249.66.1"]}),
            "198.51.100.71": (["googlebot.com.attacker.example"], {"googlebot.com.attacker.example": ["198.51.100.71"]}),
            "198.51.100.72": (["notgooglebot.com"], {"notgooglebot.com": ["198.51.100.72"]}),
            "198.51.100.73": (["googlebot.com"], {"googlebot.com": ["198.51.100.73"]}),
            "198.51.100.74": (["crawl-1.googlebot.com"], {}),
            "198.51.100.75": (["ec2-198-51-100-75.compute-1.amazonaws.com"], {"ec2-198-51-100-75.compute-1.amazonaws.com": ["198.51.100.75"]}),
            "198.51.100.76": (["x y.googlebot.com"], {"x y.googlebot.com": ["198.51.100.76"]}),
        }
        for ip, (ptr, fwd) in cases.items():
            s = Shield(crawler_dns=True, allow_crawler_domains=["amazonaws.com", "com", "*.example-bot.com"], crawler_dns_resolver=Resolver({ip: ptr}, fwd))
            self.assertEqual(s.verify_crawler(ip), "", ip)
            self.assertEqual(hit(s, ip), 200, ip)
            self.assertEqual(hit(s, ip, "/"), 403, ip)
            self.assertIn("crawler_domain_refused", s.stats()["warnings"])
            sfx = s.stats()["crawlers"]["dns"]["suffixes"]
            self.assertTrue("example-bot.com" in sfx and "amazonaws.com" not in sfx)

    def test_dns_own_domain_ipv6_and_two_forward_lookups(self):
        six = "2001:db8:5::9"
        r = Resolver(
            {"198.51.100.80": ["a.example-bot.com"], six: ["v6.fetch.example-bot.com"], "198.51.100.81": ["n1.example-bot.com", "n2.example-bot.com", "n3.example-bot.com", "n4.example-bot.com"]},
            {"a.example-bot.com": ["198.51.100.80"], "v6.fetch.example-bot.com": ["2001:DB8:5:0::9"], "n1.example-bot.com": ["192.0.2.1"], "n2.example-bot.com": ["192.0.2.1"], "n3.example-bot.com": ["198.51.100.81"]})
        s = patient(Shield(allow_crawler_domains=["Example-Bot.com."], crawler_dns_resolver=r))
        self.assertEqual(s.verify_crawler("198.51.100.80"), "example-bot.com")
        self.assertEqual(s.verify_crawler(six), "example-bot.com")
        self.assertIn("fwd6 v6.fetch.example-bot.com", r.log)
        self.assertEqual(s.verify_crawler("198.51.100.81"), "")
        self.assertEqual(len([x for x in r.log if x.startswith("fwd4 n")]), 2)

    def test_dns_slow_resolver_costs_the_request_nothing(self):
        release = threading.Event()
        s = Shield(crawler_dns=True, crawler_dns_timeout=0.06, crawler_dns_resolver=Resolver({"198.51.100.90": "hang"}, {}, hang=release))
        # The resolver does not answer until it is released. The decision is made while the lookup is still running,
        # and so is the answer of verify_crawler(): neither waited for the resolver.
        self.assertEqual(hit(s, "198.51.100.90"), 200)
        self.assertIn("198.51.100.90", s._crw["dns"]["flying"], "the decision does not wait for DNS")
        self.assertEqual(s.verify_crawler("198.51.100.90"), "")
        self.assertIn("198.51.100.90", s._crw["dns"]["flying"], "verify_crawler() gives up after the time allowed")
        self.assertEqual(hit(s, "198.51.100.90", "/"), 403)  # not verified = the ordinary rules, nothing stricter
        release.set()
        self.assertTrue(settled(s))
        d = s.stats()["crawlers"]["dns"]
        self.assertEqual((d["failed"], d["in_progress"]), (1, 0))  # the late answer counts as a failure
        self.assertLessEqual(s._crw["dns"]["cache"]["198.51.100.90"][1] - time.monotonic(), 300.0)
        n = Shield(crawler_dns=True, crawler_dns_resolver=Resolver())
        n.verify_crawler("198.51.100.91")
        self.assertGreater(n._crw["dns"]["cache"]["198.51.100.91"][1] - time.monotonic(), 3000.0)
        self.assertEqual(n.stats()["crawlers"]["dns"]["unverified"], 1)

    def test_dns_lookups_memory_and_repeats_are_bounded(self):
        release = threading.Event()
        started = []

        class Hang:
            def reverse(self, ip):
                started.append(ip)
                release.wait(5)
                return []

            def resolve(self, host, family):
                return []

        s = patient(Shield(crawler_dns=True, crawler_dns_resolver=Hang()))
        for i in range(500):
            hit(s, f"45.{i % 100}.{i // 100}.7")  # 500 different /24 blocks
        self.assertTrue(settled(s, lambda d: len(started) >= 8))
        self.assertEqual(len(started), 8)
        self.assertEqual(len(s._crw["dns"]["flying"]), 8)
        self.assertEqual(s.stats()["crawlers"]["dns"]["skipped"], 492)
        for _ in range(50):
            hit(s, "45.0.0.7", "/")
        self.assertEqual(len(started), 8)
        release.set()
        self.assertTrue(settled(s))
        self.assertEqual(len(s._crw["dns"]["flying"]), 0)
        quick = Shield(crawler_dns=True, crawler_dns_resolver=Resolver())
        d = quick._crw["dns"]
        for i in range(4300):
            d["tokens"] = 20.0
            quick.verify_crawler(f"100.{128 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}")
        self.assertEqual(len(d["cache"]), 4096)
        self.assertNotIn("100.128.0.0", d["cache"])
        asked = []

        class Count:
            def reverse(self, ip):
                asked.append(ip)
                return []

            def resolve(self, host, family):
                return []

        p = Shield(crawler_dns=True, crawler_dns_resolver=Count())
        for ip in ("10.1.2.3", "127.0.0.1", "192.168.1.1", "::1", ""):
            p.verify_crawler(ip)
        self.assertEqual(asked, [])

    def test_dns_a_slow_zone_cannot_hold_more_than_two_lookups_of_one_block(self):
        # The system resolver cannot be interrupted: a lookup holds its slot until the resolver gives up. One /24
        # (or /48) whose reverse zone answers slowly can therefore hold two of the eight slots, not all of them.
        release = threading.Event()
        started = []

        class Hang:
            def reverse(self, ip):
                started.append(ip)
                release.wait(5)
                return []

            def resolve(self, host, family):
                return []

        s = patient(Shield(crawler_dns=True, crawler_dns_resolver=Hang()))
        for i in range(250):
            hit(s, f"45.7.7.{i + 1}")                                  # one /24
        for i in range(250):
            hit(s, f"2001:db8:1:{i:x}::7")                              # one /48
        for i in range(20):
            hit(s, f"46.{i}.7.7")                                       # twenty different blocks
        self.assertTrue(settled(s, lambda d: len(started) >= 8))
        self.assertEqual(len(started), 8)
        self.assertEqual(sum(1 for x in started if x.startswith("45.7.7.")), 2)
        self.assertEqual(sum(1 for x in started if x.startswith("2001:db8:1:")), 2)
        self.assertEqual(sum(1 for x in started if x.startswith("46.")), 4)
        self.assertEqual(sorted(s._crw["dns"]["blocks"].values()), [1, 1, 1, 1, 2, 2])
        release.set()
        self.assertTrue(settled(s))
        self.assertEqual(s._crw["dns"]["blocks"], {})                    # every slot is given back

    def test_dns_slow_zones_in_many_blocks_do_not_stop_other_lookups(self):
        # Eight different blocks whose reverse zones never answer hold eight resolver calls. Once those have run past
        # the time allowed they no longer count towards the eight slots, their blocks get no new lookup for a while,
        # and a crawler elsewhere is still confirmed. The number of calls left waiting stays bounded.
        release = threading.Event()
        started = []

        class Mixed:
            def reverse(self, ip):
                started.append(ip)
                if ip.startswith("46."):
                    release.wait(5)
                    return []
                return ["crawl.example-bot.com"]

            def resolve(self, host, family):
                return ["45.9.9.9"]

        # The time allowed is taken off the clock (see patient): "ran past the time allowed" is said with overdue().
        s = patient(Shield(crawler_dns=True, crawler_dns_resolver=Mixed(), allow_crawler_domains=["example-bot.com"]))
        try:
            for i in range(8):
                hit(s, f"46.{i}.7.7")
            self.assertTrue(settled(s, lambda d: len(started) >= 8))
            self.assertEqual(len(started), 8)
            self.assertEqual(s.verify_crawler("45.9.9.9"), "")            # all eight slots are taken right now
            self.assertEqual(len(started), 8)
            overdue(s)                                                    # ... until the eight have run past the time allowed
            self.assertEqual(s.verify_crawler("45.9.9.9"), "example-bot.com")
            before = len(started)
            hit(s, "46.3.7.99")                                           # a slow block is left alone for a while
            self.assertEqual(len(started), before)
            self.assertEqual(len(s._crw["dns"]["slow"]), 8)
            for i in range(60):                                           # many more slow blocks: the waiting calls stay bounded
                s._crw["dns"]["tokens"] = 20.0
                hit(s, f"46.{100 + i}.7.7")
                overdue(s)
            self.assertGreater(len(s._crw["dns"]["flying"]), 8, "slots held by overdue lookups are given to others")
            self.assertLessEqual(len(s._crw["dns"]["flying"]), 8 + 24 + 8)
            self.assertLessEqual(threading.active_count(), 8 + 24 + 8 + 4)
        finally:
            release.set()
        self.assertTrue(settled(s))
        self.assertEqual(s._crw["dns"]["blocks"], {})

    # ---- Range updates (opt-in) ----------------------------------------------------------------------------------

    def test_update_contacts_only_published_urls_and_validates(self):
        def answer(url):
            if "common-crawlers" in url:
                return prefixes("192.0.2.0/24", "2001:db8:1::/48")
            if "bingbot" in url:
                return 503, ""
            if "applebot" in url:
                return prefixes("10.0.0.0/8")
            if "gptbot" in url:
                return prefixes("192.0.2.0/24", "0.0.0.0/0")
            if "searchbot" in url:
                return 200, "<html>blocked</html>"
            if "chatgpt-user" in url:
                return prefixes()
            if "adsbot" in url:
                return 200, json.dumps({"prefixes": [{"name": "x"}]})
            if "telegram" in url:
                return 200, "192.0.2.128/25\n\n# note\n2001:db8:2::/48\n"
            if "perplexitybot" in url:
                return 200, "x" * (1024 * 1024 + 10)
            if "discord" in url:
                return OSError("connection reset")
            return 404, "nope"

        op = Opener(answer)
        rs._OPENER = op
        doc = fetch_crawler_ranges(1.0)
        self.assertEqual(sorted(r.full_url for r, _ in op.calls), sorted(o["url"] for o in crawler_operators() if o["url"]))
        for req, timeout in op.calls:
            self.assertEqual(req.get_method(), "GET")
            self.assertIsNone(req.data)
            self.assertEqual(sorted(k.lower() for k in req.headers), ["accept", "user-agent"])
            self.assertRegex(req.get_header("User-agent"), r"^redme-shield/\d+\.\d+\.\d+ \(crawler range update\)$")
            self.assertEqual(timeout, 1.0)
        self.assertEqual(sorted(doc["ops"]), ["googlebot", "telegram"])
        self.assertEqual(doc["ops"]["telegram"], ["192.0.2.128/25", "2001:db8:2::/48"])
        for op_id in ("bingbot", "applebot", "gptbot", "oai-searchbot", "chatgpt-user", "oai-adsbot", "perplexitybot", "discord", "anthropic"):
            self.assertIn(op_id, doc["failed"])
        self.assertEqual(doc["failed"]["bingbot"], "HTTP 503")
        self.assertNotIn("meta", doc["failed"])

    def test_update_keeps_ranges_on_failure_or_sharp_shrink(self):
        s = Shield()

        def answer(url):
            if "telegram" in url:
                return 200, "192.0.2.0/24\n198.51.100.0/24\n91.108.4.0/22\n91.108.8.0/22\n91.108.12.0/22\n91.108.16.0/22\n91.108.56.0/22\n"
            if "common-crawlers" in url:
                return prefixes("192.0.2.0/24")
            return 500, ""

        rs._OPENER = Opener(answer)
        rep = s.refresh_crawler_ranges(1.0)
        self.assertEqual(rep["updated"], ["telegram"])
        self.assertRegex(rep["kept"]["googlebot"], r"^shrank from \d+ to 1 entries$")
        self.assertEqual(rep["kept"]["bingbot"], "HTTP 500")
        self.assertEqual(s.crawler_of(G), "googlebot")
        self.assertEqual(s.crawler_of(V["sample"]["bingbot"]), "bingbot")
        self.assertEqual(s.crawler_of(V["sample"]["meta"]), "meta")
        self.assertEqual(s.crawler_of("192.0.2.77"), "telegram")
        self.assertEqual(s.crawler_of("149.154.160.1"), "")
        st = s.stats()["crawlers"]
        self.assertEqual(st["source"], "refreshed")
        self.assertNotEqual(st["updated"], CRAWLER_SNAPSHOT)
        rs._OPENER = Opener(lambda url: OSError("offline"))
        self.assertEqual(s.refresh_crawler_ranges()["updated"], [])
        self.assertEqual(s.crawler_of("192.0.2.77"), "telegram")
        self.assertEqual(Shield(known_crawlers="off").refresh_crawler_ranges()["updated"], [])

    def test_ranges_file(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "ranges.json")
            with open(good, "w", encoding="utf-8") as fh:
                json.dump({"format": 1, "updated": "2027-01-02T03:04:05.000Z", "ops": {"discord": [f"192.0.2.{i}/32" for i in range(12)], "bingbot": ["192.168.0.0/16"], "nobody": ["192.0.2.200/32"]}}, fh)
            s = Shield(crawlers_file=good)
            self.assertEqual(s.crawler_of("192.0.2.3"), "discord")
            self.assertEqual(s.crawler_of(V["sample"]["discord"]), "")
            self.assertEqual(s.crawler_of(V["sample"]["bingbot"]), "bingbot")
            self.assertEqual(s.crawler_of("192.0.2.200"), "")
            self.assertEqual((s.stats()["crawlers"]["source"], s.stats()["crawlers"]["updated"]), ("file", "2027-01-02T03:04:05.000Z"))
            self.assertIn("crawlers_file_partial", s.stats()["warnings"])
            os.environ["REDME_SHIELD_CRAWLERS_FILE"] = good
            self.assertEqual(Shield.from_env().crawler_of("192.0.2.3"), "discord")
            del os.environ["REDME_SHIELD_CRAWLERS_FILE"]
            for name, text in (("broken.json", "{not json"), ("shape.json", "[1,2]"), ("empty.json", '{"ops":{}}'), ("proto.json", '{"ops":{"__proto__":["192.0.2.0/24"],"constructor":["192.0.2.0/24"]}}')):
                path = os.path.join(d, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                b = Shield(crawlers_file=path)
                self.assertEqual(b.crawler_of(G), "googlebot", name)
                self.assertEqual(b.crawler_of("192.0.2.1"), "", name)
                self.assertIn("crawlers_file", b.stats()["warnings"], name)
                self.assertEqual(b.stats()["crawlers"]["source"], "builtin")
            self.assertEqual(Shield(crawlers_file=os.path.join(d, "nope.json")).crawler_of(G), "googlebot")
            self.assertEqual(Shield(crawlers_file=d).crawler_of(G), "googlebot")

    def test_validation_floor(self):
        s = Shield()
        base = [f"192.0.2.{i}/32" for i in range(12)]
        for bad in ("10.0.0.0/8", "192.168.1.0/24", "172.16.0.0/12", "127.0.0.1", "169.254.1.0/24", "100.64.0.0/10", "224.0.0.0/4", "0.0.0.0/0", "8.0.0.0/8", "192.160.0.0/12",
                    "::/0", "2000::/3", "2001::/16", "fc00::/7", "fe80::/10", "::1", "::ffff:8.8.8.8", "not-an-ip", "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/", "2001:db8::/129", " ", "1.2.3.4/24/1",
                    "2001:db8::1%eth0", "1.2.3.4/٣٢", "01.2.3.4"):
            rep = s.load_crawler_ranges({"ops": {"discord": base + [bad]}})
            self.assertEqual(rep["updated"], [], bad)
            self.assertIn("discord", rep["kept"], bad)
        self.assertEqual(s.load_crawler_ranges({"ops": {"discord": "x"}})["updated"], [])
        self.assertEqual(s.load_crawler_ranges({"ops": {"discord": [1, 2]}})["updated"], [])
        self.assertEqual(s.load_crawler_ranges(None)["updated"], [])
        self.assertEqual(s.load_crawler_ranges({"ops": []})["updated"], [])
        self.assertEqual(s.load_crawler_ranges({"ops": {"discord": ["192.0.2.1/32"] * 5001}})["updated"], [])
        self.assertEqual(s.stats()["crawlers"]["source"], "builtin")
        # The floor is /12 and /24 per entry; what a whole list may cover is limited separately (see the next tests).
        for bad in ("8.0.0.0/11", "2001:db8::/23"):
            self.assertRegex(s.load_crawler_ranges({"ops": {"meta": [bad]}})["kept"]["meta"], r"malformed, not public or too broad", bad)
        meta = next(o for o in crawler_operators() if o["id"] == "meta")
        m = Shield()
        have = [f"31.13.{i * 8}.0/24" for i in range(meta["entries"])]
        self.assertEqual(m.load_crawler_ranges({"ops": {"meta": have + ["8.8.0.0/12", "2001:db8::/32"]}})["updated"], ["meta"])
        self.assertEqual(m.crawler_of("8.15.255.255"), "meta")
        self.assertEqual(m.crawler_of("2001:db8:1::1"), "meta")

    # ---- Reverse-DNS rules, refused domains, and what an update may bring in -------------------------------------

    def test_dns_host_name_rules_of_the_built_in_operators(self):
        ptr, fwd = {}, {}
        for i, c in enumerate(P["hosts"]):
            ip = f"198.51.100.{100 + i}"
            ptr[ip] = [c["host"] + "."]
            fwd[c["host"]] = [ip]
        s = Shield(crawler_dns=True, crawler_dns_resolver=Resolver(ptr, fwd))
        for i, c in enumerate(P["hosts"]):
            s._crw["dns"]["tokens"] = 20.0
            self.assertEqual(s.verify_crawler(f"198.51.100.{100 + i}"), c["id"], c["host"])

    def test_dns_allow_crawler_domains_takes_only_names_you_can_vouch_for(self):
        for c in P["domains"]:
            warnings = []
            s = Shield(allow_crawler_domains=[c["in"]], on_event=lambda e, w=warnings: w.append(e) if e["type"] == "log" and e["code"] == "crawler_domain_refused" else None)
            st = s.stats()["crawlers"]["dns"]
            if c["ok"]:
                self.assertTrue(st["enabled"], c["in"])
                self.assertIn(c["suffix"], st["suffixes"], c["in"])
                self.assertEqual(st["refused"], [], c["in"])
                self.assertEqual(warnings, [], c["in"])
            else:
                self.assertFalse(st["enabled"], c["in"] + ": naming only refused domains does not switch the lookups on")
                self.assertEqual(len(warnings), 1, c["in"])
                self.assertIn(c["why"], warnings[0]["message"], c["in"])
                self.assertTrue(warnings[0]["message"].startswith('Configuration error in allow_crawler_domains: ignored "'))
                forced = Shield(crawler_dns=True, allow_crawler_domains=[c["in"]]).stats()["crawlers"]["dns"]
                self.assertTrue(forced["enabled"])
                self.assertEqual(len(forced["refused"]), 1, c["in"])
                self.assertIn(c["why"], forced["refused"][0], c["in"])
        mixed = Shield(allow_crawler_domains=["compute-1.amazonaws.com", "example-bot.com", "co.uk"]).stats()["crawlers"]["dns"]
        self.assertTrue(mixed["enabled"])
        self.assertEqual(len(mixed["refused"]), 2)
        self.assertIn("example-bot.com", mixed["suffixes"])
        self.assertFalse(any("amazonaws" in x or x == "co.uk" for x in mixed["suffixes"]))
        sfx = Shield(crawler_dns=True).stats()["crawlers"]["dns"]["suffixes"]
        self.assertTrue("google-proxy-*.google.com" in sfx and "rate-limited-proxy-*.google.com" in sfx and "googlebot.com" in sfx and "google.com" not in sfx and "web.naver.com" in sfx)

    def test_dns_exclude_crawlers_also_switches_off_the_host_name_rule(self):
        ip, sp = "66.102.6.9", "198.51.100.120"
        r = Resolver({ip: ["google-proxy-66-102-6-9.google.com"], sp: ["rate-limited-proxy-198-51-100-120.google.com"]},
                     {"google-proxy-66-102-6-9.google.com": [ip], "rate-limited-proxy-198-51-100-120.google.com": [sp]})
        on = patient(Shield(crawler_dns=True, crawler_dns_resolver=r))
        self.assertEqual(on.crawler_of(ip), "google-fetchers")
        self.assertEqual(on.verify_crawler(sp), "google-special")
        off = patient(Shield(crawler_dns=True, exclude_crawlers=["google-fetchers"], crawler_dns_resolver=r))
        self.assertEqual(off.crawler_of(ip), "")
        self.assertEqual(off.verify_crawler(ip), "")
        self.assertEqual(hit(off, ip), 200)
        self.assertEqual(hit(off, ip, "/"), 403)
        self.assertEqual(off.verify_crawler(sp), "google-special")
        self.assertNotIn("google-proxy-*.google.com", off.stats()["crawlers"]["dns"]["suffixes"])
        both = Shield(crawler_dns=True, exclude_crawlers=["google-special", "googlebot"], crawler_dns_resolver=r)
        self.assertEqual(both.verify_crawler(sp), "")
        self.assertFalse(any(x.startswith("rate-limited") or x == "googlebot.com" for x in both.stats()["crawlers"]["dns"]["suffixes"]))

    def test_address_spellings_a_zone_identifier_exists_only_on_ipv6(self):
        s = Shield()
        for c in P["ips"]:
            self.assertEqual(s.crawler_of(c["ip"]), c["id"], c["ip"])

    def test_update_a_list_that_suddenly_covers_much_of_the_address_space_is_not_taken(self):
        s = Shield()
        before = s.stats()["crawlers"]
        flood = [f"{a}.{b}.0.0/12" for a in range(11, 224) if a not in (100, 127, 169, 172, 192) for b in range(0, 256, 16)][:2000]
        rep = s.load_crawler_ranges({"ops": {"discord": flood}})
        self.assertEqual(rep["updated"], [])
        self.assertEqual(rep["kept"]["discord"], "grew from 20 to 2000 entries")
        for ip in ("185.220.101.5", "1.1.1.1", "11.16.0.1"):
            self.assertEqual(s.crawler_of(ip), "", ip)
        self.assertEqual(s.crawler_of(V["sample"]["discord"]), "discord")
        self.assertEqual(s.stats()["crawlers"]["source"], before["source"])
        self.assertRegex(s.load_crawler_ranges({"ops": {"discord": blocks(60, 12)}})["kept"]["discord"], r"^covers 62914560 IPv4 addresses, more than the 2097152 allowed for one operator$")
        self.assertRegex(s.load_crawler_ranges({"ops": {"discord": blocks(10, 16)}})["kept"]["discord"], r"^covers 655360 IPv4 addresses, more than 3 times the 20 in use$")
        self.assertRegex(s.load_crawler_ranges({"ops": {"discord": blocks(12, 32) + ["11.0.0.0/17"]}})["kept"]["discord"], r"more than 3 times the 20 in use$")
        ok = s.load_crawler_ranges({"ops": {"discord": blocks(40, 32) + ["11.0.0.0/19"]}})
        self.assertEqual(ok["updated"], ["discord"])
        self.assertEqual(s.crawler_of("11.0.8.77"), "discord")
        meta = next(o for o in crawler_operators() if o["id"] == "meta")
        own = [f"31.13.{i * 8}.0/24" for i in range(meta["entries"])]
        self.assertEqual(Shield().load_crawler_ranges({"ops": {"meta": own + ["8.8.0.0/12"]}})["updated"], ["meta"])
        self.assertRegex(Shield().load_crawler_ranges({"ops": {"meta": own + ["8.0.0.0/12", "9.0.0.0/12"]}})["kept"]["meta"], r"^covers 2104064 IPv4 addresses, more than the 2097152 allowed for one operator$")
        tg = ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20"]
        self.assertRegex(Shield().load_crawler_ranges({"ops": {"telegram": tg + ["2a0a:f280::/32", "2001:db8::/24"]}})["kept"]["telegram"], r"^covers 1103806595072 IPv6 /64s, more than the 1099511627776 allowed for one operator$")
        self.assertEqual(Shield().load_crawler_ranges({"ops": {"telegram": tg + ["2a0a:f280::/32", "2001:db8::/32"]}})["updated"], ["telegram"])

    def test_update_all_operators_together_are_held_to_a_limit_as_well(self):
        s = Shield()
        s._crw["lists"] = {"meta": ["11.0.0.0/12", "11.16.0.0/12"], "google-agents": ["12.0.0.0/12", "12.16.0.0/12"], "telegram": ["91.108.4.0/22", "91.108.8.0/22"]}
        rep = s.load_crawler_ranges({"ops": {"telegram": ["91.108.4.0/22", "91.108.8.0/22", "149.154.160.0/20"]}})
        self.assertEqual(rep["updated"], [])
        self.assertEqual(rep["kept"]["telegram"], "the combined ranges would cover 4200448 IPv4 addresses and 0 IPv6 /64s, more than the 4194304 and 2199023255552 allowed")
        self.assertEqual(s.crawler_of("149.154.160.5"), "")
        s._crw["lists"]["meta"] = ["11.0.0.0/12"]
        self.assertEqual(s.load_crawler_ranges({"ops": {"telegram": ["91.108.4.0/22", "91.108.8.0/22", "149.154.160.0/20"]}})["updated"], ["telegram"])
        self.assertEqual(s.crawler_of("149.154.160.5"), "telegram")

    def test_update_a_list_that_is_not_taken_is_reported_and_logged(self):
        flood = [f"{11 + (i >> 4)}.{(i & 15) * 16}.0.0/12" for i in range(200)]
        rs._OPENER = Opener(lambda url: prefixes(*flood) if "discord" in url else (500, ""))
        events = []
        s = Shield(on_event=lambda e: events.append(e) if e["type"] == "log" and e["code"].startswith("crawlers_") else None)
        rep = s.refresh_crawler_ranges(1.0)
        self.assertEqual(rep["updated"], [])
        self.assertEqual(rep["kept"]["discord"], "grew from 20 to 200 entries")
        self.assertEqual(rep["kept"]["bingbot"], "HTTP 500")
        self.assertEqual(s.crawler_of("11.16.0.1"), "")
        self.assertEqual(s.crawler_of(V["sample"]["discord"]), "discord")
        self.assertEqual([e["code"] for e in events], ["crawlers_update_kept"])
        self.assertRegex(events[0]["message"], r"kept for discord \(grew from 20 to 200 entries\)")

    def test_update_a_list_that_grew_by_more_than_half_is_taken_and_logged(self):
        events = []
        s = Shield(on_event=lambda e: events.append(e) if e["type"] == "log" and e["code"].startswith("crawlers_") else None)
        meta = next(o for o in crawler_operators() if o["id"] == "meta")
        own = [f"31.13.{i * 8}.0/24" for i in range(meta["entries"])]
        self.assertEqual(s.load_crawler_ranges({"ops": {"meta": own + ["8.8.0.0/12"]}})["updated"], ["meta"])
        self.assertEqual([e["code"] for e in events], ["crawlers_list_grew"])
        self.assertRegex(events[0]["message"], r"^Crawler ranges: a list grew by more than half \(meta 530432 to 1055488 IPv4 addresses\)\.")

    def test_crawler_reports_cannot_crowd_out_other_detections(self):
        events = []
        s = Shield(on_event=events.append, trust_proxy=False)
        a, b, c = (int(x) for x in V["sample"]["meta"].split(".")[:3])
        for i in range(300):
            ip = f"{a}.{b}.{c + (i >> 8)}.{i & 255}"
            self.assertEqual(s.crawler_of(ip), "meta")
            self.assertEqual(hit(s, ip, "/.env"), "pass")
        self.assertEqual(s.stats()["crawlers"]["passed"], 300)
        hit(s, "198.51.100.99", "/.git/config")
        types = [e["type"] for e in events]
        told = types.count("crawler_pass")
        self.assertTrue(10 <= told <= 11, told)
        self.assertTrue("decoy_hit" in types and "quarantine" in types)
        self.assertTrue(any(r["type"] == "decoy_hit" and r["ip"] == "198.51.100.99" for r in s.stats()["recent"]))
        self.assertGreater(s.stats()["suppressed_events"], 0)

    def test_wsgi_middleware_end_to_end(self):
        calls = []

        def app(environ, start_response):
            calls.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"app"]

        s = Shield(trust_proxy=False)
        wsgi = rs.ShieldWSGIMiddleware(app, s)

        def get(peer, path):
            out = {}
            body = b"".join(wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": "", "HTTP_HOST": "x", "REMOTE_ADDR": peer, "HTTP_USER_AGENT": GOOGLEBOT_UA},
                                 lambda status, headers, exc_info=None: out.update(status=status)))
            return out["status"], body

        self.assertEqual(get(G, "/.env"), ("200 OK", b"app"))          # reaches the application, not a decoy
        self.assertEqual(get(G, "/"), ("200 OK", b"app"))
        status, body = get(HOSTING, "/.env")
        self.assertEqual(status, "200 OK")
        self.assertNotEqual(body, b"app")
        self.assertEqual(get(HOSTING, "/")[0], "403 Forbidden")
        self.assertEqual(calls, ["/.env", "/"])


if __name__ == "__main__":
    unittest.main()
