"""Signed policy, shared quarantine and usage totals (Python). Pure in-process: no sockets are opened; the rule
server is a stubbed opener that signs its answers with a made-up pairing secret."""
import copy
import email.message
import hashlib
import hmac
import io
import json
import os
import re
import sys
import time
import unittest
import urllib.error

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]
os.environ["REDME_SHIELD_QUIET"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import redmeshield as rs  # noqa: E402
from redmeshield import Shield, inspect_policy  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "policy_vectors.json"), encoding="utf-8") as _fh:
    V = json.load(_fh)
SECRET = "shs_test"
CACHE_MAGIC = b"redme-shield-cache 2 "


def cache_blob(doc, signed=True, at=None, secret=SECRET):
    """A saved copy of the rules as the engine writes it: a MAC made with the pairing secret, a line end, then the
    payload (whether the document was signed, when it was saved, the document)."""
    payload = json.dumps({"signed": signed, "at": int(time.time()) if at is None else at, "doc": doc}, separators=(",", ":")).encode()
    return CACHE_MAGIC + hmac.new(secret.encode(), b"redme-shield lists cache\n" + payload, hashlib.sha256).hexdigest().encode() + b"\n" + payload


def read_cache(data, secret=SECRET):
    n = len(CACHE_MAGIC)
    assert data.startswith(CACHE_MAGIC) and data[n + 64:n + 65] == b"\n"
    payload = data[n + 65:]
    assert hmac.compare_digest(data[n:n + 64], hmac.new(secret.encode(), b"redme-shield lists cache\n" + payload, hashlib.sha256).hexdigest().encode())
    return json.loads(payload)


def generate(doc, gen):
    """The large inputs of the shared vectors, built the same way in every language."""
    d = copy.deepcopy(doc)
    if not gen:
        return d
    until = V["now"] + 600
    if "fleet_count" in gen:
        d["policy"]["fleet"]["q"] = [[f"45.{(i >> 14) & 255}.{(i >> 6) & 255}.{(i & 63) + 1}", until] for i in range(gen["fleet_count"])]
    if "fleet_subnet" in gen:
        d["policy"]["fleet"]["q"] = [[f"45.9.9.{i + 1}", until] for i in range(gen["fleet_subnet"])]
    if "pad_bytes" in gen:
        d["policy"]["zz_pad"] = ["a" * 1000 for _ in range(0, gen["pad_bytes"], 1000)]
    if "fleet_note" in gen:
        d["policy"]["fleet"]["note"] = "a" * gen["fleet_note"]
    if "fleet_deep" in gen:
        v = 1
        for _ in range(gen["fleet_deep"]):
            v = [v]
        d["policy"]["fleet"]["deep"] = v
    maze = d.get("policy", {}).get("maze") if isinstance(d.get("policy"), dict) else None
    central = "https://rules.example/c/tr1_0123456789_01234567_89abcdef_zc_%016x"
    if "maze_tpl_count" in gen:
        maze["tpl"] = [{"id": "t%d" % i, "layer": 4, "ct": "bin", "shape": "drip", "label": "made-up.bin"} for i in range(gen["maze_tpl_count"])]
    if "maze_fields" in gen:
        maze["tpl"][0]["fields"] = [["f%d" % i, "id"] for i in range(gen["maze_fields"])]
    if "maze_words" in gen:
        maze["words"] = [chr(97 + i % 26) + chr(97 + (i // 26) % 26) + "x" for i in range(gen["maze_words"])]
    if "maze_central" in gen:
        maze["central"] = [central % i for i in range(gen["maze_central"])]
    if "maze_notice" in gen:
        maze["notice"] = "a" * gen["maze_notice"]
    if "maze_big" in gen:
        maze["tpl"] = [{"id": "t%d" % i, "layer": 1, "ct": "json", "shape": "doc", "title": "Made-up", "fields": [["f%02d" % k + "x" * 37, "id"] for k in range(24)]} for i in range(64)]
    if "chain_count" in gen:
        d["policy"]["chain"]["oast"] = [".zz%d.example" % i for i in range(gen["chain_count"])]
    return d


class TestPolicyVectors(unittest.TestCase):
    def test_policy_vectors(self):
        for c in V["policy"]:
            with self.subTest(c["name"]):
                r = inspect_policy(generate(c["doc"], c.get("gen")), signed=c["signed"], now=V["now"], rev=c.get("held_rev"), enabled=c.get("enabled"))
                e = c["expect"]
                self.assertEqual(r["state"], e["state"])
                if "rev" in e:
                    self.assertEqual(r["rev"], e["rev"])
                if "plan" in e:
                    self.assertEqual(r["ent"]["plan"] if r["ent"] else None, e["plan"])
                for k in ("features", "limits", "over"):
                    if k in e:
                        self.assertEqual(r["ent"][k], e[k])
                if "refresh_s" in e:
                    self.assertEqual(r["ent"]["refresh_s"], e["refresh_s"])
                self.assertEqual(sorted(r["sections"]), sorted(e.get("sections", [])))
                self.assertEqual(r["rejected"], e.get("rejected", {}))
                if "fleet" in e:
                    self.assertEqual(r["sections"]["fleet"], e["fleet"])
                if "fleet_size" in e:
                    self.assertEqual(len(r["sections"]["fleet"]), e["fleet_size"])
                if "maze" in e:
                    m = r["sections"]["maze"]
                    self.assertEqual({"mode": m["mode"], "tpl": [t["id"] for t in m["tpl"]], "limits": m["limits"], "words": len(m["words"]),
                                      "central": len(m["central"]), "notice": len(m["notice"])}, e["maze"])
                if "chain" in e:
                    got = r["sections"]["chain"]["oast"]
                    self.assertEqual(len(got) if isinstance(e["chain"], int) else got, e["chain"])

    def test_numbers_that_are_not_finite_are_refused(self):
        doc = json.loads('{"policy": {"rev": 1, "fleet": {"x": NaN, "q": []}}}')
        self.assertEqual(inspect_policy(doc, signed=True)["rejected"], {"fleet": "bad_number"})
        doc = json.loads('{"policy": {"rev": Infinity}}')
        self.assertEqual(inspect_policy(doc, signed=True)["state"], "bad_rev")
        doc = json.loads('{"policy": {"rev": true}}')
        self.assertEqual(inspect_policy(doc, signed=True)["state"], "bad_rev")
        doc = json.loads('{"policy": {"rev": 1, "fleet": {"q": [["45.1.2.3", true]]}}}')
        self.assertEqual(inspect_policy(doc, signed=True)["rejected"], {"fleet": "bad_entry"})


# ---- a rule server in the test process ------------------------------------------------------------------------------

class _Resp:
    def __init__(self, status, body, headers):
        self.status = status
        self._body = body if isinstance(body, bytes) else body.encode()
        self.headers = email.message.Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class RuleServer:
    def __init__(self, **kw):
        self.doc = {"version": "v1"}
        self.sign = True
        self.sign304 = True
        self.bad304 = False
        self.not_modified = False
        self.down = False
        self.usage = []
        self.usage_status = 200
        self.list_headers = []
        self.other = []
        self.bodies = []
        self.etag_header = None
        self._saved = (rs._OPENER, rs.threading.Thread)
        rs._OPENER = self

        class _NoThread:
            def __init__(self, *a, **k):
                pass

            def start(self):
                pass

        rs.threading.Thread = _NoThread  # a paired engine, without its background loops
        self.events = []
        try:
            self.s = Shield(url="https://rules.invalid", key_id="sk_test_000000000000", secret=SECRET, on_event=self.events.append, **kw)
        finally:
            rs.threading.Thread = self._saved[1]

    def restore(self):
        rs._OPENER = self._saved[0]

    def open(self, req, timeout=None):
        path = req.full_url.split("rules.invalid", 1)[1]
        hdr = {k.lower(): v for k, v in req.header_items()}
        if self.down:
            raise urllib.error.URLError("down")
        if path == "/v1/lists":
            self.list_headers.append(hdr)
            if self.not_modified:
                h304 = email.message.Message()
                if self.bad304:
                    h304["x-shield-resp-sig"] = "0" * 64
                elif self.sign and self.sign304:
                    h304["x-shield-resp-sig"] = hmac.new(SECRET.encode(), f"resp\n{hdr['x-shield-nonce']}\n304\n{hashlib.sha256(b'').hexdigest()}".encode(), hashlib.sha256).hexdigest()
                raise urllib.error.HTTPError(req.full_url, 304, "not modified", h304, io.BytesIO(b""))
            body = json.dumps(self.doc).encode()
            headers = {"ETag": self.etag_header} if self.etag_header else {}
            if self.sign:
                headers["x-shield-resp-sig"] = hmac.new(SECRET.encode(), f"resp\n{hdr['x-shield-nonce']}\n200\n{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
            return _Resp(200, body, headers)
        self.other.append((path, hdr))
        self.bodies.append(req.data.decode() if req.data else "null")
        if path == "/v1/usage":
            self.usage.append(json.loads(req.data))
            if self.usage_status == 0:
                raise urllib.error.URLError("down")
            if self.usage_status >= 300:
                raise urllib.error.HTTPError(req.full_url, self.usage_status, "err", email.message.Message(), io.BytesIO(b"{}"))
        return _Resp(200, b'{"ok":true}', {})


def fleet_doc(rev, addresses, **extra):
    now = int(time.time())
    d = {"version": f"v{rev}-{len(addresses)}-{time.monotonic()}", "seq": 1000 + rev, "ent": {"plan": "pro", "features": ["fleet"], "refresh_s": 30},
         "policy": {"rev": rev, "fleet": {"ttl_s": 1800, "q": [[a, now + 600] for a in addresses]}}}
    d.update(extra)
    return d


def get(s, ip, host="app.example.com", path="/account", **kw):
    return s.decide_request("GET", path, "", host, ip, kw.pop("headers", None), **kw)


def status(d):
    return d[0] if d else None


class PolicyCase(unittest.TestCase):
    def server(self, **kw):
        h = RuleServer(**kw)
        self.addCleanup(h.restore)
        return h


def read_caps(raw: bytes):
    """How a rule server reads the capability header (the rule is written out in caps_vectors.json)."""
    if not raw or len(raw) > 200 or any(b < 0x20 or b > 0x7E for b in raw):
        return False, []
    seen: dict = {}
    for part in raw.decode("latin-1").lower().split(";"):
        m = re.fullmatch(r"([a-z]{1,12})([0-9]{1,3})", part.strip(" "))
        if m:
            seen[m.group(1)] = max(seen.get(m.group(1), 0), int(m.group(2)))
    if seen.get("p", 0) < 2:
        return False, []
    return True, [z for z in ("dlp", "maze", "chain", "fleet") if seen.get(z, 0) >= 1]


class TestCapabilities(PolicyCase):
    def test_every_header_this_engine_can_build_is_read_as_intended(self):
        with open(os.path.join(os.path.dirname(__file__), "caps_vectors.json"), encoding="utf-8") as fh:
            cases = json.load(fh)["cases"]
        self.assertGreaterEqual(len(cases), 70)
        for c in cases:
            self.assertEqual(read_caps(bytes.fromhex(c["hex"])), (c["v2"], c["zones"]), c["text"])
        built = set()
        # Every combination of the local switches (288).
        for policy in ("", "off"):
            for fleet in ("", "off"):
                for dlp in ("off", "detect", "swap"):
                    for maze in ("off", "observe", "on"):
                        for chain in ("", "off"):
                            for usage in (True, False):
                                for scope in ("", "ip+ua"):
                                    h = self.server(policy=policy, fleet=fleet, dlp=dlp, maze=maze, chain=chain, usage=usage, quarantine_scope=scope)
                                    h.restore()
                                    caps = h.s._caps
                                    built.add(caps)
                                    self.assertRegex(caps, r"\A(?:[a-z]{1,12}[0-9]{1,3}(?:;[a-z]{1,12}[0-9]{1,3})*)?\Z")
                                    self.assertLessEqual(len(caps), 200)
                                    want = [] if policy == "off" else [z for z, on in (("dlp", dlp != "off"), ("maze", maze != "off" and not scope),
                                                                                         ("chain", chain != "off"), ("fleet", fleet != "off" and not scope)) if on]
                                    self.assertEqual(read_caps(caps.encode("latin-1")), (policy != "off", want), caps)
                                    self.assertEqual("usage1" in caps.split(";"), usage)
        self.assertIn("p2;fleet1;dlp1;maze1;chain1;usage1;td1", built)
        self.assertIn("", built)

    def test_sent_with_rule_updates_only_and_follow_the_local_switches(self):
        h = self.server()
        h.s.refresh_now()
        h.s._call("POST", "/v1/events", b"{}")
        self.assertEqual(h.list_headers[0].get("x-shield-caps"), "p2;fleet1;chain1;usage1;td1")
        self.assertEqual(len(h.other), 1)
        self.assertNotIn("x-shield-caps", h.other[0][1])
        h.restore()
        for kw, want in (({"fleet": "off"}, "p2;chain1;usage1;td1"), ({"usage": False}, "p2;fleet1;chain1;td1"), ({"policy": "off"}, "usage1"),
                         ({"quarantine_scope": "ip+ua"}, "p2;chain1;usage1;td1"), ({"policy": "off", "usage": False}, None),
                         ({"chain": "off"}, "p2;fleet1;usage1;td1"), ({"maze": "on"}, "p2;fleet1;maze1;chain1;usage1;td1"),
                         ({"maze": "on", "quarantine_scope": "ip+ua"}, "p2;chain1;usage1;td1")):
            h = self.server(**kw)
            h.s.refresh_now()
            self.assertEqual(h.list_headers[0].get("x-shield-caps"), want, kw)
            h.restore()
        for env, want in (({"REDME_SHIELD_FLEET": "off"}, "p2;chain1;usage1;td1"), ({"REDME_SHIELD_USAGE": "0"}, "p2;fleet1;chain1;td1"), ({"REDME_SHIELD_POLICY": "off"}, "usage1"),
                          ({"REDME_SHIELD_CHAIN": "off"}, "p2;fleet1;usage1;td1"), ({"REDME_SHIELD_MAZE": "observe"}, "p2;fleet1;maze1;chain1;usage1;td1")):
            os.environ.update(env)
            try:
                h = self.server()
                h.s.refresh_now()
                self.assertEqual(h.list_headers[0].get("x-shield-caps"), want, env)
                h.restore()
            finally:
                for k in env:
                    del os.environ[k]


class TestSharedQuarantine(PolicyCase):
    def test_refused_like_a_local_quarantine(self):
        h = self.server()
        h.doc = fleet_doc(1, ["45.1.2.3"])
        self.assertTrue(h.s.refresh_now())
        local = Shield()
        local.decide_request("GET", "/.env", "", "", "45.1.2.3")
        want = local.decide_request("GET", "/account", "", "", "45.1.2.3")
        got = get(h.s, "45.1.2.3")
        self.assertEqual((tuple(got), got.headers), (tuple(want), want.headers))
        self.assertIsNone(get(h.s, "45.1.2.4"))
        st = h.s.stats()
        self.assertEqual(st["fleet"], {"enabled": True, "addresses": 1, "refused": 1})
        self.assertEqual(st["by_rule"]["fleet"], 1)
        self.assertEqual(st["cloud"]["policy"]["sections"], ["fleet"])
        self.assertEqual(st["cloud"]["policy"]["plan"], "pro")
        self.assertEqual(st["cloud"]["policy"]["rev"], 1)
        self.assertTrue(h.s.blocked(ip="45.1.2.3"))

    def test_unsigned_plan_and_policy_are_ignored_the_rest_is_used(self):
        # With `require_signed_lists=False` an unsigned rules document is still taken (the 6.4.0 behaviour).
        h = self.server(require_signed_lists=False)
        h.sign = False
        h.doc = dict(fleet_doc(1, ["45.1.2.3"]), ip=["45.7.7.7"])
        self.assertTrue(h.s.refresh_now())  # a rule server that has never signed an answer for this process
        self.assertIsNone(get(h.s, "45.1.2.3"), "unsigned policy must not act")
        self.assertEqual(status(get(h.s, "45.7.7.7")), 403)
        p = h.s.stats()["cloud"]["policy"]
        self.assertEqual((h.s.stats()["fleet"]["addresses"], p["plan"], p["rev"], p["sections"], p["refresh_s"]), (0, None, None, [], None))
        # A signed policy in force is neither replaced nor removed by an unsigned document.
        h.sign = True
        h.doc = fleet_doc(2, ["45.1.2.3"])
        h.s.refresh_now()
        h.sign = False
        h.doc = dict(fleet_doc(3, ["45.1.2.9"]), ip=["45.9.9.9"])
        self.assertTrue(h.s.refresh_now(), "require_signed_lists=False: the lists of an unsigned document are taken")
        self.assertEqual(status(get(h.s, "45.9.9.9")), 403)
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        self.assertIsNone(get(h.s, "45.1.2.9"))
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rev"], 2)

    def test_crawlers_allow_list_protected_qa_token_and_shared_addresses_pass(self):
        token = "qa-token-0123456789abcdef"
        h = self.server(allow_ips=["45.1.2.7"], is_protected=lambda req: bool(req), test_token=token)
        h.doc = fleet_doc(1, ["66.249.66.1", "45.1.2.7", "45.1.2.3"])
        h.s.refresh_now()
        self.assertEqual(h.s.crawler_of("66.249.66.1"), "googlebot")
        self.assertIsNone(get(h.s, "66.249.66.1"), "a known crawler is never refused")
        self.assertEqual(h.s.stats()["crawlers"]["by_rule"]["fleet"], 1)
        self.assertIsNone(get(h.s, "45.1.2.7"), "allow-listed address")
        self.assertIsNone(get(h.s, "45.1.2.3", req={"user": 1}), "protected caller")
        self.assertEqual(h.s.stats()["protected_hits"], 1)
        self.assertIsNone(get(h.s, "45.1.2.3", headers={"x-redme-shield-test": token}), "QA token")
        self.assertIsNone(get(h.s, "45.1.2.3", client_scope="45.9.9.9"), "the address may be a shared intermediary")
        self.assertFalse(h.s.blocked(ip="45.1.2.3", scope="45.9.9.9"))
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        self.assertEqual(h.s.stats()["fleet"]["refused"], 1)

    def test_observe_mode_counts_and_does_not_refuse(self):
        h = self.server(mode="observe")
        h.doc = fleet_doc(1, ["45.1.2.3"])
        h.s.refresh_now()
        self.assertIsNone(get(h.s, "45.1.2.3"))
        self.assertEqual(h.s.stats()["observe"]["by_rule"]["fleet"], 1)
        self.assertEqual(h.s.stats()["fleet"]["refused"], 0)

    def test_ends_at_its_own_time_when_dropped_and_when_withdrawn(self):
        h = self.server()
        h.doc = fleet_doc(1, ["45.1.2.3", "45.1.2.4", "45.1.2.5"])
        h.doc["policy"]["fleet"]["q"][0][1] = int(time.time()) + 2
        h.s.refresh_now()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        time.sleep(2.1)
        self.assertIsNone(get(h.s, "45.1.2.3"), "ended")
        self.assertEqual(status(get(h.s, "45.1.2.4")), 403)
        h.doc = fleet_doc(2, ["45.1.2.5"])
        h.s.refresh_now()
        self.assertIsNone(get(h.s, "45.1.2.4"), "no longer listed")
        self.assertEqual(status(get(h.s, "45.1.2.5")), 403)
        h.doc = {"version": "v-none", "seq": 5000, "ent": {"plan": "free"}}
        h.s.refresh_now()
        self.assertIsNone(get(h.s, "45.1.2.5"), "policy withdrawn")
        self.assertEqual(h.s.stats()["cloud"]["policy"]["sections"], [])
        self.assertEqual(h.s.stats()["cloud"]["policy"]["plan"], "free")


class TestExpiryAndRollback(PolicyCase):
    def test_expired_lists_take_plan_and_policy_and_an_unconfirmed_policy_expires(self):
        h = self.server(lists_max_stale=60.0)
        h.doc = fleet_doc(4, ["45.1.2.3"])
        h.s.refresh_now()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        h.s._cloud["lists_ok"] -= 120.0
        h.s._expire_lists_if_stale()
        self.assertIsNone(get(h.s, "45.1.2.3"))
        p = h.s.stats()["cloud"]["policy"]
        self.assertEqual((p["plan"], p["rev"], p["sections"], p["refresh_s"]), (None, None, [], None))
        # After expiry there is no mark left: the same revision is accepted again.
        h.s.refresh_now()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        # Updates keep arriving, but an older revision does not replace the policy in force. A signed not-modified
        # for the current document still confirms it.
        h.s._pol["ok_at"] -= 120.0
        h.sign = True
        h.doc = fleet_doc(3, ["45.1.2.9"], seq=2000)
        h.s.refresh_now()
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"].get("policy"), "rev_rollback")
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403, "the newer policy stays")
        self.assertIsNone(get(h.s, "45.1.2.9"), "the older one is not applied")
        h.not_modified = True
        h.sign304 = True
        h.s.refresh_now()
        h.s._expire_lists_if_stale()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403, "a signed not-modified confirms the current policy")
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rev"], 4)
        self.assertIsNotNone(h.s._etag, "the signed not-modified keeps the current version")

    def test_a_rule_update_is_asked_for_by_the_version_the_document_names_never_by_a_validator_of_the_response(self):
        h = self.server()
        # The answer carries an ETag header that is not the version of the document (a proxy or a cache may add one).
        h.etag_header = 'W/"zz-added-on-the-way"'
        h.doc = {"version": "v7-of-the-document", "seq": 7, "ip": ["45.3.3.3"]}
        self.assertTrue(h.s.refresh_now())
        h.not_modified = True
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(h.list_headers[-1].get("if-none-match"), "v7-of-the-document")
        self.assertTrue(h.s.stats()["cloud"]["signed_lists"])
        self.assertTrue(h.s.blocked(ip="45.3.3.3"), 'the signed "not modified" confirmed the rules in use')
        self.assertLessEqual(h.s.stats()["cloud"]["lists_age_s"], 1)

    def test_unsigned_compatibility_mode_keeps_the_policy_in_force_confirmable(self):
        h = self.server(require_signed_lists=False, lists_max_stale=60.0)
        h.doc = fleet_doc(6, ["45.1.2.3"])
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        h.sign = False
        h.doc = {"version": "plain", "seq": 2000}
        ok_at = h.s._pol["ok_at"] = time.monotonic() - 50.0
        h.s._cloud["lists_ok"] = time.monotonic()
        self.assertTrue(h.s.refresh_now())
        self.assertEqual((h.s._pol["rev"], h.s._pol["ok_at"]), (6, ok_at), "an unsigned 200 leaves the signed policy untouched")
        h.not_modified = True
        lists_ok = h.s._cloud["lists_ok"] = h.s._cloud["lists_ok"] - 10.0
        self.assertTrue(h.s.refresh_now())
        self.assertGreater(h.s._cloud["lists_ok"], lists_ok)
        self.assertGreater(h.s._pol["ok_at"], ok_at, "the allowed 304 confirms the policy in force")
        self.assertTrue(h.s._pol["confirmable"])
        h.s._pol["ok_at"] -= 120.0
        h.s._cloud["lists_ok"] = time.monotonic()
        h.s._expire_lists_if_stale()
        self.assertIsNone(get(h.s, "45.1.2.3"), "the policy still has a bounded lifetime when no later 304 confirms it")
        h.not_modified = False
        h.sign = False
        h.doc = fleet_doc(7, ["45.1.2.9"])
        self.assertTrue(h.s.refresh_now())
        self.assertFalse(h.s._pol["confirmable"], "an unsigned policy body is a change, not confirmation of the old policy")
        # ... so a "not modified" answer after it does not make the old policy live longer.
        h.not_modified = True
        h.s._pol["ok_at"] -= 10.0
        before = h.s._pol["ok_at"]
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(h.s._pol["ok_at"], before, "the old policy keeps its age")
        h.doc = {"version": "plain-2", "seq": 2002}
        h.not_modified = False
        self.assertTrue(h.s.refresh_now())
        self.assertTrue(h.s._pol["confirmable"], "a later document without policy data restores allowed 304 confirmation")
        h.restore()

    def test_not_modified_confirms_the_policy_in_force(self):
        h = self.server(lists_max_stale=60.0)
        h.doc = fleet_doc(4, ["45.1.2.3"])
        h.s.refresh_now()
        h.s._pol["ok_at"] -= 50.0
        h.not_modified = True
        h.s.refresh_now()
        h.s._pol["ok_at"] -= 50.0
        h.s._expire_lists_if_stale()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)

    def test_a_field_in_a_form_this_engine_does_not_use_is_left_out_alone(self):
        h = self.server()
        h.doc = {"version": "forms-1", "seq": 700, "ip": ["45.7.7.9"], "cidr": "none", "dynamic_prefixes": {"/zz-made-up/": "env"},
                 "dynamic_decoys": {"/zz-made-up.txt": "env", "/zz-other.txt": 7}, "dynamic_uas": ["zzmadeupscanner", 7], "server_notice": 5,
                 "zz_later_addition": {"a": [1, 2]}, "ent": {"plan": "pro"}, "policy": {"rev": 3}}
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(h.s.stats()["cloud"]["state"], "ok")
        self.assertEqual(status(get(h.s, "45.7.7.9")), 403, "the address list of that document is in force")
        self.assertEqual(h.s.stats()["cloud"]["policy"]["plan"], "pro")
        self.assertIsNone(get(h.s, "45.7.7.10", path="/zz-made-up/x"), "a prefix list sent as an object is not read")
        self.assertEqual(status(get(h.s, "45.7.7.11", path="/zz-made-up.txt")), 200, "the decoy with a text value is in force")
        self.assertEqual(status(get(h.s, "45.7.7.12", path="/zz-other.txt")), 200, "a value that is not text: the usual kind of decoy")
        # The same prefixes sent as a list are in force.
        h.doc = {"version": "forms-2", "seq": 701, "dynamic_prefixes": ["/zz-made-up/"]}
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(status(get(h.s, "45.7.7.13", path="/zz-made-up/x")), 200, "a prefix list sent as a list is read")

    def test_a_rules_document_older_than_the_one_in_use_is_refused_as_a_whole(self):
        h = self.server()
        h.doc = {"version": "a", "seq": 500, "ip": ["45.7.7.7"]}
        self.assertTrue(h.s.refresh_now())
        h.doc = {"version": "b", "seq": 499, "ip": ["45.8.8.8"]}
        self.assertFalse(h.s.refresh_now())
        self.assertIn("stale_lists_rejected", h.s.last_error)
        self.assertEqual(status(get(h.s, "45.7.7.7")), 403)
        self.assertIsNone(get(h.s, "45.8.8.8"))
        st = h.s.stats()["cloud"]
        self.assertEqual((st["state"], st["consecutive_failures"]), ("ok", 0), "not a connection failure")
        h.doc = {"version": "c", "seq": 500, "ip": ["45.8.8.8"]}
        self.assertTrue(h.s.refresh_now(), "the same mark is not older")
        h.doc = {"version": "d", "ip": ["45.6.6.6"]}
        self.assertTrue(h.s.refresh_now(), "a document without a mark is handled as before")
        # An unsigned document cannot raise the mark.
        h.sign = False
        h.doc = {"version": "e", "seq": 9000000, "ip": []}
        self.assertFalse(h.s.refresh_now())
        h.sign = True
        h.doc = {"version": "f", "seq": 501, "ip": ["45.5.5.5"]}
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(status(get(h.s, "45.5.5.5")), 403)
        h.restore()
        # A new process has no mark.
        h2 = self.server()
        h2.doc = {"version": "b", "seq": 1, "ip": ["45.8.8.8"]}
        self.assertTrue(h2.s.refresh_now())

    def test_a_failed_section_is_dropped_alone_reported_once_and_comes_back(self):
        h = self.server()
        h.doc = fleet_doc(1, ["45.1.2.3"])
        h.s.refresh_now()
        h.doc = fleet_doc(2, ["45.1.2.3", "10.0.0.1"], ip=["45.7.7.7"])
        h.s.refresh_now()
        self.assertIsNone(get(h.s, "45.1.2.3"), "the whole section is dropped, not only the bad entry")
        self.assertEqual(status(get(h.s, "45.7.7.7")), 403, "everything else works as before")
        p = h.s.stats()["cloud"]["policy"]
        self.assertEqual((p["rejected"], p["sections"], p["rev"], p["plan"]), ({"fleet": "private_address"}, [], 2, "pro"))
        self.assertEqual([e for e in h.events if e.get("type") == "policy_rejected"], [{"type": "policy_rejected", "section": "fleet", "reason": "private_address"}])
        self.assertEqual(len([e for e in h.events if e.get("type") == "log" and e.get("code") == "policy_rejected"]), 1)
        h.s.refresh_now()
        self.assertEqual(len([e for e in h.events if e.get("type") == "policy_rejected"]), 1, "not repeated on every update")
        h.doc = fleet_doc(3, ["45.1.2.3"])
        h.s.refresh_now()
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403)
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"], {})
        # A policy refused as a whole turns every section off.
        h.doc = {"version": "bad", "seq": 9000, "policy": "on"}
        h.s.refresh_now()
        self.assertIsNone(get(h.s, "45.1.2.3"))
        self.assertEqual(h.s.stats()["cloud"]["policy"]["rejected"], {"policy": "bad_type"})

    def test_refresh_interval_follows_the_signed_suggestion(self):
        h = self.server()

        def nxt():
            t = time.monotonic()
            h.s.refresh_now()
            return round(h.s._cloud["next_refresh"] - t)

        h.doc = {"version": "a"}
        self.assertEqual(nxt(), 30)
        h.doc = {"version": "b", "ent": {"plan": "pro", "refresh_s": 60}}
        self.assertEqual(nxt(), 60)
        h.doc = {"version": "c", "ent": {"plan": "pro", "refresh_s": 2}}
        self.assertEqual(nxt(), 15)
        h.doc = {"version": "d", "ent": {"plan": "pro", "refresh_s": 100000}}
        self.assertEqual(nxt(), 300)
        h.sign = False
        h.doc = {"version": "e", "ent": {"plan": "pro", "refresh_s": 15}}
        self.assertEqual(nxt(), 300, "an unsigned suggestion changes nothing")
        h.sign = True
        h.doc = {"version": "f"}
        self.assertEqual(nxt(), 30, "no suggestion: the configured interval")
        h.doc = {"version": "g", "ent": {"plan": "pro", "refresh_s": 15}}
        nxt()
        h.down = True
        h.s.refresh_now()
        wait = h.s._cloud["next_refresh"] - time.monotonic()
        self.assertTrue(40 < wait < 80, f"backoff is counted from the configured interval ({wait})")

    def test_plan_and_policy_are_not_written_to_the_lists_cache(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cache = os.path.join(tmp, "lists.json")
            h = self.server(cache_path=cache)
            h.doc = dict(fleet_doc(1, ["45.1.2.3"]), ip=["45.7.7.7"])
            h.s.refresh_now()
            with open(cache, "rb") as fh:
                kept = read_cache(fh.read())
            self.assertNotIn("policy", kept["doc"])
            self.assertNotIn("ent", kept["doc"])
            self.assertEqual(kept["doc"]["ip"], ["45.7.7.7"])
            self.assertIs(kept["signed"], True)
            self.assertEqual(sorted(os.listdir(tmp)), ["lists.json"], "no temporary file is left")
            h.restore()
            # A cache file that carries a policy (written by hand, or by someone else) never applies it.
            with open(cache, "wb") as fh:
                fh.write(cache_blob(dict(fleet_doc(9, ["45.1.2.3"]), ip=["45.7.7.8"])))
            os.chmod(cache, 0o600)
            h2 = self.server(cache_path=cache)
            self.assertEqual(status(get(h2.s, "45.7.7.8")), 403, "the addresses of that file are in force")
            self.assertIsNone(get(h2.s, "45.1.2.3"))
            self.assertEqual(h2.s.stats()["fleet"]["addresses"], 0)


class TestSignedRuleUpdates(PolicyCase):
    def test_signed_rule_updates_are_the_default_an_unsigned_rules_document_is_refused_from_the_first_answer_on(self):
        h = self.server()
        h.sign = False
        h.doc = {"version": "u", "ip": ["45.7.7.7"], "dynamic_uas": ["zz-made-up-agent"], "dynamic_decoys": {"/zz-made-up.txt": "env"}}
        self.assertFalse(h.s.refresh_now())
        self.assertIn("unsigned_lists_rejected", h.s.last_error)
        self.assertTrue(any(e.get("code") == "unsigned_lists" for e in h.events))
        self.assertIsNone(get(h.s, "45.7.7.7"))
        self.assertIsNone(get(h.s, "45.9.9.1", headers={"user-agent": "zz-made-up-agent"}), "nothing of the refused document is in force")
        h.sign = True
        self.assertTrue(h.s.refresh_now(), h.s.last_error)
        self.assertEqual(status(get(h.s, "45.7.7.7")), 403)
        self.assertEqual(status(get(h.s, "45.9.9.1", headers={"user-agent": "zz-made-up-agent"})), 403)

    def test_an_unsigned_answer_after_a_signed_one_is_refused_unless_the_operator_switched_the_requirement_off(self):
        h = self.server()
        h.doc = {"version": "a", "ip": ["45.7.7.7"]}
        self.assertTrue(h.s.refresh_now())
        h.sign = False
        h.doc = {"version": "b", "ip": ["45.8.8.8"], "dynamic_uas": ["chrome/"]}
        self.assertFalse(h.s.refresh_now())
        self.assertIn("unsigned_lists_rejected", h.s.last_error)
        self.assertEqual(status(get(h.s, "45.7.7.7")), 403, "the signed rules stay in force")
        self.assertIsNone(get(h.s, "45.8.8.8"))
        self.assertTrue(any(e.get("code") == "unsigned_lists" for e in h.events))
        h.sign = True
        self.assertTrue(h.s.refresh_now())
        self.assertEqual(status(get(h.s, "45.8.8.8")), 403)
        h.restore()
        # The operator switches it off: in the code, or with an "off" word in the environment.
        for kw, env in (({"require_signed_lists": False}, {}), ({}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": "0"}), ({}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": "off"}),
                        ({}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": "False"}), ({}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": " no "})):
            os.environ.update(env)
            try:
                h = self.server(**kw)
                h.sign = False
                h.doc = {"version": "a", "ip": ["45.7.7.7"]}
                self.assertTrue(h.s.refresh_now(), f"{kw} {env}: an unsigned document is taken from the first answer on")
                self.assertEqual(status(get(h.s, "45.7.7.7")), 403)
                h.sign = True
                h.doc = {"version": "b", "ip": ["45.7.7.7"]}
                self.assertTrue(h.s.refresh_now())
                h.sign = False
                h.doc = {"version": "c", "ip": ["45.8.8.8"]}
                self.assertTrue(h.s.refresh_now(), f"{kw} {env}")
                self.assertEqual(status(get(h.s, "45.8.8.8")), 403)
                h.restore()
            finally:
                for k in env:
                    del os.environ[k]
        # Any other value of the variable (or none, or an empty one) leaves the requirement on.
        for env in ({}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": ""}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": "1"}, {"REDME_SHIELD_REQUIRE_SIGNED_LISTS": "maybe"}):
            os.environ.update(env)
            try:
                h = self.server()
                h.sign = False
                h.doc = {"version": "a", "ip": ["45.7.7.7"]}
                self.assertFalse(h.s.refresh_now(), str(env))
                h.restore()
            finally:
                for k in env:
                    del os.environ[k]
        # `require_signed_lists=True` refuses an unsigned document from the start.
        h = self.server(require_signed_lists=True)
        h.sign = False
        h.doc = {"version": "a", "ip": ["45.7.7.7"]}
        self.assertFalse(h.s.refresh_now())
        self.assertIsNone(get(h.s, "45.7.7.7"))

    def test_not_modified_an_unsigned_answer_does_not_confirm_signed_rules_and_the_whole_document_is_asked_for_again_after_a_while(self):
        h = self.server(lists_max_stale=60.0)
        h.doc = fleet_doc(4, ["45.1.2.3"])
        self.assertTrue(h.s.refresh_now())
        ok_at = h.s._pol["ok_at"] = h.s._pol["ok_at"] - 50.0
        lists_ok = h.s._cloud["lists_ok"] = h.s._cloud["lists_ok"] - 50.0
        h.not_modified = True
        h.sign304 = False
        h.s.refresh_now()
        self.assertEqual(h.s._pol["ok_at"], ok_at, "the policy keeps its age")
        self.assertEqual(h.s._cloud["lists_ok"], lists_ok, "the rules keep their age")
        self.assertEqual(h.s.stats()["cloud"]["consecutive_failures"], 0, "the server answered: not a connection failure")
        self.assertTrue(h.list_headers[-1].get("if-none-match"), "the version is still sent")
        # After the re-check time without a signed answer the engine asks for the document itself.
        h.s._cloud["signed_at"] -= 2 * 3600
        h.s.refresh_now()
        h.not_modified = False
        self.assertTrue(h.s.refresh_now())
        self.assertNotIn("if-none-match", h.list_headers[-1], "asked without a version")
        self.assertGreater(h.s._cloud["lists_ok"], lists_ok)
        # A signed "not modified" confirms.
        h.not_modified = True
        h.sign304 = True
        before = h.s._cloud["lists_ok"] = h.s._cloud["lists_ok"] - 10.0
        self.assertTrue(h.s.refresh_now())
        self.assertGreater(h.s._cloud["lists_ok"], before)

    def test_not_modified_needs_a_version_that_was_sent_and_a_signature_that_is_right(self):
        h = self.server()
        # No version was sent: a "not modified" answer is a failed call.
        h.not_modified = True
        self.assertFalse(h.s.refresh_now())
        self.assertIn("unexpected_304", h.s.last_error)
        self.assertEqual(h.s.stats()["cloud"]["consecutive_failures"], 1)
        h.not_modified = False
        h.doc = fleet_doc(1, ["45.1.2.3"])
        self.assertTrue(h.s.refresh_now())
        # A signature that is not the one of this request: a failed call, the rules are not confirmed.
        h.s._cloud["lists_ok"] = lists_ok = h.s._cloud["lists_ok"] - 10.0
        h.not_modified = True
        h.bad304 = True
        self.assertFalse(h.s.refresh_now())
        self.assertIn("bad_response_signature", h.s.last_error)
        self.assertEqual(h.s._cloud["lists_ok"], lists_ok)
        self.assertEqual(h.s.stats()["cloud"]["consecutive_failures"], 1)
        self.assertEqual(status(get(h.s, "45.1.2.3")), 403, "what is in force stays in force")

    def test_the_version_of_a_rules_document_goes_back_to_the_server_only_as_a_short_printable_token(self):
        h = self.server()
        for bad in ("v1\r\nx-injected: 1", "v\u00e9", "a b", "x" * 129, 7, None, "", "v1\n"):
            h.doc = {"version": bad, "ip": ["45.7.7.7"]}
            self.assertTrue(h.s.refresh_now(), str(bad))
            h.doc = {"version": "next", "ip": ["45.8.8.8"]}
            self.assertTrue(h.s.refresh_now(), f"the update after {bad!r}")
            self.assertNotIn("if-none-match", h.list_headers[-1])
            self.assertEqual(status(get(h.s, "45.8.8.8")), 403)
        h.s.refresh_now()
        self.assertEqual(h.list_headers[-1]["if-none-match"], "next")
        h.doc = {"version": "x" * 128, "ip": []}
        self.assertTrue(h.s.refresh_now())
        h.s.refresh_now()
        self.assertEqual(h.list_headers[-1]["if-none-match"], "x" * 128)


class TestDecoyReport(PolicyCase):
    def test_the_path_as_written_only_for_a_decoy_path_itself_and_a_request_a_browser_sent_is_marked_and_quarantines_nobody(self):
        h = self.server()
        h.doc = {"version": "p", "dynamic_prefixes": ["/backup/"]}
        self.assertTrue(h.s.refresh_now())

        def ask(path, ip, headers=None):
            return h.s.decide_request("GET", path, "", "app.example.com", ip, headers or {})

        self.assertEqual(status(ask("/backup/jane.doe@example.com/reset/tok3nvalue99887766", "45.4.0.1")), 200)
        self.assertEqual(status(ask("/.env", "45.4.0.2")), 200)
        self.assertEqual(status(ask("/.env", "45.4.0.3", {"sec-fetch-site": "cross-site", "sec-fetch-dest": "image"})), 200)
        self.assertIsNone(ask("/account", "45.4.0.3"), "the visitor is not quarantined")
        self.assertEqual(status(ask("/account", "45.4.0.2")), 403)
        sent = []
        while not h.s._q.empty():
            sent.append(h.s._q.get_nowait())
        by = {e["ip"]: e["detail"] for e in sent if e["kind"] == "decoy_hit"}
        self.assertTrue(by.get("45.4.0.1") and by.get("45.4.0.2") and by.get("45.4.0.3"), str(sent)[:400])
        self.assertNotIn("jane", json.dumps(by["45.4.0.1"]))
        self.assertNotIn("tok3n", json.dumps(by["45.4.0.1"]))
        self.assertEqual(by["45.4.0.2"]["path"], "/.env")
        self.assertNotIn("browser", by["45.4.0.2"])
        self.assertEqual([by["45.4.0.3"]["browser"], by["45.4.0.3"]["narrow"]], [True, True])
        self.assertEqual(h.s.stats()["decoy_browser"], 1)
        # A report says in a few fixed words how the request was put together, never a value of a header.
        self.assertEqual(by["45.4.0.3"]["hdr_sig"], "sf:xsite")
        self.assertNotIn("hdr_sig", by["45.4.0.2"])
        # A canary in a credential header of a request a browser assembled: refused, nobody quarantined, and reported
        # with the mark and without what ties addresses together.
        canary = h.s.mint_canary("45.4.0.9", "env")
        via_browser = {"authorization": "Bearer " + canary, "origin": "https://app.example.com", "accept": "application/json", "accept-language": "ko",
                       "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty", "cookie": "sid=zz-not-reported"}
        self.assertEqual(status(ask("/api/me", "45.4.0.4", via_browser)), 403)
        self.assertIsNone(ask("/account", "45.4.0.4"), "the visitor is not quarantined")
        self.assertEqual(status(ask("/api/me", "45.4.0.5", {"authorization": "Bearer " + canary})), 403)
        self.assertEqual(status(ask("/account", "45.4.0.5")), 403)
        sent = []
        while not h.s._q.empty():
            sent.append(h.s._q.get_nowait())
        seen = [e for e in sent if e["kind"] == "canary_seen"]
        self.assertEqual(len(seen), 1, str(sent)[:600])
        self.assertEqual(seen[0]["ip"], "45.4.0.4")
        self.assertEqual(seen[0]["detail"], {"path": "/api/me", "where": "browser", "ua": "", "narrow": True, "browser": True, "hdr_sig": "ac:json|al|sf|au|ck"})
        self.assertNotIn(canary, json.dumps(seen))
        self.assertNotIn("zz-not-reported", json.dumps(seen))
        self.assertEqual([(e["ip"], e["detail"].get("browser")) for e in sent if e["kind"] == "canary_trip"], [("45.4.0.5", None)])
        # A browser marker is any of the three headers; a request from a tool carries none.
        for i, hdr in enumerate(({"origin": "https://forum.example"}, {"upgrade-insecure-requests": "1"})):
            ip = f"45.4.1.{i + 1}"
            self.assertEqual(status(ask("/wp-config.php", ip, hdr)), 200)
            self.assertIsNone(ask("/account", ip), str(hdr))
        self.assertEqual(h.s.stats()["decoy_browser"], 3)


class TestUsage(PolicyCase):
    def test_totals_only_and_a_failed_report_changes_nothing(self):
        h = self.server(allow_paths=["/healthz"])
        h.doc = fleet_doc(1, ["45.1.2.3"])
        h.s.refresh_now()
        for i in range(5):
            get(h.s, "45.1.2.9", host=f"shop{i % 2}.example.com:8443")
        get(h.s, "45.1.2.9", host="www.example.co.kr")
        get(h.s, "45.1.2.9", host="203.0.113.7")
        get(h.s, "45.1.2.3")
        for _ in range(3):
            get(h.s, "45.1.2.9", host="internal.example.net", path="/healthz")
        self.assertTrue(h.s._usage_flush())
        self.assertEqual(len(h.usage), 1)
        u = h.usage[0]
        self.assertEqual(sorted(u), ["dlp_local", "fleet", "from", "hosts", "inst", "policy_rejected", "req", "to"])
        self.assertEqual(u["dlp_local"], "off", "what the operator allows the response check to do here")
        self.assertRegex(u["inst"], r"^[0-9a-f]{32}$")
        self.assertEqual(u["req"], 8, "requests on allow_paths are not counted")
        self.assertEqual(u["hosts"], 2)
        self.assertEqual(u["fleet"], {"applied": 1})
        self.assertEqual(u["policy_rejected"], [])
        self.assertTrue(0 <= u["to"] - u["from"] < 60)
        self.assertNotIn("example", json.dumps(u), "no host name leaves the process")
        self.assertEqual(h.s.stats()["cloud"]["usage"]["reports"], 1)
        self.assertGreater(h.s._use["next_at"] - time.monotonic(), 290)
        # Nothing happened since: nothing is sent.
        self.assertFalse(h.s._usage_flush())
        self.assertEqual(len(h.usage), 1)
        # Failures: dropped, not added to the next report, and the connection state is untouched.
        for code in (500, 401, 429, 0):
            h.usage_status = code
            get(h.s, "45.1.2.9")
            get(h.s, "45.1.2.9")
            self.assertFalse(h.s._usage_flush())
            st = h.s.stats()["cloud"]
            self.assertEqual((st["state"], st["consecutive_failures"], st["paused_for_s"]), ("ok", 0, 0.0), f"usage answered {code}")
            self.assertEqual(h.usage[-1]["req"], 2, "the failed window is not carried over")
        self.assertEqual(h.s.stats()["cloud"]["usage"]["reports"], 1)
        self.assertIsNone(get(h.s, "45.1.2.9"))
        self.assertTrue(h.s.refresh_now())
        # A rule server that does not know the call is not asked again for six hours.
        h.usage_status = 404
        get(h.s, "45.1.2.9")
        h.s._usage_flush()
        self.assertGreater(h.s._use["next_at"] - time.monotonic(), 21000)
        self.assertEqual(h.s.stats()["cloud"]["state"], "ok")

    def test_rejected_sections_are_named_and_the_switch_sends_nothing(self):
        h = self.server()
        h.doc = fleet_doc(1, ["10.0.0.1"])
        h.s.refresh_now()
        h.s._usage_flush()
        self.assertEqual(h.usage[0]["policy_rejected"], [{"s": "fleet", "r": "private_address"}])
        self.assertNotIn("fleet", h.usage[0])
        h.restore()
        h = self.server(usage=False)
        h.s.refresh_now()
        get(h.s, "45.1.2.9")
        self.assertFalse(h.s._usage_flush())
        self.assertEqual(h.usage, [])
        self.assertEqual(len(h.s._use["hosts"]), 0)

    def test_site_names_are_counted_by_registered_domain_at_most_64(self):
        h = self.server()
        s = h.s
        for host, want in V["hosts"]:
            s._use["hosts"], s._use["seen"] = set(), set()
            s.decide_request("GET", "/", "", host, "45.1.2.9")
            self.assertEqual(sorted(s._use["hosts"]), [want] if want else [], host)
        s._use["hosts"], s._use["seen"] = set(), set()
        for i in range(300):
            s.decide_request("GET", "/", "", f"site{i}.example", "45.1.2.9")
        self.assertEqual(len(s._use["hosts"]), 64)
        self.assertLessEqual(len(s._use["seen"]), 256)
        # A refused request does not add a name.
        s._use["hosts"], s._use["seen"] = set(), set()
        s.decide_request("GET", "/.env", "", "probe.example", "45.1.2.10")
        s.decide_request("GET", "/", "", "probe.example", "45.1.2.10")
        self.assertEqual(len(s._use["hosts"]), 0)


class TestUnchangedWithoutPolicy(PolicyCase):
    def run_old_server(self, **kw):
        h = self.server(seed="seed-0123456789abcdef0123456789", **kw)
        h.doc = {"version": "v-old", "ip": ["45.7.7.7"], "cidr": ["45.8.0.0/24"], "dynamic_decoys": {"/old-admin.zip": "env"}, "dynamic_uas": ["evilscanner/9"]}
        h.s.refresh_now()
        out = []
        for path, ip in (("/", "45.1.1.1"), ("/.env", "45.1.1.2"), ("/", "45.1.1.2"), ("/", "45.7.7.7"), ("/x", "45.8.0.9"), ("/old-admin.zip", "45.1.1.3"),
                         ("/", "66.249.66.1"), ("/.git/config", "66.249.66.1")):
            d = h.s.decide_request("GET", path, "", "app.example.com", ip, {"user-agent": "curl/8"})
            out.append((tuple(d), d.headers) if d else None)
        st = h.s.stats()
        res = {"out": out, "by_rule": st["by_rule"], "would": st["observe"]["by_rule"], "blocked": st["blocked"], "deceived": st["deceived"], "passed": st["passed"],
               "queued": h.s._q.qsize(), "probes": len(h.s._pending_probes), "list_header_names": sorted(h.list_headers[0]), "usage": len(h.usage)}
        h.restore()
        return res

    def test_decisions_reports_and_counters_are_what_they_were(self):
        plain = self.run_old_server(policy="off", usage=False)
        dflt = self.run_old_server()
        for k in ("out", "by_rule", "would", "blocked", "deceived", "passed", "queued", "probes"):
            self.assertEqual(dflt[k], plain[k], k)
        self.assertEqual(list(dflt["by_rule"]), ["canary", "quarantine", "blocklist", "ua", "decoy"], "no new rule key without a policy")
        self.assertEqual(dflt["usage"], 0)
        self.assertEqual(plain["list_header_names"], ["content-type", "user-agent", "x-shield-key", "x-shield-nonce", "x-shield-sig", "x-shield-ts"])
        self.assertEqual([k for k in dflt["list_header_names"] if k not in plain["list_header_names"]], ["x-shield-caps"])

    def test_an_engine_that_is_not_paired_makes_no_call_and_counts_nothing(self):
        saved = rs._OPENER

        class Boom:
            calls = 0

            def open(self, *a, **k):
                Boom.calls += 1
                raise AssertionError("no network")

        rs._OPENER = Boom()
        try:
            s = Shield()
            for _ in range(10):
                s.decide_request("GET", "/", "", "app.example.com", "45.1.2.9")
            self.assertFalse(s._usage_flush())
            st = s.stats()
            self.assertEqual(Boom.calls, 0)
            self.assertEqual(st["fleet"], {"enabled": False, "addresses": 0, "refused": 0})
            self.assertEqual((st["cloud"]["policy"]["enabled"], st["cloud"]["policy"]["caps"], st["cloud"]["usage"]["enabled"]), (False, "", False))
            self.assertEqual(len(s._use["hosts"]), 0)
        finally:
            rs._OPENER = saved


class TestDoctor(unittest.TestCase):
    """`doctor` shows the plan and the policy sections of a signed answer, says what failed a check, and ignores unsigned data."""

    KEY = {"REDME_SHIELD_KEY_ID": "sk_demo-app_0123456789ab", "REDME_SHIELD_SECRET": "shs_ENV_SECRET_0123456789"}

    def ask(self, doc, sign):
        import tempfile
        from unittest import mock
        from redme_shield import cli
        test = self

        class Server:
            caps = None

            def open(self, req, timeout=None):
                hdr = {k.lower(): v for k, v in req.header_items()}
                Server.caps = hdr.get("x-shield-caps")
                body = json.dumps(doc).encode()
                headers = {"date": "Mon, 14 Dec 2026 00:00:00 GMT"}
                if sign:
                    headers["x-shield-resp-sig"] = hmac.new(test.KEY["REDME_SHIELD_SECRET"].encode(), f"resp\n{hdr['x-shield-nonce']}\n200\n{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
                return _Resp(200, body, headers)

        lines = []
        hooks = {"out": lambda line="": lines.append(str(line)), "err": lambda line: lines.append(str(line)), "write": lines.append,
                 "sleep": lambda s: None, "clock": lambda: 0.0, "open_browser": lambda u: False, "opener": Server()}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "requirements.txt"), "w") as fh:
                fh.write("flask\n")
            with mock.patch.dict(os.environ, self.KEY):
                cli.run(["doctor", "--json"], d, hooks)
        out = "\n".join(lines)
        self.assertNotIn(self.KEY["REDME_SHIELD_SECRET"], out)
        return Server.caps, [c for c in json.loads(out[out.index("{"):])["checks"] if c["area"] == "plan"]

    def test_plan_rows(self):
        until = int(time.time()) + 600
        caps, rows = self.ask({"ip": [], "ent": {"plan": "pro"}, "policy": {"rev": 3, "fleet": {"q": [["45.1.2.3", until]]}}}, True)
        self.assertEqual(caps, "p2;fleet1;dlp1;maze1;chain1")
        self.assertEqual([(r["level"], r["msg"]) for r in rows], [("info", "Plan: pro. Policy sections received: fleet.")])
        _, rows = self.ask({"ip": [], "ent": {"plan": "ultra"}, "policy": {"rev": 3, "fleet": {"q": [["10.0.0.1", until]]}}}, True)
        self.assertEqual([(r["level"], r["msg"]) for r in rows], [("warn", "Plan: ultra. Policy sections received: none. Not applied (failed a local check): fleet (private_address).")])
        _, rows = self.ask({"ip": [], "ent": {"plan": "free"}}, True)
        self.assertEqual([(r["level"], r["msg"]) for r in rows], [("info", "Plan: free. Policy sections received: none.")])
        _, rows = self.ask({"ip": [], "ent": {"plan": "pro"}, "policy": {"rev": 3}}, False)
        self.assertEqual([(r["level"], r["msg"]) for r in rows], [("warn", "The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.")])
        _, rows = self.ask({"ip": [], "cidr": []}, True)
        self.assertEqual(rows, [], "a rule server without plan or policy: the output is what it was")


if __name__ == "__main__":
    unittest.main()
