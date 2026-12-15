import os
import re
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import redmeshield as rs
from redmeshield import Shield, ShieldWSGIMiddleware, canonical_email, collect_runtime_sbom, email_hash


os.environ["REDME_SHIELD_QUIET"] = "1"
# A canary is `<4-character prefix>_<32 hex>`; prefix and key derive from the installation's seed.
TOKEN_RX = r"[a-z][a-z0-9]{3}_[0-9a-f]{32}"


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
        return Shield(url="https://rules.invalid", key_id="sk_test_000000000000", secret="shs_test", **kw)
    finally:
        rs.threading.Thread = saved


class TestRedmeShieldPython(unittest.TestCase):
    def test_canonical_email(self):
        self.assertEqual(canonical_email("User.Name+tag@googlemail.com"), "username@gmail.com")
        self.assertEqual(len(email_hash("sec@example.com")), 64)

    def test_protected_ips_never_blocked(self):
        s = Shield()
        for ip in ("127.0.0.1", "::1", "10.0.1.5", "192.168.1.10", "172.16.5.4"):
            s._quarantine_ip(ip, 3600)
            self.assertFalse(s.blocked(ip=ip))

    def test_decoy_and_rotated_proxy_canary_quarantine(self):
        s = Shield()
        dec = s.decide_request("GET", "/.env", host="api.acme.io", client_ip="203.0.113.44")
        self.assertIsNotNone(dec)
        code, ct, body = dec
        self.assertEqual(code, 200)
        self.assertRegex(body.decode(), TOKEN_RX)
        self.assertTrue(s.blocked(ip="203.0.113.44"))

        tok = re.search(TOKEN_RX, body.decode()).group(0)
        rot = s.decide_request("GET", "/v1/users", client_ip="198.51.100.91", headers={"Authorization": f"Bearer {tok}"})
        self.assertIsNotNone(rot)
        self.assertEqual(rot[0], 403)
        self.assertTrue(s.blocked(ip="198.51.100.91"))

    def test_blast_radius_cidr_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = os.path.join(tmp, "lists.json")
            # The saved copy is written by a paired engine (it carries a MAC made with the pairing secret).
            paired_shield(cache_path=cpath)._cache_store(
                {"ip": ["127.0.0.1", "203.0.113.9"], "cidr": ["0.0.0.0/0", "10.0.0.0/8", "198.51.100.0/24", "2001:db8::/48", "::2/48", "fc00::/48", "64:ff9b::/96"]}, True)
            s = paired_shield(cache_path=cpath)
            self.assertFalse(s.blocked(ip="127.0.0.1"))
            self.assertFalse(s.blocked(ip="8.8.8.8"))
            self.assertTrue(s.blocked(ip="203.0.113.9"))
            self.assertTrue(s.blocked(ip="198.51.100.55"))
            self.assertTrue(s.blocked(ip="2001:db8::7"))
            # A range of a block list lies in global unicast space (2000::/3) or it is not taken.
            for ip in ("::2", "::3", "fc00::1", "64:ff9b::808:808"):
                self.assertFalse(s.blocked(ip=ip), ip)
            for rng, taken in (("2001:db8:1::/48", True), ("2000::/48", True), ("3fff:ffff::/48", True), ("2001:db8::/47", False), ("::2/48", False),
                               ("::ffff:0:0/96", False), ("64:ff9b::/96", False), ("fc00::/48", False), ("4000::/48", False)):
                self.assertEqual(rs._IpSet().add(rng, 20, 48, True), taken, rng)

    def test_forged_canary_mac_rejected(self):
        s = Shield()
        # Public 'oss' kid prefix 831a75d4 with forged MAC must be cryptographically rejected
        forged = s.mint_canary("198.51.100.77", "env")[:-6] + "000000"
        self.assertFalse(s.verify_canary(forged))
        dec = s.decide_request("GET", "/v1/users", client_ip="198.51.100.77", headers={"Authorization": f"Bearer {forged}"})
        self.assertIsNone(dec)
        self.assertFalse(s.blocked(ip="198.51.100.77"))

    def test_wsgi_middleware_decoy_and_passthrough(self):
        s = Shield()
        wsgi = ShieldWSGIMiddleware(lambda env, sr: (sr("200 OK", [("Content-Type", "text/plain")]), [b"OK"])[1], shield=s)

        captured = {}
        body = b"".join(wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/ping", "REMOTE_ADDR": "198.51.100.21"}, lambda st, hdrs, exc=None: captured.update(status=st)))
        self.assertEqual(captured["status"], "200 OK")
        self.assertEqual(body, b"OK")

        captured2 = {}
        decoy_body = b"".join(wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/.env", "HTTP_HOST": "app.io", "REMOTE_ADDR": "203.0.113.55"}, lambda st, hdrs, exc=None: captured2.update(status=st)))
        self.assertEqual(captured2["status"], "200 OK")
        self.assertRegex(decoy_body.decode(), TOKEN_RX)
        self.assertTrue(s.blocked(ip="203.0.113.55"))

    def test_collect_runtime_sbom(self):
        sbom = collect_runtime_sbom()
        self.assertIsInstance(sbom["running_as_root"], bool)
        self.assertIn("py/", sbom["runtime_info"]["sdk"])
        self.assertIsInstance(sbom["packages"], list)


if __name__ == "__main__":
    unittest.main()
