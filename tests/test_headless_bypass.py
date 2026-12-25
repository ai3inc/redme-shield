import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from redmeshield import Shield, mint_headless_bypass

HEADLESS_UAS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
    "Playwright/1.50.0",
    "Mozilla/5.0 Puppeteer/23.0",
    "Selenium/4.25.0",
    "Mozilla/5.0 PhantomJS/2.1.1",
    "chromedp/0.11",
    "Cypress/13.15.0",
    "Mozilla/5.0 WebDriver/1.0",
]


def test_headless_ua_observe_and_block():
    events = []
    obs = Shield(on_event=events.append)
    assert obs.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0]}) is None
    assert obs.stats()["headless_ua"] == 1
    assert any(e.get("type") == "headless_ua" and e.get("rule") == "headlesschrome" for e in events)

    blk = Shield(headless_ua="block", allow_ips=["203.0.113.99"], is_protected=lambda req: bool(req))
    for ua in HEADLESS_UAS:
        res = blk.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": ua})
        assert res is not None and res[0] == 403, ua
    assert blk.stats()["headless_ua"] == len(HEADLESS_UAS)
    assert blk.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"}) is None
    assert blk.decide_request("GET", "/app", client_ip="203.0.113.99", headers={"user-agent": HEADLESS_UAS[0]}) is None
    assert blk.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0]}, req={"user": "u1"}) is None
    assert blk.decide_request("GET", "/app", client_ip="66.249.66.1", headers={"user-agent": HEADLESS_UAS[0]}) is None

    off = Shield(headless_ua="off")
    assert off.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0]}) is None
    assert off.stats()["headless_ua"] == 0


def test_bypass_token_least_privilege_and_hmac():
    tok = "redme-internal-ops-bypass-2026"
    sh = Shield(headless_ua="block", scanner_ua="block", bypass_token=tok)
    signed = mint_headless_bypass(tok)
    assert signed.startswith("v1.") and tok not in signed

    assert sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[1], "x-redme-shield-bypass": signed}) is None
    assert sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0], "x-redme-shield-bypass": tok}) is None
    st = sh.stats()
    assert st["allowlisted"] == 2 and st["blocked"] == 0

    # Expired (>5m) or tampered signed header is refused
    expired = mint_headless_bypass(tok, now_s=int(time.time()) - 600)
    r_exp = sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[1], "x-redme-shield-bypass": expired})
    assert r_exp is not None and r_exp[0] == 403
    tampered = signed[:-2] + ("ff" if signed.endswith("00") else "00")
    r_tamp = sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[1], "x-redme-shield-bypass": tampered})
    assert r_tamp is not None and r_tamp[0] == 403

    # Least privilege: bypass NEVER skips scanner_ua, decoys (/.env), or quarantine
    r_scan = sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": "sqlmap/1.8", "x-redme-shield-bypass": signed})
    assert r_scan is not None and r_scan[0] == 403
    r_decoy = sh.decide_request("GET", "/.env", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0], "x-redme-shield-bypass": signed})
    assert r_decoy is not None and r_decoy[0] == 200
    r_quar = sh.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0], "x-redme-shield-bypass": signed})
    assert r_quar is not None and r_quar[0] == 403

    weak = Shield(headless_ua="block", bypass_token="short-token")
    res = weak.decide_request("GET", "/app", client_ip="203.0.113.40", headers={"user-agent": HEADLESS_UAS[0], "x-redme-shield-bypass": "short-token"})
    assert res is not None and res[0] == 403


def load_tests(loader, tests, pattern):
    """unittest runs functions only when it is told to."""
    return unittest.TestSuite(unittest.FunctionTestCase(f) for n, f in sorted(globals().items()) if n.startswith("test_"))
