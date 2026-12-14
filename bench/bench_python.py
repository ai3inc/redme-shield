"""Redme Shield — reproducible in-process micro-benchmark (Python). No sockets are opened.

Usage: python3 bench/bench_python.py [--json] [--n 100000] [--sdk-dir python]
Measures the WSGI middleware's own cost per request (synthetic environ), not network or framework time.
"""
import json
import os
import sys
import tempfile
import time

for _k in [k for k in os.environ if k.startswith("REDME_SHIELD_")]:
    del os.environ[_k]
ARGS = sys.argv[1:]


def _arg(k, d):
    return ARGS[ARGS.index(k) + 1] if k in ARGS and ARGS.index(k) + 1 < len(ARGS) else d


N = int(_arg("--n", "100000"))
sys.path.insert(0, os.path.abspath(_arg("--sdk-dir", os.path.join(os.path.dirname(__file__), "..", "python"))))
from redmeshield import Shield, ShieldWSGIMiddleware  # noqa: E402

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
BIG_LISTS = {
    "version": "bench-1",
    "ip": [f"203.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(50000)],
    "cidr": [f"45.{(i >> 8) & 255}.{i & 255}.0/24" for i in range(10000)],
    "dynamic_decoys": {"/phpinfo.php": "env"},
    "dynamic_prefixes": [f"/cve-probe-{i}/" for i in range(64)],
    "dynamic_uas": [f"evilscanner-{i}" for i in range(64)],
}


def _app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"OK"]


def _sr(status, headers, exc_info=None):
    return None


def base_env(i, path="/api/orders", query="id=1&page=2", peer=None, ua=UA):
    return {
        "REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": query, "HTTP_HOST": "app.example.com",
        "HTTP_USER_AGENT": ua, "HTTP_ACCEPT": "text/html,application/json", "HTTP_ACCEPT_LANGUAGE": "en-US,en;q=0.9",
        "HTTP_COOKIE": "sid=abc123def456; theme=dark",
        "HTTP_AUTHORIZATION": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.abcdefghijklmnopqrstuvwxyz012345",
        "REMOTE_ADDR": peer or f"198.51.{(i >> 8) & 255}.{i & 255}",
    }


def run(name, mw, mk, n=N, fresh=False):
    for i in range(min(5000, n)):
        mw(mk(i), _sr)
    envs = [mk(i) for i in range(1024)]
    ts = [0.0] * n
    pc = time.perf_counter_ns
    for i in range(n):
        env = mk(i + 50000) if fresh else envs[i & 1023]
        t0 = pc()
        mw(env, _sr)
        ts[i] = (pc() - t0) / 1000.0
    ts.sort()
    return {"impl": "python", "scenario": name, "n": n, "p50_us": round(ts[n // 2], 2),
            "p99_us": round(ts[min(n - 1, int(n * 0.99))], 2), "mean_us": round(sum(ts) / n, 2)}


def main():
    out = []
    local = Shield()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(BIG_LISTS, tf)
        cpath = tf.name
    try:
        big = Shield(cache_path=cpath)
    finally:
        os.unlink(cpath)
    out.append(run("normal", ShieldWSGIMiddleware(_app, shield=local), base_env))
    out.append(run("normal_biglists", ShieldWSGIMiddleware(_app, shield=big), base_env, n=min(N, 20000)))

    def proxied(i):
        e = base_env(i, peer="10.0.0.7")
        e["HTTP_X_FORWARDED_FOR"] = f"198.51.{(i >> 8) & 255}.{i & 255}, 172.70.1.1"
        return e
    out.append(run("normal_proxied", ShieldWSGIMiddleware(_app, shield=local), proxied))
    big_ua = "Mozilla/5.0 " + "x" * 8000
    big_q = "q=" + "a" * 8000
    out.append(run("big_headers_8k_biglists", ShieldWSGIMiddleware(_app, shield=big),
                   lambda i: base_env(i, path="/search", query=big_q, ua=big_ua), n=min(N, 10000)))
    decoy_s = Shield()
    out.append(run("decoy_flood_unique_ips", ShieldWSGIMiddleware(_app, shield=decoy_s),
                   lambda i: base_env(i, path="/.env", peer=f"{11 + (i % 200)}.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"),
                   n=min(N, 20000), fresh=True))
    blocked_s = Shield()
    blocked_s.decide_request("GET", "/.env", client_ip="8.8.4.4")
    out.append(run("blocked_ip", ShieldWSGIMiddleware(_app, shield=blocked_s), lambda i: base_env(i, peer="8.8.4.4")))
    # Known crawlers (6.2.0+; skipped when the engine under test predates them). The table is consulted only when a
    # rule is about to act, so these are the paths that pay for it.
    if getattr(local, "crawler_of", None) and local.crawler_of("31.13.64.1"):
        crawler_s = Shield()
        out.append(run("crawler_decoy_pass", ShieldWSGIMiddleware(_app, shield=crawler_s),
                       lambda i: base_env(i, path="/.env", peer=f"31.13.{64 + ((i >> 8) & 63)}.{i & 255}")))

        class _NoPtr:
            def reverse(self, ip):
                raise LookupError("nx")

            def resolve(self, host, family):
                return []

        dns_s = Shield(crawler_dns=True, crawler_dns_resolver=_NoPtr())
        dns_s.decide_request("GET", "/.env", client_ip="8.8.4.4")
        dns_s.verify_crawler("8.8.4.4")
        out.append(run("blocked_ip_dns_on", ShieldWSGIMiddleware(_app, shield=dns_s), lambda i: base_env(i, peer="8.8.4.4")))
    # A paired engine with a signed policy in force (6.4.0+; skipped when the engine under test predates it): ordinary
    # requests while 2,000 shared addresses are loaded and request totals are counted, and a request from one of them.
    if getattr(local, "_fleet_apply", None):
        import redmeshield as _rs

        class _NoThread:
            def __init__(self, *a, **k):
                pass

            def start(self):
                pass

        real_thread, _rs.threading.Thread = _rs.threading.Thread, _NoThread  # paired, without the background loops
        try:
            fleet_s = Shield(url="https://bench-fleet.invalid", key_id="sk_bench_000000000000", secret="shs_bench_fleet")
        finally:
            _rs.threading.Thread = real_thread
        doc = {"policy": {"rev": 1, "fleet": {"q": [[f"45.{(i >> 14) & 255}.{(i >> 6) & 255}.{(i & 63) + 1}", int(time.time()) + 3600] for i in range(2000)]}}}
        fleet_s._policy_accept(doc, True)
        if fleet_s.stats()["fleet"]["addresses"] != 2000:
            raise RuntimeError("the benchmark policy was not applied")
        out.append(run("normal_fleet2000", ShieldWSGIMiddleware(_app, shield=fleet_s), base_env))
        out.append(run("fleet_refused", ShieldWSGIMiddleware(_app, shield=fleet_s), lambda i: base_env(i, peer=f"45.0.{(i >> 6) & 31}.{(i & 63) + 1}")))
    # Ordinary address, warm: mean cost per call.
    for i in range(5000):
        local.blocked(email=f"Dev.Ops+ci{i}@googlemail.com")
    t0 = time.perf_counter()
    for i in range(50000):
        local.blocked(email=f"Dev.Ops+ci{i}@googlemail.com")
    out.append({"impl": "python", "scenario": "email_normal_warm", "n": 50000, "mean_us": round((time.perf_counter() - t0) / 50000 * 1e6, 2)})
    for label, s in (("email_100k_dots", "a@" + "." * 100000 + "x"), ("email_100k_spaces", "a@b.co" + " " * 100000 + "x"),
                     ("email_100k_idna", "a@" + "é" * 100000 + ".com")):
        t0 = time.perf_counter()
        try:
            local.blocked(email=s)
        except Exception:
            pass
        out.append({"impl": "python", "scenario": label, "n": 1, "ms": round((time.perf_counter() - t0) * 1000, 3)})
    try:
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = rss / 1048576 if sys.platform == "darwin" else rss / 1024
        out.append({"impl": "python", "scenario": "max_rss_mb", "value": round(rss_mb, 1), "python": sys.version.split()[0]})
    except Exception:
        pass
    if "--json" in ARGS:
        print(json.dumps(out))
    else:
        for r in out:
            print("  ".join(f"{k}={v}" for k, v in r.items()))


if __name__ == "__main__":
    main()
