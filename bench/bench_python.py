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
    # Follow-up pages (skipped when the engine under test predates them). `normal_maze_on`: an ordinary request while
    # the section is in force (one more string comparison). `maze_page`: one page written for a quarantined address.
    # `maze_refused`: the same request once a limit is reached (the ordinary refusal). `normal_under_maze_flood`: an
    # ordinary request with twenty requests for pages between every two of them.
    if getattr(local, "_maze_try", None):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "maze_vectors.json"), encoding="utf-8") as fh:
            mv = json.load(fh)
        wide = {"per_ip_min": 120, "global_min": 6000, "session_reqs": 2000}
        section = dict(mv["section"], limits=wide)

        def mk_maze():
            s = Shield(seed=mv["seed"], url=mv["url"], maze_limits=wide)
            if s._maze_try(section, stack="python").get("mode") != "on":
                raise RuntimeError("the benchmark section was not applied")
            return s

        on_s = mk_maze()
        out.append(run("normal_maze_on", ShieldWSGIMiddleware(_app, shield=on_s), base_env))
        # Pages: 512 quarantined addresses, links of layers 1 to 3, the clock moved so that no limit is reached.
        page_s = mk_maze()
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]

        page_s._mz_clock = tick
        ips = [f"45.{70 + (i >> 6)}.{i & 63}.7" for i in range(512)]
        t0 = int(time.time()) - 7200

        def links_for(s):
            out_links = []
            for i, ip in enumerate(ips):
                s._quarantine_ip(ip)
                out_links.append(s._maze["prefix"] + s._maze_token(t0, s._orig(ip), "%08x" % i, 1 + i % 3, i))
            return out_links

        links = links_for(page_s)
        out.append(run("maze_page", ShieldWSGIMiddleware(_app, shield=page_s), lambda i: base_env(i, path=links[i & 511], query="", peer=ips[i & 511]), n=min(N, 20000)))
        if page_s.stats()["maze"]["refused_cap"] != 0 or page_s.stats()["maze"]["served"] < 1000:
            raise RuntimeError(f"the benchmark pages were not served: {page_s.stats()['maze']}")
        cap_s = mk_maze()
        cap_links = links_for(cap_s)
        out.append(run("maze_refused", ShieldWSGIMiddleware(_app, shield=cap_s), lambda i: base_env(i, path=cap_links[0], query="", peer=ips[0])))
        if cap_s.stats()["maze"]["refused_cap"] < 1000:
            raise RuntimeError("the benchmark refusals did not happen")
        flood_s = mk_maze()
        flood_links = links_for(flood_s)
        flood_mw = ShieldWSGIMiddleware(_app, shield=flood_s)
        k = [0]

        def between():
            for _ in range(20):
                k[0] += 1
                flood_mw(base_env(0, path=flood_links[k[0] & 511], query="", peer=ips[k[0] & 511]), _sr)

        n = min(N, 5000)
        for i in range(500):
            between()
            flood_mw(base_env(i), _sr)
        ts = [0.0] * n
        pc = time.perf_counter_ns
        for i in range(n):
            between()
            env = base_env(i)
            a = pc()
            flood_mw(env, _sr)
            ts[i] = (pc() - a) / 1000.0
        ts.sort()
        out.append({"impl": "python", "scenario": "normal_under_maze_flood", "n": n, "p50_us": round(ts[n // 2], 2), "p99_us": round(ts[min(n - 1, int(n * 0.99))], 2),
                    "mean_us": round(sum(ts) / n, 2), "maze_requests": k[0], "maze_served": flood_s.stats()["maze"]["served"], "maze_refused": flood_s.stats()["maze"]["refused_cap"]})
    # Response check (6.4.0+; skipped when the engine under test predates it). Each row is the cost of one request AND
    # its response through the WSGI middleware. `dlp_off_*` is an engine with the check off, `dlp_on_*` the same
    # response with the check in swap mode and nothing to find; bench/check.py limits the difference.
    # `dlp_on_sse_piece` is the cost per piece of a 1,000-piece stream. Every prefix in the policy is made up.
    if getattr(local, "_dlp_apply", None):
        import redmeshield as _rs

        class _NoThread2:
            def __init__(self, *a, **k):
                pass

            def start(self):
                pass

        policy = {"mode": "swap", "salt": "bench", "rules": [
            *[{"id": f"k{i}", "kind": "prefix_token", "class": "api_key", "anchor": f"zz{'bcdfghjk'[i]}-test-", "charset": "b64url", "min": 40, "max": 200, "act": "swap"} for i in range(8)],
            {"id": "f1", "kind": "fixed_token", "class": "cloud_key", "anchor": "ZZKY", "charset": "b32upper", "len": 20, "act": "swap"},
            {"id": "p1", "kind": "pem_block", "class": "private_key", "act": "swap"},
            {"id": "u1", "kind": "uri_password", "class": "db_uri", "schemes": ["zzdb", "zzcache", "zzqueue"], "act": "swap"},
            {"id": "c1", "kind": "luhn_card", "class": "card", "act": "mask"},
            {"id": "v1", "kind": "vault", "class": "env_secret", "act": "swap"}]}
        seed = [42]

        def rnd(n):
            seed[0] = (seed[0] * 1103515245 + 12345) & 0x7FFFFFFF
            return seed[0] % n

        words = ["account", "report", "summary", "invoice", "project", "member", "settings", "release", "pipeline", "dashboard"]

        def hx(n):
            return "".join("0123456789abcdef"[rnd(16)] for _ in range(n))

        rows = []
        while len(json.dumps(rows)) < 10000:
            rows.append({"id": 100000 + rnd(899999), "uuid": f"{hx(8)}-{hx(4)}-{hx(4)}-{hx(4)}-{hx(12)}", "name": f"{words[rnd(10)]} {words[rnd(10)]}", "at": 1765700000000 + rnd(99999), "price": rnd(99999) / 100, "sha": hx(40)})
        json10k = json.dumps(rows, separators=(",", ":")).encode()
        parts = ["<!doctype html><html><body>"]
        size = 0
        while size < 1048576:
            parts.append(f'<div class="row"><a href="/{words[rnd(10)]}/{rnd(99999)}">{words[rnd(10)]} {words[rnd(10)]}</a><span>{hx(16)}</span><p>Lorem ipsum dolor sit amet, consectetur adipiscing elit {rnd(999)}.</p></div>\n')
            size += len(parts[-1])
        html1m = "".join(parts).encode()
        piece = b'data: {"id":"msg_01","index":0,"delta":{"type":"text","text":" hello"}}\n\n'
        png = b"\x89" * 10000

        def mk(**kw):
            real_thread, _rs.threading.Thread = _rs.threading.Thread, _NoThread2
            try:
                s = Shield(url="https://bench-dlp.invalid", key_id="sk_bench_000000000000", secret="shs_bench_fleet", **kw)
            finally:
                _rs.threading.Thread = real_thread
            s._policy_accept({"policy": {"rev": 1, "dlp": policy}}, True)
            return s

        off, on = mk(), mk(dlp="swap")
        for i in range(64):
            os.environ[f"ZZ_BENCH_SECRET_{i}"] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[i % 62] + "zZ-Bench_0123456789-" + hx(20)
        vault = mk(dlp="swap", dlp_env=[f"ZZ_BENCH_SECRET_{i}" for i in range(64)], dlp_env_swap=True)
        for i in range(64):
            del os.environ[f"ZZ_BENCH_SECRET_{i}"]
        if off.stats()["dlp"]["mode"] != "off" or on.stats()["dlp"]["mode"] != "swap" or vault.stats()["dlp"]["env_values"] < 64:
            raise RuntimeError("the benchmark policy was not applied")

        def respond(name, shield, ctype, body, n, pieces=0):
            headers = [("Content-Type", ctype)] + ([] if pieces else [("Content-Length", str(len(body)))])

            def app(environ, start_response):
                start_response("200 OK", headers)
                return iter([body] * pieces) if pieces else [body]

            mw = ShieldWSGIMiddleware(app, shield=shield)
            envs = [base_env(i) for i in range(1024)]
            pc = time.perf_counter_ns

            def one(i):
                resp = mw(envs[i & 1023], _sr)
                for _ in resp:
                    pass

            for i in range(min(500, n)):
                one(i)
            ts = [0.0] * n
            for i in range(n):
                t0 = pc()
                one(i)
                ts[i] = (pc() - t0) / 1000.0 / (pieces or 1)
            ts.sort()
            return {"impl": "python", "scenario": name, "n": n, "p50_us": round(ts[int(n * 0.5)], 3), "p99_us": round(ts[min(n - 1, int(n * 0.99))], 3), "mean_us": round(sum(ts) / n, 3)}

        m = min(N, 5000)
        out.append(respond("dlp_off_10k_json", off, "application/json", json10k, m))
        out.append(respond("dlp_on_10k_json", on, "application/json", json10k, m))
        out.append(respond("dlp_on_vault64_10k_json", vault, "application/json", json10k, m))
        out.append(respond("dlp_off_1m_html", off, "text/html; charset=utf-8", html1m, 60))
        out.append(respond("dlp_on_1m_html", on, "text/html; charset=utf-8", html1m, 60))
        # The costliest text there is for the check: a megabyte of lines that each start a key block and never end one.
        worst1m = (b"-----BEGIN A PRIVATE KEY-----\n" * (1048576 // 30 + 1))[:1048576]
        out.append(respond("dlp_off_worst_1m", off, "text/plain; charset=utf-8", worst1m, 40))
        out.append(respond("dlp_on_worst_1m", on, "text/plain; charset=utf-8", worst1m, 40))
        # The same lines, sixteen megabytes written as one piece: the end of a key block is looked for within the
        # length of a block, so the time limit still ends the check close to the limit.
        worst16m = worst1m * 16
        out.append(respond("dlp_off_worst_16m", off, "text/plain; charset=utf-8", worst16m, 20))
        out.append(respond("dlp_on_worst_16m", on, "text/plain; charset=utf-8", worst16m, 20))
        out.append(respond("dlp_off_sse_piece", off, "text/event-stream", piece, 60, 1000))
        out.append(respond("dlp_on_sse_piece", on, "text/event-stream", piece, 60, 1000))
        out.append(respond("dlp_off_not_target", off, "image/png", png, m))
        out.append(respond("dlp_on_not_target", on, "image/png", png, m))
        if on.stats()["dlp"]["hits"] or vault.stats()["dlp"]["hits"]:
            raise RuntimeError("the benchmark bodies must hold nothing to find")
        if on.stats()["dlp"]["skipped"]["budget"]:
            out.append({"impl": "python", "scenario": "dlp_budget_skips", "value": on.stats()["dlp"]["skipped"]["budget"]})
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
