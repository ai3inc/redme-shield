"""Performance regression gate. Runs the three in-process benchmarks and fails when a limit is exceeded.

    python3 bench/check.py [--skip-go] [--json out.json]

Limits are deliberately loose in absolute terms (shared CI runners are noisy) and strict in *shape*: the cost of a
request must not grow with list size or with the size of client-controlled input. A linear scan creeping back in
shows up as a 10x-1000x jump, far above runner noise.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMITS = {
    # scenario: (p50 limit in microseconds, p99 limit in microseconds)
    "node": {"normal": (15, 150), "normal_biglists": (40, 300), "normal_proxied": (15, 150), "big_headers_8k_biglists": (60, 400),
             "decoy_flood_unique_ips": (80, 600), "blocked_ip": (15, 150), "crawler_decoy_pass": (15, 150), "blocked_ip_dns_on": (15, 150),
             "normal_fleet2000": (15, 150), "fleet_refused": (15, 150)},
    "python": {"normal": (60, 400), "normal_biglists": (90, 600), "normal_proxied": (80, 500), "big_headers_8k_biglists": (120, 800),
               "decoy_flood_unique_ips": (150, 1000), "blocked_ip": (60, 400), "crawler_decoy_pass": (60, 400), "blocked_ip_dns_on": (60, 400),
               "normal_fleet2000": (60, 400), "fleet_refused": (60, 400)},
    # Go reports mean ns/op; limit in microseconds per op.
    "go": {"Normal": 20, "NormalBigLists": 40, "NormalProxied": 20, "BigHeaders8kBigLists": 40, "BigHeaders900kBigLists": 40,
           "DecoyFloodUniqueIPs": 80, "BlockedIP": 20, "CrawlerDecoyPass": 20, "BlockedIPDNSOn": 20,
           "NormalFleet2000": 20, "FleetRefused": 20},
}
ADVERSARIAL_MS = 50  # one call with a 100 KB hostile e-mail string
SHAPE_FACTOR = 6     # big lists / big headers may cost at most this many times the plain request (+20 us slack)
# An ordinary request on a paired engine with 2,000 shared addresses loaded and request totals counted may cost at
# most 1.5 times the plain request plus this slack (microseconds): one map lookup and one counter, not a scan.
FLEET_FACTOR = 1.5
FLEET_SLACK = {"node": 3, "python": 10, "go": 2}


def main():
    # A shared CI runner can stall one run for a millisecond or two. A regression fails every attempt; noise does not.
    code = 1
    for attempt in range(3):
        code = _once(last=attempt == 2)
        if code == 0:
            break
        print(f"\n(attempt {attempt + 1} of 3 exceeded a limit" + ("; measuring again)" if attempt < 2 else ")"))
    return code


def _once(last=False):
    out, problems = [], []
    env = {k: v for k, v in os.environ.items() if not k.startswith("REDME_SHIELD_")}
    env["REDME_SHIELD_QUIET"] = "1"
    node = json.loads(subprocess.check_output(["node", "bench/bench_node.mjs", "--json", "--n", "100000"], cwd=ROOT, env=env))
    py = json.loads(subprocess.check_output([sys.executable, "bench/bench_python.py", "--json", "--n", "30000"], cwd=ROOT, env=env))
    for impl, rows in (("node", node), ("python", py)):
        by = {r["scenario"]: r for r in rows}
        out.extend(rows)
        for sc, (l50, l99) in LIMITS[impl].items():
            r = by[sc]
            if r["p50_us"] > l50 or r["p99_us"] > l99:
                problems.append(f"{impl}/{sc}: p50 {r['p50_us']}us (limit {l50}), p99 {r['p99_us']}us (limit {l99})")
        base = by["normal"]["p50_us"]
        for sc in ("normal_biglists", "big_headers_8k_biglists"):
            if by[sc]["p50_us"] > base * SHAPE_FACTOR + 20:
                problems.append(f"{impl}/{sc}: p50 {by[sc]['p50_us']}us is more than {SHAPE_FACTOR}x the plain request ({base}us): cost grows with list or input size")
        if by["normal_fleet2000"]["p50_us"] > base * FLEET_FACTOR + FLEET_SLACK[impl]:
            problems.append(f"{impl}/normal_fleet2000: p50 {by['normal_fleet2000']['p50_us']}us is more than {FLEET_FACTOR}x the plain request ({base}us) + {FLEET_SLACK[impl]}us")
        for r in rows:
            if r["scenario"].startswith("email_") and r.get("ms", 0) > ADVERSARIAL_MS:
                problems.append(f"{impl}/{r['scenario']}: {r['ms']}ms (limit {ADVERSARIAL_MS}ms)")
    if "--skip-go" not in sys.argv:
        txt = subprocess.check_output(["go", "test", "-run", "^$", "-bench", ".", "-benchtime", "50000x"], cwd=os.path.join(ROOT, "go"), env=env, text=True)
        for m in re.finditer(r"^Benchmark(\w+?)(?:-\d+)?\s+\d+\s+([\d.]+) ns/op(?:\s+(\d+) B/op\s+(\d+) allocs/op)?", txt, re.M):
            name, us = m.group(1), float(m.group(2)) / 1000
            out.append({"impl": "go", "scenario": name, "mean_us": round(us, 3), "bytes_op": int(m.group(3) or 0), "allocs_op": int(m.group(4) or 0)})
            lim = LIMITS["go"].get(name)
            if lim is not None and us > lim:
                problems.append(f"go/{name}: {us:.2f}us/op (limit {lim})")
        go = {r["scenario"]: r["mean_us"] for r in out if r["impl"] == "go"}
        if "NormalFleet2000" not in go:
            problems.append("go/NormalFleet2000: benchmark missing")
        elif go["NormalFleet2000"] > go["Normal"] * FLEET_FACTOR + FLEET_SLACK["go"]:
            problems.append(f"go/NormalFleet2000: {go['NormalFleet2000']}us/op is more than {FLEET_FACTOR}x the plain request ({go['Normal']}us) + {FLEET_SLACK['go']}us")
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1)
    for r in out:
        print("  ".join(f"{k}={v}" for k, v in r.items()))
    if problems:
        print("\nPERFORMANCE GATE FAILED:\n- " + "\n- ".join(problems))
        return 1
    print("\nperformance gate OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
