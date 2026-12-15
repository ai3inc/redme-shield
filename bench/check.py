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
# Response check. With it off, a response costs what it cost before (the `dlp_off_*` rows are bounded like any other
# request). With it on and nothing to find, the extra cost of a response over the same response with the check off
# is at most this many microseconds: a 10 KB JSON document, a 1 MiB HTML page (the check gives up when its time
# budget for one response is used up), one piece of a 1,000-piece event stream, a 10 KB document with 64
# environment values looked for, and a response that is not text (decided from its headers alone). `worst_1m` is the
# costliest megabyte of text there is for the check (every line starts a key block and none ends one): the time
# budget of one response must end the check there too, inside a single piece. `worst_16m` is the same text, sixteen
# megabytes in one piece: it stays near the limit only while the end of a key block is looked for within the length of
# a block and not to the end of the piece.
DLP_EXTRA_US = {
    "node": {"10k_json": 60, "1m_html": 5000, "worst_1m": 8000, "worst_16m": 8000, "sse_piece": 5, "vault64_10k_json": 150, "not_target": 2},
    "go": {"10k_json": 60, "1m_html": 5000, "worst_1m": 8000, "worst_16m": 8000, "sse_piece": 5, "vault64_10k_json": 150, "not_target": 2},
    "python": {"10k_json": 400, "1m_html": 25000, "worst_1m": 25000, "worst_16m": 8000, "sse_piece": 30, "vault64_10k_json": 1000, "not_target": 10},
}
DLP_OFF_US = {"node": 15, "python": 60, "go": 20}  # a request and its response with the check off (the response writer does nothing)
GO_DLP = {"10k_json": "10kJSON", "1m_html": "1mHTML", "worst_1m": "Worst1m", "worst_16m": "Worst16m", "sse_piece": "SSEPiece", "vault64_10k_json": "Vault6410kJSON", "not_target": "NotTarget"}
# Follow-up pages. With the section in force an ordinary request may cost at most 1.5 times the plain request plus
# the same slack as above (one more string comparison). Writing one page, and refusing a request for one once a limit
# is reached, each have a limit in microseconds. And while requests for pages arrive all the time (twenty between
# every two ordinary requests), the ordinary request stays within 1.5 times its usual p99 plus a slack.
MAZE_PAGE_US = {"node": 300, "go": 300, "python": 2000}
MAZE_REFUSED_US = {"node": 15, "go": 20, "python": 60}
MAZE_FLOOD_FACTOR = 1.5
MAZE_FLOOD_SLACK = {"node": 20, "python": 60, "go": 2}


def _maze_gate(impl, by, problems):
    """`by` maps a scenario name to {"p50_us", "p99_us"} (Go: both are the mean)."""
    need = ("normal", "normal_maze_on", "maze_page", "maze_refused", "normal_under_maze_flood")
    missing = [sc for sc in need if sc not in by]
    if missing:
        problems.append(f"{impl}/{missing[0]}: benchmark missing")
        return
    base = by["normal"]
    if by["normal_maze_on"]["p50_us"] > base["p50_us"] * FLEET_FACTOR + FLEET_SLACK[impl]:
        problems.append(f"{impl}/normal_maze_on: p50 {by['normal_maze_on']['p50_us']}us is more than {FLEET_FACTOR}x the plain request ({base['p50_us']}us) + {FLEET_SLACK[impl]}us")
    if by["maze_page"]["p50_us"] > MAZE_PAGE_US[impl]:
        problems.append(f"{impl}/maze_page: p50 {by['maze_page']['p50_us']}us (limit {MAZE_PAGE_US[impl]})")
    if by["maze_refused"]["p50_us"] > MAZE_REFUSED_US[impl]:
        problems.append(f"{impl}/maze_refused: p50 {by['maze_refused']['p50_us']}us (limit {MAZE_REFUSED_US[impl]})")
    limit = base["p99_us"] * MAZE_FLOOD_FACTOR + MAZE_FLOOD_SLACK[impl]
    if by["normal_under_maze_flood"]["p99_us"] > limit:
        problems.append(f"{impl}/normal_under_maze_flood: p99 {by['normal_under_maze_flood']['p99_us']}us is more than {MAZE_FLOOD_FACTOR}x the plain request ({base['p99_us']}us) + {MAZE_FLOOD_SLACK[impl]}us")


def _dlp_gate(impl, cost, problems):
    """`cost(name)` -> microseconds for scenario `name` (dlp_off_<x> / dlp_on_<x>), or None when the row is missing."""
    for sc, limit in DLP_EXTRA_US[impl].items():
        base = "10k_json" if sc == "vault64_10k_json" else sc
        off, on = cost("off", base), cost("on", sc)
        if off is None or on is None:
            problems.append(f"{impl}/dlp_{sc}: benchmark missing")
            continue
        if off > DLP_OFF_US[impl]:
            problems.append(f"{impl}/dlp_off_{base}: {off}us with the response check off (limit {DLP_OFF_US[impl]})")
        if on - off > limit:
            problems.append(f"{impl}/dlp_on_{sc}: {round(on - off, 3)}us more than with the response check off (limit {limit})")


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
        _dlp_gate(impl, lambda state, sc: by.get(f"dlp_{state}_{sc}", {}).get("p50_us"), problems)
        _maze_gate(impl, by, problems)
        for r in rows:
            if r["scenario"].startswith("email_") and r.get("ms", 0) > ADVERSARIAL_MS:
                problems.append(f"{impl}/{r['scenario']}: {r['ms']}ms (limit {ADVERSARIAL_MS}ms)")
    if "--skip-go" not in sys.argv:
        godir = os.path.join(ROOT, "go")
        txt = subprocess.check_output(["go", "test", "-run", "^$", "-bench", ".", "-skip", "DLP|MazeFlood", "-benchtime", "50000x"], cwd=godir, env=env, text=True)
        # The response-check benchmarks write up to 1 MiB per operation: fewer rounds.
        txt += subprocess.check_output(["go", "test", "-run", "^$", "-bench", "DLP.*(10kJSON|SSEPiece|NotTarget)", "-benchtime", "20000x"], cwd=godir, env=env, text=True)
        txt += subprocess.check_output(["go", "test", "-run", "^$", "-bench", "DLP.*(1mHTML|Worst1m)$", "-benchtime", "300x"], cwd=godir, env=env, text=True)
        txt += subprocess.check_output(["go", "test", "-run", "^$", "-bench", "DLP.*Worst16m", "-benchtime", "20x"], cwd=godir, env=env, text=True)
        # Stopping and starting the timer around the requests that are not measured is slow: fewer rounds.
        txt += subprocess.check_output(["go", "test", "-run", "^$", "-bench", "MazeFlood", "-benchtime", "5000x"], cwd=godir, env=env, text=True)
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
        _dlp_gate("go", lambda state, sc: go.get(f"DLP{state.capitalize()}{GO_DLP[sc]}"), problems)
        names = {"normal": "Normal", "normal_maze_on": "NormalMazeOn", "maze_page": "MazePage", "maze_refused": "MazeRefused", "normal_under_maze_flood": "MazeFloodNormal"}
        _maze_gate("go", {sc: {"p50_us": go[name], "p99_us": go[name]} for sc, name in names.items() if name in go}, problems)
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
