#!/usr/bin/env python3
"""Rebuilds the known-crawler snapshot that is embedded in the three engines.

    python3 tools/gen_crawlers.py                 # download the published lists, rewrite engines + test vectors
    python3 tools/gen_crawlers.py --from-dir DIR  # use files saved earlier (DIR/<id>.json|txt, DIR/meta.radb.txt)
    python3 tools/gen_crawlers.py --save-dir DIR  # also keep what was downloaded
    python3 tools/gen_crawlers.py --check         # only verify that the three engines embed the same snapshot
    python3 tools/gen_crawlers.py --policy-only   # offline: keep the embedded ranges, rewrite only the DNS rules and
                                                  # name lists (DNS_RULES, RENTED_PTR, PUBLIC_SLD, PUBLIC_SLD_CC) in the engines

Development tool: it is not part of the published package and is the only place where the snapshot is produced.
Every range comes from a list its operator publishes (see SOURCES); nothing is inferred from traffic.

Meta publishes no list file. Its ranges are the route objects that Meta itself maintains in the public routing
registry (maintainer MAINT-AS32934, origin AS32934), and each resulting block is kept only if the regional
registry (RDAP) names a Facebook / Meta organisation or maintainer at its first, middle and last address.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# id, published list. Order matters only where two operators list the same address (the first one names it).
SOURCES = [
    ("googlebot", "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"),
    ("google-special", "https://developers.google.com/static/crawling/ipranges/special-crawlers.json"),
    ("google-fetchers", "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json"),
    ("google-agents", "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json"),
    ("bingbot", "https://www.bing.com/toolbox/bingbot.json"),
    ("applebot", "https://search.developer.apple.com/applebot.json"),
    ("gptbot", "https://openai.com/gptbot.json"),
    ("oai-searchbot", "https://openai.com/searchbot.json"),
    ("chatgpt-user", "https://openai.com/chatgpt-user.json"),
    ("oai-adsbot", "https://openai.com/adsbot.json"),
    ("anthropic", "https://claude.com/crawling/bots.json"),
    ("perplexitybot", "https://www.perplexity.ai/perplexitybot.json"),
    ("perplexity-user", "https://www.perplexity.ai/perplexity-user.json"),
    ("duckduckbot", "https://duckduckgo.com/duckduckbot.json"),
    ("naver", "https://searchadvisor.naver.com/doc/naverbot.json"),
    ("ccbot", "https://index.commoncrawl.org/ccbot.json"),
    ("amazonbot", "https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json"),
    ("amzn-searchbot", "https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json"),
    ("mistral-index", "https://mistral.ai/mistralai-index-ips.json"),
    ("mistral-user", "https://mistral.ai/mistralai-user-ips.json"),
    ("telegram", "https://core.telegram.org/resources/cidr.txt"),
    ("discord", "https://cdn.discordapp.com/ipranges/discord.json"),
]
# Not included: Amazon's list for Amzn-User. It names about a thousand single addresses of the public cloud and had not
# changed for over a year when it was looked at (2026-12-31); an address handed back since can be rented by anybody.

# Operators whose requests are made because a person asked for them, right then, and who lets that person choose the URL
# (some of them the method, headers and body too). Their addresses are never quarantined or refused as an address, like
# every other operator's: many people share them. But the address says nothing about who asked, so a request of theirs
# for a decoy path is answered with the decoy, and one that replays a canary credential is refused.
ASKED = ["google-fetchers", "google-agents", "chatgpt-user", "perplexity-user", "mistral-user"]
# Built from the routing registry, not from a list file: present in the snapshot, not refreshed at run time.
META_ID = "meta"
META_WHOIS = ("whois.radb.net", 43, "-i origin AS32934")
META_MAINTAINER = "MAINT-AS32934"
META_HOLDER_RX = re.compile(r"facebook|meta platforms|^meta-mnt$|^fb-neteng$", re.I)

# Reverse-DNS rules for operators that document "reverse lookup, then forward lookup" as their verification method.
# (suffix, id, label prefix). With an empty prefix any name under the suffix is accepted. With a prefix the name must be
# exactly one label under the suffix, that label starting with the prefix and followed only by digits, a-f and "-" (the
# address written into the name), which is the host-name form the operator documents. The id is the operator id of the
# published range list the rule belongs to where there is one, so excluding that id switches off both.
DNS_RULES = [
    ["googlebot.com", "googlebot", ""],                          # crawl-*.googlebot.com, geo-crawl-*.geo.googlebot.com
    ["google.com", "google-fetchers", "google-proxy-"],          # google-proxy-*.google.com
    ["google.com", "google-special", "rate-limited-proxy-"],     # rate-limited-proxy-*.google.com
    ["search.msn.com", "bingbot", ""],
    ["applebot.apple.com", "applebot", ""],
    ["web.naver.com", "naver", ""],                              # crawl.*.web.naver.com (Naver's own example)
    ["crawl.commoncrawl.org", "ccbot", ""],                      # 18-97-14-84.crawl.commoncrawl.org
    ["yandex.ru", "yandex", ""],                                 # the documentation names the suffixes only
    ["yandex.net", "yandex", ""],
    ["yandex.com", "yandex", ""],
]
# Not included: Baidu documents the same method (*.baidu.com / *.baidu.jp), but the reverse name of the Baiduspider
# address we tried had no forward record, so the confirmation step cannot succeed.

# A reverse-DNS domain given by the operator (allowCrawlerDomains) is refused when it is, or lies under, one of these:
# names that a provider hands to every customer (the reverse name of a rented server and the forward record that
# confirms it are both created by the provider), or that anyone can register and point at any address (dynamic DNS,
# wildcard-address services). Trusting such a name trusts every customer of the provider.
RENTED_PTR = [
    # clouds and server hosts
    "amazonaws.com", "amazonaws.com.cn", "compute.internal", "ec2.internal",
    "googleusercontent.com", "1e100.net",
    "azure.com", "cloudapp.net",
    "linode.com", "linodeusercontent.com",
    "vultr.com", "vultrusercontent.com", "choopa.net",
    "digitalocean.com", "digitaloceanspaces.com", "ondigitalocean.app",   # droplet reverse names are chosen by the customer: these are the provider's own and its Spaces / App Platform names
    "ovh.net", "ovh.com",
    "your-server.de",
    "oraclecloud.com", "oraclevcn.com",
    "hwclouds-dns.com", "myhuaweicloud.com",
    "aliyuncs.com",
    "contaboserver.net", "contabo.net",
    "scw.cloud", "online.net", "poneytelecom.eu",
    "softlayer.com",
    "secureserver.net", "hostwindsdns.com", "colocrossing.com", "kimsufi.com", "ovh.ca", "leaseweb.com", "leaseweb.net",
    "scaleway.com", "onlinehome-server.com", "onlinehome-server.info", "hetzner.com", "hetzner.de", "hetzner.cloud",
    # access providers (the reverse name of a home or mobile connection)
    "comcast.net", "rr.com", "verizon.net", "sbcglobal.net", "cox.net", "charter.com", "t-ipconnect.de", "t-dialin.net",
    "kornet.net", "bbtec.net", "hinet.net", "btcentralplus.com", "virginm.net", "proxad.net", "wanadoo.fr",
    # registries under a generic top-level domain that sell third-level names to anyone
    "uk.com", "us.com", "eu.com", "de.com", "gb.net", "uk.net", "se.net", "br.com", "cn.com", "jpn.com", "sa.com", "za.com",
    "ru.com", "co.com", "eu.org",
    # content delivery networks (their addresses fetch from origins on behalf of any customer)
    "cloudfront.net", "akamaitechnologies.com", "akamaiedge.net", "fastly.net", "cloudflare.com", "cloudflare.net", "azureedge.net",
    # dynamic DNS and wildcard-address services
    "duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "no-ip.info", "noip.com", "ddns.net", "dyndns.org", "dyndns.com", "dyn.com",
    "dynu.com", "dynu.net", "hopto.org", "zapto.org", "sytes.net", "myftp.org", "servehttp.com", "afraid.org", "mooo.com", "changeip.com",
    "ddnss.de", "nip.io", "sslip.io", "xip.io", "traefik.me", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "dynv6.net", "freeddns.org",
]
# Second-level labels that make a public suffix under a two-letter country code (co.uk, com.au, org.nz ...): a domain
# of exactly this shape is a shared suffix, not a site. The Public Suffix List itself is not shipped (size, no
# dependencies). PUBLIC_SLD: labels the registries use so widely that they are refused under every country code.
PUBLIC_SLD = ["ac", "co", "com", "edu", "gov", "mil", "net", "org"]
# PUBLIC_SLD_CC: labels that are a registry's second level only under the country codes listed. Under any other
# country code the same two labels are an ordinary registered domain (hs.fi, ad.nl, go.co, int.pl, ms.dk) and are taken.
PUBLIC_SLD_CC = {
    "ad": "jp vn",
    "biz": "az bb cy et fj gh id in ki ls mv mw my ni nr pk pl pr ss tj tr tt ua vn zm",
    "ed": "ao ci cr jp",
    "es": "kr",
    "go": "ci cr id it jp ke kr th tj tz ug",
    "gob": "ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve",
    "gouv": "ci fr ht km ml sn",
    "gr": "it jp",
    "hs": "kr",
    "info": "az bb bd bj bo ec eg et fj gu ht hu in ke ki la ls ml mv nf ni nr pl pr ro sd tn tr tt tz ve vn zm",
    "int": "ar az bo ci cv in la lk mv mw ni pt tj ve vn",
    "kg": "kr",
    "lg": "jp ua",
    "ltd": "cy gi lk uk",
    "me": "bw eg in it ke kr so ss tz uk us",
    "ms": "it kr us",
    "ne": "jp ke kr tz ug us",
    "nhs": "uk",
    "nom": "ag co es fr io km mg nc ni pa pe pl ro tm ve za",
    "or": "at bi ci cr id it jp ke kr mu th tz ug us",
    "pe": "ca it kr",
    "plc": "ly uk",
    "police": "uk",
    "pp": "az se ua",
    "re": "it kr no",
    "sc": "cn ke kr ls tz ug us",
    "sch": "ae bd id ir jo lk ly ng qa sa ss uk zm",
}

MIN_V4, MIN_V6 = 12, 24          # nothing broader is accepted (the engines apply the same floor)
MAX_BYTES = 1024 * 1024
MAX_ENTRIES = 5000
UA = "redme-shield-snapshot/1.0"

ENGINES = {
    "node/redme-shield.mjs": (re.compile(r"^const CRAWLER_SPEC = JSON\.parse\(.*\);$", re.M), "const CRAWLER_SPEC = JSON.parse({lit});"),
    "python/redmeshield.py": (re.compile(r"^_CRAWLER_SPEC = json\.loads\(.*\)$", re.M), "_CRAWLER_SPEC = json.loads({lit})"),
    "go/redme_shield.go": (re.compile(r"^const crawlerSpecJSON = .*$", re.M), "const crawlerSpecJSON = {lit}"),
}


def http_get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("https only")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json, text/plain"})
    with urllib.request.urlopen(req, timeout=25) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("too large")
    return data


def acceptable(net) -> bool:
    if net.prefixlen < (MIN_V4 if net.version == 4 else MIN_V6):
        return False
    if net.version == 6:
        return net.subnet_of(ipaddress.ip_network("2000::/3"))
    return not any(net.overlaps(ipaddress.ip_network(p)) for p in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"))


def parse_list(raw: bytes) -> list:
    text = raw.decode("utf-8")
    cidrs = []
    if text.lstrip().startswith("{"):
        doc = json.loads(text)
        for item in doc["prefixes"]:
            c = item.get("ipv4Prefix") or item.get("ipv6Prefix")
            if not isinstance(c, str):
                raise ValueError("entry without a prefix")
            cidrs.append(c)
    else:
        cidrs = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    if not nets or len(nets) > MAX_ENTRIES or not all(acceptable(n) for n in nets):
        raise ValueError("empty, too long, or an entry that is private or too broad")
    return nets


def whois(host: str, port: int, query: str) -> str:
    with socket.create_connection((host, port), timeout=25) as s:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
            if sum(map(len, chunks)) > 8 * MAX_BYTES:
                raise ValueError("too large")
    return b"".join(chunks).decode("utf-8", "replace")


def meta_routes(text: str) -> list:
    nets = []
    for obj in text.split("\n\n"):
        m = re.search(r"^route6?:\s*(\S+)", obj, re.M)
        if not m:
            continue
        if not re.search(r"^origin:\s*AS32934\s*$", obj, re.M) or not re.search(r"^source:\s*RADB\b", obj, re.M):
            continue
        if not re.search(r"^mnt-by:\s*%s\s*$" % re.escape(META_MAINTAINER), obj, re.M):
            continue
        nets.append(ipaddress.ip_network(m.group(1), strict=False))
    return nets


def holder_is_meta(net, cache_dir: str | None) -> bool:
    """The regional registry must name a Facebook / Meta organisation or maintainer at the first, middle and last
    address of the block (the registry answers with the most specific record, so a block is sampled, not matched)."""
    lo, hi = int(net.network_address), int(net.broadcast_address)
    cls = type(net.network_address)
    for point in sorted({lo, (lo + hi) // 2, hi}):
        addr = cls(point)
        name = f"rdap_{str(addr).replace(':', '-')}.json"
        path = os.path.join(cache_dir, name) if cache_dir else None
        if path and os.path.exists(path):
            raw = open(path, "rb").read()
        else:
            req = urllib.request.Request(f"https://rdap.org/ip/{addr}", headers={"User-Agent": UA, "Accept": "application/rdap+json"})
            for attempt in range(4):  # the public RDAP redirector is slow at times
                try:
                    with urllib.request.urlopen(req, timeout=25) as r:
                        raw = r.read(MAX_BYTES)
                    break
                except OSError:
                    if attempt == 3:
                        raise
                    time.sleep(4 * (attempt + 1))
            if path:
                open(path, "wb").write(raw)
        doc = json.loads(raw)
        names = [str(doc.get("name") or "")]

        def walk(entities):
            for e in entities or []:
                names.append(str(e.get("handle") or ""))
                for item in (e.get("vcardArray") or [None, []])[1]:
                    if item and item[0] in ("fn", "org"):
                        names.append(str(item[3]))
                walk(e.get("entities"))

        walk(doc.get("entities"))
        if not any(META_HOLDER_RX.search(n) for n in names):
            return False
    return True


def collapse(nets) -> list:
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    return v4 + v6


def v4_size(nets) -> int:
    return sum(n.num_addresses for n in nets if n.version == 4)


def check_growth(ops: dict, accepted: list) -> None:
    """Stops when a list covers far more than the snapshot in the engines did. Everybody in a list is let through, so a
    list that has suddenly grown (a mistake of its operator, a whole cloud in it) is looked at by a person first."""
    text = embedded(next(iter(ENGINES)))
    before = {op: [ipaddress.ip_network(c) for c in ranges.split(" ")] for op, _n, ranges in json.loads(text)["ops"]} if text else {}
    for op, nets in ops.items():
        if op not in before or op in accepted:
            continue
        old, new = before[op], nets
        if v4_size(new) > 2 * v4_size(old) + 4096 or len(new) > 2 * len(old) + 24:
            raise SystemExit(f"{op}: {v4_size(old)} -> {v4_size(new)} IPv4 addresses, {len(old)} -> {len(new)} ranges. Look at the list; if the growth is real, run again with --accept-grow {op}")


def build_spec(args) -> tuple[dict, dict]:
    ops, raw_counts = {}, {}
    for op, url in SOURCES:
        ext = "txt" if url.endswith(".txt") else "json"
        local = os.path.join(args.from_dir, f"{op}.{ext}") if args.from_dir else None
        raw = open(local, "rb").read() if local else http_get(url)
        if args.save_dir:
            open(os.path.join(args.save_dir, f"{op}.{ext}"), "wb").write(raw)
        nets = parse_list(raw)
        raw_counts[op] = len(nets)
        ops[op] = collapse(nets)
        print(f"  {op:16} {len(nets):5} published -> {len(ops[op]):4} ranges  sha256 {hashlib.sha256(raw).hexdigest()[:16]}")
    local = os.path.join(args.from_dir, "meta.radb.txt") if args.from_dir else None
    text = open(local, encoding="utf-8").read() if local else whois(*META_WHOIS)
    if args.save_dir:
        open(os.path.join(args.save_dir, "meta.radb.txt"), "w", encoding="utf-8").write(text)
    routes = meta_routes(text)
    blocks, dropped = [], []
    for net in collapse(routes):
        ok = acceptable(net) and holder_is_meta(net, args.save_dir or args.from_dir)
        (blocks if ok else dropped).append(net)
    if not blocks:
        raise SystemExit("no Meta block passed the registry check")
    raw_counts[META_ID] = len(blocks)
    ops[META_ID] = blocks
    print(f"  {META_ID:16} {len(routes):5} route objects -> {len(blocks):4} ranges (dropped: {[str(d) for d in dropped] or 'none'})")
    check_growth(ops, args.accept_grow)
    order = [op for op, _ in SOURCES]
    order.insert(order.index("telegram"), META_ID)
    spec = {
        "date": args.date or datetime.date.today().isoformat(),
        "ops": [[op, raw_counts[op], " ".join(str(n) for n in ops[op])] for op in order],
        "src": dict(SOURCES),
        "asked": ASKED,
        "dns": DNS_RULES,
        "rented": RENTED_PTR,
        "sld": PUBLIC_SLD,
        "sldcc": PUBLIC_SLD_CC,
    }
    return spec, {op: ops[op] for op in order}


def flatten(ops: dict) -> list:
    """The table the engines build: disjoint [lo, hi, id] rows; where lists overlap, the range that starts first
    (then the operator listed first) names the address."""
    out = {4: [], 6: []}
    rows = {4: [], 6: []}
    for k, (op, nets) in enumerate(ops.items()):
        for n in nets:
            rows[n.version].append((int(n.network_address), k, int(n.broadcast_address), op))
    for fam in (4, 6):
        last = -1
        for lo, _k, hi, op in sorted(rows[fam]):
            if lo > last:
                out[fam].append((lo, hi, op))
                last = hi
            elif hi > last:
                out[fam].append((last + 1, hi, op))
                last = hi
    return out


def find(table, ip) -> str:
    a = ipaddress.ip_address(ip)
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    n = int(a)
    for lo, hi, op in table[a.version]:
        if lo <= n <= hi:
            return op
    return ""


def make_vectors(spec: dict, ops: dict) -> dict:
    table = flatten(ops)
    lookups = []

    def add(ip):
        s = str(ip)
        if s not in [x["ip"] for x in lookups]:
            lookups.append({"ip": s, "want": find(table, s)})

    for op, nets in ops.items():
        picks = [nets[0], nets[len(nets) // 2], nets[-1]]
        for fam in (4, 6):
            same = [n for n in nets if n.version == fam]
            if same:
                picks += [same[0], same[-1]]
        for n in picks:
            cls = ipaddress.IPv4Address if n.version == 4 else ipaddress.IPv6Address
            lo, hi = int(n.network_address), int(n.broadcast_address)
            for v in (lo, hi, (lo + hi) // 2, lo - 1, hi + 1):
                add(cls(v))
    for ip in ("203.0.113.9", "198.51.100.77", "8.8.8.8", "1.1.1.1", "159.89.1.1", "95.216.1.1", "3.5.140.2", "34.64.0.10", "13.124.0.10",
               "66.249.63.255", "157.56.0.1", "10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "2001:db8::1", "2a01:4f8::1", "::1", "fe80::1"):
        add(ip)
    g = next(x["ip"] for x in lookups if x["want"] == "googlebot" and ":" not in x["ip"])
    lookups.append({"ip": f"::ffff:{g}", "want": "googlebot"})
    lookups.append({"ip": f"[::ffff:{g}]:443", "want": "googlebot"})
    sample = {}
    for x in lookups:
        if x["want"] and x["want"] not in sample and ":" not in x["ip"]:
            sample[x["want"]] = x["ip"]
    return {
        "_comment": "Generated by tools/gen_crawlers.py from the embedded snapshot. The Node.js, Python and Go suites all run this file. "
                    "lookup: which operator (if any) an address belongs to. sample: one address per operator, used by the behaviour tests.",
        "date": spec["date"],
        "spec_sha256": hashlib.sha256(json.dumps(spec, separators=(",", ":")).encode()).hexdigest(),
        "operators": list(ops.keys()),
        "asked": spec["asked"],
        "sample": sample,
        "lookup": lookups,
    }


def embedded(path: str) -> str | None:
    text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    rx, _ = ENGINES[path]
    m = rx.search(text)
    if not m:
        return None
    lit = m.group(0)
    lit = lit[lit.index('"'):lit.rindex('"') + 1]
    return json.loads(lit)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-dir")
    ap.add_argument("--save-dir")
    ap.add_argument("--date")
    ap.add_argument("--accept-grow", action="append", default=[], metavar="ID")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--policy-only", action="store_true")
    args = ap.parse_args()
    if args.check:
        texts = {p: embedded(p) for p in ENGINES}
        if None in texts.values() or len(set(texts.values())) != 1:
            print("MISMATCH: the engines do not embed the same crawler snapshot", {p: (hashlib.sha256(t.encode()).hexdigest()[:12] if t else None) for p, t in texts.items()})
            return 1
        spec = json.loads(next(iter(texts.values())))
        print(f"OK: one snapshot ({spec['date']}, {len(spec['ops'])} operators) in all three engines")
        return 0
    if args.policy_only:
        first = embedded(next(iter(ENGINES)))
        if first is None:
            raise SystemExit("no embedded snapshot found")
        spec = json.loads(first)
        spec["asked"], spec["dns"], spec["rented"], spec["sld"], spec["sldcc"] = ASKED, DNS_RULES, RENTED_PTR, PUBLIC_SLD, PUBLIC_SLD_CC
        spec = {k: spec[k] for k in ("date", "ops", "src", "asked", "dns", "rented", "sld", "sldcc")}
        ops = None
    else:
        if args.save_dir:
            os.makedirs(args.save_dir, exist_ok=True)
        spec, ops = build_spec(args)
    text = json.dumps(spec, separators=(",", ":"))
    lit = json.dumps(text)
    assert lit.isascii()
    for path, (rx, tpl) in ENGINES.items():
        full = os.path.join(ROOT, path)
        src = open(full, encoding="utf-8").read()
        new, n = rx.subn(lambda _m: tpl.replace("{lit}", lit), src)
        if n != 1:
            raise SystemExit(f"{path}: snapshot line not found (expected exactly one)")
        open(full, "w", encoding="utf-8").write(new)
    vec_path = os.path.join(ROOT, "tests", "crawler_vectors.json")
    if ops is None:
        vec = json.load(open(vec_path, encoding="utf-8"))
        vec["spec_sha256"] = hashlib.sha256(text.encode()).hexdigest()
    else:
        vec = make_vectors(spec, ops)
    with open(vec_path, "w", encoding="utf-8") as fh:
        json.dump(vec, fh, indent=1)
        fh.write("\n")
    if ops is None:
        print(f"policy rewritten: {len(DNS_RULES)} DNS rules, {len(RENTED_PTR)} refused suffixes, {len(PUBLIC_SLD) + len(PUBLIC_SLD_CC)} public second-level labels; ranges untouched")
        return 0
    total = sum(len(v) for v in ops.values())
    print(f"snapshot {spec['date']}: {len(ops)} operators, {total} ranges, {len(text)} bytes; engines and tests/crawler_vectors.json rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
