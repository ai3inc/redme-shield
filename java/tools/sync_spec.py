#!/usr/bin/env python3
"""Writes the tables the Java engine reads from its jar, taken from the Go engine: the decoys, the snapshot of the known
crawlers, and the word lists and expressions that describe paths nobody asks an application for. One source for all
engines, so they cannot drift.

    python3 java/tools/sync_spec.py            # rewrite java/src/main/resources/ai/redme/shield/
    python3 java/tools/sync_spec.py --check    # exit 1 when a file is out of date
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "java", "src", "main", "resources", "ai", "redme", "shield")
LISTS = ("neverWords", "neverHints", "scannerUAs", "headlessUAs", "benignUAs", "benignPaths", "readerWords", "notReaderWords",
         "cdnMarkerHeaders")
EXPRESSIONS = ("neverShownRx", "neverAnywhereRx", "neverPayloadRx", "neverTwiceRx", "neverSystemRx", "neverClimbRx", "neverPreviewRx",
               "signupPayloadRx")


def go_strings(text):
    """The string literals of a piece of Go source, in order."""
    out = []
    for m in re.finditer(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`|//[^\n]*', text):
        lit = m.group(0)
        if lit.startswith("//"):
            continue
        out.append(lit[1:-1] if lit[0] == "`" else json.loads(lit))
    return out


def one(src, pattern):
    m = re.search(pattern, src, re.S | re.M)
    if m is None:
        sys.exit("not found in go/redme_shield.go: " + pattern)
    return m.group(1)


def main():
    src = open(os.path.join(ROOT, "go", "redme_shield.go"), encoding="utf-8").read()
    rules = {}
    for name in LISTS:
        rules[name] = go_strings(one(src, r"^var %s = \[\]string\{(.*?)\}$" % name))
    for name in EXPRESSIONS:
        rules[name] = go_strings(one(src, r"^var %s = regexp\.MustCompile\((`[^`]*`)\)$" % name))[0]
    files = go_strings(one(src, r"^var neverFiles = \[\]struct \{.*?\}\{\n(.*?)^\}$"))
    rules["neverFiles"] = [list(p) for p in zip(files[::2], files[1::2])]
    want = {
        "decoys.json": json.loads(one(src, r'^const decoySpecJSON = (".*?")$')),
        "crawlers.json": json.loads(one(src, r'^const crawlerSpecJSON = (".*?")$')),
        "rules.json": json.dumps(rules, indent=1, ensure_ascii=True) + "\n",
    }
    stale = 0
    for name, text in sorted(want.items()):
        path = os.path.join(OUT, name)
        try:
            with open(path, encoding="utf-8", newline="") as f:
                have = f.read()
        except OSError:
            have = None
        if have == text:
            continue
        stale += 1
        if "--check" in sys.argv[1:]:
            print("out of date: java/src/main/resources/ai/redme/shield/" + name)
        else:
            os.makedirs(OUT, exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            print("rewritten: " + name)
    if not stale:
        print("java tables are up to date")
    return 1 if stale and "--check" in sys.argv[1:] else 0


if __name__ == "__main__":
    sys.exit(main())
