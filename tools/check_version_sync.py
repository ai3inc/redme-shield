#!/usr/bin/env python3
"""Verify SDK_VERSION, wire VERSION, and EDITION parity across all six Redme Shield engines and manifests.

Pure Python standard library (zero third-party dependencies).
Exit code 0 on PASS, 1 on any mismatch.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

VERSION_LOCATIONS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("package.json", "version", re.compile(r'"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)"')),
    ("pyproject.toml", "version", re.compile(r'(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)"')),
    ("cli/redme-shield.mjs", "VERSION", re.compile(r"(?m)^const VERSION = '([^']+)';")),
    ("node/redme-shield.mjs", "SDK_VERSION", re.compile(r"(?m)^export const SDK_VERSION = '([^']+)';")),
    ("node/redme-shield.edge.mjs", "SDK_VERSION", re.compile(r"(?m)^export const SDK_VERSION = '([^']+)';")),
    ("python/redmeshield.py", "SDK_VERSION", re.compile(r'(?m)^SDK_VERSION = "([^"]+)"')),
    ("go/redme_shield.go", "SDKVersion", re.compile(r'(?m)^\s*SDKVersion\s*=\s*"([^"]+)"')),
    ("php/src/Shield.php", "SDK_VERSION", re.compile(r"public const SDK_VERSION = '([^']+)';")),
    ("php/wordpress/redme-shield.php", "Plugin Version", re.compile(r"(?m)^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)")),
    ("ruby/lib/redme_shield/version.rb", "SDK_VERSION", re.compile(r"(?m)^\s*SDK_VERSION = '([^']+)'")),
    ("java/pom.xml", "version", re.compile(r"<artifactId>redme-shield</artifactId>\s*<version>([^<]+)</version>")),
    ("java/src/main/java/ai/redme/shield/Shield.java", "SDK_VERSION", re.compile(r'public static final String SDK_VERSION = "([^"]+)";')),
)

WIRE_VERSION_LOCATIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("node/redme-shield.mjs", re.compile(r"(?m)^export const VERSION = '([^']+)';")),
    ("node/redme-shield.edge.mjs", re.compile(r"(?m)^export const VERSION = '([^']+)';")),
    ("python/redmeshield.py", re.compile(r'(?m)^VERSION = "([^"]+)"')),
    ("go/redme_shield.go", re.compile(r'(?m)^\s*Version\s*=\s*"([^"]+)"')),
    ("php/src/Shield.php", re.compile(r"public const VERSION = '([^']+)';")),
    ("ruby/lib/redme_shield/version.rb", re.compile(r"(?m)^\s*VERSION = '([^']+)'")),
    ("java/src/main/java/ai/redme/shield/Shield.java", re.compile(r'(?m)^\s*(?:public )?static final String VERSION = "([^"]+)";')),
)

EDITION_LOCATIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("node/redme-shield.mjs", re.compile(r"(?m)^export const EDITION = '([^']+)';")),
    ("node/redme-shield.edge.mjs", re.compile(r"(?m)^export const EDITION = '([^']+)';")),
    ("python/redmeshield.py", re.compile(r'(?m)^EDITION = "([^"]+)"')),
    ("go/redme_shield.go", re.compile(r'(?m)^const Edition = "([^"]+)"')),
    ("php/src/Shield.php", re.compile(r"public const EDITION = '([^']+)';")),
    ("ruby/lib/redme_shield/version.rb", re.compile(r"(?m)^\s*EDITION = '([^']+)'")),
    ("java/src/main/java/ai/redme/shield/Shield.java", re.compile(r'(?m)^\s*public static final String EDITION = "([^"]+)";')),
)


EXPECTED_EDITION = {"node": "oss", "python": "oss", "go": "oss", "java": "oss", "php": "oss", "ruby": "oss"}


def extract(rel_path: str, rx: re.Pattern[str]) -> str | None:
    p = ROOT / rel_path
    if not p.is_file():
        return None
    m = rx.search(p.read_text(encoding="utf-8"))
    return m.group(1).strip() if m else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check version/edition parity across all 6 Redme Shield SDKs.")
    ap.add_argument("--tag", default=None, help="Optional git release tag (e.g. v7.1.0 or go/v7.1.0) to match.")
    ap.add_argument("--json", action="store_true", help="Print JSON summary.")
    args = ap.parse_args(argv)

    errors: list[str] = []
    sdk_versions: dict[str, str | None] = {}
    for rel, label, rx in VERSION_LOCATIONS:
        val = extract(rel, rx)
        sdk_versions[f"{rel} ({label})"] = val
        if not val:
            errors.append(f"missing SDK version in {rel} ({label})")

    distinct_sdk = {v for v in sdk_versions.values() if v}
    if len(distinct_sdk) != 1:
        errors.append(f"SDK version mismatch across engines: {sorted(distinct_sdk)}")

    if args.tag:
        want = re.sub(r"^(?:go/)?v", "", args.tag.strip())
        if distinct_sdk and want not in distinct_sdk:
            errors.append(f"tag {args.tag!r} ({want}) does not match SDK version {sorted(distinct_sdk)}")

    wire_versions = {rel: extract(rel, rx) for rel, rx in WIRE_VERSION_LOCATIONS}
    for rel, val in wire_versions.items():
        if val != "6-oss":
            errors.append(f"wire VERSION in {rel} is {val!r}, expected '6-oss'")

    editions = {rel: extract(rel, rx) for rel, rx in EDITION_LOCATIONS}
    for rel, val in editions.items():
        want = EXPECTED_EDITION[rel.split("/")[0]]
        if val != want:
            errors.append(f"EDITION in {rel} is {val!r}, expected {want!r}")

    ok = not errors
    if args.json:
        print(json.dumps({
            "ok": ok,
            "sdk_versions": sdk_versions,
            "wire_versions": wire_versions,
            "editions": editions,
            "errors": errors,
        }, indent=2))
    else:
        ver = next(iter(distinct_sdk), "?")
        print(f"version sync: {len(VERSION_LOCATIONS)} manifests/engines checked (SDK={ver}, wire=6-oss)")
        for e in errors:
            print(f"  - FAIL: {e}")
        print("VERSION SYNC CHECK:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
