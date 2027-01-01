#!/usr/bin/env python3
"""Writes the jakarta.servlet copy of the servlet adapter from the javax.servlet one, so that there is one source to read
and to change. --check only compares and exits 1 when a copy is stale."""
import re
import sys
from pathlib import Path

JAVA = Path(__file__).resolve().parent.parent
# where the originals are, and where their copies go
FOLDERS = [
    (JAVA / "src/main/java/ai/redme/shield", JAVA / "src/main/java/ai/redme/shield"),
    (JAVA / "e2e/tomcat9/src/test/java/e2e", JAVA / "e2e/tomcat10/src/test/java/e2e"),
]
WORDS = [
    ("containers of the javax.servlet API (Servlet 3.1 and later: Tomcat 8 and 9, Spring\n * Boot 2)", "containers of the jakarta.servlet API (Servlet 5 and later: Tomcat 10 and later,\n * Spring Boot 3)"),
    ("javax.servlet", "jakarta.servlet"),
    ("examples/javax", "examples/jakarta"),
    ("Javax", "Jakarta"),
]


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for src, folder in [(p, to) for of, to in FOLDERS for p in sorted(of.glob("Javax*.java"))]:
        text = src.read_text(encoding="utf-8")
        for a, b in WORDS:
            text = text.replace(a, b)
        text = re.sub(r"(?=package )", "// Written by java/tools/jakarta.py from " + src.name + ". Change that file and run the script.\n", text, count=1)
        out = folder / src.name.replace("Javax", "Jakarta")
        if out.exists() and out.read_text(encoding="utf-8") == text:
            continue
        stale.append(out.name)
        if not check:
            out.write_text(text, encoding="utf-8")
    if check and stale:
        print("stale: " + ", ".join(stale) + " (run java/tools/jakarta.py)")
        return 1
    print("jakarta copies are up to date" if not stale else "wrote " + ", ".join(stale))
    return 0


if __name__ == "__main__":
    sys.exit(main())
