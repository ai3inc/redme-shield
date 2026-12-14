"""Publish dry-run guard for the Python distribution: builds the sdist and the wheel into a temporary folder and
checks that each holds exactly the allow-listed files, that the wheel declares no dependency, that the console
command is there and that the long description renders (twine check) without repository-relative links.

Run: python3 -m pip install --require-hashes -r tools/release-requirements.txt && python3 bench/wheel_check.py --no-isolation [--keep <dir>]
(Without --no-isolation the build tool installs the build backend itself, unpinned, into a temporary environment.)"""
import hashlib
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VERSION = re.search(r'^version = "([0-9.]+)"$', open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read(), re.M).group(1)
DIST = f"redme_shield-{VERSION}"
WHEEL = {
    "redmeshield.py", "redme_shield/__init__.py", "redme_shield/__main__.py", "redme_shield/cli.py",
    f"{DIST}.dist-info/METADATA", f"{DIST}.dist-info/WHEEL", f"{DIST}.dist-info/RECORD", f"{DIST}.dist-info/entry_points.txt",
    f"{DIST}.dist-info/top_level.txt", f"{DIST}.dist-info/licenses/LICENSE",
}
SDIST = {f"{DIST}/{p}" for p in (
    "LICENSE", "README.md", "MANIFEST.in", "PKG-INFO", "pyproject.toml", "setup.py", "setup.cfg",
    "python/redmeshield.py", "python/redme_shield/__init__.py", "python/redme_shield/__main__.py", "python/redme_shield/cli.py",
    "python/redme_shield.egg-info/PKG-INFO", "python/redme_shield.egg-info/SOURCES.txt", "python/redme_shield.egg-info/dependency_links.txt",
    "python/redme_shield.egg-info/entry_points.txt", "python/redme_shield.egg-info/top_level.txt",
)}
SECRET = re.compile(rb"shs_[A-Za-z0-9]{24,}|-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40}|AKIA[0-9A-Z]{16}")


def main() -> int:
    keep = sys.argv[sys.argv.index("--keep") + 1] if "--keep" in sys.argv else None
    out = keep or tempfile.mkdtemp(prefix="rms-dist-")
    os.makedirs(out, exist_ok=True)
    isolation = ["--no-isolation"] if "--no-isolation" in sys.argv else []
    subprocess.run([sys.executable, "-m", "build", *isolation, "--sdist", "--wheel", "--outdir", out, ROOT], check=True, stdout=subprocess.DEVNULL)
    whl = os.path.join(out, f"{DIST}-py3-none-any.whl")
    sdist = os.path.join(out, f"{DIST}.tar.gz")
    problems = []
    with zipfile.ZipFile(whl) as z:
        names = set(z.namelist())
        meta = z.read(f"{DIST}.dist-info/METADATA").decode("utf-8")
        entry = z.read(f"{DIST}.dist-info/entry_points.txt").decode("utf-8")
        blobs = {n: z.read(n) for n in names}
    with tarfile.open(sdist) as t:
        snames = {m.name for m in t.getmembers() if m.isfile()}
        others = [m.name for m in t.getmembers() if not (m.isfile() or m.isdir())]
    for n in sorted(names - WHEEL):
        problems.append(f"unexpected file in wheel: {n}")
    for n in sorted(WHEEL - names):
        problems.append(f"allow-listed file missing from wheel: {n}")
    for n in sorted(snames - SDIST):
        problems.append(f"unexpected file in sdist: {n}")
    for n in sorted(SDIST - snames - {f"{DIST}/setup.cfg"}):
        problems.append(f"allow-listed file missing from sdist: {n}")
    for n in others:
        problems.append(f"link or special file in sdist: {n}")
    head, _, body = meta.partition("\n\n")
    if re.search(r"^Requires-Dist:", head, re.M):
        problems.append("the wheel declares a dependency; runtime dependencies must stay at zero")
    if "redme-shield = redme_shield.cli:main" not in entry:
        problems.append("console command redme-shield is missing")
    for m in re.finditer(r'(?:src|href)="([^"]+)"|\]\(([^)\s]+)\)', body):
        link = m.group(1) or m.group(2)
        if not link.startswith(("https://", "mailto:", "#")):
            problems.append(f"long description has a link the package index cannot resolve: {link}")
    for n, b in blobs.items():
        if SECRET.search(b):
            problems.append(f"secret-like string in {n}")
    chk = subprocess.run([sys.executable, "-m", "twine", "check", "--strict", whl, sdist], capture_output=True, text=True)
    if chk.returncode != 0:
        problems.append("twine check failed: " + (chk.stdout + chk.stderr).strip()[-400:])
    for path in (whl, sdist):
        with open(path, "rb") as f:
            print(f"{hashlib.sha256(f.read()).hexdigest()}  {os.path.basename(path)}  ({os.path.getsize(path)} bytes)")
    # The archives carry build times, so their hashes differ between builds; the content is what can be compared.
    listing = "\n".join(f"{hashlib.sha256(blobs[n]).hexdigest()}  {n}" for n in sorted(names) if not n.endswith("RECORD"))
    print(f"wheel content (sha256 of the per-file sha256 list, RECORD left out): {hashlib.sha256(listing.encode()).hexdigest()}")
    for n in sorted(names):
        print(f"  {len(blobs[n]):>8}  {n}")
    if problems:
        print("\nFAILED:\n- " + "\n- ".join(problems), file=sys.stderr)
        return 1
    print("\nOK: wheel and sdist match the allow-lists; no dependency; console command present; long description renders.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
