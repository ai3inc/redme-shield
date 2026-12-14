"""Plans guard: the help of the five command lines (Node.js, Python, Go, PHP, Ruby) shows the three plans of the
comparison table in README.md: the same names, the same prices and the same one-line descriptions. A price or a
condition that is not in the README table must not be in a help text either. When the table or a help text is
changed alone, this fails.

Run: python3 bench/plans_check.py
PHP and Ruby run from a local `php` / `ruby`, or, when PHP_IMAGE / RUBY_IMAGE are set, in that container image
(`docker run --network none`, the checkout mounted read-only). With CI=true a command line that cannot be run
is a failure; elsewhere it is skipped with a message."""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
STRICT = os.environ.get("CI") == "true"
# Wording of earlier releases that must not come back unless the README table says it.
OLD_PHRASES = ("free Starter included", "Starter", "trial")
# A number with a unit (a limit of a plan): "15 domains", "5M requests/mo", "3 sites". One that is in a help text must be in the README.
LIMIT = re.compile(r"\b\d[\d,.]*\s?[KMB]?\s*(?:domains?|requests?|sites?|servers?|users?|seats?|projects?|apps?|hosts?)\b(?:/\w+)?", re.I)


def readme_plans():
    """[(name, [price lines], best-for)] of the table in README.md."""
    rows = {}
    header = None
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        for line in f:
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) != 4:
                continue
            key = cells[0].replace("*", "").strip()
            if "Open source" in cells[1] and "Shield Pro" in cells[2] and "Shield Ultra" in cells[3]:
                header = cells
            elif key in ("Price", "Best for"):
                rows[key] = cells
    if header is None or "Price" not in rows or "Best for" not in rows:
        raise SystemExit("README.md: the plan table (header, Price, Best for) was not found")
    plans = []
    for i in (1, 2, 3):
        name = header[i].replace("*", "").strip()
        price = [p.replace("*", "").strip() for p in rows["Price"][i].split("<br>")]
        plans.append((name, price, rows["Best for"][i].replace("*", "").strip()))
    return plans


def run(cmd, cwd=None, env=None):
    try:
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
    except FileNotFoundError as e:
        return 127, f"{cmd[0]}: {e.strerror}"
    return r.returncode, r.stdout + r.stderr


def docker(image, args):
    return ["docker", "run", "--rm", "--network", "none", "-v", f"{ROOT}:/w:ro", "-w", "/w", image] + args


def helps():
    out = {}
    tmp = tempfile.mkdtemp(prefix="rms-plans-")
    env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "python")}
    out["node"] = run(["node", os.path.join(ROOT, "cli", "redme-shield.mjs"), "--help"], cwd=tmp)
    out["python"] = run([sys.executable, "-B", "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from redme_shield import cli; sys.exit(cli.main(['--help']))", os.path.join(ROOT, "python")], cwd=tmp, env=env)
    out["go"] = run(["go", "run", "./cmd/redme-shield", "--help"], cwd=os.path.join(ROOT, "go"))
    php_image, ruby_image = os.environ.get("PHP_IMAGE"), os.environ.get("RUBY_IMAGE")
    out["php"] = run(docker(php_image, ["php", "php/bin/redme-shield", "--help"])) if php_image else run(["php", os.path.join(ROOT, "php", "bin", "redme-shield"), "--help"], cwd=tmp)
    out["ruby"] = run(docker(ruby_image, ["ruby", "-Iruby/lib", "ruby/exe/redme-shield", "--help"])) if ruby_image else run(["ruby", "-I" + os.path.join(ROOT, "ruby", "lib"), os.path.join(ROOT, "ruby", "exe", "redme-shield"), "--help"], cwd=tmp)
    return out


def main():
    plans = readme_plans()
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    amount = r"\$\d(?:[\d,]*\d)?(?:/\w+)?"
    allowed_amounts = set(re.findall(amount, readme))
    failed = 0
    for engine, (rc, text) in helps().items():
        if rc == 127 or (rc != 0 and not text.lstrip().startswith("Redme Shield")):
            # the command could not be run here (no php, no ruby, no docker)
            if STRICT:
                print(f"{engine}: FAILED: the help could not be run: {text.strip()[-200:]}")
                failed += 1
            else:
                print(f"{engine}: skipped (not available here)")
            continue
        problems = []
        if rc != 0:
            problems.append(f"the help exits with {rc}")
        # The plan lines: exactly the three plans of the table, in its order, each line made of the plan's name, its
        # price and its one-line description and of nothing else; the line for the latest prices directly under them.
        lines = text.splitlines()
        start = next((i for i, l in enumerate(lines) if l.strip() == "Plans:"), None)
        if start is None:
            problems.append("has no 'Plans:' block")
        else:
            block = lines[start + 1:start + 1 + len(plans)]
            for line, (name, price, best) in zip(block, plans):
                got = re.split(r"\s{2,}", line.strip())
                want = [name, " · ".join(price), best]
                if got != want:
                    problems.append(f"the line of plan {name!r} reads {got!r}, README.md has {want!r}")
            after = lines[start + 1 + len(plans)] if len(lines) > start + 1 + len(plans) else ""
            if after.strip() != "Latest prices: https://redme.ai":
                problems.append("the line that points to https://redme.ai for the latest prices is not directly under the plans")
        for name, price, best in plans:
            for want in [name] + price + [best]:
                if want not in text:
                    problems.append(f"does not show {want!r} (plan {name}) as README.md does")
        for found in sorted(set(re.findall(amount, text)) - allowed_amounts):
            problems.append(f"shows {found!r}, which README.md does not")
        for found in sorted(set(m.group(0) for m in re.finditer(LIMIT, text)) - set(m.group(0) for m in re.finditer(LIMIT, readme))):
            problems.append(f"states the limit {found!r}, which README.md does not")
        for phrase in OLD_PHRASES:
            if phrase in text and phrase not in readme:
                problems.append(f"says {phrase!r}, which README.md does not")
        if problems:
            failed += 1
            print(f"{engine}: FAILED")
            for p in problems:
                print(f"  - {p}")
        else:
            print(f"{engine}: the help shows the {len(plans)} plans of README.md")
    print("FAILED: a help text and the README table differ." if failed else "OK: the help of every command line that could be run shows the plans of README.md.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
