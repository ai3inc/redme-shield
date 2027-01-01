"""Plans guard: the help of the six command lines (Node.js, Python, Go, PHP, Ruby, Java) shows three plans (open source,
Pro, Ultra) at the prices of the comparison table in README.md, with the same one-line descriptions in all six. A
price or a condition that is not in the README table must not be in a help text either. When the table or a help
text is changed alone, this fails.

Run: python3 bench/plans_check.py
PHP and Ruby run from a local `php` / `ruby`, or, when PHP_IMAGE / RUBY_IMAGE are set, in that container image
(`docker run --network none`, the checkout mounted read-only). Java runs the jar in java/target, with a local `java` or,
when JAVA_IMAGE is set, in that image; build the jar first. With CI=true a command line that cannot be run
is a failure; elsewhere it is skipped with a message."""
import glob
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
AMOUNT = r"\$\d(?:[\d,]*\d)?(?:/\w+)?"
LIMIT = re.compile(r"\b\d[\d,.]*\s?[KMB]?\s*(?:domains?|requests?|sites?|servers?|users?|seats?|projects?|apps?|hosts?)\b(?:/\w+)?", re.I)


def readme_plans():
    """[(name, [amounts])] of the table in README.md: its columns are free without an account, free connected, Pro, Ultra."""
    header = prices = None
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        for line in f:
            cells = [c.strip().replace("*", "") for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
            if len(cells) != 5:
                continue
            if cells[1:] == ["Free open source", "Free connected", "Shield Pro", "Shield Ultra"]:
                header = cells
            elif cells[0] == "Price":
                prices = [re.findall(AMOUNT, c) for c in cells]
    if header is None or prices is None:
        raise SystemExit("README.md: the plan table (header, Price) was not found")
    if prices[1] != ["$0"] or prices[2] != ["$0"] or len(prices[3]) != 2 or len(prices[4]) != 2:
        raise SystemExit(f"README.md: the prices of the plan table read {prices[1:]!r}")
    return [("Open source", prices[1]), ("Shield Pro", prices[3]), ("Shield Ultra", prices[4])]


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
    java_image, jar = os.environ.get("JAVA_IMAGE"), sorted(glob.glob(os.path.join(ROOT, "java", "target", "redme-shield-*[0-9].jar")))
    if not jar:
        out["java"] = 127, "there is no jar in java/target"
    elif java_image:
        out["java"] = run(docker(java_image, ["java", "-jar", os.path.relpath(jar[-1], ROOT), "--help"]))
    else:
        out["java"] = run(["java", "-jar", jar[-1], "--help"], cwd=tmp)
    return out


def main():
    plans = readme_plans()
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    allowed_amounts = set(re.findall(AMOUNT, readme))
    failed, first = 0, None    # first: the descriptions of the first command line that could be run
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
        # The plan lines: exactly three, in the order of the table, each line made of the plan's name, its price and a
        # one-line description and of nothing else; the line for the latest prices directly under them.
        lines = text.splitlines()
        start = next((i for i, l in enumerate(lines) if l.strip() == "Plans:"), None)
        if start is None:
            problems.append("has no 'Plans:' block")
        else:
            block = [re.split(r"\s{2,}", l.strip()) for l in lines[start + 1:start + 1 + len(plans)]]
            for got, (name, amounts) in zip(block, plans):
                if len(got) != 3 or got[0] != name or re.findall(AMOUNT, got[1]) != amounts:
                    problems.append(f"the line of plan {name!r} reads {got!r}, README.md has {amounts!r}")
            said = [got[-1] for got in block]
            first = first or (engine, said)
            if said != first[1]:
                problems.append(f"describes the plans as {said!r}, {first[0]} as {first[1]!r}")
            after = lines[start + 1 + len(plans)] if len(lines) > start + 1 + len(plans) else ""
            if after.strip() != "Latest prices: https://redme.ai":
                problems.append("the line that points to https://redme.ai for the latest prices is not directly under the plans")
        for found in sorted(set(re.findall(AMOUNT, text)) - allowed_amounts):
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
