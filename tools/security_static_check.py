#!/usr/bin/env python3
"""Static security & supply-chain guard across all six Redme Shield OSS engines and CLIs.

Pure Python standard library (zero external dependencies, zero network calls).
Verifies the core promises in SECURITY.md on every PR:
  1. Zero third-party runtime dependencies across Node.js, Python, Go, PHP, Ruby and Java.
  2. Zero dangerous dynamic execution primitives (eval, new Function, shell=True, os.system, etc.).
  3. Zero hardcoded real credentials / private keys / tokens.
  4. Every literal http(s):// host in runtime engine/CLI source belongs to the documented allowlist
     (Redme Cloud default base, published crawler range URLs, or documented benign-UA/decoy/help literals).

Exit code 0 on PASS, 1 on FAIL.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ENGINE_ROOTS: tuple[str, ...] = (
    "node",
    "cli",
    "python",
    "go",
    "php/src",
    "php/prepend.php",
    "php/wordpress",
    "ruby/lib",
    "ruby/exe",
    "java/src/main/java",
)

# Documented URL hosts permitted in engine/CLI sources (default cloud URL, published crawler IP feeds,
# benign-UA/help references, and synthetic RFC/.internal decoy templates).
ALLOWED_URL_HOSTS: frozenset[str] = frozenset({
    # Redme official base & docs
    "redme.ai",
    "docs.redme.ai",
    # Published crawler IP range endpoints (SECURITY.md)
    "developers.google.com",
    "www.bing.com",
    "search.developer.apple.com",
    "openai.com",
    "claude.com",
    "www.perplexity.ai",
    "duckduckgo.com",
    "core.telegram.org",
    "cdn.discordapp.com",
    "searchadvisor.naver.com",
    "index.commoncrawl.org",
    "amzndevresources.com",
    "mistral.ai",
    # Benign-UA rule-too-broad samples & proxy docs (never contacted)
    "www.google.com",
    "www.facebook.com",
    "www.uptimerobot.com",
    "api.slack.com",
    "naver.me",
    "stripe.com",
    "www.cloudflare.com",
    # Synthetic decoy templates & local/doc examples
    "localhost",
    "127.0.0.1",
    "k8s.internal",
    "registry.internal",
    "app.example.com",
    "host",
})

URL_RE = re.compile(r"https?://([A-Za-z0-9._-]+(?::\d+)?)")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)

DANGEROUS_BY_EXT: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    ".mjs": (
        ("eval()", re.compile(r"(?<![.\w])eval\s*\(|\(\s*0\s*,\s*eval\s*\)|\b(?:globalThis|global)\s*\.\s*eval\b")),
        ("new Function()", re.compile(r"(?<![.\w])Function\s*\(\s*['\"`]|\bnew\s+Function\s*\(")),
        ("import() of a package", re.compile(r"""(?<![.\w])import\s*\(\s*['"`](?!node:|\.{1,2}/|@fastify/middie'\)\);")""")),
        ("shell: true", re.compile(r"\bshell\s*:\s*true\b")),
        ("child_process.exec()", re.compile(r"(?<![.\w])(?:exec|execSync)\s*\(|\b(?:child_process|cp)\.(?:exec|execSync)\s*\(|\.execSync\s*\(")),
    ),
    ".py": (
        ("eval()", re.compile(r"(?<![.\w])eval\s*\(")),
        ("exec()", re.compile(r"(?<![.\w])exec\s*\(")),
        ("os.system()", re.compile(r"\bos\.system\s*\(")),
        ("shell=True", re.compile(r"\bshell\s*=\s*True\b")),
        ("pickle.load", re.compile(r"\bpickle\.loads?\s*\(")),
    ),
    ".go": (
        ("sh -c", re.compile(r'\bexec\.Command\s*\(\s*"(?:sh|bash|/bin/sh|/bin/bash)"')),
    ),
    ".php": (
        ("eval()", re.compile(r"(?<![.\w>])eval\s*\(")),
        ("exec/shell_exec/system/passthru/popen/unserialize", re.compile(r"(?<![.\w>:])(?:exec|shell_exec|system|passthru|popen|unserialize)\s*\(")),
        ("proc_open(shell string)", re.compile(r"""(?<![.\w>])proc_open\s*\(\s*['"]""")),
    ),
    ".rb": (
        ("eval()", re.compile(r"(?<![.\w])(?:eval|instance_eval|class_eval)\s*[\(\s]")),
        ("system/exec/spawn/popen", re.compile(r"(?<![.\w:'\"])(?:system|exec|spawn)[ (]\s*['\"\[]|\bIO\.popen\b|\bOpen3\b|%x[{(\[]|(?:=|\breturn|\bputs)\s*`[^`]")),
        ("Marshal.load", re.compile(r"\bMarshal\.load\b")),
    ),
    ".java": (
        ("Runtime.exec()", re.compile(r"\.exec\s*\(")),
        ("ProcessBuilder with a shell", re.compile(r"""ProcessBuilder\s*\([^)]*["'](?:/bin/)?(?:sh|bash|cmd|cmd\.exe|powershell)["']""")),
        ("ScriptEngine", re.compile(r"\bScriptEngine")),
        ("ObjectInputStream", re.compile(r"\bObjectInputStream\b|\bXMLDecoder\b")),
        ("defineClass()", re.compile(r"\bdefineClass\s*\(|\bURLClassLoader\b")),
        ("JNDI over anything but DNS", re.compile(r"\b(?:ldap|rmi|iiop)s?:|\bInitialContext\s*\(")),
        ("TLS checks switched off", re.compile(r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|HostnameVerifier|X509TrustManager|X509ExtendedTrustManager|TrustManager\s*\[|setSSLSocketFactory|setDefaultSSLSocketFactory)")),
        ("TLS settings of the whole virtual machine", re.compile(r"\bSSLContext\s*\.\s*(?:get|set)Default\b|\bSSLSocketFactory\s*\.\s*getDefault\b|\bHttps?URLConnection\b")),
    ),
}

NODE_IMPORT_RE = re.compile(r"""^\s*import\b[^'"]*?\bfrom\s+['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]|^\s*export\b[^'"]*?\bfrom\s+['"]([^'"]+)['"]""", re.M)
GO_IMPORT_SINGLE_RE = re.compile(r'(?m)^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"')
GO_IMPORT_BLOCK_RE = re.compile(r"(?ms)^\s*import\s*\((.*?)\)")
GO_IMPORT_LINE_RE = re.compile(r'"([^"]+)"')


JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)", re.M)
# What an application brings itself: the servlet API for the two filters, Spring for its configuration, nothing for the rest.
JAVA_PROVIDED = (("Javax", "javax.servlet."), ("Jakarta", "jakarta.servlet."), ("spring/", "org.springframework."))
# The one file that makes connections, and what it needs to check a certificate against the trust store and the host name.
# Whatever could weaken that check (a trust manager, a host name verifier) is in DANGEROUS_BY_EXT, for this file too.
JAVA_TLS_FILE = "Http.java"
JAVA_TLS = {f"javax.net.ssl.{c}" for c in ("SSLContext", "SSLParameters", "SSLSocket", "SSLSocketFactory", "TrustManagerFactory")}
RUBY_REQUIRE_RE = re.compile(r"""^\s*(?:begin\s+)?require\s*\(?\s*['"]([^'"]+)['"]""", re.M)
RUBY_STDLIB = {"digest", "fileutils", "json", "monitor", "net", "openssl", "redme_shield", "resolv", "securerandom", "time", "timeout", "uri"}
# A check that looked at almost nothing must not pass (a moved folder, a filter that matches too much).
MIN_FILES = 40


def iter_engine_files() -> list[Path]:
    out: list[Path] = []
    for entry in ENGINE_ROOTS:
        p = ROOT / entry
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if not f.is_file():
                    continue
                if any(part in {"__pycache__", "data"} for part in f.relative_to(ROOT).parts):
                    continue
                if f.name.endswith("_test.go") or f.suffix in {".json", ".d.ts"}:
                    continue
                out.append(f)
    return out


def check_manifests(findings: list[str]) -> None:
    # package.json: zero dependencies, zero lifecycle scripts
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    for sec in ("dependencies", "optionalDependencies", "peerDependencies"):
        if pkg.get(sec):
            findings.append(f"package.json: unexpected {sec}: {pkg[sec]}")
    for hook in ("preinstall", "install", "postinstall", "prepare"):
        if (pkg.get("scripts") or {}).get(hook):
            findings.append(f"package.json: forbidden lifecycle script {hook!r}")

    # pyproject.toml: zero runtime dependencies
    pyp = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^dependencies\s*=\s*\[(.*?)\]", pyp)
    if m and m.group(1).strip():
        findings.append(f"pyproject.toml: unexpected runtime dependencies: {m.group(1).strip()}")

    # go/go.mod: zero require directives
    gomod = (ROOT / "go" / "go.mod").read_text(encoding="utf-8")
    if re.search(r"(?m)^\s*require\b", gomod):
        findings.append("go/go.mod: unexpected third-party require directive")

    # composer.json: only php and ext-json
    comp = json.loads((ROOT / "composer.json").read_text(encoding="utf-8"))
    bad_req = sorted(set((comp.get("require") or {}).keys()) - {"php", "ext-json"})
    if bad_req:
        findings.append(f"composer.json: unexpected require entries: {bad_req}")

    # ruby/redme-shield.gemspec: zero runtime dependencies
    gem = (ROOT / "ruby" / "redme-shield.gemspec").read_text(encoding="utf-8")
    if re.search(r"\badd_(?:runtime_)?dependency\b", gem):
        findings.append("ruby/redme-shield.gemspec: unexpected runtime dependency")

    # java/pom.xml: every dependency is there to compile against (and optional) or to test with
    pom = (ROOT / "java" / "pom.xml").read_text(encoding="utf-8")
    for dep in re.findall(r"(?s)<dependency>(.*?)</dependency>", pom):
        scope = re.search(r"<scope>(\w+)</scope>", dep)
        kind = scope.group(1) if scope else "compile"
        if kind != "test" and not (kind == "provided" and "<optional>true</optional>" in dep):
            findings.append(f"java/pom.xml: runtime dependency {re.sub(r'<[^>]+>', ' ', dep).split()}")


def check_imports(path: Path, text: str, findings: list[str]) -> None:
    rel = path.relative_to(ROOT)
    if path.suffix == ".mjs":
        for m in NODE_IMPORT_RE.finditer(text):
            spec = m.group(1) or m.group(2) or m.group(3) or ""
            if not spec.startswith(("node:", "./", "../")):
                findings.append(f"{rel}: non-stdlib Node import {spec!r}")
    elif path.suffix == ".py":
        tree = ast.parse(text, filename=str(path))
        allowed = set(sys.stdlib_module_names) | {"redmeshield", "redme_shield"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".", 1)[0]
                    if top not in allowed:
                        findings.append(f"{rel}:{node.lineno}: non-stdlib Python import {a.name!r}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in allowed:
                    findings.append(f"{rel}:{node.lineno}: non-stdlib Python import from {node.module!r}")
    elif path.suffix == ".rb":
        for m in RUBY_REQUIRE_RE.finditer(text):
            if m.group(1).split("/", 1)[0] not in RUBY_STDLIB:
                findings.append(f"{rel}: non-stdlib Ruby require {m.group(1)!r}")
    elif path.suffix == ".java":
        inside = rel.as_posix().split("ai/redme/shield/", 1)[-1]
        for m in JAVA_IMPORT_RE.finditer(text):
            name = m.group(1)
            provided = any(inside.startswith(where) and name.startswith(pkg) for where, pkg in JAVA_PROVIDED) or inside == JAVA_TLS_FILE and name in JAVA_TLS
            if not provided and not name.startswith(("java.", "javax.crypto.", "javax.naming.", "ai.redme.shield.")):
                findings.append(f"{rel}: import from outside the JDK {name!r}")
    elif path.suffix == ".go":
        pkgs: list[str] = []
        for m in GO_IMPORT_SINGLE_RE.finditer(text):
            pkgs.append(m.group(1))
        for blk in GO_IMPORT_BLOCK_RE.finditer(text):
            for ln in blk.group(1).splitlines():
                ln = ln.split("//", 1)[0]
                m = GO_IMPORT_LINE_RE.search(ln)
                if m:
                    pkgs.append(m.group(1))
        for pkg in pkgs:
            first = pkg.split("/", 1)[0]
            if "." in first and not pkg.startswith("github.com/ai3inc/redme-shield/"):
                findings.append(f"{rel}: third-party Go import {pkg!r}")


def strip_comments(path: Path, text: str) -> str:
    """Strip single-line comment lines for dangerous-pattern scanning so docstrings/notes do not false-positive."""
    out = []
    for ln in text.splitlines():
        s = ln.lstrip()
        if path.suffix in {".mjs", ".go", ".php", ".java"} and (s.startswith("//") or s.startswith("*")):
            out.append("")
        elif path.suffix in {".py", ".rb"} and s.startswith("#"):
            out.append("")
        else:
            out.append(ln)
    return "\n".join(out)


def main() -> int:
    findings: list[str] = []
    check_manifests(findings)
    files = iter_engine_files()

    for path in files:
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8", errors="replace")
        check_imports(path, text, findings)

        # Hardcoded secret check across full file text
        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                findings.append(f"{rel}: potential hardcoded secret ({label})")

        # Dangerous execution check on non-comment lines
        code = strip_comments(path, text)
        for label, rx in DANGEROUS_BY_EXT.get(path.suffix, ()):
            for m in rx.finditer(code):
                line_no = code.count("\n", 0, m.start()) + 1
                findings.append(f"{rel}:{line_no}: forbidden execution primitive ({label})")
        if path.suffix == ".php" and path.name != "Cli.php" and re.search(r"(?<![.\w>])proc_open\s*\(", code):
            findings.append(f"{rel}: proc_open() is forbidden in PHP runtime engine files")
        if path.suffix == ".java" and path.name != "Cli.java" and "ProcessBuilder" in code:
            findings.append(f"{rel}: ProcessBuilder is forbidden in Java runtime engine files")

        # Outbound URL literal allowlist
        for m in URL_RE.finditer(text):
            host = m.group(1).split(":", 1)[0].lower()
            if host not in ALLOWED_URL_HOSTS:
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(f"{rel}:{line_no}: undocumented URL host {host!r}")

    if len(files) < MIN_FILES:
        findings.append(f"only {len(files)} files were looked at, expected at least {MIN_FILES}")
    ok = not findings
    print(f"static security check: {len(files)} runtime/CLI files across 6 languages, {len(findings)} finding(s)")
    for f in findings:
        print(f"  - FAIL: {f}")
    print("SECURITY STATIC CHECK:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
