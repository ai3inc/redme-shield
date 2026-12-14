"""The three command lines (Node.js, Python, Go) say the same things. Each is run as a real process in identical
project folders and the outputs are compared after removing what is language-specific by design (the name of the
command itself, the detected stack, the install line, the snippet to paste). Offline only: no network, no socket.
Skipped when node or go is not installed."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NODE, GO = shutil.which("node"), shutil.which("go")
SELF = {
    "node": r"npx redme-shield",
    "python": r"python -m redme_shield",
    "go": r"go run github\.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@v\d+\.\d+\.\d+",
}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SHARED_AREAS = ("secrets", "pairing", "seed", "mode", "rollback", "client-ip", "self-test", "crawlers", "cloud")


@unittest.skipUnless(NODE and GO, "needs node and go")
class CliParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rms-parity-")
        cls.gobin = os.path.join(cls.tmp, "redme-shield-go")
        subprocess.run([GO, "build", "-o", cls.gobin, "./cmd/redme-shield"], cwd=os.path.join(ROOT, "go"), check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_cli(self, lang, args, cwd, extra_env=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("REDME_SHIELD_") and k != "CI"}
        env.update(extra_env or {})
        if lang == "node":
            cmd = [NODE, os.path.join(ROOT, "cli", "redme-shield.mjs")]
        elif lang == "python":
            cmd = [sys.executable, "-m", "redme_shield"]
            env["PYTHONPATH"] = os.path.join(ROOT, "python")
        else:
            cmd = [self.gobin]
        r = subprocess.run(cmd + args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120, stdin=subprocess.DEVNULL)
        text = ANSI.sub("", r.stdout)
        return r.returncode, re.sub(SELF[lang], "<cli>", text), r.stderr

    def project(self, files):
        d = tempfile.mkdtemp(dir=self.tmp)
        for name, body in files.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(body)
            if name == ".env":
                os.chmod(os.path.join(d, name), 0o600)
        return d

    def test_selftest_is_the_same(self):
        outs = {}
        for lang in SELF:
            code, out, err = self.run_cli(lang, ["selftest"], self.tmp)
            self.assertEqual(code, 0, out + err)
            outs[lang] = re.sub(r"localhost:\d+", "localhost:PORT", "\n".join(out.splitlines()[1:]))
        self.assertEqual(outs["node"], outs["python"])
        self.assertEqual(outs["node"], outs["go"])

    def test_offline_init_says_the_same_and_writes_the_same_env(self):
        outs, envs = {}, {}
        for lang in SELF:
            d = self.project({"OTHER.txt": "x", ".env": "PORT=3000\n"})
            code, out, err = self.run_cli(lang, ["init", "--offline"], d)
            self.assertEqual(code, 0, out + err)
            lines = out.split("\nAdd this to your application")[0].splitlines()
            outs[lang] = [ln for ln in lines if not re.search(r"Detected stack|Installed Edge|does not require the engine|No go\.mod here|Not adding redme-shield|Not a terminal", ln)]
            with open(os.path.join(d, ".env"), encoding="utf-8") as f:
                written = f.read()
            envs[lang] = re.sub(r'SEED="[0-9a-f]{64}"', 'SEED="<64 hex>"', written)
            self.assertEqual(os.stat(os.path.join(d, ".env")).st_mode & 0o777, 0o600)
            self.assertNotIn(re.search(r'SEED="([0-9a-f]+)"', written).group(1), out)
        self.assertEqual(outs["node"], outs["python"])
        self.assertEqual(outs["node"], outs["go"])
        self.assertEqual(envs["node"], 'PORT=3000\n\n# Redme Shield\nREDME_SHIELD_SEED="<64 hex>"\n')
        self.assertEqual(envs["node"], envs["python"])
        self.assertEqual(envs["node"], envs["go"])

    def test_doctor_rows_are_the_same(self):
        cases = [
            ({}, {}),
            ({".env": 'REDME_SHIELD_SEED="0123456789abcdef0123456789abcdef"\nREDME_SHIELD_TRUST_PROXY_HOPS=3\nREDME_SHIELD_MODE=observe\n', ".gitignore": ".env\n"}, {}),
            ({".env": 'REDME_SHIELD_KEY_ID="not-a-key"\nREDME_SHIELD_SECRET="shs_x"\nREDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip\nREDME_SHIELD_CRAWLER_DOMAINS=co.uk,example-bot.com,hs.fi,compute-1.amazonaws.com\n'}, {}),
            ({".env": "REDME_SHIELD_SEED=short\n"}, {"REDME_SHIELD_DISABLED": "1", "REDME_SHIELD_TRUSTED_PROXIES": "private,203.0.113.0/24", "REDME_SHIELD_CRAWLERS": "off", "KUBERNETES_SERVICE_HOST": "10.0.0.1"}),
            ({}, {"REDME_SHIELD_ALLOW_IPS": "198.51.100.7", "FLY_APP_NAME": "x", "REDME_SHIELD_TRUST_PROXY_HOPS": "0"}),
        ]
        for files, extra in cases:
            rows = {}
            for lang in SELF:
                d = self.project(files)
                code, out, err = self.run_cli(lang, ["doctor", "--json", "--offline"], d, extra)
                doc = json.loads(out[out.index("{"):])
                rows[lang] = [(c["level"], c["area"], c["msg"], c["fix"]) for c in doc["checks"] if c["area"] in SHARED_AREAS]
                self.assertEqual(doc["ok"], code == 0)
                env_load = [c for c in doc["checks"] if c["area"] == "env-load"]
                rows[lang].append(("env-load", [(c["level"], c["msg"]) for c in env_load]))
            self.assertEqual(rows["node"], rows["python"], files)
            self.assertEqual(rows["node"], rows["go"], files)


if __name__ == "__main__":
    unittest.main()
