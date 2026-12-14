#!/usr/bin/env bash
# End-to-end install round trip, before anything is published. Run it only inside a disposable Linux container with
# node, python3 (venv; `build` and `twine` for E2E_BUILD_PYTHON), go, git, curl, pnpm, yarn, bun and setpriv (util-linux): it starts
# servers on 127.0.0.1. The one git setting it needs goes into a file of its own (GIT_CONFIG_GLOBAL), not into the user's
# configuration. Nothing here talks to the real pairing service.
#
#   bash tests/e2e/run.sh build     # npm tarball, wheel, a local git remote carrying the Go tags; starts the test double
#   bash tests/e2e/run.sh node      # empty projects (npm, pnpm, yarn, bun): one line -> paired -> app -> probes
#   bash tests/e2e/run.sh python    # empty venv: pip install + init -> FastAPI, Flask, Django
#   bash tests/e2e/run.sh go        # empty module: go get + go run … init -> net/http, Gin, Echo, Fiber
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W="${E2E_WORK:-/tmp/redme-shield-e2e}"
PORT=8787
BASE="http://127.0.0.1:$PORT"
# git settings made here stay in a file of their own, so that running this on a developer machine changes nothing there.
export GIT_CONFIG_GLOBAL="$W.gitconfig"; : > "$GIT_CONFIG_GLOBAL"
VERSION="$(node -p "require('$ROOT/package.json').version")"
for k in $(env | grep -o '^REDME_SHIELD_[A-Z_]*' || true); do unset "$k"; done
unset CI
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok    $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $*"; }
want() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got $2, want $3"; fi; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@"; }
wait_port() { for _ in $(seq 1 100); do curl -s -o /dev/null -m 1 "http://127.0.0.1:$1/" && return 0; sleep 0.2; done; return 1; }
stop() { [ -n "${1:-}" ] && kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }

# The same probes against every app: a prober named by a local proxy header gets the decoy and is then refused, an
# ordinary client passes, a known crawler is never given a decoy, and a local client is never refused.
probes() {
  local name="$1" url="http://127.0.0.1:$2"
  local body; body="$(curl -s -m 10 -H 'X-Forwarded-For: 203.0.113.10' "$url/.env")"
  if echo "$body" | grep -Eq '[a-z][a-z0-9]{3}_[0-9a-f]{32}'; then ok "$name: prober gets a decoy with a canary"; else bad "$name: no decoy for the prober"; fi
  want "$name: prober is refused afterwards" "$(code -H 'X-Forwarded-For: 203.0.113.10' "$url/")" 403
  want "$name: ordinary client passes" "$(code -H 'X-Forwarded-For: 198.51.100.7' "$url/")" 200
  want "$name: crawler asking for a decoy path reaches the app" "$(code -H 'X-Forwarded-For: 66.249.66.1' "$url/.env")" 404
  want "$name: crawler passes" "$(code -H 'X-Forwarded-For: 66.249.66.1' "$url/")" 200
  want "$name: local client gets the decoy" "$(code "$url/.env")" 200
  want "$name: local client is not refused" "$(code "$url/")" 200
  # The app is paired, and the test double sends a signed policy with one address another server of the workspace quarantined.
  want "$name: an address quarantined by another server is refused" "$(code -H 'X-Forwarded-For: 198.51.100.99' "$url/")" 403
}
env_checks() {
  local name="$1" dir="$2" out="$3"
  # The .env of every case existed before (mode 640, group 10001 = the account the application runs as): init keeps both,
  # so that account can still read it afterwards.
  want "$name: .env mode (an existing file keeps its mode)" "$(stat -c %a "$dir/.env")" 640
  want "$name: .env group (an existing file keeps its group)" "$(stat -c %g "$dir/.env")" 10001
  want "$name: another account (uid 10001) still reads .env" "$(setpriv --reuid=10001 --regid=10001 --groups=10001 grep -c '^KEEP_ME=1$' "$dir/.env" 2>&1)" 1
  for k in REDME_SHIELD_SEED REDME_SHIELD_URL REDME_SHIELD_KEY_ID REDME_SHIELD_SECRET; do
    grep -q "^$k=\"..*\"$" "$dir/.env" && ok "$name: $k written" || bad "$name: $k missing"
  done
  grep -q '^KEEP_ME=1$' "$dir/.env" && ok "$name: existing .env line kept" || bad "$name: existing .env line lost"
  local secret seed; secret="$(sed -n 's/^REDME_SHIELD_SECRET="\(.*\)"$/\1/p' "$dir/.env")"; seed="$(sed -n 's/^REDME_SHIELD_SEED="\(.*\)"$/\1/p' "$dir/.env")"
  if grep -qF "$secret" "$out" || grep -qF "${secret:0:10}" "$out" || grep -qF "$seed" "$out"; then bad "$name: a secret was printed"; else ok "$name: no secret in the output"; fi
  grep -q 'written to .env (not shown)' "$out" && ok "$name: paired" || bad "$name: not paired"
}
load_env() { set -a; . "$1/.env"; set +a; }
paired_checks() { # the app, started with .env loaded, fetched the rules with a valid signature
  local name="$1" key; key="$(sed -n 's/^REDME_SHIELD_KEY_ID="\(.*\)"$/\1/p' "$2/.env")"
  sleep 2
  grep -F "\"key_id\":\"$key\"" "$W/cloud.log" | grep -q '"what":"GET /v1/lists".*"signature_ok":true' && ok "$name: the running app is paired (signed rule fetch)" || bad "$name: the running app did not fetch rules"
  if grep -F "\"key_id\":\"$key\"" "$W/cloud.log" | grep -Eq '"ips":\[[^]]*"(127\.|10\.|::1)'; then bad "$name: a local address was reported"; else ok "$name: nothing reported about local clients"; fi
}

build() {
  rm -rf "$W"; mkdir -p "$W/dist" "$W/git"
  rm -rf "$HOME/.npm/_npx"; npm cache clean --force >/dev/null 2>&1   # an earlier build of the same version must not be reused by npx
  (cd "$ROOT" && npm pack --silent --pack-destination "$W/dist" >/dev/null) && ok "npm pack: $(ls "$W/dist"/*.tgz | xargs -n1 basename)"
  "${E2E_BUILD_PYTHON:-python3}" "$ROOT/bench/wheel_check.py" --keep "$W/dist" > "$W/wheel_check.txt" 2>&1 && ok "wheel + sdist built and checked" || bad "wheel_check (see $W/wheel_check.txt)"
  # A git remote that looks like the public repository after release: one commit, tags v$VERSION and go/v$VERSION.
  cp -R "$ROOT" "$W/git/redme-shield" && cd "$W/git/redme-shield" && rm -rf .git node_modules && git init -q -b main . && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -q -m "redme-shield $VERSION" && git tag "v$VERSION" && git tag "go/v$VERSION"
  git config --global url."file://$W/git/redme-shield".insteadOf "https://github.com/ai3inc/redme-shield"   # into $GIT_CONFIG_GLOBAL (see the top)
  ok "local git remote with tags: $(git tag | tr '\n' ' ')"
  pkill -f fake_cloud.mjs 2>/dev/null; : > "$W/cloud.log"
  nohup node "$ROOT/tests/e2e/fake_cloud.mjs" "$PORT" "$W/dist/redme-shield-$VERSION.tgz" "$W/cloud.log" > "$W/cloud.out" 2>&1 &
  sleep 1; want "test double is up (unsigned rule fetch is refused)" "$(code "$BASE/v1/lists")" 401
}

node_case() { # <package manager> <framework> <how init is confirmed: yes | tty-y | tty-n | pipe>
  local pm="$1" fw="$2" how="$3" dir="$W/node-$1-$2" port="$4" name="node/$1/$2"
  rm -rf "$dir"; mkdir -p "$dir"; cd "$dir"
  export npm_config_registry="$BASE" BUN_CONFIG_REGISTRY="$BASE" YARN_REGISTRY="$BASE" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
  printf 'KEEP_ME=1\n' > .env; chgrp 10001 .env; chmod 640 .env; printf '.env\nnode_modules\n' > .gitignore
  local dep='' app=''
  case "$fw" in
    express) dep='"express":"^4.21.0"'; app='import express from "express"; import { redmeShield } from "redme-shield"; const app = express(); app.use(redmeShield()); app.get("/", (q, s) => s.send("home")); app.listen(PORT, "127.0.0.1");' ;;
    fastify) dep='"fastify":"^5.0.0","@fastify/middie":"^9.0.0"'; app='import Fastify from "fastify"; import { redmeShield } from "redme-shield"; const app = Fastify(); await app.register(import("@fastify/middie")); app.use(redmeShield()); app.get("/", async () => "home"); await app.listen({ port: PORT, host: "127.0.0.1" });' ;;
    koa) dep='"koa":"^2.15.0","koa-connect":"^2.1.0"'; app='import Koa from "koa"; import c2k from "koa-connect"; import { redmeShield } from "redme-shield"; const app = new Koa(); app.use(c2k(redmeShield())); app.use((c) => { if (c.path === "/") c.body = "home"; }); app.listen(PORT, "127.0.0.1");' ;;
    hono) dep='"hono":"^4.6.0","@hono/node-server":"^1.13.0"'; app='import { Hono } from "hono"; import { serve } from "@hono/node-server"; import { redmeShield } from "redme-shield"; const app = new Hono(); const shield = redmeShield().shield; app.use(async (c, next) => { const headers = Object.fromEntries(c.req.raw.headers); const who = shield.resolveClient(c.env?.incoming?.socket?.remoteAddress || "", headers); const url = new URL(c.req.url); const dec = shield.decideRequest({ method: c.req.method, path: url.pathname, query: url.search.slice(1), host: headers.host || "", clientIp: who.ip, clientScope: who.scope, headers }); if (dec) return c.body(dec.body, dec.status, { "content-type": dec.contentType, "cache-control": "private, no-store" }); await next(); }); app.get("/", (c) => c.text("home")); serve({ fetch: app.fetch, port: PORT, hostname: "127.0.0.1" });' ;;
    http) dep=''; app='import http from "node:http"; import { redmeShield } from "redme-shield"; const shield = redmeShield(); http.createServer((req, res) => shield(req, res, () => { if (req.url === "/") res.end("home"); else { res.statusCode = 404; res.end("not found"); } })).listen(PORT, "127.0.0.1");' ;;
  esac
  printf '{"name":"e2e-shop-%s","version":"1.0.0","private":true,"type":"module","dependencies":{%s}}\n' "$pm" "$dep" > package.json
  echo "${app//PORT/$port}" > app.mjs
  case "$pm" in npm) npm install --silent >/dev/null 2>&1 ;; pnpm) pnpm install --silent >/dev/null 2>&1 ;; yarn) yarn install --silent >/dev/null 2>&1 ;; bun) bun install >/dev/null 2>&1 ;; esac
  # The one line. `npx` gets the CLI from the test registry, as it will from the public one after release.
  local line="npx --yes redme-shield@$VERSION init --no-browser --url $BASE"
  case "$how" in
    yes)   $line --yes > init.out 2>&1 ;;
    pipe)  $line < /dev/null > init.out 2>&1 ;;
    tty-y) printf 'y\n' | script -qec "$line" /dev/null > init.out 2>&1 ;;
    tty-n) printf 'n\n' | script -qec "$line" /dev/null > init.out 2>&1 ;;
  esac
  want "$name: init exit code" "$?" 0
  sed -i 's/\x1b\[[0-9;]*m//g; s/\r//g' init.out
  env_checks "$name" "$dir" init.out
  case "$how" in
    yes|tty-y)
      grep -q "\"redme-shield\": *\"$VERSION\"" package.json && ok "$name: package.json pins redme-shield $VERSION" || bad "$name: package.json: $(grep redme-shield package.json)"
      [ -f node_modules/redme-shield/package.json ] && ok "$name: installed by $pm" || bad "$name: not in node_modules"
      [ ! -e redme-shield.mjs ] && ok "$name: no vendored copy" || bad "$name: unexpected vendored copy" ;;
    pipe)
      grep -q 'Not a terminal: redme-shield was not added to package.json. Run: ' init.out && ok "$name: not a terminal -> nothing run, command printed" || bad "$name: no hint"
      grep -q redme-shield package.json && bad "$name: package.json was changed" || ok "$name: package.json untouched" ;;
    tty-n)
      grep -q 'Add redme-shield to this project? Runs: ' init.out && ok "$name: asked once" || bad "$name: did not ask"
      grep -q redme-shield package.json && bad "$name: package.json was changed after n" || ok "$name: answering n changes nothing" ;;
  esac
  if [ "$how" = pipe ] || [ "$how" = tty-n ]; then sed -i 's#from "redme-shield"#from "./redme-shield.mjs"#' app.mjs; [ -f redme-shield.mjs ] && ok "$name: engine copy written instead" || bad "$name: no engine copy"; fi
  grep -A3 'Add this to your application' init.out | sed 's/^/        /'
  ( node --env-file=.env app.mjs > app.out 2>&1 & echo $! > app.pid )
  wait_port "$port" || bad "$name: app did not start: $(head -3 app.out)"
  probes "$name" "$port"; paired_checks "$name" "$dir"
  npx --yes redme-shield@"$VERSION" doctor --json > doctor.json 2>doctor.err; want "$name: doctor" "$(node -p 'JSON.parse(require("fs").readFileSync("doctor.json","utf8")).fails' 2>/dev/null)" 0
  grep -q '"area": "env-load"' doctor.json && ok "$name: doctor points out that .env must be loaded" || bad "$name: no env-load row"
  stop "$(cat app.pid)"
  # Without loading .env the same app runs unpaired: this is what the env-load row warns about.
  ( node app.mjs > app2.out 2>&1 & echo $! > app.pid ); wait_port "$port"; sleep 1
  grep -q 'REDME_SHIELD_SEED is not set' app2.out && ok "$name: started without .env -> the engine says it has no seed" || bad "$name: no notice without .env"
  stop "$(cat app.pid)"
}

node_all() {
  node_case npm express tty-y 4101
  node_case pnpm fastify yes 4102
  node_case yarn koa yes 4103
  node_case bun hono yes 4104
  node_case npm http pipe 4105
  node_case pnpm express tty-n 4106
}

py_case() { # <framework> <port>
  local fw="$1" port="$2" dir="$W/py-$1" name="python/$1"
  rm -rf "$dir"; mkdir -p "$dir"; cd "$dir"; python3 -m venv .venv; . .venv/bin/activate
  printf 'KEEP_ME=1\n' > .env; chgrp 10001 .env; chmod 640 .env; printf '.env\n.venv\n' > .gitignore
  # The first line: pip install redme-shield (here from the locally built wheel, without an index).
  pip install -q --no-index --find-links "$W/dist" redme-shield && ok "$name: pip install redme-shield ($(pip show redme-shield | sed -n 's/^Version: //p'))" || bad "$name: pip install"
  want "$name: no dependency installed with it" "$(pip list --format=freeze 2>/dev/null | grep -vc -E '^(pip|setuptools|wheel|redme-shield)=')" 0
  case "$fw" in
    fastapi) pip install -q fastapi uvicorn python-dotenv; echo 'fastapi' > requirements.txt
      printf 'from fastapi import FastAPI\nfrom redmeshield import ShieldMiddleware\napp = FastAPI()\napp.add_middleware(ShieldMiddleware)\n@app.get("/")\ndef home():\n    return "home"\n' > main.py ;;
    flask) pip install -q flask gunicorn; echo 'flask' > requirements.txt
      printf 'from flask import Flask\nfrom redmeshield import ShieldWSGIMiddleware\napp = Flask(__name__)\napp.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)\n@app.get("/")\ndef home():\n    return "home"\n' > main.py ;;
    django) pip install -q django gunicorn; echo 'django' > requirements.txt
      django-admin startproject site_e2e . >/dev/null
      printf 'from django.http import HttpResponse\nfrom django.urls import path\nurlpatterns = [path("", lambda r: HttpResponse("home"))]\n' > site_e2e/urls.py
      printf 'import os\nfrom django.core.wsgi import get_wsgi_application\nfrom redmeshield import ShieldWSGIMiddleware\nos.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_e2e.settings")\napplication = ShieldWSGIMiddleware(get_wsgi_application())\n' > site_e2e/wsgi.py
      sed -i 's/^ALLOWED_HOSTS = \[\]/ALLOWED_HOSTS = ["*"]/; s/^DEBUG = True/DEBUG = False/' site_e2e/settings.py ;;
  esac
  # The second line.
  if [ "$fw" = flask ]; then redme-shield init --no-browser --url "$BASE" > init.out 2>&1; else python -m redme_shield init --no-browser --url "$BASE" > init.out 2>&1; fi
  want "$name: init exit code" "$?" 0
  env_checks "$name" "$dir" init.out
  grep -A3 'Add this to your application' init.out | sed 's/^/        /'
  case "$fw" in
    fastapi) ( uvicorn --env-file .env --host 127.0.0.1 --port "$port" main:app > app.out 2>&1 & echo $! > app.pid ) ;;
    flask)   ( load_env "$dir"; gunicorn -b "127.0.0.1:$port" main:app > app.out 2>&1 & echo $! > app.pid ) ;;
    django)  ( load_env "$dir"; gunicorn -b "127.0.0.1:$port" site_e2e.wsgi:application > app.out 2>&1 & echo $! > app.pid ) ;;
  esac
  wait_port "$port" || bad "$name: app did not start: $(head -5 app.out)"
  probes "$name" "$port"; paired_checks "$name" "$dir"
  python -m redme_shield doctor --json > doctor.json 2>doctor.err; want "$name: doctor" "$(python -c 'import json;print(json.load(open("doctor.json"))["fails"])' 2>/dev/null)" 0
  python -m redme_shield selftest > selftest.out 2>&1; want "$name: selftest" "$(grep -c '\[ ok \]' selftest.out)" 5
  stop "$(cat app.pid)"; deactivate
}
python_all() { py_case fastapi 4201; py_case flask 4202; py_case django 4203; }

go_case() { # <framework> <port>
  local fw="$1" port="$2" dir="$W/go-$1" name="go/$1"
  export GOPRIVATE=github.com/ai3inc GOFLAGS=-mod=mod PATH="$PATH:/usr/local/go/bin"
  rm -rf "$dir"; mkdir -p "$dir"; cd "$dir"; go mod init "example.com/e2e-shop-$fw" >/dev/null 2>&1
  printf 'KEEP_ME=1\n' > .env; chgrp 10001 .env; chmod 640 .env; printf '.env\n' > .gitignore
  # The first line.
  go get "github.com/ai3inc/redme-shield/go/v6@v$VERSION" > get.out 2>&1 && ok "$name: go get …/go/v6@v$VERSION ($(grep redme-shield go.mod | tr -s ' \t' ' '))" || bad "$name: go get: $(tail -2 get.out)"
  local body=''
  case "$fw" in
    nethttp) body='mux := http.NewServeMux(); mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { if r.URL.Path != "/" { http.NotFound(w, r); return }; w.Write([]byte("home")) }); http.ListenAndServe("127.0.0.1:PORT", redmeshield.FromEnv().Middleware(mux))'; imports='"net/http"' ;;
    gin) body='gin.SetMode(gin.ReleaseMode); router := gin.New(); router.GET("/", func(c *gin.Context) { c.String(200, "home") }); http.ListenAndServe("127.0.0.1:PORT", redmeshield.FromEnv().Middleware(router))'; imports='"net/http"; "github.com/gin-gonic/gin"' ;;
    echo) body='e := echo.New(); e.GET("/", func(c echo.Context) error { return c.String(200, "home") }); http.ListenAndServe("127.0.0.1:PORT", redmeshield.FromEnv().Middleware(e))'; imports='"net/http"; "github.com/labstack/echo/v4"' ;;
    fiber) body='app := fiber.New(fiber.Config{DisableStartupMessage: true}); app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware)); app.Get("/", func(c *fiber.Ctx) error { return c.SendString("home") }); app.Listen("127.0.0.1:PORT")'; imports='"github.com/gofiber/fiber/v2"; "github.com/gofiber/fiber/v2/middleware/adaptor"' ;;
  esac
  printf 'package main\n\nimport (\n%s\n\tredmeshield "github.com/ai3inc/redme-shield/go/v6"\n)\n\nfunc main() { %s }\n' "$(echo "$imports" | tr ';' '\n')" "${body//PORT/$port}" > main.go
  go mod tidy > tidy.out 2>&1 || bad "$name: go mod tidy: $(tail -2 tidy.out)"
  # The second line.
  go run "github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@v$VERSION" init --no-browser --url "$BASE" > init.out 2>&1
  want "$name: init exit code" "$?" 0
  env_checks "$name" "$dir" init.out
  grep -A3 'Add this to your application' init.out | sed 's/^/        /'
  go build -o app . > build.out 2>&1 || bad "$name: build: $(tail -3 build.out)"
  ( load_env "$dir"; ./app > app.out 2>&1 & echo $! > app.pid )
  wait_port "$port" || bad "$name: app did not start: $(head -5 app.out)"
  probes "$name" "$port"; paired_checks "$name" "$dir"
  go run "github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@v$VERSION" doctor --json > doctor.json 2>doctor.err; want "$name: doctor" "$(node -p 'JSON.parse(require("fs").readFileSync("doctor.json","utf8")).fails' 2>/dev/null)" 0
  stop "$(cat app.pid)"
}
go_all() {
  go_case nethttp 4301; go_case gin 4302; go_case echo 4303; go_case fiber 4304
  # What does not work, and why the module path carries /v6:
  cd "$W" && rm -rf go-old && mkdir go-old && cd go-old && go mod init example.com/old >/dev/null 2>&1
  if go get "github.com/ai3inc/redme-shield/go@v$VERSION" > old.out 2>&1; then bad "go: the path without /v6 unexpectedly resolved"; else ok "go: …/go@v$VERSION is refused by the go command: $(grep -v '^go: downloading' old.out | tail -1 | cut -c1-200)"; fi
}

case "${1:-all}" in
  build) build ;; node) node_all ;; python) python_all ;; go) go_all ;;
  all) build; node_all; python_all; go_all ;;
  *) echo "usage: run.sh [build|node|python|go|all]"; exit 2 ;;
esac
echo; echo "passed $PASS, failed $FAIL"
[ "$FAIL" = 0 ]
