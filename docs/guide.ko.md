# 전체 사용 설명서

[English](guide.md) · **한국어** · [日本語](guide.ja.md) · [简体中文](guide.zh-CN.md)

[← README로 돌아가기](README.ko.md)

---

## 30초 빠른 시작

Redme Shield는 무료 MIT 오픈소스 미들웨어입니다. Node.js, Python, Go에서 쓸 수 있습니다. 계정이 없어도 작동하고, 직접 연결하기 전에는 외부와 통신하지 않습니다. 요청 하나에 Node.js·Go는 약 1µs, Python은 약 9µs가 더 걸립니다([실측](#실측-오버헤드)). Shield에 오류가 나면 요청을 그대로 앱에 넘깁니다.

언어를 고르세요. `init`은 사용 중인 프레임워크를 찾아 추가할 줄과 위치를 알려 주고, 브라우저에서 Redme 클라우드에 연결할지 묻습니다. 둘 다 계정이 필요 없습니다. 연결하지 않으려면 `--offline`을 붙이세요.

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # package.json 에 redme-shield 추가(한 번 물어봄) · .env 에 시드 기록 · 브라우저에서 연결
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — CLI 가 찾은 프레임워크에 맞는 줄을 알려 줍니다
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # 패키지와 함께 설치됩니다. `python -m redme_shield init` 도 같지만 현재 폴더를 먼저 찾습니다
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / 모든 ASGI 앱
```

**Go** (1.21+)

```bash
# 빈 폴더라면 먼저 실행: go mod init <모듈 이름>
go get github.com/ai3inc/redme-shield/go/v7@latest
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v7"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http, Chi
```

`init`이 하는 일은 세 언어가 모두 같습니다.

- 프레임워크를 찾아 추가할 줄과 위치를 알려 줍니다. 코드를 직접 고치지는 않습니다.
- `.env`에 `REDME_SHIELD_SEED`를 씁니다. `--offline`이 아니면 브라우저를 한 번 열어 Redme 클라우드에 연결하고, 받은 키도 `.env`에 씁니다.
- 새로 만드는 `.env`는 소유자만 읽을 수 있습니다(권한 600). 이미 있는 `.env`는 권한, 소유자, 내용을 그대로 둡니다. 다른 사용자가 읽을 수 있으면 알려 줍니다.
- 브라우저 연결을 시작하기 전에 `.env`에 쓸 수 있는지 먼저 확인합니다. 그래서 발급된 키가 쓰기 오류로 사라지지 않습니다.
- 비밀 값은 화면에 찍지 않습니다. `.gitignore`는 고치지 않고, `.env`가 거기 없으면 알려 줍니다.

설치 질문과 `--offline`에 대해 알아 둘 점입니다.

- `npx redme-shield init`은 **「redme-shield를 이 프로젝트에 추가할까요? (Y/n)」** 를 한 번 묻습니다. 예라고 답하면 프로젝트의 패키지 관리자(npm·pnpm·yarn·bun, lockfile로 판별)로 지금 실행 중인 CLI와 같은 버전을 설치합니다. `--yes`는 묻지 않고 설치합니다. `--no-install`은 패키지 관리자를 실행하지 않습니다.
- 터미널이 없으면(CI, 파이프) 아무것도 실행하지 않습니다. 명령만 알려 주고 엔진 파일 사본을 씁니다.
- **`node_modules`가 없는 체크아웃에서는 기본 답이 「아니오」입니다.** 패키지 관리자가 프로젝트의 의존성을 전부 설치하고 설치 스크립트를 실행하기 때문입니다. 믿을 수 없는 저장소에서는 `--no-install`을 쓰세요.
- `--offline`은 세 언어 모두 네트워크 호출을 전혀 하지 않습니다. 예외는 Node.js의 `--offline --yes` 하나입니다. 패키지 관리자를 실행하므로 그 레지스트리에 접속합니다.
- Node.js: 패키지가 아직 설치되어 있지 않으면 `init --offline`은 설치하지 않습니다. 엔진 복사본 `redme-shield.mjs`를 만들 뿐이어서, `npm i redme-shield`를 실행하기 전에는(또는 `init`에 `--yes`를 붙이기 전에는) `import … from 'redme-shield'`가 실패합니다. 복사본을 쓰려면 `init`이 알려 주는 `./redme-shield.mjs` 줄을 쓰세요.

> **엔진은 `REDME_SHIELD_*`를 `.env` 파일이 아니라 프로세스 환경 변수에서 읽습니다.** 그냥 `node app.js`로 실행하면 `.env`가 읽히지 않습니다. 그러면 앱은 연결되지 않은 채 돌고, 시드가 없다고 한 번 알립니다. 먼저 파일을 읽게 하세요.
>
> - Node.js: `node --env-file=.env app.js`(20.6 이상) 또는 `import 'dotenv/config'`. Next.js와 NestJS `ConfigModule`은 `.env`를 스스로 읽습니다.
> - Python: `uvicorn --env-file .env …` 또는 `load_dotenv()`(둘 다 python-dotenv 필요), 또는 gunicorn 앞에 `set -a; . ./.env; set +a`.
> - Go: `set -a; . ./.env; set +a`, systemd `EnvironmentFile=`, 또는 `github.com/joho/godotenv`.
>
> 값이 `.env`에만 있고 환경에는 없으면 `doctor`가 알려 줍니다.

### 프레임워크에 장착하기

```javascript
// Express / Connect / NestJS (NestFactory.create 뒤) — `(req, res, next)` 방식이면 모두
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// 프레임워크 없이: 표준 http 모듈
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify: Connect 어댑터를 먼저 등록
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa: 감싸서 사용
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Next.js (Node.js 런타임: Next 16 의 `proxy.js` 또는 라우트 핸들러): 엔진을 직접 호출합니다.
// Node.js 위의 Hono (@hono/node-server) 도 같은 방식이며, `npx redme-shield init` 이 그 코드를 알려 줍니다.
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // 여기서는 소켓 주소를 알 수 없어, 호스팅이 넣어 주는 전달 헤더를 씁니다(아래 2단계에서 프록시 구성을 알려 주세요)
  const who = shield.resolveClient('', Object.fromEntries(request.headers));
  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1),
    host: request.headers.get('host') || '', clientIp: who.ip, clientScope: who.scope, headers: Object.fromEntries(request.headers) });
  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });
}
```

**WebSocket (Node.js).** Node.js 서버는 WebSocket 핸드셰이크를 `upgrade` 리스너로 넘기기 때문에 Express·Connect 미들웨어를 거치지 않습니다. 아래 둘 중 하나를 넣지 않으면 차단되거나 격리된 주소도 WebSocket 을 열 수 있습니다. `ws` 를 `{ server }` 로 붙인 경우와 Socket.IO 가 그렇고, 6.4.2 이전에도 그랬습니다.

`ws` 는 핸드셰이크 앞에 `upgradeMiddleware()`(6.4.2부터)를 둡니다. HTTP와 같은 주소 판정이 적용되어, 차단되거나 격리된 주소는 403 을 받고 그 소켓은 닫히며, 핸드셰이크 코드는 실행되지 않습니다. 그 밖의 연결은 그대로 넘어갑니다. 이 어댑터는 거절만 합니다. 이 채널에서는 미끼를 내주지 않으며(미끼 경로로 온 핸드셰이크는 애플리케이션으로 넘기고, 그 주소는 그때부터 격리됩니다), 핸드셰이크의 인증과 세션 권한 확인은 그대로 애플리케이션의 몫입니다.

```js
// ws: create it with noServer and let the adapter decide before the handshake
const wss = new WebSocketServer({ noServer: true });
const guard = shield.shield.upgradeMiddleware();          // `shield` is what redmeShield() returned
server.on('upgrade', (req, socket, head) => guard(req, socket, head, (rq, sk, hd) => {
  wss.handleUpgrade(rq, sk, hd, (ws) => wss.emit('connection', ws, rq));
}));
```

Socket.IO 는 이 방법으로 감쌀 수 없고, 롱 폴링으로도 연결하는데 이 요청 역시 Express 미들웨어를 거치지 않습니다. 엔진에 미들웨어를 직접 넣으세요. 차단된 주소의 폴링 요청은 403 을 받고 WebSocket 핸드셰이크는 거절되며, 다른 연결은 전과 같이 동작합니다.

```js
// Socket.IO: it attaches its own listeners, so give it the middleware itself
const io = new Server(server);
io.engine.use(shield);
```

```python
# FastAPI / Starlette / ASGI
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)

# Flask
from redmeshield import ShieldWSGIMiddleware
app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)

# Django — wsgi.py (asgi.py 는 ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http, Chi, Gin, Echo — http.Handler 이면 모두
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber — Fiber 에 들어 있는 net/http 어댑터로
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

Node.js 패키지는 **ESM 전용**입니다(`import`, `require()`는 Node.js 22부터). 엣지 런타임(Edge 런타임의 Next.js `middleware.js`, Cloudflare Workers, Deno 기반 엣지 함수)은 지원하지 않습니다. 엔진을 Node.js 서버용으로 만들고 시험했기 때문입니다. 이런 런타임에서 패키지를 가져오면 대체 모듈이 로드되어 한 줄(`[redme-shield] NOT ACTIVE …`)을 남기고 모든 요청을 통과시킵니다. Node.js 런타임으로 옮기기 전에는 아무것도 보호되지 않습니다. 이런 런타임에서는 내보낸 `UNSUPPORTED_RUNTIME`이 `true`입니다.

**Go 모듈 경로.** 모듈은 `github.com/ai3inc/redme-shield/go/v7`입니다. Go는 v2부터 메이저 버전을 경로에 넣어야 하므로 `…/go@v7.x`는 받을 수 없습니다. 릴리스 태그는 `go/v7.x.y`입니다. 파일 하나만 복사하는 방식도 쓸 수 있습니다. `npx redme-shield init --stack go --offline`이 `internal/redmeshield/redme_shield.go`를 씁니다.

### PHP와 Ruby

다른 언어와 같은 검사입니다. 미끼, 차단 규칙, 알려진 크롤러 목록이 모두 같습니다.

```bash
# PHP 7.4+: 일반 PHP, WordPress, Laravel, PSR-15(Slim, Mezzio)
composer require ai3inc/redme-shield
vendor/bin/redme-shield init                # 또는: init --offline

# Ruby 3.1+: Rack, Rails와 Sinatra 포함
# Gemfile이 아직 없다면 먼저 실행: bundle init
bundle add redme-shield
bundle exec redme-shield init               # 또는: init --offline
```

Laravel과 Rails는 더 할 일이 없습니다. 패키지가 Shield를 맨 앞에 넣습니다. WordPress와 일반 PHP는 `init`이 `wp-config.php`나 `index.php`에 추가할 두 줄을 알려 줍니다. Sinatra 같은 Rack 앱은 `require 'redme_shield'`와 `use RedmeShield::Middleware` 두 줄을 추가하세요. Ruby의 `close`는 이미 대기 중인 보고를 내보낸 뒤 끝납니다(6.4.2부터). 대기 중인 것이 없으면 곧바로, 있으면 다 나가는 대로 돌아오고, 연결이 멈춰 있어도 약 4초 뒤에는 돌아옵니다(아직 처리 중인 요청들로 프로세스가 바쁘면 5초 안팎). `close`를 부른 뒤에 아직 처리 중인 요청이 새로 쌓는 보고는 기다리지 않습니다. PHP에서는 앱이 직접 제공하는 경로(실제 파일, 라우트, WordPress 고유 경로)에 미끼를 쓰지 않습니다. PHP는 요청 사이에 아무것도 기억하지 못하므로, Shield는 기억해야 할 내용을 전용 폴더에 보관합니다. 자세한 내용, 한계, 측정값: [PHP](php.md) · [Ruby](ruby.md) (영문).

### 지원 런타임 및 프레임워크 버전

아래 표는 이 저장소의 패키지 매니페스트(`package.json`, `pyproject.toml`, `go/go.mod`, `composer.json`, `ruby/redme-shield.gemspec`)와 CI·통합 테스트에서 실제로 선언하고 시험하는 버전 기준입니다. 다섯 엔진 모두 외부 런타임 의존성이 없습니다.

| 언어 · 최소 요구 사항 | CI 검증 버전 | 지원 프레임워크 · 연결 방식 | 통합 테스트 기준 및 지원 범위 |
| :--- | :--- | :--- | :--- |
| **Node.js** `>= 18.0.0` (ESM 전용; `require()`는 Node.js 22부터) | Node.js 18, 22 | 표준 `node:http`, `(req, res, next)` 미들웨어(Express, Connect, NestJS), Fastify(`@fastify/middie`), Koa(`koa-connect`), Next.js(Node.js 런타임의 Next.js 16 `proxy.js` 또는 라우트 핸들러에서 `decideRequest`), Hono(`@hono/node-server`), WebSocket(`ws`용 `upgradeMiddleware()`, Socket.IO `io.engine.use`) | E2E 시험: `node:http`, Express `^4.21.0`, Fastify `^5.0.0`(`@fastify/middie` `^9.0.0`), Koa `^2.15.0`(`koa-connect` `^2.1.0`), Hono `^4.6.0`(`@hono/node-server` `^1.13.0`); 단위 시험: `upgradeMiddleware()`; CLI 감지·안내 시험: Next.js `16.0.0`, `@nestjs/core` `10.0.0`. **미지원:** Edge 런타임(Next.js Edge `middleware.js`, Cloudflare Workers, Deno 기반 엣지 함수) |
| **Python** `>= 3.9` | Python 3.9, 3.12 | ASGI(`ShieldMiddleware`: FastAPI, Starlette, Django `asgi.py`, Quart, Litestar 등 모든 ASGI 앱), WSGI(`ShieldWSGIMiddleware`: Flask, Django `wsgi.py` 등 모든 WSGI 앱) | E2E 시험: FastAPI(`uvicorn`), Flask(`gunicorn`), Django(`gunicorn`); 단위 시험: ASGI(HTTP·WebSocket) 및 WSGI 미들웨어; CLI 감지·안내 시험: FastAPI `>= 0.115`, Django `5.1`, Flask, Starlette |
| **Go** `>= 1.21` (`github.com/ai3inc/redme-shield/go/v7`) | Go 1.21, 1.22 | `net/http` `http.Handler`(`Middleware`: 표준 `net/http`, Chi, Gin, Echo), Fiber(내장 `github.com/gofiber/fiber/v2/middleware/adaptor`의 `adaptor.HTTPMiddleware`) | E2E 시험: 표준 `net/http`, Gin(`github.com/gin-gonic/gin`), Echo v4(`github.com/labstack/echo/v4`), Fiber v2(`github.com/gofiber/fiber/v2`); CLI 감지·안내 시험: Gin `v1.10.0`, Fiber `v2.52.0`, Chi v5(`github.com/go-chi/chi/v5`) |
| **PHP** `>= 7.4`, `ext-json` (64비트, 오픈소스 엔진 전용) | PHP 7.4, 8.1, 8.3, 8.4 | 일반 PHP(`prepend.php` / `auto_prepend_file`), WordPress(`wp-config.php` 또는 `wordpress-install` MU 플러그인), Laravel(`RedmeShieldServiceProvider` 자동 등록), PSR-15(`RedmeShield\Psr15Middleware`: Slim, Mezzio, Laminas, PSR 브리지를 쓴 Symfony; Symfony는 `public/index.php`의 `prepend.php`도 가능) | WordPress `7.2`(WooCommerce 포함) 실경로·퍼머링크 시험; PHP-FPM 및 상주 워커(Laravel Octane, Swoole, RoadRunner, FrankenPHP: `REDME_SHIELD_STORE=memory`). Windows, Apache `mod_php`, LiteSpeed는 시험 대상에 포함되지 않음 |
| **Ruby** `>= 3.1` (오픈소스 엔진 전용) | MRI Ruby 3.1, 3.2, 3.3 | Rack(`RedmeShield::Middleware`: 일반 `config.ru`, Sinatra, Hanami, Roda), Rails(`RedmeShield::Railtie` 자동 장착 및 라우트·`public/` 실경로 제외) | MRI Ruby의 Rack 미들웨어(Puma, Unicorn, Passenger). JRuby와 TruffleRuby는 시험하지 않음 |

### 내 컴퓨터에서 확인하기

```bash
npx redme-shield selftest        # 또는: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

엔진 자체에서 실행하므로 소켓도 네트워크도 쓰지 않고, 앱은 건드리지 않습니다. 스캐너는 미끼를 받고, 같은 주소는 그 뒤 거절되고, 일반 클라이언트는 통과하고, 알려진 크롤러에게는 미끼를 주지 않고, 로컬 클라이언트는 결코 거절하지 않는 것을 보여 줍니다.

마지막 항목 때문에 `curl http://localhost:3000/.env`가 이상해 보입니다. 미끼가 매번 오고 403은 나오지 않습니다. **루프백과 사설 주소는 차단하지 않습니다.** 헬스 체크, 내 프록시, 내 컴퓨터를 막지 않으려는 설계입니다. 실행 중인 앱에서 전체 순서를 보려면, 로컬 프록시가 붙였을 헤더에 문서용 주소를 넣어 보내세요.

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200, 미끼
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 이후 30분 동안 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot 주소: 앱까지 도달(404)
```

요청이 사설 주소(내 컴퓨터)에서 오기 때문에, 엔진은 그 주소를 헤더를 덧붙인 프록시로 봅니다. 그래서 가능한 방법입니다. 인터넷의 클라이언트는 프록시 구성이 허용하지 않는 한 같은 일을 할 수 없습니다(아래 2단계). 연결된 엔진은 루프백과 사설 주소의 클라이언트에 대해 아무것도 보고하지 않으므로, 로컬에서 그냥 `curl` 한 것은 콘솔에 나타나지 않습니다. 위의 문서용 주소는 다른 스캐너와 똑같이 보고됩니다. Redme 클라우드에 연결했다면 콘솔의 [설치 확인하기](#콘솔에서-설치-확인하기)에서도 한 줄 명령으로 연결 여부를 바로 확인할 수 있습니다.

### 키를 직접 넣어야 할 때 (서버 · CI · 플랫폼)

브라우저 연결은 사람이 한 번 해야 합니다. 그 밖의 곳에서는 `init`이 쓴 세 값(`REDME_SHIELD_URL`, `REDME_SHIELD_KEY_ID`, `REDME_SHIELD_SECRET`)과 `REDME_SHIELD_SEED`를 플랫폼의 비밀 저장소에 넣으세요. 콘솔 [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield)에서 키를 만들 수도 있습니다. 이름은 Node.js·Python·Go가 같습니다. 키가 없으면 오프라인 오픈소스 엔진으로 돌고, 시드가 없으면 카나리가 재시작 뒤에 이어지지 않습니다.

| 어디에 | 어떻게 |
| :--- | :--- |
| **서버의 `.env`** | `init`이 쓴 파일(권한 600)을 위 방법으로 읽게 합니다. 커밋하지 마세요. |
| **Docker** | `docker run --env-file`은 따옴표를 **벗기지 않습니다.** `init`이 쓰는 따옴표 없이 `KEY=value`로 적거나 `-e KEY`로 넘기세요. Compose의 `env_file:`은 따옴표가 있어도 됩니다. 이미지에 `.env`를 `COPY` 하지 마세요. |
| **systemd** | 유닛에 `EnvironmentFile=/etc/myapp/redme-shield.env`(root 소유·권한 600). 따옴표가 있어도 됩니다. |
| **Kubernetes** | `Secret`을 만들어 `envFrom.secretRef`로 넣습니다. 프록시 구성도 알려 주세요(아래 2단계). |
| **Vercel** | Project → Settings → Environment Variables. 엔진은 Node.js 런타임 함수와 라우트 핸들러(Next.js `proxy.js`)에서 돌고, Edge Middleware 에서는 돌지 않습니다. 차단 목록은 함수 인스턴스마다 따로 메모리에 있습니다. 인스턴스끼리 차단을 공유하려면 [Pro 엔진](#유료-플랜-기능)이 필요합니다. |
| **Netlify** | Project configuration → Environment variables. Functions(Node.js)만 지원합니다. Edge Functions는 Deno 라서 지원하지 않습니다. |
| **Cloudflare Workers / Pages Functions** | **지원하지 않습니다.** Workers는 `nodejs_compat` 플래그로 Node.js 모듈을 제공할 수 있지만(호환 날짜 2026-08-04부터 기본으로 켜짐)이 엔진은 Node.js 서버용입니다. Workers 에서는 패키지가 모든 요청을 통과시키는 대체 모듈을 로드하고 그 사실을 알립니다. Cloudflare 뒤의 원본 서버에서 엔진을 돌리고 Cloudflare를 프록시로 알려 주세요(아래 2단계). |
| **CI** | 저장소·조직 시크릿을 작업의 환경 변수로 노출합니다. `npx redme-shield scan`과 `doctor --json`은 환경 변수에서 읽습니다. CI에서 `init`은 필요 없습니다. |

```bash
npx redme-shield scan --app my-service     # lockfile 과 Dockerfile 의 root 실행을 점검합니다(워커·컨테이너·CI 용)
```

---

## 무료 버전이 하는 일

Redme Shield는 흔한 스캐너 단어 목록에 들어 있는 경로 33개로 오는 요청을 지켜봅니다. `/.env`, `/.git/config`, `/.aws/credentials`, `/id_rsa`, `/backup.sql` 같은 경로입니다.

- **미끼.** 이 경로로 처음 온 요청에는 미끼를 돌려줍니다. 서명된 가짜 값(카나리)이 든 가짜 파일입니다. 그 뒤로 같은 주소의 요청은 차단 기간 동안 거절합니다(설정과 로그에서는 이 차단을 격리, quarantine이라 부릅니다). 6.4.2부터 IPv6 클라이언트는 /64 단위로 차단합니다. 클라이언트 하나가 보통 /64 전체를 쓰기 때문입니다. 이웃한 /64 들이 함께 탐침하면 /56 이나 /48 단위로 넓힙니다([3번](#3-엉뚱한-사용자를-막지-않기)의 기본 제한 참고). 보고에는 전과 같이 주소 자체가 표시됩니다. 6.4.1부터 한 가지 경우는 다릅니다. 브라우저가 만든 요청입니다. 이런 요청에는 브라우저가 쓰는 형식의 `Sec-Fetch-Site`, `Origin` 또는 `Upgrade-Insecure-Requests: 1` 헤더가 있고, 다른 사이트의 페이지는 방문자의 브라우저가 어떤 경로든 요청하게 만들 수 있습니다(링크나 이미지 하나면 됩니다). 이런 요청에는 미끼를 주고 보고하지만(`browser` 표시), 아무도 차단하지 않습니다. 7.0.1부터는 이 헤더 없이 남이 보낸 것을 여는 프로그램도 똑같이 처리합니다. 메일 프로그램, 메신저가 휴대폰에서 만드는 링크 미리보기, 인앱 브라우저, 오래된 브라우저, 평문 http 페이지의 이미지입니다. `User-Agent`와 요청의 형태로 알아봅니다. 이 예외가 닿지 않는 곳도 있습니다. 이런 형태가 아닌 요청은 도구의 요청으로 보고 그 주소를 차단합니다. 엔진이 모르는 고유한 이름을 쓰는 프로그램, 이름을 밝히지 않고 자기 서버로 이미지를 대신 불러오는 메일 서비스, 오래된 브라우저나 평문 http에서 불러오는 스크립트·스타일시트·동영상이 그렇습니다. 도구가 이런 프로그램을 완전히 흉내 내면 위 헤더를 넣었을 때처럼 미끼만으로는 차단되지 않습니다.
- **아무도 요청할 리 없는 경로(6.5.0부터).** 스캐너는 같은 파일을 다른 위치에서도 찾고(`/app/.env.staging`, `/blog/.git/index`, `/backups/dump.sql.gz`), 클라우드·AI 도구의 키 파일(6.5.2부터: `/.config/gcloud/…`, `/.codex/auth.json`, `/gcp-credentials.json`)과 웹 루트 밖으로 나가는 경로도 시도합니다(`/static/../../etc/passwd`). 7.2.0부터는 앱 안쪽 깊은 경로에서 시스템 파일로 올라가는 요청, `/.env/`와 `/.env;.js`, 데이터베이스·템플릿·로그 도구가 실행할 만한 식(`/shop/1;SELECT pg_sleep(3)--`, `/t/{{7*7}}`)도 해당합니다. 이런 요청은 한 번이면 충분합니다. 위 경로와 똑같이 미끼를 돌려주고 그 주소를 차단합니다. 다음은 앱에 그대로 넘깁니다. 브라우저가 만든 요청, PUT 업로드, 링크 미리보기와 검색 엔진(User-Agent로 구분하므로 스캐너가 흉내 낼 수 있습니다. 위의 정확한 경로에는 이 예외가 없습니다), 잘못된 상대 링크(`/../img/logo.png`), 파일 브라우저나 코드 저장소의 화면(`/files/…`, `/owner/repo/blob/…`), 공개용 예시 파일(`.env.example`), 그리고 PHP와 Ruby에서 앱이 실제로 제공하는 경로입니다. 이런 경로를 도구에 실제로 제공하는 앱이라면 `allowPaths`에 적거나(`..`, `//` 또는 인코딩한 슬래시가 든 경로에는 적용되지 않습니다) `neverPaths: 'off'`(`REDME_SHIELD_NEVER_PATHS=off`)로 끄세요.
- **카나리 재사용.** 도구가 자격 증명 헤더(Bearer·Basic 인증, `X-Api-Key` 등)에 카나리를 실어 다시 보내면 그 주소를 차단합니다. 카나리가 URL, 다른 헤더, 브라우저 요청으로 돌아오면 그 요청만 거절하고 `canary_seen`으로 보고합니다. 아무도 차단하지 않습니다. 다른 사이트의 페이지가 방문자의 브라우저로 그런 요청을 보내게 할 수 있기 때문입니다. 쿠키에 든 카나리는 보고만 합니다. `Authorization` 헤더에 자격 증명이 여러 개 들어 있으면(여러 줄이거나, 한 줄을 쉼표로 나눈 경우) 그 전부가 Basic 자격 증명일 때만 페이지 로드로 봅니다. 6.4.2부터 다섯 엔진이 같은 방식으로 판단합니다. Node.js의 `http` 모듈은 요청의 첫 번째 `Authorization` 줄만 넘겨주므로, Node.js에서는 둘째 줄을 보지 못합니다. 카나리는 시드(`REDME_SHIELD_SEED`)에서 만든 키로 서명하므로, 모든 워커가 재시작 뒤에도 알아봅니다. 요청 본문은 읽지 않으므로 본문 안의 카나리는 보지 못합니다.
- **미끼끼리 서로 맞습니다(6.4.3).** 요즘 공격 도구는 서버의 응답을 읽고 다음 요청으로 확인합니다. 미끼에 들어가는 가짜 정보는 시드에서 만들어지므로, 어느 미끼에서 보든 같습니다. `/.env`, `/actuator/env`, 덤프 파일의 DB 호스트·사용자·이름이 같고, `/.git/config`, `/.git/HEAD`, `/.git/logs/HEAD` 의 저장소 주소·브랜치·복제 시각이 같으며, 한 클라이언트에게는 같은 DB 비밀번호가 그 값이 나오는 모든 파일에 들어갑니다. 사본(`/.env` 옆의 `/.env.bak`)은 원본처럼 읽힙니다. 헤더는 본문과 맞습니다. 검증자(ETag)는 본문 크기를 담고, `HEAD` 는 `GET` 이 보내는 길이를 알려 주며, `If-None-Match` 나 `If-Modified-Since` 에는 파일 서버처럼 304 로 답합니다. 미끼는 범위로 나눠 주지 않습니다. `Range` 요청에는 파일 전체를 줍니다. 클라이언트가 다르면 비밀 값도 다르므로, 같은 미끼를 두 주소에서 받아 비교하는 도구는 차이를 알 수 있습니다. 미끼는 유출된 비밀처럼 읽히도록 만든 것이어서, 나가는 응답을 검사하는 자체 응답 스캐너나 웹 방화벽이 미끼 응답에 경보를 낼 수 있습니다. 미끼 안의 비밀 값은 이 엔진 고유 꼴의 카나리이고, 실제 사업자의 키 꼴은 없습니다.
- **심어 두는 카나리(6.4.3).** 내 데이터 안에 넣어 둔 카나리는 미끼 경로를 한 번도 요청하지 않는 공격을 잡습니다. [내 데이터에 카나리 심기](#내-데이터에-카나리-심기)를 보세요.
- **알려진 크롤러는 통과.** 검색엔진, 링크 미리보기, AI 크롤러를 출발 주소로 알아봅니다(운영사가 공개한 대역, 역방향 DNS 확인은 선택). 이들은 거절·차단되거나 미끼를 받지 않습니다. 크롤러 `User-Agent` 만으로는 아무 혜택이 없습니다. 자세한 내용과 한계는 [4번](#4-검색엔진링크-미리보기ai-크롤러는-통과시킵니다)에 있습니다.
- **안전하게 설계.** 루프백과 사설(RFC 1918) 주소는 차단하지 않고, 내부 오류는 그대로 앱으로 통과시킵니다. 요청당 추가 시간은 µs 단위입니다([실측](#실측-오버헤드)).
- **로컬 점검.** `npx redme-shield scan`은 내 컴퓨터에서 lockfile과 Dockerfile을 점검합니다. 컨테이너가 `root`(`UID 0`)로 도는지도 봅니다.

무료 버전은 혼자서 미끼 경로를 요청하거나 카나리를 재사용한 클라이언트를 찾아 로컬에서 차단하고 알려 줍니다(`onEvent`, `stats().recent`, 분당 한 줄 요약 로그). 공개 점검 도구의 기본 User-Agent와 한 주소의 404/401 급증은 보고만 하고 기본값에서는 거절하지 않습니다. 학습된 규칙은 없고, 크리덴셜 스터핑·열거·수집은 감지하지 않습니다. 33개 경로를 한 번도 건드리지 않는 스캐너는 오픈소스 엔진 단독으로는 찾지 못합니다.

### 내 데이터에 카나리 심기

미끼 경로를 전혀 건드리지 않는 공격이 있습니다. 평범한 실수를 이어 붙입니다. 주입으로 테이블을 읽고, 거기서 찾은 재설정 토큰이나 관리자 키를 씁니다. 심어 두는 카나리는 이런 공격을 위한 것입니다. 자격 증명처럼 보이는 값을, 정상 클라이언트가 자격 증명을 읽어 갈 일이 없는 자리에 넣어 둡니다. 누군가 그 값을 쓰면 내 데이터가 읽혔다는 뜻입니다.

```bash
npx redme-shield canary crm-admin               # API 키. --kind bearer | session | reset 도 있습니다
python -m redme_shield canary crm-admin         # Go·PHP·Ruby 도 각자의 명령줄에서 같은 명령을 씁니다
```

이 명령은 값을 출력할 뿐 아무것도 쓰지 않습니다. 값은 `REDME_SHIELD_SEED` 와 라벨에서 만들어지므로, 표 없이도 모든 워커가 재시작 뒤에도 알아봅니다. 코드에서는 `shield.plantCanary('crm-admin', 'key')`(Python·Ruby 는 `plant_canary`, Go 는 `PlantCanary`)입니다.

- **어디에 두나.** 가짜 관리자 행, 비밀 저장소의 쓰지 않는 항목, 아무것도 읽지 않는 설정 값, 가짜 계정의 가짜 재설정 토큰. 로그인이나 API 가 실제 사용자에게 내주는 자리에는 **두지 마세요**. 그 값을 보내는 쪽은 누구든 공격자로 처리됩니다.
- **값이 돌아오면.** 자격 증명 헤더(Bearer·Basic 인증, `X-Api-Key` 등)로 오면 미끼의 카나리와 똑같이 처리합니다. 보낸 주소를 차단하고, `rule: "planted:crm-admin"` 이 붙은 `canary_trip` 을 알립니다. URL, 다른 헤더, 브라우저가 만든 요청으로 오면 그 요청만 거절하고 보고하며 아무도 차단하지 않습니다. 쿠키로 오면 보고만 합니다([카나리 재사용](#무료-버전이-하는-일)의 규칙 그대로입니다). 값 자체는 로그에도 보고에도 남지 않습니다. 연결된 엔진은 종류 `planted` 만 보고하고 라벨은 보내지 않습니다.
- **요청 본문은 읽지 않습니다.** 로그인 폼에 입력했거나 JSON 본문에 넣은 값은 헤더를 거치지 않습니다. 코드가 자격 증명을 막 거절한 자리에서 엔진에 물어보세요. `if (shield.isDecoyCredential(password, req)) …`(Python `is_decoy_credential(value, request)`, Go `IsDecoyCredential(value, r)`, PHP `isDecoyCredential($value, $_SERVER)`, Ruby `decoy_credential?(value, request.env)`). 요청 객체를 그대로 넘기세요. 요청을 함께 넘기면 도구의 주소는 차단하고 보고합니다. 브라우저가 제출한 폼은 보고만 합니다. 다른 사이트의 페이지가 방문자의 브라우저로 폼을 제출하게 할 수 있기 때문입니다. 요청 객체는 받은 그대로 판정합니다. 브라우저 표지가 없는 요청은 헤더가 아무리 적어도 도구가 보낸 것으로 봅니다. 사전 꼴(`{ clientIp, headers, path }`)에서 헤더를 넘기지 않았거나 엔진이 헤더를 읽지 못한 경우에만 보고만 하고 아무도 차단하지 않습니다. 요청 없이 부르면 답만 합니다. 호출은 선택이고, 예외를 던지지 않습니다.
- **한 번 확인하세요.** 심은 뒤에 그 값을 `Authorization` 헤더에 담고 QA 토큰(`x-redme-shield-test`, [`REDME_SHIELD_TEST_TOKEN`](#5-한-번에-점검하기) 참고)과 함께 한 번 보내 보세요. 실행 중인 앱이 403 으로 답하고 아무도 차단되지 않습니다. 그렇지 않다면 앱이 명령이 읽은 시드와 다른 시드로 돌고 있는 것입니다(명령은 시드를 어디서 읽었는지 알려 줍니다).
- **한계.** 값을 쓴 것을 잡습니다. 읽은 것을 잡지는 못합니다. 행을 읽기만 하고 값을 쓰지 않는 공격자는 보이지 않습니다. 시드를 바꾸면 심어 둔 값은 모두 평범한 문자열이 됩니다. 다시 심으세요. 시드가 없고 연결된 키도 없으면 값을 만들 재료가 없습니다. 명령이 그렇게 알려 주고, `plantCanary` 는 예외를 던집니다.

### 가입 확인하기

위의 규칙은 요청을 봅니다. 애플리케이션을 시험하는 스크립트는 계정도 대량으로 만들 수 있는데, 자동으로 만든 가입에는 사람이 좀처럼 남기지 않는 흔적이 있습니다. 메일함 이름(@ 앞부분)의 유닉스 시각, 이름에 되풀이되는 일련번호, 보안 시험 용어입니다. `signupRisk()` 는 가입에 그런 흔적이 있는지 답합니다. 직접 만든 가입 처리 코드에서 호출하며, 미들웨어는 호출하지 않습니다.

```javascript
const risk = shield.signupRisk({ email, name, org, ip }); // 가입마다 한 번: 입력값 검증 후, 계정 생성 전
// { level: 'none' | 'review' | 'high', reasons: ['timestamped_mailbox', …] }
if (risk.level === 'high') requireExtraVerification();
```

Python `signup_risk(email=…, name=…, org=…, ip=…)`, Go `SignupRisk(redmeshield.Signup{…})`, PHP `signupRisk(['email' => …])`, Ruby `signup_risk(email: …)`.

| 이유 | 뜻 | 묶음 |
| :--- | :--- | :--- |
| `timestamped_mailbox` | 메일함 이름에 앞뒤 6시간 안의 유닉스 시각(초 또는 밀리초)이 있음 | 하나만으로 `high` |
| `timestamped_mailbox_old` | 위와 같되 30일 안의 시각 | 메일함 |
| `counter_echo` | 메일함의 5~8자리 숫자가 이름이나 조직에 다시 나옴. 날짜, 연도, 연속된 숫자, 반복된 숫자는 세지 않으며, 이름이 메일함 이름과 똑같은 경우도 세지 않음 | 메일함 |
| `counter_shared` | 다른 메일함이 24시간 안에 그 숫자를 썼음 | 메일함 |
| `test_wording` | "PrivEsc" 가 온전한 단어로 있거나, "Victim" 또는 "Attacker" 뒤에 숫자가 붙음("Victim 8"). "Test", "QA", "Tester", "demo" 는 세지 않으며, IDOR, SSRF, CSRF, XSS, "exploit", "pentest" 도 실제 조직 이름에 쓰이므로 세지 않음 | 용어 |
| `address_burst` | 같은 IPv4 /24 또는 IPv6 /64 에서 24시간 안에 다른 메일함이 둘 이상 가입함 | 네트워크 |
| `injection_payload` | 7.2.0부터: 이름, 조직, 메일 이름에 데이터베이스·템플릿·웹 페이지가 실행할 만한 식이 있음(`{{7*7}}`, `x' OR '1'='1`, `<script>`) | `review`, `high` 계산에는 넣지 않음 |
| `disposable_mailbox` | 7.3.0부터: 일회용 메일 서비스의 주소임. 서비스 이름 목록은 규칙 서버가 보내므로 워크스페이스를 연결해야 함(무료 플랜 포함). 이것만 물어볼 때는 `isDisposable(email)` | `review`, `high` 계산에는 넣지 않음 |

서로 다른 묶음의 이유가 둘이면 `high`, 한 묶음뿐이면 `review` 입니다. 예외가 하나 있습니다. `counter_shared` 와 `address_burst` 만 함께 나오면 `review` 에 머무릅니다. 동료 몇 명이나 오타를 고치는 한 사람만으로도 둘 다 나오기 때문입니다. 같은 숫자 하나도 한 번만 셉니다. `victim6094735@…` 에 이름이 "Victim6094735 Nair" 이면 `review` 에 머무릅니다.

- **조언일 뿐입니다.** 아무도 차단하지 않고, 기록하거나 보고하거나 전송하지 않습니다. `high` 일 때는 계정이 무언가를 할 수 있기 전에 확인을 더 요구하세요(메일함 확인, 전화번호, 담당자 검토). `review` 는 내부 참고용입니다. 방문자에게 이유를 알려 주지 마세요.
- **`high` 하나만으로 가입을 거절하지 마세요.** 사무실, 학교, 행사장, 이동통신망에서는 평범한 사람에게도 `address_burst` 가 나오고, 그런 네트워크에서는 `counter_shared` 를 뺀 다른 이유가 하나만 더 있어도 `high` 입니다. 거절당한 고객은 돌아오지 않습니다.
- **가입마다 한 번만 호출하세요.** 입력값을 검증한 뒤, 계정을 만들기 전에 호출합니다. 제출할 때마다 호출하면 주소를 잘못 적은 시도까지 다른 메일함으로 셉니다.
- **잘못 `high` 가 나오는 경우.**
  - 같은 네트워크에서 모르는 사람 둘이 먼저 가입했다면 한 사람만으로도 나옵니다. 메일함과 이름(또는 조직)에 같은 숫자를 쓰는 사람입니다. 사번, 지점 번호, 우편번호가 해당합니다. 학번도 해당합니다. 다만 연도(19 또는 20)로 시작하는 7~8자리 학번은 세지 않습니다.
  - 양쪽에 숫자를 쓰는 사람이 메일 주소를 두 번 고쳐 적으면, 다른 사람이 없어도 나옵니다.
  - 이름에 이 용어가 들어간 조직이나 사람입니다. 공용 네트워크에서 가입하는 "Victim 36" 라는 상담 전화가 그렇습니다. 이름이 IDOR, SSRF, CSRF 이거나 이름에 "Exploit" 또는 "Victim" 이 들어간 조직은 실제로 있습니다. 그래서 이런 용어는 대부분 보지 않고, "Victim" 은 숫자가 붙을 때만 봅니다.
  - 시각을 넣은 메일함(`dev+<밀리초>@…`)으로 가입하는 여러분의 자동화 테스트입니다. 매번 `high` 입니다.
- **애플리케이션이 알고 있는 클라이언트 주소를 넘기세요.** `X-Forwarded-For` 를 그대로 넘기지 마세요. 주소가 없어도 다른 규칙은 작동합니다.
- **엣지 런타임은 항상 `none` 을 답합니다.** Next.js 미들웨어 같은 엣지 런타임용 대체 모듈에는 함수만 있고 아무것도 보지 않습니다. Node.js 처리 코드에서 호출하세요.
- **기억하는 것.** 메일함, 네트워크, 숫자의 키 해시만 기억하고 원문은 남기지 않으며, 24시간 동안만 셉니다. 엔진은 이를 프로세스 안에 네트워크 4,096개와 숫자 4,096개까지 두므로 워커마다 따로 세고 재시작하면 잊습니다. PHP 는 엔진의 저장소에 두어 한 서버의 워커들이 함께 씁니다. 파일 저장소에는 [이 기능만의 상한이 없고](php.md#check-a-sign-up), 시드를 설정하지 않으면 해시의 키도 같은 저장소에 있습니다.
- **한계.** 허술한 스크립트를 알아봅니다. 평범한 이름과 메일함으로 가입하는 사람은 의도가 무엇이든 아무 이유도 나오지 않습니다.

---

## 운영 환경에서 안전하게 쓰기

정상 고객을 막는 것은 방어 도구가 할 수 있는 최악의 일입니다. 아래 단계는 그런 일을 피하는 데 도움이 됩니다.

**먼저 설치 시드를 주세요.** `npx redme-shield init`이 `.env`에 `REDME_SHIELD_SEED`를 써 줍니다. 직접 정해도 됩니다. 32자 이상의 무작위 문자열이고 모든 인스턴스에 같은 값이어야 합니다. 시드가 있으면 카나리가 재시작 뒤에도 유효하고 모든 워커가 알아봅니다. 시드가 없으면 카나리는 프로세스 하나에 묶이고, 엔진이 시작할 때 한 번 알려 줍니다. 시드를 바꾸면 그전에 나간 카나리는 모두 무효가 되므로 모든 인스턴스에서 한꺼번에 바꾸세요. 시드는 로그나 보고에 나오지 않습니다.

### 1. 관찰 → 집행 → 한 줄 롤백

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 거절도 미끼 응답도 없이 집계만 합니다
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // 이 경로의 접근 제어는 직접 걸어 주세요
```

`stats().observe`에서 「집행했다면 막았을 요청」을 규칙별 건수, 상위 경로, 세션 쿠키나 인증 정보를 가진 요청의 비율(정상 사용자일 가능성을 보는 대략적인 지표)로 볼 수 있습니다. 결과가 납득되면 두 변수를 지우세요. 그 뒤에 문제가 생기면 아래 한 줄로 되돌립니다.

```bash
REDME_SHIELD_MODE=observe      # 집계는 계속, 거절만 중지
REDME_SHIELD_DISABLED=1        # 비상 스위치: 규칙·네트워크 없이 전부 통과
```

#### 이벤트를 SIEM으로 보내기

7.1.0부터 `formatEcs`가 이벤트를 [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/8.11/index.html) 8.11 문서로 바꿔 줍니다. Wazuh 등급(`wazuh_rule_level`)도 함께 들어갑니다. 직접 전송하지는 않으니, 쓰고 있는 로그 수집기가 읽는 곳에 한 줄로 남기세요.

```javascript
import { redmeShield, formatEcs } from 'redme-shield';

app.use(redmeShield({
  onEvent: (e) => console.log(JSON.stringify(formatEcs(e, { service: 'billing-api' }))),
}));
```

Python·Ruby는 `format_ecs(event, service=…)` / `RedmeShield.format_ecs(event, service: …)`, Go는 `FormatECS(ev, ECSOptions{Service: …})`, PHP는 `Shield::formatEcs($event, ['service' => …])`입니다. `maskIps`를 켜면 가린 주소는 `source.address`에만 들어가고 `source.ip`는 없습니다.

### 2. 프록시 구성 알려 주기

클라이언트 주소는 그 값을 전달한 홉을 믿을 수 있을 때만 믿을 수 있습니다. 아무 설정이 없으면 직접 접속은 소켓 주소를 씁니다. 사설 주소의 프록시 뒤에서는 `X-Forwarded-For`의 맨 오른쪽 항목, 곧 내 프록시가 덧붙인 값을 씁니다. 그보다 왼쪽 값은 다른 사람이 쓴 것이므로 「주장」으로만 봅니다. 주장은 차단 범위를 전달된 클라이언트 한 명으로 좁히는 데 쓰입니다. 그래서 공유 프록시나 CDN 엣지를 거친 스캔 때문에 그 뒤의 사용자 전원이 막히지 않습니다. 하지만 주장을 신원으로 믿거나 허용 목록과 대조하지는 않고, 그 값만으로 주소를 차단하지도 않습니다.

**기본값의 알려진 한계.** Shield는 선언하지 않은 CDN 엣지와 헤더를 위조한 클라이언트를 구분할 수 없습니다. 그래서 선언하지 않으면, 스캐너가 지어낸 `X-Forwarded-For` 항목을 붙여 30분짜리 로컬 차단을 피할 수 있습니다. nginx/ALB 한 단 뒤에서도 그렇습니다. 미끼, 카나리 탐지, 공유 차단 목록은 그대로 작동합니다. **앱 앞에 프록시가 정확히 한 단이고 그 앞에 CDN이나 다른 프록시가 없다면 `REDME_SHIELD_TRUST_PROXY_HOPS=1`을 설정하세요.** 이 틈이 닫히고 6.0과 같은 동작이 됩니다. 실행 중인 앱은 10분 이상에 걸쳐 한 홉으로 여러 클라이언트를 보았고 CDN의 흔적이 없을 때 `proxy_hint`를 한 번 남깁니다. CDN 헤더가 보이면 대신 `cdn_hint`를 남깁니다. 이때는 hops를 1로 두지 말고 아래 표대로 CDN을 선언하세요.

**자사 프록시가 두 단 이상 이어진 구성**(로드밸런서 뒤 인그레스, CDN 없음): 설정이 없으면 맨 오른쪽 항목이 사설 주소라 로컬 차단이 작동하지 않습니다. 공유 차단 목록은 전달된 주소로 계속 대조합니다. `REDME_SHIELD_TRUSTED_PROXIES=private`를 선언하세요. 단, 각 프록시가 자기가 본 주소를 덧붙이고 첫 프록시가 실제 클라이언트 주소를 볼 때만입니다. 앞단에서 출발지 주소가 바뀌면(SNAT, 도커 브리지, `externalTrafficPolicy: Cluster` 인 Kubernetes 서비스) 왼쪽 항목은 클라이언트가 쓴 값이므로 선언하면 안 됩니다.

**헤더를 쓰는 주체가 없는 구성(NAT이나 4계층 로드밸런서뿐인 경우).** 앞단에 HTTP 프록시가 없는데도 peer 주소가 사설 주소가 되는 구성이 있습니다. `externalTrafficPolicy: Cluster` 인 `LoadBalancer` 타입 Kubernetes `Service`, 도커 포트 게시, 출발지 주소를 바꾸는 NAT 게이트웨이나 TCP 전용 로드밸런서 등입니다. 이때 앱은 사설 peer를 보고, 항목이 하나뿐인 `X-Forwarded-For`는 *클라이언트*가 쓴 값입니다. 아무것도 선언하지 않으면 Shield가 그 항목을 클라이언트 주소로 받아들입니다. 그러면 인터넷의 누구든 크롤러 주소를 적어 넣고 모든 규칙을 통과할 수 있습니다. 프록시 대역 없이 클라이언트 IP 헤더만 선언한 구성도 같은 문제가 있습니다. 사실대로 선언하세요.

- 헤더를 쓰는 HTTP 프록시가 없다면 헤더를 무시합니다. 코드에서 `trustProxy: false`(Python `trust_proxy=False`, Go `NoTrustProxy: true`. PHP 엔진은 6.4.2부터 `REDME_SHIELD_TRUST_PROXY=0`을 쓸 수 있고, 다른 엔진에는 이에 해당하는 환경 변수가 없습니다)를 쓰세요. 또는 실제 출발지 주소가 보존되게 하세요(Kubernetes는 `externalTrafficPolicy: Local`).
- 헤더를 쓰는 프록시가 있다면 그 프록시를 선언하고(`REDME_SHIELD_TRUST_PROXY_HOPS=1`, 또는 `REDME_SHIELD_TRUSTED_PROXIES=<그 주소>`) 앱에는 그 프록시만 닿게 하세요.

**원본 서버를 잠그고, 프록시가 헤더를 쓰게 하세요.** 어떤 구성이든 원본에는 CDN·프록시만 닿게 하세요(방화벽·보안 그룹). 프록시 대역 없이 클라이언트 IP 헤더만 선언한 구성과 `REDME_SHIELD_TRUST_PROXY_HOPS` 2 이상은 앱 앞 프록시에 접속할 수 있는 누구든 신뢰합니다. 그 프록시에 직접 닿는 사람은 임의의 주소를 클라이언트로 내세워 차단시킬 수 있습니다. 두 설정 모두 엔진이 시작할 때 한 번 경고합니다. 대역을 선언하면 그 대역을 거쳐 온 요청의 헤더만 받습니다. 앱 앞 프록시는 `X-Forwarded-For`를 덧붙이거나 덮어써야 합니다(nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). 클라이언트가 보낸 헤더를 그대로 넘기는 프록시 뒤에서는 누구나 임의의 주소를 내세울 수 있습니다.

구성을 알려 주면 주소 단위로 엄격하게 차단합니다.

| 앱 앞단 | 설정 |
| :--- | :--- |
| 없음(클라이언트가 직접 접속) | 설정 없음 |
| NAT이나 4계층 로드밸런서뿐(헤더를 쓰는 주체 없음: Kubernetes `externalTrafficPolicy: Cluster`, 도커 포트 게시) | 코드에서 `trustProxy: false`(Python `trust_proxy=False`, Go `NoTrustProxy: true`) |
| `X-Forwarded-For`를 덧붙이는 프록시·로드밸런서 1대(nginx, AWS ALB, Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 각자 본 주소를 덧붙이는 사설 프록시 2단 이상, CDN·NAT 없음 | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare → 앱 | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips의 대역>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → 로드밸런서 → 앱 | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare 대역>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| 클라이언트 IP 헤더를 하나 넘겨 주는 플랫폼(헤더 이름은 플랫폼 문서 참조) | `REDME_SHIELD_CLIENT_IP_HEADER=<해당 헤더>` |

코드 옵션(`trustedProxies`, `clientIpHeader`, `trustProxyHops`)으로도 같은 설정을 할 수 있습니다. 선언하지 않은 프록시가 보이면 경고를 한 번 남깁니다. 지정한 헤더가 프록시들이 값을 덧붙이는 헤더(`X-Forwarded-For` 등)이고 프록시 대역을 선언했다면, 그 값이 내 프록시 주소인 경우 클라이언트로 보지 않습니다(6.4.2부터). 내 프록시가 아닌 값 중 가장 오른쪽 것이 클라이언트이고, 그런 값이 없으면 헤더가 없는 것으로 봅니다. 선언한 프록시 대역 안의 주소는 격리하지 않습니다. 요청에는 평소대로 답하고 로그 한 줄(`proxy_not_quarantined`)을 남기므로, 그런 요청 하나 때문에 그 프록시가 전달하는 모든 요청이 거절되는 일은 없습니다.

### 3. 엉뚱한 사용자를 막지 않기

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 검증된 로그인·유료 사용자: 차단 대신 알림
  allowPaths: ['/webhooks/', '/healthz'],                // 결제 웹훅, 헬스 체크: 모든 규칙 제외
  allowIps: ['203.0.113.0/24'],                          // 사무실, 모니터링, 자체 스캐너(아래 참고)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, quarantine_evicted, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps`는 엔진이 확정할 수 있는 주소에만 대조합니다.** 소켓 주소, 또는 내 프록시가 증명한 주소입니다. 전달 헤더에 적혀 있을 뿐인 주소는 허용하지 않습니다(그러지 않으면 위조 헤더 한 줄로 모든 규칙이 꺼집니다). CDN 뒤라면 프록시 구성을 알려 주어야(2단계) 허용 목록이 그 클라이언트에 적용됩니다.

```python
def verified_user(scope):  # ASGI scope 를 받습니다 (WSGI 는 environ 딕셔너리)
    return bool((scope.get("session") or {}).get("user_id"))

shield = Shield.from_env(is_protected=verified_user, allow_paths=["/webhooks/", "/healthz"])
app.add_middleware(ShieldMiddleware, shield=shield)
```

```go
sh := redmeshield.NewWithOptions(redmeshield.Options{
    IsProtected: func(r *http.Request) bool { return verifiedUserID(r) != "" }, // 직접 만든 세션 확인
    AllowPaths:  []string{"/webhooks/", "/healthz"},
})
```

**`isProtected`는 반드시 검증된 신원으로 판단해야 합니다.** 세션·인증 미들웨어 뒤에 장착하거나 훅 안에서 세션을 검증하세요. 쿠키나 헤더가 「있는지」만 보면 공격자도 그 조건을 만족시켜 차단을 끌 수 있습니다. 훅은 규칙이 실제로 작동하려는 순간에만 호출되므로 평소 요청에는 비용이 없습니다.

따로 설정하지 않아도 적용되는 한계입니다.

- 차단은 주소 하나 단위이고, 메모리에 보관하며, 기본 30분입니다. IPv6 클라이언트는 그 주소의 /64 단위로 차단하고(6.4.2부터), 같은 이웃에서 탐침이 계속되면 범위를 넓힙니다. 한 /56 안에 차단된 /64 가 8개면 다음 적중에서 그 /56 전체를 차단 기간 한 번 동안 차단합니다. /56 을 통째로 받은 클라이언트는 이렇게 한 번에 막힙니다. 대가도 있습니다. 한 /56 을 여러 고객이 /64 하나씩 나눠 쓰는 곳(일부 호스팅·통신사)에서는 그 /56 의 다른 고객들(최대 256개 /64)도 그 시간 동안 함께 거절됩니다. /48 을 통째로 가진 클라이언트는 /56 단위로 차단되고, 차단된 /64 가 64개인 /48 에서는 그다음 /64 가 차단되지 않습니다. 어디까지 넓힐지는 `REDME_SHIELD_QUARANTINE_WIDEN`(코드에서는 `quarantineWiden`)으로 정합니다. 기본값은 `56` 이고, `off` 는 /64 까지만 차단합니다. `48` 은 한 /48 안에 차단된 /64 가 64개면 그 /48 전체도 차단해 위의 빈틈을 닫지만, 브라우저 표지가 없는 요청 65개(한 /48 의 서로 다른 65곳에서 하나씩)만으로 그 /48 의 /64 65,536개가 차단 기간 한 번 동안 모두 거절됩니다. 그런 요청은 잘못이 없는 사람에게서도 나오고(평문 http 페이지의 이미지, 메일 프로그램이 불러오는 이미지, 옛 브라우저) 제3자가 일부러 일으킬 수도 있으므로, `48` 은 Shield 가 보는 주소를 클라이언트가 고를 수 없는 곳에서만 쓰세요. `stats()` 의 `quarantineWide`(Python·Go·Ruby 는 `quarantine_wide`)로 넓혀진 차단이 몇 개인지 볼 수 있고, 넓힐 때 로그 한 줄(`quarantine_widened`)이 남습니다. 허용 목록 주소, 알려진 크롤러, `isProtected` 호출자는 넓혀진 범위 안에서도 통과하고, 브라우저가 만든 요청은 이 계산에 들어가지 않습니다. IPv4 /24 하나에서 동시에 차단하는 주소는 전과 같이 최대 64개입니다.
- 사설 대역과 /20보다 넓은 대역은 차단하지 않습니다.
- 거절 응답은 평범한 `403 Forbidden`(`text/plain`, `blockResponse`로 변경 가능)이고 사유를 알려 주지 않습니다.
- 클라우드가 내려보낸 규칙 중 일반 트래픽까지 걸릴 만큼 넓은 것은 로컬에서 버립니다.
- 클라우드가 느리거나 끊기거나 속도 제한을 걸어도 로컬 규칙은 그대로 작동하고, 그 상태는 `onEvent`로 앱에 알려 줍니다. 오래 끊겼다가 돌아오면 엔진이 스스로 다시 연결하기까지 길게는 6분쯤 걸립니다.

알아 둘 한계가 하나 있습니다. 차단은 주소 단위라서, 공유 주소(사무실 NAT, 통신사 NAT) 뒤의 한 사람이 미끼를 건드리면 그 주소의 모든 사용자가 차단 기간 동안 거절됩니다. `quarantineScope: 'ip+ua'`와 `quarantineEscalate: true`로 완화할 수 있지만, 그만큼 회피하기 쉬워집니다.

무료 버전이 보지 못하는 것(실측 기준):

- **이런 경로를 피해 가는 스캔.** 33개 경로도, 같은 종류의 경로도 한 번도 요청하지 않는 스캐너는 알아보지 못합니다.
- **링크만 따라가는 크롤러, 그리고 느린 추측.** 한 주소에서 분당 404 응답 120건 미만으로 진행하는 탐색은 보지 못합니다.
- **템플릿 스캐너는 기본 설정에서 늦게 막힙니다.** 미끼 경로에 닿기 전까지 많은 요청을 보낼 수 있습니다. 기본값에서는 지켜보기만 하는 신호 두 가지를 차단으로 바꾸면 더 일찍 막습니다. `scannerUa: 'block'`은 공개 도구의 기본 User-Agent를 거절하고, `burst: 'quarantine'`은 1분에 404 응답 120건을 낸 주소를 차단합니다. 둘은 따로 판단하세요. `burst: 'quarantine'`은 404를 많이 내는 정상 사용자도 차단할 수 있습니다. 6.4.2부터 브라우저가 만든 요청은 세고 보고하지만 이 차단 쪽으로는 계산하지 않습니다. 페이지 하나가 브라우저에게 없는 경로를 얼마든지 요청하게 만들 수 있기 때문입니다. 7.0.1부터는 [미끼](#무료-버전이-하는-일)에서 말한 프로그램도 똑같이 처리합니다.
- **차단은 프로세스마다 따로입니다.** 워커가 여럿이면 각자 목록을 갖기 때문에, 차단된 주소는 그 스캔을 본 워커에서만 거절됩니다. 시드는 모든 워커가 카나리를 알아보게 할 뿐 차단 목록을 공유하지는 않습니다(차단 공유는 [Pro 엔진](#유료-플랜-기능)에서 됩니다).
- **요청 본문 안의 카나리.** 엔진은 요청 본문을 읽지 않습니다. 폼 필드나 JSON 본문에 든 카나리는 코드가 물어봐야만 보입니다(`isDecoyCredential`, [위](#내-데이터에-카나리-심기)).
- **요청이 앱에 닿기 전에 끝나는 공격.** 웹 서버, TLS 라이브러리, 언어 런타임의 메모리 결함은 요청이 미들웨어에 닿기 전에 이미 끝나 있거나, 아예 요청이 되지 않습니다. 이 패키지로는 막을 수 없습니다. 웹 서버, 런타임, 그 라이브러리를 최신 패치로 유지하는 것이 답입니다.
- **미끼도 건드리지 않고 카나리도 쓰지 않는 공격자.** 앱 자체의 실수(주입, 잘못된 접근 검사)를 이어 붙인 공격은 평범한 요청처럼 보입니다. 읽힌 데이터 안에 심어 둔 카나리가 있을 때, 그리고 그 값을 썼을 때만 보입니다.

### 4. 검색엔진·링크 미리보기·AI 크롤러는 통과시킵니다

알려진 크롤러의 요청은 어떤 경로를 요청하든, 주소가 공유 차단 목록에 올라 있어도 거절·차단되거나 미끼 응답을 받지 않습니다. 대신 작동했을 규칙이 보고되고(`onEvent` → `crawler_pass`, `stats().crawlers`) 요청은 앱으로 넘어갑니다. 예외는 하나입니다. 사용자를 대신해 접속하는 ChatGPT처럼 사람이 시킨 URL을 가져오는 서비스는 주소를 차단하지 않지만, 미끼 경로를 요청하면 미끼로 답합니다(이 절의 끝 참조). PHP와 Ruby 엔진에는 이 예외가 없어, 그런 요청도 통과합니다.

**크롤러는 `User-Agent`가 아니라 출발 주소로만 알아봅니다.** Google이 공개한 대역 밖에서 `Googlebot` 이라고 자칭하는 요청은 아무 혜택도 받지 않습니다. 엔진에는 각 운영사가 공개한 대역의 스냅샷(`CRAWLER_SNAPSHOT`, `npx redme-shield crawlers`로 확인)이 들어 있습니다.

| id | 크롤러 | 운영사가 대역을 공개하는 곳 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot 등 Google 일반 크롤러 | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot 등 Google 특수 크롤러 | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Google이 사용자 요청으로 실행하는 fetcher. [Google의 목록](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)에는 Site Verifier, Feedfetcher, 링크 미리보기뿐 아니라 Google Apps Script(`UrlFetchApp`), Cloud Tasks, Pub/Sub push도 있습니다. 대상·헤더·본문을 사용자가 정하는 HTTP 클라이언트입니다(이 중 무엇이 공개 대역에서 나오는지는 Google이 밝히지 않았습니다) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google의 사용자 트리거 에이전트 | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI 크롤러와 ChatGPT의 사용자 요청 fetch(`chatgpt-user`는 GPT Actions, 즉 커스텀 GPT가 외부 API로 보내는 HTTP 호출도 포함) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot, Claude-SearchBot, Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot과 Perplexity의 사용자 요청 fetch | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `naver` | 네이버 (Yeti) | [naverbot.json](https://searchadvisor.naver.com/doc/naverbot.json) ([Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall)) |
| `ccbot` | CCBot: Common Crawl(여러 AI 모델이 학습에 쓰는 웹 보관소) | [ccbot.json](https://index.commoncrawl.org/ccbot.json) ([Common Crawl](https://commoncrawl.org/ccbot)) |
| `amazonbot` · `amzn-searchbot` | Amazon(검색, AI 학습) | [amazonbot-ip-addresses.json](https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json) · [searchbot-ip-addresses.json](https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json) ([Amazon](https://developer.amazon.com/amazonbot)) |
| `mistral-index` · `mistral-user` | Mistral의 검색 색인과 사용자 요청 fetch | [mistralai-index-ips.json](https://mistral.ai/mistralai-index-ips.json) · [mistralai-user-ips.json](https://mistral.ai/mistralai-user-ips.json) ([Mistral](https://docs.mistral.ai/robots)) |
| `meta` | facebookexternalhit, meta-externalagent 등 Meta 크롤러(Facebook·Instagram·Threads 링크 미리보기) | 목록 파일 없음. Meta의 [크롤러 문서](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)는 주소로 허용하라고만 하고 주소를 적어 두지 않았습니다. 그래서 스냅샷에는 Meta가 공개 라우팅 레지스트리에 직접 관리하는 자기 네트워크(AS32934)의 경로 객체를 담았고, 각 블록의 보유 기관을 지역 레지스트리 기록과 대조했습니다. 스냅샷 전용이며 `crawlers update`로 갱신되지 않습니다. |
| `telegram` | Telegram 링크 미리보기 | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram [웹훅 안내](https://core.telegram.org/bots/webhooks)에 이 중 두 대역이 적혀 있습니다) |
| `discord` | Discordbot 링크 미리보기 | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // 특별 취급하고 싶지 않은 운영사
  allowCrawlerCidrs: ['203.0.113.0/24'],        // 자체 크롤러, 또는 표에 없는 크롤러
  // knownCrawlers: 'off',                      // 또는 REDME_SHIELD_CRAWLERS=off: 누구도 특별 취급하지 않음
}));
```

Python: `exclude_crawlers`, `allow_crawler_cidrs`, `known_crawlers="off"`. Go: `ExcludeCrawlers`, `AllowCrawlerCIDRs`, `KnownCrawlers: "off"`. 환경 변수: `REDME_SHIELD_CRAWLERS_EXCLUDE`, `REDME_SHIELD_CRAWLER_CIDRS`, `REDME_SHIELD_CRAWLERS=off`.

**최신 대역 받기는 옵트인입니다.** 엔진은 스스로 어디에도 접속하지 않습니다. 스냅샷보다 새 대역이 필요하면 `npx redme-shield crawlers update`를 실행하세요(예: 예약 작업). 위 목록을 내려받아(고정된 `https` 주소, 리다이렉트 없음, 목록당 1 MB·5초) `redme-shield-crawlers.json`을 씁니다. 엔진은 `REDME_SHIELD_CRAWLERS_FILE=<그 파일>`로 시작하세요. 코드에서는 `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`, `RefreshCrawlerRanges(ctx)`)를 씁니다.

내려받은 목록은 아래 경우에 받아들이지 않습니다.

- 받지 못했거나, 공인 대역이 아닌 항목이 섞여 있습니다.
- 사용 중인 목록의 절반보다 짧거나 3배보다 깁니다.
- 사용 중인 목록이 덮는 주소 공간의 3배를 넘습니다. 단, 목록은 언제나 128항목·IPv4 주소 16,384개까지는 받아들이므로 작은 운영사가 새 /19를 공개해도 됩니다.
- 한 운영사가 IPv4 주소 2,097,152개(전체 주소 공간의 약 0.05%)를 넘게 덮거나, 모든 운영사를 합쳐 4,194,304개를 넘습니다.

이 한도의 목적은 출처가 갑자기 /12 블록 수천 개를 공개하더라도 인터넷 대부분이 「크롤러」가 되지 않게 하는 것입니다. 목록을 받아들이지 않으면 사용 중인 대역은 그대로 두고 사유를 돌려줍니다(`crawlers_update_kept`로 한 번 기록도 남깁니다). `crawlers update`도 같은 검사를 거쳐 엔진이 받아들일 목록만 파일에 씁니다. 받아들였지만 절반 넘게 늘어난 목록은 기록됩니다(`crawlers_list_grew`). 운영사가 정말 이 한도를 넘겨 커졌다면 `allowCrawlerCidrs`로 새 대역을 직접 추가하세요.

**도메인으로 크롤러 허용하기(옵트인).** 대역을 공개하지 않고 DNS 확인을 안내하는 운영사가 있습니다. 주소의 이름을 조회하고(역방향 DNS), 그 이름이 운영사 도메인 아래일 때만 인정한 뒤, 그 이름을 다시 조회해 같은 주소로 돌아올 때만 받아들이는 방식입니다. `crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)를 켜면 엔진이 아래 접미사와 직접 추가한 도메인에 대해 이 확인을 합니다.

| 받아들이는 역방향 이름 | id | 근거 문서 |
| :--- | :--- | :--- |
| `googlebot.com` 아래 모든 이름(`crawl-<주소>.googlebot.com`, `geo-crawl-<주소>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): 일반 크롤러의 역방향 DNS 마스크 |
| `google-proxy-<주소>.google.com` | `google-fetchers` | Google: 사용자 트리거 fetcher의 마스크(함께 적힌 `gae.googleusercontent.com` 이름은 Google Cloud의 고객 코드라 받지 않습니다) |
| `rate-limited-proxy-<주소>.google.com` | `google-special` | Google: 특수 크롤러의 마스크 |
| `search.msn.com` 아래 모든 이름 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): 이름이 `search.msn.com`으로 끝나야 함 |
| `applebot.apple.com` 아래 모든 이름 | `applebot` | [Apple](https://support.apple.com/en-us/119829): 역방향 DNS가 `*.applebot.apple.com` 도메인 |
| `web.naver.com` 아래 모든 이름 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall)는 「`.naver.com`으로 끝나는지」를 안내하고 `crawl.125-209-235-169.web.naver.com`을 예로 듭니다. 규칙은 그 예시의 `web.naver.com` 이름으로 좁혔습니다 |
| `crawl.commoncrawl.org` 아래 모든 이름 | `ccbot` | [Common Crawl](https://commoncrawl.org/ccbot): IPv4 주소의 역방향 DNS |
| `yandex.ru`, `yandex.net`, `yandex.com` 아래 모든 이름 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): 「names ending in yandex.ru, yandex.net or yandex.com」 |

Google은 `google.com` 이름을 두 가지 형태로만 문서화했고, 받아들이는 것도 그 둘뿐입니다. `google.com` 바로 아래 라벨 하나가 `google-proxy-` 또는 `rate-limited-proxy-`로 시작하고 주소(숫자, `a`–`f`, `-`)가 이어지는 형태입니다. `mail-sor-f41.google.com`, `ns1.google.com` 등 그 밖의 `google.com` 이름은 크롤러가 아닙니다. 각 규칙은 같은 운영사 대역 목록의 id를 가집니다. 그래서 `excludeCrawlers: ['google-fetchers']`는 그 운영사의 대역과 `google-proxy-*` 이름을 *함께* 끕니다(`google-special`도 같습니다). `yandex`는 이 패키지에 내장한 대역 목록이 없어서, 그 id가 이름 규칙만 끕니다. Yandex는 접미사만 문서화했으므로 **그 아래의 모든 호스트(네임서버·메일 서버 포함)가 확인을 통과합니다.** Naver의 다른 로봇(Ads-Naver, Blueno)은 좁힌 `web.naver.com` 규칙에 포함되지 않습니다. 필요하면 `allowCrawlerCidrs`로 주소를 추가하세요.

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // 도메인을 지정하면 DNS 확인이 켜집니다
```

**역방향 조회에서 복사한 이름이 아니라 직접 관리하는 도메인을 지정하세요.** 이 확인은 이름과 주소가 짝임을 증명할 뿐이므로, 이름만큼의 가치만 있습니다. 이름은 접미사로 대조하며, `allowCrawlerDomains`는 아래 중 하나이거나 그 아래에 있는 도메인을 거부합니다. 거부하면 항목과 사유를 담은 `crawler_domain_refused` 경고를 남깁니다. 설정 오류이며 `npx redme-shield doctor`도 알립니다. 거부된 항목만으로는 조회가 켜지지 않습니다.

| 거부 대상 | 이유 | 예 |
| :--- | :--- | :--- |
| 클라우드·서버 호스트가 모든 고객에게 주는 이름 | 사업자가 역방향 이름과 그것을 확인해 주는 정방향 레코드를 함께 만들어 줍니다 | `amazonaws.com`(EC2: `ec2-….compute-1.amazonaws.com`), `googleusercontent.com`(`bc.`·`gae.` 포함), `azure.com`, `cloudapp.net`, `linode.com`, `linodeusercontent.com`, `vultr.com`, `vultrusercontent.com`, `ovh.net`, `your-server.de`(Hetzner), `oraclecloud.com`, `hwclouds-dns.com`, `contaboserver.net`, `scw.cloud`, `secureserver.net`, `hetzner.com`, `leaseweb.net`, `1e100.net`, `compute.internal`, 가정·모바일 회선의 역방향 이름(`comcast.net`, `t-ipconnect.de`, `kornet.net`) … |
| CDN 엣지 | 엣지가 어느 고객을 위해서든 원본에서 가져옵니다 | `cloudfront.net`, `akamaitechnologies.com`, `fastly.net`, `cloudflare.com` … |
| 동적 DNS·와일드카드 주소 서비스 | 누구나 이름을 등록해 아무 주소로나 연결할 수 있습니다 | `duckdns.org`, `no-ip.com`, `ddns.net`, `nip.io`, `sslip.io` … |
| 공개 접미사 | 서로 무관한 사이트들이 공유합니다 | 라벨 하나(`com`), `co.uk`, `com.au`, `or.kr`, `uk.com` …(Public Suffix List 자체는 싣지 않습니다. 국가 코드 아래의 두 라벨 도메인은 첫 라벨이 `co`·`com`·`net`·`org`·`gov`·`edu`·`ac`·`mil` 이거나 그 국가 레지스트리의 2단계 라벨(`or.kr`·`ne.jp`·`me.uk`·`gob.mx` …)이면 거부합니다. 같은 글자라도 다른 국가 코드 아래(`hs.fi`·`ad.nl`·`go.co`)에서는 일반 도메인이므로 받아들입니다) |
| IP 주소에서 만든 이름 | 주소마다 하나씩인 이름은 크롤러가 아니라 서버를 가리킵니다 | `ec2-13-124-0-10.…`, `ip-51-77-1.eu`, `static.1.1.216.95.…` |
| `google.com`과 그 아래 | 위의 두 호스트 이름 형태만 Google의 크롤러입니다 | `google.com`, `mail.google.com` |

전체 목록은 [tools/gen_crawlers.py](../tools/gen_crawlers.py)의 `RENTED_PTR`이며 세 엔진이 한 목록을 씁니다. 모든 사업자를 담은 것은 아니므로, 목록에 없는 유효한 도메인은 적은 그대로 받아들입니다. 사업자의 도메인이 아니라, 그리고 소유하지 않은 도메인의 역방향 조회 이름이 아니라, 직접 소유한 도메인을 적으세요.

조회는 이렇게 작동합니다.

- 요청을 지연시키지 않습니다. 공개 대역에 없는 주소에 규칙이 처음 작동하려는 순간 백그라운드에서 시작됩니다. 그 첫 요청은 평소 규칙대로 처리됩니다. 답이 오면 그 주소는 통과하고, 그 사이 받은 차단은 풀립니다(`crawler_verified`).
- 결과는 캐시됩니다. 확인되면 하루, 확인되지 않으면 1시간, 시간 초과나 리졸버 오류는 5분입니다.
- 확인 한 건의 시한은 300 ms(`crawlerDnsTimeoutMs`)이고, 동시에 최대 8건, 초당 약 10건까지만 시작합니다.
- 확인되지 않은 주소는 그냥 크롤러가 아닐 뿐입니다. 평소 규칙이 적용되고, 더 엄격해지지 않습니다.
- Node.js와 Go는 시한에 조회를 취소합니다. Python의 시스템 리졸버는 중단할 수 없어 시한을 답에 적용합니다(늦게 온 답은 실패로 처리). 응답이 느린 역방향 영역 하나가 여덟 자리를 모두 차지하지 못하도록, 한 /24(IPv4) 또는 /48(IPv6)에는 동시에 최대 두 건만 조회합니다.

이 기능이 하지 않는 것:

- **Slack은 알아볼 수 없습니다.** Slack은 링크 미리보기 로봇의 `User-Agent`만 문서화했습니다([api.slack.com/robots](https://api.slack.com/robots)). 대역도 DNS 확인 방법도 없습니다. 그래서 `slack.com`을 크롤러 도메인으로 넣어도 확인되는 것이 없습니다. Slack의 주소가 Slack 이름을 갖는지 클라우드 사업자 이름을 갖는지는 공개 자료로 확인하지 못했습니다. Slackbot은 다른 클라이언트와 똑같이 처리되며, 미끼 경로를 요청하거나 차단된 주소에서 올 때만 영향이 있습니다. Discord는 대역을 공개합니다(위 표).
- **임대 서버의 역방향 이름은 받지 않습니다**(위 표 참조). Google Cloud에서 고객 코드가 실행하는 fetcher 목록(`user-triggered-fetchers.json`, 이름 `*.gae.googleusercontent.com`)은 일부러 스냅샷에 넣지 않았습니다. Baidu도 DNS 확인을 안내하지만 시험한 Baiduspider 이름에 정방향 레코드가 없어 기본 목록에 넣지 않았습니다.
- **누군가 크롤러에게 시킨 fetch도 통과하며, 그중에는 범용 HTTP 클라이언트도 있습니다.** 링크 미리보기, `chatgpt-user`, `perplexity-user`, `google-fetchers`, `google-agents`는 사람이 요청해서 URL을 가져오며, 누구나 요청할 수 있습니다. 페이지만 가져오는 것이 아닌 경우도 있습니다. Google의 사용자 트리거 fetcher 목록에는 Google Apps Script(`UrlFetchApp`), Cloud Tasks, Pub/Sub push가 있고, OpenAI의 `ChatGPT-User`에는 GPT Actions가 포함됩니다. 대상·헤더·본문을 사용자가 정하는 클라이언트입니다. 그래서 스스로 갈 곳을 정하는 크롤러와 다르게 다룹니다. **주소는 격리하거나 거절하지 않습니다.** 공유 차단 목록에 올라 있어도 마찬가지입니다. 그러지 않으면 누구나 이런 서비스에 내 사이트의 `/.env`를 가져오게 시켜, 그 서비스로 내 사이트에 오는 다른 모든 사용자를 막을 수 있습니다. **대신 미끼 경로를 요청하면 그 요청에는 미끼로 답하고**, 카나리 자격 증명을 다시 쓰는 요청은 거절합니다. 그 밖의 요청은 모두 통과합니다. 해당 id는 `google-fetchers`, `google-agents`, `chatgpt-user`, `perplexity-user`, `mistral-user`입니다. 링크 미리보기(`meta`, `telegram`, `discord`)와, ClaudeBot과 Claude-User가 한 목록에 있는 Anthropic은 크롤러처럼 통과합니다. 앱이 이런 요청을 신뢰된 입력으로 다룬다면 그 운영사를 빼세요. `excludeCrawlers: ['chatgpt-user']`(또는 `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`). 크롤러 주소에서 재사용된 카나리는 통과시키되 매번 보고합니다. 이 보고는 경보로 다루세요.
- **Amazon의 `Amzn-User`는 표에 없습니다.** 공개 목록이 클라우드의 개별 주소 약 천 개인데, 2026-12-31 기준으로 1년 넘게 바뀌지 않았습니다. 그사이 반납된 주소는 누구나 빌릴 수 있습니다.
- **크롤러를 일부러 오지 않게 하려면** `robots.txt`에 적으세요. `excludeCrawlers`는 차단이 아닙니다. 특별 취급만 없애므로 그 운영사는 다른 클라이언트와 똑같이 처리됩니다.
- **엔진이 보증할 수 있는 주소여야 합니다.** `allowIps`와 같은 규칙입니다. 프록시 구성을 알려 주지 않은 CDN·프록시 뒤에서는(2단계) 크롤러 주소가 헤더 속 주장일 뿐이라 인정되지 않습니다. 헤더를 쓰는 HTTP 프록시가 없는데 앱이 사설 peer 주소를 보는 구성(NAT, 4계층 로드밸런서, Kubernetes `externalTrafficPolicy: Cluster`. 2단계의 「헤더를 쓰는 주체가 없는 구성」 참조)이나, 앱이 사설망에 있으면서 클라이언트가 직접 닿을 수 있는 구성도 마찬가지입니다. 누구나 헤더에 크롤러 주소를 적어 크롤러인 척할 수 있습니다. 프록시 구성을 알려 주고, 프록시만 원본에 닿게 하세요.
- **스냅샷은 낡습니다.** `npx redme-shield doctor`가 180일을 넘으면 경고합니다. 그 뒤 새 주소로 옮긴 크롤러는 갱신할 때까지 일반 클라이언트로 처리됩니다.

### 5. 한 번에 점검하기

```bash
npx redme-shield doctor          # CI 에서는 --json, 읽기 전용 네트워크 확인을 건너뛰려면 --offline
```

같은 명령이 Python(`python -m redme_shield doctor`)과 Go(`go run …/cmd/redme-shield@latest doctor`)에도 있고, 각자 자기 엔진을 잽니다. 알려 주는 것은 다음과 같습니다.

- 설치된 엔진 버전과 무결성
- `.env` 권한
- 키가 `.env`에만 있고 환경 변수에는 없는지(파일을 읽게 하는 방법과 함께)
- 프록시 설정(추가할 줄 포함)
- 시계 오차와 규칙 서버 도달 여부
- 어떤 엔진인지, 그리고 Pro 엔진의 설정이 켜져 있으면 경고
- 자가 시험, 그리고 그 장비에서 잰 오버헤드

비밀 값은 출력하지 않고, 포트를 열지 않으며, 텔레메트리를 보내지 않습니다. QA 트래픽은 `REDME_SHIELD_TEST_TOKEN`을 설정한 뒤 `x-redme-shield-test: <토큰>` 헤더를 붙이세요. 규칙은 평소대로 응답하되 차단·통계·보고에서 빠집니다.

**서명된 규칙 갱신.** 엔진이 확인하는 응답 서명은 한 가지입니다. 연결 비밀로 만든 응답 서명(`x-shield-resp-sig` 헤더)입니다. 규칙 갱신이 이 헤더 없이 오면 `doctor`가 그렇게 알려 줍니다(다른 서명 헤더가 보이면 그 이름도 알려 주지만, 이번 릴리스는 그것을 검증하지 않습니다). 이때 무결성은 TLS와 서명된 요청에 기댑니다. `REDME_SHIELD_REQUIRE_SIGNED_LISTS=1`은 이 헤더가 없는 갱신을 모두 거부합니다. 헤더를 보내지 않는 서버라면 규칙 갱신이 하나도 적용되지 않습니다(로컬 규칙은 계속 적용되고 엔진은 `unsigned_lists`를 남깁니다). 6.4.1부터는 이것이 기본값입니다. 유효한 서명이 없는 규칙 갱신은 적용하지 않고, 서명 없는 "변경 없음" 응답도 새 갱신으로 치지 않습니다. Redme 규칙 서버는 모든 갱신에 서명합니다. 서명하지 않는 규칙 서버를 쓸 때만 `REDME_SHIELD_REQUIRE_SIGNED_LISTS=0`으로 6.4.0처럼 서명 없는 갱신을 받도록 하세요.

### 실측 오버헤드

<p align="center">
  <img src="../assets/facts.png" alt="무료 버전 실측: Go·Node.js·Python 요청당 비용, 일반 요청 20만 건 중 거절 0, 알려진 크롤러 주소 210개 중 210개 통과 — bench/ 로 재현" width="100%" />
</p>

6.2.0의 일반 요청 비용은 6.1.0과 같습니다. 크롤러 표는 규칙이 작동하려는 순간에만 조회하기 때문입니다. 아래 수치는 8 vCPU Linux 한 대에서 두 버전을 번갈아 3회 측정한 값입니다(Node.js·Python은 p50 (p99) µs, Go는 평균 µs).

| 요청 (6.1.0 → **6.2.0**) | Node.js | Python | Go |
| :--- | :---: | :---: | :---: |
| 일반 요청 | 1.23 (1.56) → **1.24 (1.60)** | 8.81 (16.7) → **8.98 (17.5)** | 0.82 → **0.81** |
| 차단된 주소의 요청 | 1.21 → **1.44** | 9.77 → **10.3** | 1.25 → **1.26** |
| 새 미끼 적중 | 19.4 → **20.9** | 49.1 → **52.4** | 8.48 → **8.65** |
| 크롤러 주소가 미끼 경로를 요청(통과) | **1.99** | **10.9** | **1.13** |

차단된 주소의 요청은 거절하기 전에 크롤러 표를 확인하므로 조금 더 듭니다. 위 그림의 동작 수치(일반 요청 거절 수, 크롤러 주소 통과 수)는 `node bench/facts.mjs`로 재현됩니다.

6.4.3 은 평범한 요청에서 6.4.2 와 비용이 거의 같습니다(Go 엔진은 0.04 µs 더 듭니다). 같은 방법으로 8 vCPU Linux 한 대에서 두 버전을 세 번 번갈아 측정했습니다(세 번의 중앙값). Node.js 1.28 → **1.28** µs(p50), Python 10.4 → **10.3** µs(p50), Go 0.79 → **0.83** µs(평균). 차단된 주소의 요청은 1.59 → **1.62**, 12.0 → **11.5**, 1.21 → **1.23** 입니다. 새 미끼 적중은 전보다 비용이 더 듭니다. 미끼 하나에 비밀 값이 여러 개 들어가고, 검증자를 본문에서 만들기 때문입니다. 20.4 → **29.1** µs(Node.js), 57.7 → **70.0** µs(Python), 8.4 → **11.8** µs(Go). `isDecoyCredential` 로 확인하는 값에 카나리 접두가 없으면 키 해시를 한 번도 계산하지 않습니다.

아래 표는 다른 장비에서 잰 6.0.4 → 6.1.0 비교입니다. 미들웨어가 요청 하나에 더하는 시간이며, 프로세스 안에서 측정했습니다(네트워크 제외, Linux x86-64 클라우드 인스턴스 4 vCPU, Node.js 22.24 · Python 3.11.2(WSGI 미들웨어) · Go 1.22.10, 2회 중 좋은 값, 6.0.4와 6.1.0을 같은 인스턴스에서 같은 시간대에 측정).

| 요청 (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 평균 µs |
| :--- | :---: | :---: | :---: |
| 일반 요청 | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 일반 요청, 주소 50,000개 + 대역 10,000개 적재 | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| 프록시 뒤(`X-Forwarded-For` 2개 항목) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8KB `User-Agent` + 8KB 쿼리, 목록 적재 | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 새 주소의 미끼 경로 요청(폭주) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| 차단된 주소의 요청 | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

6.0.4보다 느려진 곳은 Node.js의 두 경로입니다. 프록시 뒤(+0.16µs)는 전달된 주소를 하나 더 살펴보기 때문이며, 이 덕분에 공유 프록시가 통째로 차단되지 않습니다. 차단된 주소의 요청은 +0.13µs입니다. 미끼 응답 한 건은 Node.js 13µs, Python 44µs, Go 8µs가 듭니다. 요청자마다 본문을 만들고 서명하기 때문입니다.

실제 서버(wrk, 한 줄짜리 최소 앱)에서 Python 미들웨어 비용은 FastAPI/uvicorn 약 +25µs, Flask/gunicorn 약 +30~45µs입니다. 6.0.4와 6.1.0이 같고, 마지막 Python 최적화 이전에 측정한 값입니다. 처리 시간이 ms 단위인 앱에서는 1% 미만입니다. Express와 Go `net/http`는 미들웨어 유무 차이가 잡음 범위입니다.

요청 본문은 읽지 않으므로 업로드 크기와 무관합니다. 같은 인스턴스에서 실제 HTTP로 10MB 업로드와 1.2MB JSON POST를 보냈을 때 미들웨어 유무에 따른 차이는 측정 잡음 범위 안이었습니다. `node bench/bench_node.mjs`, `python3 bench/bench_python.py`, `cd go && go test -run '^$' -bench .`로 재현할 수 있습니다. `bench/check.py`의 한계를 넘으면 CI가 실패합니다. 실행 중인 앱의 수치는 `stats().overhead`에서 볼 수 있습니다.

---

## Redme 클라우드 연결 (선택)

무료 버전은 오프라인에서 얼마든지 계속 쓸 수 있습니다. 무료로 연결하면 규칙 업데이트, 학습된 미끼, 취약점 알림이 더해집니다. 유료 기능에는 [Redme Shield Pro 엔진](#유료-플랜-기능)도 필요하며, 유료 플랜 워크스페이스라면 `init` 이 내려받습니다. 앱 코드는 그대로입니다. 플랜별 차이는 [README의 플랜 비교](README.ko.md#플랜과-가격-비교)를 보세요.

`--offline` 없이 `init`을 실행하고 브라우저에서 한 번 승인하세요.

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init    # Go
```

결제하기 전에 무료로 연결해 볼 수 있습니다(도메인 2개까지).

`init`이 `.env`에 쓰는 값은 다음과 같습니다.

| 변수 | 의미 |
| :--- | :--- |
| `REDME_SHIELD_URL` | Redme 클라우드 주소 |
| `REDME_SHIELD_KEY_ID` | 키의 ID |
| `REDME_SHIELD_SECRET` | 키의 비밀 값. 비공개로 두고 커밋하지 마세요 |
| `REDME_SHIELD_SEED` | 설치 시드. 연결하지 않아도 씁니다 |

서버와 CI 에서는 같은 값을 플랫폼의 비밀 저장소에 넣으세요([키를 직접 넣어야 할 때](#키를-직접-넣어야-할-때-서버--ci--플랫폼)). 키가 없으면 오프라인 오픈소스 엔진으로 돌아갑니다.

연결된 엔진이 클라우드로 보내는 것과 절대 보내지 않는 것은 [SECURITY.md](../SECURITY.md)에 있습니다. 하나 알아 둘 점이 있습니다. 텔레메트리는 URL 단어처럼 보이는 경로 조각(`wp-login.php`, `api`)은 그대로 두고 나머지는 `~길이`로 바꿉니다. 따라서 404가 난 URL에 들어 있던 소문자 사용자명·슬러그·짧은 코드는 원문으로 전송될 수 있습니다. 경로 단어를 전혀 보내지 않으려면 `REDME_SHIELD_TELEMETRY_PATHS=shape`, 의존성 목록(패키지 이름·버전) 보고를 끄려면 `REDME_SHIELD_SBOM=0`을 설정하세요.

### 콘솔에서 설치 확인하기

Shield를 설치하고 연결한 직후에는 `npx redme-shield selftest`나 `npx redme-shield doctor` 외에도 Redme 콘솔([redme.ai/app?tab=shield](https://redme.ai/app?tab=shield))의 Shield 화면에 있는 **「설치 확인하기」** 로 실제 보고 경로까지 한 번에 확인할 수 있습니다. 화면에 안내되는 한 줄짜리 터미널 확인 명령을 복사해 내 컴퓨터나 서버에서 실행하면, 테스트 이벤트가 도착하는 즉시 콘솔 상태가 **「연결됐어요」** 로 바뀝니다.

- Redme 서버가 고객 서비스 URL로 먼저 시험 요청이나 스캔 트래픽을 보내는 일은 없습니다. 직접 실행한 명령으로만 확인합니다.
- 설치 확인용 이벤트는 연결 여부만 확인하고 끝나며, 탐지 통계·공용 위협 목록·규칙 학습에서는 자동으로 제외됩니다.

### 「이 IP는 왜 막혔나」 통합 조회와 즉시 해제

사용자에게서 「접속이 안 돼요」라는 문의가 들어왔을 때, 콘솔 Shield 화면의 **「이 IP는 왜 막혔나」** 조회 칸에 해당 IP 주소(IPv4 또는 IPv6)를 입력하면 차단 원인을 한곳에서 확인할 수 있습니다. 내 워크스페이스의 탐지·차단 판단, 공용 위협 IP 목록, CIDR·대역 규칙, 같은 워크스페이스의 다른 서버가 공유한 차단 중 어디에 걸렸는지 바로 보여 주며, 그 자리에서 차단을 해제하거나 허용 목록에 추가할 수 있습니다. 콘솔에서 해제·허용한 내용은 연결된 엔진의 다음 서명된 규칙 갱신 때 반영됩니다(코드에서 바로 당겨 오려면 `refreshNow()` / `refresh_now()` / `RefreshNow(ctx)`를 호출할 수 있습니다).

**알아 둘 한계(프로세스 안의 임시 격리).** 개별 앱 프로세스 메모리에만 잠시 잡혀 있는 로컬 임시 격리는 엔진이 오프라인이거나, 보고가 아직 전송되기 전이거나, 서버에 보고하지 않는 로컬 전용 규칙으로 막혔다면 콘솔 조회에 나타나지 않을 수 있습니다.

- **확인하는 법:** 실행 중인 앱의 `shield.blocked({ ip })`(Python·Ruby `blocked(ip=…)`, Go `Blocked(…)`, PHP `blocked(['ip' => …])`), `stats().recent`, `onEvent` 콜백, 분당 한 줄 요약 로그에서 해당 주소가 로컬 격리에 걸렸는지 확인합니다.
- **바로 푸는 법:** `REDME_SHIELD_ALLOW_IPS`(코드에서는 `allowIps`)에 그 주소를 넣거나, 잠시 `REDME_SHIELD_MODE=observe`로 전환해 거절을 멈추거나, 메모리에 격리를 들고 있는 워커 프로세스를 재시작하면 즉시 풀립니다. PHP 엔진이나 `REDME_SHIELD_STATE_DIR`을 켠 Ruby 엔진은 지정한 상태 폴더의 파일에 격리 만료 시각을 기록하므로, 해당 폴더의 격리 항목이 만료되거나 정리되면 해제됩니다.

### Slack·Teams 알림과 Shield 웹훅

콘솔의 알림 설정에서 우선순위가 높은 Shield 탐지 알림을 **Slack**·**Microsoft Teams** 수신 웹훅(Incoming Webhook) URL이나 **서명된 HTTP 웹훅** 엔드포인트로 보낼 수 있습니다.

- 탐지가 한꺼번에 몰리는 구간에서는 알림을 자동으로 묶어서 보내므로 채팅방이나 수신 서버가 알림으로 도배되지 않습니다.
- 채팅 메시지와 알림에는 요약 정보와 콘솔 바로가기 링크만 담고, 민감한 대상 경로·자격 증명·원문 증거 데이터는 채팅에 노출하지 않습니다.

---

## 유료 플랜 기능

7.0.0부터 유료 기능의 코드는 이 패키지에 들어 있지 않습니다. 유료 기능은 **Redme Shield Pro 엔진**에서 동작합니다. Shield Pro와 Shield Ultra 워크스페이스를 위한 별도의 상용 패키지입니다([플랜 비교](README.ko.md#플랜과-가격-비교)). Node.js·Python·Go용이 있고, PHP와 Ruby는 오픈소스 엔진만 있습니다.

| 기능 | 플랜 |
| :--- | :--- |
| 같은 워크스페이스의 서버끼리 차단 공유 | Pro, Ultra |
| 응답에 섞여 나가는 키 찾기, 고른 종류는 바꾸기 | Pro, Ultra |
| 내 서비스에 맞춰 바뀌는 미끼 | Pro, Ultra |
| 가짜 페이지를 더 보여 주며 공격 AI 붙잡기 | Ultra |
| 주소를 바꾸는 공격자 추적 | Ultra |

**받는 방법.** 유료 플랜에서 `npx redme-shield init`을 실행합니다(Python: `redme-shield init`, Go: `go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init`). 브라우저에서 승인하면 프로젝트에 맞는 Pro 엔진을 내려받아 SHA-256을 확인하고 `redme-shield-pro/`에 넣습니다. [콘솔](https://redme.ai/app?tab=shield)에서 직접 받아도 됩니다. 이름·함수·설정이 이 패키지와 같고 그 자리에 들어가므로, 코드는 바꾸지 않습니다.

**이 패키지를 쓰는 동안에는** `REDME_SHIELD_DLP`와 `REDME_SHIELD_MAZE` 설정이 아무 일도 하지 않으며, 엔진이 로그 한 줄(`pro_engine`)로 알립니다. 유료 플랜 워크스페이스에 연결돼 있을 때도 한 줄(`pro_engine_plan`)로 알립니다. 이 문서의 나머지는 모두 플랜 없이 동작합니다. 6.4.0부터 6.5.2까지의 버전은 계속 MIT 라이선스로 쓸 수 있습니다.

무료 연결로 더해지는 것(차단 규칙 업데이트, 학습된 미끼, 취약점 알림)은 이 패키지에 들어 있습니다. 관련 스위치는 두 가지입니다. `REDME_SHIELD_USAGE=0`은 콘솔용 요청 수 합계를 보내지 않게 하고, `REDME_SHIELD_POLICY=off`는 차단 목록·학습된 미끼·`User-Agent` 규칙 외에 규칙 서버가 보내는 것을 모두 무시합니다.

---

## 테스트 명령과 링크

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # 성능 게이트(세 엔진)
node bench/pack_check.mjs     # npm tarball 허용 목록
python3 bench/wheel_check.py --no-isolation  # Python wheel·sdist 허용 목록(먼저: pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # 세 언어의 설치 왕복 — 일회용 컨테이너에서만(로컬 서버를 띄웁니다)
```

릴리스 노트와 이전 안내: [CHANGELOG.md](../CHANGELOG.md).

- **소개서:** [doc4.ai/v/BTcqW6](https://doc4.ai/v/BTcqW6) · **제품 페이지:** [redme.ai/open-source](https://redme.ai/open-source) · **Shield가 고장 나도 서비스가 멈추지 않는 이유:** [redme.ai/shield-safety](https://redme.ai/shield-safety) · **내 서비스의 약점 찾기(Redme Spear):** [redme.ai/attack](https://redme.ai/attack)
- **라이선스와 보안 제보:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · 취약점 제보: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
