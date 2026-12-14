<p align="center">
  <a href="https://redme.ai/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield — 오픈소스 AI 해킹 방어 하네스" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <strong>한국어</strong> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm version" /></a>
  <a href="https://github.com/ai3inc/redme-shield"><img src="https://img.shields.io/badge/GitHub-ai3inc%2Fredme--shield-0f172a.svg?style=flat-square&logo=github" alt="GitHub" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://redme.ai/open-source"><img src="https://img.shields.io/badge/Runtime-Node.js_%C2%B7_Python_%C2%B7_Go-0f172a.svg?style=flat-square" alt="Node.js · Python · Go" /></a>
  <a href="https://redme.ai/open-source"><img src="https://img.shields.io/badge/Dependencies-Zero_(100%25_Stdlib)-34d399.svg?style=flat-square" alt="Zero Dependencies" /></a>
</p>

<p align="center">
  <a href="https://github.com/ai3inc/redme-shield"><strong>GitHub</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/open-source"><strong>오픈소스 허브</strong></a> &nbsp;·&nbsp;
  <a href="https://doc4.ai/v/BTcqW6"><strong>아키텍처 소개서</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/shield-safety"><strong>무중단 Fail-Open 설계</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/shield"><strong>Redme 클라우드 두뇌</strong></a>
</p>

---

## 30초 빠른 시작

**Redme Shield**는 **50곳 이상의 실제 운영 엔드포인트**에서 매주 **748,000건 이상의 자율형 AI 해킹 시도**를 실전 방어하며 단련한 MIT 오픈소스 인앱 엣지 방어 하네스입니다. 외부 의존성 0개, 요청당 추가 지연은 Node.js·Go 약 1µs, Python 은 프로세스 안 약 8µs(실제 uvicorn/gunicorn 서버에서는 미들웨어 전체 비용이 요청당 약 +25~45µs — 마지막 Python 최적화 이전 측정값)([실측](#실측-오버헤드)), 엄격한 Fail-Open 원칙으로 **100% 오프라인 단독 실행**이 가능합니다.

언어를 고르세요. 한 줄로 설치하고, 한 줄로 연결합니다. 두 줄 모두 계정 없이 동작합니다. 둘째 줄은 브라우저에서 Redme 클라우드와 페어링할지 묻는데, `--offline` 을 붙이면 건너뜁니다.

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # package.json 에 redme-shield 추가(한 번 물어봄) · .env 에 시드 기록 · 브라우저 페어링
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — CLI 가 감지한 프레임워크에 맞는 줄을 알려 줍니다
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
go get github.com/ai3inc/redme-shield/go/v6@latest
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v6"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http, Chi
```

`init` 이 하는 일은 세 언어 모두 같습니다. 프레임워크를 감지해 넣을 줄과 위치를 알려 주고(코드를 고치지 않습니다), `.env` 에 `REDME_SHIELD_SEED` 를 쓰고, `--offline` 이 아니면 브라우저를 한 번 열어 페어링한 뒤 키를 `.env` 에 씁니다. 새로 만드는 `.env` 는 소유자만 읽을 수 있게(권한 600) 하고, 이미 있는 `.env` 는 권한과 소유자를 그대로 두며(다른 사용자가 읽을 수 있으면 알려 줍니다) 원래 있던 내용도 그대로 둡니다. 브라우저 페어링을 시작하기 전에 `.env` 에 쓸 수 있는지 먼저 확인하므로, 발급된 키가 쓰기 오류로 사라지지 않습니다. 또한 비밀 값은 화면에 찍지 않고, `.gitignore` 는 고치지 않습니다(`.env` 가 거기 없으면 알려 줍니다).

- `npx redme-shield init` 은 **「redme-shield 를 이 프로젝트에 추가할까요? (Y/n)」** 를 한 번 묻고, 프로젝트가 쓰는 패키지 관리자(npm·pnpm·yarn·bun — lockfile 로 판별)로 지금 실행 중인 CLI 와 정확히 같은 버전을 설치합니다. `--yes` 는 묻지 않고 설치하고, `--no-install` 은 패키지 관리자를 실행하지 않습니다. 터미널이 아니면(CI·파이프) 아무것도 실행하지 않고 명령만 알려 주며, 이전 버전처럼 엔진 파일 사본을 씁니다. **`node_modules` 가 없는 체크아웃에서는 기본 답이 「아니오」입니다.** 패키지 관리자가 프로젝트의 의존성을 전부 설치하고 설치 스크립트를 실행하기 때문입니다. 믿을 수 없는 저장소에서는 `--no-install` 을 쓰세요.
- `--offline` 은 세 언어 모두 네트워크 호출을 전혀 하지 않습니다. (예외는 Node.js 의 `--offline --yes` 하나입니다. 패키지 관리자를 실행하므로 그 레지스트리에 접속합니다.)

> **엔진은 `REDME_SHIELD_*` 를 `.env` 가 아니라 프로세스 환경 변수에서 읽습니다.** 그냥 `node app.js` 로 띄우면 `.env` 가 읽히지 않아 앱은 페어링되지 않은 채 돌고, 시드가 없다고 한 번 알립니다. 파일을 읽게 하세요 — Node.js: `node --env-file=.env app.js`(20.6 이상) 또는 `import 'dotenv/config'`. Next.js 와 NestJS `ConfigModule` 은 `.env` 를 스스로 읽습니다. Python: `uvicorn --env-file .env …` 또는 `load_dotenv()`(둘 다 python-dotenv 필요), 또는 gunicorn 앞에 `set -a; . ./.env; set +a`. Go: `set -a; . ./.env; set +a`, systemd `EnvironmentFile=`, `github.com/joho/godotenv`. 값이 `.env` 에만 있고 환경에는 없으면 `doctor` 가 알려 줍니다.

### 프레임워크에 장착하기

```javascript
// Express / Connect / NestJS(NestFactory.create 뒤) — `(req, res, next)` 방식이면 모두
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

// Next.js(Node.js 런타임: Next 16 의 `proxy.js` 또는 라우트 핸들러): 엔진을 직접 호출합니다.
// Node.js 위의 Hono(@hono/node-server)도 같은 방식이며, `npx redme-shield init` 이 그 코드를 알려 줍니다.
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // 여기서는 소켓 주소를 알 수 없어, 호스팅이 넣어 주는 전달 헤더를 씁니다(아래 2단계에서 구성을 선언하세요)
  const who = shield.resolveClient('', Object.fromEntries(request.headers));
  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1),
    host: request.headers.get('host') || '', clientIp: who.ip, clientScope: who.scope, headers: Object.fromEntries(request.headers) });
  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });
}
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

Node.js 패키지는 **ESM 전용**입니다(`import`; `require()` 는 Node.js 22 부터). 엣지 런타임(Edge 런타임의 Next.js `middleware.js`, Cloudflare Workers, Deno 기반 엣지 함수)은 지원하지 않습니다. 엔진은 Node.js 서버용으로 만들고 시험했습니다. `edge-light` 또는 `workerd` export 조건을 고르는 런타임에서 패키지를 가져오면 대역 모듈이 로드되어 한 줄(`[redme-shield] NOT ACTIVE …`)을 남기고 모든 요청을 통과시킵니다. 실패하지는 않지만 Node.js 런타임으로 옮기기 전에는 아무것도 보호되지 않습니다(그때 `UNSUPPORTED_RUNTIME` 이 `true`).

**Go 모듈 경로.** 모듈은 `github.com/ai3inc/redme-shield/go/v6` 입니다(Go 는 v2 부터 메이저 버전을 경로에 넣어야 하므로 `…/go@v6.x` 는 받을 수 없습니다). 릴리스 태그는 `go/v6.x.y` 입니다. 파일 하나만 복사하는 방식도 그대로 됩니다: `npx redme-shield init --stack go --offline` 이 `internal/redmeshield/redme_shield.go` 를 씁니다.

### 내 컴퓨터에서 확인하기

```bash
npx redme-shield selftest        # 또는: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

엔진 위에서 프로세스 안으로(소켓·네트워크 없음, 앱은 건드리지 않음) 다섯 가지를 보여 줍니다. 탐침은 미끼를 받고, 같은 주소는 그 뒤 거절되고, 일반 클라이언트는 통과하고, 알려진 크롤러에게는 미끼를 주지 않고, 로컬 클라이언트는 결코 거절하지 않습니다.

마지막 항목 때문에 `curl http://localhost:3000/.env` 가 이상해 보입니다. 미끼가 매번 오고 403 은 나오지 않습니다. **루프백·사설 주소는 격리하지 않습니다**(헬스 체크, 내 프록시, 내 컴퓨터를 막지 않으려는 설계). 실행 중인 앱에서 실제 순서를 보려면, 로컬 프록시가 붙였을 헤더에 문서용 주소를 넣어 보내세요.

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200, 카나리가 든 미끼
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 이후 30분 동안 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot 주소: 앱까지 도달(404)
```

요청이 사설 주소(내 컴퓨터)에서 오고, 엔진은 그 주소를 헤더를 덧붙인 프록시로 보기 때문에 가능합니다. 인터넷의 클라이언트는 구성상 허용되지 않는 한 같은 일을 할 수 없습니다(아래 2단계). 페어링된 엔진은 루프백·사설 클라이언트에 대해 아무것도 보고하지 않으므로, 그냥 로컬에서 `curl` 한 것은 콘솔에 나타나지 않습니다(위의 문서용 주소는 다른 탐침과 똑같이 보고됩니다).

### 키를 직접 넣어야 할 때 (서버 · CI · 플랫폼)

브라우저 페어링은 사람이 한 번 해야 합니다. 그 밖의 곳에서는 `init` 이 쓴 세 값(`REDME_SHIELD_URL`·`REDME_SHIELD_KEY_ID`·`REDME_SHIELD_SECRET`)과 `REDME_SHIELD_SEED` 를 플랫폼의 비밀 저장소에 넣으세요(또는 콘솔 [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield) 에서 키를 만듭니다). 이름은 Node.js·Python·Go 가 같습니다. 키가 없으면 오프라인 오픈소스 엔진으로 돌고, 시드가 없으면 카나리가 재시작 뒤에 이어지지 않습니다.

| 어디에 | 어떻게 |
| :--- | :--- |
| **서버의 `.env`** | `init` 이 쓴 파일(권한 600)을 위 방법으로 읽게 합니다. 커밋하지 마세요. |
| **Docker** | `docker run --env-file` 은 따옴표를 **벗기지 않습니다** — `init` 이 쓰는 따옴표 없이 `KEY=value` 로 적거나 `-e KEY` 로 넘기세요. Compose 의 `env_file:` 은 따옴표가 있어도 됩니다. 이미지에 `.env` 를 `COPY` 하지 마세요. |
| **systemd** | 유닛에 `EnvironmentFile=/etc/myapp/redme-shield.env`(root 소유·권한 600). 따옴표가 있어도 됩니다. |
| **Kubernetes** | `Secret` 을 만들어 `envFrom.secretRef` 로 넣습니다. 프록시 구성도 선언하세요(아래 2단계). |
| **Vercel** | Project → Settings → Environment Variables. 엔진은 Node.js 런타임 함수와 라우트 핸들러(Next.js `proxy.js`)에서 돌고, Edge Middleware 에서는 돌지 않습니다. 격리 기억은 함수 인스턴스마다 따로이며, 페어링하면 차단 목록을 서로 공유합니다. |
| **Netlify** | Project configuration → Environment variables. Functions(Node.js)만 지원합니다. Edge Functions 는 Deno 라서 지원하지 않습니다. |
| **Cloudflare Workers / Pages Functions** | **지원하지 않습니다.** Workers 는 `nodejs_compat` 플래그로 Node.js 모듈을 제공할 수 있지만(호환 날짜 2026-08-04 부터 기본으로 켜짐) 이 엔진은 Node.js 서버용입니다. Workers 에서는 패키지가 모든 요청을 통과시키는 대역 모듈을 로드하고 그 사실을 알립니다. Cloudflare 뒤의 원본 서버에서 엔진을 돌리고 Cloudflare 를 프록시로 선언하세요(아래 2단계). |
| **CI** | 저장소·조직 시크릿을 작업의 환경 변수로 노출합니다. `npx redme-shield scan` 과 `doctor --json` 은 환경 변수에서 읽습니다. CI 에서 `init` 은 필요 없습니다. |

```bash
npx redme-shield scan --app my-service     # 워커·컨테이너·CI 용 로컬 런타임 SBOM 및 Dockerfile root 권한 사슬 점검
```

---

## 왜 Redme Shield인가?

- **매일 쏟아지는 0-Day 의존성 취약점:** 수백 개 오픈소스 패키지에서 취약점이 매일 새로 발견되기 때문에 패치만으로는 항상 시차가 생깁니다.
- **정적 WAF는 해킹 AI의 훈련장:** 자율형 LLM 스캐너는 10,000개 이상의 주거용 프록시 IP를 매 요청마다 회전하며 `403` 응답을 힌트 삼아 페이로드를 변형합니다.
- **정찰을 일찍 감지하고 이후 요청을 차단:** `redme-shield`는 흔히 쓰이는 스캐너 단어 목록에 들어 있는 경로 33개(`/.env`, `/.git/config`, `/.aws/credentials`, `/id_rsa`, `/backup.sql` 등)를 인메모리에서 지켜봅니다. 첫 요청에는 서명된 카나리가 든 미끼를 돌려주고(33개 중 29개는 해당 파일의 문법을 따르고, SSH 키와 `.htpasswd` 경로는 짧은 텍스트로 답합니다), 이후 그 클라이언트의 요청은 거절하며, 카나리가 헤더·쿠키·Basic 인증·쿼리·경로로 돌아오면 탐지합니다(요청 본문은 읽지 않습니다). 정상 사용자를 막지 않도록 [보호 장치](#운영-환경에서-안전하게-쓰기)가 들어 있습니다. 이 경로들을 한 번도 건드리지 않는 스캐너는 오픈소스 엔진 단독으로는 감지하지 못합니다.

<p align="center">
  <img src="../assets/how-it-works.png" alt="동작 방식: /.env 를 요청한 스캐너는 카나리가 든 미끼(200)를 받고 이후 30분 동안 403, 그 밖의 요청은 그대로 앱에 도달" width="100%" />
</p>

### MIT 오픈소스 기본 제공 기능

- **무의존성 네이티브 런타임:** Node.js, Python(ASGI/WSGI), Go(`net/http`) 100% 표준 라이브러리 구현.
- **Mirage HTTP 200 미끼:** 알려진 탐침 경로에는 서명된 카나리가 든 미끼를 한 번 돌려주고(33개 중 29개는 dotenv, git config, AWS INI, Docker `auths`, SQL 덤프, Spring `env` 등 해당 파일 형식의 문법을 따릅니다), 그 클라이언트의 이후 요청은 격리 기간 동안 거절합니다.
- **주소를 바꿔도 따라가는 카나리 추적:** 카나리는 설치별 시드(`REDME_SHIELD_SEED`)에서 유도한 키로 HMAC 서명됩니다. 그래서 모든 워커와 인스턴스가, 재시작 뒤에도, 카나리가 요청의 헤더나 URL 에 실려 돌아오면(Bearer·Basic 인증, 쿠키, 임의의 헤더, 쿼리, 경로) 알아봅니다. 요청 본문(JSON·폼)은 엔진이 읽지 않으므로 보지 못합니다. 도구가 자격 증명 헤더에 실어 재사용하면 격리합니다. URL·그 밖의 헤더·브라우저 요청으로 들어온 카나리는 그 요청만 거절하고 보고(`canary_seen`)하며 아무도 격리하지 않습니다. 다른 사이트의 페이지가 방문자의 브라우저로 그런 요청을 보내게 할 수 있기 때문입니다. 쿠키에 든 카나리는 보고만 합니다.
- **알려진 크롤러는 통과:** 검색엔진·링크 미리보기·AI 크롤러를 출발 주소(운영사가 공개한 대역, 선택 시 역방향 DNS 확인)로 알아보고, 거절·격리하거나 미끼를 주지 않습니다. 크롤러 `User-Agent` 만으로는 아무 혜택이 없습니다. [자세한 내용과 한계](#4-검색엔진링크-미리보기ai-크롤러는-통과시킵니다).
- **엄격한 Fail-Open & Anti-SPOF:** 정상 트래픽 오버헤드는 µs 수준([실측](#실측-오버헤드)), 내부망/루프백 IP 구조적 면역, 예외 발생 시 즉시 본 앱으로 통과.
- **로컬 런타임 SBOM & root 사슬 점검:** `npx redme-shield scan`으로 lockfile 의존성과 Dockerfile `UID 0` 실행 사슬을 로컬에서 점검합니다.

---

## 운영 환경에서 안전하게 쓰기

<p align="center">
  <img src="../assets/fact-zero-refused.png" alt="브라우저·모니터·웹훅의 일반 요청 20만 건 중 거절 0 — node bench/facts.mjs 로 재현" width="100%" />
</p>

정상 고객을 막는 방어 도구는 결국 삭제됩니다. 아래 기능은 그런 일이 생기지 않게 하려고 넣었습니다.

**먼저 설치 시드를 주세요.** `npx redme-shield init` 이 `.env` 에 `REDME_SHIELD_SEED` 를 써 줍니다(직접 정해도 됩니다: 32자 이상의 무작위 문자열, 모든 인스턴스에 같은 값). 그러면 카나리가 재시작 뒤에도 유효하고 모든 워커가 알아봅니다. 시드가 없으면 카나리는 프로세스 하나에 묶이고, 엔진이 시작할 때 한 번 알려 줍니다. 시드를 바꾸면 그전에 나간 카나리는 모두 무효가 되므로 모든 인스턴스에서 한꺼번에 바꾸세요. 시드는 로그나 보고에 나오지 않습니다.

### 1. 관찰 → 집행 → 한 줄 롤백

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 차단·기만 없이 집계만 합니다
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // 이 경로의 접근 제어는 직접 걸어 주세요
```

`stats().observe` 에서 「집행했다면 막았을 요청」을 규칙별 건수, 상위 경로, 세션 쿠키·인증 정보를 가진 요청의 비율(정상 사용자일 가능성을 보는 휴리스틱)로 확인할 수 있습니다. 결과가 납득되면 두 변수를 지우면 됩니다. 집행 후 문제가 생기면 아래 한 줄로 되돌립니다.

```bash
REDME_SHIELD_MODE=observe      # 집계는 계속, 차단만 중지
REDME_SHIELD_DISABLED=1        # 비상 스위치: 규칙·네트워크 없이 전부 통과
```

### 2. 프록시 구성 알려 주기

클라이언트 IP는 그 값을 전달한 홉을 믿을 수 있을 때만 믿을 수 있습니다. 아무 설정이 없으면 직접 접속은 소켓 주소를 쓰고, 사설 대역 peer(자사 프록시) 뒤에서는 `X-Forwarded-For` 의 맨 오른쪽 항목 — 그 프록시가 덧붙인 값 — 을 씁니다. 그보다 왼쪽 값은 남이 쓴 것이므로 「주장」으로만 취급합니다. 격리 범위를 전달된 클라이언트 한 명으로 좁히는 데는 쓰지만(공유 프록시·CDN 엣지를 거친 탐침 때문에 그 뒤의 사용자 전원이 막히지 않도록), 신원으로 믿지도, 허용 목록에 대조하지도, 그 값만으로 격리하지도 않습니다.

**기본값의 알려진 한계.** 선언되지 않은 CDN 엣지와 헤더를 위조한 클라이언트는 구분할 수 없으므로, 탐침자는 위조한 `X-Forwarded-For` 항목을 붙여 **로컬 격리**를 피할 수 있습니다. nginx/ALB 1단 뒤에서도 그렇고, 첫 탐침에만 붙여도 그렇습니다. 미끼·카나리 탐지·연동 차단 목록은 그대로 동작하며 피할 수 있는 것은 30분 로컬 차단뿐입니다. **앱 앞에 프록시가 정확히 1단이고 그 앞에 CDN 이나 다른 프록시가 없다면 `REDME_SHIELD_TRUST_PROXY_HOPS=1` 을 설정하세요.** 이 틈이 닫히고 6.0 과 같은 동작이 됩니다. 실행 중인 앱은 10분 이상에 걸쳐 단일 홉으로 여러 클라이언트를 보았고 CDN 의 흔적이 없을 때 `proxy_hint` 를 한 번 남깁니다. CDN 헤더가 보이면 대신 `cdn_hint` 를 남기며, 이때는 hops 를 1 로 두지 말고 아래 표대로 CDN 을 선언해야 합니다.

**자사 프록시가 2단 이상 이어진 구성**(로드밸런서 뒤 인그레스, CDN 없음): 설정이 없으면 맨 오른쪽 항목이 사설 주소라 IP 격리가 동작하지 않습니다(연동 차단 목록은 전달된 주소로 계속 대조합니다). `REDME_SHIELD_TRUSTED_PROXIES=private` 를 선언하세요. 단, 그 프록시들이 각자 자기가 본 주소를 덧붙이고 첫 프록시가 실제 클라이언트 주소를 볼 때만입니다. 앞단에서 출발지 주소가 바뀌면(SNAT, 도커 브리지, `externalTrafficPolicy: Cluster` 인 Kubernetes 서비스) 왼쪽 항목은 클라이언트가 쓴 값이므로 선언하면 안 됩니다.

**헤더를 쓰는 주체가 없는 구성(NAT 이나 4계층 로드밸런서뿐인 경우).** 앞단에 HTTP 프록시가 없는데도 peer 주소가 사설 주소가 되는 구성이 있습니다. `externalTrafficPolicy: Cluster` 인 `LoadBalancer` 타입 Kubernetes `Service`, 도커 포트 게시, 출발지 주소를 바꾸는 NAT 게이트웨이나 TCP 전용 로드밸런서 등입니다. 이때 앱은 사설 peer 를 보고, 항목이 하나뿐인 `X-Forwarded-For` 는 *클라이언트*가 쓴 값입니다. 아무것도 선언하지 않으면 엔진이 그 항목을 클라이언트 주소로 받아들이므로, 인터넷의 누구든 `X-Forwarded-For: 66.249.66.1` 한 줄로 Googlebot 이 되어 모든 규칙을 통과하고 격리되지 않습니다. 프록시 대역 없이 클라이언트 IP 헤더만 선언한 구성도 같은 위험이 있습니다. 사실대로 선언하세요. 헤더를 쓰는 HTTP 프록시가 없다면 헤더를 무시합니다: 코드에서 `trustProxy: false`(Python `trust_proxy=False`, Go `NoTrustProxy: true`. 환경 변수는 없습니다). 또는 실제 출발지 주소가 보존되게 하세요(Kubernetes 는 `externalTrafficPolicy: Local`). 헤더를 쓰는 프록시가 있다면 그 프록시를 선언하고(`REDME_SHIELD_TRUST_PROXY_HOPS=1`, 또는 `REDME_SHIELD_TRUSTED_PROXIES=<그 주소>`) 앱에는 그 프록시만 닿게 하세요.

**원본 서버를 잠그고, 프록시가 헤더를 쓰게 하세요.** 어떤 구성이든 원본에는 CDN·프록시만 닿게 하십시오(방화벽·보안 그룹). 프록시 대역 없이 클라이언트 IP 헤더만 선언한 구성과 `REDME_SHIELD_TRUST_PROXY_HOPS` 2 이상은 앱 앞 프록시에 접속할 수 있는 누구든 신뢰합니다. 그 프록시에 직접 닿는 사람은 임의의 주소를 클라이언트로 내세워 격리시킬 수 있습니다(두 설정 모두 엔진이 시작할 때 한 번 경고합니다). 대역을 선언하면 그 대역을 거쳐 온 요청의 헤더만 받습니다. 앱 앞 프록시는 `X-Forwarded-For` 를 덧붙이거나 덮어써야 합니다(nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). 클라이언트가 보낸 헤더를 그대로 넘기는 프록시 뒤에서는 누구나 임의의 주소를 내세울 수 있습니다.

구성을 선언하면 주소 단위로 엄격하게 격리합니다.

| 앱 앞단 | 설정 |
| :--- | :--- |
| 없음(클라이언트가 직접 접속) | 설정 없음 |
| NAT 이나 4계층 로드밸런서뿐(헤더를 쓰는 주체 없음: Kubernetes `externalTrafficPolicy: Cluster`, 도커 포트 게시) | 코드에서 `trustProxy: false`(Python `trust_proxy=False`, Go `NoTrustProxy: true`) |
| `X-Forwarded-For` 를 덧붙이는 프록시·로드밸런서 1대(nginx, AWS ALB, Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 각자 본 주소를 덧붙이는 사설 프록시 2단 이상, CDN·NAT 없음 | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare → 앱 | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips 의 대역>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → 로드밸런서 → 앱 | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare 대역>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| 클라이언트 IP 헤더를 하나 넘겨 주는 플랫폼(헤더 이름은 플랫폼 문서 참조) | `REDME_SHIELD_CLIENT_IP_HEADER=<해당 헤더>` |

코드 옵션(`trustedProxies`, `clientIpHeader`, `trustProxyHops`)으로도 같은 설정을 할 수 있습니다. 선언하지 않은 프록시가 보이면 경고를 한 번 남깁니다.

### 3. 엉뚱한 사용자를 막지 않기

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 검증된 로그인·유료 사용자: 차단 대신 알림
  allowPaths: ['/webhooks/', '/healthz'],                // 결제 웹훅, 헬스 체크: 모든 규칙 제외
  allowIps: ['203.0.113.0/24'],                          // 사무실, 모니터링, 자체 스캐너(아래 주의 참조)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` 는 엔진이 확정한 주소에만 대조합니다** — 소켓 주소, 또는 자사 프록시 홉이 증명한 주소입니다. 전달 헤더에 적혀 있을 뿐인 주소는 허용하지 않습니다(그러지 않으면 위조 헤더 한 줄로 모든 규칙이 꺼집니다). CDN 뒤라면 구성을 선언해야(2번) 허용 목록이 그 클라이언트에 적용됩니다.

```python
def verified_user(scope):  # ASGI scope (WSGI: environ)
    return bool((scope.get("session") or {}).get("user_id"))

shield = Shield.from_env(is_protected=verified_user, allow_paths=["/webhooks/", "/healthz"])
app.add_middleware(ShieldMiddleware, shield=shield)
```

```go
sh := redmeshield.NewWithOptions(redmeshield.Options{
    IsProtected: func(r *http.Request) bool { return verifiedUserID(r) != "" },
    AllowPaths:  []string{"/webhooks/", "/healthz"},
})
```

**`isProtected` 는 반드시 검증된 신원으로 판단해야 합니다.** 세션·인증 미들웨어 뒤에 장착하거나 훅 안에서 세션을 검증하세요. 쿠키나 헤더가 「있는지」만 보면 공격자도 그 조건을 만족시켜 차단을 끌 수 있습니다. 훅은 규칙이 실제로 동작하려는 순간에만 호출되므로 평소 요청에는 비용이 없습니다.

따로 설정하지 않아도 적용되는 한계: 격리는 주소 단위·메모리 보관·기본 30분이고, 사설 대역과 /20 보다 넓은 대역은 차단하지 않습니다. 차단 응답은 평범한 `403 Forbidden`(`text/plain`, `blockResponse` 로 변경 가능)이며 사유를 알려 주지 않습니다. 클라우드가 내려보낸 규칙 중 일반 트래픽까지 걸릴 만큼 넓은 것은 로컬에서 버립니다. 클라우드가 느리거나 끊기거나 속도 제한을 걸어도 로컬 규칙은 그대로 집행되고, 그 상태는 `onEvent` 로 앱에 알려 줍니다. 알아 둘 한계가 하나 있습니다. 격리는 주소 단위라서, 공유 주소(사무실 NAT, 통신사 NAT) 뒤의 한 사람이 미끼를 건드리면 그 주소의 모든 사용자가 격리 기간 동안 거절됩니다. `quarantineScope: 'ip+ua'` 와 `quarantineEscalate: true` 로 완화할 수 있지만 그만큼 회피하기 쉬워집니다.

오픈소스 엔진이 보지 못하는 것(실측 기준):

- **33개 경로를 피해 가는 스캔.** 이 경로들은 파일 위주의 단어 목록(SecLists `quickhits`·`common`, dirsearch)에 있는 것입니다. 디렉터리 이름만 든 단어 목록과 API 경로 단어 목록에는 하나도 없습니다.
- **링크만 따라가는 크롤러, 그리고 느린 추측.** 한 주소에서 분당 404 응답 120건 미만으로 진행하는 탐색은 보지 못합니다.
- **템플릿 스캐너는 기본 설정에서 늦게 막힙니다.** 실측에서 한 스캐너는 첫 미끼 경로에 닿기 전까지 약 1,700건을 보냈습니다. 관찰만 하는 신호를 집행으로 켜면 훨씬 일찍 막습니다: `scannerUa: 'block'` 은 공개 도구의 기본 User-Agent 를 거절하고, `burst: 'quarantine'` 은 1분에 404 응답 120건을 낸 주소를 격리합니다. 둘은 따로 판단하세요. `burst: 'quarantine'` 은 404 를 많이 내는 정상 사용자도 격리할 수 있습니다.
- **격리는 프로세스마다 따로입니다.** 워커가 여럿이면 각자 목록을 갖기 때문에, 격리된 주소는 그 탐침을 본 워커에서만 거절됩니다. 시드는 모든 워커가 카나리를 알아보게 할 뿐 격리 목록을 공유하지는 않습니다(목록 공유는 연동 기능입니다).
- **요청 본문 안의 카나리.**

### 4. 검색엔진·링크 미리보기·AI 크롤러는 통과시킵니다

<p align="center">
  <img src="../assets/fact-crawlers-pass.png" alt="알려진 크롤러 주소 177개 중 177개 통과. 크롤러는 User-Agent 가 아니라 주소로 식별 — node bench/facts.mjs 로 재현" width="100%" />
</p>

알려진 크롤러의 요청은 어떤 경로를 요청하든, 연동된 차단 목록에 주소가 올라 있어도 거절·격리되거나 미끼 응답을 받지 않습니다. 대신 적용됐을 규칙이 보고되고(`onEvent` → `crawler_pass`, `stats().crawlers`) 요청은 애플리케이션으로 넘어갑니다.

**크롤러는 `User-Agent` 가 아니라 출발 주소로만 알아봅니다.** Google 이 공개한 대역 밖에서 `Googlebot` 이라고 자칭하는 요청은 아무 혜택도 받지 않습니다. 엔진에는 각 운영사가 공개한 대역의 스냅샷(`CRAWLER_SNAPSHOT`, `npx redme-shield crawlers` 로 확인)이 들어 있습니다.

| id | 크롤러 | 운영사가 대역을 공개하는 곳 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot 등 Google 일반 크롤러 | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot 등 Google 특수 크롤러 | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Google 이 사용자 요청으로 실행하는 fetcher. [Google 의 목록](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)에는 Site Verifier, Feedfetcher, 링크 미리보기뿐 아니라 Google Apps Script(`UrlFetchApp`), Cloud Tasks, Pub/Sub push 도 있습니다. 대상·헤더·본문을 사용자가 정하는 HTTP 클라이언트입니다(이 중 무엇이 공개 대역에서 나오는지는 Google 이 밝히지 않았습니다) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google 의 사용자 트리거 에이전트 | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI 크롤러와 ChatGPT 의 사용자 요청 fetch(`chatgpt-user` 는 GPT Actions, 즉 커스텀 GPT 가 외부 API 로 보내는 HTTP 호출도 포함) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot, Claude-SearchBot, Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot 과 Perplexity 의 사용자 요청 fetch | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `meta` | facebookexternalhit, meta-externalagent 등 Meta 크롤러(Facebook·Instagram·Threads 링크 미리보기) | 목록 파일 없음. Meta 의 [크롤러 문서](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)는 주소로 허용하라고만 하고 주소를 적어 두지 않았습니다. 그래서 스냅샷에는 Meta 가 공개 라우팅 레지스트리에 직접 관리하는 자기 네트워크(AS32934)의 경로 객체를 담았고, 각 블록의 보유 기관을 지역 레지스트리 기록과 대조했습니다. 스냅샷 전용 — `crawlers update` 로 갱신되지 않습니다. |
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

**최신 대역 받기는 옵트인입니다.** 엔진은 스스로 어디에도 접속하지 않습니다. 스냅샷보다 새 대역이 필요하면 `npx redme-shield crawlers update` 를 실행하세요(예: 예약 작업). 위 목록을 내려받아(고정된 `https` 주소, 리다이렉트 없음, 목록당 1 MB·5초) `redme-shield-crawlers.json` 을 쓰고, 엔진을 `REDME_SHIELD_CRAWLERS_FILE=<그 파일>` 로 시작하면 됩니다. 코드에서는 `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`, `RefreshCrawlerRanges(ctx)`). 받지 못했거나, 공인 대역이 아닌 항목이 섞였거나, 사용 중인 목록의 절반보다 짧거나 3배보다 긴 목록은 받아들이지 않습니다. 사용 중인 목록이 덮는 주소 공간의 3배를 넘는 목록(단, 목록은 언제나 128항목·IPv4 16,384개까지는 받아들이므로 작은 운영사가 새 /19 를 공개해도 됩니다), 한 운영사가 2,097,152개를 넘는 IPv4 주소(전체 주소 공간의 약 0.05%)를 덮는 목록, 모든 운영사를 합쳐 4,194,304개를 넘는 목록도 마찬가지입니다. 출처가 갑자기 /12 블록 수천 개를 공개하더라도 인터넷 대부분이 「크롤러」가 되지는 않습니다. 항목은 적힌 그대로 세므로 겹치는 항목은 더 크게 계산될 뿐 작게 계산되지 않습니다. 사용 중인 대역은 그대로 두고 사유를 돌려주며(`crawlers_update_kept` 로 한 번 기록도 남깁니다), `crawlers update` 도 같은 검사를 거쳐 엔진이 받아들일 목록만 파일에 씁니다. 받아들였지만 절반 넘게 늘어난 목록은 기록됩니다(`crawlers_list_grew`). 운영사가 정말 이 한도를 넘겨 커졌다면 `allowCrawlerCidrs` 로 새 대역을 직접 추가하세요.

**도메인으로 크롤러 허용하기(옵트인).** 대역을 공개하지 않고 DNS 확인을 안내하는 운영사가 있습니다. 주소의 이름을 조회하고(역방향 DNS), 그 이름이 운영사 도메인 아래일 때만 인정한 뒤, 그 이름을 다시 조회해 같은 주소로 돌아올 때만 받아들이는 방식입니다. `crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)를 켜면 엔진이 아래 접미사와 직접 추가한 도메인에 대해 이 확인을 수행합니다.

| 받아들이는 역방향 이름 | id | 근거 문서 |
| :--- | :--- | :--- |
| `googlebot.com` 아래 모든 이름(`crawl-<주소>.googlebot.com`, `geo-crawl-<주소>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): 일반 크롤러의 역방향 DNS 마스크 |
| `google-proxy-<주소>.google.com` | `google-fetchers` | Google: 사용자 트리거 fetcher 의 마스크(함께 적힌 `gae.googleusercontent.com` 이름은 Google Cloud 의 고객 코드라 받지 않습니다) |
| `rate-limited-proxy-<주소>.google.com` | `google-special` | Google: 특수 크롤러의 마스크 |
| `search.msn.com` 아래 모든 이름 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): 이름이 `search.msn.com` 으로 끝나야 함 |
| `applebot.apple.com` 아래 모든 이름 | `applebot` | [Apple](https://support.apple.com/en-us/119829): 역방향 DNS 가 `*.applebot.apple.com` 도메인 |
| `web.naver.com` 아래 모든 이름 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) 는 「`.naver.com` 으로 끝나는지」를 안내하고 `crawl.125-209-235-169.web.naver.com` 을 예로 듭니다. 규칙은 그 예시의 `web.naver.com` 이름으로 좁혔습니다 |
| `yandex.ru`, `yandex.net`, `yandex.com` 아래 모든 이름 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): 「names ending in yandex.ru, yandex.net or yandex.com」 |

Google 은 `google.com` 이름을 두 가지 형태로만 문서화했고, 받아들이는 것도 그 둘뿐입니다. `google.com` 바로 아래 라벨 하나가 `google-proxy-` 또는 `rate-limited-proxy-` 로 시작하고 주소(숫자, `a`–`f`, `-`)가 이어지는 형태입니다. `mail-sor-f41.google.com`, `ns1.google.com` 등 그 밖의 `google.com` 이름은 크롤러가 아닙니다. 각 규칙은 같은 운영사 대역 목록의 id 를 가지므로, `excludeCrawlers: ['google-fetchers']` 는 그 운영사의 대역과 `google-proxy-*` 이름을 *함께* 끕니다(`google-special` 도 같습니다. `naver`·`yandex` 는 이 패키지에 내장한 대역 목록이 없어 그 id 가 이름 규칙만 끕니다). Yandex 는 접미사만 문서화했으므로 **그 아래의 모든 호스트(네임서버·메일 서버 포함)가 확인을 통과합니다.** Naver 의 다른 로봇(Ads-Naver, Blueno)은 좁힌 `web.naver.com` 규칙에 포함되지 않으니 필요하면 `allowCrawlerCidrs` 로 주소를 추가하세요.

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // 도메인을 지정하면 DNS 확인이 켜집니다
```

**역방향 조회에서 복사한 이름이 아니라 직접 관리하는 도메인을 지정하세요.** 이 확인은 이름과 주소가 짝임을 증명할 뿐이므로, 이름만큼의 가치만 있습니다. 이름은 접미사로 대조하며, `allowCrawlerDomains` 는 아래 중 하나이거나 그 아래에 있는 도메인을 거부합니다. 거부하면 항목과 사유를 담은 `crawler_domain_refused` 경고를 남기고(설정 오류입니다. `npx redme-shield doctor` 도 알립니다), 거부된 항목만으로는 조회가 켜지지 않습니다.

| 거부 대상 | 이유 | 예 |
| :--- | :--- | :--- |
| 클라우드·서버 호스트가 모든 고객에게 주는 이름 | 사업자가 역방향 이름과 그것을 확인해 주는 정방향 레코드를 함께 만들어 줍니다 | `amazonaws.com`(EC2: `ec2-….compute-1.amazonaws.com`), `googleusercontent.com`(`bc.`·`gae.` 포함), `azure.com`, `cloudapp.net`, `linode.com`, `linodeusercontent.com`, `vultr.com`, `vultrusercontent.com`, `ovh.net`, `your-server.de`(Hetzner), `oraclecloud.com`, `hwclouds-dns.com`, `contaboserver.net`, `scw.cloud`, `1e100.net`, `compute.internal` … |
| CDN 엣지 | 엣지가 어느 고객을 위해서든 오리진에서 가져옵니다 | `cloudfront.net`, `akamaitechnologies.com`, `fastly.net`, `cloudflare.com` … |
| 동적 DNS·와일드카드 주소 서비스 | 누구나 이름을 등록해 아무 주소로나 연결할 수 있습니다 | `duckdns.org`, `no-ip.com`, `ddns.net`, `nip.io`, `sslip.io` … |
| 공개 접미사 | 서로 무관한 사이트들이 공유합니다 | 라벨 하나(`com`), `co.uk`, `com.au`, `or.kr`, `uk.com` …(Public Suffix List 자체는 싣지 않습니다. 국가 코드 아래의 두 라벨 도메인은 첫 라벨이 `co`·`com`·`net`·`org`·`gov`·`edu`·`ac`·`mil` 이거나 그 국가 레지스트리의 2단계 라벨(`or.kr`·`ne.jp`·`me.uk`·`gob.mx` …)일 때 거부합니다. 같은 글자라도 다른 국가 코드 아래(`hs.fi`·`ad.nl`·`go.co`)에서는 일반 도메인이므로 받아들입니다) |
| IP 주소에서 만든 이름 | 주소마다 하나씩인 이름은 크롤러가 아니라 서버를 가리킵니다 | `ec2-13-124-0-10.…`, `ip-51-77-1.eu`, `static.1.1.216.95.…` |
| `google.com` 과 그 아래 | 위의 두 호스트 이름 형태만 Google 의 크롤러입니다 | `google.com`, `mail.google.com` |

전체 목록은 [tools/gen_crawlers.py](../tools/gen_crawlers.py) 의 `RENTED_PTR` 이며 세 엔진이 한 목록을 씁니다. 모든 사업자를 담은 것은 아니므로, 목록에 없는 유효한 도메인은 적은 그대로 받아들입니다. 사업자의 도메인이나, 소유하지 않은 도메인의 역방향 조회 이름이 아니라 직접 소유한 도메인을 적으세요.

조회가 요청을 지연시키는 일은 없습니다. 공개 대역에 없는 주소에 규칙이 처음 적용되려는 순간 백그라운드에서 시작되며, 그 첫 요청은 평소 규칙대로 처리됩니다. 답이 오면 그 주소는 통과하고 그 사이 받은 격리는 해제됩니다(`crawler_verified`). 결과는 캐시되고(확인되면 하루, 아니면 1시간, 시간 초과·리졸버 오류는 5분), 확인 한 건의 시한은 300 ms(`crawlerDnsTimeoutMs`), 동시에 최대 8건, 초당 약 10건까지만 시작합니다. 확인되지 않은 주소는 그냥 크롤러가 아닐 뿐이며 평소 규칙이 적용됩니다(더 엄격해지지 않습니다). Node.js 와 Go 는 시한에 조회를 취소합니다. Python 의 시스템 리졸버는 중단할 수 없어 시한을 답에 적용하고(늦게 온 답은 실패로 처리), 조회는 리졸버가 포기할 때까지(보통 5초) 자리를 잡고 있습니다. 응답이 느린 역방향 영역 하나가 여덟 자리를 모두 차지하지 못하도록, 한 /24(IPv4) 또는 /48(IPv6)에는 동시에 최대 두 건만 조회합니다. 허용 시간을 넘긴 조회(어차피 답을 버립니다)는 여덟 자리에서 빼고, 그 /24·/48 은 5분 동안 새로 조회하지 않으며, 그렇게 리졸버를 기다리는 조회는 최대 24건으로 제한합니다 — 느린 영역이 여러 블록에 흩어져 있어도 다른 크롤러의 확인이 멈추지 않습니다.

이 기능이 하지 않는 것:

- **Slack 은 알아볼 수 없습니다.** Slack 은 링크 미리보기 로봇의 `User-Agent` 만 문서화했습니다([api.slack.com/robots](https://api.slack.com/robots)). 대역도 DNS 확인 방법도 없습니다. 그래서 `slack.com` 을 크롤러 도메인으로 넣어도 확인되는 것이 없고, Slack 의 주소가 Slack 이름을 갖는지 클라우드 사업자 이름을 갖는지는 공개 자료로 확인하지 못했습니다. Slackbot 은 다른 클라이언트와 똑같이 처리됩니다(미끼 경로를 요청하거나 격리·차단 목록 주소에서 올 때만 영향이 있습니다). Discord 는 대역을 공개합니다(위 표).
- **임대 서버의 역방향 이름은 받지 않습니다**(위 표 참조). Google Cloud 에서 고객 코드가 실행하는 fetcher 목록(`user-triggered-fetchers.json`, 이름 `*.gae.googleusercontent.com`)은 일부러 스냅샷에 넣지 않았습니다. Baidu 도 DNS 확인을 안내하지만 시험한 Baiduspider 이름에 정방향 레코드가 없어 기본 목록에 넣지 않았습니다.
- **누군가 크롤러에게 시킨 fetch 도 통과하며, 그중에는 범용 HTTP 클라이언트도 있습니다.** 링크 미리보기, `chatgpt-user`, `perplexity-user`, `google-fetchers`, `google-agents` 는 사람이 요청해서 URL 을 가져오며, 누구나 요청할 수 있습니다. 페이지 fetcher 이상인 것도 있습니다. Google 의 사용자 트리거 fetcher 목록에는 Google Apps Script(`UrlFetchApp`), Cloud Tasks, Pub/Sub push 가 있고, OpenAI 의 `ChatGPT-User` 에는 GPT Actions 가 포함됩니다. 대상·헤더·본문을 사용자가 정하는 클라이언트입니다. 이를 거친 탐침은 미끼 대신 애플리케이션에 도달합니다(`crawler_pass` 로는 보고됩니다). **기본으로 포함하는 이유:** 빼면 누구에게나 더 싼 공격 수단을 줍니다. 이 서비스들에 여러분 사이트의 `/.env` 를 가져오게 시키면 그 공유 주소가 30분간 격리되고, 그 서비스로 여러분 사이트에 오는 다른 모든 사용자가 막힙니다. 통과시키는 대가는 이 요청들이 쉴드 없는 애플리케이션과 같은 응답을 받는다는 것뿐이며, 미끼 경로 33개는 어차피 공개되어 있습니다. 애플리케이션이 이런 요청을 신뢰된 입력으로 다룬다면 그 운영사를 빼세요: `excludeCrawlers: ['chatgpt-user']`(또는 `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`). 크롤러 주소에서 재사용된 카나리도 통과시키되 매번 보고합니다 — 이 보고는 경보로 다루세요.
- **엔진이 보증할 수 있는 주소여야 합니다** — `allowIps` 와 같은 규칙입니다. 토폴로지를 선언하지 않은 CDN·프록시 뒤에서는(2단계) 크롤러 주소가 헤더 속 주장일 뿐이라 인정되지 않습니다. 헤더를 쓰는 HTTP 프록시가 없는데 앱이 사설 peer 주소를 보는 구성(NAT, 4계층 로드밸런서, Kubernetes `externalTrafficPolicy: Cluster`. 2단계의 「헤더를 쓰는 주체가 없는 구성」 참조)이나, 앱이 사설망에 있으면서 클라이언트가 직접 닿을 수 있는 구성에서는, 위조한 `X-Forwarded-For: 66.249.66.1` 한 줄로 누구나 Googlebot 이 됩니다. 토폴로지를 선언하고 프록시만 오리진에 닿게 하세요.
- **스냅샷은 낡습니다.** `npx redme-shield doctor` 가 180일을 넘으면 경고합니다. 그 뒤 새 주소로 옮긴 크롤러는 갱신할 때까지 일반 클라이언트로 처리됩니다.

### 5. 한 번에 점검하기

```bash
npx redme-shield doctor          # CI 에서는 --json, 읽기 전용 네트워크 확인을 건너뛰려면 --offline
```

같은 명령이 Python(`python -m redme_shield doctor`)과 Go(`go run …/cmd/redme-shield@latest doctor`)에도 있고, 각자 자기 엔진을 잽니다. 키가 `.env` 에만 있고 환경 변수에는 없는 경우도 알려 줍니다(파일을 읽게 하는 방법과 함께).

**서명된 규칙 갱신.** 엔진이 확인하는 응답 서명은 한 가지입니다: 페어링 비밀로 만든 응답 HMAC(`x-shield-resp-sig` 헤더). 규칙 갱신이 이 헤더 없이 오면 `doctor` 가 그렇게 알려 주고(다른 서명 헤더가 보이면 그 이름도 알려 주지만, 이번 릴리스는 그것을 검증하지 않습니다), 이때 무결성은 TLS 와 서명된 요청에 기대게 됩니다. `REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` 은 이 헤더가 없는 갱신을 모두 거부합니다 — 헤더를 보내지 않는 서버라면 규칙 갱신이 하나도 적용되지 않습니다(로컬 규칙은 계속 집행되고 엔진은 `unsigned_lists` 를 남깁니다). `doctor` 가 유효한 응답 서명을 보고할 때만 켜세요.

설치된 엔진 버전과 무결성, `.env` 권한, 프록시 설정(추가할 줄 포함), 시계 오차, 규칙 서버 도달 여부, 동작 자가 시험, 해당 장비에서 잰 오버헤드를 텍스트로 보여 줍니다. 비밀 값은 출력하지 않고, 포트를 열지 않으며, 텔레메트리를 보내지 않습니다. QA 트래픽은 `REDME_SHIELD_TEST_TOKEN` 을 설정한 뒤 `x-redme-shield-test: <토큰>` 헤더를 붙이면, 규칙은 평소대로 응답하되 격리·통계·보고에서 빠집니다.

### 실측 오버헤드

<p align="center">
  <img src="../assets/fact-overhead.png" alt="요청당 추가 비용 약 1 µs(프로세스 내 실측): Go 0.81 µs, Node.js 1.24 µs, Python 8.98 µs" width="100%" />
</p>

6.2.0 의 일반 요청 비용은 6.1.0 과 같습니다(크롤러 표는 규칙이 적용되려는 순간에만 조회). 8 vCPU Linux 한 대에서 두 버전을 번갈아 3회 측정(p50 (p99) µs, Go 는 평균 µs): 일반 요청 Node.js 1.23 (1.56) → **1.24 (1.60)**, Python 8.81 (16.7) → **8.98 (17.5)**, Go 0.82 → **0.81**; 격리된 주소의 요청 1.21 → **1.44**, 9.77 → **10.3**, 1.25 → **1.26**(거절 전에 크롤러 표를 확인); 새 미끼 적중 19.4 → **20.9**, 49.1 → **52.4**, 8.48 → **8.65**; 크롤러 주소가 미끼 경로를 요청(통과)하면 **1.99**, **10.9**, **1.13**. 아래 표는 다른 장비에서 잰 6.0.4 → 6.1.0 비교입니다. 위 그림의 동작 수치(일반 요청 거절 수, 크롤러 주소 통과 수)는 `node bench/facts.mjs` 로 재현됩니다.

미들웨어가 요청 하나에 더하는 시간입니다. 프로세스 안에서 측정했습니다(네트워크 제외, Linux x86-64 클라우드 인스턴스 4 vCPU, Node.js 22.24 · Python 3.11.2(WSGI 미들웨어) · Go 1.22.10, 2회 중 좋은 값).

| 요청 (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 평균 µs |
| :--- | :---: | :---: | :---: |
| 일반 요청 | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 일반 요청, 주소 50,000개 + 대역 10,000개 적재 | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| 프록시 뒤(`X-Forwarded-For` 2개 항목) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8KB `User-Agent` + 8KB 쿼리, 목록 적재 | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 새 주소의 미끼 경로 요청(폭주) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| 격리된 주소의 요청 | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

6.0.4 보다 느려진 곳은 Node.js 의 두 경로입니다: 프록시 뒤(+0.16µs — 전달된 주소를 하나 더 살펴보기 때문이며, 이 덕분에 공유 프록시가 통째로 격리되지 않습니다)와 격리된 주소의 요청(+0.13µs). 미끼 응답 한 건은 Node.js 13µs, Python 44µs, Go 8µs 가 듭니다. 요청자마다 본문을 만들고 서명하기 때문입니다.

실제 서버(wrk, 한 줄짜리 최소 앱)에서 Python 미들웨어 비용은 FastAPI/uvicorn 약 +25µs, Flask/gunicorn 약 +30~45µs 입니다(6.0.4 와 6.1.0 이 같음). 처리 시간이 ms 단위인 앱에서는 1% 미만입니다. Express 와 Go `net/http` 는 미들웨어 유무 차이가 잡음 범위입니다.

요청 본문은 읽지 않으므로 업로드 크기와 무관합니다(같은 인스턴스에서 실제 HTTP 로 10MB 업로드와 1.2MB JSON POST 를 보냈을 때 미들웨어 유무에 따른 차이는 측정 잡음 범위 안이었습니다). `node bench/bench_node.mjs`, `python3 bench/bench_python.py`, `cd go && go test -run '^$' -bench .` 로 재현할 수 있고, `bench/check.py` 의 한계를 넘으면 CI 가 실패합니다. 실행 중인 앱의 수치는 `stats().overhead` 에서 볼 수 있습니다.

텔레메트리는 URL 단어처럼 보이는 경로 조각(`wp-login.php`, `api`)은 그대로 두고 나머지는 `~길이` 로 바꿉니다. 따라서 404 가 난 URL 에 들어 있던 소문자 사용자명·슬러그·짧은 코드는 원문으로 전송될 수 있습니다. 경로 단어를 전혀 보내지 않으려면 `REDME_SHIELD_TELEMETRY_PATHS=shape`, 의존성 목록(패키지 이름·버전) 보고를 끄려면 `REDME_SHIELD_SBOM=0` 을 설정하세요. 연동했을 때 클라우드로 보내는 항목과 보내지 않는 항목은 [SECURITY.md](../SECURITY.md) 에 있습니다.

---

## 선택: Redme 클라우드 두뇌 연동

오픈소스 미들웨어만으로도 오프라인에서 영구히 동작합니다. 여기에 실시간 글로벌 위협 두뇌, 응답 기밀유출 실시간 치환, 멀티 서버 동시 면역, 또는 공격자 인프라 역추적·폐쇄가 필요해지면 **동일한 미들웨어 그대로** Redme 클라우드 두뇌를 1클릭 OAuth로 연결할 수 있습니다.

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init    # Go
```

<p align="center">
  <img src="../assets/architecture.png" alt="아키텍처: Redme Shield 는 내 서버 프로세스 안, 앱 앞에서 동작하며 오프라인으로도 동작. Shield Pro·Ultra 는 선택 사항" width="100%" />
</p>

| 기능 | **Redme Shield** *(MIT 오픈소스)* | **Shield Pro** *(클라우드 두뇌)* | **Shield Ultra** *(해킹 AI 역공격)* |
| :--- | :---: | :---: | :---: |
| **1줄 무의존성 엣지 & Fail-Open (µs 수준·실측)** | ✓ | ✓ | ✓ |
| **알려진 탐침 경로의 미끼(Mirage HTTP 200)** | 내장 경로 33개, 그중 29개는 해당 파일의 문법 | **스택별 자가진화 다형성 미끼** | **+ 4단계 AI 토큰 고갈 미로** |
| **카나리 재사용 탐지·격리** | 설치 단위(공유 시드), 메모리 보관 | 오픈소스와 동일, **차단 목록은 모든 노드가 공유** | **+ 프록시 뒤 진짜 C2 IP·ASN 색출** |
| **주간 748K+ 글로벌 AI 변종 위협 두뇌** | — | **✓ 60초 실시간 자동 핫푸시** | **✓ 우선 제로데이 피드** |
| **응답 시크릿·PII 실시간 가짜 치환 (Edge DLP)** | — | **✓ `sk-proj-` · AWS 키 · JWT 실시간 치환** | **✓ 실시간 치환 + 역추적 경보** |
| **실행 중 0-Day 의존성 CVE & root 사슬 경보** | 로컬 `scan` CLI | **✓ KEV · NVD · OSV 실시간 경보** | **✓ P0 root 사슬 최우선 에스컬레이션** |
| **AWS · Cloudflare · ISP 계정 정지 채증서** | — | — | **✓ 1클릭 암호화 서명 채증 패키지** |

**오픈소스 엔진이 단독으로 하는 일:** 내장 미끼 경로를 요청하거나 카나리를 재사용한 클라이언트를 감지해 로컬에서 격리하고, 그 사실을 알려 줍니다(`onEvent`, `stats().recent`, 분당 1줄 요약 로그). 공개 점검 도구의 기본 User-Agent 와 한 주소의 404/401 급증은 보고만 하고 기본값에서는 거절하지 않습니다. 학습된 규칙은 없으며 크리덴셜 스터핑·열거·수집은 감지하지 않습니다.

- **Redme Shield Pro:** 주간 748,000+ AI 변종 공격 패턴을 60초마다 전 노드에 핫푸시하고, 서버 응답에 실수로 섞여 나가는 API 키(`sk-proj-…`, AWS 키, JWT)와 개인정보를 **전송 직전 가짜 카나리로 실시간 치환(Edge DLP)**하며, 실행 중인 오픈소스 패키지의 0-Day CVE를 실시간 경보합니다.
- **Redme Shield Ultra:** 단순 차단을 넘어 집요한 해킹 AI를 **4단계 토큰 고갈 미로**에 가둬 공격 GPU/API 예산을 소진시키고, VPN·Tor 뒤 실제 C2 본진을 색출해 **AWS·Cloudflare·ISP 호스팅 계정 영구 정지용 암호화 서명 채증서**를 1클릭 발급합니다.

클라우드 두뇌 연동 및 플랜 안내는 [redme.ai/shield](https://redme.ai/shield)에서 확인할 수 있습니다.

---

## 테스트 및 링크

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

- **아키텍처 소개서:** [doc4.ai/v/BTcqW6](https://doc4.ai/v/BTcqW6) · **오픈소스 허브:** [redme.ai/open-source](https://redme.ai/open-source) · **자율 AI 모의해킹(Redme Spear):** [redme.ai/attack](https://redme.ai/attack)
- **라이선스 및 보안 제보:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · 취약점 책임 제보: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
