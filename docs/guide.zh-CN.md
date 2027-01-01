# 完整使用指南

[English](guide.md) · [한국어](guide.ko.md) · [日本語](guide.ja.md) · **简体中文**

[← 返回 README](README.zh-CN.md)

---

## 30 秒快速开始

Redme Shield 是免费的、采用 MIT 许可的中间件，支持 Node.js、Python 和 Go。不需要账号就能使用，除非你连接云端，否则它不会发起任何网络请求。每个请求的额外开销，Node.js 和 Go 约 1 µs，Python 约 9 µs([实测](#实测开销))。Shield 内部出错时，请求会直接交给你的应用。

选择你的语言。`init` 会检测你的框架，告诉你要添加哪一行代码、加在哪里，并询问是否在浏览器中连接 Redme 云端。这两步都不需要账号。加上 `--offline` 可以跳过连接。

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # 把 redme-shield 加入 package.json(只询问一次)，向 .env 写入种子，并在浏览器中连接云端
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect：CLI 会打印适合它所检测到的框架的那一行
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # 随包一起安装；`python -m redme_shield init` 效果相同，但会先在当前文件夹中查找
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / 任何 ASGI 应用
```

**Go** (1.21+)

```bash
# 在空文件夹里，请先运行：go mod init <模块名>
go get github.com/ai3inc/redme-shield/go/v7@latest
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v7"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http、Chi
```

在三种语言中，`init` 做的事都一样：

- 检测你的框架，并打印要添加的那一行代码及其位置。它不会修改你的代码。
- 向 `.env` 写入 `REDME_SHIELD_SEED`。没有加 `--offline` 时，它会打开一次浏览器来连接 Redme 云端，然后把密钥也写入 `.env`。
- 新建的 `.env` 只有所有者可读(权限 600)。已有的 `.env` 会保留原来的权限、所有者和内容。如果其他用户可以读取它，`init` 会提醒你。
- 在浏览器步骤开始之前，它会先确认 `.env` 可写，因此签发的密钥不会因为写入失败而丢失。
- 它不会打印任何密钥。它也不会修改 `.gitignore`，只会在 `.env` 没有列在其中时提醒你。

关于安装提问和 `--offline`：

- `npx redme-shield init` 会询问一次 **“Add redme-shield to this project? (Y/n)”**。如果你回答 yes，它会运行项目自己的包管理器(npm、pnpm、yarn 或 bun，根据 lockfile 判断)，并安装与当前运行的 CLI 完全相同的版本。`--yes` 会跳过这个提问，`--no-install` 则从不运行包管理器。
- 没有终端时(CI、管道)，不会运行任何命令，而是打印该命令，并写出一份引擎文件的副本。
- **在没有 `node_modules` 的检出目录中，默认答案是 No。** 包管理器会安装项目的全部依赖，并运行这些依赖的安装脚本。对于你不信任的仓库，请使用 `--no-install`。
- `--offline` 在三种语言中都不会发起任何网络请求。唯一的例外是 Node.js 的 `--offline --yes`：它会运行你的包管理器，而包管理器会访问它自己的 registry。
- Node.js：如果还没有安装这个包，`init --offline` 不会去安装它，只是生成一份引擎副本 `redme-shield.mjs`。所以在运行 `npm i redme-shield`(或给 `init` 加上 `--yes`)之前，`import … from 'redme-shield'` 会报错。要使用副本，请用 `init` 打印出来的 `./redme-shield.mjs` 那一行。

> **引擎从进程的环境变量中读取 `REDME_SHIELD_*`，而不是从 `.env` 文件中读取。** 直接运行 `node app.js` 不会加载 `.env`。这时应用会以未连接的状态运行，并提示一次没有种子。请先加载该文件：
>
> - Node.js：`node --env-file=.env app.js`(20.6 及以上)或 `import 'dotenv/config'`。Next.js 和 NestJS 的 `ConfigModule` 会自己读取 `.env`。
> - Python：`uvicorn --env-file .env …` 或 `load_dotenv()`(两者都需要 python-dotenv)，或者在启动 gunicorn 之前执行 `set -a; . ./.env; set +a`。
> - Go：`set -a; . ./.env; set +a`、systemd 的 `EnvironmentFile=`，或 `github.com/joho/godotenv`。
>
> 当这些值只在 `.env` 中、不在环境变量里时，`doctor` 会提醒你。

### 接入你的框架

```javascript
// Express / Connect / NestJS(在 NestFactory.create 之后)，以及任何 `(req, res, next)` 风格的框架
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// 不用框架：标准 http 模块
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify：先注册 Connect 适配器
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa：包一层再使用
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Node.js 运行时上的 Next.js(Next 16 的 `proxy.js`，或路由处理函数)：直接调用引擎。
// Node.js 上的 Hono(@hono/node-server)做法相同，`npx redme-shield init` 会打印那段代码。
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // 这里拿不到套接字地址，会使用托管平台设置的转发请求头(请按下面第 2 步声明拓扑)
  const who = shield.resolveClient('', Object.fromEntries(request.headers));
  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1),
    host: request.headers.get('host') || '', clientIp: who.ip, clientScope: who.scope, headers: Object.fromEntries(request.headers) });
  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });
}
```

**WebSocket(Node.js)。** Node.js 服务器把 WebSocket 握手交给 `upgrade` 监听器，Express 或 Connect 中间件看不到它。如果不加下面两种做法之一，被拦截或隔离的地址仍然可以打开 WebSocket：用 `{ server }` 挂载的 `ws` 和 Socket.IO 都是这样，6.4.2 之前也是如此。

对于 `ws`，在握手之前放上 `upgradeMiddleware()`(从 6.4.2 起)。它应用与 HTTP 相同的地址判定：被拦截或隔离的地址得到 403，其套接字随即关闭，你的握手代码不会运行；其他连接原样交给你。这个适配器只做拒绝，不会在这个通道上返回诱饵(指向诱饵路径的握手会交给你的应用，该地址从此被隔离)；握手的认证和会话权限仍然由你的应用负责。

```js
// ws: create it with noServer and let the adapter decide before the handshake
const wss = new WebSocketServer({ noServer: true });
const guard = shield.shield.upgradeMiddleware();          // `shield` is what redmeShield() returned
server.on('upgrade', (req, socket, head) => guard(req, socket, head, (rq, sk, hd) => {
  wss.handleUpgrade(rq, sk, hd, (ws) => wss.emit('connection', ws, rq));
}));
```

Socket.IO 不能这样包装，而且它还会用长轮询连接，这些请求同样不经过你的 Express 中间件。请把中间件直接交给它的引擎：被拦截地址的轮询请求得到 403，它的 WebSocket 握手被拒绝，其他连接照常工作。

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

# Django：wsgi.py(asgi.py 用 ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http、Chi、Gin、Echo 以及任何 http.Handler
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber：通过 Fiber 自带的 net/http 适配器
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

Node.js 包 **只支持 ESM**(使用 `import`；从 Node.js 22 起可以用 `require()`)。边缘运行时(Edge 运行时上的 Next.js `middleware.js`、Cloudflare Workers、基于 Deno 的边缘函数)不受支持，因为引擎是为 Node.js 服务器编写和测试的。在这些运行时上，包会加载一个占位模块，它只输出一行日志(`[redme-shield] NOT ACTIVE …`)，并放行所有请求。在你迁移到 Node.js 运行时之前，没有任何保护。在这些运行时上，导出的 `UNSUPPORTED_RUNTIME` 为 `true`。

**Go 模块路径。** 模块路径是 `github.com/ai3inc/redme-shield/go/v7`。Go 从 v2 起要求路径中带有主版本号，所以无法用 `…/go@v7.x` 获取。发布标签是 `go/v7.x.y`。单文件副本依然可用：`npx redme-shield init --stack go --offline` 会写出 `internal/redmeshield/redme_shield.go`。

### PHP 与 Ruby

检查方式与其他语言相同:诱饵、拦截规则和已知爬虫名单完全一致。

```bash
# PHP 7.4+:原生 PHP、WordPress、Laravel、PSR-15(Slim、Mezzio)
composer require ai3inc/redme-shield
vendor/bin/redme-shield init                # 或:init --offline

# Ruby 3.1+:Rack(含 Rails 和 Sinatra)
# 还没有 Gemfile？请先运行：bundle init
bundle add redme-shield
bundle exec redme-shield init               # 或:init --offline
```

Laravel 和 Rails 无需其他操作:包会把 Shield 放在最前面。WordPress 和原生 PHP 由 `init` 告诉你要加到 `wp-config.php` 或 `index.php` 的两行。Sinatra 等 Rack 应用加上 `require 'redme_shield'` 和 `use RedmeShield::Middleware` 两行即可。 Ruby 的 `close` 会先把已经排队的上报发出去再结束(从 6.4.2 起)：没有排队的内容时立即返回，有的话发完就返回；即使连接卡住，约 4 秒后也会返回(仍在处理的请求让进程繁忙时约 5 秒)。调用 `close` 之后，仍在处理的请求新排入的上报不再等待。在 PHP 上,应用自己提供的路径(真实存在的文件、路由、WordPress 自有路径)不会使用诱饵。PHP 在两次请求之间什么都不会记住,所以 Shield 把需要记住的内容保存在专用文件夹里。详情、限制与实测开销:[PHP](php.md) · [Ruby](ruby.md)(英文)。

### 支持的运行时与框架版本

下表列出的版本严格依据本仓库各包清单(`package.json`、`pyproject.toml`、`go/go.mod`、`composer.json`、`ruby/redme-shield.gemspec`)及 CI、集成测试中实际声明和验证的范围。五个引擎均无第三方运行时依赖。

| 语言与最低要求 | CI 测试版本 | 支持的框架与接入方式 | 集成测试基准与支持范围 |
| :--- | :--- | :--- | :--- |
| **Node.js** `>= 18.0.0`(仅 ESM；Node.js 22 起可用 `require()`) | Node.js 18、22 | 标准 `node:http`、`(req, res, next)` 中间件(Express、Connect、NestJS)、Fastify(`@fastify/middie`)、Koa(`koa-connect`)、Next.js(Node.js 运行时下 Next.js 16 的 `proxy.js` 或路由处理函数中调用 `decideRequest`)、Hono(`@hono/node-server`)、WebSocket(`ws` 用 `upgradeMiddleware()`，Socket.IO 用 `io.engine.use`) | E2E 测试：`node:http`、Express `^4.21.0`、Fastify `^5.0.0`(`@fastify/middie` `^9.0.0`)、Koa `^2.15.0`(`koa-connect` `^2.1.0`)、Hono `^4.6.0`(`@hono/node-server` `^1.13.0`)；单元测试：`upgradeMiddleware()`；CLI 识别与示例测试：Next.js `16.0.0`、`@nestjs/core` `10.0.0`。**不支持：** 边缘运行时(Next.js Edge `middleware.js`、Cloudflare Workers、基于 Deno 的边缘函数) |
| **Python** `>= 3.9` | Python 3.9、3.12 | ASGI(`ShieldMiddleware`：FastAPI、Starlette、Django `asgi.py`、Quart、Litestar 等任意 ASGI 应用)、WSGI(`ShieldWSGIMiddleware`：Flask、Django `wsgi.py` 等任意 WSGI 应用) | E2E 测试：FastAPI(`uvicorn`)、Flask(`gunicorn`)、Django(`gunicorn`)；单元测试：ASGI(HTTP 与 WebSocket)及 WSGI 中间件；CLI 识别与示例测试：FastAPI `>= 0.115`、Django `5.1`、Flask、Starlette |
| **Go** `>= 1.21`(`github.com/ai3inc/redme-shield/go/v7`) | Go 1.21、1.22 | `net/http` 的 `http.Handler`(`Middleware`：标准 `net/http`、Chi、Gin、Echo)、Fiber(通过内置 `github.com/gofiber/fiber/v2/middleware/adaptor` 的 `adaptor.HTTPMiddleware`) | E2E 测试：标准 `net/http`、Gin(`github.com/gin-gonic/gin`)、Echo v4(`github.com/labstack/echo/v4`)、Fiber v2(`github.com/gofiber/fiber/v2`)；CLI 识别与示例测试：Gin `v1.10.0`、Fiber `v2.52.0`、Chi v5(`github.com/go-chi/chi/v5`) |
| **PHP** `>= 7.4`、`ext-json`(64 位，仅开源引擎) | PHP 7.4、8.1、8.3、8.4 | 原生 PHP(`prepend.php` / `auto_prepend_file`)、WordPress(`wp-config.php` 或 `wordpress-install` MU 插件)、Laravel(`RedmeShieldServiceProvider` 自动发现)、PSR-15(`RedmeShield\Psr15Middleware`：Slim、Mezzio、Laminas、带 PSR 桥接的 Symfony；Symfony 也可在 `public/index.php` 顶部引入 `prepend.php`) | WordPress `7.2`(含 WooCommerce)真实路径与固定链接验证；支持 PHP-FPM 及常驻工作进程(Laravel Octane、Swoole、RoadRunner、FrankenPHP，配合 `REDME_SHIELD_STORE=memory`)。Windows、Apache `mod_php` 和 LiteSpeed 不在测试范围内 |
| **Ruby** `>= 3.1`(仅开源引擎) | MRI Ruby 3.1、3.2、3.3 | Rack(`RedmeShield::Middleware`：原生 `config.ru`、Sinatra、Hanami、Roda)、Rails(`RedmeShield::Railtie` 自动挂载并跳过真实路由与 `public/` 文件) | MRI Ruby 上的 Rack 中间件(Puma、Unicorn、Passenger)。未在 JRuby 和 TruffleRuby 上测试 |

### 在自己的机器上验证

```bash
npx redme-shield selftest        # 或：python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

它直接在引擎上运行，不开套接字、不联网，也不会碰你的应用。它会演示：扫描器拿到诱饵，同一个地址随后被拒绝，普通客户端可以通过，已知爬虫不会拿到诱饵，本地客户端永远不会被拒绝。

最后一点正是 `curl http://localhost:3000/.env` 看起来有点奇怪的原因：你每次拿到的都是诱饵，永远不会出现 403。**回环地址和私有地址永远不会被拦截**，这是有意的设计(为了健康检查、你自己的代理和你自己的机器)。要对运行中的应用看到完整的过程，可以在本地代理会添加的那个请求头里，写上一个文档专用地址：

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200，返回诱饵
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 之后 30 分钟内返回 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot 的地址：请求会到达你的应用(404)
```

这样可行，是因为请求来自私有地址(你的机器)，引擎会把它当作添加了该请求头的代理。互联网上的客户端做不到同样的事，除非你的代理配置允许(见下面第 2 步)。已连接的引擎不会上报任何关于回环地址和私有地址客户端的信息，所以直接在本地 `curl` 不会出现在控制台里。上面用的文档专用地址则会像其他扫描器一样被上报。连接 Redme 云端后，也可以在控制台中通过[在控制台中验证安装](#在控制台中验证安装)，用一行命令确认上报链路是否畅通。

### 需要自己设置密钥时(服务器、CI、各平台)

在浏览器中连接需要有人操作一次。其他地方，请把 `init` 写入的三个值(`REDME_SHIELD_URL`、`REDME_SHIELD_KEY_ID`、`REDME_SHIELD_SECRET`)，连同 `REDME_SHIELD_SEED`，复制到你的平台保存密钥的地方。你也可以在控制台 [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield) 创建密钥。这些变量名在 Node.js、Python 和 Go 中都一样。没有密钥时，引擎以离线的开源引擎运行。没有种子时，金丝雀(诱饵里带签名的假值)在重启后会失效。

| 位置 | 做法 |
| :--- | :--- |
| **服务器上的 `.env`** | 使用 `init` 写出的文件(权限 600)，按上文的方式加载。不要提交到仓库。 |
| **Docker** | `docker run --env-file` **不会**去掉引号：请写成不带 `init` 所加引号的 `KEY=value`，或者用 `-e KEY` 传入。Compose 的 `env_file:` 可以接受带引号的写法。不要把 `.env` `COPY` 进镜像。 |
| **systemd** | 在 unit 中写 `EnvironmentFile=/etc/myapp/redme-shield.env`(归 root 所有，权限 600)。带引号也可以。 |
| **Kubernetes** | 创建一个 `Secret`，用 `envFrom.secretRef` 注入。同时请声明代理配置(见下面第 2 步)。 |
| **Vercel** | Project → Settings → Environment Variables。引擎运行在 Node.js 运行时的函数和路由处理函数中(Next.js 的 `proxy.js`)，不能运行在 Edge Middleware 里。每个函数实例各自在内存中保存自己的拦截列表。要在实例之间共享拦截，需要 [Pro 引擎](#付费方案的功能)。 |
| **Netlify** | Project configuration → Environment variables。只支持 Functions(Node.js)。Edge Functions 运行在 Deno 上，不受支持。 |
| **Cloudflare Workers / Pages Functions** | **不支持。** Workers 可以通过 `nodejs_compat` 标志提供 Node.js 模块(从兼容日期 2026-08-04 起默认开启)，但本引擎是为 Node.js 服务器编写的。在 Workers 上，包会加载一个放行所有请求的占位模块，并输出提示。请改为在 Cloudflare 后面的源站上运行引擎，并把 Cloudflare 声明为代理(见下面第 2 步)。 |
| **CI** | 使用仓库或组织的 secrets，作为环境变量提供给任务。`npx redme-shield scan` 和 `doctor --json` 会从环境变量中读取。CI 中不需要运行 `init`。 |

```bash
npx redme-shield scan --app my-service     # 检查 lockfile 以及 Dockerfile 中是否使用 root，适用于 worker、容器和 CI
```

---

## 免费版能做什么

Redme Shield 会留意对 33 个路径的请求，这些路径都出现在常见的扫描器词表里，例如 `/.env`、`/.git/config`、`/.aws/credentials`、`/id_rsa` 和 `/backup.sql`。

- **诱饵。** 对这些路径的第一次请求会得到一份诱饵：一个假文件，里面放着带签名的假值(金丝雀)。此后，来自同一地址的请求会在拦截期内被拒绝(设置和日志里把拦截叫作隔离，即 quarantine)。从 6.4.2 起，IPv6 客户端按它的 /64 一起拦截，因为一个客户端通常拥有整个 /64。相邻的 /64 一起探测时，会扩大到 /56 或 /48(见[第 3 节](#3-不误伤正常用户)的内置限制)。上报里显示的仍然是地址本身。从 6.4.1 起有一种情况不同：由浏览器组装的请求。这种请求带有浏览器写法的 `Sec-Fetch-Site`、`Origin` 或 `Upgrade-Insecure-Requests: 1`，而其他网站上的页面可以让访客的浏览器请求任意路径(一个链接或一张图片就够了)。这样的请求会拿到诱饵并被上报(带 `browser` 标记)，但不会拦截任何人。从 7.0.1 起，不带这些请求头、但会打开别人发来的内容的程序也同样处理：邮件客户端、聊天应用在手机上生成的链接预览、应用内浏览器、旧版浏览器，以及明文 http 页面上的图片。引擎通过 `User-Agent` 和请求的形式识别它们。这个例外也有边界：不符合这种形式的请求按工具处理，它的地址会被拦截。使用引擎不认识的自有名称的程序、不表明身份而用自己的服务器代为加载图片的邮件服务、以及由旧版浏览器或通过明文 http 加载的脚本、样式表和视频，都属于这种情况。工具完全模仿这类程序时，和带上上述请求头一样，不会仅因诱饵而被拦截。
- **没有人会请求的路径(从 6.5.0 起)。** 扫描器还会在别的位置寻找同样的文件(`/app/.env.staging`、`/blog/.git/index`、`/backups/dump.sql.gz`)以及云平台和 AI 工具的密钥文件(从 6.5.2 起：`/.config/gcloud/…`、`/.codex/auth.json`、`/gcp-credentials.json`)，并尝试跳出网站根目录的路径(`/static/../../etc/passwd`)。从 7.2.0 起，还包括从应用内较深的路径跳转到系统文件的请求、`/.env/` 和 `/.env;.js`，以及数据库、模板或日志组件可能执行的表达式(`/shop/1;SELECT pg_sleep(3)--`、`/t/{{7*7}}`)。这样的请求一次就够了：与上面的路径一样，返回诱饵并拦截该地址。以下请求会原样交给应用：由浏览器组装的请求、用 PUT 上传、链接预览和搜索引擎(按 User-Agent 判断，扫描器可以冒用；上面的精确路径没有这个例外)、错误的相对链接(`/../img/logo.png`)、文件浏览器或代码托管的页面(`/files/…`、`/owner/repo/blob/…`)、公开的示例文件(`.env.example`)，以及在 PHP 和 Ruby 中应用自己提供的路径。如果你的应用确实向工具提供这类路径，请把它写进 `allowPaths`(对含有 `..`、`//` 或编码斜杠的路径不起作用)，或用 `neverPaths: 'off'`(`REDME_SHIELD_NEVER_PATHS=off`)关闭这条规则。
- **金丝雀回传。** 如果某个工具把金丝雀放在凭据请求头(Bearer 或 Basic 凭据、`X-Api-Key` 等)里发了回来，它的地址会被拦截。如果金丝雀出现在 URL、其他请求头或浏览器发出的请求里，只会拒绝这一次请求，并上报为 `canary_seen`，不会拦截任何人，因为其他网站上的页面可以让访客的浏览器发出这样的请求。Cookie 里的金丝雀只上报。如果 `Authorization` 请求头里有多个凭据(多行，或者用逗号分隔的一行)，只有当它们全部是 Basic 凭据时，才算作页面加载。从 6.4.2 起，五个引擎用同样的方式判断。Node.js 的 `http` 模块只传递请求里的第一行 `Authorization`，所以在 Node.js 上看不到第二行。金丝雀用由你的种子(`REDME_SHIELD_SEED`)派生的密钥签名，所以每个工作进程都能识别它们，重启之后也一样。引擎从不读取请求体，所以请求体里的金丝雀看不到。
- **诱饵之间互相对得上(6.4.3)。** 现在的攻击工具会读取服务器的响应，再用下一个请求去核对。诱饵里的虚构信息由种子生成，所以无论在哪个诱饵里看到，都是一样的：`/.env`、`/actuator/env` 和转储文件里的数据库主机、用户和库名相同；`/.git/config`、`/.git/HEAD` 和 `/.git/logs/HEAD` 里的仓库地址、分支和克隆时间相同；对同一个客户端，同一个数据库密码出现在所有含有它的文件里。副本(`/.env` 旁边的 `/.env.bak`)读起来和原文件一样。响应头与正文一致：验证器(ETag)包含正文大小，`HEAD` 给出 `GET` 会发送的长度，对 `If-None-Match` 或 `If-Modified-Since` 像文件服务器一样回答 304。诱饵不按范围提供；`Range` 请求得到整个文件。不同客户端拿到的秘密值不同，所以从两个地址取同一个诱饵并比较的工具能看出差别。诱饵本来就做得像泄露的秘密，所以你自己的、检查出站响应的响应扫描器或 Web 应用防火墙，可能会对诱饵响应发出告警。诱饵里的秘密值是本引擎自有形式的金丝雀，没有真实服务商密钥形式的值。
- **埋设的金丝雀(6.4.3)。** 放在你自己数据里的金丝雀，能抓住从不请求诱饵路径的攻击。见[在自己的数据里埋设金丝雀](#在自己的数据里埋设金丝雀)。
- **已知爬虫直接放行。** 搜索引擎、链接预览抓取器和 AI 爬虫是按它们的来源地址识别的(依据各运营方公布的地址段；反向 DNS 验证需要你主动开启)。它们永远不会被拒绝、拦截，也不会拿到诱饵。仅凭爬虫的 `User-Agent` 得不到任何优待。详情与限制见[第 4 节](#4-搜索引擎链接预览和-ai-爬虫直接放行)。
- **设计上就很安全。** 回环地址和私有(RFC 1918)地址永远不会被拦截，任何内部错误都会直接放行到你的应用。每个请求增加的时间以微秒计([实测](#实测开销))。
- **本地扫描。** `npx redme-shield scan` 在你的机器上检查 lockfile 和 Dockerfile，包括容器是否以 `root`(`UID 0`)运行。

免费版单独工作时，能发现请求诱饵路径或回传金丝雀的客户端，在本地拦截它们，并通知你(`onEvent`、`stats().recent`、每分钟一行汇总日志)。对于公开扫描工具的默认 User-Agent，以及来自同一地址的 404/401 突增，它只做上报，默认不会拒绝。它没有学习得来的规则，也不检测撞库、枚举或爬取。一个从不触碰这 33 个路径中任何一个的扫描器，仅靠开源引擎是发现不了的。

### 在自己的数据里埋设金丝雀

有些攻击完全不碰诱饵路径。它们把普通的失误串起来：先用注入读出一张表，再使用表里找到的重置令牌或管理员密钥。埋设的金丝雀就是为此准备的：一个看起来像凭据的值，放在正常客户端从来不会去读取凭据的地方。有人使用它，就说明你的数据被读过了。

```bash
npx redme-shield canary crm-admin               # API 密钥；另有 --kind bearer | session | reset
python -m redme_shield canary crm-admin         # Go、PHP 和 Ruby 在各自的命令行里用同一个命令
```

这个命令只输出值，不写入任何东西。值由 `REDME_SHIELD_SEED` 和标签生成，所以不需要表，每个工作进程在重启后也能识别它。在代码里是 `shield.plantCanary('crm-admin', 'key')`(Python 和 Ruby 为 `plant_canary`，Go 为 `PlantCanary`)。

- **放在哪里。** 虚构的管理员行、密钥库里不用的条目、没有任何东西读取的配置值、虚构账户的虚构重置令牌。**不要**放在登录或 API 会发给真实用户的地方：谁发送这个值，谁就被当作攻击者。
- **值回来时会怎样。** 出现在凭据请求头(Bearer 或 Basic 凭据、`X-Api-Key` 等)里时，和诱饵里的金丝雀一样处理：拦截发送方的地址，并通知带有 `rule: "planted:crm-admin"` 的 `canary_trip`。出现在 URL、其他请求头或浏览器组装的请求里时，只拒绝这一个请求并上报，不拦截任何人；出现在 Cookie 里时只上报([金丝雀回传](#免费版能做什么)的规则不变)。值本身不会写入日志，也不会上报。已连接的引擎只上报种类 `planted`，不发送标签。
- **不读取请求体。** 在登录表单里输入的值或放在 JSON 正文里的值不经过请求头。在你的代码刚拒绝一个凭据的地方问一下引擎：`if (shield.isDecoyCredential(password, req)) …`(Python `is_decoy_credential(value, request)`，Go `IsDecoyCredential(value, r)`，PHP `isDecoyCredential($value, $_SERVER)`，Ruby `decoy_credential?(value, request.env)`)。请把请求对象原样传入。带上请求时，工具的地址会被拦截并上报；浏览器提交的表单只上报，因为其他网站的页面可以让访客的浏览器提交表单。请求对象按收到的样子判断：没有浏览器标记的请求，不管请求头多么少，都视为工具发送的。只有在字典形式(`{ clientIp, headers, path }`)下没有传入请求头，或者引擎读不了请求头时，才只上报，不拦截任何人。不带请求时只回答。调用是可选的，而且不会抛出异常。
- **验证一次。** 埋设之后，把这个值放进 `Authorization` 请求头，连同 QA 令牌(`x-redme-shield-test`，见 [`REDME_SHIELD_TEST_TOKEN`](#5-一条命令完成检查))发送一次：运行中的应用会回答 403，而且不拦截任何人。如果不是这样，说明应用使用的种子与命令读取的种子不同(命令会说明它是从哪里读取种子的)。
- **局限。** 它抓住的是使用这个值，而不是读取它。只读取这一行而从不使用该值的攻击者不会被发现。更换种子后，所有埋设的值都变成普通字符串：请重新埋设。没有种子(也没有已配对的密钥)时，没有可用来生成值的材料：命令会这样告诉你，`plantCanary` 会抛出异常。

### 检查一次注册

上面的规则看的是请求。测试你的应用的脚本也可能批量注册账户，而自动生成的注册带有人很少留下的痕迹：邮箱名里的 Unix 时间，在姓名中重复出现的流水号，安全测试用语。`signupRisk()` 回答一次注册是否带有这类痕迹。由你自己的注册处理代码调用；中间件从不调用它。

```javascript
const risk = shield.signupRisk({ email, name, org, ip }); // 每次注册调用一次：输入已验证，账户尚未创建
// { level: 'none' | 'review' | 'high', reasons: ['timestamped_mailbox', …] }
if (risk.level === 'high') requireExtraVerification();
```

Python `signup_risk(email=…, name=…, org=…, ip=…)`，Go `SignupRisk(redmeshield.Signup{…})`，PHP `signupRisk(['email' => …])`，Ruby `signup_risk(email: …)`。

| 原因 | 含义 | 类别 |
| :--- | :--- | :--- |
| `timestamped_mailbox` | 邮箱名里有前后 6 小时以内的 Unix 时间(秒或毫秒) | 单独即为 `high` |
| `timestamped_mailbox_old` | 同上，但在 30 天以内 | 邮箱 |
| `counter_echo` | 邮箱名里的 5 到 8 位数字又出现在姓名或组织里。日期、年份、连续数字和重复数字不算，姓名与邮箱名完全相同也不算 | 邮箱 |
| `counter_shared` | 24 小时内另一个邮箱用过这个数字 | 邮箱 |
| `test_wording` | "PrivEsc" 作为完整单词出现，或 "Victim"、"Attacker" 后面跟着数字("Victim 8")。"Test"、"QA"、"Tester"、"demo" 不算；IDOR、SSRF、CSRF、XSS、"exploit"、"pentest" 也不算，因为真实组织的名称会用到它们 | 用语 |
| `address_burst` | 24 小时内同一 IPv4 /24 或 IPv6 /64 有至少两个其他邮箱注册 | 网络 |
| `injection_payload` | 从 7.2.0 起：姓名、组织或邮箱名中含有数据库、模板或网页可能执行的表达式(`{{7*7}}`、`x' OR '1'='1`、`<script>`) | `review`，不计入 `high` |
| `disposable_mailbox` | 从 7.3.0 起：该邮箱属于一次性邮箱服务。服务名单由规则服务器下发，因此需要连接工作区(免费版也包含)。只想查询这一项时使用 `isDisposable(email)` | `review`，不计入 `high` |

两个不同类别的原因同时出现为 `high`，只有一个类别为 `review`。有一个例外：只有 `counter_shared` 和 `address_burst` 时仍为 `review`，因为几位同事，或者一个人更正输入错误，就会同时引起这两个原因。同一个数字也只算一次：`victim6094735@…` 加上姓名 "Victim6094735 Nair" 仍为 `review`。

- **它只是建议。** 不拦截任何人，也不记录、不上报、不发送。遇到 `high` 时，在账户能做任何事之前要求更多验证：确认邮箱、电话号码、人工查看。`review` 是给自己看的备注。不要把原因告诉访客。
- **不要仅凭 `high` 就拒绝任何人。** 办公室、学校、活动现场或移动网络里的普通人也会得到 `address_burst`，而在这样的网络上，除 `counter_shared` 以外只要再有一个原因就是 `high`。被拒绝的客户不会再回来。
- **每次注册只调用一次**，在验证输入之后、创建账户之前调用。如果每次提交都调用，写错地址的那些尝试也会被算作其他邮箱。
- **谁会被误判为 `high`。**
  - 只要同一网络上先有两个陌生人注册过，一个人就足够了：在邮箱和姓名(或组织)里写了同一个编号的人。工号、分店号和邮政编码都算。学号也算，但以年份(19 或 20)开头的 7 到 8 位学号除外。
  - 在两处都写编号的人更正两次邮箱地址，即使没有其他人也会如此。
  - 名称里含有这些用语的组织或个人，例如在共用网络上注册的名为 "Victim 36" 的求助热线。名为 IDOR、SSRF 或 CSRF 的组织，以及名称里带有 "Exploit" 或 "Victim" 的组织确实存在。因此这类用语大多不看，"Victim" 也只在带数字时才看。
  - 你自己的自动化测试，如果用带时间的邮箱(`dev+<毫秒>@…`)注册：每次都是 `high`。
- **传入你的应用所掌握的客户端地址**，不要直接传 `X-Forwarded-For`。没有地址时其他规则仍然有效。
- **边缘运行时始终回答 `none`。** 用于 Next.js 中间件等边缘运行时的替代模块只有这个函数，什么也不看。请在 Node.js 处理代码中调用。
- **它记住什么。** 只保存邮箱、网络和数字的带密钥哈希，从不保存原文，只在 24 小时内计数。各引擎把它们保存在进程内，最多 4,096 个网络和 4,096 个数字，因此每个 worker 各自计数，重启后即清空。PHP 保存在引擎的存储中，由同一台服务器的 worker 共享；文件存储[没有这项功能自己的上限](php.md#check-a-sign-up)，而且没有配置种子时，哈希的密钥也在同一个存储里。
- **局限。** 它识别的是粗糙的脚本。用普通姓名和邮箱注册的人，无论意图如何，都不会产生任何原因。

---

## 在生产环境中安全使用

误拦真实客户，是防护工具最糟糕的失误。下面的步骤能帮你避免这种情况。

**首先，给这次安装设置一个种子。** `npx redme-shield init` 会把 `REDME_SHIELD_SEED` 写入 `.env`。你也可以自己设置：32 个以上的随机字符，所有实例使用同一个值。有了种子，金丝雀在重启后依然有效，每个工作进程也都能识别它们。没有种子时，金丝雀只属于单个进程，引擎会在启动时提示一次。更换种子会让之前发出的所有金丝雀失效，所以请在所有实例上同时更换。种子不会被写入日志，也不会被上报。

### 1. 先观察,再执行,一行回滚

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 不拒绝任何请求，也不返回诱饵，只统计命中次数
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // 请自行为这个路由加上访问控制
```

`stats().observe` 会显示如果真正执行拦截，规则*会*怎么做：按规则统计的数量、命中最多的路径，以及带有会话 Cookie 或凭据的命中所占的比例(这是判断是否为真实用户的粗略依据)。确认没问题后，删掉这两个变量。如果之后出现任何问题：

```bash
REDME_SHIELD_MODE=observe      # 继续统计，停止拒绝
REDME_SHIELD_DISABLED=1        # 紧急开关：完全透传，不执行任何规则，不联网
```

#### 把事件送到 SIEM

从 7.1.0 起，`formatEcs` 会把事件转换成 [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/8.11/index.html) 8.11 文档，并附上 Wazuh 级别(`wazuh_rule_level`)。它本身不发送任何内容，请把这一行写到日志采集工具读取的位置。

```javascript
import { redmeShield, formatEcs } from 'redme-shield';

app.use(redmeShield({
  onEvent: (e) => console.log(JSON.stringify(formatEcs(e, { service: 'billing-api' }))),
}));
```

Python 和 Ruby 用 `format_ecs(event, service=…)` / `RedmeShield.format_ecs(event, service: …)`，Go 用 `FormatECS(ev, ECSOptions{Service: …})`，PHP 用 `Shield::formatEcs($event, ['service' => …])`。开启 `maskIps` 后，被遮盖的地址只写入 `source.address`，不会有 `source.ip`。

### 2. 声明代理拓扑

客户端地址有多可信，取决于报告它的那一跳。没有任何设置时，Shield 对直连的客户端使用套接字地址。位于私有地址代理之后时，它使用 `X-Forwarded-For` 最右边的一项，也就是你的代理添加的那一项。再往左的内容是别人写的，所以 Shield 只把它当作声明。声明可以把拦截范围缩小到被转发的单个客户端，这样通过共享代理或 CDN 边缘节点发来的一次扫描，不会把它后面的所有人都挡在门外。但声明绝不会被当作身份来信任，不会被加入白名单，也不会单凭它拦截某个地址。

**默认设置的已知限制。** Shield 分不清未声明的 CDN 边缘节点和伪造请求头的客户端。所以在没有声明时，扫描器只要加上一个编造的 `X-Forwarded-For` 条目，就能躲过 30 分钟的本地拦截，即使应用前面只有一层 nginx 或 ALB 也是如此。诱饵、金丝雀检测和共享的拦截列表仍然有效。**如果你的应用前面恰好只有一层代理，而这层代理前面没有 CDN 或其他代理，请设置 `REDME_SHIELD_TRUST_PROXY_HOPS=1`。** 这样可以堵住这个缺口，行为与 6.0 相同。运行中的应用如果在至少十分钟里，通过同一跳看到了许多不同的客户端，又没有任何 CDN 的迹象，就会记录一次 `proxy_hint`。如果它看到了 CDN 的请求头，则改为记录 `cdn_hint`。这时请声明 CDN(见下表)，不要把 hops 设为 1。

**连续两层或更多层你自己的代理**(负载均衡器后面再接一层 ingress，没有 CDN)：没有设置时，最右边的一项是私有地址，所以本地拦截不会生效。共享的拦截列表仍然会匹配被转发的地址。请声明 `REDME_SHIELD_TRUSTED_PROXIES=private`，但前提是每一层代理都会追加它所看到的地址，并且第一层能看到真实的客户端地址。如果前面有环节改写了源地址(SNAT、Docker 网桥、`externalTrafficPolicy: Cluster` 的 Kubernetes Service)，左边那一项就是客户端自己写的，这时不要声明。

**没有任何东西写入这个请求头(只有 NAT 或四层负载均衡器)。** 有些部署前面没有任何 HTTP 代理，对端地址却是私有地址：`externalTrafficPolicy: Cluster` 的 `LoadBalancer` 类型 Kubernetes `Service`、Docker 发布的端口、NAT 网关，或者会改写源地址的纯 TCP 负载均衡器。这时你的应用看到的是私有对端，而只有一项的 `X-Forwarded-For` 完全是*客户端*自己写的。没有声明时，Shield 会把这一项当作客户端地址，于是互联网上的任何人都可以在那里写一个爬虫的地址，从而通过所有规则。只声明了客户端地址请求头、却*没有*声明代理网段的配置，也有同样的问题。请如实声明：

- 如果没有任何 HTTP 代理写入这个请求头，就忽略它：在代码中设置 `trustProxy: false`(Python 为 `trust_proxy=False`，Go 为 `NoTrustProxy: true`；PHP 引擎从 6.4.2 起可以用 `REDME_SHIELD_TRUST_PROXY=0`，其他引擎没有对应的环境变量)。或者保留真实的源地址(Kubernetes：`externalTrafficPolicy: Local`)。
- 如果确实有代理写入它，就声明这个代理(`REDME_SHIELD_TRUST_PROXY_HOPS=1`，或 `REDME_SHIELD_TRUSTED_PROXIES=<它的地址>`)，并且只让这个代理访问应用。

**锁定源站，并让你的代理写入这个请求头。** 无论你怎么声明，都只允许你的 CDN 或代理访问源站(用防火墙或安全组)。只声明客户端地址请求头而*没有*声明代理网段的配置，以及 `REDME_SHIELD_TRUST_PROXY_HOPS` 为 2 或更大的配置，都会信任任何能连上应用前面那层代理的人。能直接连上它的人，可以把任意地址冒充成客户端，让这个地址被拦截。对这两种设置，引擎都会在启动时警告一次。声明了网段之后，只会采用经由这些网段到达的请求中的请求头。应用前面的代理必须追加或覆盖 `X-Forwarded-For`(nginx：`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`)。把客户端自带的请求头原样透传的代理，会让任何人都能冒充任意地址。

声明你的部署方式，就能做到按地址严格拦截：

| 应用前面是什么 | 设置 |
| :--- | :--- |
| 什么都没有(客户端直连) | 无 |
| 只有 NAT 或四层负载均衡器(没有任何东西写入请求头：Kubernetes `externalTrafficPolicy: Cluster`、Docker 发布的端口) | 在代码中设置：`trustProxy: false`(Python `trust_proxy=False`，Go `NoTrustProxy: true`) |
| 一层会追加 `X-Forwarded-For` 的代理或负载均衡器(nginx、AWS ALB、Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 连续两层或更多层私有代理，每一层都追加它所看到的地址，前面没有 CDN 和 NAT | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare 直接连到应用 | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips 中的网段>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → 负载均衡器 → 应用 | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare 网段>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| 会传递一个客户端地址请求头的平台(请求头的名称见该平台的文档) | `REDME_SHIELD_CLIENT_IP_HEADER=<该请求头>` |

代码中也有同样的选项(`trustedProxies`、`clientIpHeader`、`trustProxyHops`)。引擎发现你没有声明的代理时，会记录一次警告。如果你指定的请求头是你自己的代理会追加值的那种(例如 `X-Forwarded-For`)，并且你声明了代理的地址段，那么其中属于你自己代理的值不会被当作客户端(从 6.4.2 起)：客户端是最右边那个不属于你代理的值；如果没有这样的值，就当作没有这个请求头。位于你声明的代理地址段内的地址不会被隔离：请求照常应答，并记录一行日志(`proxy_not_quarantined`)，所以不会因为这样一个请求而拒绝该代理转发的所有请求。

### 3. 不误伤正常用户

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 已验证的登录/付费用户：只上报，永不拦截
  allowPaths: ['/webhooks/', '/healthz'],                // 支付回调、健康检查：跳过所有规则
  allowIps: ['203.0.113.0/24'],                          // 办公网络、监控、你自己的扫描器(见下面的说明)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, quarantine_evicted, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` 只匹配引擎能够担保的地址**：即套接字地址，或你自己的代理证明过的地址。仅仅出现在转发请求头里的地址，永远不会被加入白名单(否则伪造一个请求头，就能关掉所有规则)。位于 CDN 之后时，请声明你的代理配置(第 2 步)，否则白名单匹配不到 CDN 背后的客户端。

```python
def verified_user(scope):  # 接收 ASGI scope(WSGI 为 environ 字典)
    return bool((scope.get("session") or {}).get("user_id"))

shield = Shield.from_env(is_protected=verified_user, allow_paths=["/webhooks/", "/healthz"])
app.add_middleware(ShieldMiddleware, shield=shield)
```

```go
sh := redmeshield.NewWithOptions(redmeshield.Options{
    IsProtected: func(r *http.Request) bool { return verifiedUserID(r) != "" }, // 你自己的会话检查
    AllowPaths:  []string{"/webhooks/", "/healthz"},
})
```

**`isProtected` 必须检查已验证的身份。** 请把 Shield 挂载在你的会话或认证中间件之后，或者在钩子里自己验证会话。只检查 Cookie 或请求头是否存在，任何攻击者都能满足，等于为他们关掉了拦截。钩子只在规则即将生效时才会运行，所以对普通请求没有任何开销。

不需要配置就已内置的限制：

- 拦截只针对单个地址，保存在内存中，默认持续 30 分钟。对 IPv6 客户端，拦截的是该地址所在的 /64(从 6.4.2 起)，如果同一片邻近地址持续探测，范围还会扩大：一个 /56 里已有 8 个被拦截的 /64 时，下一次命中会拦截整个 /56，持续一个拦截期。拿到整个 /56 的客户端因此会被整体拦下。代价是：如果服务商把同一个 /56 按每个客户一个 /64 分给多个客户(部分主机商和接入网络)，这个 /56 里的其他客户(最多 256 个 /64)在这段时间里也会被拒绝。拿到整个 /48 的客户端会按 /56 逐个被拦截；一个 /48 里已有 64 个被拦截的 /64 时，再来的 /64 不会被拦截。扩大到哪一步由 `REDME_SHIELD_QUARANTINE_WIDEN`(代码里是 `quarantineWiden`)决定：默认是 `56`，`off` 最多到 /64。`48` 在一个 /48 里已有 64 个被拦截的 /64 时还会拦截整个 /48，可以补上上面的缺口；但只要有 65 个不带浏览器标记的请求(来自同一个 /48 里 65 个不同的位置，各一个)，这个 /48 的全部 65,536 个 /64 就会被拒绝一个拦截期。这样的请求也会来自没有做错任何事的人(明文 http 页面里的图片、邮件程序加载的图片、旧浏览器)，第三方也可以故意引发，所以只有在客户端无法选择 Shield 看到的地址时才使用 `48`。`stats()` 里的 `quarantineWide`(Python、Go、Ruby 为 `quarantine_wide`)显示当前有多少个扩大的拦截，扩大时会写一行日志(`quarantine_widened`)。允许列表里的地址、已知爬虫和 `isProtected` 的调用方在扩大的范围内照常通过，由浏览器组装的请求不计入这个数量。一个 IPv4 /24 里同时最多拦截 64 个地址，和以前一样。
- 私有网段，以及比 /20 更大的网段，永远不会被拦截。
- 拒绝时返回的是普通的 `403 Forbidden`(`text/plain`，可以用 `blockResponse` 修改)，从不说明原因。
- 云端下发的规则如果宽泛到会命中普通流量，会在本地被丢弃。
- 云端变慢、不可用或限流时，本地规则继续生效，并通过 `onEvent` 通知你的应用。

还有一个需要了解的限制：拦截是针对地址的，所以当共享地址(办公室 NAT、运营商 NAT)背后的一个人碰了诱饵，这个地址背后的所有人在拦截期内都会被拒绝。`quarantineScope: 'ip+ua'` 和 `quarantineEscalate: true` 可以缓解这个问题，代价是更容易被绕过。

免费版看不到的情况(来自实测)：

- **避开这些路径的扫描。** 从不请求这 33 个路径、也不请求同类路径的扫描器不会被发现。
- **只跟随链接的爬虫，以及缓慢的猜测**，即单个地址每分钟产生的未找到(404)响应不到 120 次。
- **默认设置下，模板类扫描器要到很晚才会被拦下。** 在碰到诱饵路径之前，它可以发出很多请求。把默认只观察的两个信号改成拦截，就能更早拦下它：`scannerUa: 'block'` 会拒绝公开工具的默认 User-Agent，`burst: 'quarantine'` 会在一个地址一分钟内产生 120 次未找到响应之后拦截它。这两项请分别决定，因为 `burst: 'quarantine'` 也会拦到客户端会产生大量 404 的真实用户。从 6.4.2 起，由浏览器组装的请求仍会被统计和上报，但不再计入这种拦截：一个页面可以让浏览器请求任意多个不存在的路径。从 7.0.1 起，[诱饵](#免费版能做什么)一条中提到的程序也同样处理。
- **拦截是按进程进行的。** 有多个工作进程时，每个进程各自保存自己的列表，所以被拦截的地址只会被看到这次扫描的工作进程拒绝。种子能让每个工作进程都识别金丝雀，但不会共享拦截列表(共享需要 [Pro 引擎](#付费方案的功能))。
- **请求体里的金丝雀。** 引擎不读取请求体，所以表单字段或 JSON 正文里的金丝雀，只有在你的代码询问时才会被发现(`isDecoyCredential`，见[上文](#在自己的数据里埋设金丝雀))。
- **在请求到达应用之前就结束的攻击。** Web 服务器、TLS 库或语言运行时的内存缺陷，在请求到达中间件之前就已经得手，或者根本不会成为一个请求。这个软件包拦不住它。答案是让 Web 服务器、运行时及其依赖库保持最新补丁。
- **既不碰诱饵也不使用金丝雀的攻击者。** 把应用自身的失误(注入、错误的访问检查)串起来的攻击，看起来像普通请求。只有当被读取的数据里有埋设的金丝雀，并且那个值被使用时，才会被发现。

### 4. 搜索引擎、链接预览和 AI 爬虫直接放行

来自已知爬虫的请求，无论它请求哪个路径，即使它的地址在共享的拦截列表里，也永远不会被拒绝、拦截，也不会收到诱饵。原本会生效的规则只会被上报(`onEvent` → `crawler_pass`，`stats().crawlers`)，请求则继续交给你的应用。唯一的例外是替人抓取指定 URL 的服务，例如代用户浏览的 ChatGPT：它们的地址不会被拦截，但请求诱饵路径时会得到诱饵(见本节末尾)。

**识别爬虫只看它的来源地址，从不看 `User-Agent`。** 一个自称 `Googlebot`、却来自 Google 公布的地址段之外的请求，得不到任何优待。引擎内置了各运营方所公布地址段的快照(`CRAWLER_SNAPSHOT`，可用 `npx redme-shield crawlers` 查看)：

| id | 爬虫 | 运营方公布地址段的位置 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot 和 Google 的其他常规爬虫 | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google 的说明](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot 和 Google 的其他特殊爬虫 | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Google 应用户请求运行的抓取器。[Google 的列表](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)中除了 Site Verifier、Feedfetcher 和链接预览，还有 Google Apps Script(`UrlFetchApp`)、Cloud Tasks 和 Pub/Sub push：目标、请求头和请求体都由用户决定的 HTTP 客户端(其中哪些会从公布的地址段发出，Google 没有说明) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google 的用户触发代理 | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI 的爬虫，以及 ChatGPT 应用户请求发起的抓取(`chatgpt-user` 还包括 GPT Actions，即自定义 GPT 向外部 API 发起的 HTTP 调用) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot、Claude-SearchBot、Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot，以及 Perplexity 应用户请求发起的抓取 | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `naver` | Naver (Yeti) | [naverbot.json](https://searchadvisor.naver.com/doc/naverbot.json) ([Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall)) |
| `ccbot` | CCBot: Common Crawl(许多 AI 模型用来训练的网页存档) | [ccbot.json](https://index.commoncrawl.org/ccbot.json) ([Common Crawl](https://commoncrawl.org/ccbot)) |
| `amazonbot` · `amzn-searchbot` | Amazon(搜索与模型训练) | [amazonbot-ip-addresses.json](https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json) · [searchbot-ip-addresses.json](https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json) ([Amazon](https://developer.amazon.com/amazonbot)) |
| `mistral-index` · `mistral-user` | Mistral 的搜索索引，以及应用户请求发起的抓取 | [mistralai-index-ips.json](https://mistral.ai/mistralai-index-ips.json) · [mistralai-user-ips.json](https://mistral.ai/mistralai-user-ips.json) ([Mistral](https://docs.mistral.ai/robots)) |
| `meta` | facebookexternalhit、meta-externalagent 以及 Meta 的其他爬虫(Facebook、Instagram、Threads 上的链接预览) | 没有列表文件。Meta 的[爬虫页面](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)只说应该按地址加入白名单，却没有给出具体的地址，所以快照里收录的是 Meta 自己在公共路由注册库中为其网络(AS32934)维护的路由对象，并逐条与地区注册机构的持有者记录做了核对。只有快照：`crawlers update` 不会更新它。 |
| `telegram` | Telegram 的链接预览 | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram 的 [webhook 指南](https://core.telegram.org/bots/webhooks)点名了其中两个地址段) |
| `discord` | Discordbot 的链接预览 | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // 你不想特殊对待的运营方
  allowCrawlerCidrs: ['203.0.113.0/24'],        // 你自己的爬虫，或者表中没有的爬虫
  // knownCrawlers: 'off',                      // 或 REDME_SHIELD_CRAWLERS=off：对任何人都不特殊对待
}));
```

Python：`exclude_crawlers`、`allow_crawler_cidrs`、`known_crawlers="off"`。Go：`ExcludeCrawlers`、`AllowCrawlerCIDRs`、`KnownCrawlers: "off"`。环境变量：`REDME_SHIELD_CRAWLERS_EXCLUDE`、`REDME_SHIELD_CRAWLER_CIDRS`、`REDME_SHIELD_CRAWLERS=off`。

**更新的地址段需要你主动开启。** 引擎不会自己去联系任何人。如果你需要比快照更新的地址段，请运行 `npx redme-shield crawlers update`(比如放进定时任务)。它会下载上表中的列表(固定的 `https` 地址，不跟随重定向，每个列表限 1 MB 和 5 秒)，并写出 `redme-shield-crawlers.json`。然后用 `REDME_SHIELD_CRAWLERS_FILE=<该文件>` 启动引擎。在代码里可以调用 `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`、`RefreshCrawlerRanges(ctx)`)。

下载下来的列表，在下列情况下不会被采用：

- 无法下载，或者里面含有公网前缀以外的内容。
- 它的长度不到正在使用的列表的一半，或超过它的三倍。
- 它覆盖的地址空间超过正在使用的列表的三倍。不过，列表始终可以包含 128 个条目并覆盖 16,384 个 IPv4 地址，所以小型运营方新公布一个 /19 也能被采用。
- 单个运营方的列表覆盖超过 2,097,152 个 IPv4 地址(约占地址空间的 0.05%)，或所有运营方合计超过 4,194,304 个。

设置这些限制的用意是：一个来源如果突然公布成千上万个 /12 地址块，也不可能把互联网的大部分地址变成“爬虫”。列表未被采用时，正在使用的地址段保持不变，并返回原因(同时记录一次 `crawlers_update_kept`)。`crawlers update` 会做同样的检查，只写出引擎会采用的列表。被采用但增长超过一半的列表会被记录(`crawlers_list_grew`)。如果某个运营方确实超出了这些限制，请用 `allowCrawlerCidrs` 自己添加它的新地址段。

**按域名放行爬虫(需要主动开启)。** 有些运营方不公布地址段，而是说明用 DNS 验证：先查询该地址的名称(反向 DNS)，只有名称位于运营方的域名之下才接受，然后再查询这个名称，只有它指回同一个地址才算通过。设置 `crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)后，引擎就会对下面这些后缀，以及你添加的域名，做这样的验证：

| 接受的反向名称 | id | 依据的文档 |
| :--- | :--- | :--- |
| `googlebot.com` 之下的任意名称(`crawl-<地址>.googlebot.com`、`geo-crawl-<地址>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)：常规爬虫的反向 DNS 命名格式 |
| `google-proxy-<地址>.google.com` | `google-fetchers` | Google：用户触发抓取器的命名格式(它同时列出的 `gae.googleusercontent.com` 名称属于 Google Cloud 上客户自己的代码，不被接受) |
| `rate-limited-proxy-<地址>.google.com` | `google-special` | Google：特殊爬虫的命名格式 |
| `search.msn.com` 之下的任意名称 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot)：名称必须以 `search.msn.com` 结尾 |
| `applebot.apple.com` 之下的任意名称 | `applebot` | [Apple](https://support.apple.com/en-us/119829)：反向 DNS 位于 `*.applebot.apple.com` 域 |
| `web.naver.com` 之下的任意名称 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) 说明名称应以 `.naver.com` 结尾，并给出示例 `crawl.125-209-235-169.web.naver.com`；本规则收窄到该示例中的 `web.naver.com` 名称 |
| `crawl.commoncrawl.org` 之下的任意名称 | `ccbot` | [Common Crawl](https://commoncrawl.org/ccbot)：其 IPv4 地址的反向 DNS |
| `yandex.ru`、`yandex.net` 或 `yandex.com` 之下的任意名称 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots)：原文为 “names ending in yandex.ru, yandex.net or yandex.com” |

Google 只以两种形式说明它的 `google.com` 名称，引擎也只接受这两种：`google.com` 之下恰好一个标签，以 `google-proxy-` 或 `rate-limited-proxy-` 开头，后面跟着地址(数字、`a`–`f`、`-`)。`mail-sor-f41.google.com`、`ns1.google.com` 以及其他所有 `google.com` 名称都不是爬虫。每条规则都带有同一运营方地址段列表的 id。所以 `excludeCrawlers: ['google-fetchers']` 会同时关闭该运营方的地址段*和*它的 `google-proxy-*` 名称(`google-special` 同理)。`yandex` 在这里没有内置地址段列表，所以它的 id 只会关闭名称规则。Yandex 只说明了后缀，所以**它们之下的每一台主机都能通过验证，包括域名服务器和邮件服务器**。Naver 的其他机器人(Ads-Naver、Blueno)不在范围更窄的 `web.naver.com` 规则之内。如果需要，请用 `allowCrawlerCidrs` 添加它们的地址。

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // 指定域名就会开启 DNS 验证
```

**请填写你自己掌控的域名，不要照抄从反向查询中看到的名称。** 这个验证只能证明名称和地址是一对，所以它的价值就等于这个名称本身的可信度。名称按后缀匹配，`allowCrawlerDomains` 会拒绝下列任何一类域名，以及位于它们之下的域名。拒绝时会给出 `crawler_domain_refused` 警告，指明被拒绝的条目和原因。这属于配置错误，`npx redme-shield doctor` 也会报告它。仅有被拒绝的条目，不会自动开启查询。

| 被拒绝的 | 原因 | 示例 |
| :--- | :--- | :--- |
| 云服务商或服务器主机商给每个客户都分配的名称 | 服务商会同时创建反向名称和用来确认它的正向记录 | `amazonaws.com`(EC2：`ec2-….compute-1.amazonaws.com`)、`googleusercontent.com`(包括 `bc.` 和 `gae.`)、`azure.com`、`cloudapp.net`、`linode.com`、`linodeusercontent.com`、`vultr.com`、`vultrusercontent.com`、`ovh.net`、`your-server.de`(Hetzner)、`oraclecloud.com`、`hwclouds-dns.com`、`contaboserver.net`、`scw.cloud`、`secureserver.net`、`hetzner.com`、`leaseweb.net`、`1e100.net`、`compute.internal`，以及家庭宽带和移动网络连接的反向名称(`comcast.net`、`t-ipconnect.de`、`kornet.net`)等 |
| CDN 边缘节点 | 边缘节点会代表任何客户去你的源站抓取内容 | `cloudfront.net`、`akamaitechnologies.com`、`fastly.net`、`cloudflare.com` 等 |
| 动态 DNS 和通配地址服务 | 任何人都能注册一个名称，并指向任意地址 | `duckdns.org`、`no-ip.com`、`ddns.net`、`nip.io`、`sslip.io` 等 |
| 公共后缀 | 被互不相关的网站共用 | 单个标签(`com`)、`co.uk`、`com.au`、`or.kr`、`uk.com` 等(包里不附带 Public Suffix List 本身。国家代码之下的两段域名，如果第一个标签是 `co`、`com`、`net`、`org`、`gov`、`edu`、`ac` 或 `mil`，或者是该国注册机构的二级标签(`or.kr`、`ne.jp`、`me.uk`、`gob.mx` 等)，就会被拒绝。同样的字母出现在其他国家代码之下，例如 `hs.fi`、`ad.nl` 或 `go.co`，则是普通域名，会被接受) |
| 由 IP 地址派生的名称 | 每个地址一个名称，标识的是服务器，而不是爬虫 | `ec2-13-124-0-10.…`、`ip-51-77-1.eu`、`static.1.1.216.95.…` |
| `google.com` 及其之下 | 只有上面两种主机名形式才是 Google 的爬虫 | `google.com`、`mail.google.com` |

完整列表是 [tools/gen_crawlers.py](../tools/gen_crawlers.py) 中的 `RENTED_PTR`，三个引擎共用同一份。它没有列出每一家服务商：不在列表里的有效域名，会按你写的原样接受。请填写你自己的域名，不要填服务商的域名，也不要填你在反向查询里看到、但并不拥有其域名的名称。

查询的行为如下：

- 查询绝不会拖慢请求。当某条规则第一次要对一个不在任何公布地址段内的地址生效时，查询会在后台启动。这第一个请求按普通规则处理。得到答案后，该地址就会被放行，期间它受到的拦截也会被解除(`crawler_verified`)。
- 结果会被缓存：验证通过的缓存一天，未通过的缓存一小时，超时或解析器出错后缓存五分钟。
- 每次验证限时 300 ms(`crawlerDnsTimeoutMs`)。同时最多运行 8 个，每秒大约启动十个。
- 无法验证的地址，就只是不算爬虫。照常适用普通规则，不会更严格。
- Node.js 和 Go 会在时限到达时取消查询。Python 的系统解析器无法被中断，所以它把时限用在答案上(迟到的答案按查询失败处理)。为了不让一个响应缓慢的反向区域占满全部八个名额，同一个 /24(IPv4)或 /48(IPv6)同时最多进行两个查询。

这个功能不做什么：

- **无法识别 Slack。** Slack 只公布了其链接预览机器人的 `User-Agent`([api.slack.com/robots](https://api.slack.com/robots))：没有地址段，也没有 DNS 验证方法。因此把 `slack.com` 设为爬虫域名什么也验证不了；Slack 的地址带的是 Slack 的名称还是云服务商的名称，我们也无法从公开资料确认。Slackbot 与其他客户端同等对待，只有当它请求诱饵路径，或来自被拦截的地址时才有影响。相比之下，Discord 公布了地址段(见上表)。
- **租用服务器的反向名称不被接受**(见上面的表)。Google 那份列出在 Google Cloud 上运行客户自有代码的抓取器的列表(`user-triggered-fetchers.json`，名称为 `*.gae.googleusercontent.com`)，被有意排除在快照之外。Baidu 也说明了 DNS 验证，但我们试验的 Baiduspider 名称没有正向记录，所以没有内置。
- **别人让爬虫代为发起的抓取同样会放行，其中有些是通用的 HTTP 客户端。** 链接预览、`chatgpt-user`、`perplexity-user`、`google-fetchers` 和 `google-agents` 抓取某个 URL，是因为有人提出了请求，而任何人都可以提出请求。其中有些不只是页面抓取器：Google 的用户触发抓取器列表里有 Google Apps Script(`UrlFetchApp`)、Cloud Tasks 和 Pub/Sub push，OpenAI 的 `ChatGPT-User` 包含 GPT Actions。这些都是目标、请求头和请求体由用户自己决定的客户端。所以引擎对它们的处理不同于自行决定去向的爬虫。**它们的地址永远不会被隔离或拒绝**，即使出现在共享拦截列表中也一样。否则任何人都可以让这类服务抓取你网站的 `/.env`，把通过该服务访问你的其他所有人挡在门外。**但它们请求诱饵路径时，得到的就是诱饵**；重复使用金丝雀凭据的请求会被拒绝。其他请求全部放行。对应的 id 是 `google-fetchers`、`google-agents`、`chatgpt-user`、`perplexity-user` 和 `mistral-user`。链接预览(`meta`、`telegram`、`discord`)，以及把 ClaudeBot 和 Claude-User 放在同一份列表里的 Anthropic，与爬虫一样放行。如果你的应用把这类请求当作可信输入，请把该运营方排除：`excludeCrawlers: ['chatgpt-user']`(或 `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`)。来自爬虫地址的金丝雀回传会放行，而且每次都会上报。请把这样的上报当作警报。
- **Amazon 的 `Amzn-User` 不在表中。** 它公布的是约一千个云上的单个地址，截至 2026-12-31 已有一年多没有更新。期间被归还的地址，任何人都可以租到。
- **如果不希望某个爬虫访问**，请写在 `robots.txt` 里。`excludeCrawlers` 并不是拦截，它只取消特殊对待，之后该运营方与其他客户端一样处理。
- **这个地址必须是引擎能够担保的地址**，规则与 `allowIps` 相同。位于你没有声明的 CDN 或代理之后(第 2 步)时，爬虫的地址只是请求头里的一个声称，不会被认可。下面这些情况也一样：应用看到的是私有对端地址，但并没有 HTTP 代理写入请求头(NAT、四层负载均衡器、Kubernetes `externalTrafficPolicy: Cluster`，见第 2 步中的“没有任何东西写入这个请求头”)；或者应用位于私有网络里，而客户端能直接访问它。这时任何人只要在请求头里写上爬虫的地址，就能冒充爬虫通过。请声明你的代理配置，并且只让你的代理访问源站。
- **快照会过时。** 超过 180 天时，`npx redme-shield doctor` 会发出警告。此后迁移到新地址的爬虫，在你更新之前会被当作普通客户端。

### 5. 一条命令完成检查

```bash
npx redme-shield doctor          # CI 中加 --json，加 --offline 可跳过那一次只读的联网检查
```

Python(`python -m redme_shield doctor`)和 Go(`go run …/cmd/redme-shield@latest doctor`)中也有同样的命令，各自检查和测量自己的引擎。它会报告：

- 已安装的引擎版本及其完整性
- `.env` 的权限
- 密钥是否只在 `.env` 里而不在环境变量中(以及如何加载该文件)
- 你的代理设置，并给出需要添加的那一行配置
- 时钟偏差，以及规则服务器是否可以访问
- 这是哪个引擎；如果设置了 Pro 引擎的选项，会给出警告
- 一次自检，以及在这台机器上测得的开销

它不会打印任何密钥，不会打开端口，也不会发送遥测数据。对于 QA 流量，请设置 `REDME_SHIELD_TEST_TOKEN`，并发送请求头 `x-redme-shield-test: <token>`。规则照常响应，但不会拦截、统计或上报任何东西。

**带签名的规则更新。** 引擎只校验一种响应签名：用你的连接密钥对响应做的签名，放在 `x-shield-resp-sig` 响应头里。当规则更新不带这个响应头时，`doctor` 会说明这一点(如果看到了其他签名头，也会指出它的名称，但本版本不会校验它)。这时完整性依靠 TLS 和已签名的请求来保证。`REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` 会拒绝所有不带该响应头的更新。对于不发送这个响应头的服务器，这意味着任何规则更新都不会生效(本地规则继续有效，引擎会记录 `unsigned_lists`)。从 6.4.1 起，这是默认行为：不带有效签名的规则更新不会生效，不带签名的“未修改”响应也不算作一次新的更新。Redme 规则服务器会为每次更新签名。只有在使用不签名的规则服务器时，才需要设置 `REDME_SHIELD_REQUIRE_SIGNED_LISTS=0`，像 6.4.0 那样接受不带签名的更新。

### 实测开销

<p align="center">
  <img src="../assets/facts.png" alt="免费版的实测结果：Go、Node.js 和 Python 的单请求开销；200,000 个普通请求中被拒绝 0 个；210 个已知爬虫地址中放行 210 个。可用 bench/ 复现。" width="100%" />
</p>

6.2.0 处理普通请求的开销与 6.1.0 相同：只有在规则即将生效时，才会查询爬虫表。下面的数字是在一台 8 vCPU 的 Linux 机器上测得的，两个版本交替运行三次(Node.js 和 Python：p50 (p99) µs；Go：平均 µs)。

| 请求(6.1.0 → **6.2.0**) | Node.js | Python | Go |
| :--- | :---: | :---: | :---: |
| 普通请求 | 1.23 (1.56) → **1.24 (1.60)** | 8.81 (16.7) → **8.98 (17.5)** | 0.82 → **0.81** |
| 来自已拦截地址的请求 | 1.21 → **1.44** | 9.77 → **10.3** | 1.25 → **1.26** |
| 新的诱饵命中 | 19.4 → **20.9** | 49.1 → **52.4** | 8.48 → **8.65** |
| 爬虫地址请求诱饵路径(放行) | **1.99** | **10.9** | **1.13** |

来自已拦截地址的请求开销稍高，是因为在拒绝之前，会先对照爬虫表检查这个地址。`node bench/facts.mjs` 可以复现上图中的行为数据(被拒绝的普通请求数、被放行的爬虫地址数)。

6.4.3 在普通请求上的开销与 6.4.2 基本相同(Go 引擎多 0.04 µs)。用同样的方法，在一台 8 vCPU 的 Linux 机器上把两个版本交替测了三次(取三次的中位数)：Node.js 1.28 → **1.28** µs(p50)，Python 10.4 → **10.3** µs(p50)，Go 0.79 → **0.83** µs(平均)。来自已拦截地址的请求：1.59 → **1.62**、12.0 → **11.5**、1.21 → **1.23**。新的诱饵命中比以前开销大，因为一个诱饵里现在有多个秘密值，而且验证器由正文生成：20.4 → **29.1** µs(Node.js)，57.7 → **70.0** µs(Python)，8.4 → **11.8** µs(Go)。用 `isDecoyCredential` 检查的值如果不含金丝雀前缀，不会计算任何带密钥的哈希。

下面的表是在另一台机器上做的 6.0.4 → 6.1.0 对比。它显示中间件自身给单个请求增加的时间，在进程内测量(不含网络)，环境是一台 4 vCPU 的 Linux x86-64 云实例，Node.js 22.24、Python 3.11.2(WSGI 中间件)和 Go 1.22.10，取两次运行中较好的一次，6.0.4 与 6.1.0 在同一台实例、同一次会话中测量：

| 请求(6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 平均 µs |
| :--- | :---: | :---: | :---: |
| 普通请求 | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 已加载 50,000 个地址和 10,000 个网段的普通请求 | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| 经过代理(`X-Forwarded-For`，两项) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8 KB 的 `User-Agent` + 8 KB 的查询串，已加载列表 | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 来自新地址的诱饵命中(洪泛请求) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| 来自已拦截地址的请求 | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

有两条 Node.js 路径比 6.0.4 慢：经过代理的请求(+0.16 µs，因为多检查了一个被转发的地址，正是这一步让共享代理不会被整体拦截)，以及来自已拦截地址的请求(+0.13 µs)。一次诱饵响应的开销是 Node.js 13 µs、Python 44 µs、Go 8 µs，因为每个诱饵都要为请求方单独生成并签名。

在真实服务器上(wrk，只有一行的最小应用)，Python 中间件在 FastAPI/uvicorn 下每个请求约增加 25 µs，在 Flask/gunicorn 下增加 30–45 µs。这些数字在 6.0.4 和 6.1.0 中相同，是在最后一次 Python 优化之前测得的。对于处理时间以毫秒计的处理函数，这不到 1%。Express 和 Go `net/http` 的吞吐量，在有无中间件时的差别都在噪声范围内。

请求体从不会被读取，所以上传大小没有影响。在同一台实例上通过真实的 HTTP 测试，10 MB 的上传和 1.2 MB 的 JSON POST，在有无中间件时耗时相同，差别在多次运行之间的噪声范围内。可以用 `node bench/bench_node.mjs`、`python3 bench/bench_python.py`、`cd go && go test -run '^$' -bench .` 复现。如果超出 `bench/check.py` 中的某个上限，CI 会让构建失败。运行中的应用会在 `stats().overhead` 里报告它自己的数据。

---

## 接入 Redme 云端(可选)

免费版可以一直离线使用。免费连接后会增加规则更新、学习到的诱饵和漏洞提醒。付费功能还需要 [Redme Shield Pro 引擎](#付费方案的功能)，付费方案的工作区由 `init` 负责下载。应用代码无需改动。各个方案分别增加了什么，见 [README 中的方案对比](README.zh-CN.md#方案与价格对比)。

不加 `--offline` 运行 `init`，并在浏览器里批准一次：

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init    # Go
```

付费之前可以先免费连接(最多 2 个域名)。

`init` 会向 `.env` 写入这些值：

| 变量 | 含义 |
| :--- | :--- |
| `REDME_SHIELD_URL` | Redme 云端的地址 |
| `REDME_SHIELD_KEY_ID` | 你的密钥的 ID |
| `REDME_SHIELD_SECRET` | 你的密钥的 secret。请妥善保密，绝对不要提交到仓库 |
| `REDME_SHIELD_SEED` | 安装种子。没有连接时也会使用它 |

在服务器和 CI 上，请改为把同样的值放进你的平台的密钥存储中([需要自己设置密钥时](#需要自己设置密钥时服务器ci各平台))。没有密钥时，引擎以离线的开源引擎运行。

已连接的引擎会向云端发送什么、绝不发送什么，列在 [SECURITY.md](../SECURITY.md) 里。有一个细节需要了解：遥测会保留看起来像 URL 单词的路径片段(`wp-login.php`、`api`)，其余内容都替换为 `~<length>`。因此，在返回 404 的 URL 中，小写的用户名、slug 或短代码会按原样发送。设置 `REDME_SHIELD_TELEMETRY_PATHS=shape` 可以完全不发送路径单词，设置 `REDME_SHIELD_SBOM=0` 可以停止发送依赖清单(包名和版本)。

### 在控制台中验证安装

安装并连接 Shield 之后，除了在本地运行 `npx redme-shield selftest` 和 `npx redme-shield doctor`，还可以在 Redme 控制台([redme.ai/app?tab=shield](https://redme.ai/app?tab=shield))的 Shield 页面使用 **“验证安装”** 流程检查完整的上报链路。复制页面给出的一行终端验证命令，在你自己的机器或服务器上执行，测试事件到达后，控制台会立即切换为 **“已连接”**。

- Redme 服务器绝不会主动向客户 URL 发送未经请求的测试流量或探测请求，只有你自己执行命令时才会发送验证事件。
- 验证事件仅用于确认连接，会自动排除在检测统计、共享威胁名单以及规则或诱饵学习之外。

### “这个 IP 为什么被拦截”统一查询与立即解除

收到用户“打不开网站 / 无法访问”的反馈时，运维人员可以在控制台 Shield 页面的 **“这个 IP 为什么被拦截”** 查询框中输入任意 IPv4 或 IPv6 地址，在一处查看该地址是否命中了当前工作区的判定记录、共享威胁名单、CIDR/网段规则，或同一工作区其他服务器共享的拦截，并可当场解除拦截或加入允许列表。控制台中的解除或放行会在已连接引擎下一次带签名的规则刷新时生效(如需在代码中立即拉取，可调用 `refreshNow()` / `refresh_now()` / `RefreshNow(ctx)`)。

**需要了解的限制(单进程内存中的临时拦截)。** 只保存在单个应用进程内存中的短时临时拦截，如果引擎处于离线模式、上报尚未发出，或由不向服务器上报的本地规则触发，可能不会出现在控制台查询结果中。

- **如何排查：** 在对应服务器上查看运行中应用的 `shield.blocked({ ip })`(Python 与 Ruby 为 `blocked(ip=…)`，Go 为 `Blocked(…)`，PHP 为 `blocked(['ip' => …])`)、`stats().recent`、`onEvent` 回调，或每分钟一行汇总日志。
- **如何立即解除：** 将该地址加入 `REDME_SHIELD_ALLOW_IPS`(代码中为 `allowIps`)，或临时切换为 `REDME_SHIELD_MODE=observe` 停止拒绝请求，或重启持有该内存拦截记录的工作进程。对于 PHP 引擎，以及设置了 `REDME_SHIELD_STATE_DIR` 的 Ruby 引擎，本地拦截记录保存在该状态目录的文件中，到期或清理对应文件后即会解除。

### Slack、Teams 通知与 Shield Webhook

在控制台的通知设置中，可以把高优先级的 Shield 检测通知发送到 **Slack**、**Microsoft Teams** 的 Incoming Webhook URL，或发送到你自己的**带签名 HTTP Webhook** 接收地址。

- 遇到突发流量或短时间内大量命中时，通知会自动合并发送，避免刷屏聊天频道或冲垮接收端。
- 发送到聊天频道的通知只包含摘要与控制台链接，不会在群聊中暴露敏感目标路径、凭据或原始请求证据。

---

## 付费方案的功能

从 7.0.0 起，付费功能的代码不再包含在本软件包中。付费功能在 **Redme Shield Pro 引擎**中运行，它是面向 Shield Pro 和 Shield Ultra 工作区的独立商业软件包([方案对比](README.zh-CN.md#方案与价格对比))。它支持 Node.js、Python 和 Go；PHP 和 Ruby 只有开源引擎。

| 功能 | 方案 |
| :--- | :--- |
| 同一工作区的服务器之间共享拦截 | Pro、Ultra |
| 找出混在响应里流出去的密钥，并可替换你选定的种类 | Pro、Ultra |
| 随你的服务变化的诱饵 | Pro、Ultra |
| 用更多假页面困住攻击 AI | Ultra |
| 追踪不断更换地址的攻击者 | Ultra |

**获取方法。** 在付费方案下运行 `npx redme-shield init`(Python：`redme-shield init`，Go：`go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init`)。在浏览器中批准后，该命令会下载适合你项目的 Pro 引擎，校验 SHA-256，并放入 `redme-shield-pro/`。也可以在[控制台](https://redme.ai/app?tab=shield)中自行下载。它的名称、函数和设置与本软件包相同，直接取代本软件包，因此代码无需改动。

**使用本软件包时，** `REDME_SHIELD_DLP` 和 `REDME_SHIELD_MAZE` 这两项设置不起作用，引擎会用一行日志(`pro_engine`)说明。连接到付费方案的工作区时，也会有一行日志(`pro_engine_plan`)。本页的其他内容都不需要付费方案。6.4.0 至 6.5.2 的版本仍可按 MIT 许可使用。

免费连接带来的内容(拦截规则更新、学习到的诱饵、漏洞通知)包含在本软件包中。相关开关有两个：`REDME_SHIELD_USAGE=0` 停止发送供控制台使用的请求总数；`REDME_SHIELD_POLICY=off` 忽略规则服务器发送的、除拦截名单、学习到的诱饵和 `User-Agent` 规则以外的一切。

---

## 验证命令与链接

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # 性能门禁(3 个引擎)
node bench/pack_check.mjs     # npm 包的文件白名单
python3 bench/wheel_check.py --no-isolation  # Python wheel 和 sdist 的文件白名单(先执行：pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # 三种语言的安装往返测试，只能在一次性容器里运行(它会启动本地服务)
```

发布说明和迁移说明：[CHANGELOG.md](../CHANGELOG.md)。

- **介绍资料：** [doc4.ai/v/U23DEN](https://doc4.ai/v/U23DEN) · **产品页面：** [redme.ai/zh/open-source](https://redme.ai/zh/open-source) · **Shield 出故障时如何保持安全：** [redme.ai/zh/shield-safety](https://redme.ai/zh/shield-safety) · **找出你自己的薄弱点(Redme Spear)：** [redme.ai/zh/attack](https://redme.ai/zh/attack)
- **许可证与安全：** MIT([LICENSE](../LICENSE)，AI3 Inc.) · 报告漏洞：[support@redme.ai](mailto:support@redme.ai)([SECURITY.md](../SECURITY.md))
