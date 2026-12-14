<p align="center">
  <a href="https://redme.ai/zh/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield — 开源 AI 攻击防御框架" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.ja.md">日本語</a> ·
  <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm version" /></a>
  <a href="https://github.com/ai3inc/redme-shield"><img src="https://img.shields.io/badge/GitHub-ai3inc%2Fredme--shield-0f172a.svg?style=flat-square&logo=github" alt="GitHub" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://redme.ai/zh/open-source"><img src="https://img.shields.io/badge/Runtime-Node.js_%C2%B7_Python_%C2%B7_Go-0f172a.svg?style=flat-square" alt="Node.js · Python · Go" /></a>
  <a href="https://redme.ai/zh/open-source"><img src="https://img.shields.io/badge/Dependencies-Zero_(100%25_Stdlib)-34d399.svg?style=flat-square" alt="Zero Dependencies" /></a>
</p>

<p align="center">
  <a href="https://github.com/ai3inc/redme-shield"><strong>GitHub</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/zh/open-source"><strong>开源主页</strong></a> &nbsp;·&nbsp;
  <a href="https://doc4.ai/v/U23DEN"><strong>架构白皮书</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/zh/shield-safety"><strong>Fail-Open 安全设计</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/zh/shield"><strong>Redme 云端大脑</strong></a>
</p>

---

## 30 秒快速开始

**Redme Shield** 是一款 MIT 开源、零依赖的应用内边缘防御框架，在 **50+ 个线上生产端点**历经每周 **748,000+ 次自主 AI 黑客攻击**实战淬炼。每个请求的额外延迟:Node.js、Go 约 1µs,Python 进程内约 8µs(在真实 uvicorn/gunicorn 服务器上,中间件整体开销约为每请求 +25~45µs,为最后一次 Python 优化之前的测量值)([实测](#实测开销))，严格故障自动放行（Fail-Open），支持 **100% 离线独立运行**。

选择你的语言:一行安装,一行连接。两行都不需要账号。第二行会询问是否在浏览器中与 Redme 云端配对,加上 `--offline` 即可跳过。

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # 把 redme-shield 加入 package.json(只询问一次)· 向 .env 写入种子 · 在浏览器中配对
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — CLI 会给出适合所检测到框架的那一行
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # 随包安装;`python -m redme_shield init` 效果相同,但会先在当前文件夹中查找
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / 任何 ASGI 应用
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

`init` 在三种语言中做的事情相同:检测框架并给出要添加的代码行及位置(不会修改你的代码),向 `.env` 写入 `REDME_SHIELD_SEED`,并且在没有 `--offline` 时打开一次浏览器完成配对,再把密钥写入 `.env`。新建的 `.env` 只有所有者可读(权限 600);已有的 `.env` 保持原有的权限和所有者(其他用户可读时会提示你),原有内容也保持不变。开始浏览器配对之前会先确认能写入 `.env`,因此已签发的密钥不会因写入错误而丢失。此外,密钥不会显示在终端,`.gitignore` 不会被修改(如果其中没有 `.env` 会提示你)。

- `npx redme-shield init` 会询问一次 **“是否把 redme-shield 添加到此项目? (Y/n)”**,然后用项目自己的包管理器(npm、pnpm、yarn 或 bun — 根据 lockfile 判断)安装与当前运行的 CLI 完全相同的版本。`--yes` 跳过询问,`--no-install` 不运行包管理器。不在终端中(CI、管道)时不会运行任何命令:只打印该命令,并像以前的版本一样写出一份引擎文件副本。**在没有 `node_modules` 的检出中,默认答案是「否」**:包管理器会安装项目的全部依赖并运行它们的安装脚本。对不信任的仓库请使用 `--no-install`。
- `--offline` 在三种语言中都不发起任何网络请求(唯一的例外是 Node.js 的 `--offline --yes`:它会运行包管理器,而包管理器会连接其仓库)。

> **引擎从进程环境变量读取 `REDME_SHIELD_*`,而不是从 `.env` 读取。** 直接 `node app.js` 不会加载 `.env`:应用会以未配对状态运行,并提示一次没有种子。请加载该文件 — Node.js:`node --env-file=.env app.js`(20.6 及以上)或 `import 'dotenv/config'`;Next.js 和 NestJS 的 `ConfigModule` 会自行读取 `.env`。Python:`uvicorn --env-file .env …` 或 `load_dotenv()`(两者都需要 python-dotenv),或在 gunicorn 之前执行 `set -a; . ./.env; set +a`。Go:`set -a; . ./.env; set +a`、systemd 的 `EnvironmentFile=`,或 `github.com/joho/godotenv`。当这些值只在 `.env` 中而不在环境变量中时,`doctor` 会提示。

### 接入你的框架

```javascript
// Express / Connect / NestJS(在 NestFactory.create 之后)— 任何 `(req, res, next)` 形式的栈
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// 不用框架:标准 http 模块
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify:先注册 Connect 适配器
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa:包装后使用
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Next.js(Node.js 运行时:Next 16 的 `proxy.js` 或路由处理器):直接调用引擎。
// Node.js 上的 Hono(@hono/node-server)同理,`npx redme-shield init` 会给出那段代码。
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // 这里拿不到套接字地址,因此使用托管平台设置的转发请求头(请在下面第 2 步声明拓扑)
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

# Django — wsgi.py(asgi.py 用 ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http、Chi、Gin、Echo — 任何 http.Handler
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber — 通过 Fiber 自带的 net/http 适配器
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

Node.js 包**仅支持 ESM**(`import`;`require()` 自 Node.js 22 起可用)。边缘运行时(Edge 运行时上的 Next.js `middleware.js`、Cloudflare Workers、基于 Deno 的边缘函数)均不受支持:引擎是为 Node.js 服务器编写并测试的。在选择 `edge-light` 或 `workerd` 导出条件的运行时中导入本包,会加载一个替身模块:它输出一行(`[redme-shield] NOT ACTIVE …`)并放行所有请求,而不是报错 — 在迁移到 Node.js 运行时之前不会有任何保护(此时导出的 `UNSUPPORTED_RUNTIME` 为 `true`)。

**Go 模块路径。** 模块是 `github.com/ai3inc/redme-shield/go/v6`(Go 从 v2 起要求路径中带主版本号,`…/go@v6.x` 无法解析)。发布标签为 `go/v6.x.y`。单文件副本仍然可用:`npx redme-shield init --stack go --offline` 会写出 `internal/redmeshield/redme_shield.go`。

### 在自己的机器上验证

```bash
npx redme-shield selftest        # 或:python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

它在进程内的引擎上(不开套接字、不联网、不触碰你的应用)演示五件事:探测者拿到诱饵,同一地址随后被拒绝,普通客户端通过,已知爬虫不会收到诱饵,本地客户端永远不会被拒绝。

正因为最后一点,`curl http://localhost:3000/.env` 看起来很奇怪:每次都得到诱饵,却从不出现 403。**回环地址和私有地址永远不会被隔离**,这是有意的设计(健康检查、你自己的代理、你自己的机器)。要在运行中的应用上看到真实的流程,请在本地代理会添加的请求头里写一个文档专用地址:

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200,带金丝雀的诱饵
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 之后 30 分钟内返回 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot 的地址:到达你的应用(404)
```

这样可行,是因为请求来自私有地址(你的机器),引擎把它当作追加了该请求头的代理;互联网上的客户端做不到同样的事,除非你的拓扑允许(见下面第 2 步)。已配对的引擎不会上报任何关于回环和私有客户端的信息,所以本地直接 `curl` 不会出现在控制台中(上面的文档专用地址会像其他探测者一样被上报)。

### 需要自己设置密钥时(服务器、CI、各平台)

浏览器配对需要人工操作一次。其他地方,请把 `init` 写入的三个值(`REDME_SHIELD_URL`、`REDME_SHIELD_KEY_ID`、`REDME_SHIELD_SECRET`)以及 `REDME_SHIELD_SEED` 放进平台保存机密的位置(或在控制台 [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield) 创建密钥)。变量名在 Node.js、Python 和 Go 中相同。没有密钥时引擎以离线开源引擎运行;没有种子时,金丝雀在重启后失效。

| 位置 | 做法 |
| :--- | :--- |
| **服务器上的 `.env`** | 使用 `init` 写出的文件(权限 600),按上文方式加载。不要提交到仓库。 |
| **Docker** | `docker run --env-file` **不会**去掉引号 — 请写成不带 `init` 所加引号的 `KEY=value`,或用 `-e KEY` 传入。Compose 的 `env_file:` 可以接受带引号的写法。不要把 `.env` `COPY` 进镜像。 |
| **systemd** | 在 unit 中写 `EnvironmentFile=/etc/myapp/redme-shield.env`(root 所有、权限 600);带引号也可以。 |
| **Kubernetes** | 创建 `Secret`,用 `envFrom.secretRef` 注入。同时声明代理拓扑(下面第 2 步)。 |
| **Vercel** | Project → Settings → Environment Variables。引擎运行在 Node.js 运行时的函数和路由处理器(Next.js `proxy.js`)中,不能运行在 Edge Middleware 中。每个函数实例各自保存隔离记录;配对后它们共享封禁列表。 |
| **Netlify** | Project configuration → Environment variables。仅支持 Functions(Node.js);Edge Functions 运行在 Deno 上,不受支持。 |
| **Cloudflare Workers / Pages Functions** | **不支持。** Workers 可通过 `nodejs_compat` 标志提供 Node.js 模块(兼容日期 2026-08-04 起默认开启),但本引擎面向 Node.js 服务器:在 Workers 上,包会加载一个放行所有请求的替身模块并给出提示。请在 Cloudflare 后面的源站上运行引擎,并把 Cloudflare 声明为代理(下面第 2 步)。 |
| **CI** | 使用仓库或组织的 secrets,并作为环境变量提供给任务。`npx redme-shield scan` 和 `doctor --json` 从环境变量读取;CI 中不需要 `init`。 |

```bash
npx redme-shield scan --app my-service     # 面向 worker / 容器 / CI 的本地运行时 SBOM 与 Dockerfile root 权限链检查
```

---

## 为什么选择 Redme Shield？

- **每日新增 0-Day 依赖漏洞不可避免：** 现代应用包含数百个开源依赖包，新 CVE 每天都在爆发，仅靠修补永远存在时间差。
- **静态 WAF 反而训练了 AI 攻击机器人：** 自主 LLM 扫描器每发 1 次请求就切换 10,000+ 住宅代理 IP，并利用 `403` 拦截响应反向优化攻击载荷。
- **尽早发现侦察,随后将其拒之门外：** `redme-shield` 在进程内存中监视常见扫描器词表中包含的 33 个路径(`/.env`、`/.git/config`、`/.aws/credentials`、`/id_rsa`、`/backup.sql` 等)。第一次命中时返回带有签名金丝雀的诱饵(33 个中有 29 个符合对应文件的语法,SSH 密钥和 `.htpasswd` 路径以一段简短文本应答),此后拒绝该客户端的请求,并在金丝雀通过请求头、Cookie、Basic 凭据、查询串或路径返回时检测到它(不读取请求体)。同时内置了避免误伤正常用户的[保护机制](#在生产环境中安全使用)。从不触碰这些路径的扫描器,仅靠开源引擎无法发现。

<p align="center">
  <img src="../assets/how-it-works.png" alt="工作方式: 请求 /.env 的扫描器先得到带金丝雀的诱饵(200),此后 30 分钟内一律 403;其他请求照常到达你的应用" width="100%" />
</p>

---

### MIT 开源版开箱即用的功能

- **零依赖原生运行时:** Node.js、Python(ASGI/WSGI)、Go(`net/http`)均为纯标准库实现。
- **Mirage HTTP 200 诱饵:** 对已知的探测路径,返回一次带有签名金丝雀的诱饵(33 个中有 29 个符合 dotenv、git config、AWS INI、Docker `auths`、SQL 转储、Spring `env` 等对应文件类型的语法);该客户端之后的请求在隔离期内被拒绝。
- **更换地址也能追踪的金丝雀:** 金丝雀使用由安装种子(`REDME_SHIELD_SEED`)派生的密钥进行 HMAC 签名。因此所有工作进程和实例都能识别它,重启后依然有效,只要它出现在请求头或 URL 中(Bearer 或 Basic 凭据、Cookie、任意请求头、查询串、路径)。引擎不读取请求体(JSON、表单),因此请求体中的金丝雀无法发现。工具在凭据请求头中重放时会被隔离。通过 URL、其他请求头或浏览器请求到达的金丝雀只拒绝该次请求并上报(`canary_seen`),不隔离任何人,因为其他网站的页面可以让访问者的浏览器发出这样的请求。Cookie 中的金丝雀仅上报。
- **已知爬虫直接放行:** 按来源地址(运营方公布的地址段,可选的反向 DNS 验证)识别搜索引擎、链接预览和 AI 爬虫,不拒绝、不隔离、不返回诱饵。仅凭爬虫的 `User-Agent` 得不到任何优待。[详情与局限](#4-搜索引擎链接预览和-ai-爬虫直接放行)。
- **严格 Fail-Open 与 Anti-SPOF 架构:** 普通请求的开销为微秒级([实测](#实测开销));RFC1918/回环地址在结构上不受影响;任何内部错误都会直接放行到应用。
- **本地运行时 SBOM 与 root 链扫描器:** `npx redme-shield scan` 在本地检查 lockfile 和 Dockerfile 的 `root`(`UID 0`)执行。

---

## 在生产环境中安全使用

<p align="center">
  <img src="../assets/fact-zero-refused.png" alt="来自浏览器、监控和 Webhook 的 20 万个普通请求中被拒绝 0 个 — 可用 node bench/facts.mjs 复现" width="100%" />
</p>

会拦截正常客户的防护工具,迟早会被卸载。以下功能正是为了避免这种情况。

**首先,为安装设置种子。** `npx redme-shield init` 会把 `REDME_SHIELD_SEED` 写入 `.env`(也可以自行设置:32 位以上的随机字符串,所有实例使用同一个值)。这样金丝雀在重启后仍然有效,并且所有工作进程都能识别。没有种子时,金丝雀只属于单个进程,引擎会在启动时提示一次。更换种子会使之前发出的金丝雀全部失效,因此请在所有实例上同时更换。种子不会出现在日志或上报中。

### 1. 先观察,再执行,一行回滚

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 不拦截、不欺骗,只做统计
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // 请自行为该路由加上访问控制
```

通过 `stats().observe` 可以查看“如果执行会被拦截的请求”:按规则统计的数量、排名靠前的路径,以及携带会话 Cookie 或凭据的请求占比(用于判断是否可能是真实用户的启发式指标)。确认无误后删除这两个变量即可。执行后如出现问题,用下面一行回滚:

```bash
REDME_SHIELD_MODE=observe      # 继续统计,停止拦截
REDME_SHIELD_DISABLED=1        # 紧急开关:不执行规则、不联网,全部放行
```

### 2. 声明代理拓扑

客户端地址的可信程度取决于报告它的那一跳。在没有任何设置时,直连请求使用套接字地址;位于私有地址对端(自有代理)之后时,使用 `X-Forwarded-For` 最右侧的一项 —— 即该代理追加的值。更靠左的值是他人写入的,只被视为“声明”:它可以把隔离范围收窄到被转发的单个客户端(这样经过共享代理或 CDN 边缘节点的一次探测不会连带封锁其后的所有用户),但绝不会被当作身份信任,不会用于白名单匹配,也不会单凭该值进行隔离。

**默认值的已知限制。** 未声明的 CDN 边缘节点与伪造请求头的客户端无法区分,因此探测者可以通过添加伪造的 `X-Forwarded-For` 项来绕过**本地隔离** —— 在单层 nginx/ALB 之后同样成立,即使只在第一次探测时添加也成立。诱饵、金丝雀检测和配对的封禁列表仍然有效,被绕过的只是 30 分钟的本地封禁。**如果应用前面恰好只有一层代理,并且该代理之前没有 CDN 或其他代理,请设置 `REDME_SHIELD_TRUST_PROXY_HOPS=1`。** 这样即可堵住该缺口,行为与 6.0 相同。运行中的应用在至少十分钟内通过单跳观察到许多不同的客户端且没有 CDN 迹象时,会输出一次 `proxy_hint`;如果看到 CDN 请求头,则改为输出 `cdn_hint`,此时不要把 hops 设为 1,而应按下表声明 CDN。

**连续两层或更多自有代理的拓扑**(负载均衡之后的 Ingress,无 CDN):没有设置时,最右侧一项是私有地址,因此 IP 隔离不会生效(配对的封禁列表仍会与被转发的地址匹配)。请声明 `REDME_SHIELD_TRUSTED_PROXIES=private` —— 但前提是这些代理各自追加它所看到的地址,并且第一层代理能看到真实的客户端地址。如果前面有改写源地址的环节(SNAT、Docker 网桥、`externalTrafficPolicy: Cluster` 的 Kubernetes Service),左侧一项就是客户端写入的值,不要声明。

**没有任何东西写入请求头(只有 NAT 或四层负载均衡)。** 有些部署在前面并没有 HTTP 代理,peer 地址却是私有地址:`externalTrafficPolicy: Cluster` 的 `LoadBalancer` 类型 Kubernetes `Service`、Docker 发布端口、改写源地址的 NAT 网关或纯 TCP 负载均衡等。此时应用看到的是私有 peer,而只有一项的 `X-Forwarded-For` 是*客户端*自己写的。若不做任何声明,引擎会把这一项当作客户端地址,于是互联网上的任何人只要发送 `X-Forwarded-For: 66.249.66.1` 就会被当作 Googlebot:所有规则都放行,也不会被隔离。只声明客户端 IP 请求头而不声明代理网段的配置有同样的风险。请如实声明。如果没有任何 HTTP 代理写入该请求头,就忽略它:在代码中设置 `trustProxy: false`(Python 为 `trust_proxy=False`,Go 为 `NoTrustProxy: true`;没有对应的环境变量),或保留真实的源地址(Kubernetes 用 `externalTrafficPolicy: Local`)。如果确有代理写入该请求头,就声明该代理(`REDME_SHIELD_TRUST_PROXY_HOPS=1`,或 `REDME_SHIELD_TRUSTED_PROXIES=<其地址>`),并且只允许它访问应用。

**锁定源站,并让代理写入请求头。** 无论如何声明,都应只允许 CDN/代理访问源站(防火墙或安全组)。仅声明客户端 IP 请求头而不声明代理网段的配置,以及 `REDME_SHIELD_TRUST_PROXY_HOPS` 为 2 或更大的配置,会信任任何能连接到应用前置代理的人;能直接访问该代理的人可以把任意地址冒充为客户端并使其被隔离(对这两种设置,引擎都会在启动时警告一次)。声明网段后,只接受经由这些网段到达的请求中的请求头。应用前置代理必须追加或覆盖 `X-Forwarded-For`(nginx:`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`);原样透传客户端请求头的代理会让任何人都能冒充任意地址。

声明拓扑后,将按地址严格隔离。

| 应用前端 | 设置 |
| :--- | :--- |
| 无(客户端直连) | 无需设置 |
| 只有 NAT 或四层负载均衡(没有任何东西写入请求头:Kubernetes `externalTrafficPolicy: Cluster`、Docker 发布端口) | 在代码中设置 `trustProxy: false`(Python `trust_proxy=False`,Go `NoTrustProxy: true`) |
| 一台会追加 `X-Forwarded-For` 的代理/负载均衡(nginx、AWS ALB、Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 两层或更多各自追加所见地址的私有代理,前面没有 CDN 和 NAT | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare → 应用 | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips 中的网段>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → 负载均衡 → 应用 | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare 网段>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| 只传递一个客户端地址请求头的平台(请求头名称见平台文档) | `REDME_SHIELD_CLIENT_IP_HEADER=<该请求头>` |

也可以用代码选项(`trustedProxies`、`clientIpHeader`、`trustProxyHops`)进行同样的设置。发现未声明的代理时会输出一次警告。

### 3. 不误伤正常用户

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 已验证的登录/付费用户:只告警,不拦截
  allowPaths: ['/webhooks/', '/healthz'],                // 支付回调、健康检查:跳过所有规则
  allowIps: ['203.0.113.0/24'],                          // 办公网、监控、自有扫描器(见下方说明)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` 只与引擎能够确认的地址匹配** —— 套接字地址,或由自有代理跳点证明的地址。仅仅出现在转发请求头中的地址不会被放行(否则一行伪造的请求头就能关闭所有规则)。位于 CDN 之后时,必须声明拓扑(第 2 步),白名单才会对其客户端生效。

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

**`isProtected` 必须基于已验证的身份进行判断。** 请将中间件挂载在会话/认证中间件之后,或在钩子内校验会话。仅检查 Cookie 或请求头“是否存在”,攻击者同样可以满足,从而使拦截失效。钩子只在规则即将生效时才会被调用,对普通请求没有额外开销。

无需配置即生效的限制:隔离以单个地址为单位,保存在内存中,默认 30 分钟;私有网段和大于 /20 的网段不会被封锁。拦截响应是普通的 `403 Forbidden`(`text/plain`,可用 `blockResponse` 修改),不说明原因。云端下发的规则如果宽泛到会命中普通流量,会在本地被丢弃。云端变慢、中断或限流时,本地规则继续生效,并通过 `onEvent` 通知应用。 需要了解的一个限制:隔离以地址为单位,因此共享地址(办公室 NAT、运营商 NAT)后面只要有一个人触碰诱饵,该地址的所有用户在隔离期内都会被拒绝。可用 `quarantineScope: 'ip+ua'` 和 `quarantineEscalate: true` 缓解,代价是更容易被绕过。

开源引擎看不到的情况(基于实测):

- **避开这 33 个路径的扫描。** 这些路径来自以文件为主的词表(SecLists 的 `quickhits`、`common`,dirsearch)。只含目录名的词表和 API 路由词表中一个也没有。
- **只跟随链接的爬虫,以及缓慢的猜测。** 单个地址每分钟 404 响应少于 120 次的探测无法发现。
- **模板类扫描器在默认设置下较晚才被拦下。** 实测中,某扫描器在触及第一个诱饵路径之前发送了约 1,700 个请求。把仅观察的信号改为执行可以早得多地拦下:`scannerUa: 'block'` 拒绝公开工具的默认 User-Agent,`burst: 'quarantine'` 隔离一分钟内产生 120 次 404 响应的地址。两者请分别决定:`burst: 'quarantine'` 也可能隔离产生大量 404 的正常用户。
- **隔离以进程为单位。** 有多个工作进程时,各自维护自己的列表,因此被隔离的地址只会被看到该探测的工作进程拒绝。种子只让所有工作进程都能识别金丝雀,并不共享隔离列表(共享列表属于连接云端后的功能)。
- **请求体中的金丝雀。**

### 4. 搜索引擎、链接预览和 AI 爬虫直接放行

<p align="center">
  <img src="../assets/fact-crawlers-pass.png" alt="177 个已知爬虫地址中放行 177 个;按地址而非 User-Agent 识别爬虫 — 可用 node bench/facts.mjs 复现" width="100%" />
</p>

来自已知爬虫的请求,无论请求哪个路径,即使其地址在已配对的封禁列表中,也不会被拒绝、隔离或返回诱饵。原本会生效的规则会被上报(`onEvent` → `crawler_pass`、`stats().crawlers`),请求继续交给你的应用。

**识别爬虫只看来源地址,从不看 `User-Agent`。** 从 Google 公布的地址段之外发来、自称 `Googlebot` 的请求得不到任何优待。引擎内置了各运营方所公布地址段的快照(`CRAWLER_SNAPSHOT`,可用 `npx redme-shield crawlers` 查看)。

| id | 爬虫 | 运营方公布地址段的位置 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot 等 Google 常规爬虫 | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot 等 Google 特殊爬虫 | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Google 应用户请求运行的抓取器。[Google 的列表](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)中除 Site Verifier、Feedfetcher、链接预览外,还有 Google Apps Script(`UrlFetchApp`)、Cloud Tasks 和 Pub/Sub push:目标、请求头和请求体都由用户决定的 HTTP 客户端(其中哪些从公开网段发出,Google 并未说明) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google 的用户触发代理 | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI 的爬虫以及 ChatGPT 应用户请求发起的抓取(`chatgpt-user` 还包括 GPT Actions,即自定义 GPT 向外部 API 发起的 HTTP 调用) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot, Claude-SearchBot, Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot 以及 Perplexity 应用户请求发起的抓取 | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `meta` | facebookexternalhit、meta-externalagent 等 Meta 爬虫(Facebook、Instagram、Threads 的链接预览) | 没有列表文件。Meta 的[爬虫文档](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)只说应按地址放行,但没有给出地址。因此快照中收录的是 Meta 在公共路由注册库中自行维护的本网络(AS32934)路由对象,并逐块与地区注册机构的持有者记录做了核对。仅限快照 — `crawlers update` 不会更新它。 |
| `telegram` | Telegram 链接预览 | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram 的 [Webhook 指南](https://core.telegram.org/bots/webhooks)列出了其中两个地址段) |
| `discord` | Discordbot 链接预览 | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // 不想特殊对待的运营方
  allowCrawlerCidrs: ['203.0.113.0/24'],        // 你自己的爬虫,或表中没有的爬虫
  // knownCrawlers: 'off',                      // 或 REDME_SHIELD_CRAWLERS=off: 不对任何人特殊对待
}));
```

Python: `exclude_crawlers`、`allow_crawler_cidrs`、`known_crawlers="off"`。Go: `ExcludeCrawlers`、`AllowCrawlerCIDRs`、`KnownCrawlers: "off"`。环境变量: `REDME_SHIELD_CRAWLERS_EXCLUDE`、`REDME_SHIELD_CRAWLER_CIDRS`、`REDME_SHIELD_CRAWLERS=off`。

**获取更新的地址段需要你主动开启。** 引擎不会自行连接任何地方。需要比快照更新的地址段时,运行 `npx redme-shield crawlers update`(例如放在定时任务里):它下载上表中的列表(固定的 `https` 地址、不跟随重定向、每个列表 1 MB 和 5 秒),写出 `redme-shield-crawlers.json`;然后用 `REDME_SHIELD_CRAWLERS_FILE=<该文件>` 启动引擎。代码中可调用 `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`、`RefreshCrawlerRanges(ctx)`)。下载失败、含有非公网前缀、长度不到当前列表一半或超过当前列表三倍的列表不会被采用;覆盖的地址空间超过在用列表三倍的列表(列表始终可以包含 128 个条目并覆盖 16,384 个 IPv4 地址,因此小型运营方新公布一个 /19 也会被采用)、单个运营方覆盖超过 2,097,152 个 IPv4 地址(约占地址空间的 0.05%)的列表、所有运营方合计超过 4,194,304 个的列表同样不会被采用:即使来源突然公布成千上万个 /12 地址块,也不会让互联网的大部分地址变成「爬虫」。条目按原样计数,重叠的条目只会算得更多,不会更少。正在使用的地址段保持不变,并返回原因(同时记录一次 `crawlers_update_kept` 日志);`crawlers update` 做同样的检查,只写入引擎会采用的列表。被采用但增长超过一半的列表会被记录(`crawlers_list_grew`)。如果某个运营方确实超出了这些上限,请用 `allowCrawlerCidrs` 自行添加它的新地址段。

**按域名放行爬虫(需主动开启)。** 有些运营方不公布地址段,而是说明用 DNS 验证:查询该地址的名称(反向 DNS),仅当名称位于运营方域名之下才认可,然后再查询该名称,仅当它指回同一地址时才接受。设置 `crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)后,引擎会对下列后缀以及你添加的域名执行这一验证。

| 接受的反向名称 | id | 依据文档 |
| :--- | :--- | :--- |
| `googlebot.com` 之下的任意名称(`crawl-<地址>.googlebot.com`、`geo-crawl-<地址>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests):通用爬虫的反向 DNS 掩码 |
| `google-proxy-<地址>.google.com` | `google-fetchers` | Google:用户触发抓取器的掩码(同时列出的 `gae.googleusercontent.com` 名称属于 Google Cloud 上的客户代码,不接受) |
| `rate-limited-proxy-<地址>.google.com` | `google-special` | Google:特殊爬虫的掩码 |
| `search.msn.com` 之下的任意名称 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot):名称须以 `search.msn.com` 结尾 |
| `applebot.apple.com` 之下的任意名称 | `applebot` | [Apple](https://support.apple.com/en-us/119829):反向 DNS 位于 `*.applebot.apple.com` 域 |
| `web.naver.com` 之下的任意名称 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) 说明检查是否以 `.naver.com` 结尾,并以 `crawl.125-209-235-169.web.naver.com` 为例;规则收窄到该示例中的 `web.naver.com` 名称 |
| `yandex.ru`、`yandex.net` 或 `yandex.com` 之下的任意名称 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots):“names ending in yandex.ru, yandex.net or yandex.com” |

Google 只以两种形式说明其 `google.com` 名称,引擎也只接受这两种:`google.com` 之下恰好一个标签,以 `google-proxy-` 或 `rate-limited-proxy-` 开头,后面跟着地址(数字、`a`–`f`、`-`)。`mail-sor-f41.google.com`、`ns1.google.com` 以及其他所有 `google.com` 名称都不是爬虫。每条规则都带有同一运营方地址段列表的 id,因此 `excludeCrawlers: ['google-fetchers']` 会*同时*关闭该运营方的地址段和它的 `google-proxy-*` 名称(`google-special` 同理;`naver` 和 `yandex` 在本包中未内置地址段列表,它们的 id 只关闭名称规则)。Yandex 只说明了后缀,所以**其下的所有主机(包括域名服务器和邮件服务器)都能通过验证。** Naver 的其他机器人(Ads-Naver、Blueno)不在收窄后的 `web.naver.com` 规则之内,需要时请用 `allowCrawlerCidrs` 添加它们的地址。

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // 指定域名即开启 DNS 验证
```

**请指定你自己掌控的域名,而不是从反向查询中复制的名称。** 这个验证只能证明名称与地址是一对,所以它的价值就等于名称本身的可信度。名称按后缀匹配,`allowCrawlerDomains` 会拒绝下列任何一种域名,或位于其下的域名。拒绝时会给出指明条目和原因的 `crawler_domain_refused` 警告(这是配置错误;`npx redme-shield doctor` 也会报告),而仅有被拒绝的条目不会开启查询。

| 被拒绝的 | 原因 | 示例 |
| :--- | :--- | :--- |
| 云厂商或服务器主机发给每个客户的名称 | 厂商会同时创建反向名称和用于确认它的正向记录 | `amazonaws.com`(EC2:`ec2-….compute-1.amazonaws.com`)、`googleusercontent.com`(含 `bc.`、`gae.`)、`azure.com`、`cloudapp.net`、`linode.com`、`linodeusercontent.com`、`vultr.com`、`vultrusercontent.com`、`ovh.net`、`your-server.de`(Hetzner)、`oraclecloud.com`、`hwclouds-dns.com`、`contaboserver.net`、`scw.cloud`、`1e100.net`、`compute.internal` … |
| CDN 边缘节点 | 边缘节点替任何客户回源抓取 | `cloudfront.net`、`akamaitechnologies.com`、`fastly.net`、`cloudflare.com` … |
| 动态 DNS 与通配地址服务 | 任何人都能注册名称并指向任意地址 | `duckdns.org`、`no-ip.com`、`ddns.net`、`nip.io`、`sslip.io` … |
| 公共后缀 | 被互不相关的网站共用 | 单个标签(`com`)、`co.uk`、`com.au`、`or.kr`、`uk.com` …(不随包附带 Public Suffix List:国家代码之下的两段域名,当首个标签为 `co`、`com`、`net`、`org`、`gov`、`edu`、`ac`、`mil`,或是该国注册局的二级标签(`or.kr`、`ne.jp`、`me.uk`、`gob.mx` …)时会被拒绝;同样的字母在其他国家代码之下(`hs.fi`、`ad.nl`、`go.co`)是普通域名,会被接受) |
| 由 IP 地址派生的名称 | 每个地址一个名称,标识的是服务器而不是爬虫 | `ec2-13-124-0-10.…`、`ip-51-77-1.eu`、`static.1.1.216.95.…` |
| `google.com` 及其下 | 只有上面两种主机名形式才是 Google 的爬虫 | `google.com`、`mail.google.com` |

完整列表是 [tools/gen_crawlers.py](../tools/gen_crawlers.py) 中的 `RENTED_PTR`,三个引擎共用一份。它并未列出所有厂商:不在其中的有效域名会按你写的原样接受。请填写你自己拥有的域名,不要填厂商的域名,也不要填在反向查询里看到、但你并不拥有其域名的名称。

查询不会拖慢任何请求。当规则第一次将要作用于不在任何公布地址段内的地址时,查询在后台启动;这第一个请求按普通规则处理。得到答案后,该地址即被放行,期间受到的隔离会被解除(`crawler_verified`)。结果会被缓存(验证通过保存一天,未通过一小时,超时或解析器错误五分钟),单次验证限时 300 ms(`crawlerDnsTimeoutMs`),同时最多 8 个,每秒大约最多启动 10 个。未能验证的地址只是不算爬虫,照常适用普通规则(不会更严格)。Node.js 和 Go 会在时限到达时取消查询。Python 无法中断系统解析器,因此把时限用在答案上(迟到的答案按失败处理),并且一次查询会一直占着名额,直到解析器放弃(通常约 5 秒);为了让一个响应缓慢的反向区域无法占满八个名额,同一个 /24(IPv4)或 /48(IPv6)同时最多进行两个查询。超过时限的查询(其答案本来就会被丢弃)不再占用这八个名额,它所在的 /24 或 /48 在五分钟内不再发起新查询,并且最多只允许 24 个这样的查询继续等待解析器 — 因此即使缓慢的区域分散在许多地址块中,也不会妨碍其他爬虫的验证。

此功能不做的事:

- **无法识别 Slack。** Slack 只公布了其链接预览机器人的 `User-Agent`([api.slack.com/robots](https://api.slack.com/robots)),既没有地址段,也没有 DNS 验证方法。因此把 `slack.com` 设为爬虫域名什么也验证不了;Slack 的地址带的是 Slack 的名称还是云厂商的名称,我们未能从公开资料确认。Slackbot 与其他客户端同等对待(只有当它请求诱饵路径,或来自被隔离、被封禁的地址时才有影响)。Discord 则公布了地址段(见上表)。
- **不接受租用服务器的反向名称**(见上表);Google Cloud 上运行客户自有代码的抓取器列表(`user-triggered-fetchers.json`,名称为 `*.gae.googleusercontent.com`)也有意未收入快照。Baidu 同样说明了 DNS 验证,但我们测试的 Baiduspider 名称没有正向记录,所以未内置。
- **别人让爬虫代为发起的抓取同样放行,其中有些是通用 HTTP 客户端。** 链接预览、`chatgpt-user`、`perplexity-user`、`google-fetchers`、`google-agents` 是应某个人的请求去抓取 URL 的,而任何人都可以提出请求。其中有些不只是抓取页面:Google 的用户触发抓取器列表包含 Google Apps Script(`UrlFetchApp`)、Cloud Tasks 和 Pub/Sub push,OpenAI 的 `ChatGPT-User` 包含 GPT Actions —— 目标、请求头和请求体都由用户决定的客户端。经由它们转发的探测会到达你的应用而不是诱饵(仍会以 `crawler_pass` 上报)。**默认包含它们的原因:** 排除它们会给任何人提供更廉价的攻击手段。让这些服务去抓取你站点的 `/.env`,它们的共享地址就会被隔离 30 分钟,通过该服务访问你站点的其他所有人也会被挡在门外。放行的代价只是这些请求得到的是没有防护层时应用本来会给出的响应;33 个诱饵路径本来就是公开的。如果你的应用把这类请求当作可信输入,请把该运营方排除:`excludeCrawlers: ['chatgpt-user']`(或 `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`)。来自爬虫地址的金丝雀重放同样放行,但每次都会上报 — 请把这类上报当作警报。
- **地址必须是引擎能够担保的地址** — 与 `allowIps` 的规则相同。在未声明拓扑的 CDN 或代理之后(第 2 步),爬虫地址只是请求头里的一个声称,不会被认可。如果没有任何 HTTP 代理写入请求头,应用却看到私有 peer 地址(NAT、四层负载均衡、Kubernetes `externalTrafficPolicy: Cluster`;见第 2 步“没有任何东西写入请求头”),或者应用位于私有网络而客户端能直接访问,那么伪造的 `X-Forwarded-For: 66.249.66.1` 就能让任何人变成 Googlebot。请声明拓扑,并只允许你的代理访问源站。
- **快照会过时。** 超过 180 天时 `npx redme-shield doctor` 会给出警告。此后迁移到新地址的爬虫,在你更新之前会被当作普通客户端。

### 5. 一条命令完成检查

```bash
npx redme-shield doctor          # CI 中使用 --json;跳过只读联网检查使用 --offline
```

Python(`python -m redme_shield doctor`)和 Go(`go run …/cmd/redme-shield@latest doctor`)也有同样的命令,各自测量自己的引擎。当密钥只在 `.env` 中而不在环境变量中时也会提示(并说明如何加载该文件)。

**带签名的规则更新。** 引擎只校验一种响应签名:用配对密钥计算的响应 HMAC(`x-shield-resp-sig` 请求头)。当规则更新不带这个头时,`doctor` 会如实说明(如果看到其他签名头也会指出其名称,但本版本不校验它),此时完整性依赖 TLS 和已签名的请求。`REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` 会拒绝所有不带该头的更新 — 面对不发送该头的服务器,这意味着任何规则更新都不会生效(本地规则继续执行,引擎记录 `unsigned_lists`)。只有在 `doctor` 报告响应签名有效时才开启它。

以文本形式显示引擎版本与完整性、`.env` 权限、代理设置(含需要添加的配置行)、时钟偏差、规则服务器可达性、功能自检,以及在该机器上实测的开销。不会输出密钥,不会打开端口,也不会发送遥测。对于 QA 流量,设置 `REDME_SHIELD_TEST_TOKEN` 并附带 `x-redme-shield-test: <token>` 请求头后,规则照常响应,但这些请求不计入隔离、统计和上报。

### 实测开销

<p align="center">
  <img src="../assets/fact-overhead.png" alt="每个请求约增加 1 µs(进程内实测): Go 0.81 µs、Node.js 1.24 µs、Python 8.98 µs" width="100%" />
</p>

6.2.0 处理普通请求的开销与 6.1.0 相同(只有在规则将要生效时才查询爬虫表)。在一台 8 vCPU 的 Linux 机器上交替运行两个版本各 3 次(p50 (p99) µs,Go 为平均 µs): 普通请求 Node.js 1.23 (1.56) → **1.24 (1.60)**,Python 8.81 (16.7) → **8.98 (17.5)**,Go 0.82 → **0.81**;来自已隔离地址的请求 1.21 → **1.44**,9.77 → **10.3**,1.25 → **1.26**(拒绝前先查爬虫表);新的诱饵命中 19.4 → **20.9**,49.1 → **52.4**,8.48 → **8.65**;爬虫地址请求诱饵路径(放行)为 **1.99**、**10.9**、**1.13**。下表是在另一台机器上测得的 6.0.4 → 6.1.0 对比。上图中的行为数据(普通请求被拒绝数、爬虫地址放行数)可用 `node bench/facts.mjs` 复现。

中间件自身为单个请求增加的时间,在进程内测量(不含网络,Linux x86-64 云实例 4 vCPU,Node.js 22.24、Python 3.11.2(WSGI 中间件)、Go 1.22.10,取两次运行中较好的值)。

| 请求 (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 平均 µs |
| :--- | :---: | :---: | :---: |
| 普通请求 | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 普通请求(已加载 50,000 个地址 + 10,000 个网段) | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| 经过代理(`X-Forwarded-For` 含 2 项) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8KB `User-Agent` + 8KB 查询串(已加载列表) | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 来自新地址的诱饵路径请求(洪泛) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| 来自已隔离地址的请求 | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

比 6.0.4 变慢的是 Node.js 的两条路径:经过代理(+0.16µs,多检查了一个被转发的地址,正是这一步避免了共享代理被整体隔离)以及来自已隔离地址的请求(+0.13µs)。一次诱饵响应的开销为 Node.js 13µs、Python 44µs、Go 8µs,因为每次都要为请求方生成并签名内容。

在真实服务器上(wrk,仅一行的最小应用),Python 中间件的开销约为 FastAPI/uvicorn +25µs、Flask/gunicorn +30~45µs(6.0.4 与 6.1.0 相同)。对于处理时间为毫秒级的应用,占比不到 1%。

请求体不会被读取,因此与上传大小无关(在同一实例上通过真实 HTTP 发送 10MB 上传和 1.2MB JSON POST,有无中间件的差异在测量噪声范围内)。可通过 `node bench/bench_node.mjs`、`python3 bench/bench_python.py`、`cd go && go test -run '^$' -bench .` 复现。

遥测会保留看起来像 URL 单词的路径片段(`wp-login.php`、`api`),其余片段替换为 `~长度`。因此,返回 404 的 URL 中的小写用户名、slug 或短代码可能会按原文发送。若完全不发送路径单词,请设置 `REDME_SHIELD_TELEMETRY_PATHS=shape`;若要停止依赖清单(包名与版本)上报,请设置 `REDME_SHIELD_SBOM=0`。配对后发送到云端的内容以及绝不发送的内容,见 [SECURITY.md](../SECURITY.md)。

---

## 可选：接入 Redme 云端大脑

开源中间件可永久离线独立运行。当团队需要实时全球威胁情报、响应机密线速防泄漏、多节点集群联防或主动反制攻击源时，可直接复用**同一份中间件**，通过 1 键 OAuth 连接 Redme 云端大脑：

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init    # Go
```

<p align="center">
  <img src="../assets/architecture.png" alt="架构: Redme Shield 运行在你的服务器进程内、应用之前,可离线工作;Shield Pro 与 Ultra 为可选" width="100%" />
</p>

| 能力 | **Redme Shield** *(MIT 开源)* | **Shield Pro** *(云端大脑)* | **Shield Ultra** *(主动反击)* |
| :--- | :---: | :---: | :---: |
| **1 行零依赖边缘 & Fail-Open (µs 级,实测)** | ✓ | ✓ | ✓ |
| **已知探测路径上的诱饵(Mirage HTTP 200)** | 内置 33 个路径,其中 29 个符合对应文件的语法 | **按技术栈自进化诱饵** | **+ 四层 AI Token 枯竭迷宫** |
| **金丝雀重放检测与隔离** | 以安装为单位(共享种子),保存在内存中 | 与开源版相同,**封禁列表由所有节点共享** | **+ 穿透代理锁定真实 C2 IP/ASN** |
| **每周 748K+ 全球 AI 变异攻击情报** | — | **✓ 60 秒自动热推送** | **✓ 零日优先情报流** |
| **出站密钥与 PII 实时替换 (Edge DLP)** | — | **✓ `sk-proj-` / AWS 密钥 / JWT 实时替换** | **✓ 线速替换 + 溯源告警** |
| **运行时 0-Day 依赖 CVE 与 root 链告警** | 本地 `scan` CLI | **✓ KEV / NVD / OSV 实时告警** | **✓ P0 root 链最高优先级告警** |
| **AWS / Cloudflare / ISP 封号取证报告** | — | — | **✓ 一键加密签名取证包** |

**开源引擎独立完成的工作:** 发现请求内置诱饵路径或重放金丝雀的客户端,在本地将其隔离,并告知你(`onEvent`、`stats().recent`、每分钟一行汇总日志)。对公开扫描工具的默认 User-Agent 以及单个地址的 404/401 突增,只做报告,默认不拒绝。它没有学习得到的规则,也不检测撞库、枚举或爬取。

- **Redme Shield Pro** 增加实时云端威胁大脑:每 60 秒一次的全球 AI 攻击变异热推送、**出站密钥与 PII 金丝雀替换**(泄露的 `sk-proj-…`、AWS 密钥或 JWT 在离开服务器前被替换为伪造的金丝雀),以及运行时 0-Day 依赖 CVE 持续告警。
- **Redme Shield Ultra** 不止于拦截:把顽固的 AI 机器人困在**四层多态 Token 枯竭迷宫**中耗尽其 GPU/API 预算,穿透住宅代理/Tor 锁定真实 C2 来源,并生成**一键加密签名的 AWS / Cloudflare / ISP 滥用下线取证包**。

了解更多云端大脑能力，请访问 [redme.ai/zh/shield](https://redme.ai/zh/shield)。

---

## 验证与链接

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # 性能门禁(三个引擎)
node bench/pack_check.mjs     # npm 包文件白名单
python3 bench/wheel_check.py --no-isolation  # Python wheel 与 sdist 白名单(先执行:pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # 三种语言的安装往返 — 仅限一次性容器(会启动本地服务)
```

发布说明与迁移说明:[CHANGELOG.md](../CHANGELOG.md)。

发布说明与迁移说明:[CHANGELOG.md](../CHANGELOG.md)。

- **架构白皮书:** [doc4.ai/v/U23DEN](https://doc4.ai/v/U23DEN) · **开源主页:** [redme.ai/zh/open-source](https://redme.ai/zh/open-source) · **自主 AI 红队 (Redme Spear):** [redme.ai/zh/attack](https://redme.ai/zh/attack)
- **协议与安全:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · 漏洞披露: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
