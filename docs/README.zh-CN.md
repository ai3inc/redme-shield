<p align="center">
  <a href="https://redme.ai/zh/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield，全球首款开源 AI 黑客防护盾" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.ja.md">日本語</a> ·
  <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm 版本" /></a>
  <a href="https://pypi.org/project/redme-shield/"><img src="https://img.shields.io/pypi/v/redme-shield.svg?style=flat-square&color=3775a9" alt="PyPI 版本" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT 许可证" /></a>
</p>

# Redme Shield

**全球首款开源 AI 黑客防护盾。** 采用 MIT 许可证，免费使用。

AI 黑客工具整天都在扫描服务器，寻找暴露在外的密钥、配置文件和备份。把 Redme Shield 加到你的服务器上，它会在这些工具常找的路径上放置诱饵，并拦截触碰诱饵的访问者。

- **免费，只在你自己的服务器上运行。** 不需要账号，在你主动连接之前不会与外部通信。
- **正常访客照常通过。** 搜索引擎、链接预览和已知的 AI 爬虫也会通过。
- **服务不会中断。** Shield 出错时，请求会直接交给你的应用。
- **很快。** 每个请求在 Node.js 和 Go 中约增加 1µs，在 Python 中约增加 10µs。([测量方法](guide.zh-CN.md#实测开销))
- **不依赖任何外部软件包。**

AI3 自己运营的 50 多个服务也在使用 Redme Shield。这些服务每周会遇到超过 748,000 次 AI 黑客攻击尝试。

<p align="center">
  <img src="../assets/facts.png" alt="实测，可在自己的机器上复现：20 万个普通请求中拦截 0 个，210 个已知爬虫地址全部通过，每个请求约 1µs（Go 0.81、Node.js 1.24、Python 8.98µs）" width="100%" />
</p>

## 安装

`init` 会找到你正在使用的框架，并告诉你要添加的代码。它不会修改你的代码。如果不想连接 Redme 云端，请加上 `--offline`。

**Node.js** (18+, ESM)

```bash
npx redme-shield init
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());
```

`init --offline` 不会安装这个包，而是生成一份引擎副本 `redme-shield.mjs`。所以在运行 `npm i redme-shield`(或加上 `--yes`)之前，`import … from 'redme-shield'` 会报错。要使用副本，请用 `init` 打印出来的 `./redme-shield.mjs` 那一行。

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI、Starlette 等 ASGI 应用
```

**Go** (1.21+)

```bash
# 在空文件夹里，请先运行：go mod init <模块名>
go get github.com/ai3inc/redme-shield/go/v7@latest
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v7"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))
```

**PHP** (7.4+)

```bash
composer require ai3inc/redme-shield
vendor/bin/redme-shield init
```

Laravel 无需其他操作。WordPress 和原生 PHP 由 `init` 告诉你要添加的两行。详见 [PHP](php.md)(英文)。

**Ruby** (3.1+)

```bash
# 还没有 Gemfile？请先运行：bundle init
bundle add redme-shield
bundle exec redme-shield init
```
```ruby
require 'redme_shield'                    # 普通的 config.ru 需要这一行
use RedmeShield::Middleware               # Sinatra 等 Rack 应用(Rails 无需其他操作)
```

详见 [Ruby](ruby.md)(英文)。

**Java** (8+：Servlet 容器、Spring MVC、Spring Boot 2 和 3)

目前尚未发布到公共 Maven 仓库。请从[发布页面](https://github.com/ai3inc/redme-shield/releases)下载 jar，或用本仓库自行构建。
Spring Boot 只需添加依赖；其他情况在 `web.xml` 中加入一个过滤器。详见 [Java](java.md)(英文)。

Flask、Django、Next.js、Fastify、Koa、Gin、Fiber 等框架，请看[各框架的添加方法](guide.zh-CN.md#接入你的框架)。自己注册了 `upgrade` 监听器的 Node.js 服务器(WebSocket)还需要多加一行，同样见那里。

Shield 从环境变量读取设置。如果你的应用不会自己读取 `.env` 文件，请用 `node --env-file=.env app.js`(Node.js 20.6 及以上)启动，或按[各语言的做法](guide.zh-CN.md#30-秒快速开始)操作。

## 验证是否正常工作

```bash
npx redme-shield selftest     # 演示扫描器被拦截、正常访客顺利通过
npx redme-shield doctor       # 检查你的设置，并告诉你哪里需要修改
```

Python 用 `python -m redme_shield selftest`，Go 用 `go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest selftest`，PHP 用 `vendor/bin/redme-shield doctor`，Ruby 用 `bundle exec redme-shield doctor`。

## 在正式服务器上启用之前

1. **先观察。** 设置 `REDME_SHIELD_MODE=observe` 和 `REDME_SHIELD_MIRAGE=observe` 后，不会拦截任何请求，只会显示启用后本来会拦截什么。
2. **告诉它你的代理配置。** 如果前面只有一台 nginx 或负载均衡，请设置 `REDME_SHIELD_TRUST_PROXY_HOPS=1`。Cloudflare 等其他配置，请看[这张表](guide.zh-CN.md#2-声明代理拓扑)。
3. **启用。** 删除第 1 步的两个变量，拦截就开始了。
4. **要撤回时**，把 `REDME_SHIELD_MODE` 改回 `observe`。紧急时用 `REDME_SHIELD_DISABLED=1`，所有请求都会放行。

你也可以把已登录的客户、支付回调和办公室地址排除在拦截之外。见[不误伤正常用户](guide.zh-CN.md#3-不误伤正常用户)。

如果是网页让访客的浏览器去请求诱饵路径(其他网站、邮件或聊天消息中的链接或图片)，访客不会被拦截：浏览器拿到诱饵，请求会被上报，不拦截任何人。见[如何识别浏览器请求及其局限](guide.zh-CN.md#免费版能做什么)。

## 免费版做不到的事

- 不触碰诱饵路径的攻击者，它发现不了，除非这个攻击者使用了你埋设在自己数据里的金丝雀([方法](guide.zh-CN.md#在自己的数据里埋设金丝雀)，自 6.4.3 起)。
- 在请求到达应用之前就结束的攻击，它拦不住，例如 Web 服务器或语言运行时的内存缺陷。对付这类攻击要靠打补丁。
- 不检测密码撞库和大量抓取。
- 不会检查响应里是否混有 API 密钥。
- 每台服务器各自拦截。在一台服务器上拦截的地址，不会同步到其他服务器。
- 像办公室这样共用一个地址的人，只要其中一人触碰了诱饵，同一地址的其他人也可能暂时被一起拦截。

需要应对新攻击、信息外泄和多台服务器同步拦截时，请使用 Shield Pro 和 Shield Ultra。

## 方案与价格对比

免费版只靠你自己的服务器拦下常见黑客扫描；连接账号后，拦截规则会持续更新。要让多台服务器一起防护并检查流出的密钥，选 Pro；要困住攻击 AI 并追踪攻击者，选 Ultra。免费版是开源软件（MIT），Pro 与 Ultra 为商业许可。

| 对比 | 免费开源版 | 免费连接版 | Shield Pro | Shield Ultra |
| --- | --- | --- | --- | --- |
| 价格 | $0 (无需账号 · 永久免费) | $0 (连接账号（Starter）) | $49/月 ($490/年 · 赠 2 个月) | $199/月 ($1,990/年 · 赠 2 个月) |
| 许可证 | MIT 开源 | MIT 开源（同一套公开软件包） | 商业许可 | 商业许可 |
| 代码位置 | 公开仓库 (GitHub · npm · PyPI · Go 模块 · Packagist · RubyGems) | 公开仓库 (另加账号连接) | 不公开 · Redme Shield Pro 引擎 (通过控制台和 redme-shield init 交付) | 不公开 · Redme Shield Pro 引擎 (通过控制台和 redme-shield init 交付) |
| 支持语言 | Node.js · Python · Go · PHP · Ruby | Node.js · Python · Go · PHP · Ruby | 付费功能支持 Node.js · Python · Go (PHP 和 Ruby 暂不支持) | 付费功能支持 Node.js · Python · Go (PHP 和 Ruby 暂不支持) |
| 保护规模 | 在自己的服务器上不限量 | 2 个域名 · 每月 100 万次请求 · 5 个密钥 | 5 个域名 · 每月 500 万次请求 · 20 个密钥 | 15 个域名 · 每月 2,000 万次请求 · 20 个密钥 |
| 诱饵与服务器内拦截 | 诱饵 · 33 个常见路径及其变体 (搜索与 AI 爬虫放行 · 拦截金丝雀值重放 · 注册风险检查) | 包含 | 包含 | 包含 |
| 依赖与 Dockerfile 检查 | 自行运行 `scan` 命令 (在本地完成) | 包含 | 包含 | 包含 |
| 拦截规则 | 仅内置规则 | 由 Redme Cloud 更新 (针对新攻击，规则自动更新) | 与免费连接版相同 | 与免费连接版相同 |
| 控制台 · 新漏洞通知 | — | 正在使用的软件包出现漏洞时邮件通知 | 包含 | 包含 |
| 服务器间共享拦截 | 各服务器独立 | 各服务器独立 | 同一工作区的服务器之间共享拦截（仅限租用服务器和托管机房的地址） (仅限 Node.js、Python、Go) | 与 Pro 相同 |
| 防止响应中的密钥外泄 | — | — | 找出混在响应里流出去的密钥并提醒，选定的类型可以换成替代值（按类型选择） (默认只提醒 · 需在引擎中开启 · 替换还需在控制台开启 · 仅限 Node.js、Python、Go) | 与 Pro 相同 |
| 贴合你服务的诱饵 | — | — | 随你的服务变化的诱饵 | 与 Pro 相同 |
| 困住攻击 AI（4 层） | — | — | — | 顺着诱饵里的链接走进来的工具，会继续看到假页面 (需在控制台和引擎中开启后才生效 · 仅限 Node.js、Python、Go) |
| 追踪攻击者 | — | — | — | 攻击工具触碰陷阱时找出真实服务器 |
| 举报攻击者 | — | — | — | 可提交给 AWS、Cloudflare 与运营商的证据报告 (仅限 Shield 服务器亲自确认的地址) |

自 7.0 起，付费功能（服务器间共享拦截、密钥检查、贴合你服务的诱饵、困住攻击 AI、追踪攻击者）不再包含在开源软件包中。订阅用户通过控制台或 npx redme-shield init 获取单独的商业软件包「Redme Shield Pro 引擎」，应用代码无需改动。6.5.2 及之前公开的版本仍为 MIT。

付费之前，你可以先免费连接 Shield 试用（最多 2 个域名）。不加 `--offline` 运行 `init`，在浏览器里批准一次即可。你的代码保持不变。已连接的引擎只应用规则服务器签过名的规则更新(从 6.4.1 起为默认)。

## 了解更多

- [完整使用指南](guide.zh-CN.md)：各框架、代理、爬虫和所有设置
- [发布说明](../CHANGELOG.md)
- [离开你服务器的信息，以及如何报告漏洞](../SECURITY.md)
- [产品页面](https://redme.ai/zh/open-source) · [介绍资料](https://doc4.ai/v/U23DEN)
- 想先找出自己服务的弱点，可以用 [Redme Spear](https://redme.ai/zh/attack)
- 咨询：[support@redme.ai](mailto:support@redme.ai)

贡献方式见 [CONTRIBUTING.md](../CONTRIBUTING.md)。测试用 `npm test` 运行。

本软件包采用 MIT 许可证。Redme Shield Pro 引擎是采用商业许可的独立软件包。由 AI3 Inc. 开发。
