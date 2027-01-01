# 詳細ガイド

[English](guide.md) · [한국어](guide.ko.md) · **日本語** · [简体中文](guide.zh-CN.md)

[← README に戻る](README.ja.md)

---

## 30秒クイックスタート

Redme Shield は、Node.js・Python・Go 向けの無料のミドルウェアで、MIT ライセンスです。アカウントなしで動き、Redme クラウドに接続しない限り、通信は一切行いません。1 リクエストあたりの追加時間は、Node.js と Go で約 1 µs、Python で約 9 µs です([実測](#実測オーバーヘッド))。Shield 自身にエラーが起きても、リクエストはそのままアプリに渡ります。

言語を選んでください。`init` がフレームワークを見つけ、追加する行とその場所を表示し、ブラウザーで Redme クラウドに接続するかを尋ねます。どちらの手順もアカウントは不要です。接続を省くには `--offline` を付けます。

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # package.json に redme-shield を追加(1 回だけ確認します)、.env にシードを書き込み、ブラウザーで接続します
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — 見つけたフレームワークに合う行を CLI が表示します
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # パッケージと一緒にインストールされます。`python -m redme_shield init` でも同じですが、現在のフォルダーを先に探します
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / 任意の ASGI アプリ
```

**Go** (1.21+)

```bash
# 空のフォルダーでは先に実行: go mod init <モジュール名>
go get github.com/ai3inc/redme-shield/go/v7@latest
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v7"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http, Chi
```

どの言語でも、`init` が行うことは同じです。

- フレームワークを検出し、追加する行とその場所を表示します。コードは書き換えません。
- `.env` に `REDME_SHIELD_SEED` を書き込みます。`--offline` を付けない限り、ブラウザーを 1 回開いて Redme クラウドに接続し、受け取った鍵も `.env` に書き込みます。
- 新しく作る `.env` は、所有者だけが読める状態(モード 600)にします。既存の `.env` は、モード・所有者・内容をそのまま保ちます。ほかのユーザーが読める場合は、`init` が知らせます。
- ブラウザーでの接続を始める前に、`.env` に書き込めるかを確認します。そのため、発行された鍵が書き込みエラーで失われることはありません。
- シークレットは表示しません。`.gitignore` は編集せず、`.env` が載っていなければ知らせます。

インストールの確認と `--offline` について:

- `npx redme-shield init` は **「Add redme-shield to this project? (Y/n)」**(redme-shield をこのプロジェクトに追加しますか、という質問です)を 1 回だけ尋ねます。「はい」と答えると、プロジェクト自身のパッケージマネージャー(npm・pnpm・yarn・bun。ロックファイルで判定します)を実行し、動作中の CLI とまったく同じバージョンをインストールします。`--yes` は質問を省き、`--no-install` はパッケージマネージャーを実行しません。
- 端末がない場合(CI やパイプ)は、何も実行しません。代わりに、コマンドを表示し、エンジンファイルのコピーを書き出します。
- **`node_modules` のないチェックアウトでは、既定の答えは「いいえ」です。** パッケージマネージャーが、プロジェクトのすべての依存関係をインストールし、そのインストールスクリプトを実行するためです。信頼できないリポジトリでは、`--no-install` を使ってください。
- `--offline` は、3 言語のどれでも通信を一切行いません。例外は Node.js の `--offline --yes` だけです。パッケージマネージャーを実行するため、そのレジストリに接続します。
- Node.js: パッケージがまだインストールされていない場合、`init --offline` はインストールしません。エンジンのコピー `redme-shield.mjs` を作るだけなので、`npm i redme-shield` を実行する(または `init` に `--yes` を付ける)までは `import … from 'redme-shield'` が失敗します。コピーを使う場合は、`init` が表示する `./redme-shield.mjs` の行を使ってください。

> **エンジンは `REDME_SHIELD_*` を、`.env` ファイルではなくプロセスの環境変数から読みます。** 単なる `node app.js` は `.env` を読み込みません。その場合、アプリは未接続のまま動き、シードがないことを 1 回だけ知らせます。先にファイルを読み込ませてください。
>
> - Node.js: `node --env-file=.env app.js`(20.6 以降)または `import 'dotenv/config'`。Next.js と NestJS の `ConfigModule` は、`.env` を自分で読みます。
> - Python: `uvicorn --env-file .env …` または `load_dotenv()`(どちらも python-dotenv が必要です)。gunicorn の場合は、起動の前に `set -a; . ./.env; set +a` を実行します。
> - Go: `set -a; . ./.env; set +a`、systemd の `EnvironmentFile=`、または `github.com/joho/godotenv`。
>
> 値が `.env` にあって環境変数にない場合は、`doctor` が知らせます。

### フレームワークに組み込む

```javascript
// Express / Connect / NestJS(NestFactory.create の後)— `(req, res, next)` 方式ならどれでも
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// フレームワークなし: 標準の http モジュール
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify: 先に Connect アダプターを登録します
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa: ラップして使います
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Node.js ランタイムの Next.js(Next 16 の `proxy.js`、またはルートハンドラー): エンジンを直接呼び出します。
// Node.js 上の Hono(@hono/node-server)も同じ方式で、`npx redme-shield init` がそのコードを表示します。
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // ここではソケットのアドレスを取得できないため、ホスティング環境が付ける転送ヘッダーを使います(構成の宣言は下のステップ 2)
  const who = shield.resolveClient('', Object.fromEntries(request.headers));
  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1),
    host: request.headers.get('host') || '', clientIp: who.ip, clientScope: who.scope, headers: Object.fromEntries(request.headers) });
  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });
}
```

**WebSocket (Node.js)。** Node.js のサーバーは、WebSocket のハンドシェイクを `upgrade` リスナーに渡すため、Express や Connect のミドルウェアを通りません。下の 2 つのどちらかを入れない限り、ブロックまたは隔離されたアドレスでも WebSocket を開けます。`ws` を `{ server }` で取り付けた場合と Socket.IO がそうで、6.4.2 より前も同じでした。

`ws` では、ハンドシェイクの前に `upgradeMiddleware()`(6.4.2 から)を置きます。HTTP と同じアドレスの判定が適用され、ブロックまたは隔離されたアドレスは 403 を受け取ってソケットが閉じられ、ハンドシェイクのコードは動きません。それ以外の接続は、そのまま渡されます。このアダプターは拒否だけを行います。このチャネルでは、おとりを返しません(おとりのパスへのハンドシェイクはアプリケーションに渡し、そのアドレスはそれ以降隔離されます)。ハンドシェイクの認証とセッションの権限の確認は、これまでどおりアプリケーションの役割です。

```js
// ws: create it with noServer and let the adapter decide before the handshake
const wss = new WebSocketServer({ noServer: true });
const guard = shield.shield.upgradeMiddleware();          // `shield` is what redmeShield() returned
server.on('upgrade', (req, socket, head) => guard(req, socket, head, (rq, sk, hd) => {
  wss.handleUpgrade(rq, sk, hd, (ws) => wss.emit('connection', ws, rq));
}));
```

Socket.IO は、この方法では包めません。ロングポーリングでも接続し、そのリクエストも Express のミドルウェアを通りません。エンジンにミドルウェアを直接渡してください。ブロックされたアドレスのポーリングは 403 になり、WebSocket のハンドシェイクは拒否され、ほかの接続はこれまでどおり動きます。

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

# Django — wsgi.py(asgi.py では ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http、Chi、Gin、Echo — http.Handler であればどれでも
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber — Fiber に同梱の net/http アダプター経由
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

Node.js パッケージは **ESM 専用**です(`import`。`require()` は Node.js 22 以降で使えます)。エッジランタイム(Edge ランタイムの Next.js `middleware.js`、Cloudflare Workers、Deno ベースのエッジ関数)は対象外です。エンジンは、Node.js サーバー向けに作り、検証しているためです。これらのランタイムでは、パッケージが代替モジュールを読み込み、1 行(`[redme-shield] NOT ACTIVE …`)を記録して、すべてのリクエストを通します。Node.js ランタイムに移るまで、何も保護されません。これらのランタイムでは、エクスポートされる `UNSUPPORTED_RUNTIME` が `true` になります。

**Go のモジュールパス。** モジュールは `github.com/ai3inc/redme-shield/go/v7` です。Go は v2 以降、メジャーバージョンをパスに含めることを求めるため、`…/go@v7.x` は取得できません。リリースのタグは `go/v7.x.y` です。単一ファイルのコピーも引き続き使えます。`npx redme-shield init --stack go --offline` が `internal/redmeshield/redme_shield.go` を書き出します。

### PHP と Ruby

ほかの言語と同じ検査です。デコイ、遮断のルール、既知のクローラー一覧はすべて共通です。

```bash
# PHP 7.4+: 素の PHP、WordPress、Laravel、PSR-15(Slim、Mezzio)
composer require ai3inc/redme-shield
vendor/bin/redme-shield init                # または: init --offline

# Ruby 3.1+: Rack(Rails と Sinatra を含む)
# Gemfile がまだなければ先に実行: bundle init
bundle add redme-shield
bundle exec redme-shield init               # または: init --offline
```

Laravel と Rails は追加の作業が不要です。パッケージが Shield を先頭に入れます。WordPress と素の PHP では、`init` が `wp-config.php` または `index.php` に追加する 2 行を表示します。Sinatra などの Rack アプリには `require 'redme_shield'` と `use RedmeShield::Middleware` の 2 行を追加してください。 Ruby の `close` は、すでにキューにある報告を送ってから終わります(6.4.2 から)。キューが空ならすぐに、そうでなければ送り終わりしだい戻り、接続が止まっていても、約 4 秒後には戻ります(処理中のリクエストでプロセスが混んでいるときは 5 秒前後)。`close` を呼んだあとで、処理中のリクエストが新しく積んだ報告は待ちません。PHP では、アプリ自身が提供するパス(実在するファイル、ルート、WordPress 固有のパス)にデコイを使いません。PHP はリクエストの間に何も覚えていられないため、Shield は覚えておく必要のある内容を専用のフォルダに保存します。詳細・制限・計測値: [PHP](php.md) · [Ruby](ruby.md)(英語)。

### 対応ランタイムとフレームワークのバージョン

下の表は、このリポジトリのマニフェスト(`package.json`、`pyproject.toml`、`go/go.mod`、`composer.json`、`ruby/redme-shield.gemspec`)で宣言し、CI と統合テストで実際に検証しているバージョンです。5 つのエンジンとも、外部のランタイム依存パッケージはありません。

| 言語・最小要件 | CI 検証バージョン | 対応フレームワーク・組み込み方式 | 統合テストの基準と対応範囲 |
| :--- | :--- | :--- | :--- |
| **Node.js** `>= 18.0.0`(ESM 専用。`require()` は Node.js 22 以降) | Node.js 18、22 | 標準 `node:http`、`(req, res, next)` ミドルウェア(Express、Connect、NestJS)、Fastify(`@fastify/middie`)、Koa(`koa-connect`)、Next.js(Node.js ランタイムの Next.js 16 `proxy.js` またはルートハンドラーで `decideRequest`)、Hono(`@hono/node-server`)、WebSocket(`ws` 向け `upgradeMiddleware()`、Socket.IO `io.engine.use`) | E2E 検証: `node:http`、Express `^4.21.0`、Fastify `^5.0.0`(`@fastify/middie` `^9.0.0`)、Koa `^2.15.0`(`koa-connect` `^2.1.0`)、Hono `^4.6.0`(`@hono/node-server` `^1.13.0`)。単体テスト: `upgradeMiddleware()`。CLI 検出・案内テスト: Next.js `16.0.0`、`@nestjs/core` `10.0.0`。**対象外:** エッジランタイム(Next.js Edge `middleware.js`、Cloudflare Workers、Deno ベースのエッジ関数) |
| **Python** `>= 3.9` | Python 3.9、3.12 | ASGI(`ShieldMiddleware`: FastAPI、Starlette、Django `asgi.py`、Quart、Litestar など任意の ASGI アプリ)、WSGI(`ShieldWSGIMiddleware`: Flask、Django `wsgi.py` など任意の WSGI アプリ) | E2E 検証: FastAPI(`uvicorn`)、Flask(`gunicorn`)、Django(`gunicorn`)。単体テスト: ASGI(HTTP・WebSocket)と WSGI ミドルウェア。CLI 検出・案内テスト: FastAPI `>= 0.115`、Django `5.1`、Flask、Starlette |
| **Go** `>= 1.21`(`github.com/ai3inc/redme-shield/go/v7`) | Go 1.21、1.22 | `net/http` の `http.Handler`(`Middleware`: 標準 `net/http`、Chi、Gin、Echo)、Fiber(同梱の `github.com/gofiber/fiber/v2/middleware/adaptor` の `adaptor.HTTPMiddleware`) | E2E 検証: 標準 `net/http`、Gin(`github.com/gin-gonic/gin`)、Echo v4(`github.com/labstack/echo/v4`)、Fiber v2(`github.com/gofiber/fiber/v2`)。CLI 検出・案内テスト: Gin `v1.10.0`、Fiber `v2.52.0`、Chi v5(`github.com/go-chi/chi/v5`) |
| **PHP** `>= 7.4`、`ext-json`(64 ビット、オープンソースエンジンのみ) | PHP 7.4、8.1、8.3、8.4 | 素の PHP(`prepend.php` / `auto_prepend_file`)、WordPress(`wp-config.php` または `wordpress-install` MU プラグイン)、Laravel(`RedmeShieldServiceProvider` 自動登録)、PSR-15(`RedmeShield\Psr15Middleware`: Slim、Mezzio、Laminas、PSR ブリッジを使った Symfony。Symfony は `public/index.php` の `prepend.php` も可) | WordPress `7.2`(WooCommerce を含む)で実パス・パーマリンクを検証。PHP-FPM、および常駐ワーカー(Laravel Octane、Swoole、RoadRunner、FrankenPHP: `REDME_SHIELD_STORE=memory`)に対応。Windows、Apache `mod_php`、LiteSpeed は検証対象外 |
| **Ruby** `>= 3.1`(オープンソースエンジンのみ) | MRI Ruby 3.1、3.2、3.3 | Rack(`RedmeShield::Middleware`: 素の `config.ru`、Sinatra、Hanami、Roda)、Rails(`RedmeShield::Railtie` 自動組み込みとルート・`public/` 実パスの除外) | MRI Ruby 上の Rack ミドルウェア(Puma、Unicorn、Passenger)。JRuby と TruffleRuby は未検証 |

### 手元のマシンで確かめる

```bash
npx redme-shield selftest        # または: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

エンジン単体で実行し、ソケットも通信も使わず、アプリには触れません。スキャナーにはおとりが返ること、そのあと同じアドレスは拒否されること、通常のクライアントは通過すること、既知のクローラーにはおとりが返らないこと、ローカルのクライアントは拒否されないことを確認できます。

最後の点が、`curl http://localhost:3000/.env` の結果が一見おかしく見える理由です。毎回おとりが返り、403 にはなりません。**ループバックとプライベートアドレスは、設計上ブロックしません**(ヘルスチェック、自分のプロキシ、自分のマシンを止めないためです)。実行中のアプリで一連の流れを確かめるには、ローカルのプロキシが付けるヘッダーに、文書用アドレスを指定します。

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200、おとり
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 以後 30 分間は 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot のアドレス: アプリに届く(404)
```

リクエストがプライベートアドレス(自分のマシン)から届くため、エンジンはそれを、ヘッダーを追記したプロキシとして扱います。インターネット上のクライアントは、プロキシの構成が許さない限り、同じことはできません(下のステップ 2)。連携済みのエンジンは、ループバックとプライベートのクライアントについて何も報告しないので、ローカルの素の `curl` はコンソールに表示されません。上の文書用アドレスは、ほかのスキャナーと同じように報告されます。Redme クラウドに接続している場合は、[コンソールでインストールを確認する](#コンソールでインストールを確認する)の手順でも 1 行のコマンドで疎通を確かめられます。

### 鍵を自分で設定する場合(サーバー・CI・プラットフォーム)

ブラウザーでの接続には、人の操作が 1 回必要です。それ以外の場所では、`init` が書き込んだ 3 つの値(`REDME_SHIELD_URL`・`REDME_SHIELD_KEY_ID`・`REDME_SHIELD_SECRET`)と `REDME_SHIELD_SEED` を、お使いのプラットフォームがシークレットを保管する場所にコピーしてください。コンソール [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield) で鍵を作成することもできます。名前は Node.js・Python・Go で共通です。鍵がなければ、エンジンはオフラインのオープンソースエンジンとして動きます。シードがなければ、署名付きの偽の値(カナリア)は再起動をまたげません。

| 場所 | 設定方法 |
| :--- | :--- |
| **サーバー上の `.env`** | `init` が書いたファイル(モード 600)を、上で示した方法で読み込みます。コミットしないでください。 |
| **Docker** | `docker run --env-file` は引用符を**取り除きません**。`init` が付ける引用符なしの `KEY=value` で書くか、`-e KEY` で渡してください。Compose の `env_file:` は、引用符付きでも読めます。イメージに `.env` を `COPY` しないでください。 |
| **systemd** | ユニットに `EnvironmentFile=/etc/myapp/redme-shield.env`(root 所有、モード 600)を書きます。引用符付きでも読めます。 |
| **Kubernetes** | `Secret` を作り、`envFrom.secretRef` で渡します。プロキシ構成も宣言してください(下のステップ 2)。 |
| **Vercel** | Project → Settings → Environment Variables。エンジンは、Node.js ランタイムの関数とルートハンドラー(Next.js の `proxy.js`)で動き、Edge Middleware では動きません。ブロックリストは、関数インスタンスごとにメモリ上に持ちます。インスタンス間でブロックを共有するには [Pro エンジン](#有料プランの機能)が必要です。 |
| **Netlify** | Project configuration → Environment variables。Functions(Node.js)のみです。Edge Functions は Deno で動くため、対象外です。 |
| **Cloudflare Workers / Pages Functions** | **対象外です。** Workers は、`nodejs_compat` フラグで Node.js のモジュールを提供できます(互換性日付 2026-08-04 以降は既定で有効)が、このエンジンは Node.js サーバー向けに作られています。Workers では、パッケージがすべてのリクエストを通す代替モジュールを読み込み、その旨を表示します。代わりに、Cloudflare の背後にあるオリジンでエンジンを動かし、Cloudflare をプロキシとして宣言してください(下のステップ 2)。 |
| **CI** | リポジトリまたは組織のシークレットを、ジョブの環境変数として渡します。`npx redme-shield scan` と `doctor --json` は、環境変数から読みます。CI では `init` は不要です。 |

```bash
npx redme-shield scan --app my-service     # ワーカー・コンテナー・CI 向けに、ロックファイルと Dockerfile の root 実行を点検します
```

---

## 無料版でできること

Redme Shield は、一般的なスキャナーのワードリストに含まれる 33 個のパス(`/.env`、`/.git/config`、`/.aws/credentials`、`/id_rsa`、`/backup.sql` など)へのリクエストを監視します。

- **おとり。** これらのパスへの最初のリクエストには、おとりを返します。署名付きの偽の値(「カナリア」)を含む、偽のファイルです。その後は、同じアドレスからのリクエストを、ブロック期間中は拒否します(設定やログでは「隔離(quarantine)」と呼びます)。6.4.2 から、IPv6 のクライアントは /64 ごとブロックします。1 つのクライアントは、ふつう /64 全体を使えるためです。隣り合う /64 がそろって探りを入れると、/56 や /48 まで広げます([3 番](#3-誤ったユーザーをブロックしない)の組み込みの制限を参照)。報告には、これまでどおりアドレスそのものが表示されます。6.4.1 から、1 つだけ扱いが異なる場合があります。ブラウザーが組み立てたリクエストです。このリクエストには、ブラウザーが書く形式の `Sec-Fetch-Site`、`Origin`、または `Upgrade-Insecure-Requests: 1` が付いています。ほかのサイトのページは、訪問者のブラウザーに任意のパスをリクエストさせることができます(リンクや画像が 1 つあれば足ります)。このようなリクエストには、おとりを返して報告しますが(`browser` の印が付きます)、誰もブロックしません。7.0.1 からは、これらのヘッダーを付けずに、ほかの人から届いたものを開くプログラムも同じに扱います。メールソフト、チャットアプリが端末上で作るリンクのプレビュー、アプリ内ブラウザー、古いブラウザー、平文 http のページにある画像です。`User-Agent` とリクエストの形で見分けます。この例外が及ばない範囲もあります。こうした形ではないリクエストはツールのリクエストとして扱い、そのアドレスをブロックします。エンジンが知らない独自の名前を使うプログラム、名乗らずに自社のサーバーで画像を代わりに読み込むメールサービス、古いブラウザーや平文 http で読み込まれるスクリプト、スタイルシート、動画がこれに当たります。ツールがこうしたプログラムを完全にまねた場合は、上のヘッダーを付けた場合と同じく、おとりだけではブロックされません。
- **誰も要求するはずのないパス(6.5.0 から)。** スキャナーは、同じファイルを別の場所でも探し(`/app/.env.staging`、`/blog/.git/index`、`/backups/dump.sql.gz`)、クラウドや AI ツールの鍵ファイル(6.5.2 から: `/.config/gcloud/…`、`/.codex/auth.json`、`/gcp-credentials.json`)や、Web ルートの外に出るパスも試します(`/static/../../etc/passwd`)。7.2.0 からは、アプリの深いパスからシステムファイルへ上がるリクエスト、`/.env/` と `/.env;.js`、データベース・テンプレート・ログ出力が実行しうる式(`/shop/1;SELECT pg_sleep(3)--`、`/t/{{7*7}}`)も対象です。このようなリクエストは 1 回で十分です。上のパスと同じように、おとりを返し、そのアドレスをブロックします。次のものは、そのままアプリに渡します。ブラウザーが組み立てたリクエスト、PUT によるアップロード、リンクプレビューと検索エンジン(User-Agent で判断するため、スキャナーが名乗ることもできます。上の正確なパスにこの例外はありません)、誤った相対リンク(`/../img/logo.png`)、ファイルブラウザーやコードホスティングの画面(`/files/…`、`/owner/repo/blob/…`)、公開用の見本(`.env.example`)、そして PHP と Ruby では、アプリが実際に返すパスです。アプリがこのようなパスをツールに提供している場合は、`allowPaths` に書くか(`..`、`//`、エンコードされたスラッシュを含むパスには適用されません)、`neverPaths: 'off'`(`REDME_SHIELD_NEVER_PATHS=off`)で無効にしてください。
- **カナリアの再利用。** ツールがカナリアを認証情報ヘッダー(Bearer または Basic 認証、`X-Api-Key` …)に載せて送り返すと、そのアドレスをブロックします。URL、ほかのヘッダー、ブラウザーのリクエストで戻ってきたカナリアは、そのリクエストだけを拒否し、`canary_seen` として報告します。誰もブロックしません。ほかのサイトのページが、訪問者のブラウザーにそのようなリクエストを送らせることができるためです。Cookie 内のカナリアは、報告するだけです。`Authorization` ヘッダーに認証情報が複数ある場合(複数行、またはコンマで区切られた 1 行)、そのすべてが Basic 認証のときだけ、ページの読み込みとみなします。6.4.2 から、5 つのエンジンが同じ方法で判断します。Node.js の `http` モジュールは、リクエストの最初の `Authorization` 行だけを渡すため、Node.js では 2 行目は見えません。カナリアは、シード(`REDME_SHIELD_SEED`)から導いた鍵で署名されるため、すべてのワーカーが、再起動後も識別できます。リクエスト本文は読まないので、本文の中のカナリアは検知しません。
- **おとり同士が食い違いません(6.4.3)。** 最近の攻撃ツールは、サーバーの応答を読み、次のリクエストで確かめます。おとりに入る作り物の情報はシードから作られるので、どのおとりで見ても同じです。`/.env`、`/actuator/env`、ダンプファイルの DB ホスト・ユーザー・名前が同じで、`/.git/config`、`/.git/HEAD`、`/.git/logs/HEAD` のリポジトリのアドレス・ブランチ・クローン時刻が同じです。1 つのクライアントには、同じ DB パスワードが、その値が出てくるすべてのファイルに入ります。コピー(`/.env` の隣の `/.env.bak`)は、元のファイルと同じように読めます。ヘッダーは本文と合っています。検証子(ETag)は本文のサイズを含み、`HEAD` は `GET` が送る長さを伝え、`If-None-Match` や `If-Modified-Since` には、ファイルサーバーと同じく 304 で答えます。おとりは範囲では配りません。`Range` リクエストにはファイル全体を返します。クライアントが違えば秘密の値も違うので、同じおとりを 2 つのアドレスから取って比べるツールには、違いが分かります。おとりは漏れた秘密のように読めるよう作ってあるので、出ていくレスポンスを検査する自前のレスポンススキャナーや Web アプリケーションファイアウォールが、おとりの応答に警告を出すことがあります。おとりの中の秘密の値は、このエンジン独自の形のカナリアで、実在の事業者のキーの形のものはありません。
- **仕込むカナリア(6.4.3)。** 自分のデータの中に置いたカナリアは、おとりのパスを一度も要求しない攻撃を捕まえます。[自分のデータにカナリアを仕込む](#自分のデータにカナリアを仕込む)を見てください。
- **既知のクローラーは通過します。** 検索エンジン、リンクプレビューの取得ツール、AI クローラーは、送信元のアドレスで識別します(運営者が公開しているレンジ。逆引き DNS による確認は、任意で有効にします)。拒否も、ブロックも、おとりの応答も行いません。クローラーを名乗る `User-Agent` だけでは、特別扱いされません。詳細と制限: [セクション 4](#4-検索エンジンリンクプレビューai-クローラーは通過させます)。
- **設計上の安全性。** ループバックとプライベート(RFC 1918)のアドレスは決してブロックせず、内部エラーが起きたときは、そのままアプリにリクエストを渡します。1 リクエストあたりのコストは、数マイクロ秒です([実測](#実測オーバーヘッド))。
- **ローカルスキャン。** `npx redme-shield scan` が、手元のマシンでロックファイルと Dockerfile を点検します。コンテナーが `root`(`UID 0`)で動いていないかも調べます。

無料版が単体で行うのは、おとりのパスを要求したクライアント、またはカナリアを再利用したクライアントを見つけ、ローカルでブロックして、知らせることです(`onEvent`、`stats().recent`、1 分に 1 行の要約ログ)。公開スキャンツールの既定の User-Agent と、1 つのアドレスからの 404/401 の急増は、報告するだけで、既定では拒否しません。学習済みのルールは持たず、クレデンシャルスタッフィング、列挙、スクレイピングは検知しません。33 個のパスのどれにも触れないスキャナーは、オープンソースエンジン単体では検知できません。

### 自分のデータにカナリアを仕込む

おとりのパスにまったく触れない攻撃があります。ありふれたミスをつなぎ合わせる攻撃です。インジェクションでテーブルを読み、そこで見つけたリセットトークンや管理者キーを使います。仕込むカナリアは、そのためのものです。認証情報に見える値を、正規のクライアントが認証情報を読みに来ることのない場所に置きます。誰かがその値を使えば、データが読まれたということです。

```bash
npx redme-shield canary crm-admin               # API キー。--kind bearer | session | reset もあります
python -m redme_shield canary crm-admin         # Go・PHP・Ruby も、それぞれのコマンドラインで同じコマンドを使います
```

このコマンドは値を表示するだけで、何も書き込みません。値は `REDME_SHIELD_SEED` とラベルから作られるので、表がなくても、すべてのワーカーが再起動のあとも識別します。コードでは `shield.plantCanary('crm-admin', 'key')`(Python と Ruby は `plant_canary`、Go は `PlantCanary`)です。

- **どこに置くか。** 作り物の管理者の行、シークレットストアの使っていない項目、何も読まない設定値、作り物のアカウントの作り物のリセットトークン。ログインや API が実際のユーザーに渡す場所には**置かないでください**。その値を送ってきた相手は、誰であっても攻撃者として扱われます。
- **値が戻ってきたら。** 認証情報ヘッダー(Bearer または Basic 認証、`X-Api-Key` …)で来た場合は、おとりのカナリアと同じ扱いです。送信元のアドレスをブロックし、`rule: "planted:crm-admin"` の付いた `canary_trip` を知らせます。URL、ほかのヘッダー、ブラウザーが組み立てたリクエストで来た場合は、そのリクエストだけを拒否して報告し、誰もブロックしません。クッキーで来た場合は報告だけです([カナリアの再利用](#無料版でできること)の規則のままです)。値そのものは、ログにも報告にも残りません。連携済みのエンジンは種類 `planted` だけを報告し、ラベルは送りません。
- **リクエスト本文は読みません。** ログインフォームに入力された値や JSON 本文に入った値は、ヘッダーを通りません。コードが認証情報を拒否した直後の場所で、エンジンに尋ねてください。`if (shield.isDecoyCredential(password, req)) …`(Python `is_decoy_credential(value, request)`、Go `IsDecoyCredential(value, r)`、PHP `isDecoyCredential($value, $_SERVER)`、Ruby `decoy_credential?(value, request.env)`)。リクエストオブジェクトはそのまま渡してください。リクエストを一緒に渡すと、ツールのアドレスはブロックして報告します。ブラウザーが送信したフォームは報告だけです。ほかのサイトのページが、訪問者のブラウザーにフォームを送信させられるからです。リクエストオブジェクトは、受け取ったとおりに判定します。ブラウザーの目印がないリクエストは、ヘッダーがどれほど少なくても、ツールが送ったものとして扱います。辞書の形(`{ clientIp, headers, path }`)でヘッダーを渡さなかった場合や、エンジンがヘッダーを読めなかった場合に限り、報告だけで、誰もブロックしません。リクエストなしで呼ぶと、答えるだけです。呼び出しは任意で、例外は投げません。
- **一度確かめてください。** 仕込んだあと、その値を `Authorization` ヘッダーに入れ、QA トークン(`x-redme-shield-test`、[`REDME_SHIELD_TEST_TOKEN`](#5-1-コマンドで点検する) を参照)と一緒に一度送ってください。動いているアプリが 403 で答え、誰もブロックされません。そうならない場合、アプリはコマンドが読んだシードとは別のシードで動いています(コマンドは、シードをどこから読んだかを表示します)。
- **限界。** 捕まえるのは値を使ったことであり、読んだことではありません。行を読むだけで値を使わない攻撃者は見えません。シードを変えると、仕込んだ値はすべてただの文字列になります。仕込み直してください。シードがなく、連携済みのキーもない場合は、値を作る材料がありません。コマンドがそう伝え、`plantCanary` は例外を投げます。

### 新規登録を確認する

上のルールはリクエストを見ます。アプリケーションを試すスクリプトは、アカウントを大量に登録することもあります。自動で作られた登録には、人がめったに残さない跡があります。メールアドレスのローカル部に入った Unix 時刻、名前にも繰り返される連番、セキュリティテストの用語です。`signupRisk()` は、登録にそのような跡があるかどうかを答えます。自分の登録処理から呼び出します。ミドルウェアが呼び出すことはありません。

```javascript
const risk = shield.signupRisk({ email, name, org, ip }); // 登録ごとに一度: 入力の検証後、アカウントを作る前
// { level: 'none' | 'review' | 'high', reasons: ['timestamped_mailbox', …] }
if (risk.level === 'high') requireExtraVerification();
```

Python `signup_risk(email=…, name=…, org=…, ip=…)`、Go `SignupRisk(redmeshield.Signup{…})`、PHP `signupRisk(['email' => …])`、Ruby `signup_risk(email: …)`。

| 理由 | 意味 | 系統 |
| :--- | :--- | :--- |
| `timestamped_mailbox` | ローカル部に前後 6 時間以内の Unix 時刻(秒またはミリ秒)がある | 単独で `high` |
| `timestamped_mailbox_old` | 同じく 30 日以内の時刻 | メールアドレス |
| `counter_echo` | ローカル部の 5〜8 桁の数字が名前か組織名にも現れる。日付、年、連番、同じ数字の繰り返しは数えず、名前がローカル部そのものの場合も数えない | メールアドレス |
| `counter_shared` | 別のメールアドレスが 24 時間以内にその数字を使った | メールアドレス |
| `test_wording` | "PrivEsc" が独立した単語として現れるか、"Victim" か "Attacker" の後に数字が付く("Victim 8")。"Test"、"QA"、"Tester"、"demo" は数えない。IDOR、SSRF、CSRF、XSS、"exploit"、"pentest" も、実在する組織の名前に使われているため数えない | 用語 |
| `address_burst` | 同じ IPv4 /24 または IPv6 /64 から 24 時間以内に別のメールアドレスが 2 件以上登録した | ネットワーク |
| `injection_payload` | 7.2.0 から: 名前、組織、メールボックス名に、データベース・テンプレート・Web ページが実行しうる式がある(`{{7*7}}`、`x' OR '1'='1`、`<script>`) | `review`。`high` の判定には数えない |
| `disposable_mailbox` | 7.3.0 から: 使い捨てメールサービスのアドレス。サービス名の一覧はルールサーバーが送るため、ワークスペースの接続が必要(無料プランも対象)。これだけを調べるときは `isDisposable(email)` | `review`。`high` の判定には数えない |

異なる 2 系統の理由がそろうと `high`、1 系統だけなら `review` です。例外が一つあります。`counter_shared` と `address_burst` だけの組み合わせは `review` のままです。同僚が数人いるだけでも、一人が入力ミスを直すだけでも、両方が出るからです。同じ数字も一度しか数えません。`victim6094735@…` で名前が "Victim6094735 Nair" なら `review` のままです。

- **助言にすぎません。** 誰もブロックせず、記録も報告も送信もしません。`high` のときは、アカウントが何かできるようになる前に追加の確認を求めてください(メールアドレスの確認、電話番号、担当者の目視)。`review` は内部向けのメモです。訪問者に理由を伝えないでください。
- **`high` だけを理由に登録を拒否しないでください。** オフィス、学校、イベント会場、携帯電話網では普通の人にも `address_burst` が出ます。そのようなネットワークでは、`counter_shared` 以外の理由がもう一つあるだけで `high` になります。断られた顧客は戻ってきません。
- **登録ごとに一度だけ呼び出してください。** 入力を検証した後、アカウントを作る前に呼び出します。送信のたびに呼び出すと、アドレスを打ち間違えた試行も別のメールアドレスとして数えます。
- **誤って `high` になる場合。**
  - 同じネットワークから見知らぬ 2 人が先に登録していれば、1 人だけでも起こります。メールアドレスと名前(または組織名)に同じ番号を書く人です。社員番号、支店番号、郵便番号が当てはまります。学籍番号も当てはまります。ただし、年(19 か 20)で始まる 7〜8 桁の学籍番号は数えません。
  - 両方に番号を書く人がメールアドレスを 2 回直すと、ほかに誰もいなくても起こります。
  - 名前にこれらの用語を含む組織や人です。共有ネットワークから登録する "Victim 36" という相談窓口がその例です。IDOR、SSRF、CSRF という名前の組織や、名前に "Exploit" や "Victim" を含む組織は実在します。そのため、こうした用語の大半は見ず、"Victim" は数字が付くときだけ見ます。
  - 時刻入りのメールアドレス(`dev+<ミリ秒>@…`)で登録する、あなた自身の自動テストです。毎回 `high` になります。
- **アプリケーションが把握しているクライアントのアドレスを渡してください。** `X-Forwarded-For` をそのまま渡さないでください。アドレスがなくても他のルールは働きます。
- **エッジランタイムは常に `none` を返します。** Next.js ミドルウェアなどのエッジランタイム向けの代替モジュールには関数があるだけで、何も見ません。Node.js のハンドラーで呼び出してください。
- **記憶するもの。** メールアドレス、ネットワーク、数字の鍵付きハッシュだけを記憶し、元の文字列は残しません。数えるのは 24 時間です。各エンジンはこれをプロセス内にネットワーク 4,096 件と数字 4,096 件まで置くため、ワーカーごとに別々に数え、再起動すると忘れます。PHP ではエンジンのストアに置き、1 台のサーバーのワーカーが共有します。ファイルのストアには[この機能だけの上限はなく](php.md#check-a-sign-up)、シードを設定していない場合はハッシュの鍵も同じストアにあります。
- **限界。** 見分けられるのは雑なスクリプトです。普通の名前とメールアドレスで登録する人には、意図が何であれ理由は出ません。

---

## 本番環境で安全に使う

正規のユーザーをブロックすることは、防御ツールにとって最悪の失敗です。次の手順で、それを避けられます。

**最初に、インストールにシードを与えてください。** `npx redme-shield init` が、`.env` に `REDME_SHIELD_SEED` を書き込みます。自分で設定することもできます。32 文字以上のランダムな文字列を、すべてのインスタンスで同じ値にしてください。シードがあれば、カナリアは再起動後も有効で、すべてのワーカーが識別します。シードがないと、カナリアは 1 つのプロセスに結び付き、エンジンは起動時にその旨を 1 回知らせます。シードを変更すると、それ以前に配ったカナリアはすべて無効になるため、全インスタンスで同時に変更してください。シードがログに出ることも、報告されることもありません。

### 1. まず観察し、次に適用し、1行で戻す

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 拒否もおとりの応答もせず、検知した件数を数えるだけです
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // このルートのアクセス制御は自分で設定してください
```

`stats().observe` で、適用していたら何をしたかを確認できます。ルールごとの件数、上位のパス、セッション Cookie や認証情報を持っていたヒットの割合(本物のユーザーらしさの目安)です。問題なければ、2 つの変数を外します。その後に問題が起きた場合は、次のように戻します。

```bash
REDME_SHIELD_MODE=observe      # 数えるのは続け、拒否だけを止めます
REDME_SHIELD_DISABLED=1        # 緊急スイッチ: すべて素通しにします。ルールも通信もなし
```

#### イベントを SIEM に送る

7.1.0 から、`formatEcs` がイベントを [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/8.11/index.html) 8.11 のドキュメントに変換します。Wazuh のレベル(`wazuh_rule_level`)も入ります。送信はしないので、お使いのログ収集ツールが読む場所に 1 行で書き出してください。

```javascript
import { redmeShield, formatEcs } from 'redme-shield';

app.use(redmeShield({
  onEvent: (e) => console.log(JSON.stringify(formatEcs(e, { service: 'billing-api' }))),
}));
```

Python・Ruby は `format_ecs(event, service=…)` / `RedmeShield.format_ecs(event, service: …)`、Go は `FormatECS(ev, ECSOptions{Service: …})`、PHP は `Shield::formatEcs($event, ['service' => …])` です。`maskIps` を有効にすると、伏せたアドレスは `source.address` だけに入り、`source.ip` は付きません。

### 2. プロキシ構成を宣言する

クライアントのアドレスは、それを伝えたホップを信頼できる範囲でしか、信頼できません。設定がない場合、Shield は、直接接続のクライアントにはソケットのアドレスを使います。プライベートアドレスのプロキシの背後では、`X-Forwarded-For` の一番右のエントリ、つまり自社のプロキシが追記した値を使います。それより左の値は、ほかの誰かが書いたものなので、Shield は「申告」として扱います。申告は、ブロックの範囲を、転送されてきた個々のクライアントに絞るために使います。そのため、共有プロキシや CDN のエッジ経由のスキャンで、その背後の全員が締め出されることはありません。ただし、申告を身元として信頼することも、許可リストに載せることも、申告だけでアドレスをブロックすることもありません。

**既定値の既知の制限。** Shield は、宣言されていない CDN のエッジと、ヘッダーを偽装するクライアントを区別できません。そのため、宣言がない状態では、スキャナーは、でたらめな `X-Forwarded-For` のエントリを 1 つ加えるだけで、30 分間のローカルのブロックを回避できます。nginx や ALB が 1 段あるだけの構成でも、同じです。おとり、カナリアの検知、共有ブロックリストは、引き続き働きます。**アプリの前段にプロキシがちょうど 1 段あり、その手前に CDN も別のプロキシもない場合は、`REDME_SHIELD_TRUST_PROXY_HOPS=1` を設定してください。** この隙間が閉じ、6.0 と同じ動作になります。稼働中のアプリは、10 分以上にわたって、単一のホップ経由で多数の異なるクライアントを確認し、CDN の痕跡がない場合に、`proxy_hint` を 1 回だけ記録します。CDN のヘッダーが見えた場合は、代わりに `cdn_hint` を記録します。その場合は、CDN を宣言し(下の表)、hops は 1 にしないでください。

**自社のプロキシが 2 段以上続く構成**(ロードバランサーの背後にイングレスがあり、CDN はない): 設定がないと、一番右のエントリがプライベートアドレスになるため、ローカルのブロックは働きません。共有ブロックリストは、転送されたアドレスと引き続き照合します。`REDME_SHIELD_TRUSTED_PROXIES=private` を宣言してください。ただし、各プロキシが自分の見たアドレスを追記していて、最初のプロキシが本物のクライアントアドレスを見ている場合に限ります。手前にある何かが送信元アドレスを書き換える場合(SNAT、Docker ブリッジ、`externalTrafficPolicy: Cluster` の Kubernetes サービス)は、左側のエントリをクライアントが書けてしまうため、宣言しないでください。

**ヘッダーを書くものがない構成(NAT またはレイヤー 4 ロードバランサーのみ)。** HTTP プロキシが前段にないのに、接続元(peer)のアドレスがプライベートになる構成があります。`externalTrafficPolicy: Cluster` の `LoadBalancer` タイプの Kubernetes `Service`、公開した Docker のポート、NAT ゲートウェイ、送信元アドレスを書き換える TCP 専用のロードバランサーなどです。この場合、アプリが見る接続元はプライベートアドレスで、エントリが 1 つだけの `X-Forwarded-For` は、*クライアント*が書いた値です。宣言がないと、Shield はそのエントリをクライアントのアドレスとして受け入れます。すると、インターネット上の誰でも、クローラーのアドレスをそこに書くだけで、すべてのルールを通過できます。プロキシの範囲なしで、クライアントアドレスのヘッダーだけを宣言した構成にも、同じ問題があります。実際の構成のとおりに宣言してください。

- ヘッダーを書く HTTP プロキシがないなら、ヘッダーを無視します。コードで `trustProxy: false`(Python は `trust_proxy=False`、Go は `NoTrustProxy: true`。PHP エンジンは 6.4.2 から `REDME_SHIELD_TRUST_PROXY=0` を使えます。ほかのエンジンには、これに当たる環境変数はありません)。または、本物の送信元アドレスが保たれるようにします(Kubernetes では `externalTrafficPolicy: Local`)。
- ヘッダーを書くプロキシがあるなら、そのプロキシを宣言し(`REDME_SHIELD_TRUST_PROXY_HOPS=1`、または `REDME_SHIELD_TRUSTED_PROXIES=<そのアドレス>`)、アプリに到達できるのはそのプロキシだけにします。

**オリジンを閉じ、プロキシにヘッダーを書かせてください。** どの構成を宣言する場合でも、オリジンに到達できるのは CDN またはプロキシだけにします(ファイアウォールやセキュリティグループで)。プロキシの範囲なしで宣言したクライアントアドレスのヘッダーと、`REDME_SHIELD_TRUST_PROXY_HOPS` を 2 以上にした構成は、アプリ前段のプロキシに接続できる相手を、誰でも信頼します。そこに直接到達できる人は、任意のアドレスをクライアントとして名乗り、そのアドレスをブロックさせることができます。どちらの設定でも、エンジンは起動時に 1 回警告します。範囲を宣言した場合は、その範囲を経由したリクエストのヘッダーだけを受け入れます。アプリ前段のプロキシは、`X-Forwarded-For` に追記するか、上書きしなければなりません(nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`)。クライアント自身のヘッダーをそのまま通すプロキシでは、誰でも任意のアドレスを名乗れます。

構成を宣言すると、アドレス単位で厳密にブロックできます。

| アプリの前段 | 設定 |
| :--- | :--- |
| なし(クライアントが直接接続) | 不要 |
| NAT またはレイヤー 4 ロードバランサーのみ(ヘッダーを書くものがない: Kubernetes の `externalTrafficPolicy: Cluster`、Docker の公開ポート) | コードで `trustProxy: false`(Python は `trust_proxy=False`、Go は `NoTrustProxy: true`) |
| `X-Forwarded-For` を追記するプロキシ/ロードバランサーが 1 台(nginx、AWS ALB、Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| プライベートなプロキシが 2 段以上続き、それぞれが自分の見たアドレスを追記する。前段に CDN も NAT もない | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare から直接アプリへ | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips の範囲>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → ロードバランサー → アプリ | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare の範囲>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| クライアントアドレスのヘッダーを 1 つ渡すプラットフォーム(ヘッダー名はそのドキュメントを参照) | `REDME_SHIELD_CLIENT_IP_HEADER=<そのヘッダー>` |

コードでも、同じオプション(`trustedProxies`、`clientIpHeader`、`trustProxyHops`)を使えます。宣言していないプロキシを見つけると、エンジンは警告を 1 回記録します。指定したヘッダーが、自分のプロキシが値を追記するヘッダー(`X-Forwarded-For` など)で、プロキシの範囲を宣言している場合、その値が自分のプロキシのアドレスであれば、クライアントとは扱いません(6.4.2 から)。自分のプロキシではない値のうち、最も右のものがクライアントです。そのような値がなければ、ヘッダーはないものとして扱います。宣言したプロキシの範囲に入るアドレスは、隔離しません。リクエストにはふだんどおり応答し、ログを 1 行(`proxy_not_quarantined`)残すので、そのようなリクエスト 1 件のせいで、そのプロキシが転送するすべてが拒否されることはありません。

### 3. 誤ったユーザーをブロックしない

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 検証済みのログイン中・有料ユーザー: 報告のみで、ブロックはしない
  allowPaths: ['/webhooks/', '/healthz'],                // 決済の Webhook、ヘルスチェック: すべてのルールの対象外
  allowIps: ['203.0.113.0/24'],                          // オフィス、監視、自社のスキャナー(下の注を参照)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, quarantine_evicted, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` が照合するのは、エンジンが確かだと言えるアドレスだけです。** ソケットのアドレス、または自社のプロキシが証明したアドレスです。転送ヘッダーに書かれているだけのアドレスは、許可リストに入りません(そうでないと、偽造ヘッダー 1 つで、すべてのルールを無効にされてしまいます)。CDN の背後では、プロキシ構成を宣言しないと(ステップ 2)、許可リストはそのクライアントに一致しません。

```python
def verified_user(scope):  # ASGI の scope を受け取ります(WSGI では environ の辞書)
    return bool((scope.get("session") or {}).get("user_id"))

shield = Shield.from_env(is_protected=verified_user, allow_paths=["/webhooks/", "/healthz"])
app.add_middleware(ShieldMiddleware, shield=shield)
```

```go
sh := redmeshield.NewWithOptions(redmeshield.Options{
    IsProtected: func(r *http.Request) bool { return verifiedUserID(r) != "" }, // 自分のセッション検査
    AllowPaths:  []string{"/webhooks/", "/healthz"},
})
```

**`isProtected` は、必ず検証済みの身元で判定してください。** セッションや認証のミドルウェアより後ろに Shield を組み込むか、フックの中でセッションを検証します。Cookie やヘッダーが「あるかどうか」だけを見る判定は、攻撃者でも満たせるため、その攻撃者に対してブロックが無効になってしまいます。フックは、ルールが実際に作動しようとするときにだけ呼ばれるので、通常のリクエストにはコストがかかりません。

設定しなくても働く制限:

- ブロックは 1 つのアドレスに適用され、メモリ上に保持され、既定では 30 分続きます。IPv6 のクライアントでは、そのアドレスの /64 に適用され(6.4.2 から)、同じ近隣からの探りが続くと範囲を広げます。1 つの /56 にブロック中の /64 が 8 個あると、次の 1 回でその /56 全体を、ブロック期間 1 回分ブロックします。/56 を丸ごと割り当てられたクライアントは、これでまとめて止まります。代償もあります。1 つの /56 を複数の顧客が /64 ずつ分け合っている環境(一部のホスティングや通信事業者)では、その /56 のほかの顧客(最大 256 個の /64)も、その間いっしょに拒否されます。/48 を丸ごと持つクライアントは /56 ごとにブロックされ、ブロック中の /64 が 64 個ある /48 では、その次の /64 はブロックされません。どこまで広げるかは `REDME_SHIELD_QUARANTINE_WIDEN`(コードでは `quarantineWiden`)で決めます。既定は `56` で、`off` は /64 までに抑えます。`48` は、1 つの /48 にブロック中の /64 が 64 個あるとその /48 全体もブロックし、上のすき間をふさぎます。ただし、ブラウザーの目印が付かないリクエスト 65 個(1 つの /48 の異なる 65 か所から 1 つずつ)だけで、その /48 の 65,536 個の /64 すべてがブロック期間 1 回分拒否されます。そうしたリクエストは何も悪いことをしていない人からも届き(平文 http ページの画像、メールソフトが読み込む画像、古いブラウザー)、第三者がわざと起こすこともできるため、`48` は、Shield が見るアドレスをクライアントが選べない環境でだけ使ってください。広げたブロックの数は `stats()` の `quarantineWide`(Python・Go・Ruby では `quarantine_wide`)で分かり、広げたときにはログが 1 行(`quarantine_widened`)出ます。許可リストのアドレス、既知のクローラー、`isProtected` の呼び出し元は、広げた範囲の中でも通過し、ブラウザーが組み立てたリクエストは、この数には入りません。IPv4 の /24 1 つで同時にブロックするアドレスは、これまでどおり最大 64 個です。
- プライベート範囲と、/20 より広いネットワークは、ブロックしません。
- 拒否の応答は、素の `403 Forbidden`(`text/plain`。`blockResponse` で変更できます)です。理由は示しません。
- クラウドから配信されるルールのうち、通常のトラフィックに当たるほど範囲が広いものは、ローカルで破棄します。
- クラウドが遅い、停止している、またはレート制限をかけている場合でも、ローカルのルールは働き続け、その状態は `onEvent` でアプリに伝わります。

知っておくべき制限が 1 つあります。ブロックはアドレス単位で適用されるため、共有アドレス(オフィスの NAT、キャリアの NAT)の背後にいる 1 人がおとりに触れると、そのアドレスの背後にいる全員が、ブロック期間中は拒否されます。`quarantineScope: 'ip+ua'` と `quarantineEscalate: true` で和らげられますが、その分、回避されやすくなります。

無料版が見えないもの(実測に基づきます):

- **これらのパスを避けるスキャン。** 33 個のパスも、同じ種類のパスも一度も要求しないスキャナーには気づけません。
- **リンクだけをたどるクローラーと、遅い推測。** 1 つのアドレスからの 404 応答が、1 分あたり 120 件未満にとどまるものです。
- **テンプレート型のスキャナーは、既定の設定では遅れて止まります。** おとりのパスに届くまでに、多くのリクエストを送れます。既定では観察だけの 2 つのシグナルをブロックに切り替えると、もっと早く止まります。`scannerUa: 'block'` は、公開ツールの既定の User-Agent を拒否し、`burst: 'quarantine'` は、1 分間に 404 応答が 120 件に達したアドレスをブロックします。この 2 つは、別々に判断してください。`burst: 'quarantine'` は、クライアントが 404 を多く出す正規のユーザーも捕まえるためです。6.4.2 から、ブラウザーが組み立てたリクエストは、数えて報告しますが、このブロックには数えません。ページは、ブラウザーに存在しないパスをいくつでもリクエストさせることができるためです。7.0.1 からは、[おとり](#無料版でできること)で挙げたプログラムも同じに扱います。
- **ブロックはプロセスごとです。** ワーカーが複数ある場合、それぞれが自分のリストを持つため、ブロックしたアドレスを拒否するのは、そのスキャンを見たワーカーだけです。シードで、すべてのワーカーがカナリアを識別できるようになりますが、ブロックリストは共有されません(共有には [Pro エンジン](#有料プランの機能)が必要です)。
- **リクエスト本文の中のカナリア。** エンジンはリクエスト本文を読みません。フォームの項目や JSON 本文に入ったカナリアは、コードが尋ねたときだけ見えます(`isDecoyCredential`、[上](#自分のデータにカナリアを仕込む))。
- **リクエストがアプリに届く前に終わる攻撃。** Web サーバー、TLS ライブラリ、言語ランタイムのメモリの欠陥は、リクエストがミドルウェアに届く前にもう終わっているか、そもそもリクエストになりません。このパッケージでは止められません。Web サーバー、ランタイム、そのライブラリにパッチを当て続けることが答えです。
- **おとりにも触れず、カナリアも使わない攻撃者。** アプリ自身のミス(インジェクション、誤ったアクセス検査)をつないだ攻撃は、普通のリクエストに見えます。読まれたデータの中に仕込んだカナリアがあり、その値が使われたときだけ見えます。

### 4. 検索エンジン・リンクプレビュー・AI クローラーは通過させます

既知のクローラーからのリクエストは、どのパスを要求しても、また、そのアドレスが共有ブロックリストに載っていても、拒否もブロックもおとりの応答もしません。代わりに、作動するはずだったルールを報告し(`onEvent` → `crawler_pass`、`stats().crawlers`)、リクエストはアプリに渡します。例外は 1 つです。ユーザーの代わりに閲覧する ChatGPT のように、人に頼まれた URL を取得するサービスは、アドレスをブロックしませんが、おとりのパスへのリクエストにはおとりを返します(この節の最後を参照)。

**クローラーは、`User-Agent` ではなく、送信元のアドレスで識別します。** Google が公開しているレンジの外から `Googlebot` と名乗るリクエストは、特別扱いされません。エンジンには、各運営者が公開しているレンジのスナップショット(`CRAWLER_SNAPSHOT`。`npx redme-shield crawlers` で表示できます)が入っています。

| id | クローラー | 運営者がレンジを公開している場所 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot など、Google の一般的なクローラー | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google の説明](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot など、Google の特殊用途のクローラー | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | ユーザーの依頼で Google が実行するフェッチャー。[Google の一覧](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)には、Site Verifier、Feedfetcher、リンクプレビューのほか、Google Apps Script(`UrlFetchApp`)、Cloud Tasks、Pub/Sub push も含まれます。宛先・ヘッダー・本文をユーザーが決められる HTTP クライアントです(このうちどれが公開レンジから送信されるかは、Google は明記していません) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google の、ユーザーの依頼で動くエージェント | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI のクローラーと、ユーザーの依頼による ChatGPT のフェッチ(`chatgpt-user` には GPT Actions、つまりカスタム GPT が外部 API に送る HTTP 呼び出しも含まれます) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot、Claude-SearchBot、Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot と、ユーザーの依頼による Perplexity のフェッチ | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `naver` | Naver (Yeti) | [naverbot.json](https://searchadvisor.naver.com/doc/naverbot.json) ([Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall)) |
| `ccbot` | CCBot: Common Crawl(多くの AI モデルが学習に使うアーカイブ) | [ccbot.json](https://index.commoncrawl.org/ccbot.json) ([Common Crawl](https://commoncrawl.org/ccbot)) |
| `amazonbot` · `amzn-searchbot` | Amazon(検索と AI 学習) | [amazonbot-ip-addresses.json](https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json) · [searchbot-ip-addresses.json](https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json) ([Amazon](https://developer.amazon.com/amazonbot)) |
| `mistral-index` · `mistral-user` | Mistral の検索インデックスと、ユーザーの依頼によるフェッチ | [mistralai-index-ips.json](https://mistral.ai/mistralai-index-ips.json) · [mistralai-user-ips.json](https://mistral.ai/mistralai-user-ips.json) ([Mistral](https://docs.mistral.ai/robots)) |
| `meta` | facebookexternalhit、meta-externalagent など、Meta のクローラー(Facebook・Instagram・Threads のリンクプレビュー) | リストファイルはありません。Meta の[クローラーのページ](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)は、アドレスで許可するよう案内していますが、アドレス自体は示していません。そのためスナップショットには、Meta が自社ネットワーク(AS32934)について公開ルーティングレジストリで自ら管理している経路オブジェクトを収め、それぞれを地域レジストリの保有者の記録と照合しています。スナップショットのみで、`crawlers update` では更新されません。 |
| `telegram` | Telegram のリンクプレビュー | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram の [Webhook ガイド](https://core.telegram.org/bots/webhooks)に、このうち 2 つのレンジが載っています) |
| `discord` | Discordbot のリンクプレビュー | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // 特別扱いしたくない運営者
  allowCrawlerCidrs: ['203.0.113.0/24'],        // 自前のクローラー、または表にないクローラー
  // knownCrawlers: 'off',                      // または REDME_SHIELD_CRAWLERS=off: 誰も特別扱いしない
}));
```

Python: `exclude_crawlers`、`allow_crawler_cidrs`、`known_crawlers="off"`。Go: `ExcludeCrawlers`、`AllowCrawlerCIDRs`、`KnownCrawlers: "off"`。環境変数: `REDME_SHIELD_CRAWLERS_EXCLUDE`、`REDME_SHIELD_CRAWLER_CIDRS`、`REDME_SHIELD_CRAWLERS=off`。

**新しいレンジの取得は、オプトインです。** エンジンが自分からどこかへ接続することはありません。スナップショットより新しいレンジが必要なときは、`npx redme-shield crawlers update` を実行してください(定期ジョブなどから)。上の表のリストをダウンロードし(固定の `https` の URL、リダイレクトなし、リストごとに 1 MB と 5 秒まで)、`redme-shield-crawlers.json` を書き出します。エンジンは、`REDME_SHIELD_CRAWLERS_FILE=<そのファイル>` を付けて起動します。コードからは `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`、`RefreshCrawlerRanges(ctx)`)を呼びます。

ダウンロードしたリストは、次の場合は採用しません。

- 取得できない、または公開プレフィックス以外のものが含まれている。
- 使用中のリストの半分より短い、または 3 倍より長い。
- 使用中のリストがカバーするアドレス空間の 3 倍を超えている。ただし、128 項目・IPv4 アドレス 16,384 個までは常に受け入れるので、小さな運営者が新しい /19 を公開しても採用されます。
- 1 つの運営者で IPv4 アドレス 2,097,152 個(アドレス空間全体の約 0.05%)を超えている、または全運営者の合計で 4,194,304 個を超えている。

これらの上限の目的は、提供元が突然 /12 のブロックを何千も公開しても、インターネットの大半が「クローラー」にならないようにすることです。リストを採用しなかった場合、使用中のレンジはそのままで、理由が返されます(`crawlers_update_kept` として 1 回ログにも残ります)。`crawlers update` も同じ検査を行い、エンジンが採用するリストだけを書き出します。採用されたものの、半分以上増えたリストは、記録されます(`crawlers_list_grew`)。運営者が本当にこれらの上限を超えて大きくなった場合は、`allowCrawlerCidrs` で新しいレンジを自分で追加してください。

**ドメインでクローラーを許可する(オプトイン)。** レンジを公開せず、代わりに DNS による確認方法を案内している運営者があります。アドレスの名前を引き(逆引き DNS)、その名前が運営者のドメインの配下にある場合だけ認め、さらにその名前を引き直して、同じアドレスに戻る場合だけ受け入れる方法です。`crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)にすると、エンジンは、次のサフィックスと、追加したドメインについて、この確認を行います。

| 受け入れる逆引き名 | id | 根拠となる文書 |
| :--- | :--- | :--- |
| `googlebot.com` 配下のすべての名前(`crawl-<アドレス>.googlebot.com`、`geo-crawl-<アドレス>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): 一般的なクローラーの逆引き DNS のマスク |
| `google-proxy-<アドレス>.google.com` | `google-fetchers` | Google: ユーザーの依頼で動くフェッチャーのマスク(併記されている `gae.googleusercontent.com` の名前は、Google Cloud 上の顧客のコードのもので、受け付けません) |
| `rate-limited-proxy-<アドレス>.google.com` | `google-special` | Google: 特殊用途のクローラーのマスク |
| `search.msn.com` 配下のすべての名前 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): 名前が `search.msn.com` で終わること |
| `applebot.apple.com` 配下のすべての名前 | `applebot` | [Apple](https://support.apple.com/en-us/119829): 逆引き DNS が `*.applebot.apple.com` のドメインにあること |
| `web.naver.com` 配下のすべての名前 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) は、名前が `.naver.com` で終わることを案内し、`crawl.125-209-235-169.web.naver.com` を例示しています。ルールは、その例にある `web.naver.com` の名前に絞っています |
| `crawl.commoncrawl.org` 配下のすべての名前 | `ccbot` | [Common Crawl](https://commoncrawl.org/ccbot): IPv4 アドレスの逆引き DNS |
| `yandex.ru`、`yandex.net`、`yandex.com` 配下のすべての名前 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): 「yandex.ru、yandex.net、yandex.com で終わる名前」("names ending in yandex.ru, yandex.net or yandex.com") |

Google は、`google.com` の名前を 2 つの形でしか文書化しておらず、受け入れるのもその 2 つだけです。`google.com` の直下にラベルがちょうど 1 つあり、それが `google-proxy-` または `rate-limited-proxy-` で始まり、アドレス(数字、`a`–`f`、`-`)が続く形です。`mail-sor-f41.google.com`、`ns1.google.com` をはじめ、それ以外の `google.com` の名前は、クローラーではありません。各ルールは、同じ運営者のレンジリストの id を持ちます。そのため、`excludeCrawlers: ['google-fetchers']` は、その運営者のレンジと `google-proxy-*` の名前を、*両方*無効にします(`google-special` も同様です)。`yandex` は、ここにレンジリストを同梱していないため、その id は名前のルールを無効にします。Yandex はサフィックスしか文書化していないため、**その配下のすべてのホストが確認を通過します。ネームサーバーやメールサーバーも含みます。** Naver のほかのロボット(Ads-Naver、Blueno)は、絞り込んだ `web.naver.com` のルールの対象外です。必要なら、`allowCrawlerCidrs` でそのアドレスを追加してください。

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // ドメインを指定すると有効になります
```

**逆引きからコピーした名前ではなく、自分が管理しているドメインを指定してください。** この確認が証明するのは、名前とアドレスが対応していることだけなので、その価値は、名前の信頼性そのものです。名前はサフィックスとして照合され、`allowCrawlerDomains` は、次のいずれか、またはその配下にあるドメインを拒否します。拒否したときは、項目と理由を示す `crawler_domain_refused` の警告を出します。これは設定エラーで、`npx redme-shield doctor` も報告します。拒否された項目だけでは、逆引きの問い合わせは有効になりません。

| 拒否されるもの | 理由 | 例 |
| :--- | :--- | :--- |
| クラウドやサーバーホストが、すべての顧客に与える名前 | 事業者が、逆引き名と、それを確認する正引きレコードの両方を作ります | `amazonaws.com`(EC2: `ec2-….compute-1.amazonaws.com`)、`googleusercontent.com`(`bc.` と `gae.` も含む)、`azure.com`、`cloudapp.net`、`linode.com`、`linodeusercontent.com`、`vultr.com`、`vultrusercontent.com`、`ovh.net`、`your-server.de`(Hetzner)、`oraclecloud.com`、`hwclouds-dns.com`、`contaboserver.net`、`scw.cloud`、`secureserver.net`、`hetzner.com`、`leaseweb.net`、`1e100.net`、`compute.internal`、そして家庭やモバイル回線の逆引き名(`comcast.net`、`t-ipconnect.de`、`kornet.net`)… |
| CDN のエッジ | エッジは、どの顧客の代わりにでも、オリジンから取得します | `cloudfront.net`、`akamaitechnologies.com`、`fastly.net`、`cloudflare.com` … |
| ダイナミック DNS と、ワイルドカードアドレスのサービス | 誰でも名前を登録して、任意のアドレスに向けられます | `duckdns.org`、`no-ip.com`、`ddns.net`、`nip.io`、`sslip.io` … |
| パブリックサフィックス | 無関係なサイトが共有しています | ラベル 1 つ(`com`)、`co.uk`、`com.au`、`or.kr`、`uk.com` …(Public Suffix List 自体は同梱していません。国コードの下の 2 ラベルのドメインは、最初のラベルが `co`・`com`・`net`・`org`・`gov`・`edu`・`ac`・`mil` のとき、またはその国のレジストリの第 2 レベルのラベル(`or.kr`・`ne.jp`・`me.uk`・`gob.mx` …)のときに拒否します。同じ文字でも、別の国コードの下にあるもの(`hs.fi`・`ad.nl`・`go.co`)は通常のドメインなので、受け入れます) |
| IP アドレスから作られた名前 | アドレスごとの名前が示すのは、クローラーではなくサーバーです | `ec2-13-124-0-10.…`、`ip-51-77-1.eu`、`static.1.1.216.95.…` |
| `google.com` とその配下 | 上の 2 つのホスト名の形だけが、Google のクローラーです | `google.com`、`mail.google.com` |

完全なリストは、[tools/gen_crawlers.py](../tools/gen_crawlers.py) の `RENTED_PTR` で、3 つのエンジンが同じ 1 つのリストを使います。すべての事業者の名前が載っているわけではなく、リストにない有効なドメインは、書かれたとおりに受け入れます。事業者のドメインではなく、自分のドメインを指定してください。また、そのドメインを所有していない限り、逆引きで見かけた名前も指定しないでください。

逆引きの確認の動作:

- リクエストを遅らせることはありません。公開されたレンジのどれにもないアドレスに対して、ルールが初めて作動しようとしたときに、バックグラウンドで開始します。その最初のリクエストは、通常のルールで処理されます。答えが届くと、そのアドレスは通過し、その間に受けたブロックは解除されます(`crawler_verified`)。
- 答えはキャッシュします。確認できた場合は 1 日、できなかった場合は 1 時間、タイムアウトやリゾルバーのエラーの後は 5 分です。
- 1 件の確認に与える時間は 300 ms です(`crawlerDnsTimeoutMs`)。同時に実行するのは最大 8 件で、開始するのは毎秒約 10 件までです。
- 確認できなかったアドレスは、単にクローラーではないものとして扱います。通常のルールが適用され、それより厳しくなることはありません。
- Node.js と Go は、制限時間で問い合わせを取り消します。Python のシステムリゾルバーは中断できないため、制限時間を答えに適用します(遅れて届いた答えは、失敗した問い合わせとして数えます)。応答の遅い逆引きゾーンが 8 つの枠をすべて使い切らないよう、1 つの /24(IPv4)または /48(IPv6)につき、同時に実行する問い合わせは最大 2 件です。

この機能が行わないこと:

- **Slack は識別できません。** Slack が文書化しているのは、リンクプレビュー用ロボットの `User-Agent` だけです([api.slack.com/robots](https://api.slack.com/robots))。レンジも、DNS による確認方法もありません。そのため、`slack.com` をクローラーのドメインに指定しても、何も確認できません。また、Slack のアドレスが Slack の名前を持つのか、クラウド事業者の名前を持つのかは、公開資料からは確認できませんでした。Slackbot は、ほかのクライアントと同じに扱われます。影響があるのは、おとりのパスを要求した場合や、ブロックされたアドレスから来た場合だけです。これに対して Discord は、レンジを公開しています(上の表)。
- **レンタルサーバーの逆引き名は受け付けません**(上の表を参照)。顧客自身のコードが Google Cloud 上で動かすフェッチャーのリスト(`user-triggered-fetchers.json`。名前は `*.gae.googleusercontent.com`)は、意図的にスナップショットに入れていません。Baidu も DNS による確認方法を文書化していますが、試した Baiduspider の名前には正引きレコードがなかったため、組み込んでいません。
- **誰かがクローラーに依頼したフェッチも通過し、その中には汎用の HTTP クライアントも含まれます。** リンクプレビュー、`chatgpt-user`、`perplexity-user`、`google-fetchers`、`google-agents` は、人に頼まれて URL を取得するもので、誰でも頼めます。ページを取得するだけではないものもあります。Google のユーザー依頼型フェッチャーの一覧には、Google Apps Script(`UrlFetchApp`)、Cloud Tasks、Pub/Sub push が含まれ、OpenAI の `ChatGPT-User` には GPT Actions が含まれます。これらは、宛先・ヘッダー・本文をユーザーが決められるクライアントです。そのため、行き先を自分で決めるクローラーとは扱いを分けています。**アドレスは、隔離も拒否もしません。** 共有ブロックリストに載っていても同じです。そうしなければ、誰でもこうしたサービスにあなたのサイトの `/.env` を取得させ、そのサービス経由で来るほかの全員を締め出せてしまいます。**その代わり、おとりのパスへのリクエストには、おとりを返します。** カナリアの認証情報を再利用したリクエストは拒否します。それ以外のリクエストはすべて通過します。対象の id は `google-fetchers`、`google-agents`、`chatgpt-user`、`perplexity-user`、`mistral-user` です。リンクプレビュー(`meta`、`telegram`、`discord`)と、ClaudeBot と Claude-User が 1 つのリストに入っている Anthropic は、クローラーと同じく通過します。アプリがこうしたリクエストを信頼できる入力として扱っている場合は、その運営者を外してください: `excludeCrawlers: ['chatgpt-user']`(または `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`)。クローラーのアドレスから再利用されたカナリアは通過させますが、毎回報告します。この報告は、警報として扱ってください。
- **Amazon の `Amzn-User` は表にありません。** 公開リストはクラウドの個別アドレス約 1,000 個で、2026-12-31 の時点で 1 年以上更新されていませんでした。その間に返却されたアドレスは、誰でも借りられます。
- **クローラーに来てほしくない場合は**、`robots.txt` に書いてください。`excludeCrawlers` はブロックではありません。特別扱いをやめるだけで、その運営者はほかのクライアントと同じように処理されます。
- **アドレスは、エンジンが確かだと言えるものでなければなりません。** `allowIps` と同じ規則です。宣言していない CDN やプロキシの背後(ステップ 2)では、クローラーのアドレスは、ヘッダーに書かれた申告にすぎず、認められません。HTTP プロキシがヘッダーを書かないのに、アプリが接続元のプライベートアドレスを見る構成(NAT、レイヤー 4 ロードバランサー、Kubernetes の `externalTrafficPolicy: Cluster`。ステップ 2 の「ヘッダーを書くものがない構成」を参照)や、アプリがプライベートネットワーク上にあるのにクライアントが直接到達できる構成でも同じです。ヘッダーにクローラーのアドレスを書くだけで、誰でもクローラーになりすませてしまいます。プロキシ構成を宣言し、オリジンに到達できるのはそのプロキシだけにしてください。
- **スナップショットは古くなります。** `npx redme-shield doctor` は、180 日より古くなると警告します。それ以降に新しいアドレスへ移ったクローラーは、更新するまで、通常のクライアントと同じに扱われます。

### 5. 1 コマンドで点検する

```bash
npx redme-shield doctor          # CI では --json、読み取り専用の通信確認を 1 回省くには --offline
```

同じコマンドが、Python(`python -m redme_shield doctor`)と Go(`go run …/cmd/redme-shield@latest doctor`)にもあります。それぞれが、自分のエンジンを計測します。次のことを報告します。

- インストールされているエンジンのバージョンと、その整合性
- `.env` の権限
- 鍵が `.env` にだけあって、環境変数にないかどうか(ファイルの読み込ませ方も)
- プロキシの設定。追加すべき行をそのまま示します
- 時計のずれと、ルールサーバーに届くかどうか
- どのエンジンか。Pro エンジンの設定がオンになっている場合は警告します
- 動作のセルフテストと、そのマシンで計測したオーバーヘッド

シークレットは表示せず、ポートも開かず、テレメトリも送りません。QA 用のトラフィックには、`REDME_SHIELD_TEST_TOKEN` を設定し、`x-redme-shield-test: <token>` を付けて送ります。ルールは通常どおり応答しますが、何もブロックされず、数えられず、報告もされません。

**署名付きのルール更新。** エンジンが確認する応答の署名は、1 種類です。接続のシークレットで作った、応答全体に対する署名で、`x-shield-resp-sig` ヘッダーに入ります。ルール更新がこのヘッダーなしで届くと、`doctor` がそう知らせます(ほかの署名ヘッダーを見つけた場合は、その名前も示しますが、このリリースはそれを検証しません)。その場合、完全性は、TLS と署名付きのリクエストに支えられます。`REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` は、このヘッダーのない更新をすべて拒否します。ヘッダーを送らないサーバーに対しては、ルール更新が一切適用されなくなります(ローカルのルールは引き続き有効で、エンジンは `unsigned_lists` を記録します)。6.4.1 からは、これが既定の動作です。有効な署名のないルール更新は適用されず、署名のない「変更なし」の応答も新しい更新とは見なしません。Redme のルールサーバーは、すべての更新に署名します。署名しないルールサーバーを使う場合に限り、`REDME_SHIELD_REQUIRE_SIGNED_LISTS=0` を設定すると、6.4.0 と同じく署名のない更新を受け入れます。

### 実測オーバーヘッド

<p align="center">
  <img src="../assets/facts.png" alt="無料版の実測: Go・Node.js・Python の 1 リクエストあたりのコスト。通常のリクエスト 200,000 件中、拒否は 0 件。既知のクローラーのアドレス 210 件中 210 件が通過。bench/ で再現できます。" width="100%" />
</p>

通常のリクエストでは、6.2.0 のコストは 6.1.0 と同じです。クローラーの表は、ルールが作動しようとするときにしか参照しないためです。下の数値は、8 vCPU の Linux マシン 1 台で、2 つのバージョンを交互に 3 回ずつ計測したものです(Node.js と Python は p50 (p99) µs、Go は平均 µs)。

| リクエスト (6.1.0 → **6.2.0**) | Node.js | Python | Go |
| :--- | :---: | :---: | :---: |
| 通常のリクエスト | 1.23 (1.56) → **1.24 (1.60)** | 8.81 (16.7) → **8.98 (17.5)** | 0.82 → **0.81** |
| ブロック済みアドレスからのリクエスト | 1.21 → **1.44** | 9.77 → **10.3** | 1.25 → **1.26** |
| 新しいおとりへのヒット | 19.4 → **20.9** | 49.1 → **52.4** | 8.48 → **8.65** |
| クローラーのアドレスがおとりのパスを要求(通過させる) | **1.99** | **10.9** | **1.13** |

ブロック済みアドレスからのリクエストのコストがわずかに増えるのは、拒否する前に、そのアドレスをクローラーの表と照合するためです。上の図の動作に関する数値(通常のリクエストの拒否数、クローラーのアドレスの通過数)は、`node bench/facts.mjs` で再現できます。

6.4.3 は、通常のリクエストでは 6.4.2 とコストがほぼ同じです(Go エンジンは 0.04 µs 増えます)。同じ方法で、8 vCPU の Linux マシン 1 台で 2 つのバージョンを 3 回交互に測りました(3 回の中央値)。Node.js 1.28 → **1.28** µs(p50)、Python 10.4 → **10.3** µs(p50)、Go 0.79 → **0.83** µs(平均)。ブロック済みアドレスからのリクエストは 1.59 → **1.62**、12.0 → **11.5**、1.21 → **1.23** です。新しいおとりへのヒットは、以前よりコストがかかります。1 つのおとりに複数の秘密の値が入り、検証子を本文から作るためです。20.4 → **29.1** µs(Node.js)、57.7 → **70.0** µs(Python)、8.4 → **11.8** µs(Go)。`isDecoyCredential` で確かめる値にカナリアの接頭辞がなければ、鍵付きハッシュは一度も計算しません。

下の表は、別のマシンで計測した、6.0.4 → 6.1.0 の比較です。ミドルウェア自身が、1 リクエストに加える時間を示します。プロセス内で計測し(ネットワークは含みません)、Linux x86-64 のクラウドインスタンス(4 vCPU)、Node.js 22.24、Python 3.11.2(WSGI ミドルウェア)、Go 1.22.10 を使って、2 回のうち良い方の値を採りました。6.0.4 と 6.1.0 は、同じインスタンスで、同じセッションの中で計測しています。

| リクエスト (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 平均 µs |
| :--- | :---: | :---: | :---: |
| 通常のリクエスト | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 通常のリクエスト(アドレス 50,000 件 + レンジ 10,000 件を読み込み済み) | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| プロキシ経由(`X-Forwarded-For`、エントリ 2 つ) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8 KB の `User-Agent` + 8 KB のクエリ(リスト読み込み済み) | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 新しいアドレスからのおとりへのヒット(大量送信) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| ブロック済みアドレスからのリクエスト | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

6.0.4 より遅くなったのは、Node.js の 2 つの経路です。プロキシ経由(+0.16 µs。転送されたアドレスをもう 1 つ調べるためで、これが共有プロキシを丸ごとブロックしてしまうことを防いでいます)と、ブロック済みアドレスからのリクエスト(+0.13 µs)です。おとりの応答 1 件のコストは、Node.js で 13 µs、Python で 44 µs、Go で 8 µs です。1 件ごとに、リクエスト元のために生成し、署名するためです。

実際のサーバー(wrk、1 行だけの最小のアプリ)では、Python のミドルウェアのコストは、1 リクエストあたり、FastAPI/uvicorn で約 +25 µs、Flask/gunicorn で +30〜45 µs です。この数値は 6.0.4 と 6.1.0 で同じで、Python の最後の最適化より前に計測したものです。処理に ms 単位かかるハンドラーでは、1% 未満です。Express と Go の `net/http` のスループットは、ミドルウェアの有無で、誤差の範囲内です。

リクエスト本文は読まないので、アップロードのサイズは影響しません。同じインスタンスで実際の HTTP を使い、10 MB のアップロードと 1.2 MB の JSON POST を送ったところ、ミドルウェアの有無で所要時間は同じで、計測ごとのばらつきの範囲内でした。`node bench/bench_node.mjs`、`python3 bench/bench_python.py`、`cd go && go test -run '^$' -bench .` で再現できます。`bench/check.py` の上限を超えると、CI はビルドを失敗させます。稼働中のアプリは、自分の数値を `stats().overhead` で報告します。

---

## Redme クラウドとの接続(任意)

無料版は、いつまでもオフラインで使えます。無料で接続すると、ルールの更新、学習されたおとり、脆弱性の通知が加わります。有料の機能には [Redme Shield Pro エンジン](#有料プランの機能)も必要で、有料プランのワークスペースでは `init` がダウンロードします。アプリのコードは変わりません。各プランで何が加わるかは、[README のプラン比較](README.ja.md#プランと料金の比較)をご覧ください。

`--offline` を付けずに `init` を実行し、ブラウザーで 1 回承認します。

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init    # Go
```

お支払いの前に、無料で接続できます(最大 2 ドメイン)。

`init` は、次の値を `.env` に書き込みます。

| 変数 | 内容 |
| :--- | :--- |
| `REDME_SHIELD_URL` | Redme クラウドのアドレス |
| `REDME_SHIELD_KEY_ID` | 鍵の ID |
| `REDME_SHIELD_SECRET` | 鍵のシークレット。非公開にし、コミットしないでください |
| `REDME_SHIELD_SEED` | インストールのシード。接続していなくても使われます |

サーバーや CI では、同じ値を、お使いのプラットフォームのシークレット保管場所に設定してください([鍵を自分で設定する場合](#鍵を自分で設定する場合サーバーciプラットフォーム))。鍵がなければ、エンジンはオフラインのオープンソースエンジンとして動きます。

連携済みのエンジンがクラウドに送る情報と、決して送らない情報は、[SECURITY.md](../SECURITY.md) に記載しています。知っておくべき点が 1 つあります。テレメトリは、URL の単語のように読めるパスのセグメント(`wp-login.php`、`api`)をそのまま残し、それ以外を `~<length>` に置き換えます。そのため、404 を返した URL に含まれる、小文字のユーザー名、スラッグ、短いコードは、書かれたとおりに送信されます。パスの単語を一切送らないようにするには `REDME_SHIELD_TELEMETRY_PATHS=shape` を、依存関係の一覧(パッケージ名とバージョン)の送信を止めるには `REDME_SHIELD_SBOM=0` を設定します。

### コンソールでインストールを確認する

Shield を導入して接続した直後は、`npx redme-shield selftest` や `npx redme-shield doctor` に加え、Redme コンソール([redme.ai/app?tab=shield](https://redme.ai/app?tab=shield))の Shield 画面にある **「インストールを確認」** から報告経路までまとめて確認できます。画面に表示される 1 行の端末用コマンドをコピーして自分のマシンまたはサーバーで実行すると、テストイベントが届きしだい、コンソールの表示がすぐに **「接続しました」** に切り替わります。

- Redme のサーバーから顧客サービスの URL へ勝手にテスト通信やスキャンを送ることはありません。自分で実行したコマンドだけが確認イベントを送ります。
- 確認用のイベントは疎通の確認だけに使い、検知の統計・共有脅威リスト・ルールやおとりの学習からは自動で除外されます。

### 「この IP はなぜ遮断されたか」の一括照会と即時解除

利用者から「アクセスできない」という問い合わせを受けたときは、コンソールの Shield 画面にある **「この IP はなぜ遮断されたか」** の照会欄に IPv4 または IPv6 アドレスを入力すると、原因を 1 か所で確認できます。ワークスペースの判定、共有脅威 IP リスト、CIDR・レンジのルール、同じワークスペース内の別サーバーから共有された遮断のどれに該当したかが表示され、その場で遮断を解除したり許可リストに追加したりできます。コンソールでの解除・許可は、連携済みエンジンの次回の署名付きルール更新で反映されます(コードからただちに取得したい場合は `refreshNow()` / `refresh_now()` / `RefreshNow(ctx)` を呼べます)。

**知っておくべき制限(プロセス内のメモリ上の一時遮断)。** 個々のアプリプロセスのメモリ上にだけ短時間保持されている一時遮断は、エンジンが未接続の場合、報告がまだ送信される前の場合、またはサーバーに報告しないローカル専用のルールで作動した場合には、コンソールの照会に出ないことがあります。

- **確認する方法:** 稼働中のアプリで `shield.blocked({ ip })`(Python・Ruby は `blocked(ip=…)`、Go は `Blocked(…)`、PHP は `blocked(['ip' => …])`)、`stats().recent`、`onEvent` コールバック、または 1 分ごとの要約ログを確認します。
- **すぐに解除する方法:** `REDME_SHIELD_ALLOW_IPS`(コードでは `allowIps`)にそのアドレスを追加するか、一時的に `REDME_SHIELD_MODE=observe` に切り替えて拒否を止めるか、メモリ上の遮断を保持しているワーカープロセスを再起動します。PHP エンジンや、`REDME_SHIELD_STATE_DIR` を指定した Ruby エンジンでは、状態フォルダ内のファイルに期限が記録されるため、期限が切れるか該当ファイルを削除すると解除されます。

### Slack・Teams 通知と Shield Webhook

コンソールの通知設定から、優先度の高い Shield の検知通知を **Slack** や **Microsoft Teams** の Incoming Webhook URL、または自社エンドポイント向けの**署名付き HTTP Webhook** に送れます。

- 検知が短時間に集中したときは通知が自動でまとめられるため、チャットチャンネルや受信サーバーが通知であふれることはありません。
- チャットや通知には要約とコンソールへのリンクだけを送り、機密性の高い対象パス・認証情報・生の証拠データはチャットに出しません。

---

## 有料プランの機能

7.0.0 から、有料機能のコードはこのパッケージに含まれません。有料機能は **Redme Shield Pro エンジン**で動きます。Shield Pro と Shield Ultra のワークスペース向けの、別の商用パッケージです([プランの比較](README.ja.md#プランと料金の比較))。Node.js・Python・Go 用があり、PHP と Ruby はオープンソースのエンジンだけです。

| 機能 | プラン |
| :--- | :--- |
| 同じワークスペースのサーバー同士で遮断を共有 | Pro、Ultra |
| レスポンスに混ざって出ていくキーの発見と、選んだ種類の置き換え | Pro、Ultra |
| 自社サービスに合わせて変わるおとり | Pro、Ultra |
| 偽ページを見せ続けて攻撃 AI を引き留める | Ultra |
| アドレスを変える攻撃者の追跡 | Ultra |

**受け取り方。** 有料プランで `npx redme-shield init` を実行します(Python: `redme-shield init`、Go: `go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init`)。ブラウザーで承認すると、プロジェクトに合う Pro エンジンをダウンロードし、SHA-256 を確認して `redme-shield-pro/` に置きます。[コンソール](https://redme.ai/app?tab=shield)から直接ダウンロードすることもできます。名前・関数・設定はこのパッケージと同じで、そのまま置き換わるため、コードは変わりません。

**このパッケージを使っている間は、** `REDME_SHIELD_DLP` と `REDME_SHIELD_MAZE` の設定は何もせず、エンジンがログ 1 行(`pro_engine`)で知らせます。有料プランのワークスペースに連携しているときも 1 行(`pro_engine_plan`)で知らせます。このページのほかの内容は、すべてプランなしで動きます。6.4.0 から 6.5.2 までのバージョンは、引き続き MIT ライセンスで使えます。

無料連携で加わるもの(遮断ルールの更新、学習されたおとり、脆弱性の通知)は、このパッケージに含まれます。関係するスイッチは 2 つです。`REDME_SHIELD_USAGE=0` はコンソール用のリクエスト数合計を送らないようにし、`REDME_SHIELD_POLICY=off` は、遮断リスト・学習されたおとり・`User-Agent` ルール以外にルールサーバーが送るものをすべて無視します。

---

## 検証コマンドとリンク

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # 性能ゲート(3 エンジン)
node bench/pack_check.mjs     # npm tarball の許可リスト
python3 bench/wheel_check.py --no-isolation  # Python の wheel と sdist の許可リスト(先に: pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # 3 言語のインストール往復 — 使い捨てのコンテナー内でのみ実行してください(ローカルサーバーを起動します)
```

リリースノートと移行ノート: [CHANGELOG.md](../CHANGELOG.md)。

- **紹介資料:** [doc4.ai/v/6sVwLW](https://doc4.ai/v/6sVwLW) · **製品ページ:** [redme.ai/ja/open-source](https://redme.ai/ja/open-source) · **Shield に不具合が起きても安全でいられる仕組み:** [redme.ai/ja/shield-safety](https://redme.ai/ja/shield-safety) · **自分の弱点を探す(Redme Spear):** [redme.ai/ja/attack](https://redme.ai/ja/attack)
- **ライセンスとセキュリティ:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · 脆弱性の報告: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
