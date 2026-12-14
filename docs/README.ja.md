<p align="center">
  <a href="https://redme.ai/ja/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield — オープンソースAI攻撃防御ハーネス" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <a href="README.ko.md">한국어</a> ·
  <strong>日本語</strong> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm version" /></a>
  <a href="https://github.com/ai3inc/redme-shield"><img src="https://img.shields.io/badge/GitHub-ai3inc%2Fredme--shield-0f172a.svg?style=flat-square&logo=github" alt="GitHub" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://redme.ai/ja/open-source"><img src="https://img.shields.io/badge/Runtime-Node.js_%C2%B7_Python_%C2%B7_Go-0f172a.svg?style=flat-square" alt="Node.js · Python · Go" /></a>
  <a href="https://redme.ai/ja/open-source"><img src="https://img.shields.io/badge/Dependencies-Zero_(100%25_Stdlib)-34d399.svg?style=flat-square" alt="Zero Dependencies" /></a>
</p>

<p align="center">
  <a href="https://github.com/ai3inc/redme-shield"><strong>GitHub</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/ja/open-source"><strong>オープンソースハブ</strong></a> &nbsp;·&nbsp;
  <a href="https://doc4.ai/v/6sVwLW"><strong>アーキテクチャ資料</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/ja/shield-safety"><strong>Fail-Open安全設計</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/ja/shield"><strong>Redme クラウド頭脳</strong></a>
</p>

---

## 30秒クイックスタート

**Redme Shield**は、**50以上の本番稼働エンドポイント**で毎週**748,000件以上の自律型AIハッキング試行**を実戦防御する中で鍛えられたMITライセンス・ゼロ依存のインアプリエッジ防御ハーネスです。リクエストあたりの追加遅延は Node.js・Go で約 1µs、Python はプロセス内で約 8µs(実際の uvicorn/gunicorn サーバーではミドルウェア全体で 1 リクエストあたり約 +25〜45µs — 最後の Python 最適化より前の計測値)([実測](#実測オーバーヘッド))、厳格なFail-Open設計で**100%オフライン単体動作**します。

言語を選んでください。1 行でインストールし、1 行で接続します。どちらもアカウントなしで動きます。2 行目はブラウザーで Redme クラウドとペアリングするかを尋ねますが、`--offline` を付ければ省略できます。

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # package.json に redme-shield を追加(1 回だけ確認)· .env にシードを書き込み · ブラウザーでペアリング
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — 検出したフレームワークに合う行を CLI が表示します
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # パッケージと一緒にインストールされます。`python -m redme_shield init` も同じですが、現在のフォルダーを先に探します
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / 任意の ASGI アプリ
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

`init` が行うことは 3 言語で同じです。フレームワークを検出して追加する行と場所を表示し(コードは書き換えません)、`.env` に `REDME_SHIELD_SEED` を書き込み、`--offline` でなければブラウザーを 1 回開いてペアリングし、鍵を `.env` に書き込みます。新しく作る `.env` は所有者だけが読める状態(モード 600)にし、既存の `.env` はモードと所有者をそのまま保ち(他のユーザーが読める場合は知らせます)、もとの内容も保持します。ブラウザーでのペアリングを始める前に `.env` に書き込めるかを確認するため、発行された鍵が書き込みエラーで失われることはありません。また、シークレットは表示されず、`.gitignore` は編集されません(`.env` が載っていなければ知らせます)。

- `npx redme-shield init` は **「redme-shield をこのプロジェクトに追加しますか? (Y/n)」** を 1 回尋ね、プロジェクトのパッケージマネージャー(npm・pnpm・yarn・bun — ロックファイルで判定)で、実行中の CLI とまったく同じバージョンをインストールします。`--yes` は確認を省き、`--no-install` はパッケージマネージャーを実行しません。端末でない場合(CI・パイプ)は何も実行せず、コマンドを表示して、従来どおりエンジンファイルのコピーを書き出します。**`node_modules` がないチェックアウトでは、既定の答えは「いいえ」です。** パッケージマネージャーがプロジェクトの依存関係をすべてインストールし、インストールスクリプトを実行するためです。信頼できないリポジトリでは `--no-install` を使ってください。
- `--offline` は 3 言語とも通信を一切行いません(例外は Node.js の `--offline --yes` だけです。パッケージマネージャーを実行するため、そのレジストリに接続します)。

> **エンジンは `REDME_SHIELD_*` を `.env` からではなくプロセスの環境変数から読みます。** 単なる `node app.js` では `.env` は読み込まれず、アプリは未ペアリングのまま動き、シードがないことを 1 回だけ知らせます。ファイルを読み込ませてください — Node.js: `node --env-file=.env app.js`(20.6 以降)または `import 'dotenv/config'`。Next.js と NestJS の `ConfigModule` は `.env` を自分で読みます。Python: `uvicorn --env-file .env …` または `load_dotenv()`(どちらも python-dotenv が必要)、あるいは gunicorn の前に `set -a; . ./.env; set +a`。Go: `set -a; . ./.env; set +a`、systemd の `EnvironmentFile=`、`github.com/joho/godotenv`。値が `.env` にだけあって環境にない場合は `doctor` が知らせます。

### フレームワークに組み込む

```javascript
// Express / Connect / NestJS(NestFactory.create の後)— `(req, res, next)` 方式ならどれでも
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// フレームワークなし: 標準の http モジュール
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify: 先に Connect アダプターを登録
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa: ラップして使用
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Next.js(Node.js ランタイム: Next 16 の `proxy.js` またはルートハンドラー): エンジンを直接呼び出します。
// Node.js 上の Hono(@hono/node-server)も同じ方式で、`npx redme-shield init` がそのコードを表示します。
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // ここではソケットアドレスが得られないため、ホスティングが付与する転送ヘッダーを使います(下のステップ 2 で構成を宣言してください)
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

# Django — wsgi.py(asgi.py は ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http、Chi、Gin、Echo — http.Handler であればどれでも
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber — Fiber に同梱の net/http アダプター経由
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

Node.js パッケージは **ESM 専用**です(`import`。`require()` は Node.js 22 以降)。エッジランタイム(Edge ランタイムの Next.js `middleware.js`、Cloudflare Workers、Deno ベースのエッジ関数)は非対応です。エンジンは Node.js サーバー向けに作り、検証しています。`edge-light` または `workerd` の export 条件を選ぶランタイムでパッケージを読み込むと代替モジュールがロードされ、1 行(`[redme-shield] NOT ACTIVE …`)を出力してすべてのリクエストを通します。失敗はしませんが、Node.js ランタイムへ移すまで何も保護されません(そのとき `UNSUPPORTED_RUNTIME` は `true`)。

**Go モジュールパス。** モジュールは `github.com/ai3inc/redme-shield/go/v6` です(Go は v2 以降メジャーバージョンをパスに含める必要があり、`…/go@v6.x` は解決できません)。リリースのタグは `go/v6.x.y` です。単一ファイルのコピーも引き続き使えます: `npx redme-shield init --stack go --offline` が `internal/redmeshield/redme_shield.go` を書き出します。

### 手元のマシンで確かめる

```bash
npx redme-shield selftest        # または: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

エンジン上でプロセス内(ソケットも通信もなし、アプリには触れません)に 5 つのことを示します。プローブはおとりを受け取り、同じアドレスはその後拒否され、通常のクライアントは通過し、既知のクローラーにはおとりを返さず、ローカルのクライアントは決して拒否されません。

最後の点が、`curl http://localhost:3000/.env` が奇妙に見える理由です。毎回おとりが返り、403 にはなりません。**ループバックとプライベートアドレスは隔離しません**(ヘルスチェック、自分のプロキシ、自分のマシンを止めないための設計)。実行中のアプリで本来の流れを見るには、ローカルのプロキシが付けるはずのヘッダーに文書用アドレスを指定します。

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200、カナリア入りのおとり
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 以後 30 分間は 403
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # Googlebot のアドレス: アプリに到達(404)
```

リクエストがプライベートアドレス(自分のマシン)から届き、エンジンはそれをヘッダーを追記したプロキシとして扱うため、こうなります。インターネット上のクライアントは、構成が許さない限り同じことはできません(下のステップ 2)。ペアリング済みのエンジンはループバックとプライベートのクライアントについて何も報告しないので、ローカルの素の `curl` はコンソールに現れません(上の文書用アドレスは他のプローブと同じく報告されます)。

### 鍵を自分で設定する場合(サーバー・CI・プラットフォーム)

ブラウザーでのペアリングには人の操作が 1 回必要です。それ以外の場所では、`init` が書き込んだ 3 つの値(`REDME_SHIELD_URL`・`REDME_SHIELD_KEY_ID`・`REDME_SHIELD_SECRET`)と `REDME_SHIELD_SEED` を、プラットフォームのシークレット保管場所に設定してください(またはコンソール [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield) で鍵を作成します)。名前は Node.js・Python・Go で共通です。鍵がなければオフラインのオープンソースエンジンとして動き、シードがなければカナリアは再起動をまたげません。

| 場所 | 設定方法 |
| :--- | :--- |
| **サーバー上の `.env`** | `init` が書いたファイル(モード 600)を上記の方法で読み込みます。コミットしないでください。 |
| **Docker** | `docker run --env-file` は引用符を**取り除きません** — `init` が付ける引用符なしの `KEY=value` で書くか、`-e KEY` で渡してください。Compose の `env_file:` は引用符付きでも読めます。イメージに `.env` を `COPY` しないでください。 |
| **systemd** | ユニットに `EnvironmentFile=/etc/myapp/redme-shield.env`(root 所有・モード 600)。引用符付きでも読めます。 |
| **Kubernetes** | `Secret` を作り `envFrom.secretRef` で渡します。プロキシ構成も宣言してください(下のステップ 2)。 |
| **Vercel** | Project → Settings → Environment Variables。エンジンは Node.js ランタイムの関数とルートハンドラー(Next.js の `proxy.js`)で動き、Edge Middleware では動きません。隔離の記憶は関数インスタンスごとで、ペアリングするとブロックリストが共有されます。 |
| **Netlify** | Project configuration → Environment variables。Functions(Node.js)のみ。Edge Functions は Deno のため非対応です。 |
| **Cloudflare Workers / Pages Functions** | **非対応です。** Workers は `nodejs_compat` フラグで Node.js のモジュールを提供できます(互換性日付 2026-08-04 以降は既定で有効)が、このエンジンは Node.js サーバー向けです。Workers ではパッケージがすべてのリクエストを通す代替モジュールを読み込み、その旨を出力します。Cloudflare の背後のオリジンでエンジンを動かし、Cloudflare をプロキシとして宣言してください(下のステップ 2)。 |
| **CI** | リポジトリまたは組織のシークレットを、ジョブの環境変数として渡します。`npx redme-shield scan` と `doctor --json` は環境変数から読みます。CI で `init` は不要です。 |

```bash
npx redme-shield scan --app my-service     # ワーカー・コンテナー・CI 向けのローカルランタイム SBOM と Dockerfile の root 権限チェーン検査
```

---

## なぜ Redme Shield か？

- **毎日の0-Day依存脆弱性は不可避：** 数百のオープンソース依存関係から毎日新しいCVEが公開され、パッチ適用だけでは常に時間差が生まれます。
- **静的WAFは攻撃AIの学習材料：** 自律型LLMスキャナーは10,000以上の住宅プロキシIPを1リクエスト毎に切り替え、`403`応答を手がかりに攻撃ペイロードを自動変異させます。
- **偵察を早期に検知し、以降を遮断：** `redme-shield`は、一般的なスキャナーのワードリストに含まれる 33 個のパス(`/.env`・`/.git/config`・`/.aws/credentials`・`/id_rsa`・`/backup.sql` など)をインメモリで監視します。最初のアクセスには署名付きカナリア入りのデコイを返し(33 個のうち 29 個は該当ファイルの文法に従い、SSH 鍵と `.htpasswd` のパスは短いテキストで応答します)、以降そのクライアントのリクエストを拒否し、カナリアがヘッダー・Cookie・Basic 認証・クエリ文字列・パスで戻ってくると検知します(リクエスト本文は読みません)。正規ユーザーをブロックしないための[保護機能](#本番環境で安全に使う)を備えています。これらのパスに一度も触れないスキャナーは、オープンソースエンジン単体では検知できません。

<p align="center">
  <img src="../assets/how-it-works.png" alt="仕組み: /.env を要求したスキャナーにはカナリア入りのデコイ(200)を返し、その後 30 分間は 403。それ以外のリクエストはそのままアプリに届く" width="100%" />
</p>

---

### MITオープンソースで標準提供される機能

- **ゼロ依存のネイティブランタイム:** Node.js、Python(ASGI/WSGI)、Go(`net/http`)を標準ライブラリのみで実装。
- **Mirage HTTP 200 デコイ:** 既知のプローブパスには、署名付きカナリア入りのデコイを 1 回だけ返し(33 個のうち 29 個は dotenv、git config、AWS INI、Docker `auths`、SQL ダンプ、Spring `env` など該当ファイル形式の文法に従います)、そのクライアントの以降のリクエストは隔離期間中拒否します。
- **アドレスを変えても追跡できるカナリア:** カナリアは、インストールごとのシード(`REDME_SHIELD_SEED`)から導出した鍵で HMAC 署名されます。そのため、すべてのワーカーとインスタンスが、再起動後も、カナリアがリクエストのヘッダーや URL に載って戻ってくると(Bearer・Basic 認証、Cookie、任意のヘッダー、クエリ文字列、パス)識別します。リクエスト本文(JSON・フォーム)はエンジンが読まないため検知できません。ツールが認証情報ヘッダーに載せて再利用した場合は隔離します。URL・その他のヘッダー・ブラウザのリクエストで届いたカナリアはそのリクエストだけを拒否して報告(`canary_seen`)し、誰も隔離しません。他サイトのページが訪問者のブラウザにそのようなリクエストを送らせることができるためです。Cookie 内のカナリアは報告のみです。
- **既知のクローラーは通過:** 検索エンジン・リンクプレビュー・AI クローラーを送信元アドレス(運営者が公開するレンジ、任意で逆引き DNS 確認)で識別し、拒否・隔離・デコイ応答の対象にしません。クローラーの `User-Agent` だけでは何も得られません。[詳細と限界](#4-検索エンジンリンクプレビューai-クローラーは通過させます)。
- **厳格な Fail-Open & Anti-SPOF:** 通常リクエストのオーバーヘッドは µs レベル([実測](#実測オーバーヘッド))。RFC1918/ループバック IP は構造的に対象外で、内部エラーはそのままアプリへ通過します。
- **ローカルのランタイム SBOM・root 連鎖スキャナー:** `npx redme-shield scan` が lockfile と Dockerfile の `root`(`UID 0`)実行をローカルで点検します。

---

## 本番環境で安全に使う

<p align="center">
  <img src="../assets/fact-zero-refused.png" alt="ブラウザー・監視・Webhook からの通常リクエスト 20 万件中、拒否 0 — node bench/facts.mjs で再現可能" width="100%" />
</p>

正規ユーザーをブロックする防御ツールは、いずれ外されます。以下はそれを防ぐための機能です。

**最初に、インストールにシードを与えてください。** `npx redme-shield init` が `.env` に `REDME_SHIELD_SEED` を書き込みます(自分で設定することもできます: 32 文字以上のランダムな文字列を、すべてのインスタンスで同じ値に)。これによりカナリアは再起動後も有効で、すべてのワーカーが識別します。シードがない場合、カナリアは 1 つのプロセスに結び付き、エンジンは起動時に 1 回その旨を知らせます。シードを変更すると、それ以前に配ったカナリアはすべて無効になるため、全インスタンスで同時に変更してください。シードがログや報告に出ることはありません。

### 1. 観察 → 適用 → 1行でロールバック

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # 拒否も欺瞞もせず、集計のみ行います
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // このルートのアクセス制御は自分で設定してください
```

`stats().observe` で「適用していれば拒否したリクエスト」を、ルール別件数・上位パス・セッション Cookie や認証情報を持つリクエストの割合(正規ユーザーらしさの目安)として確認できます。問題なければ 2 つの変数を外します。適用後に問題が起きた場合は次の 1 行で戻せます。

```bash
REDME_SHIELD_MODE=observe      # 集計は継続、拒否のみ停止
REDME_SHIELD_DISABLED=1        # 緊急スイッチ: ルールも通信もなく全て通過
```

### 2. プロキシ構成を宣言する

クライアントアドレスは、それを伝えたホップを信頼できる場合にのみ信頼できます。設定がない場合、直接接続ではソケットアドレスを使い、プライベートアドレスの peer(自社のプロキシ)の背後では `X-Forwarded-For` の一番右のエントリ — そのプロキシが追記した値 — を使います。それより左の値は他者が書いたものなので「主張」としてのみ扱います。隔離の範囲を転送された個々のクライアントに絞るためには使いますが(共有プロキシや CDN エッジ経由のプローブで背後の全ユーザーが締め出されないように)、身元として信頼することも、許可リストと照合することも、その値だけで隔離することもありません。

**既定値の既知の制限。** 宣言されていない CDN エッジと、ヘッダーを偽装したクライアントは区別できないため、プローブする側は偽の `X-Forwarded-For` エントリを付けることで**ローカル隔離**を回避できます。nginx/ALB 1 段の背後でも同様で、最初のプローブにだけ付けても成立します。デコイ、カナリア検知、連携ブロックリストは引き続き有効で、回避されるのは 30 分のローカルブロックだけです。**アプリの前段のプロキシがちょうど 1 段で、その手前に CDN や他のプロキシがない場合は `REDME_SHIELD_TRUST_PROXY_HOPS=1` を設定してください。** この隙間が閉じ、6.0 と同じ動作になります。稼働中のアプリは、10 分以上にわたり単一ホップ経由で多数の異なるクライアントを確認し、かつ CDN の痕跡がない場合に `proxy_hint` を 1 回出力します。CDN のヘッダーが見えた場合は代わりに `cdn_hint` を出力します。その場合は hops を 1 にせず、下の表のとおり CDN を宣言してください。

**自社のプロキシが 2 段以上続く構成**(ロードバランサーの背後のイングレス、CDN なし): 設定がないと一番右のエントリがプライベートアドレスになるため、IP 隔離は動作しません(連携ブロックリストは転送されたアドレスと引き続き照合します)。`REDME_SHIELD_TRUSTED_PROXIES=private` を宣言してください。ただし、それらのプロキシがそれぞれ自分の見たアドレスを追記し、最初のプロキシが実際のクライアントアドレスを見ている場合に限ります。手前で送信元アドレスが書き換えられる場合(SNAT、Docker ブリッジ、`externalTrafficPolicy: Cluster` の Kubernetes サービス)は、左のエントリはクライアントが書いた値なので宣言してはいけません。

**ヘッダーを書くものがない構成(NAT またはレイヤー 4 ロードバランサーのみ)。** 前段に HTTP プロキシがないのに peer アドレスがプライベートになる構成があります。`externalTrafficPolicy: Cluster` の `LoadBalancer` タイプの Kubernetes `Service`、Docker のポート公開、送信元アドレスを書き換える NAT ゲートウェイや TCP 専用のロードバランサーなどです。この場合アプリが見るのはプライベートな peer で、エントリが 1 つだけの `X-Forwarded-For` は*クライアント*が書いた値です。何も宣言しなければエンジンはそのエントリをクライアントのアドレスとして受け入れるため、インターネット上の誰でも `X-Forwarded-For: 66.249.66.1` と書くだけで Googlebot として扱われ、すべてのルールを通過し、隔離もされません。プロキシ範囲なしでクライアント IP ヘッダーだけを宣言した構成にも同じ危険があります。事実どおりに宣言してください。ヘッダーを書く HTTP プロキシがないなら、ヘッダーを無視します: コードで `trustProxy: false`(Python は `trust_proxy=False`、Go は `NoTrustProxy: true`。環境変数はありません)。または実際の送信元アドレスが保たれるようにします(Kubernetes では `externalTrafficPolicy: Local`)。ヘッダーを書くプロキシがあるなら、そのプロキシを宣言し(`REDME_SHIELD_TRUST_PROXY_HOPS=1`、または `REDME_SHIELD_TRUSTED_PROXIES=<そのアドレス>`)、アプリにはそのプロキシだけが到達できるようにします。

**オリジンを閉じ、プロキシにヘッダーを書かせてください。** どの構成でも、オリジンには CDN/プロキシだけが到達できるようにします(ファイアウォールやセキュリティグループ)。プロキシ範囲なしでクライアント IP ヘッダーだけを宣言した構成や、`REDME_SHIELD_TRUST_PROXY_HOPS` が 2 以上の構成は、アプリ前段のプロキシに接続できる相手を誰でも信頼します。そのプロキシに直接到達できる人は、任意のアドレスをクライアントとして名乗り、隔離させることができます(どちらの設定でも、エンジンは起動時に 1 回警告します)。範囲を宣言すると、その範囲を経由したリクエストのヘッダーだけを受け入れます。アプリ前段のプロキシは `X-Forwarded-For` を追記または上書きする必要があります(nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`)。クライアントが送ったヘッダーをそのまま通すプロキシの背後では、誰でも任意のアドレスを名乗れます。

構成を宣言すると、アドレス単位で厳密に隔離します。

| アプリの前段 | 設定 |
| :--- | :--- |
| なし(クライアントが直接接続) | 設定不要 |
| NAT またはレイヤー 4 ロードバランサーのみ(ヘッダーを書くものがない: Kubernetes `externalTrafficPolicy: Cluster`、Docker のポート公開) | コードで `trustProxy: false`(Python は `trust_proxy=False`、Go は `NoTrustProxy: true`) |
| `X-Forwarded-For` を追記するプロキシ/ロードバランサー 1 台(nginx、AWS ALB、Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 見たアドレスをそれぞれ追記するプライベートプロキシが 2 段以上、CDN・NAT なし | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare → アプリ | `REDME_SHIELD_TRUSTED_PROXIES=<cloudflare.com/ips の範囲>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → ロードバランサー → アプリ | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare の範囲>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| クライアントアドレスのヘッダーを 1 つ渡すプラットフォーム(ヘッダー名はプラットフォームのドキュメントを参照) | `REDME_SHIELD_CLIENT_IP_HEADER=<そのヘッダー>` |

コードのオプション(`trustedProxies`、`clientIpHeader`、`trustProxyHops`)でも同じ設定ができます。宣言されていないプロキシを検出すると、警告を 1 回出力します。

### 3. 誤ったユーザーをブロックしない

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // 検証済みのログイン・有料ユーザー: ブロックせず通知
  allowPaths: ['/webhooks/', '/healthz'],                // 決済 Webhook、ヘルスチェック: 全ルール対象外
  allowIps: ['203.0.113.0/24'],                          // オフィス、監視、自社スキャナー(下記の注意を参照)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` はエンジンが確定したアドレスとだけ照合します** — ソケットアドレス、または自社のプロキシホップが証明したアドレスです。転送ヘッダーに書かれているだけのアドレスは許可されません(そうでなければ偽装ヘッダー 1 行で全ルールが無効になります)。CDN の背後では、構成を宣言しないと(手順 2)許可リストがそのクライアントに適用されません。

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

**`isProtected` は必ず検証済みの ID で判定してください。** セッション/認証ミドルウェアの後に組み込むか、フック内でセッションを検証します。Cookie やヘッダーの「有無」だけを見る判定は攻撃者でも満たせるため、ブロックを無効化されてしまいます。フックはルールが実際に作動しようとする時だけ呼ばれるので、通常のリクエストにはコストがかかりません。

設定しなくても適用される制限: 隔離はアドレス単位・メモリ内・既定 30 分です。プライベート範囲と /20 より広い範囲はブロックしません。拒否応答は素の `403 Forbidden`(`text/plain`、`blockResponse` で変更可能)で、理由は示しません。クラウドから配信されたルールのうち、通常のトラフィックに当たるほど広いものはローカルで破棄します。クラウドが遅い・停止中・レート制限中でもローカルルールは動作し続け、その状態は `onEvent` でアプリに通知されます。 知っておくべき制限が 1 つあります。隔離はアドレス単位のため、共有アドレス(オフィスの NAT、キャリア NAT)の背後の 1 人がデコイに触れると、そのアドレスの全ユーザーが隔離期間中拒否されます。`quarantineScope: 'ip+ua'` と `quarantineEscalate: true` で緩和できますが、その分回避されやすくなります。

オープンソースエンジンが見えないもの(実測に基づく):

- **33 個のパスを避けるスキャン。** これらのパスはファイル中心のワードリスト(SecLists の `quickhits`・`common`、dirsearch)に含まれるものです。ディレクトリ名だけのワードリストと API ルートのワードリストには 1 つも含まれません。
- **リンクだけをたどるクローラーと、遅い推測。** 1 つのアドレスから 1 分あたり 404 応答 120 件未満で進む探索は見えません。
- **テンプレート型スキャナーは既定の設定では遅れて止まります。** 実測では、あるスキャナーは最初のデコイパスに到達するまでに約 1,700 件を送りました。観測のみのシグナルを強制に切り替えるとはるかに早く止まります: `scannerUa: 'block'` は公開ツールの既定 User-Agent を拒否し、`burst: 'quarantine'` は 1 分間に 404 応答 120 件を出したアドレスを隔離します。この 2 つは別々に判断してください。`burst: 'quarantine'` は 404 を多く出す正規ユーザーも隔離し得ます。
- **隔離はプロセスごとです。** ワーカーが複数ある場合、それぞれが自分のリストを持つため、隔離されたアドレスはそのプローブを見たワーカーでのみ拒否されます。シードはすべてのワーカーがカナリアを識別できるようにするだけで、隔離リストは共有しません(リストの共有は連携機能です)。
- **リクエスト本文内のカナリア。**

### 4. 検索エンジン・リンクプレビュー・AI クローラーは通過させます

<p align="center">
  <img src="../assets/fact-crawlers-pass.png" alt="既知クローラーのアドレス 177 件中 177 件通過。クローラーは User-Agent ではなくアドレスで識別 — node bench/facts.mjs で再現可能" width="100%" />
</p>

既知のクローラーからのリクエストは、どのパスを要求しても、連携したブロックリストにアドレスが載っていても、拒否・隔離されず、デコイも返されません。代わりに、適用されるはずだったルールが報告され(`onEvent` → `crawler_pass`、`stats().crawlers`)、リクエストはアプリケーションへ渡されます。

**クローラーは `User-Agent` ではなく送信元アドレスだけで識別します。** Google が公開するレンジの外から `Googlebot` を名乗るリクエストは、何の特別扱いも受けません。エンジンには各運営者が公開するレンジのスナップショット(`CRAWLER_SNAPSHOT`、`npx redme-shield crawlers` で確認)が組み込まれています。

| id | クローラー | 運営者がレンジを公開している場所 |
| :--- | :--- | :--- |
| `googlebot` | Googlebot など Google の一般クローラー | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot など Google の特殊クローラー | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Google がユーザーの要求で実行するフェッチャー。[Google のリスト](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers)には Site Verifier、Feedfetcher、リンクプレビューのほか、Google Apps Script(`UrlFetchApp`)、Cloud Tasks、Pub/Sub push も含まれます。宛先・ヘッダー・本文をユーザーが決められる HTTP クライアントです(これらのうちどれが公開レンジから送信されるかは Google は明記していません) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google のユーザートリガーエージェント | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI のクローラーと ChatGPT のユーザー要求によるフェッチ(`chatgpt-user` は GPT Actions、つまりカスタム GPT が外部 API に送る HTTP 呼び出しも含みます) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot, Claude-SearchBot, Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot と Perplexity のユーザー要求によるフェッチ | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `meta` | facebookexternalhit、meta-externalagent など Meta のクローラー(Facebook・Instagram・Threads のリンクプレビュー) | リストファイルなし。Meta の[クローラー文書](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)はアドレスで許可するよう述べるだけで、アドレス自体は示していません。そのためスナップショットには、Meta が公開ルーティングレジストリで自ら管理する自社ネットワーク(AS32934)の経路オブジェクトを収め、各ブロックの保有者を地域レジストリの記録と照合しています。スナップショットのみ — `crawlers update` では更新されません。 |
| `telegram` | Telegram のリンクプレビュー | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram の[Webhook ガイド](https://core.telegram.org/bots/webhooks)にこのうち 2 つのレンジが記載されています) |
| `discord` | Discordbot のリンクプレビュー | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // 特別扱いしたくない運営者
  allowCrawlerCidrs: ['203.0.113.0/24'],        // 自前のクローラー、または表にないクローラー
  // knownCrawlers: 'off',                      // または REDME_SHIELD_CRAWLERS=off: 誰も特別扱いしない
}));
```

Python: `exclude_crawlers`、`allow_crawler_cidrs`、`known_crawlers="off"`。Go: `ExcludeCrawlers`、`AllowCrawlerCIDRs`、`KnownCrawlers: "off"`。環境変数: `REDME_SHIELD_CRAWLERS_EXCLUDE`、`REDME_SHIELD_CRAWLER_CIDRS`、`REDME_SHIELD_CRAWLERS=off`。

**新しいレンジの取得はオプトインです。** エンジンが自分からどこかへ接続することはありません。スナップショットより新しいレンジが必要なときは `npx redme-shield crawlers update` を実行します(定期ジョブなどから)。上記のリストをダウンロードし(固定の `https` URL、リダイレクトなし、リストごとに 1 MB・5 秒)、`redme-shield-crawlers.json` を書き出します。エンジンは `REDME_SHIELD_CRAWLERS_FILE=<そのファイル>` で起動します。コードからは `await shield.refreshCrawlerRanges()`(`refresh_crawler_ranges()`、`RefreshCrawlerRanges(ctx)`)。取得できなかったリスト、公開プレフィックス以外を含むリスト、使用中のリストの半分より短い、または 3 倍より長いリストは採用しません。使用中のリストがカバーするアドレス空間の 3 倍を超えるリスト(ただし 128 項目・IPv4 アドレス 16,384 個までは常に受け入れるため、小さな運営者が新しい /19 を公開しても採用されます)、1 運営者で IPv4 アドレス 2,097,152 個(全アドレス空間の約 0.05%)を超えるリスト、全運営者の合計で 4,194,304 個を超えるリストも同様です。提供元が突然 /12 ブロックを何千も公開しても、インターネットの大半が「クローラー」になることはありません。エントリは書かれたまま数えるため、重複するエントリは大きく数えられることはあっても小さくなることはありません。使用中のレンジはそのままで、理由が返されます(`crawlers_update_kept` として 1 回ログにも残ります)。`crawlers update` も同じ検査を行い、エンジンが採用するリストだけをファイルに書きます。採用されたが半分以上増えたリストは記録されます(`crawlers_list_grew`)。運営者が本当にこの上限を超えて大きくなった場合は、`allowCrawlerCidrs` で新しいレンジを自分で追加してください。

**ドメインでクローラーを許可する(オプトイン)。** レンジを公開せず、DNS による確認を案内している運営者があります。アドレスの名前を引き(逆引き DNS)、その名前が運営者のドメイン配下にある場合だけ認め、さらにその名前を引き直して同じアドレスに戻る場合だけ受け入れる方法です。`crawlerDns: true`(`REDME_SHIELD_CRAWLER_DNS=on`)にすると、エンジンは次のサフィックスと、追加したドメインについてこの確認を行います。

| 受け入れる逆引き名 | id | 根拠文書 |
| :--- | :--- | :--- |
| `googlebot.com` 配下のすべての名前(`crawl-<アドレス>.googlebot.com`、`geo-crawl-<アドレス>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): 一般クローラーの逆引き DNS マスク |
| `google-proxy-<アドレス>.google.com` | `google-fetchers` | Google: ユーザートリガー型フェッチャーのマスク(併記されている `gae.googleusercontent.com` の名前は Google Cloud 上の顧客コードのもので、受け付けません) |
| `rate-limited-proxy-<アドレス>.google.com` | `google-special` | Google: 特殊用途クローラーのマスク |
| `search.msn.com` 配下のすべての名前 | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): 名前が `search.msn.com` で終わること |
| `applebot.apple.com` 配下のすべての名前 | `applebot` | [Apple](https://support.apple.com/en-us/119829): 逆引き DNS が `*.applebot.apple.com` ドメインであること |
| `web.naver.com` 配下のすべての名前 | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) は「`.naver.com` で終わるか」を案内し、`crawl.125-209-235-169.web.naver.com` を例示しています。ルールはその例の `web.naver.com` の名前に絞っています |
| `yandex.ru`、`yandex.net`、`yandex.com` 配下のすべての名前 | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): "names ending in yandex.ru, yandex.net or yandex.com" |

Google は `google.com` の名前を 2 つの形でしか文書化しておらず、受け入れるのもその 2 つだけです。`google.com` の直下のラベルがちょうど 1 つで、`google-proxy-` または `rate-limited-proxy-` で始まり、アドレス(数字、`a`–`f`、`-`)が続く形です。`mail-sor-f41.google.com`、`ns1.google.com` をはじめ、それ以外の `google.com` の名前はクローラーではありません。各ルールは同じ運営者のレンジリストの id を持つので、`excludeCrawlers: ['google-fetchers']` はその運営者のレンジと `google-proxy-*` の名前を*両方*無効にします(`google-special` も同様。`naver` と `yandex` は本パッケージにレンジ一覧を同梱していないため、その id は名前のルールだけを無効にします)。Yandex はサフィックスしか文書化していないため、**その配下のすべてのホスト(ネームサーバーやメールサーバーを含む)が確認を通過します。** Naver の他のロボット(Ads-Naver、Blueno)は絞り込んだ `web.naver.com` ルールの対象外です。必要なら `allowCrawlerCidrs` でアドレスを追加してください。

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // ドメインを指定すると DNS 確認が有効になります
```

**逆引きからコピーした名前ではなく、自分が管理するドメインを指定してください。** この確認は名前とアドレスが対応していることを証明するだけなので、価値は名前の信頼性そのものです。名前はサフィックスとして照合され、`allowCrawlerDomains` は次のいずれかそのもの、またはその配下のドメインを拒否します。拒否すると、項目と理由を示す `crawler_domain_refused` 警告を出し(設定エラーです。`npx redme-shield doctor` も報告します)、拒否された項目だけでは問い合わせは有効になりません。

| 拒否されるもの | 理由 | 例 |
| :--- | :--- | :--- |
| クラウド/サーバーホストがすべての顧客に与える名前 | 事業者が逆引き名と、それを確認する正引きレコードの両方を作ります | `amazonaws.com`(EC2: `ec2-….compute-1.amazonaws.com`)、`googleusercontent.com`(`bc.`・`gae.` を含む)、`azure.com`、`cloudapp.net`、`linode.com`、`linodeusercontent.com`、`vultr.com`、`vultrusercontent.com`、`ovh.net`、`your-server.de`(Hetzner)、`oraclecloud.com`、`hwclouds-dns.com`、`contaboserver.net`、`scw.cloud`、`1e100.net`、`compute.internal` … |
| CDN のエッジ | エッジはどの顧客のためにでもオリジンから取得します | `cloudfront.net`、`akamaitechnologies.com`、`fastly.net`、`cloudflare.com` … |
| ダイナミック DNS とワイルドカードアドレスのサービス | 誰でも名前を登録して任意のアドレスに向けられます | `duckdns.org`、`no-ip.com`、`ddns.net`、`nip.io`、`sslip.io` … |
| パブリックサフィックス | 無関係なサイトが共有しています | ラベル 1 つ(`com`)、`co.uk`、`com.au`、`or.kr`、`uk.com` …(Public Suffix List 自体は同梱しません。国コードの下の 2 ラベルのドメインは、最初のラベルが `co`・`com`・`net`・`org`・`gov`・`edu`・`ac`・`mil` のとき、またはその国のレジストリの第 2 レベルラベル(`or.kr`・`ne.jp`・`me.uk`・`gob.mx` …)のときに拒否します。同じ文字でも別の国コードの下(`hs.fi`・`ad.nl`・`go.co`)では通常のドメインなので受け入れます) |
| IP アドレスから作られた名前 | アドレスごとの名前が示すのはクローラーではなくサーバーです | `ec2-13-124-0-10.…`、`ip-51-77-1.eu`、`static.1.1.216.95.…` |
| `google.com` とその配下 | 上の 2 つのホスト名の形だけが Google のクローラーです | `google.com`、`mail.google.com` |

完全なリストは [tools/gen_crawlers.py](../tools/gen_crawlers.py) の `RENTED_PTR` で、3 つのエンジンが 1 つのリストを使います。すべての事業者を網羅しているわけではないので、リストにない有効なドメインは書かれたとおり受け入れます。事業者のドメインや、所有していないドメインを逆引きで見た名前ではなく、自分が所有するドメインを指定してください。

この問い合わせがリクエストを遅らせることはありません。公開レンジにないアドレスに対してルールが初めて適用されようとした時点でバックグラウンドで開始され、その最初のリクエストは通常のルールで処理されます。答えが届くと、そのアドレスは通過し、その間に受けた隔離は解除されます(`crawler_verified`)。結果はキャッシュされ(確認できた場合は 1 日、できなかった場合は 1 時間、タイムアウトやリゾルバーエラーは 5 分)、1 件の確認の制限時間は 300 ms(`crawlerDnsTimeoutMs`)、同時に最大 8 件、開始は毎秒約 10 件までです。確認できなかったアドレスは単にクローラーではないというだけで、通常のルールが適用されます(より厳しくはなりません)。Node.js と Go は制限時間で問い合わせを取り消します。Python のシステムリゾルバーは中断できないため、制限時間を答えに適用し(遅れて届いた答えは失敗として扱います)、問い合わせはリゾルバーが諦めるまで(通常 5 秒)枠を占有します。応答の遅い逆引きゾーンが 8 つの枠をすべて占有できないよう、1 つの /24(IPv4)または /48(IPv6)につき同時に最大 2 件までしか問い合わせません。許容時間を過ぎた問い合わせ(答えはどのみち破棄されます)は 8 つの枠に数えず、その /24・/48 には 5 分間新しい問い合わせを行わず、リゾルバーを待ち続ける問い合わせは最大 24 件に制限します — 遅いゾーンが多数のブロックに分散していても、ほかのクローラーの確認は止まりません。

この機能が行わないこと:

- **Slack は識別できません。** Slack はリンクプレビュー用ロボットの `User-Agent` だけを文書化しています([api.slack.com/robots](https://api.slack.com/robots))。レンジも DNS による確認方法もありません。そのため `slack.com` をクローラードメインに指定しても何も確認されず、Slack のアドレスが Slack の名前を持つのかクラウド事業者の名前を持つのかは、公開資料からは確認できませんでした。Slackbot は他のクライアントと同じに扱われます(デコイパスを要求した場合や、隔離・ブロックリスト対象のアドレスから来た場合にだけ影響します)。Discord はレンジを公開しています(上表)。
- **レンタルサーバーの逆引き名は受け付けません**(上表を参照)。Google Cloud 上で顧客のコードが実行するフェッチャーのリスト(`user-triggered-fetchers.json`、名前は `*.gae.googleusercontent.com`)は意図的にスナップショットに入れていません。Baidu も DNS による確認を案内していますが、試した Baiduspider の名前に正引きレコードがなかったため、組み込みには含めていません。
- **誰かがクローラーに依頼したフェッチも通過し、その中には汎用の HTTP クライアントもあります。** リンクプレビュー、`chatgpt-user`、`perplexity-user`、`google-fetchers`、`google-agents` は人の依頼で URL を取得し、誰でも依頼できます。ページを取得するだけではないものもあります。Google のユーザートリガー型フェッチャーのリストには Google Apps Script(`UrlFetchApp`)、Cloud Tasks、Pub/Sub push が含まれ、OpenAI の `ChatGPT-User` には GPT Actions が含まれます。宛先・ヘッダー・本文をユーザーが決められるクライアントです。これらを経由した探索はデコイではなくアプリケーションに届きます(`crawler_pass` としては報告されます)。**既定で含めている理由:** 除外すると、誰にでもより安価な攻撃手段を与えることになります。これらのサービスにあなたのサイトの `/.env` を取得させると、共有アドレスが 30 分隔離され、そのサービス経由でサイトに来る他の全員が締め出されます。通過させる代償は、これらのリクエストがシールドのないアプリケーションと同じ応答を受け取ることだけで、33 のデコイパスはもともと公開されています。アプリケーションがこうしたリクエストを信頼された入力として扱うなら、その運営者を外してください: `excludeCrawlers: ['chatgpt-user']`(または `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`)。クローラーのアドレスから再利用されたカナリアも通過させますが、毎回報告します — この報告は警報として扱ってください。
- **エンジンが保証できるアドレスでなければなりません** — `allowIps` と同じ規則です。構成を宣言していない CDN・プロキシの背後では(手順 2)、クローラーのアドレスはヘッダー内の主張にすぎず認められません。ヘッダーを書く HTTP プロキシがないのにアプリがプライベートな peer アドレスを見る構成(NAT、レイヤー 4 ロードバランサー、Kubernetes の `externalTrafficPolicy: Cluster`。手順 2 の「ヘッダーを書くものがない構成」を参照)や、アプリがプライベートネットワーク上にありクライアントが直接到達できる構成では、偽造した `X-Forwarded-For: 66.249.66.1` だけで誰でも Googlebot になれます。構成を宣言し、オリジンにはプロキシだけが到達できるようにしてください。
- **スナップショットは古くなります。** `npx redme-shield doctor` は 180 日を超えると警告します。その後に新しいアドレスへ移ったクローラーは、更新するまで通常のクライアントとして扱われます。

### 5. 1 コマンドで点検する

```bash
npx redme-shield doctor          # CI では --json、読み取り専用の通信確認を省くには --offline
```

同じコマンドが Python(`python -m redme_shield doctor`)と Go(`go run …/cmd/redme-shield@latest doctor`)にもあり、それぞれ自分のエンジンを計測します。鍵が `.env` にだけあって環境変数にない場合も知らせます(ファイルの読み込ませ方とともに)。

**署名付きのルール更新。** エンジンが確認する応答署名は 1 種類です: ペアリングのシークレットで作る応答の HMAC(`x-shield-resp-sig` ヘッダー)。ルール更新がこのヘッダーなしで届くと `doctor` がそう知らせます(別の署名ヘッダーがあればその名前も示しますが、このリリースはそれを検証しません)。その場合、完全性は TLS と署名付きリクエストに依存します。`REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` はこのヘッダーのない更新をすべて拒否します — ヘッダーを送らないサーバーに対しては、ルール更新が一切適用されなくなります(ローカルのルールは引き続き適用され、エンジンは `unsigned_lists` を記録します)。`doctor` が有効な応答署名を報告する場合にだけ有効にしてください。

エンジンのバージョンと整合性、`.env` の権限、プロキシ設定(追加すべき行を含む)、時計のずれ、ルールサーバーへの到達性、動作セルフテスト、そのマシンで計測したオーバーヘッドをテキストで表示します。シークレットは表示せず、ポートを開かず、テレメトリも送信しません。QA トラフィックは `REDME_SHIELD_TEST_TOKEN` を設定して `x-redme-shield-test: <token>` を付けると、ルールは通常どおり応答しますが、隔離・統計・報告の対象外になります。

### 実測オーバーヘッド

<p align="center">
  <img src="../assets/fact-overhead.png" alt="リクエストあたりの追加コストは約 1 µs(インプロセス実測): Go 0.81 µs、Node.js 1.24 µs、Python 8.98 µs" width="100%" />
</p>

6.2.0 の通常リクエストのコストは 6.1.0 と同じです(クローラーの表はルールが適用されようとするときだけ参照)。8 vCPU の Linux 1 台で 2 つのバージョンを交互に 3 回計測(p50 (p99) µs、Go は平均 µs): 通常リクエスト Node.js 1.23 (1.56) → **1.24 (1.60)**、Python 8.81 (16.7) → **8.98 (17.5)**、Go 0.82 → **0.81**。隔離済みアドレスからのリクエスト 1.21 → **1.44**、9.77 → **10.3**、1.25 → **1.26**(拒否の前にクローラーの表を確認)。新規のデコイヒット 19.4 → **20.9**、49.1 → **52.4**、8.48 → **8.65**。クローラーのアドレスがデコイパスを要求した場合(通過)は **1.99**、**10.9**、**1.13**。下の表は別のマシンで計測した 6.0.4 → 6.1.0 の比較です。上の図の動作に関する数値(通常リクエストの拒否数、クローラーアドレスの通過数)は `node bench/facts.mjs` で再現できます。

ミドルウェア自体が 1 リクエストに加える時間です。プロセス内で計測しました(ネットワークを除く、Linux x86-64 クラウドインスタンス 4 vCPU、Node.js 22.24・Python 3.11.2(WSGI ミドルウェア)・Go 1.22.10、2 回のうち良い方の値)。

| リクエスト (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go 平均 µs |
| :--- | :---: | :---: | :---: |
| 通常のリクエスト | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| 通常のリクエスト(アドレス 50,000 件 + 範囲 10,000 件を読み込み済み) | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| プロキシ経由(`X-Forwarded-For` 2 エントリ) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8KB の `User-Agent` + 8KB のクエリ(リスト読み込み済み) | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| 新しいアドレスからのデコイパス要求(フラッド) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| 隔離済みアドレスからのリクエスト | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

6.0.4 より遅くなったのは Node.js の 2 つの経路です: プロキシ経由(+0.16µs — 転送されたアドレスを 1 つ多く調べるためで、これにより共有プロキシが丸ごと隔離されることを防いでいます)と、隔離済みアドレスからのリクエスト(+0.13µs)。デコイ応答 1 件のコストは Node.js 13µs、Python 44µs、Go 8µs です。リクエスト元ごとに本文を生成して署名するためです。

実際のサーバー(wrk、1 行だけの最小アプリ)では、Python ミドルウェアのコストは FastAPI/uvicorn で約 +25µs、Flask/gunicorn で約 +30〜45µs です(6.0.4 と 6.1.0 で同じ)。処理時間が ms 単位のアプリでは 1% 未満です。

リクエストボディは読み取らないため、アップロードサイズには影響されません(同じインスタンス上で実際の HTTP により 10MB のアップロードと 1.2MB の JSON POST を送信したところ、ミドルウェアの有無による差は計測誤差の範囲内でした)。`node bench/bench_node.mjs`、`python3 bench/bench_python.py`、`cd go && go test -run '^$' -bench .` で再現できます。

テレメトリは、URL の単語のように見えるパスのセグメント(`wp-login.php`、`api`)はそのまま残し、それ以外を `~長さ` に置き換えます。そのため、404 になった URL に含まれる小文字のユーザー名・スラッグ・短いコードは原文のまま送信されることがあります。パスの単語を一切送らないようにするには `REDME_SHIELD_TELEMETRY_PATHS=shape`、依存関係一覧(パッケージ名とバージョン)の報告を止めるには `REDME_SHIELD_SBOM=0` を設定します。連携時にクラウドへ送信する項目と送信しない項目は [SECURITY.md](../SECURITY.md) に記載しています。

---

## 任意：Redme クラウド頭脳との接続

オープンソース単体でもオフラインで永続稼働します。リアルタイム脅威インテリジェンス、応答機密のワイヤスピード自動置換、マルチノード横断免疫、または攻撃者インフラの特定・停止が必要な場合は、**同じミドルウェアのまま**ワンクリックOAuthでRedmeクラウド頭脳と連携できます。

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init    # Go
```

<p align="center">
  <img src="../assets/architecture.png" alt="構成: Redme Shield はサーバープロセス内、アプリの手前で動作し、オフラインでも動作。Shield Pro・Ultra は任意" width="100%" />
</p>

| 機能 | **Redme Shield** *(MIT OSS)* | **Shield Pro** *(クラウド頭脳)* | **Shield Ultra** *(能動反撃)* |
| :--- | :---: | :---: | :---: |
| **1行ゼロ依存エッジ & Fail-Open (µs レベル・実測)** | ✓ | ✓ | ✓ |
| **既知のプローブパスへのデコイ(Mirage HTTP 200)** | 内蔵パス 33 個、うち 29 個は該当ファイルの文法 | **スタック別自己進化デコイ** | **+ 4層AIトークン枯渇迷宮** |
| **カナリア再利用の検知・隔離** | インストール単位(共有シード)、メモリ内 | オープンソースと同じ、**ブロックリストは全ノードで共有** | **+ プロキシ背後の実C2 IP・ASN特定** |
| **週748K+ グローバルAI変異フィード** | — | **✓ 60秒自動ホットプッシュ** | **✓ 優先ゼロデイフィード** |
| **Outbound 機密・PII自動置換 (Edge DLP)** | — | **✓ `sk-proj-` / AWSキー / JWT即時置換** | **✓ 即時置換 + 逆追跡アラート** |
| **ランタイム 0-Day CVE & root連鎖アラート** | ローカル `scan` CLI | **✓ KEV / NVD / OSV リアルタイム通知** | **✓ P0 root連鎖優先エスカレーション** |
| **AWS / Cloudflare / ISP 停止採証レポート** | — | — | **✓ 1クリック暗号署名レポート** |

**オープンソースエンジンが単体で行うこと:** 内蔵のデコイパスを要求した、またはカナリアを再利用したクライアントを検知してローカルで隔離し、その事実を通知します(`onEvent`、`stats().recent`、1 分に 1 行の要約ログ)。公開スキャンツールの既定の User-Agent と、1 つのアドレスからの 404/401 の急増は報告のみで、既定では拒否しません。学習済みのルールは持たず、クレデンシャルスタッフィング、列挙、スクレイピングは検知しません。

- **Redme Shield Pro** はライブのクラウド脅威頭脳を追加します: 60 秒ごとのグローバル AI 攻撃変異ホットプッシュ、**Outbound 機密・PII カナリア置換**(漏えいした `sk-proj-…`、AWS キー、JWT をサーバーから出る前に偽のカナリアへ置換)、ランタイムの 0-Day 依存関係 CVE 継続アラート。
- **Redme Shield Ultra** はブロックの先へ進みます: 執拗な AI ボットを **4 層のポリモーフィック・トークン枯渇迷宮**に閉じ込めて GPU/API 予算を消耗させ、住宅プロキシや Tor の背後にある実際の C2 発信元を特定し、**1 クリックで暗号署名付きの AWS / Cloudflare / ISP 向け停止要請レポート**を生成します。

クラウド頭脳の詳細は [redme.ai/ja/shield](https://redme.ai/ja/shield) をご覧ください。

---

## 検証・リンク

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # 性能ゲート(3 エンジン)
node bench/pack_check.mjs     # npm tarball の許可リスト
python3 bench/wheel_check.py --no-isolation  # Python wheel と sdist の許可リスト(先に: pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # 3 言語のインストール往復 — 使い捨てコンテナ内のみ(ローカルサーバーを起動します)
```

リリースノートと移行の注意: [CHANGELOG.md](../CHANGELOG.md)。

リリースノートと移行ノート: [CHANGELOG.md](../CHANGELOG.md)。

- **アーキテクチャ資料:** [doc4.ai/v/6sVwLW](https://doc4.ai/v/6sVwLW) · **オープンソースハブ:** [redme.ai/ja/open-source](https://redme.ai/ja/open-source) · **自律AIレッドチーム (Redme Spear):** [redme.ai/ja/attack](https://redme.ai/ja/attack)
- **ライセンス・セキュリティ:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · 脆弱性報告: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
