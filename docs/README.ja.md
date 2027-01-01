<p align="center">
  <a href="https://redme.ai/ja/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield、世界初のオープンソースAIハッキングシールド" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <a href="README.ko.md">한국어</a> ·
  <strong>日本語</strong> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm バージョン" /></a>
  <a href="https://pypi.org/project/redme-shield/"><img src="https://img.shields.io/pypi/v/redme-shield.svg?style=flat-square&color=3775a9" alt="PyPI バージョン" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT ライセンス" /></a>
</p>

# Redme Shield

**世界初のオープンソースAIハッキングシールド。** MITライセンスで無料です。

AIハッキングツールは一日中サーバーを探し回り、公開されたままのキー、設定ファイル、バックアップを見つけようとします。Redme Shield をサーバーに追加すると、そうしたツールがよく探すパスにおとりを置き、触れた相手を遮断します。

- **無料で、自分のサーバーの中だけで動きます。** アカウントは不要で、自分で連携するまで外部とは通信しません。
- **通常の訪問者はそのまま通ります。** 検索エンジン、リンクプレビュー、既知のAIクローラーも通ります。
- **サービスは止まりません。** Shield でエラーが起きても、リクエストはそのままアプリに渡されます。
- **速いです。** 1リクエストあたりの追加時間は、Node.js と Go で約1µs、Python で約10µsです。([測定方法](guide.ja.md#実測オーバーヘッド))
- **外部パッケージに依存しません。**

AI3 が運営する50以上のサービスでも Redme Shield を使っています。これらのサービスには、1週間に748,000件を超えるAIハッキングの試行が届きます。

<p align="center">
  <img src="../assets/facts.png" alt="実測(自分のマシンで再現できます): 通常のリクエスト20万件のうち拒否0件、既知のクローラーのアドレス210件はすべて通過、1リクエストあたり約1µs(Go 0.81、Node.js 1.24、Python 8.98µs)" width="100%" />
</p>

## インストール

`init` は使っているフレームワークを見つけて、追加するコードを表示します。コードは書き換えません。Redme クラウドに連携しない場合は `--offline` を付けてください。

**Node.js** (18+, ESM)

```bash
npx redme-shield init
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());
```

`init --offline` はパッケージをインストールしません。エンジンのコピー `redme-shield.mjs` を作ります。そのため、`npm i redme-shield` を実行する(または `--yes` を付ける)までは `import … from 'redme-shield'` が失敗します。コピーを使う場合は、`init` が表示する `./redme-shield.mjs` の行を使ってください。

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI、Starlette などの ASGI アプリ
```

**Go** (1.21+)

```bash
# 空のフォルダーでは先に実行: go mod init <モジュール名>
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

Laravel は追加の作業が不要です。WordPress と素の PHP では、`init` が追加する 2 行を表示します。詳しくは [PHP](php.md)(英語)。

**Ruby** (3.1+)

```bash
# Gemfile がまだなければ先に実行: bundle init
bundle add redme-shield
bundle exec redme-shield init
```
```ruby
require 'redme_shield'                    # 素の config.ru にはこの行が必要です
use RedmeShield::Middleware               # Sinatra などの Rack アプリ(Rails は追加の作業が不要です)
```

詳しくは [Ruby](ruby.md)(英語)。

**Java** (8+: サーブレットコンテナ、Spring MVC、Spring Boot 2・3)

公開 Maven リポジトリにはまだありません。[リリースページ](https://github.com/ai3inc/redme-shield/releases)から jar を取得するか、このリポジトリでビルドしてください。
Spring Boot は依存関係を追加するだけです。それ以外は `web.xml` にフィルターを 1 つ追加します。詳しくは [Java](java.md)(英語)。

Flask、Django、Next.js、Fastify、Koa、Gin、Fiber などは、[フレームワーク別の追加方法](guide.ja.md#フレームワークに組み込む)を見てください。独自の `upgrade` リスナーを持つ Node.js サーバー(WebSocket)には、もう 1 行必要です。同じ場所にあります。

Shield は設定を環境変数から読みます。アプリが `.env` ファイルを自分で読まない場合は、`node --env-file=.env app.js`(Node.js 20.6 以降)で起動するか、[言語ごとの方法](guide.ja.md#30秒クイックスタート)に従ってください。

## 動作の確認

```bash
npx redme-shield selftest     # スキャンが遮断され、通常の訪問者が通るところを見せます
npx redme-shield doctor       # 設定を点検し、直すところを教えます
```

Python は `python -m redme_shield selftest`、Go は `go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest selftest`、PHP は `vendor/bin/redme-shield doctor`、Ruby は `bundle exec redme-shield doctor` です。

## 本番サーバーで有効にする前に

1. **まず様子を見ます。** `REDME_SHIELD_MODE=observe` と `REDME_SHIELD_MIRAGE=observe` を設定すると、何も遮断せず、有効にしていたら何を遮断したかだけを確認できます。
2. **プロキシ構成を伝えます。** nginx やロードバランサーが1台だけ前にある場合は、`REDME_SHIELD_TRUST_PROXY_HOPS=1` を設定します。Cloudflare などほかの構成は、[この表](guide.ja.md#2-プロキシ構成を宣言する)を見てください。
3. **有効にします。** 1番の2つの変数を削除すると、遮断が始まります。
4. **元に戻すには** `REDME_SHIELD_MODE=observe` に変えます。緊急時は `REDME_SHIELD_DISABLED=1` ですべて通します。

ログイン中の顧客、決済の Webhook、オフィスのアドレスを遮断の対象から外すこともできます。[誤ったユーザーをブロックしない](guide.ja.md#3-誤ったユーザーをブロックしない)を見てください。

Web ページが訪問者のブラウザーにおとりのパスをリクエストさせた場合(ほかのサイト、メール、チャットのメッセージにあるリンクや画像)、訪問者はブロックしません。ブラウザーはおとりを受け取り、リクエストは報告され、誰もブロックされません。[ブラウザーのリクエストの見分け方と、その限界](guide.ja.md#無料版でできること)を見てください。

## 無料版でできないこと

- おとりのパスに触れない攻撃者は見つけられません。ただし、自分のデータに仕込んだカナリアをその攻撃者が使えば、見つけられます([方法](guide.ja.md#自分のデータにカナリアを仕込む)、6.4.3 から)。
- リクエストがアプリに届く前に終わる攻撃は止められません。Web サーバーや言語ランタイムのメモリの欠陥などです。こうした攻撃への答えはパッチです。
- パスワードの総当たりや大量収集は検知しません。
- レスポンスに混ざって出ていく API キーは確認しません。
- サーバーごとに別々に遮断します。1台で遮断したアドレスが、ほかのサーバーに共有されることはありません。
- オフィスなどアドレスを共有している人のうち1人がおとりに触れると、同じアドレスの人もしばらくまとめて遮断されることがあります。

新しい攻撃、情報の流出、複数サーバーの同時遮断が必要なら、Shield Pro と Shield Ultra を使ってください。

## プランと料金の比較

無料版は自分のサーバーだけでよくあるハッキングスキャンを止め、アカウントを連携すると遮断ルールが更新され続けます。複数のサーバーをまとめて守り、漏れ出るキーを確認するなら Pro、攻撃AIを引き留めて攻撃者を追跡するなら Ultra です。無料版はオープンソース（MIT）、Pro・Ultra は商用ライセンスです。

| 比較 | 無料オープンソース | 無料連携 | Shield Pro | Shield Ultra |
| --- | --- | --- | --- | --- |
| 料金 | $0 (アカウント不要 · 永久無料) | $0 (アカウント連携（Starter）) | $49/月 ($490/年 · 2か月分無料) | $199/月 ($1,990/年 · 2か月分無料) |
| ライセンス | MIT オープンソース | MIT オープンソース（公開パッケージのまま） | 商用ライセンス | 商用ライセンス |
| コードの場所 | 公開リポジトリ (GitHub · npm · PyPI · Go モジュール · Packagist · RubyGems) | 公開リポジトリ (アカウント連携を追加) | 非公開 · Redme Shield Pro エンジン (コンソールと redme-shield init で受け取ります) | 非公開 · Redme Shield Pro エンジン (コンソールと redme-shield init で受け取ります) |
| 対応言語 | Node.js · Python · Go · PHP · Ruby | Node.js · Python · Go · PHP · Ruby | 有料機能は Node.js · Python · Go (PHP・Ruby にはまだありません) | 有料機能は Node.js · Python · Go (PHP・Ruby にはまだありません) |
| 保護の規模 | 自社サーバーで無制限 | 2ドメイン · 月間リクエスト100万件 · キー5個 | 5ドメイン · 月間リクエスト500万件 · キー20個 | 15ドメイン · 月間リクエスト2,000万件 · キー20個 |
| おとりとサーバー内の遮断 | おとり · よくあるパス33か所とその変形 (検索・AIクローラーは通過 · カナリア再利用の遮断 · 登録リスクの確認) | 含む | 含む | 含む |
| 依存関係・Dockerfile の点検 | `scan` コマンドで自分で点検 (手元の環境で) | 含む | 含む | 含む |
| 遮断ルール | 内蔵ルールのみ | Redme Cloud から更新 (新しい攻撃に合わせてルールを自動更新) | 無料連携と同じ | 無料連携と同じ |
| コンソール · 脆弱性の通知 | — | 利用中のパッケージに脆弱性が出たらメールで通知 | 含む | 含む |
| サーバー間の遮断共有 | サーバーごとに別 | サーバーごとに別 | 同じワークスペースのサーバー同士で遮断を共有します（レンタルサーバー・ホスティングのアドレスのみ） (Node.js・Python・Go のみ) | Proと同じ |
| 応答に混ざるキーの流出防止 | — | — | 応答に混ざって出ていくキーを見つけて知らせ、選んだ種類は別の値に置き換えることもできます（種類ごとに選択） (通知が基本 · エンジンで有効にすると動作 · 置き換えはコンソールでも有効に · Node.js・Python・Go のみ) | Proと同じ |
| 自社サービス向けのおとり | — | — | 自社サービスに合わせて変わるおとり | Proと同じ |
| 攻撃AIの引き留め（4段階） | — | — | — | おとりのリンクをたどったツールに偽ページを見せ続けます (コンソールとエンジンで有効にすると動作 · Node.js・Python・Go のみ) |
| 攻撃者の追跡 | — | — | — | 攻撃ツールがわなに触れると実際のサーバーを特定 |
| 攻撃者の通報 | — | — | — | AWS・Cloudflare・ISPに提出できる証拠レポート (Shieldサーバーが直接確認したアドレスのみ) |

7.0 から有料機能（サーバー間の遮断共有・キーの確認・自社サービス向けのおとり・攻撃AIの引き留め・攻撃者の追跡）はオープンソースのパッケージに含まれません。ご契約者は別の商用パッケージ「Redme Shield Pro エンジン」をコンソールか npx redme-shield init で受け取ります。アプリのコードは変わりません。6.5.2 までに公開した版は引き続き MIT です。

お支払いの前に、Shield を無料で連携して試せます(2ドメインまで)。`--offline` を付けずに `init` を実行し、ブラウザで一度承認するだけです。コードはそのままです。連携したエンジンは、ルールサーバーが署名したルール更新だけを適用します(6.4.1 からの既定)。

## もっと詳しく

- [詳細ガイド](guide.ja.md): フレームワーク、プロキシ、クローラー、すべての設定
- [リリースノート](../CHANGELOG.md)
- [サーバーの外に出る情報と、脆弱性の報告方法](../SECURITY.md)
- [製品ページ](https://redme.ai/ja/open-source) · [紹介資料](https://doc4.ai/v/6sVwLW)
- 自社サービスの弱点を先に見つけるなら [Redme Spear](https://redme.ai/ja/attack)
- お問い合わせ: [support@redme.ai](mailto:support@redme.ai)

コントリビュートの方法は [CONTRIBUTING.md](../CONTRIBUTING.md) にあります。テストは `npm test` で実行します。

このパッケージは MIT ライセンスです。Redme Shield Pro エンジンは、商用ライセンスの別パッケージです。AI3 Inc. が開発しています。
