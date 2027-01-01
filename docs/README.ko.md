<p align="center">
  <a href="https://redme.ai/open-source">
    <img src="../assets/hero-banner.png" alt="Redme Shield, 세계 최초 오픈소스 AI 해킹 쉴드" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../README.md">English</a> ·
  <strong>한국어</strong> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm 버전" /></a>
  <a href="https://pypi.org/project/redme-shield/"><img src="https://img.shields.io/pypi/v/redme-shield.svg?style=flat-square&color=3775a9" alt="PyPI 버전" /></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT 라이선스" /></a>
</p>

# Redme Shield

**세계 최초 오픈소스 AI 해킹 쉴드.** MIT 라이선스로 무료입니다.

AI 해킹 도구는 하루 종일 서버를 뒤지며 노출된 키, 설정 파일, 백업을 찾습니다. Redme Shield를 서버에 추가하면 그 도구들이 자주 찾는 경로에 미끼를 놓고, 걸려든 접속자를 차단합니다.

- **무료이고 내 서버에서만 작동합니다.** 계정이 필요 없고, 직접 연결하기 전에는 외부와 통신하지 않습니다.
- **정상 방문자는 그대로 통과합니다.** 검색엔진, 링크 미리보기, 알려진 AI 크롤러도 통과합니다.
- **서비스가 멈추지 않습니다.** Shield에 오류가 나면 요청을 그대로 앱에 넘깁니다.
- **빠릅니다.** 요청 하나에 Node.js·Go는 약 1µs, Python은 약 10µs가 더 걸립니다. ([측정 방법](guide.ko.md#실측-오버헤드))
- **외부 패키지에 의존하지 않습니다.**

저희가 운영하는 서비스 50곳 이상에도 Redme Shield를 쓰고 있습니다. 이 서비스들에는 한 주에 748,000건이 넘는 AI 해킹 시도가 들어옵니다.

<p align="center">
  <img src="../assets/facts.png" alt="실측, 내 컴퓨터에서 재현 가능: 일반 요청 20만 건 중 거절 0건, 알려진 크롤러 주소 210개 모두 통과, 요청당 약 1µs(Go 0.81, Node.js 1.24, Python 8.98µs)" width="100%" />
</p>

## 설치

`init`은 사용 중인 프레임워크를 찾아 추가할 코드를 알려 줍니다. 코드를 직접 고치지는 않습니다. Redme 클라우드에 연결하지 않으려면 `--offline`을 붙이세요.

**Node.js** (18+, ESM)

```bash
npx redme-shield init
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());
```

`init --offline`은 패키지를 설치하지 않고 엔진 복사본 `redme-shield.mjs`를 만듭니다. 그래서 `npm i redme-shield`를 실행하기 전에는(또는 `--yes`를 붙이기 전에는) `import … from 'redme-shield'`가 실패합니다. 복사본을 쓰려면 `init`이 알려 주는 `./redme-shield.mjs` 줄을 쓰세요.

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI, Starlette 등 ASGI 앱
```

**Go** (1.21+)

```bash
# 빈 폴더라면 먼저 실행: go mod init <모듈 이름>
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

Laravel은 더 할 일이 없습니다. WordPress와 일반 PHP는 `init`이 추가할 두 줄을 알려 줍니다. 자세히: [PHP](php.md) (영문).

**Ruby** (3.1+)

```bash
# Gemfile이 아직 없다면 먼저 실행: bundle init
bundle add redme-shield
bundle exec redme-shield init
```
```ruby
require 'redme_shield'                    # 일반 config.ru 에는 이 줄이 필요합니다
use RedmeShield::Middleware               # Sinatra 등 모든 Rack 앱 (Rails는 더 할 일이 없습니다)
```

자세히: [Ruby](ruby.md) (영문).

**Java** (8+: 서블릿 컨테이너, Spring MVC, Spring Boot 2·3)

아직 공개 Maven 저장소에는 없습니다. [릴리스 페이지](https://github.com/ai3inc/redme-shield/releases)에서 jar를 받거나 이 저장소에서 만드세요.
Spring Boot는 의존성만 추가하면 되고, 그 밖에는 `web.xml`에 필터 하나를 넣습니다. 자세히: [Java](java.ko.md).

Flask, Django, Next.js, Fastify, Koa, Gin, Fiber 등은 [프레임워크별 추가 방법](guide.ko.md#프레임워크에-장착하기)에 있습니다. `upgrade` 리스너를 따로 둔 Node.js 서버(WebSocket)는 한 줄이 더 필요하며, 같은 곳에 나와 있습니다.

Shield는 설정을 환경 변수에서 읽습니다. 앱이 `.env` 파일을 스스로 읽지 않는다면 `node --env-file=.env app.js`(Node.js 20.6 이상)로 실행하거나 [언어별 방법](guide.ko.md#30초-빠른-시작)을 따르세요.

## 잘 작동하는지 확인

```bash
npx redme-shield selftest     # 해킹 스캔은 막히고 정상 방문자는 통과하는 것을 보여 줍니다
npx redme-shield doctor       # 설정을 점검하고 고칠 점을 알려 줍니다
```

Python은 `python -m redme_shield selftest`, Go는 `go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest selftest`, PHP는 `vendor/bin/redme-shield doctor`, Ruby는 `bundle exec redme-shield doctor`입니다.

## 운영 서버에 켜기 전에

1. **먼저 지켜보세요.** `REDME_SHIELD_MODE=observe`와 `REDME_SHIELD_MIRAGE=observe`를 설정하면 아무것도 막지 않고, 켰다면 무엇을 막았을지만 보여 줍니다.
2. **프록시 구성을 알려 주세요.** nginx나 로드밸런서가 한 대 앞에 있으면 `REDME_SHIELD_TRUST_PROXY_HOPS=1`을 설정합니다. Cloudflare 등 다른 구성은 [이 표](guide.ko.md#2-프록시-구성-알려-주기)를 보세요.
3. **켜세요.** 1번의 두 변수를 지우면 차단이 시작됩니다.
4. **되돌리려면** `REDME_SHIELD_MODE=observe`로 바꾸세요. 급할 때는 `REDME_SHIELD_DISABLED=1`이면 전부 통과합니다.

로그인한 고객, 결제 웹훅, 사무실 주소를 차단에서 뺄 수도 있습니다. [엉뚱한 사용자를 막지 않기](guide.ko.md#3-엉뚱한-사용자를-막지-않기)를 보세요.

웹 페이지가 방문자의 브라우저로 미끼 경로를 요청하게 만든 경우(다른 사이트나 메일, 채팅 메시지 속의 링크나 이미지)에는 방문자를 막지 않습니다. 브라우저는 미끼를 받고, 요청은 보고되며, 아무도 차단되지 않습니다. [브라우저 요청을 구분하는 방법과 그 한계](guide.ko.md#무료-버전이-하는-일)를 보세요.

## 무료 버전이 하지 않는 일

- 미끼 경로를 건드리지 않는 공격자는 알아보지 못합니다. 다만 내 데이터에 심어 둔 카나리를 그 공격자가 쓰면 알아봅니다([방법](guide.ko.md#내-데이터에-카나리-심기), 6.4.3부터).
- 요청이 앱에 닿기 전에 끝나는 공격은 막지 못합니다. 웹 서버나 언어 런타임의 메모리 결함 같은 것입니다. 이런 공격에는 패치가 답입니다.
- 비밀번호 무작위 대입이나 대량 수집은 감지하지 않습니다.
- 응답에 섞여 나가는 API 키는 확인하지 않습니다.
- 서버마다 따로 막습니다. 한 서버에서 막은 주소가 다른 서버에 전달되지 않습니다.
- 사무실처럼 주소를 함께 쓰는 사람 중 한 명이 미끼를 건드리면, 같은 주소를 쓰는 사람들도 잠시 함께 막힐 수 있습니다.

새로운 공격, 정보 유출, 여러 서버 동시 차단이 필요하면 Shield Pro와 Shield Ultra를 쓰세요.

## 플랜과 가격 비교

무료판은 내 서버 혼자서 흔한 해킹 스캔을 막고, 계정을 연결하면 차단 규칙이 계속 새로워져요. 여러 서버를 함께 지키고 새어 나가는 키를 확인하려면 Pro, 공격 AI를 붙잡고 공격자를 추적하려면 Ultra예요. 무료판은 오픈소스(MIT), Pro·Ultra는 상용 라이선스예요.

| 비교 | 무료 오픈소스 | 무료 연결 | Shield Pro | Shield Ultra |
| --- | --- | --- | --- | --- |
| 가격 | 0원 (계정 없이 · 영구 무료) | 0원 (계정 연결 (Starter)) | 월 69,000원 (연 690,000원 · 2개월 무료) | 월 279,000원 (연 2,790,000원 · 2개월 무료) |
| 라이선스 | MIT 오픈소스 | MIT 오픈소스 (공개 패키지 그대로) | 상용 라이선스 | 상용 라이선스 |
| 코드 위치 | 공개 저장소 (GitHub · npm · PyPI · Go 모듈 · Packagist · RubyGems) | 공개 저장소 (계정 연결만 추가) | 비공개 · Redme Shield Pro 엔진 (콘솔 · redme-shield init 으로 받아요) | 비공개 · Redme Shield Pro 엔진 (콘솔 · redme-shield init 으로 받아요) |
| 지원 언어 | Node.js · Python · Go · PHP · Ruby | Node.js · Python · Go · PHP · Ruby | 유료 기능은 Node.js · Python · Go (PHP · Ruby에는 아직 없어요) | 유료 기능은 Node.js · Python · Go (PHP · Ruby에는 아직 없어요) |
| 보호 규모 | 내 서버에서 제한 없이 | 도메인 2개 · 월 요청 100만 건 · 키 5개 | 도메인 5개 · 월 요청 500만 건 · 키 20개 | 도메인 15개 · 월 요청 2,000만 건 · 키 20개 |
| 미끼와 서버 안 차단 | 미끼 · 흔한 경로 33곳과 변형 (검색·AI 크롤러는 통과 · 카나리 재사용 차단 · 가입 위험 확인) | 포함 | 포함 | 포함 |
| 패키지·Dockerfile 점검 | `scan` 명령으로 직접 (내 컴퓨터에서) | 포함 | 포함 | 포함 |
| 차단 규칙 | 내장 규칙만 | Redme Cloud에서 업데이트 (새 공격에 맞춰 규칙 자동 업데이트) | 무료 연결과 같음 | 무료 연결과 같음 |
| 콘솔 · 새 취약점 알림 | — | 쓰는 패키지에 취약점이 나오면 이메일 알림 | 포함 | 포함 |
| 서버 간 차단 공유 | 서버마다 따로 | 서버마다 따로 | 같은 워크스페이스의 서버끼리 차단을 함께 써요(임대 서버·호스팅 주소만) (Node.js · Python · Go) | Pro와 같음 |
| 응답 속 키 유출 방지 | — | — | 응답에 섞여 나가는 키를 찾아 알리고, 고른 종류는 대체 값으로 바꿀 수 있어요(종류별 선택) (기본은 알림 · 엔진에서 켜야 동작 · 바꾸기는 콘솔에서도 켜요 · Node.js · Python · Go) | Pro와 같음 |
| 내 서비스 맞춤 미끼 | — | — | 내 서비스에 맞춰 바뀌는 미끼 | Pro와 같음 |
| 공격 AI 붙잡기 (4단계) | — | — | — | 링크를 따라오면 가짜 페이지를 더 보여 줘요 (콘솔과 엔진에서 켜야 동작 · Node.js · Python · Go) |
| 공격자 추적 | — | — | — | 공격 도구가 덫에 닿으면 실제 서버 추적 |
| 공격자 신고 | — | — | — | AWS·Cloudflare·통신사에 낼 증거 리포트 (Shield 서버가 직접 확인한 주소만) |

7.0부터 유료 기능(서버 간 차단 공유 · 응답 속 키 확인 · 내 서비스 맞춤 미끼 · 공격 AI 붙잡기 · 공격자 추적)은 오픈소스 패키지에 들어 있지 않아요. 구독하면 상용 패키지 「Redme Shield Pro 엔진」을 콘솔이나 npx redme-shield init으로 받고, 앱 코드는 바꾸지 않아요. 6.5.2까지 공개한 버전은 계속 MIT예요.

결제하기 전에 Shield를 무료로 연결해 볼 수 있습니다(도메인 2개까지). `--offline` 없이 `init`을 실행하고 브라우저에서 한 번 승인하면 됩니다. 코드는 그대로 둡니다. 연결된 엔진은 규칙 서버가 서명한 규칙 갱신만 적용합니다(6.4.1부터 기본값).

## 더 보기

- [전체 사용 설명서](guide.ko.md): 프레임워크, 프록시, 크롤러, 모든 설정
- [릴리스 노트](../CHANGELOG.md)
- [서버 밖으로 나가는 정보와 취약점 제보 방법](../SECURITY.md)
- [제품 페이지](https://redme.ai/open-source) · [소개서](https://doc4.ai/v/BTcqW6)
- 내 서비스의 약점을 먼저 찾아보려면 [Redme Spear](https://redme.ai/attack)
- 문의: [support@redme.ai](mailto:support@redme.ai)

기여 방법은 [CONTRIBUTING.md](../CONTRIBUTING.md)에 있습니다. 시험은 `npm test`로 실행합니다.

이 패키지는 MIT 라이선스입니다. Redme Shield Pro 엔진은 상용 라이선스를 따르는 별도 패키지입니다. AI3 Inc. 가 만듭니다.
