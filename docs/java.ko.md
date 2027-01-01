# Java용 Redme Shield

English: [java.md](java.md)

Go·Node.js·Python 엔진과 똑같이 판단하는 서블릿 필터입니다. 미끼 경로, 카나리 토큰, 차단 규칙, 클라이언트 주소 규칙,
알려진 크롤러 목록이 모두 같고, `tests/`의 공통 시험 벡터를 그대로 돌려 확인합니다.

- Java 8 이상에서 씁니다. jar 안의 클래스는 Java 8용이고, 같은 jar를 Java 8·11·17·21에서 시험했습니다.
- 딸려 오는 라이브러리가 없습니다. 서블릿 API와 Spring Boot는 앱에 있으면 쓰고, 따로 내려받지 않습니다.
- jar 하나로 두 서블릿 API를 지원합니다. `javax.servlet`(Servlet 3.1 이상: Tomcat 8·9, Spring Boot 2, Spring MVC)과
  `jakarta.servlet`(Tomcat 10 이상, Spring Boot 3)입니다.
- 규칙 서버에 연결하지 않으면 외부와 통신하지 않습니다. 요청을 처리하는 동안 네트워크를 기다리지 않고, 요청 본문은 읽지
  않습니다.

**실제 서버로 시험한 구성**(Linux): 내장 Tomcat 9.0(Java 8·11·17·21), 10.1(Java 11·17·21), 11.0(Java 17·21), Spring Boot
2.7(Java 8·11·17·21), Spring Boot 3.5(Java 17·21).

**시험하지 않은 구성:** Jetty, Undertow, WildFly, WebLogic, WebSphere, JEUS, Resin, 다른 앱과 함께 쓰는 단독 설치 Tomcat,
Windows. 서블릿 API가 같으므로 필터는 올라갈 것으로 보이지만, 먼저 관찰 모드로 확인하세요. Spring Boot 4.2는 Java 21에서 한 번
돌려 필터가 작동하는 것을 보았으나, 변경할 때마다 도는 시험에는 들어 있지 않습니다.

**지원하지 않는 구성:** Spring WebFlux처럼 서블릿 API가 없는 서버(Netty, Vert.x).

## 설치

### 1. jar 받기

아직 공개 Maven 저장소에는 올라가 있지 않습니다. [릴리스 페이지](https://github.com/ai3inc/redme-shield/releases)에서 받아 릴리스
글에 적힌 SHA-256과 대조한 뒤 사내 저장소에 넣으세요.

```bash
sha256sum redme-shield-7.4.1.jar
# 또는 사내 저장소(Nexus, Artifactory)에 올립니다
mvn install:install-file -Dfile=redme-shield-7.4.1.jar \
  -DgroupId=ai.redme -DartifactId=redme-shield -Dversion=7.4.1 -Dpackaging=jar
```

이 저장소에서 직접 만들어도 됩니다. 만들 때는 JDK 21과 Maven 3.9가 필요하고, 만들어진 jar는 Java 8에서도 돕니다.

```bash
cd java
mvn -B clean package          # 시험을 돌린 뒤 target/redme-shield-7.4.1.jar 를 만듭니다
mvn -B install                # 또는 mvn deploy 로 사내 저장소(Nexus, Artifactory)에 올립니다
```

빌드할 때 Maven이 내려받는 모든 파일은 저장소에 적어 둔 SHA-256과 대조합니다([빌드 잠금](#빌드-잠금)).

### 2. 의존성 추가

```xml
<dependency>
  <groupId>ai.redme</groupId>
  <artifactId>redme-shield</artifactId>
  <version>7.4.1</version>
</dependency>
```

**Spring Boot 2·3은 이것으로 끝입니다.** 필터가 다른 모든 필터보다 앞에 스스로 등록됩니다.

**`web.xml`을 쓰는 앱**은 첫 번째 필터로 넣으세요. 전체 예시는
[`java/examples/javax`](../java/examples/javax/WEB-INF/web.xml)와
[`java/examples/jakarta`](../java/examples/jakarta/WEB-INF/web.xml)에 있습니다.

```xml
<filter>
  <filter-name>redme-shield</filter-name>
  <filter-class>ai.redme.shield.JavaxShieldFilter</filter-class>   <!-- jakarta.servlet 이면 JakartaShieldFilter -->
  <async-supported>true</async-supported>
</filter>
<filter-mapping>
  <filter-name>redme-shield</filter-name>
  <url-pattern>/*</url-pattern>
  <servlet-name>*</servlet-name>
  <dispatcher>REQUEST</dispatcher>
  <dispatcher>ASYNC</dispatcher>
  <dispatcher>FORWARD</dispatcher>
  <dispatcher>ERROR</dispatcher>
</filter-mapping>
```

`<async-supported>true</async-supported>`를 빼면 컨테이너가 앱의 비동기 요청을 거절하므로 꼭 넣으세요. `FORWARD`와
`<servlet-name>*</servlet-name>`(서블릿 이름으로 하는 forward)도 그대로 두세요. forward로 만든 응답이 어디서 끝나는지를 이것으로
압니다. `/shop`처럼 자기 경로가
있는 앱은 그 경로 아래 요청만 봅니다. `/.env` 같은 탐색 요청은 ROOT 앱으로 가므로 그쪽에도 필터를 넣으세요.

### 3. 시드

```bash
java -jar redme-shield-7.4.1.jar init --offline   # .env 에 REDME_SHIELD_SEED 를 씁니다. 계정도 통신도 필요 없습니다
java -jar redme-shield-7.4.1.jar init             # 위와 같고, 브라우저에서 코드를 승인해 워크스페이스에 연결합니다
java -jar redme-shield-7.4.1.jar doctor           # 설정, 프록시, 시계, 규칙 서버를 점검합니다
java -jar redme-shield-7.4.1.jar selftest         # 미끼, 차단, 되돌아온 카나리를 메모리 안에서 보여 줍니다
```

`init`은 비밀 값을 화면에 찍지 않고 프로젝트 파일도 고치지 않습니다. 추가할 내용만 알려 줍니다. 엔진은 `.env`가 아니라 프로세스
환경 변수를 읽습니다. systemd의 `EnvironmentFile=`, 컨테이너 플랫폼의 설정, 또는 `set -a; . ./.env; set +a`로 넣어 주세요. 시드는
모든 인스턴스에서 같아야 합니다.

## 설정

설정 이름은 모두 [기본 안내서](guide.ko.md)의 `REDME_SHIELD_*`입니다. 읽는 곳은 이렇습니다.

| 구성 | 읽는 순서 |
|---|---|
| Spring Boot | Spring의 모든 설정 원천. `REDME_SHIELD_ALLOW_PATHS`와 `redme.shield.allow-paths` 둘 다 됩니다(`application.yml`, 환경 변수, 실행 인자) |
| `web.xml` | 환경 변수, 그다음 Java 시스템 속성(`-DREDME_SHIELD_MODE=observe`), 그다음 필터의 `<init-param>` |
| 코드 | `ShieldOptions` |

`web.xml`보다 환경 변수가 앞섭니다. 운영자가 새로 빌드하지 않고도 언제든 끌 수 있게 하기 위해서입니다. 키와 시드는 `web.xml`이나
저장소에 올리는 `application.yml`에 적지 마세요.

`REDME_SHIELD_ALLOW_PATHS`는 요청 경로 전체와 비교합니다. `/shop`에 올린 앱이라면 `/webhooks/`가 아니라 `/shop/webhooks/`로
적으세요.

코드로 설정할 때(Spring Boot):

```java
@Bean
ShieldCustomizer shield() {
    return o -> o.isProtected(r -> {                                // 이 요청은 절대 막지 않습니다
                     HttpSession s = ((HttpServletRequest) r.unwrap()).getSession(false);
                     return s != null && s.getAttribute("staffId") != null;   // 로그인할 때 앱이 넣어 둔 값
                 })
                 .onEvent(e -> log.warn("{}", e));                  // 미끼 접촉, 차단, 되돌아온 카나리
}
```

`isProtected`는 앱의 필터와 컨트롤러가 아무것도 확인하기 전에 실행됩니다. 서버가 스스로 확인한 값으로 판단하세요. 위처럼 로그인할
때 세션에 넣어 둔 속성이나, 컨테이너가 로그인을 처리한다면 `getUserPrincipal()`이 그런 값입니다. 헤더나 쿠키가 「있는지」로 판단하면
안 됩니다. 누구나 보낼 수 있어서, 보내기만 하면 영영 막히지 않습니다. Spring Session의 세션은 뒤에 도는 필터가 열기 때문에 여기서는
보이지 않습니다. 이때는 쿠키 값을 앱의 저장소에서 직접 확인하세요. `Shield` 빈을 직접 만들면 그것을 씁니다. `redme.shield.enabled=false`면 필터를 넣지 않습니다. Spring 없이 쓸 때는
`new JavaxShieldFilter(new Shield(new ShieldOptions()…))`로 만들고, `JavaxShieldFilter.of(servletContext)`로 엔진을 얻어
`stats()`, `isDecoyCredential`, `mintCanary`를 부릅니다.

### Spring Boot Actuator

`/actuator/env`는 스캐너가 찾아다니는 경로라서 미끼로 씁니다. 앱이 이 엔드포인트를 자기 포트에 실제로 열어 두었다면
(`management.endpoints.web.exposure.include`에 `env`나 `*`) 앱이 직접 답하고, 조회한 쪽을 그 일로 막지 않습니다. Spring Boot 자동
설정이 시작할 때 Actuator 설정(노출, 제외, 기본 경로, 경로 바꾸기, 별도 관리 포트, 엔드포인트 끄기)을 읽어 이 미끼 하나만 뺍니다.
나머지는 그대로입니다. 이 경로가 면제되는 것은 아니고, 다른 미끼도 제자리에 있으며, 엔드포인트를 열지 않은 앱에서는 지금처럼
미끼입니다. 이 엔드포인트는 설정 값을 보여 주므로 로그인한 운영자나 별도 관리 포트로만 닿게 하세요. Shield가 대신 지켜 주지
않습니다. 이 미끼를 뺄 때는 시작할 때 표준 오류에 한 줄을 남기니, 열 생각이 없던 엔드포인트라면 거기서 알아챌 수 있습니다.
`Shield` 빈을 직접 만들었거나 다른 미끼 경로에 앱의 페이지가 있다면 `ShieldOptions.noDecoyAt("/actuator/env")`처럼
알려 주세요.

## 프록시 뒤에 있을 때

차단이 정확하려면 클라이언트 주소가 정확해야 합니다. 어느 구성인지 알려 주세요.

| 앱 앞에 있는 것 | 설정 |
|---|---|
| 없음. 또는 헤더를 쓰지 않는 NAT·4계층 로드밸런서 | `REDME_SHIELD_TRUST_PROXY=0` |
| `X-Forwarded-For`에 덧붙이는 프록시·로드밸런서 정확히 한 단(nginx, 애플리케이션 로드밸런서, 인그레스) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| 각자 덧붙이는 자사 프록시 여러 단, CDN 없음 | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| CDN이나 클라우드 WAF | 그 주소 대역을 `REDME_SHIELD_TRUSTED_PROXIES`에, 자체 헤더를 쓴다면 `REDME_SHIELD_CLIENT_IP_HEADER`에 |

알려 주지 않으면 전달된 주소는 주장으로만 봅니다. 차단 범위를 클라이언트 한 명으로 좁히는 데만 쓰고, 그 값 때문에 다른 사람이
막히는 일은 없습니다. 자세한 내용은 [기본 안내서](guide.ko.md)에, 무엇을 믿는지는 [SECURITY.md](../SECURITY.md)의 약속 5에
있습니다.

**서버가 필터보다 먼저 헤더를 읽는 경우.** 엔진은 `request.getRemoteAddr()`와 `X-Forwarded-For`로 판단합니다.

- *Tomcat의 `RemoteIpValve`*(Spring Boot에서는 `server.forward-headers-strategy=native`가 켭니다). **쿠버네티스에서는 이 설정을
  적지 않아도 Spring Boot가 스스로 켭니다.** Tomcat은 `X-Forwarded-For`를 오른쪽부터 보면서 자기가 믿는 프록시(`internalProxies`,
  바꾸지 않았다면 사설 주소)를 건너뛰고, 처음 만난 다른 주소를 `getRemoteAddr()`에 넣습니다. 헤더에는 그 왼쪽, 곧 클라이언트가 적어
  보낸 부분이 남습니다. 그래서 Tomcat이 넣은 주소가 무엇인지 엔진에 알려 주어야 합니다.

  | 앱 앞에 있는 것 | 설정 |
  |---|---|
  | 사설 주소의 프록시뿐(인그레스, nginx, 내부 로드밸런서) | `REDME_SHIELD_TRUST_PROXY=0`. Tomcat이 찾은 주소가 곧 클라이언트입니다. 넣지 않으면 요청마다 헤더를 바꾸는 스캐너가 미끼를 건드린 뒤에도 막히지 않습니다 |
  | 그 앞에 공인 주소의 CDN·클라우드 WAF가 있음 | Tomcat은 CDN 주소에서 멈춥니다. **`REDME_SHIELD_TRUST_PROXY=0`만 넣으면 안 됩니다. 엔진이 CDN을 클라이언트로 보고, 그 뒤의 방문자를 모두 막을 수 있습니다.** CDN 주소 대역을 `REDME_SHIELD_TRUSTED_PROXIES`에 넣거나, Tomcat에 알려 준 뒤(`server.tomcat.remoteip.internal-proxies`, 쓰던 사설 대역도 함께) `REDME_SHIELD_TRUST_PROXY=0`을 쓰세요 |

  `native`와 `REDME_SHIELD_TRUST_PROXY_HOPS`를 함께 쓰지 마세요. Tomcat이 프록시 주소를 이미 헤더에서 뺐기 때문에, 남은 값에서 세는
  주소는 클라이언트가 적은 것입니다. `server.forward-headers-strategy=none`이면 헤더를 엔진만 읽으므로 위의 첫 번째 표를 따르면
  됩니다.
- *Spring의 `ForwardedHeaderFilter`*(`server.forward-headers-strategy=framework`): 헤더의 **첫** 주소, 곧 클라이언트가 적어 보낸 값을
  그대로 씁니다. 그래서 Shield가 이 필터보다 먼저 돌아 헤더를 내 프록시 쪽에서부터 직접 읽습니다. 위 표대로 프록시를 알려 주세요.
  `web.xml`에서도 같은 이유로 Shield를 맨 앞에 두세요.

여기 적은 구성은 첫 주소를 거짓으로 적어 보내는 클라이언트로 모두 시험했습니다.

## 관찰, 적용, 되돌리기

1. **관찰.** 두 값을 함께 넣으면 방문자가 받는 응답은 아무것도 바뀌지 않고, 이벤트와 1분마다 남는 로그만 볼 수 있습니다.

   ```
   REDME_SHIELD_MODE=observe
   REDME_SHIELD_MIRAGE=observe
   ```

   (`REDME_SHIELD_MODE=observe`만 넣으면 아무도 막지 않지만, `/.env`를 찾는 요청에는 여전히 미끼를 줍니다.)
2. **며칠 지켜보기.** `stats()`, 로그의 `[redme-shield]` 줄, `onEvent`를 보세요. 찍힌 주소가 프록시가 아니라 실제 클라이언트인지
   확인하세요. 탐색 요청처럼 보이는 자사 경로는 `REDME_SHIELD_ALLOW_PATHS`에, 직접 의뢰한 점검 도구의 주소는
   `REDME_SHIELD_ALLOW_IPS`에 넣습니다.
3. **적용.** 두 줄을 지우고 재시작합니다.
4. **되돌리기.** 한 줄을 넣고 재시작합니다. `REDME_SHIELD_MODE=observe`는 아무도 막지 않고, `REDME_SHIELD_DISABLED=1`은 모든 요청을
   손대지 않고 통과시킵니다.

차단 정보는 메모리에만 있고 기본 30분 동안 유지됩니다. 재시작하면 사라집니다.

## 문제가 생기면

요청은 통과합니다. 엔진 내부 오류, 예외를 던지는 앱의 콜백, 깨진 헤더, 느리거나 멈췄거나 엉뚱한 답을 주는 규칙 서버 가운데 어느
것도 요청을 막거나 늦추지 않습니다. 엔진이 시작하지 못하면(값이 없는 플레이스홀더를 쓴 설정, 예외를 던지는 `ShieldCustomizer`,
빠진 클래스) 앱은 엔진 없이 뜨고 로그에 그 사실이 남습니다. 설정을 바꾼 뒤에는 로그에 `[redme-shield] could not start`가 있는지
확인하세요. `isProtected`가
실패하면 그 요청은 보호 대상으로 봅니다. 단 하나, 가상 머신 자체의 오류(`OutOfMemoryError`)는 엔진이 삼키지 않고 컨테이너에
맡깁니다.

요청 하나에 드는 일과 메모리에는 상한이 있습니다. 긴 경로와 헤더는 잘라서 보고, 패턴 검사 시간은 글자 수에 비례하며, 표의 크기는
정해져 있습니다.

## 엔진이 보내는 것과 받는 곳

엔진이 스스로 통신하는 것은 규칙 서버에 연결했을 때뿐이고, 상대는 그 서버 하나이며 HTTPS를 씁니다(앱 코드가
`refreshCrawlerRanges()`를 부르면 크롤러 운영사에 물어봅니다). 이 통신은 앱이 같은 가상 머신에서 자기 통신을 위해 바꿔 둔 설정을
따르지 않습니다. 모두 믿는 기본 `SSLSocketFactory`, 늘 「예」라고 답하는 `HostnameVerifier`, 기본 `Authenticator`, `CookieHandler`는
어느 Java 버전에서도 영향을 주지 못합니다. 인증서는 가상 머신의 신뢰 저장소로 확인하고(TLS를 여는 사내 프록시 때문에
`javax.net.ssl.trustStore`를 바꿨다면 그것을 씁니다), 호스트 이름도 맞아야 합니다. 프록시는 가상 머신의 설정(`https.proxyHost`,
`http.nonProxyHosts`, `ProxySelector`)을 따릅니다. 아이디와 비밀번호를 요구하는 프록시는 지원하지 않습니다. 가상 머신 전체의 보안
제공자(Security Provider)를 바꾼 경우는 여기에도 적용됩니다.

연결된 엔진은 앱이 쓰는 라이브러리의 이름과 버전을 보냅니다. 콘솔이 알려진 취약점이 있는 것을 알려 주기 위해서입니다. 클래스
경로에서 읽으므로, Maven이 jar에 좌표를 남겼다면 **고객 앱 자신의 좌표**(`groupId:artifactId`와 버전, 그 안의 사내 모듈 포함)도 함께
나갑니다. `REDME_SHIELD_SBOM=0`이면 목록을 보내지 않습니다.

앱이 멈추면 진행 중이던 통신을 끊고 엔진의 스레드를 끝냅니다. 보통 몇 밀리초면 되고, 종료를 1.5초 넘게
붙들지 않습니다. 진행 중이던 DNS 조회(`REDME_SHIELD_CRAWLER_DNS`, 기본은 꺼짐)만 자기 제한 시간에 끝납니다.

## 비동기·스트리밍 응답

`AsyncContext`, 서버 전송 이벤트(SSE), `DeferredResult`, `StreamingResponseBody`, 논블로킹 출력이 모두 그대로 나갑니다. 무료 기능은
응답을 감싸지 않습니다.

## 비용

모든 수치는 가상 프로세서 8개인 클라우드 서버 한 대에서 내장 Tomcat 9.0.125, 루프백, keep-alive로 쟀습니다.

**보통 요청**: 몇 바이트짜리 페이지에 요청을 하나씩 차례로 보냈고 규칙 서버는 없었습니다. 예열한 뒤 필터가 있는 서버와 없는 서버에
구간을 번갈아 54,000건씩 보냈습니다. 두 번 잰 값입니다.

| Java | 필터 없이(중앙값) | 필터 있을 때(중앙값) | 차이(중앙값) | 차이(99백분위) |
|---|---|---|---|---|
| 8 | 39.6 / 39.4 µs | 42.5 / 43.9 µs | 2.9 / 4.5 µs | 7.6 / 6.9 µs |
| 17 | 40.3 / 38.8 µs | 43.8 / 42.9 µs | 3.5 / 4.1 µs | 6.4 / 15.0 µs |
| 21 | 41.5 / 40.0 µs | 42.8 / 44.0 µs | 1.4 / 4.0 µs | 2.9 / 9.4 µs |

직접 재려면 `java`에서 `mvn package`를 한 뒤 `java/e2e`에서 `mvn test -pl tomcat9 -Dtest=JavaxBench`를 돌리세요. `doctor`는 실행한
컴퓨터에서 엔진만의 비용을 보여 줍니다.

**부하가 걸렸을 때**: 프로세서 네 개는 서버가, 네 개는 클라이언트가 쓰면서 6초 동안 할 수 있는 만큼 요청했습니다(Java 17). 응답 하나에
서버 전체가 쓴 CPU 시간과 초당 응답 수입니다.

| 응답 | 동시 요청 | 필터 없이 | 필터 있을 때 |
|---|---|---|---|
| 1KB | 32 | 21 µs, 140,000 | 23 µs, 127,000 |
| 64KB | 16 | 80 µs, 43,600 | 84 µs, 41,700 |
| 1MB | 8 | 1.00 ms, 3,830 | 1.01 ms, 3,810 |

필터가 있으면 요청마다 메모리를 3~4KB 더 할당합니다.

## 한계

- 엔진은 웹 앱마다 하나이고 상태는 메모리에 있습니다. 인스턴스끼리 차단을 공유하지 않습니다. 카나리는 시드가 같으면 함께 알아봅니다.
- 필터에 닿지 않는 요청은 보지 못합니다. 앞단 웹 서버가 직접 내주는 파일, Tomcat이 형식 때문에 거절한 요청(400), 같은 Tomcat의 다른
  웹 앱이 여기에 해당합니다.
- `init`은 `pom.xml`, `build.gradle`, `web.xml`을 고치지 않습니다.

## 빌드 잠금

- 플러그인과 의존성의 버전을 모두 고정했습니다. 전부 빌드와 시험에만 쓰이고, jar에는 의존성이 없습니다.
- `java/.mvn/checksums`와 `java/e2e/.mvn/checksums`에 Maven이 내려받을 수 있는 모든 파일의 SHA-256이 있습니다(플러그인과 그것이 쓰는
  파일 포함). `java/.mvn/maven.config`가 Maven에게 대조하도록 시킵니다. 값이 다르거나 목록에 없는 파일이 있으면 빌드가 멈춥니다. Maven은
  `java` 폴더 안에서 실행하세요. 다른 곳에서 실행하면 이 설정을 찾지 못합니다.
- 같은 소스를 같은 JDK로 두 번 빌드하면 바이트까지 같은 jar가 나옵니다.
- 버전을 일부러 바꾼 뒤에는 목록을 다시 쓰고 바뀐 부분을 확인하세요.

  ```bash
  cd java && mvn -B -Prelease clean install -Daether.artifactResolver.postProcessor.trustedChecksums.record=true
  cd e2e  && mvn -B clean test -Daether.artifactResolver.postProcessor.trustedChecksums.record=true
  ```
