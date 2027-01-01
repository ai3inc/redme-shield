# Redme Shield for Java

한국어: [java.ko.md](java.ko.md)

A servlet filter that makes the same decisions as the Go, Node.js and Python engines: the same decoy paths, canary
tokens, quarantine, client-address rules and known-crawler table. The shared test vectors in `tests/` run against it.

- Java 8 or newer. The jar holds Java 8 class files; the same jar was tested on Java 8, 11, 17 and 21.
- No dependencies. The servlet API and Spring Boot are used when they are there and are never pulled in.
- One jar for both servlet APIs: `javax.servlet` (Servlet 3.1 and later: Tomcat 8 and 9, Spring Boot 2, Spring MVC) and
  `jakarta.servlet` (Tomcat 10 and later, Spring Boot 3).
- Not connected to a rule server it makes no network call. It never waits for the network while a request is handled, and it
  never reads the body of a request.

What was tested with real servers: embedded Tomcat 9.0 (Java 8, 11, 17, 21), 10.1 (Java 11, 17, 21) and 11.0 (Java 17, 21),
Spring Boot 2.7 (Java 8, 11, 17, 21) and Spring Boot 3.5 (Java 17, 21), on Linux. **Not tested:** Jetty, Undertow, WildFly,
WebLogic, WebSphere, JEUS, Resin, a stand-alone Tomcat with other applications beside yours, Windows. They have the same
servlet API, so the filter should load there; try it in observe mode first. Spring Boot 4.2 was tried once on Java 21: the
filter worked, but it is not part of the tests that run for every change. **Not supported:** Spring WebFlux and other
servers without the servlet API (Netty, Vert.x).

## Install

### 1. The jar

The jar is not in a public Maven repository yet. Take it from the [releases page](https://github.com/ai3inc/redme-shield/releases),
compare its SHA-256 with the one in the release notes, and put it in your own repository:

```bash
sha256sum redme-shield-7.4.0.jar
# or upload it to your internal repository (Nexus, Artifactory)
mvn install:install-file -Dfile=redme-shield-7.4.0.jar \
  -DgroupId=ai.redme -DartifactId=redme-shield -Dversion=7.4.0 -Dpackaging=jar
```

Or build it from this repository (JDK 21 and Maven 3.9; the result runs on Java 8):

```bash
cd java
mvn -B clean package          # target/redme-shield-7.4.0.jar, after running its tests
mvn -B install                # or: mvn deploy to your internal repository (Nexus, Artifactory)
```

Every file Maven downloads for the build is compared with a list of SHA-256 checksums in the repository (see
[How the build is locked](#how-the-build-is-locked)).

### 2. The dependency

```xml
<dependency>
  <groupId>ai.redme</groupId>
  <artifactId>redme-shield</artifactId>
  <version>7.4.0</version>
</dependency>
```

**Spring Boot 2 and 3: that is all.** The filter registers itself in front of every other filter.

**Anything else with a `web.xml`:** add it as the first filter. Complete examples are in
[`java/examples/javax`](../java/examples/javax/WEB-INF/web.xml) and
[`java/examples/jakarta`](../java/examples/jakarta/WEB-INF/web.xml).

```xml
<filter>
  <filter-name>redme-shield</filter-name>
  <filter-class>ai.redme.shield.JavaxShieldFilter</filter-class>   <!-- jakarta.servlet: JakartaShieldFilter -->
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

`<async-supported>true</async-supported>` matters: without it the container refuses asynchronous requests of your own
servlets. Keep `FORWARD` and `<servlet-name>*</servlet-name>` (forwards by the name of a servlet) as well: that is how the end
of a forwarded response is seen. A web application with a path of its own (`/shop`) sees only requests under that path. Probes such as `/.env` go to
the ROOT application, so put the filter there as well.

### 3. The seed

```bash
java -jar redme-shield-7.4.0.jar init --offline   # writes REDME_SHIELD_SEED to .env; no account, no network
java -jar redme-shield-7.4.0.jar init             # the same, and connects a workspace: approve a code in the browser
java -jar redme-shield-7.4.0.jar doctor           # checks settings, proxy, clock and rule server
java -jar redme-shield-7.4.0.jar selftest         # shows a decoy, a quarantine and a returned canary, in memory only
```

`init` never prints a secret and never edits your project; it prints what to add. The engine reads the process environment,
not `.env`: load the file with systemd (`EnvironmentFile=`), your container platform, or `set -a; . ./.env; set +a`. Use the
same seed on every instance.

## Settings

All settings are the `REDME_SHIELD_*` names of the [main guide](guide.md). They are read from:

| Set-up | In this order |
|---|---|
| Spring Boot | any property source of Spring, as `REDME_SHIELD_ALLOW_PATHS` or as `redme.shield.allow-paths` (`application.yml`, environment, command line) |
| `web.xml` | the environment, then Java system properties (`-DREDME_SHIELD_MODE=observe`), then `<init-param>` of the filter |
| Code | `ShieldOptions` |

The environment wins over `web.xml` so that an operator can always switch off without a new build. Do not put a key or a seed
in `web.xml` or in a checked-in `application.yml`.

`REDME_SHIELD_ALLOW_PATHS` is compared with the whole path of the request, so an application at `/shop` writes
`/shop/webhooks/`, not `/webhooks/`.

In code (Spring Boot):

```java
@Bean
ShieldCustomizer shield() {
    return o -> o.isProtected(r -> {                                // never refuse these callers
                     HttpSession s = ((HttpServletRequest) r.unwrap()).getSession(false);
                     return s != null && s.getAttribute("staffId") != null;   // your login has put it there
                 })
                 .onEvent(e -> log.warn("{}", e));                  // decoy hits, quarantines, returned canaries
}
```

`isProtected` runs before your filters and controllers have checked anything. Decide by something the server itself has
established: an attribute your login wrote into the session, as above, or `getUserPrincipal()` where the container signs users
in. Never decide by a header or by a cookie being there: anybody can send those, and would never be refused. A session kept by
Spring Session is opened by a filter that runs later and is not visible here; look its cookie up in your own store. A `Shield`
bean of your own replaces the one that is made for you. `redme.shield.enabled=false` leaves the filter out. Without Spring:
`new JavaxShieldFilter(new Shield(new ShieldOptions()…))`, and `JavaxShieldFilter.of(servletContext)` gives you the engine
(`stats()`, `isDecoyCredential`, `mintCanary`).

### Spring Boot Actuator

`/actuator/env` is a decoy path: scanners look for it. An application that really exposes this endpoint on its own port
(`management.endpoints.web.exposure.include` names `env` or `*`) answers it itself, and whoever reads it is not quarantined
for that. The configuration for Spring Boot reads the actuator's settings at the start (exposure, exclusion, base path, path
mapping, a management port of its own, the endpoint being switched off) and takes away this one decoy. Everything else stays:
the endpoint is not exempt, the other decoys are in place, and an application that does not expose it keeps the decoy. The
endpoint shows configuration, so let only signed-in operators or a separate management port reach it; the shield does not
protect it for you. With a `Shield` bean of your own, or a page of your own at another decoy path, say so with
`ShieldOptions.noDecoyAt("/actuator/env")`. The configuration writes one line to the error output at the start when it takes
this decoy away, so that an endpoint nobody meant to open is noticed.

## Behind a proxy

Quarantine is only as good as the client address. Say which of these you have:

| In front of the application | Setting |
|---|---|
| Nothing, or a NAT or layer-4 load balancer that writes no header | `REDME_SHIELD_TRUST_PROXY=0` |
| Exactly one proxy or load balancer that appends to `X-Forwarded-For` (nginx, an application load balancer, an ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| Several proxies of yours, each appending, none of them a CDN | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| A CDN or a cloud WAF | its address ranges in `REDME_SHIELD_TRUSTED_PROXIES`, and `REDME_SHIELD_CLIENT_IP_HEADER` if it writes a header of its own |

Not declared, a forwarded address is a claim: it narrows a quarantine to one client and never gets somebody else refused. The
[main guide](guide.md) has the details; promise 5 in [SECURITY.md](../SECURITY.md) says what is trusted.

**When the server reads the header before the filter does.** The engine starts from `request.getRemoteAddr()` and
`X-Forwarded-For`:

- *Tomcat's `RemoteIpValve`*, which is what `server.forward-headers-strategy=native` switches on in Spring Boot. **On
  Kubernetes Spring Boot switches it on by itself** when that property is not set. Tomcat goes through `X-Forwarded-For` from
  the right, skips the proxies it trusts (`internalProxies`: private addresses, unless you change it), puts the first other
  address into `getRemoteAddr()` and leaves the rest of the header, which is what the client wrote. The engine has to be told
  what that address is:

  | In front of the application | Setting |
  |---|---|
  | Only proxies at private addresses (an ingress, nginx, an internal load balancer) | `REDME_SHIELD_TRUST_PROXY=0`: the address Tomcat found is the client. Without it, a scanner that changes the header with each request is not refused after a decoy |
  | A CDN or cloud WAF at public addresses before them | Tomcat stops at the CDN. **Do not use `REDME_SHIELD_TRUST_PROXY=0` alone: the engine would take the CDN for the client and refuse everybody behind it.** Put its ranges into `REDME_SHIELD_TRUSTED_PROXIES`, or teach them to Tomcat (`server.tomcat.remoteip.internal-proxies`, with your private ranges in it) and then use `REDME_SHIELD_TRUST_PROXY=0` |

  Do not combine `native` with `REDME_SHIELD_TRUST_PROXY_HOPS`: Tomcat has already taken your proxies out of the header, and
  what is counted there would be an address the client wrote. `server.forward-headers-strategy=none` leaves the header to the
  engine alone; then the table above applies.
- *Spring's `ForwardedHeaderFilter`* (`server.forward-headers-strategy=framework`) takes the **first** address of the header,
  which is whatever the client wrote. The shield runs before that filter and reads the header itself, from the side of your
  proxies, so declare them as in the table. In a `web.xml`, keep the shield first for the same reason.

These set-ups were tested, each with a client that writes a false first address.

## Observe, enforce, roll back

1. **Observe.** Set both, and nothing a visitor gets changes; you see events and the log line a minute:

   ```
   REDME_SHIELD_MODE=observe
   REDME_SHIELD_MIRAGE=observe
   ```

   (`REDME_SHIELD_MODE=observe` alone refuses nobody, but a probe for `/.env` still gets a decoy.)
2. **Look** for a few days: `stats()`, the `[redme-shield]` lines in the log, `onEvent`. Check that the addresses are those of
   clients and not of your proxy. Paths of yours that look like a probe go into `REDME_SHIELD_ALLOW_PATHS`, scanners you
   ordered into `REDME_SHIELD_ALLOW_IPS`.
3. **Enforce.** Remove the two lines and restart.
4. **Roll back** with one line and a restart: `REDME_SHIELD_MODE=observe` (nobody is refused) or `REDME_SHIELD_DISABLED=1`
   (every request passes untouched).

A quarantine is held in memory, for 30 minutes by default. A restart ends it.

## When something goes wrong

The request passes. An error inside the engine, a hook of yours that throws, a header that is no valid text, a rule server
that is slow, down or answers nonsense: none of them stops or delays a request. If the engine cannot start (a setting with a
placeholder that has no value, a `ShieldCustomizer` that throws, a class that is missing), the application starts without it
and the log says so: look for `[redme-shield] could not start` after a change of settings. A failing `isProtected` protects the caller. The one thing that is not
caught is an error of the virtual machine itself (`OutOfMemoryError`), which belongs to the container.

Work and memory are bounded: long paths and headers are cut before they are looked at, patterns run in time proportional to
the text, and the tables have a fixed size.

## What the engine sends, and to whom

Only a connected engine calls anybody by itself: the rule server, over HTTPS. (Your own code can call `refreshCrawlerRanges()`,
which asks the operators of the crawlers.) These calls do not take over what your application has set
for its own ones in the same virtual machine. A default `SSLSocketFactory` that trusts everybody, a `HostnameVerifier` that
always says yes, a default `Authenticator` and a `CookieHandler` have no effect on them, on every Java version. The certificate
is checked against the trust store of the virtual machine (`javax.net.ssl.trustStore` is honoured, for a company proxy that
opens TLS for example) and must name the host. The proxy settings of the virtual machine are followed (`https.proxyHost`,
`http.nonProxyHosts`, `ProxySelector`); a proxy that asks for a user name and a password is not supported. What replaces the
security providers of the whole virtual machine still counts here too.

The list of libraries a connected engine reports (names and versions, so that the console can say which of them have known
flaws) is read from the class path. **The coordinates of your own application** (`groupId:artifactId` and version, and those of
internal modules in it) are part of it when Maven has left them in the jar. `REDME_SHIELD_SBOM=0` sends no list.

When the application stops, calls that are under way are cut off and the threads of the engine end, normally within
milliseconds. Stopping never waits longer than one and a half seconds for them. A DNS lookup that is under way
(`REDME_SHIELD_CRAWLER_DNS`, off by default) ends by its own time limit.

## Asynchronous and streamed responses

They go through unchanged: `AsyncContext`, server-sent events, `DeferredResult`, `StreamingResponseBody`, non-blocking
output. The open features never wrap the response.

## Cost

All numbers are from one cloud machine with 8 virtual processors, embedded Tomcat 9.0.125 on loopback and keep-alive.

**An ordinary request**: a page of a few bytes, one request at a time, no rule server, 54,000 requests to a server with the
filter and as many to one without, in alternating blocks after a warm-up. Two runs each:

| Java | Median without | Median with | Difference (median) | Difference (99th percentile) |
|---|---|---|---|---|
| 8 | 39.6 / 39.4 µs | 42.5 / 43.9 µs | 2.9 / 4.5 µs | 7.6 / 6.9 µs |
| 17 | 40.3 / 38.8 µs | 43.8 / 42.9 µs | 3.5 / 4.1 µs | 6.4 / 15.0 µs |
| 21 | 41.5 / 40.0 µs | 42.8 / 44.0 µs | 1.4 / 4.0 µs | 2.9 / 9.4 µs |

Repeat it on your machine with `mvn test -pl tomcat9 -Dtest=JavaxBench` in `java/e2e` (after `mvn package` in `java`).
`doctor` prints what the engine alone costs on the machine it runs on.

**Under load**: the server on four of the processors, the client on the other four, as many requests as they manage in six
seconds, Java 17. Processor time of the whole server per response, and responses per second:

| Response | At a time | Without the filter | With the filter |
|---|---|---|---|
| 1 KB | 32 | 21 µs, 140,000 | 23 µs, 127,000 |
| 64 KB | 16 | 80 µs, 43,600 | 84 µs, 41,700 |
| 1 MB | 8 | 1.00 ms, 3,830 | 1.01 ms, 3,810 |

A request with the filter allocates 3 to 4 KB more than one without.

## Limits

- One engine per web application, in memory: two instances do not share a quarantine. They do share canaries through the seed.
- What never reaches the filter is not seen: files that a web server in front serves itself, requests Tomcat refuses for their
  form (400), other web applications of the same Tomcat.
- `init` does not edit `pom.xml`, `build.gradle` or `web.xml`.

## How the build is locked

- Every plugin and every dependency has a fixed version, and all of them are needed only to build and to test. The jar has no
  dependencies.
- `java/.mvn/checksums` and `java/e2e/.mvn/checksums` hold the SHA-256 of every file Maven may download (plugins and what they
  need included). `java/.mvn/maven.config` tells Maven to compare. A file that differs, or that is not in the list, ends the
  build. Run Maven in the folder `java`, otherwise it does not find this file.
- Two builds of the same source with the same JDK give the same jar, byte for byte.
- After changing a version on purpose, write the lists again and look at the difference:

  ```bash
  cd java && mvn -B -Prelease clean install -Daether.artifactResolver.postProcessor.trustedChecksums.record=true
  cd e2e  && mvn -B clean test -Daether.artifactResolver.postProcessor.trustedChecksums.record=true
  ```
