package redmeshield

// What a quarantine names (an IPv6 /64, live entries per network), which paths a prefix may exempt, what counts as a
// canary once a request spent its budget, which requests lead to a burst quarantine, which value of a client header
// is the client, and what a report or an event may hold. No network and no socket: every request is handed to the
// middleware directly.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const quarantineTestSeed = "unit-test-seed-0123456789"

func okApp() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
}

// get sends one request through the middleware and returns the status code.
func get(sh *Shield, peer, path string, hdr map[string]string) int {
	rec := httptest.NewRecorder()
	sh.Middleware(okApp()).ServeHTTP(rec, mkReq(peer, path, "", hdr))
	return rec.Code
}

// spreadSlash64 is the i-th /64 of 2001:db8:<net>::/48 when eight /64s are taken from each /56 in turn: i 0-7 lie in the
// first /56, 8-15 in the second, and so on.
func spreadSlash64(net, i int) string {
	return fmt.Sprintf("2001:db8:%x:%x::1", net, (i/8)<<8|i%8)
}

func TestAnIPv6QuarantineNamesTheSlash64(t *testing.T) {
	var mu sync.Mutex
	var told []Event
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: func(e Event) {
		mu.Lock()
		told = append(told, e)
		mu.Unlock()
	}})
	// 200 addresses of one /64 ask for a decoy: the first gets it, every other address of the /64 is refused.
	refused := 0
	for i := 0; i < 200; i++ {
		if get(sh, fmt.Sprintf("2001:db8:1:2::%x", i+1), "/.env", nil) == 403 {
			refused++
		}
	}
	if refused != 199 {
		t.Fatalf("200 addresses of one /64: %d refused, want 199", refused)
	}
	if get(sh, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", "/", nil) != 403 {
		t.Error("another address of the quarantined /64 was let through")
	}
	if get(sh, "2001:db8:1:3::1", "/", nil) != 200 {
		t.Error("an address of another /64 was refused")
	}
	if n := sh.Stats().Quarantine.IPs; n != 1 {
		t.Errorf("one /64 holds %d entries, want 1", n)
	}
	// What is told names the client address, not the /64.
	mu.Lock()
	for _, e := range told {
		if e.Type == "quarantine" && e.IP != "2001:db8:1:2::1" {
			t.Errorf("the event names %q, want the client address", e.IP)
		}
	}
	mu.Unlock()
	// Lifting the quarantine of one address lifts the /64.
	other, _ := parseIP("2001:db8:1:2::77")
	sh.unquarantineAddr(other)
	if get(sh, "2001:db8:1:2::1", "/", nil) != 200 || sh.heldLocally(other) {
		t.Error("the /64 is still quarantined after one of its addresses was released")
	}

	// Where the /48 is not quarantined as a whole (QuarantineWiden "56" or "off"), at most 64 quarantined /64s per /48:
	// the 65th is not quarantined. Eight /64s in each of eight /56s, so that no /56 is quarantined as a whole either.
	for _, widen := range []string{"", "56", "off"} {
		capped := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: widen})
		for i := 0; i < 64; i++ {
			get(capped, spreadSlash64(5, i), "/.env", nil)
		}
		if get(capped, spreadSlash64(5, 63), "/", nil) != 403 {
			t.Errorf("%s: control: one of the 64 quarantined /64s was let through", widen)
		}
		fresh := spreadSlash64(5, 64)
		get(capped, fresh, "/.env", nil)
		if get(capped, fresh, "/", nil) != 200 {
			t.Errorf("%s: a 65th /64 of one /48 was quarantined", widen)
		}
		if n := capped.Stats().QuarantineWide; n.Slash56 != 0 || n.Slash48 != 0 {
			t.Errorf("%s: %d /56s and %d /48s are quarantined as a whole", widen, n.Slash56, n.Slash48)
		}
	}
	if get(sh, "2001:db8:6:1::1", "/.env", nil); get(sh, "2001:db8:6:1::2", "/", nil) != 403 {
		t.Error("a /64 of another /48 was not quarantined")
	}

	// NAT64 and Teredo addresses, and anything outside 2000::/3, are named one by one as before.
	for _, pair := range [][2]string{{"64:ff9b::c633:6401", "64:ff9b::c633:6402"}, {"2001:0:1234::1", "2001:0:1234::2"}, {"4000::1", "4000::2"}} {
		get(sh, pair[0], "/.env", nil)
		if get(sh, pair[0], "/", nil) != 403 {
			t.Errorf("%s was not quarantined", pair[0])
		}
		if get(sh, pair[1], "/", nil) != 200 {
			t.Errorf("%s was refused for what %s did", pair[1], pair[0])
		}
	}
	// IPv4 is named one by one, and so is an IPv4 address written as IPv6.
	get(sh, "198.51.100.1", "/.env", nil)
	if get(sh, "198.51.100.1", "/", nil) != 403 || get(sh, "198.51.100.2", "/", nil) != 200 || get(sh, "::ffff:198.51.100.1", "/", nil) != 403 {
		t.Error("IPv4 quarantine changed")
	}
	// Protected addresses are never quarantined.
	for _, a := range []string{"fd00::1", "fe80::1", "::1", "10.1.2.3"} {
		get(sh, a, "/.env", nil)
		if get(sh, a, "/", nil) != 200 {
			t.Errorf("%s was quarantined", a)
		}
	}
	// A block list of the rule server is matched as sent: one address is one address.
	cl := compile(listsDoc{IP: []string{"2001:db8:9:9::5"}}, false)
	if !cl.block.has(netip.MustParseAddr("2001:db8:9:9::5")) || cl.block.has(netip.MustParseAddr("2001:db8:9:9::6")) {
		t.Error("a block list address was widened or lost")
	}
}

func TestAnIPv6QuarantineNarrowedToAForwardedClientOrAUserAgentNamesTheSlash64(t *testing.T) {
	// An undeclared proxy: the quarantine names the proxy address together with the forwarded client.
	sh := NewWithOptions(Options{Seed: quarantineTestSeed})
	xff := func(v string) map[string]string { return map[string]string{"X-Forwarded-For": v} }
	get(sh, "10.0.0.1", "/.env", xff("2001:db8:7:7::1, 203.0.113.5"))
	if get(sh, "10.0.0.1", "/", xff("2001:db8:7:7::2, 203.0.113.5")) != 403 {
		t.Error("another address of the forwarded client's /64 was let through")
	}
	if get(sh, "10.0.0.1", "/", xff("2001:db8:7:8::1, 203.0.113.5")) != 200 || get(sh, "10.0.0.1", "/", xff("192.0.2.4, 203.0.113.5")) != 200 {
		t.Error("another client behind the same address was refused")
	}
	// Narrowed to a User-Agent.
	ua := func(v string) map[string]string { return map[string]string{"User-Agent": v} }
	su := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineScope: "ip+ua"})
	get(su, "2001:db8:a:b::1", "/.env", ua("probe/1"))
	if get(su, "2001:db8:a:b::2", "/", ua("probe/1")) != 403 {
		t.Error("the same User-Agent from another address of the /64 was let through")
	}
	if get(su, "2001:db8:a:b::2", "/", ua("browser/2")) != 200 || get(su, "2001:db8:a:c::1", "/", ua("probe/1")) != 200 {
		t.Error("another User-Agent, or another /64, was refused")
	}
}

// The count of a network holds the quarantines that are still running. One that has run out makes room again, also
// when its address never comes back.
func TestTheQuarantineCountOfANetworkHoldsLiveEntriesOnly(t *testing.T) {
	for _, c := range []struct {
		name, widen string
		addr        func(i int) string
		fresh, late string
	}{
		{"/24", "", func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }, "198.51.100.200", "198.51.100.201"},
		// Eight /64s in each of eight /56s; the 65th and the late one lie in /56s of their own.
		{"/48", "56", func(i int) string { return spreadSlash64(5, i-1) }, spreadSlash64(5, 64), spreadSlash64(5, 72)},
	} {
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: c.widen})
		for i := 1; i <= 64; i++ {
			get(sh, c.addr(i), "/.env", nil)
		}
		// Control: while the 64 are live, the 65th is not quarantined.
		get(sh, c.fresh, "/.env", nil)
		if get(sh, c.fresh, "/", nil) != 200 {
			t.Fatalf("%s: a 65th address was quarantined while 64 were live", c.name)
		}
		// Time passes: every quarantine has run out, and none of the 64 addresses is seen again.
		sh.mu.Lock()
		past := time.Now().Add(-time.Second)
		for k := range sh.quarantine {
			sh.quarantine[k] = past
		}
		sh.qSwept = time.Now().Add(-2 * time.Second)
		sh.mu.Unlock()
		get(sh, c.late, "/.env", nil)
		if get(sh, c.late, "/", nil) != 403 {
			t.Fatalf("%s: a new address was not quarantined although the 64 earlier quarantines had run out", c.name)
		}
		sh.mu.Lock()
		entries, counted, counted56 := len(sh.quarantine), 0, 0
		for _, n := range sh.qSub {
			counted += n
		}
		for _, n := range sh.qSub56 {
			counted56 += n
		}
		sh.mu.Unlock()
		want56 := 0
		if c.name == "/48" {
			want56 = 1
		}
		if entries != 1 || counted != 1 || counted56 != want56 {
			t.Errorf("%s: %d entries, %d counted per network, %d per /56; want 1, 1 and %d", c.name, entries, counted, counted56, want56)
		}
	}
	// The sweep runs at most once a second: a second full network within the same second is refused without one.
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
	for i := 1; i <= 64; i++ {
		get(sh, fmt.Sprintf("198.51.100.%d", i), "/.env", nil)
	}
	get(sh, "198.51.100.200", "/.env", nil) // refused by the count: this sweeps
	sh.mu.Lock()
	swept := sh.qSwept
	past := time.Now().Add(-time.Second)
	for k := range sh.quarantine {
		sh.quarantine[k] = past
	}
	sh.mu.Unlock()
	if swept.IsZero() {
		t.Fatal("a full network did not start a sweep")
	}
	get(sh, "198.51.100.201", "/.env", nil)
	sh.mu.Lock()
	again := sh.qSwept
	sh.mu.Unlock()
	if !again.Equal(swept) && again.Sub(swept) < time.Second {
		t.Errorf("swept twice within a second: %v", again.Sub(swept))
	}
}

func TestAnExemptPrefixNeverExemptsAPathThatIsNotSettled(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, AllowPaths: []string{"/health"}})
	get(sh, "198.51.100.7", "/.env", nil)
	if get(sh, "198.51.100.7", "/", nil) != 403 {
		t.Fatal("the address is not quarantined")
	}
	for _, p := range []string{"/health", "/health/ok", "/health/a;b", "/health/v1.2/x", "/health/.well-known", "/health/" + strings.Repeat("a", 2048-len("/health/"))} {
		if get(sh, "198.51.100.7", p, nil) != 200 {
			t.Errorf("%.40q is no longer exempt", p)
		}
	}
	for _, p := range []string{
		"/health/" + strings.Repeat("a", 2048) + "/../../admin", // longer than the engine looks at
		"/health/" + strings.Repeat("a", 2048-len("/health/")) + "x",
		"/health/..;/admin", "/health/.;x/admin", "/health/..;", "/health/.;",
		"/health/\x00", "/health/a\x1fb", "/health/a\x7f", "/health/a\tb", "/health/a\nb",
		"/health/%00", "/health/%1f", "/health/%1F", "/health/%7f", "/health/%7F", "/health/%0a",
		"/health/../admin", "/health/%2e%2e/admin", "/health//admin", `/health\admin`,
	} {
		if get(sh, "198.51.100.7", p, nil) != 403 {
			t.Errorf("%.40q was exempt", p)
		}
	}
}

func TestASpentCanaryBudgetDoesNotMakeABarePrefixACanary(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
	stuffed := ""
	for i := 0; i < 8; i++ {
		stuffed += fmt.Sprintf("c%d=%s_%032x; ", i, sh.pfx, i+1)
	}
	bare := "live-" + strings.Repeat("A", 30) + sh.pfx + "ZZZZ" // the four characters of the prefix, no canary
	// The order in which the headers of a request are looked at is not fixed, so every case is tried from many addresses.
	for i := 0; i < 40; i++ {
		peer := fmt.Sprintf("45.9.10.%d", i+1)
		if c := get(sh, peer, "/api/x", map[string]string{"Cookie": stuffed, "Authorization": "Bearer xx" + sh.pfx + "yy" + strings.Repeat("b", 40)}); c != 200 {
			t.Fatalf("look-alikes in a cookie and a credential that only contains the prefix: %d", c)
		}
		if c := get(sh, peer, "/api/x", map[string]string{"Cookie": stuffed, "X-Api-Key": bare}); c != 200 {
			t.Fatalf("look-alikes in a cookie and an API key that only contains the prefix: %d", c)
		}
		if c := get(sh, peer, "/shop/"+sh.pfx+"-sale/"+strings.Repeat("p", 40), map[string]string{"Cookie": stuffed}); c != 200 {
			t.Fatalf("look-alikes in a cookie and a path that contains the prefix: %d", c)
		}
		if get(sh, peer, "/", nil) != 200 {
			t.Fatalf("%s was quarantined", peer)
		}
	}
	// Look-alikes do not hide a real canary in a credential header: refused and quarantined, as before.
	real := sh.MintCanary("203.0.113.50", "env")
	for i := 0; i < 40; i++ {
		peer := fmt.Sprintf("45.9.11.%d", i+1)
		if c := get(sh, peer, "/api/x", map[string]string{"Cookie": stuffed, "X-Api-Key": real}); c != 403 {
			t.Fatalf("look-alikes in a cookie and a real canary in a credential header: %d", c)
		}
		if get(sh, peer, "/", nil) != 403 {
			t.Fatalf("%s was not quarantined", peer)
		}
	}
	// The value whose scan spends the budget still counts (a cookie: reported, nobody refused).
	if c := get(sh, "45.9.12.1", "/", map[string]string{"Cookie": stuffed}); c != 200 {
		t.Errorf("look-alikes in a cookie alone: %d", c)
	}
	if n := sh.Stats().CanarySeen; n < 1 {
		t.Errorf("the look-alikes were not reported: %d", n)
	}
	// Control: the same key without the cookie.
	if c := get(sh, "45.9.12.2", "/api/x", map[string]string{"X-Api-Key": bare}); c != 200 {
		t.Errorf("an API key that contains the prefix: %d", c)
	}
	if !sh.canaryShaped("x "+sh.pfx+"_"+strings.Repeat("0", 32)) || sh.canaryShaped("x "+sh.pfx+"_"+strings.Repeat("0", 31)) || sh.canaryShaped(sh.pfx+sh.pfx+"_zz") {
		t.Error("canaryShaped")
	}
}

func TestABurstQuarantineDoesNotCountRequestsABrowserAssembled(t *testing.T) {
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, Burst: "quarantine", BurstThreshold: 120})
	try := func(peer string, hdr map[string]string) int {
		rec := httptest.NewRecorder()
		sh.Middleware(notFound).ServeHTTP(rec, mkReq(peer, "/missing.png", "", hdr))
		return rec.Code
	}
	// A page on another site makes a visitor's browser ask for 120 files that do not exist.
	for i := 0; i < 130; i++ {
		if c := try("203.0.113.20", map[string]string{"Sec-Fetch-Site": "cross-site"}); c != 404 {
			t.Fatalf("request %d from a browser: %d", i+1, c)
		}
	}
	if n := sh.Stats().Bursts; n != 1 {
		t.Errorf("the burst was reported %d times, want 1", n)
	}
	if sh.Stats().Quarantine.IPs != 0 {
		t.Error("the visitor was quarantined")
	}
	// The same from a tool: quarantined at the threshold, as before.
	passed := 0
	for i := 0; i < 130; i++ {
		if try("203.0.113.21", nil) == 404 {
			passed++
		}
	}
	if passed != 120 {
		t.Errorf("requests from a tool: %d passed, want 120", passed)
	}
	// Requests a browser assembled do not count towards the quarantine of an address that also sends others.
	for i := 0; i < 100; i++ {
		try("203.0.113.22", map[string]string{"Origin": "https://other.example"})
	}
	for i := 0; i < 119; i++ {
		if c := try("203.0.113.22", nil); c != 404 {
			t.Fatalf("quarantined after %d requests of its own", i+1)
		}
	}
	if try("203.0.113.22", nil); try("203.0.113.22", nil) != 403 {
		t.Error("120 requests of its own did not quarantine the address")
	}
}

func TestTheClientHeaderNeverResolvesToADeclaredProxy(t *testing.T) {
	var mu sync.Mutex
	logs := map[string]int{}
	o := Options{Seed: quarantineTestSeed, ClientIPHeader: "X-Forwarded-For", TrustedProxies: []string{"private", "203.0.113.0/24"}, OnEvent: func(e Event) {
		if e.Type == "log" {
			mu.Lock()
			logs[e.Code]++
			mu.Unlock()
		}
	}}
	sh := NewWithOptions(o)
	// client 198.51.100.9 -> CDN edge 203.0.113.5 -> load balancer 10.0.0.2 -> application
	via := func(client string) map[string]string {
		return map[string]string{"X-Forwarded-For": client + ", 203.0.113.5"}
	}
	ip, scope := sh.ResolveClient(mkReq("10.0.0.2", "/", "", via("198.51.100.9")))
	if ip.String() != "198.51.100.9" || scope.IsValid() {
		t.Fatalf("resolved to %v (scope %v), want the client", ip, scope)
	}
	get(sh, "10.0.0.2", "/.env", via("198.51.100.9"))
	if get(sh, "10.0.0.2", "/", via("192.0.2.44")) != 200 {
		t.Error("a second visitor through the same edge was refused")
	}
	if get(sh, "10.0.0.2", "/", via("198.51.100.9")) != 403 {
		t.Error("the client that asked for the decoy was not quarantined")
	}
	// Only the declared ranges are passed over: a private value in the header is taken as it is, as before.
	ip, _ = sh.ResolveClient(mkReq("10.0.0.2", "/", "", map[string]string{"X-Forwarded-For": "198.51.100.9, 10.0.0.7, 203.0.113.5"}))
	if ip.String() != "10.0.0.7" {
		t.Errorf("with a private value in the header: %v", ip)
	}
	// A header that names proxies only counts as absent.
	plain := NewWithOptions(Options{Seed: quarantineTestSeed, TrustedProxies: []string{"private", "203.0.113.0/24"}})
	r := mkReq("10.0.0.2", "/", "", map[string]string{"X-Forwarded-For": "203.0.113.9, 203.0.113.5"})
	got, _ := sh.ResolveClient(r)
	want, _ := plain.ResolveClient(r)
	if got != want {
		t.Errorf("a header of proxies only resolved to %v; without the header named it is %v", got, want)
	}
	mu.Lock()
	if logs["header_proxy"] != 1 {
		t.Errorf("said %d times that the header held a proxy address, want once", logs["header_proxy"])
	}
	mu.Unlock()
	// A header of its own that holds the client alone is read as before.
	cf := NewWithOptions(Options{Seed: quarantineTestSeed, ClientIPHeader: "CF-Connecting-IP", TrustedProxies: []string{"private", "203.0.113.0/24"}})
	ip, _ = cf.ResolveClient(mkReq("10.0.0.2", "/", "", map[string]string{"CF-Connecting-IP": "198.51.100.9", "X-Forwarded-For": "198.51.100.9, 203.0.113.5"}))
	if ip.String() != "198.51.100.9" {
		t.Errorf("a client header of its own: %v", ip)
	}
	// Without declared ranges nothing changes: the last value is taken.
	bare := NewWithOptions(Options{Seed: quarantineTestSeed, ClientIPHeader: "X-Real-Ip"})
	ip, _ = bare.ResolveClient(mkReq("10.0.0.2", "/", "", map[string]string{"X-Real-Ip": "198.51.100.9, 203.0.113.5"}))
	if ip.String() != "203.0.113.5" {
		t.Errorf("without declared ranges: %v, want the last value", ip)
	}
}

func TestAFloodOfDecoyReportsLeavesRoomForTheReportOfAReturnedCanary(t *testing.T) {
	sh, _, _ := cloudShield(Options{Seed: quarantineTestSeed, NoTrustProxy: true}, listsOK)
	if !sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	for i := 0; i < 40; i++ {
		get(sh, fmt.Sprintf("45.9.%d.7", i+1), "/.env", nil)
	}
	decoys := len(sh.events)
	if decoys != 20-evReserve {
		t.Errorf("40 decoy hits queued %d reports, want %d", decoys, 20-evReserve)
	}
	if c := get(sh, "45.8.1.1", "/api/x", map[string]string{"X-Api-Key": sh.MintCanary("45.9.1.7", "env")}); c != 403 {
		t.Fatalf("a returned canary: %d", c)
	}
	found := false
	for len(sh.events) > 0 {
		if ev := <-sh.events; ev.kind == "canary_trip" {
			found = true
		}
	}
	if !found {
		t.Error("the report of the returned canary was dropped")
	}
	// The reserve is for those reports only, and it is not without end.
	for i := 0; i < 40; i++ {
		get(sh, fmt.Sprintf("45.7.%d.1", i+1), "/api/x", map[string]string{"X-Api-Key": sh.MintCanary("45.9.1.7", "env")})
	}
	if n := len(sh.events); n > evReserve {
		t.Errorf("40 returned canaries after the flood queued %d reports, want at most %d", n, evReserve)
	}
}

func TestThePathOfAnEventHoldsNoControlCharacters(t *testing.T) {
	var mu sync.Mutex
	var told []Event
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, IsProtected: func(r *http.Request) bool { return r.Header.Get("X-Staff") != "" }, OnEvent: func(e Event) {
		mu.Lock()
		told = append(told, e)
		mu.Unlock()
	}})
	canary := sh.MintCanary("203.0.113.50", "env")
	path := "/a\x00b\x1b[31m\r\n\x7f/" + canary
	if c := get(sh, "45.9.13.1", path, nil); c != 403 {
		t.Fatalf("a canary in the path: %d", c)
	}
	get(sh, "45.9.13.2", path, map[string]string{"X-Staff": "1"})
	want := "/a?b?[31m???/" + canary
	mu.Lock()
	defer mu.Unlock()
	seen := map[string]bool{}
	for _, e := range told {
		if e.Type != "canary_seen" && e.Type != "protected_hit" {
			continue
		}
		seen[e.Type] = true
		if e.Path != want {
			t.Errorf("%s: path %q, want %q", e.Type, e.Path, want)
		}
	}
	if !seen["canary_seen"] || !seen["protected_hit"] {
		t.Fatalf("events: %v", seen)
	}
	recent := sh.Stats().Recent
	if len(recent) == 0 {
		t.Fatal("nothing recent")
	}
	for _, d := range recent {
		if d.Path != want {
			t.Errorf("recent: path %q, want %q", d.Path, want)
		}
	}
	if plainPath("/ordinary/path?é") != "/ordinary/path?é" {
		t.Error("a path without control characters was changed")
	}
}

func TestASingleIPv6AddressOfABlockListLiesInGlobalUnicastSpace(t *testing.T) {
	cl := compile(listsDoc{IP: []string{"64:ff9b::a00:1", "4000::1", "::2", "100::1", "2002:a00:1::1", "2001:db8::1", "198.51.100.9", "::ffff:198.51.100.10"},
		CIDR: []string{"64:ff9b::/96", "4000::/48", "2002:a00::/48"}}, false)
	for a, want := range map[string]bool{"64:ff9b::a00:1": false, "4000::1": false, "::2": false, "100::1": false,
		"2002:a00:1::1": true, "2001:db8::1": true, "198.51.100.9": true, "198.51.100.10": true, "2002:a00::9": true, "4000::2": false} {
		if got := cl.block.has(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: blocked=%v, want %v", a, got, want)
		}
	}
}

func TestMaskIPsAlsoMasksTheAddressInTheNoteAboutAnUndeclaredProxy(t *testing.T) {
	for _, mask := range []bool{true, false} {
		var mu sync.Mutex
		var lines []string
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, MaskIPs: mask, OnEvent: func(e Event) {
			if e.Type == "log" {
				mu.Lock()
				lines = append(lines, e.Code+" "+e.Message)
				mu.Unlock()
			}
		}})
		for _, c := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
			get(sh, "203.0.113.77", "/", map[string]string{"X-Forwarded-For": c})
		}
		mu.Lock()
		note := ""
		for _, l := range lines {
			if strings.HasPrefix(l, "untrusted_proxy ") {
				note = l
			}
		}
		mu.Unlock()
		if note == "" {
			t.Fatal("no note about the undeclared proxy")
		}
		if full := strings.Contains(note, "203.0.113.77"); full == mask {
			t.Errorf("MaskIPs=%v: %s", mask, cut(note, 60))
		}
		if mask && !strings.Contains(note, "203.0.113.x") {
			t.Errorf("the masked address is missing: %s", cut(note, 60))
		}
	}
}

func TestCallbackHostWithAnEmptySuffixFindsNothingAndDoesNotPanic(t *testing.T) {
	for _, in := range [][2]string{{"", ""}, {"/", ""}, {"/a", "b"}, {"/x.oast.fun/a", "q=1"}} {
		if h, k := CallbackHost(in[0], in[1], []string{""}); h != "" || k != "" {
			t.Errorf("%q: %q %q", in, h, k)
		}
	}
	// Control: an empty suffix beside a real one does not hide it.
	if h, k := CallbackHost("/a", "u=http://abc.oast.fun/x", []string{"", ".oast.fun"}); h != "abc.oast.fun" || k != "oast" {
		t.Errorf("%q %q", h, k)
	}
}
