package redmeshield

// A client that holds more than a /64 (eight quarantined /64s of one /56 quarantine the /56, 64 of one /48 quarantine
// the /48), and a declared proxy that is never quarantined. No network and no socket: every request is handed to the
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

// wideAddr is an address of 2001:db8:<net>::/48: the /64 whose last byte is lo inside the /56 whose first byte is hi
// (the fourth group is hi<<8|lo), with host part h.
func wideAddr(net, hi, lo, h int) string {
	return fmt.Sprintf("2001:db8:%x:%x::%x", net, hi<<8|lo, h)
}

// getBody sends one request through the middleware and returns the status code and the body.
func getBody(sh *Shield, peer, path string, hdr map[string]string) (int, string) {
	rec := httptest.NewRecorder()
	sh.Middleware(okApp()).ServeHTTP(rec, mkReq(peer, path, "", hdr))
	return rec.Code, rec.Body.String()
}

// toldEvents keeps what a Shield tells to OnEvent.
type toldEvents struct {
	mu sync.Mutex
	ev []Event
}

func (l *toldEvents) add(e Event) {
	l.mu.Lock()
	l.ev = append(l.ev, e)
	l.mu.Unlock()
}

func (l *toldEvents) all() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.ev...)
}

func (l *toldEvents) count(typ, code string) int {
	n := 0
	for _, e := range l.all() {
		if e.Type == typ && e.Code == code {
			n++
		}
	}
	return n
}

// wideEntries are the networks that are quarantined as a whole, with the moment each runs out.
func wideEntries(sh *Shield) map[string]time.Time {
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	out := map[string]time.Time{}
	for p, exp := range sh.qWide {
		out[p.String()] = exp
	}
	return out
}

// checkCounts compares the counts per network with what the table holds: one for every /64 entry of an IPv6 /56 and /48,
// and for every IPv4 entry of a /24.
func checkCounts(t *testing.T, sh *Shield) {
	t.Helper()
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	n48, n56 := map[netip.Prefix]int{}, map[netip.Prefix]int{}
	for k := range sh.quarantine {
		if sub, ok := qSubnet(k); ok {
			n48[sub]++
		}
		if p56, _, ok := qWideNames(k); ok {
			n56[p56]++
		}
	}
	for p, n := range n48 {
		if sh.qSub[p] != n {
			t.Errorf("%v: counted %d, the table holds %d", p, sh.qSub[p], n)
		}
	}
	for p, n := range sh.qSub {
		if n48[p] != n {
			t.Errorf("%v: counted %d, the table holds %d", p, n, n48[p])
		}
	}
	for p, n := range n56 {
		if sh.qSub56[p] != n {
			t.Errorf("%v: counted %d, the table holds %d", p, sh.qSub56[p], n)
		}
	}
	for p, n := range sh.qSub56 {
		if n56[p] != n {
			t.Errorf("%v: counted %d, the table holds %d", p, n, n56[p])
		}
	}
}

func TestEightQuarantinedSlash64sOfASlash56QuarantineTheWholeSlash56(t *testing.T) {
	var ev toldEvents
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: ev.add})
	// Eight /64s of 2001:db8:1:200::/56 each take a decoy; each is refused afterwards.
	for lo := 0; lo < 8; lo++ {
		a := wideAddr(1, 2, lo, 1)
		if c, body := getBody(sh, a, "/.env", nil); c != 200 || body == "" {
			t.Fatalf("%s: the decoy was answered with %d and %d bytes", a, c, len(body))
		}
		if get(sh, a, "/", nil) != 403 {
			t.Fatalf("%s was not refused after it took a decoy", a)
		}
	}
	if st := sh.Stats(); st.Quarantine.IPs != 8 || st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 {
		t.Fatalf("after eight /64s: %d entries, wide %+v", st.Quarantine.IPs, st.QuarantineWide)
	}
	// Control: a /64 of the same /56 that did nothing passes, as long as the /56 is not quarantined as a whole.
	if get(sh, wideAddr(1, 2, 200, 1), "/", nil) != 200 {
		t.Error("control: a /64 that did nothing was refused")
	}
	// The ninth /64 of the /56 takes a decoy and is answered with it.
	ninth := wideAddr(1, 2, 8, 1)
	if c, body := getBody(sh, ninth, "/.env", nil); c != 200 || body == "" {
		t.Fatalf("the ninth /64: the decoy was answered with %d and %d bytes", c, len(body))
	}
	st := sh.Stats()
	if st.QuarantineWide.Slash56 != 1 || st.QuarantineWide.Slash48 != 0 || st.Quarantine.IPs != 8 {
		t.Errorf("after the ninth /64: %d entries, wide %+v", st.Quarantine.IPs, st.QuarantineWide)
	}
	if _, ok := wideEntries(sh)["2001:db8:1:200::/56"]; !ok {
		t.Errorf("the /56 is not named as 2001:db8:1:200::/56: %v", wideEntries(sh))
	}
	// Every other address of the /56 is refused: the ninth /64, the earlier ones, and /64s never seen.
	for _, a := range []string{ninth, wideAddr(1, 2, 8, 0x55), wideAddr(1, 2, 0, 2), wideAddr(1, 2, 7, 3), wideAddr(1, 2, 100, 1), wideAddr(1, 2, 200, 1), wideAddr(1, 2, 255, 0xffff)} {
		if get(sh, a, "/", nil) != 403 {
			t.Errorf("%s, inside the quarantined /56, was let through", a)
		}
	}
	// Control: the other /56s of the /48, and another /48, pass.
	for _, a := range []string{wideAddr(1, 3, 0, 1), wideAddr(1, 1, 255, 1), wideAddr(1, 0, 0, 1), wideAddr(2, 2, 0, 1), "2001:db9:1:200::1"} {
		if get(sh, a, "/", nil) != 200 {
			t.Errorf("%s, outside the quarantined /56, was refused", a)
		}
	}
	if !sh.heldLocally(netip.MustParseAddr(wideAddr(1, 2, 150, 1))) || sh.heldLocally(netip.MustParseAddr(wideAddr(1, 3, 0, 1))) {
		t.Error("an address inside the quarantined /56 is not held locally, or one outside it is")
	}
	checkCounts(t, sh)
	// What is told names the client address, never a network; the log line says which step and names no address.
	for _, e := range ev.all() {
		if e.Type == "quarantine" && strings.Contains(e.IP, "/") {
			t.Errorf("an event names a network: %q", e.IP)
		}
		if e.Type == "log" && e.Code == "quarantine_widened" && (e.Level != "warn" || strings.Contains(e.Message, "2001") || !strings.Contains(e.Message, "/56")) {
			t.Errorf("the log line: %s %q", e.Level, e.Message)
		}
	}
	var last Event
	for _, e := range ev.all() {
		if e.Type == "quarantine" {
			last = e
		}
	}
	if last.IP != ninth {
		t.Errorf("the quarantine of the ninth /64 is told for %q, want the client address %q", last.IP, ninth)
	}
	if n := ev.count("log", "quarantine_widened"); n != 1 {
		t.Errorf("said %d times that a /56 was quarantined, want once", n)
	}
}

func TestSixtyFourSlash64sOfASlash48QuarantineTheWholeSlash48WhenWidenIs48(t *testing.T) {
	var ev toldEvents
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: "48", OnEvent: ev.add})
	// Eight /64s in each of eight /56s: no /56 holds more than eight.
	for i := 0; i < 64; i++ {
		a := spreadSlash64(3, i)
		if c, body := getBody(sh, a, "/.env", nil); c != 200 || body == "" {
			t.Fatalf("%s: the decoy was answered with %d", a, c)
		}
		if get(sh, a, "/", nil) != 403 {
			t.Fatalf("%s was not refused after it took a decoy", a)
		}
	}
	if st := sh.Stats(); st.Quarantine.IPs != 64 || st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 {
		t.Fatalf("after 64 /64s: %d entries, wide %+v", st.Quarantine.IPs, st.QuarantineWide)
	}
	// The next fresh /64 of the /48 takes a decoy and is answered with it.
	fresh := spreadSlash64(3, 64)
	if c, body := getBody(sh, fresh, "/.env", nil); c != 200 || body == "" {
		t.Fatalf("the 65th /64: the decoy was answered with %d and %d bytes", c, len(body))
	}
	if st := sh.Stats(); st.QuarantineWide.Slash48 != 1 || st.QuarantineWide.Slash56 != 0 || st.Quarantine.IPs != 64 {
		t.Errorf("after the 65th /64: %d entries, wide %+v", st.Quarantine.IPs, st.QuarantineWide)
	}
	if _, ok := wideEntries(sh)["2001:db8:3::/48"]; !ok {
		t.Errorf("the /48 is not named as 2001:db8:3::/48: %v", wideEntries(sh))
	}
	// Any address of the /48 is refused, also where nothing was ever seen; another /48 passes.
	for _, a := range []string{fresh, spreadSlash64(3, 0), wideAddr(3, 0x40, 0, 1), wideAddr(3, 0xff, 0xff, 0xabcd), "2001:db8:3::1", "2001:db8:3:ffff:1:2:3:4"} {
		if get(sh, a, "/", nil) != 403 {
			t.Errorf("%s, inside the quarantined /48, was let through", a)
		}
	}
	for _, a := range []string{"2001:db8:4::1", "2001:db8:2:1::1", "2001:db8:30::1", "2001:db9:3::1"} {
		if get(sh, a, "/", nil) != 200 {
			t.Errorf("%s, outside the quarantined /48, was refused", a)
		}
	}
	if n := ev.count("log", "quarantine_widened"); n != 1 {
		t.Errorf("said %d times that a /48 was quarantined, want once", n)
	}
	for _, e := range ev.all() {
		if e.Type == "log" && e.Code == "quarantine_widened" && (strings.Contains(e.Message, "2001") || !strings.Contains(e.Message, "/48")) {
			t.Errorf("the log line: %q", e.Message)
		}
	}
	// IPv4 is as before: the 65th address of a /24 is not quarantined.
	for i := 1; i <= 64; i++ {
		get(sh, fmt.Sprintf("198.51.100.%d", i), "/.env", nil)
	}
	get(sh, "198.51.100.200", "/.env", nil)
	if get(sh, "198.51.100.200", "/", nil) != 200 || get(sh, "198.51.100.1", "/", nil) != 403 {
		t.Error("the quarantine of a /24 changed")
	}
}

func TestQuarantineWidenSwitchesTheStepsOff(t *testing.T) {
	type result struct{ ninthOf56, fresh48, wide56, wide48 bool }
	run := func(sh *Shield) (r result) {
		// Nine /64s in one /56: is the ninth quarantined with the whole /56?
		for lo := 0; lo < 9; lo++ {
			get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
		}
		r.ninthOf56 = get(sh, wideAddr(1, 2, 9, 1), "/", nil) == 403 // a /64 that did nothing
		// 64 /64s in another /48, eight to a /56, then the next one in a /56 of its own.
		for i := 0; i < 64; i++ {
			get(sh, spreadSlash64(3, i), "/.env", nil)
		}
		get(sh, spreadSlash64(3, 64), "/.env", nil)
		r.fresh48 = get(sh, spreadSlash64(3, 65), "/", nil) == 403
		st := sh.Stats()
		r.wide56, r.wide48 = st.QuarantineWide.Slash56 > 0, st.QuarantineWide.Slash48 > 0
		return r
	}
	for _, c := range []struct {
		widen string
		want  result
	}{
		{"", result{true, false, true, false}},
		{"48", result{true, true, true, true}},
		{"56", result{true, false, true, false}},
		{"off", result{false, false, false, false}},
		{" OFF ", result{false, false, false, false}},
	} {
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: c.widen})
		if got := run(sh); got != c.want {
			t.Errorf("QuarantineWiden %q: %+v, want %+v", c.widen, got, c.want)
		}
	}
	// With "off" the 65th /64 of a /48 that lies in one /56 is not quarantined, and the earlier ones are quarantined one by one.
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: "off"})
	for lo := 0; lo < 64; lo++ {
		get(sh, wideAddr(7, 0, lo, 1), "/.env", nil)
	}
	if get(sh, wideAddr(7, 0, 63, 2), "/", nil) != 403 || get(sh, wideAddr(7, 0, 64, 1), "/", nil) != 200 {
		t.Error("with \"off\" the /64s are not quarantined one by one")
	}
	get(sh, wideAddr(7, 0, 64, 1), "/.env", nil)
	if get(sh, wideAddr(7, 0, 64, 1), "/", nil) != 200 {
		t.Error("with \"off\" the 65th /64 of a /48 was quarantined")
	}
}

// One decoy request from each of 65 /56s of one /48: by default the rest of that /48 is left alone.
func TestOneHitFromEachOf65Slash56sLeavesTheRestOfTheSlash48AloneUnlessWidenIs48(t *testing.T) {
	run := func(widen string) (sh *Shield, other, hit int) {
		sh = NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: widen})
		for hi := 0; hi < 65; hi++ {
			if c := get(sh, wideAddr(7, hi, 1, 1), "/.env", nil); c != 200 {
				t.Fatalf("widen %q: decoy %d answered with %d", widen, hi, c)
			}
		}
		return sh, get(sh, wideAddr(7, 200, 9, 5), "/", nil), get(sh, wideAddr(7, 3, 1, 7), "/", nil)
	}
	for _, widen := range []string{"", "56"} {
		sh, other, hit := run(widen)
		if other != 200 || hit != 403 {
			t.Errorf("widen %q: an address of the /48 that took no decoy got %d (want 200), a /64 that did got %d (want 403)", widen, other, hit)
		}
		if st := sh.Stats(); st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 {
			t.Errorf("widen %q: wide quarantines %+v, want none", widen, st.QuarantineWide)
		}
	}
	sh, other, _ := run("48")
	if st := sh.Stats(); other != 403 || st.QuarantineWide.Slash48 != 1 {
		t.Errorf("widen \"48\": an address of the /48 got %d (want 403), wide quarantines %+v", other, st.QuarantineWide)
	}
}

func TestQuarantineWidenIsReadFromTheEnvironment(t *testing.T) {
	for _, c := range []struct {
		env  string
		want bool // is the /56 quarantined as a whole after nine /64s
	}{{"", true}, {"48", true}, {"56", true}, {"off", false}, {"OFF", false}} {
		t.Setenv("REDME_SHIELD_QUARANTINE_WIDEN", c.env)
		o := optionsFromEnv("", "", "")
		if o.QuarantineWiden != c.env {
			t.Fatalf("%q: read as %q", c.env, o.QuarantineWiden)
		}
		o.Seed, o.NoTrustProxy = quarantineTestSeed, true
		sh := NewWithOptions(o)
		for lo := 0; lo < 9; lo++ {
			get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
		}
		if got := get(sh, wideAddr(1, 2, 100, 1), "/", nil) == 403; got != c.want {
			t.Errorf("REDME_SHIELD_QUARANTINE_WIDEN=%q: /56 quarantined as a whole: %v, want %v", c.env, got, c.want)
		}
	}
	// An unknown value means the default, and is said once.
	var ev toldEvents
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: "wide", OnEvent: ev.add})
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	if get(sh, wideAddr(1, 2, 100, 1), "/", nil) != 403 {
		t.Error("an unknown value did not give the default")
	}
	if n := ev.count("log", "bad_quarantine_widen"); n != 1 {
		t.Errorf("an unknown value was said %d times, want once", n)
	}
	if n := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: ev.add}); n == nil || ev.count("log", "bad_quarantine_widen") != 1 {
		t.Error("the default said that a value was unknown")
	}
}

func TestAWideQuarantineRunsOutAfterItsTimeAndOnlyAHitFromInsideRenewsIt(t *testing.T) {
	var ev toldEvents
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: ev.add})
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	const name = "2001:db8:1:200::/56"
	first, ok := wideEntries(sh)[name]
	if !ok {
		t.Fatalf("no wide quarantine: %v", wideEntries(sh))
	}
	if d := time.Until(first); d < 29*time.Minute || d > 31*time.Minute {
		t.Errorf("the /56 is quarantined for %v, want the quarantine time of 30 minutes", d)
	}
	// Refused requests, also for a decoy path, renew nothing.
	for i := 0; i < 5; i++ {
		get(sh, wideAddr(1, 2, 150+i, 1), "/", nil)
		get(sh, wideAddr(1, 2, 150+i, 1), "/.env", nil)
	}
	if got := wideEntries(sh)[name]; !got.Equal(first) {
		t.Errorf("refused requests changed the end of the quarantine by %v", got.Sub(first))
	}
	quarantines := ev.count("log", "quarantine_widened")
	told := func() (n int) {
		for _, e := range ev.all() {
			if e.Type == "quarantine" {
				n++
			}
		}
		return n
	}
	before := told()
	// A returned canary from an address inside the /56 is a hit that reaches the quarantine: it renews it, and is not a new one.
	canary := sh.MintCanary("203.0.113.50", "env")
	if c := get(sh, wideAddr(1, 2, 180, 7), "/api/x", map[string]string{"X-Api-Key": canary}); c != 403 {
		t.Fatalf("a returned canary from inside the /56: %d", c)
	}
	renewed := wideEntries(sh)[name]
	if !renewed.After(first.Add(20 * time.Minute)) {
		t.Errorf("a hit from inside did not renew the quarantine: %v after the first end", renewed.Sub(first))
	}
	if told() != before || ev.count("log", "quarantine_widened") != quarantines {
		t.Error("a hit from inside a quarantined /56 was told as a new quarantine")
	}
	if n := len(wideEntries(sh)); n != 1 {
		t.Errorf("%d wide quarantines after a renewal, want 1", n)
	}
	// Time passes: the /56 runs out and its range passes again.
	sh.mu.Lock()
	past := time.Now().Add(-time.Second)
	for p := range sh.qWide {
		sh.qWide[p] = past
	}
	sh.qWideEnd = past
	sh.mu.Unlock()
	if get(sh, wideAddr(1, 2, 180, 7), "/", nil) != 200 {
		t.Error("the /56 is still refused after its time ran out")
	}
	if n := len(wideEntries(sh)); n != 0 {
		t.Errorf("%d wide quarantines after they ran out, want none (an entry that ran out is dropped, and the extra lookup with it)", n)
	}
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 {
		t.Errorf("stats count %+v wide quarantines after they ran out", st.QuarantineWide)
	}
	checkCounts(t, sh)
	// An entry that ran out and was not looked at is not counted either, and is replaced by a new one without fuss.
	sh.mu.Lock()
	sh.qWide[netip.MustParsePrefix(name)] = past
	sh.mu.Unlock()
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 0 {
		t.Errorf("an entry that ran out is counted: %+v", st.QuarantineWide)
	}
}

func TestAnAllowedAddressAKnownCrawlerAndAProtectedCallerPassInsideAWideQuarantine(t *testing.T) {
	allowed, crawler := wideAddr(1, 2, 90, 9), wideAddr(1, 2, 91, 9)
	allowed48, crawler48 := wideAddr(3, 0x70, 1, 9), wideAddr(3, 0x71, 1, 9)
	sh := NewWithOptions(Options{
		Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: "48",
		AllowIPs:          []string{allowed, allowed48},
		AllowCrawlerCIDRs: []string{crawler, crawler48},
		IsProtected:       func(r *http.Request) bool { return r.Header.Get("X-Staff") != "" },
	})
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	for i := 0; i < 65; i++ {
		get(sh, spreadSlash64(3, i), "/.env", nil)
	}
	st := sh.Stats()
	if st.QuarantineWide.Slash56 != 1 || st.QuarantineWide.Slash48 != 1 {
		t.Fatalf("wide quarantines: %+v, want one /56 and one /48", st.QuarantineWide)
	}
	for _, c := range []struct{ name, addr string }{{"/56 allowed", allowed}, {"/56 crawler", crawler}, {"/48 allowed", allowed48}, {"/48 crawler", crawler48}} {
		if get(sh, c.addr, "/", nil) != 200 {
			t.Errorf("%s: refused inside a wide quarantine", c.name)
		}
		// Not even a decoy hit from it quarantines anything.
		get(sh, c.addr, "/.env", nil)
		if get(sh, c.addr, "/", nil) != 200 {
			t.Errorf("%s: refused after a decoy hit", c.name)
		}
	}
	// Control: the neighbours in the same networks are refused.
	for _, a := range []string{wideAddr(1, 2, 90, 10), wideAddr(1, 2, 92, 9), wideAddr(3, 0x70, 1, 10), wideAddr(3, 0x72, 1, 9)} {
		if get(sh, a, "/", nil) != 403 {
			t.Errorf("%s was let through", a)
		}
	}
	// A protected caller (the hook says so) passes, from any address inside; the same address without the mark does not.
	for _, a := range []string{wideAddr(1, 2, 100, 1), wideAddr(3, 0x73, 1, 1)} {
		if get(sh, a, "/", map[string]string{"X-Staff": "1"}) != 200 {
			t.Errorf("%s: a protected caller was refused inside a wide quarantine", a)
		}
		if get(sh, a, "/", nil) != 403 {
			t.Errorf("%s: control: the same address without the mark was let through", a)
		}
	}
	// A private address is never quarantined, wide or not.
	if get(sh, "fd00::1", "/", nil) != 200 {
		t.Error("a private address was refused")
	}
}

func TestUnquarantineOfOneAddressInsideAWideQuarantineLiftsIt(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineWiden: "48"})
	// Eight /64s in each of eight /56s, and a ninth in the first /56: that /56 is quarantined as a whole. Then the
	// next /64, in a /56 of its own, quarantines the /48.
	for i := 0; i < 64; i++ {
		get(sh, spreadSlash64(3, i), "/.env", nil)
	}
	get(sh, wideAddr(3, 0, 8, 1), "/.env", nil)
	get(sh, spreadSlash64(3, 64), "/.env", nil)
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 1 || st.QuarantineWide.Slash48 != 1 {
		t.Fatalf("wide quarantines: %+v, want one of each", st.QuarantineWide)
	}
	// Control: an address of another /48 and one of another /48's /56 are untouched by what follows.
	other := wideAddr(9, 2, 0, 1)
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(9, 2, lo, 1), "/.env", nil)
	}
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 2 {
		t.Fatalf("wide quarantines: %+v, want two /56s", st.QuarantineWide)
	}
	// One address inside lifts the /64, the /56 and the /48 that hold it.
	inside, _ := parseIP(wideAddr(3, 0, 40, 5))
	sh.unquarantineAddr(inside)
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 1 || st.QuarantineWide.Slash48 != 0 {
		t.Errorf("wide quarantines after the release: %+v, want one /56 left (the other /48's)", st.QuarantineWide)
	}
	for _, a := range []string{wideAddr(3, 0, 40, 5), wideAddr(3, 0, 41, 1), wideAddr(3, 0, 8, 1), wideAddr(3, 7, 100, 1), wideAddr(3, 0xaa, 0, 1)} {
		if sh.heldLocally(netip.MustParseAddr(a)) {
			t.Errorf("%s is still quarantined after the release", a)
		}
	}
	if get(sh, wideAddr(3, 0x80, 7, 7), "/", nil) != 200 || get(sh, wideAddr(3, 0, 8, 1), "/", nil) != 200 {
		t.Error("the /48 or the /56 is still refused after the release")
	}
	if get(sh, other, "/", nil) != 403 {
		t.Error("another /56 lost its quarantine")
	}
	checkCounts(t, sh)
	// Only the entries of the address itself go: its /64's children (the /64s that were quarantined one by one) stay.
	if get(sh, spreadSlash64(3, 20), "/", nil) != 403 {
		t.Error("a /64 that was quarantined by itself was lifted with the release of a neighbour")
	}
}

func TestOnlyWhatQuarantinesTodayFeedsTheCountsOfAWideQuarantine(t *testing.T) {
	assertNone := func(t *testing.T, sh *Shield, what string) {
		t.Helper()
		sh.mu.RLock()
		entries, counted, counted56, wide := len(sh.quarantine), len(sh.qSub), len(sh.qSub56), len(sh.qWide)
		sh.mu.RUnlock()
		if entries+counted+counted56+wide != 0 {
			t.Errorf("%s: %d entries, %d networks counted, %d /56s counted, %d wide", what, entries, counted, counted56, wide)
		}
		// Control: nothing of the /48 is refused, in any /56.
		for hi := 0; hi < 256; hi += 5 {
			if a := wideAddr(5, hi, 1, 1); get(sh, a, "/", nil) != 200 {
				t.Errorf("%s: %s was refused", what, a)
				break
			}
		}
	}
	browser := map[string]string{"Sec-Fetch-Site": "cross-site"}
	t.Run("a browser-assembled request on a decoy", func(t *testing.T) {
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
		for i := 0; i < 200; i++ {
			a := wideAddr(5, i, i%7, 1) // 200 different /64s, in 200 different /56s of one /48
			if c, body := getBody(sh, a, "/.env", browser); c != 200 || body == "" {
				t.Fatalf("%s: %d", a, c)
			}
		}
		if n := sh.Stats().DecoyBrowser; n != 200 {
			t.Fatalf("%d decoys were given to a browser-assembled request, want 200", n)
		}
		assertNone(t, sh, "browser decoys")
		// Control: the same from tools quarantines, and counts.
		for i := 0; i < 9; i++ {
			get(sh, wideAddr(5, 0xf0, i, 1), "/.env", nil)
		}
		if sh.Stats().QuarantineWide.Slash56 != 1 {
			t.Error("control: nine /64s of one /56 that took a decoy did not quarantine the /56")
		}
	})
	t.Run("a browser-assembled request under burst quarantine", func(t *testing.T) {
		notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, Burst: "quarantine", BurstThreshold: 10})
		for i := 0; i < 200; i++ {
			for n := 0; n < 15; n++ {
				rec := httptest.NewRecorder()
				sh.Middleware(notFound).ServeHTTP(rec, mkReq(wideAddr(5, i, i%7, 1), "/missing.png", "", browser))
			}
		}
		if n := sh.Stats().Bursts; n != 200 {
			t.Fatalf("%d bursts were told, want 200", n)
		}
		assertNone(t, sh, "browser bursts")
		// Control: the same from tools quarantines.
		for i := 0; i < 9; i++ {
			for n := 0; n < 12; n++ {
				rec := httptest.NewRecorder()
				sh.Middleware(notFound).ServeHTTP(rec, mkReq(wideAddr(5, 0xf0, i, 1), "/missing.png", "", nil))
			}
		}
		if sh.Stats().QuarantineWide.Slash56 != 1 {
			t.Error("control: nine /64s of one /56 that made bursts did not quarantine the /56")
		}
	})
	t.Run("an allow-listed address and a known crawler", func(t *testing.T) {
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, AllowIPs: []string{"2001:db8:5::/48"}})
		for i := 0; i < 200; i++ {
			get(sh, wideAddr(5, i, i%7, 1), "/.env", nil)
		}
		assertNone(t, sh, "allow-listed")
		cr := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, AllowCrawlerCIDRs: []string{"2001:db8:5::/48"}})
		for i := 0; i < 200; i++ {
			get(cr, wideAddr(5, i, i%7, 1), "/.env", nil)
		}
		assertNone(t, cr, "crawlers")
	})
	t.Run("a private address", func(t *testing.T) {
		sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
		for i := 0; i < 100; i++ {
			get(sh, fmt.Sprintf("fd00:%x::1", i), "/.env", nil)
			get(sh, fmt.Sprintf("fe80::%x", i+1), "/.env", nil)
		}
		sh.mu.RLock()
		n := len(sh.quarantine) + len(sh.qSub56) + len(sh.qWide)
		sh.mu.RUnlock()
		if n != 0 {
			t.Errorf("private addresses fed the counts: %d", n)
		}
	})
}

func TestOnlyGlobalUnicastSpaceIsWidened(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
	// NAT64, Teredo and space outside 2000::/3 are named one by one, as before: a lot of them quarantine no network.
	for i := 0; i < 80; i++ {
		get(sh, fmt.Sprintf("64:ff9b::c633:%x", 0x6400+i), "/.env", nil)
		get(sh, fmt.Sprintf("2001:0:1234:%x::1", 0x200+i), "/.env", nil)
		get(sh, fmt.Sprintf("4000:0:1:%x::1", 0x200+i), "/.env", nil)
	}
	if n := sh.Stats().QuarantineWide; n.Slash56 != 0 || n.Slash48 != 0 {
		t.Errorf("wide quarantines of space that is not global unicast: %+v", n)
	}
	for _, a := range []string{"64:ff9b::c633:6401", "2001:0:1234:210::1", "4000:0:1:210::1"} {
		if get(sh, a, "/", nil) != 403 {
			t.Errorf("%s was not quarantined by itself", a)
		}
	}
	for _, a := range []string{"64:ff9b::c633:7001", "2001:0:1234:210::2", "4000:0:1:210::2", "4000:0:1:300::1"} {
		if get(sh, a, "/", nil) != 200 {
			t.Errorf("%s was refused for what its neighbour did", a)
		}
	}
	// Control: the same count from global unicast space is a /56.
	for i := 0; i < 9; i++ {
		get(sh, wideAddr(1, 2, i, 1), "/.env", nil)
	}
	if sh.Stats().QuarantineWide.Slash56 != 1 {
		t.Error("control: nine /64s of global unicast space did not quarantine the /56")
	}
}

func TestAQuarantineScopedToAForwardedClientOrAUserAgentIsNotWidened(t *testing.T) {
	// An undeclared proxy: each quarantine names the proxy address together with the forwarded client.
	sh := NewWithOptions(Options{Seed: quarantineTestSeed})
	for lo := 0; lo < 12; lo++ {
		hdr := map[string]string{"X-Forwarded-For": wideAddr(7, 7, lo, 1) + ", 203.0.113.5"}
		get(sh, "10.0.0.1", "/.env", hdr)
		if get(sh, "10.0.0.1", "/", hdr) != 403 {
			t.Fatalf("the forwarded client of /64 %d was not quarantined", lo)
		}
	}
	fresh := map[string]string{"X-Forwarded-For": wideAddr(7, 7, 100, 1) + ", 203.0.113.5"}
	if get(sh, "10.0.0.1", "/", fresh) != 200 {
		t.Error("a forwarded client of another /64 was refused")
	}
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 || st.Quarantine.Scoped != 12 {
		t.Errorf("scoped quarantines: %d scoped, wide %+v", st.Quarantine.Scoped, st.QuarantineWide)
	}
	// Narrowed to a User-Agent.
	su := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineScope: "ip+ua"})
	probe := map[string]string{"User-Agent": "probe/1"}
	for lo := 0; lo < 12; lo++ {
		get(su, wideAddr(7, 7, lo, 1), "/.env", probe)
	}
	if get(su, wideAddr(7, 7, 100, 1), "/", probe) != 200 || get(su, wideAddr(7, 7, 3, 1), "/", map[string]string{"User-Agent": "browser/2"}) != 200 {
		t.Error("a quarantine narrowed to a User-Agent was widened")
	}
	if st := su.Stats(); st.QuarantineWide.Slash56 != 0 || st.QuarantineWide.Slash48 != 0 {
		t.Errorf("wide quarantines of narrowed ones: %+v", st.QuarantineWide)
	}
}

func TestEscalationStrikesStayWithTheSlash64(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, QuarantineEscalate: true})
	// The first offence of a /64 lasts two minutes, also when it is the one that quarantines the /56.
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	exp, ok := wideEntries(sh)["2001:db8:1:200::/56"]
	if !ok {
		t.Fatal("no wide quarantine")
	}
	if d := time.Until(exp); d > 2*time.Minute+time.Second || d < time.Minute {
		t.Errorf("the /56 is quarantined for %v after a first offence, want two minutes", d)
	}
	sh.mu.RLock()
	strikes := len(sh.strikes)
	sh.mu.RUnlock()
	if strikes != 9 {
		t.Errorf("%d strikes after nine /64s, want one per /64", strikes)
	}
}

func TestADeclaredProxyIsNeverQuarantined(t *testing.T) {
	var ev toldEvents
	opts := func() Options {
		return Options{Seed: quarantineTestSeed, ClientIPHeader: "X-Forwarded-For", TrustedProxies: []string{"private", "203.0.113.0/24", "2001:db8:aaaa::/48"}, OnEvent: ev.add}
	}
	sh := NewWithOptions(opts())
	// The header names proxies only, so a proxy stands for the client.
	onlyProxies := map[string]string{"X-Forwarded-For": "203.0.113.9, 203.0.113.5"}
	if ip, scope := sh.ResolveClient(mkReq("203.0.113.5", "/", "", onlyProxies)); !netip.MustParsePrefix("203.0.113.0/24").Contains(ip) || scope.IsValid() {
		t.Fatalf("the client resolved to %v (scope %v), want a declared proxy", ip, scope)
	}
	// The decoy is answered as before, and nobody is quarantined for it.
	for i := 0; i < 3; i++ {
		if c, body := getBody(sh, "203.0.113.5", "/.env", onlyProxies); c != 200 || body == "" {
			t.Fatalf("the decoy for a request through a proxy was answered with %d", c)
		}
	}
	if get(sh, "203.0.113.5", "/", onlyProxies) != 200 {
		t.Error("the proxy was refused after a decoy hit")
	}
	// What the proxy forwards in another form, and another client through it, passes too.
	if get(sh, "203.0.113.5", "/", map[string]string{"X-Forwarded-For": "198.51.100.77, 203.0.113.5"}) != 200 {
		t.Error("a client behind the proxy was refused")
	}
	if sh.Stats().Quarantine.IPs != 0 {
		t.Error("an entry was stored for the proxy")
	}
	if n := ev.count("log", "proxy_not_quarantined"); n != 1 {
		t.Errorf("said %d times that no quarantine was set for a proxy, want once", n)
	}
	for _, e := range ev.all() {
		if e.Type == "quarantine" {
			t.Errorf("a quarantine was told: %+v", e)
		}
		if e.Type == "log" && e.Code == "proxy_not_quarantined" && (e.Level != "warn" || strings.Contains(e.Message, "203.0.113")) {
			t.Errorf("the log line: %s %q", e.Level, e.Message)
		}
	}
	// A proxy in IPv6 space as well: the whole /64 would be lost with it.
	v6 := map[string]string{"X-Forwarded-For": "2001:db8:aaaa::9, 2001:db8:aaaa::5"}
	get(sh, "2001:db8:aaaa::5", "/.env", v6)
	if get(sh, "2001:db8:aaaa::5", "/", v6) != 200 || sh.Stats().Quarantine.IPs != 0 {
		t.Error("a proxy in IPv6 space was quarantined")
	}
	// Control: a client outside the ranges, through the same proxy, is quarantined as before.
	via := func(client string) map[string]string {
		return map[string]string{"X-Forwarded-For": client + ", 203.0.113.5"}
	}
	get(sh, "10.0.0.2", "/.env", via("198.51.100.9"))
	if get(sh, "10.0.0.2", "/", via("198.51.100.9")) != 403 || get(sh, "10.0.0.2", "/", via("192.0.2.44")) != 200 {
		t.Error("control: a client outside the declared ranges was not quarantined as before")
	}
	// Control: the same address without declared ranges, and with only the keyword for private addresses, is quarantined as before.
	for name, o := range map[string]Options{
		"no ranges declared": {Seed: quarantineTestSeed, NoTrustProxy: true},
		"private only":       {Seed: quarantineTestSeed, TrustedProxies: []string{"private"}},
		"other range":        {Seed: quarantineTestSeed, TrustedProxies: []string{"private", "192.0.2.0/24"}},
	} {
		plain := NewWithOptions(o)
		get(plain, "203.0.113.5", "/.env", nil)
		if get(plain, "203.0.113.5", "/", nil) != 403 {
			t.Errorf("%s: the address was not quarantined as before", name)
		}
	}
	// The functions: an unscoped quarantine of an address inside a range is not stored; a scoped one is as before.
	proxy, client := netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("198.51.100.5")
	if sh.quarantineAddr(proxy, netip.Addr{}, time.Minute) || sh.quarantineAddr(proxy, proxy, time.Minute) || sh.quarantineKey(proxy, netip.Addr{}, "ua~x", time.Minute) {
		t.Error("an unscoped quarantine of a declared proxy was stored")
	}
	if !sh.quarantineAddr(proxy, client, time.Minute) {
		t.Error("a quarantine of a forwarded client behind a proxy was refused")
	}
}

func TestTheLineAboutAWideQuarantineIsToldAtMostOnceAMinute(t *testing.T) {
	var ev toldEvents
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: ev.add})
	for net := 1; net <= 3; net++ {
		for lo := 0; lo < 9; lo++ {
			get(sh, wideAddr(net, 2, lo, 1), "/.env", nil)
		}
	}
	if st := sh.Stats(); st.QuarantineWide.Slash56 != 3 {
		t.Fatalf("%+v, want three /56s", st.QuarantineWide)
	}
	if n := ev.count("log", "quarantine_widened"); n != 1 {
		t.Fatalf("three /56s within a minute were told %d times, want once", n)
	}
	// A minute later the next one is told again.
	sh.mu.Lock()
	sh.qWideLog = time.Now().Add(-2 * time.Minute)
	sh.mu.Unlock()
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(4, 2, lo, 1), "/.env", nil)
	}
	if n := ev.count("log", "quarantine_widened"); n != 2 {
		t.Errorf("told %d times in all, want twice", n)
	}
	// The log can be switched off like every other line.
	var quiet toldEvents
	q := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, OnEvent: quiet.add, Logger: func(level, msg string) {}})
	q.quiet = true
	for lo := 0; lo < 9; lo++ {
		get(q, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	if n := quiet.count("log", "quarantine_widened"); n != 1 {
		t.Errorf("OnEvent was told %d times, want once", n)
	}
}

func TestObserveModeRefusesNobodyBecauseOfAWideQuarantine(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true, Mode: "observe"})
	for lo := 0; lo < 12; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	for _, a := range []string{wideAddr(1, 2, 0, 1), wideAddr(1, 2, 100, 1), wideAddr(1, 3, 0, 1)} {
		if get(sh, a, "/", nil) != 200 {
			t.Errorf("%s was refused in observe mode", a)
		}
	}
	if sh.Stats().Blocked != 0 {
		t.Error("a request was counted as refused in observe mode")
	}
}

func TestQuarantinesOfManyClientsAtOnceKeepTheCountsTrue(t *testing.T) {
	sh := NewWithOptions(Options{Seed: quarantineTestSeed, NoTrustProxy: true})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				// Clients spread over two /48s, 256 /56s each, with a few /64s in a /56.
				a := wideAddr(1+(i+g)%2, (i*7+g)%256, (i*13+g)%6, 1+g)
				path := "/.env"
				if i%3 == 0 {
					path = "/"
				}
				get(sh, a, path, nil)
				if i%97 == 0 {
					sh.unquarantineAddr(netip.MustParseAddr(a))
				}
				if i%50 == 0 {
					sh.Stats()
				}
			}
		}(g)
	}
	wg.Wait()
	checkCounts(t, sh)
	// Whatever was quarantined as a whole is refused inside and stays out of the counts.
	sh.mu.RLock()
	for p := range sh.qWide {
		if p.Bits() != 56 && p.Bits() != 48 {
			t.Errorf("a wide quarantine named %v", p)
		}
	}
	sh.mu.RUnlock()
}

func TestAWideQuarantineIsReportedToTheRuleServerForTheClientAddressOnly(t *testing.T) {
	sh, _, _ := cloudShield(Options{Seed: quarantineTestSeed, NoTrustProxy: true}, listsOK)
	if !sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	ninth := wideAddr(1, 2, 8, 1)
	for lo := 0; lo < 9; lo++ {
		get(sh, wideAddr(1, 2, lo, 1), "/.env", nil)
	}
	if sh.Stats().QuarantineWide.Slash56 != 1 {
		t.Fatal("no wide quarantine")
	}
	reports, sawNinth := 0, false
	for len(sh.events) > 0 {
		ev := <-sh.events
		reports++
		if strings.Contains(ev.ip, "/") || ev.ip == "" {
			t.Errorf("a report of %q names %q", ev.kind, ev.ip)
		}
		if ev.kind == "decoy_hit" && ev.ip == ninth {
			sawNinth = true
		}
		for _, v := range ev.detail {
			if s, ok := v.(string); ok && strings.Contains(s, "/56") {
				t.Errorf("a report of %q names a network: %q", ev.kind, s)
			}
		}
	}
	if reports == 0 || !sawNinth {
		t.Errorf("%d reports, the decoy hit of the ninth /64 among them: %v", reports, sawNinth)
	}
}
