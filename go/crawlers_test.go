package redmeshield

// 6.2.0 known-crawler tests (Go). Pure in-process: no sockets are opened, no DNS query is sent; the resolver and
// the HTTP transport are stubbed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type crawlerVectors struct {
	Date      string            `json:"date"`
	SpecSHA   string            `json:"spec_sha256"`
	Operators []string          `json:"operators"`
	Asked     []string          `json:"asked"`
	Sample    map[string]string `json:"sample"`
	Lookup    []struct {
		IP   string `json:"ip"`
		Want string `json:"want"`
	} `json:"lookup"`
}

func loadCrawlerVectors(t *testing.T) crawlerVectors {
	t.Helper()
	raw, err := os.ReadFile("../tests/crawler_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v crawlerVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

const hostingIP = "203.0.113.9" // not in any published crawler range
const googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func hitC(sh *Shield, peer, path string, headers map[string]string) (int, string) {
	w := httptest.NewRecorder()
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq(peer, path, "", headers))
	return w.Code, w.Body.String()
}

func code(sh *Shield, peer, path string) int {
	c, _ := hitC(sh, peer, path, nil)
	return c
}

type eventLog struct {
	mu sync.Mutex
	ev []Event
}

func (l *eventLog) add(e Event) { l.mu.Lock(); l.ev = append(l.ev, e); l.mu.Unlock() }
func (l *eventLog) of(typ string) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	for _, e := range l.ev {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func embedded(t *testing.T, rel, rx string) string {
	t.Helper()
	raw, err := os.ReadFile(rel)
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(rx).FindString(string(raw))
	var s string
	if err := json.Unmarshal([]byte(line[strings.Index(line, `"`):strings.LastIndex(line, `"`)+1]), &s); err != nil {
		t.Fatal(rel, err)
	}
	return s
}

func TestCrawlerSnapshotIsTheSameInAllThreeEngines(t *testing.T) {
	v := loadCrawlerVectors(t)
	node := embedded(t, "../node/redme-shield.mjs", `(?m)^const CRAWLER_SPEC = JSON\.parse\(.*\);$`)
	py := embedded(t, "../python/redmeshield.py", `(?m)^_CRAWLER_SPEC = json\.loads\(.*\)$`)
	if node != crawlerSpecJSON || py != crawlerSpecJSON {
		t.Fatal("the engines embed different crawler snapshots")
	}
	sum := sha256.Sum256([]byte(crawlerSpecJSON))
	if hex.EncodeToString(sum[:]) != v.SpecSHA || CrawlerSnapshot != v.Date {
		t.Fatal("the vectors were made from another snapshot")
	}
	var ids []string
	for _, o := range CrawlerOperators() {
		ids = append(ids, o.ID)
		if o.URL != "" && !strings.HasPrefix(o.URL, "https://") {
			t.Fatal(o.URL)
		}
	}
	if !reflect.DeepEqual(ids, v.Operators) {
		t.Fatal(ids)
	}
}

func TestCrawlerSharedVectorsLookup(t *testing.T) {
	v := loadCrawlerVectors(t)
	sh := NewWithOptions(Options{})
	for _, c := range v.Lookup {
		if got := sh.CrawlerOf(c.IP); got != c.Want {
			t.Fatalf("%s: got %q want %q", c.IP, got, c.Want)
		}
	}
}

func TestCrawlerEveryOperatorPassesAndIsReported(t *testing.T) {
	v := loadCrawlerVectors(t)
	for id, ip := range v.Sample {
		if strings.Contains(" "+strings.Join(v.Asked, " ")+" ", " "+id+" ") {
			continue // the next test
		}
		log := &eventLog{}
		sh := NewWithOptions(Options{OnEvent: log.add})
		if c, _ := hitC(sh, ip, "/.env", map[string]string{"user-agent": "anything"}); c != 299 {
			t.Fatalf("%s %s: decoy path answered %d", id, ip, c)
		}
		if code(sh, ip, "/api/orders") != 299 || sh.BlockedIP(ip) {
			t.Fatal(id)
		}
		st := sh.Stats()
		if st.Quarantine.IPs != 0 || st.Deceived != 0 || st.Crawlers.Passed != 1 || st.Crawlers.ByRule["decoy"] != 1 || st.Crawlers.ByCrawler[id] != 1 {
			t.Fatalf("%s: %+v", id, st.Crawlers)
		}
		ev := log.of("crawler_pass")
		if len(ev) != 1 || ev[0].IP != ip || ev[0].Rule != "decoy" || ev[0].Crawler != id || ev[0].Path != "/.env" {
			t.Fatalf("%s: %+v", id, ev)
		}
		if st.Recent[len(st.Recent)-1].Crawler != id {
			t.Fatal(id)
		}
	}
}

// The decoy for that request, never a quarantine of the address.
func TestCrawlerServiceThatFetchesWhatPeopleAskFor(t *testing.T) {
	v := loadCrawlerVectors(t)
	if len(v.Asked) < 5 {
		t.Fatal(v.Asked)
	}
	for _, id := range v.Asked {
		ip := v.Sample[id]
		log := &eventLog{}
		sh := NewWithOptions(Options{Seed: "crawler-test-seed-0123456789", OnEvent: log.add})
		_, body := hitC(sh, "198.51.100.40", "/.env", nil)
		tok := regexp.MustCompile(`[a-z][a-z0-9]{3}_[0-9a-f]{32}`).FindString(body)
		canary, _ := hitC(sh, ip, "/api/admin", map[string]string{"authorization": "Bearer " + tok})
		if a, b, c := code(sh, ip, "/.env"), code(sh, ip, "/"), code(sh, ip, "/pricing"); a != 200 || b != 299 || c != 299 || canary != 403 || sh.BlockedIP(ip) {
			t.Fatal(id, a, b, c, canary)
		}
		if sh.Stats().Quarantine.IPs != 1 { // only the address that took the decoy first
			t.Fatal(id, "quarantined")
		}
		if ev := log.of("decoy_hit"); len(ev) != 2 || ev[1].IP != ip || ev[1].Rule != "env ("+id+")" {
			t.Fatalf("%s: %+v", id, ev)
		}
		sh.mu.Lock()
		sh.lists.block = newIPSet()
		sh.lists.block.add(ip, 0, 0, false)
		sh.mu.Unlock()
		if code(sh, ip, "/") != 299 { // on the shared blocklist it still passes: many people share it
			t.Fatal(id, "blocklist")
		}
		x := NewWithOptions(Options{ExcludeCrawlers: []string{id}})
		if a, b := code(x, ip, "/.env"), code(x, ip, "/"); a != 200 || b != 403 {
			t.Fatal(id, "excluded", a, b)
		}
	}
}

func TestCrawlerUserAgentOutsideTheRangesGetsNothing(t *testing.T) {
	sh := NewWithOptions(Options{})
	for i, ua := range []string{googlebotUA, "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "facebookexternalhit/1.1",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "ClaudeBot/1.0", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"} {
		ip := fmt.Sprintf("203.0.113.%d", 10+i)
		if serve(sh, ip, "/.env", ua) != 200 || serve(sh, ip, "/", ua) != 403 {
			t.Fatal(ua)
		}
	}
	if sh.Stats().Crawlers.Passed != 0 {
		t.Fatal("a User-Agent was honoured")
	}
}

func TestCrawlerForwardedClaimIsNotAnAddress(t *testing.T) {
	v := loadCrawlerVectors(t)
	g := v.Sample["googlebot"]
	sh := NewWithOptions(Options{})
	if c, _ := hitC(sh, "203.0.113.10", "/.env", map[string]string{"x-forwarded-for": g}); c != 200 {
		t.Fatalf("a claimed crawler address was honoured: %d", c)
	}
	tp := NewWithOptions(Options{TrustedProxies: []string{"10.0.0.0/8"}})
	if c, _ := hitC(tp, "10.0.0.5", "/.env", map[string]string{"x-forwarded-for": "198.51.100.1, " + g}); c != 299 {
		t.Fatalf("an attested crawler address was not honoured: %d", c)
	}
}

func TestCrawlerBlocklistQuarantineAndBurstDoNotApply(t *testing.T) {
	v := loadCrawlerVectors(t)
	g, bing := v.Sample["googlebot"], v.Sample["bingbot"]
	sh, _, _ := cloudShield(Options{Burst: "quarantine", BurstThreshold: 10}, func(r *http.Request) (int, string, map[string]string, error) {
		return 200, fmt.Sprintf(`{"version":"v1","ip":[%q,%q],"cidr":[%q]}`, g, hostingIP, bing+"/32"), nil, nil
	})
	if !sh.RefreshNow() {
		t.Fatal("lists not applied")
	}
	sh.cloudEnabled = false
	if code(sh, hostingIP, "/") != 403 || !sh.BlockedIP(hostingIP) {
		t.Fatal("the blocklist stopped working")
	}
	if code(sh, g, "/") != 299 || code(sh, bing, "/") != 299 || sh.BlockedIP(g) {
		t.Fatal("a crawler address was refused")
	}
	ga, _ := parseIP(g)
	if sh.quarantineAddr(ga, ga, time.Minute) || len(sh.quarantine) != 0 {
		t.Fatal("a crawler address was quarantined")
	}
	notFound := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	for _, ip := range []string{g, "198.51.100.30"} {
		for i := 0; i < 30; i++ {
			sh.Middleware(notFound).ServeHTTP(httptest.NewRecorder(), mkReq(ip, "/missing", "", nil))
		}
	}
	if sh.BlockedIP(g) || !sh.BlockedIP("198.51.100.30") {
		t.Fatal("burst quarantine")
	}
	st := sh.Stats()
	if st.Bursts != 1 || st.Crawlers.ByRule["blocklist"] < 2 || st.Crawlers.ByRule["burst"] != 1 {
		t.Fatalf("%+v %d", st.Crawlers.ByRule, st.Bursts)
	}
}

func TestCrawlerReplayedCanary(t *testing.T) {
	v := loadCrawlerVectors(t)
	g := v.Sample["googlebot"]
	log := &eventLog{}
	sh := NewWithOptions(Options{Seed: "crawler-test-seed-0123456789", OnEvent: log.add})
	_, body := hitC(sh, "198.51.100.40", "/.env", nil)
	tok := regexp.MustCompile(`[a-z][a-z0-9]{3}_[0-9a-f]{32}`).FindString(body)
	if tok == "" {
		t.Fatal("no canary in the decoy")
	}
	auth := map[string]string{"authorization": "Bearer " + tok}
	for i := 0; i < 3; i++ {
		if c, _ := hitC(sh, g, "/api/admin", auth); c != 299 {
			t.Fatalf("crawler replay answered %d", c)
		}
	}
	if sh.Stats().Quarantine.IPs != 1 { // only the address that took the decoy
		t.Fatal("the crawler address was quarantined")
	}
	n := 0
	for _, e := range log.of("crawler_pass") {
		if e.Rule == "canary" {
			n++
		}
	}
	if n != 3 || len(log.of("canary_trip")) != 0 {
		t.Fatalf("%d canary reports", n)
	}
	if c, _ := hitC(sh, "198.51.100.41", "/api/admin", auth); c != 403 || code(sh, "198.51.100.41", "/") != 403 {
		t.Fatal("a replay from an ordinary address must still be refused and quarantined")
	}
	if c, _ := hitC(sh, "198.51.100.42", "/", map[string]string{"cookie": "sid=" + tok}); c != 299 {
		t.Fatal("cookie canary")
	}
}

func TestCrawlerSwitches(t *testing.T) {
	v := loadCrawlerVectors(t)
	g, bing := v.Sample["googlebot"], v.Sample["bingbot"]
	off := NewWithOptions(Options{KnownCrawlers: "off"})
	if code(off, g, "/.env") != 200 || code(off, g, "/") != 403 || off.CrawlerOf(g) != "" || off.Stats().Crawlers.Enabled {
		t.Fatal("KnownCrawlers: off")
	}
	t.Setenv("REDME_SHIELD_CRAWLERS", "off")
	if code(FromEnv(), g, "/.env") != 200 {
		t.Fatal("REDME_SHIELD_CRAWLERS=off")
	}
	t.Setenv("REDME_SHIELD_CRAWLERS", "")
	ex := NewWithOptions(Options{ExcludeCrawlers: []string{"GoogleBot"}})
	if code(ex, g, "/.env") != 200 || code(ex, bing, "/.env") != 299 {
		t.Fatal("ExcludeCrawlers")
	}
	for _, id := range ex.Stats().Crawlers.Operators {
		if id == "googlebot" {
			t.Fatal("excluded operator listed")
		}
	}
	t.Setenv("REDME_SHIELD_CRAWLERS_EXCLUDE", "bingbot, applebot")
	e2 := FromEnv()
	if code(e2, bing, "/.env") != 200 || code(e2, g, "/.env") != 299 {
		t.Fatal("REDME_SHIELD_CRAWLERS_EXCLUDE")
	}
	cu := NewWithOptions(Options{AllowCrawlerCIDRs: []string{"203.0.113.0/24", "2001:db8:77::/48"}})
	if cu.CrawlerOf("203.0.113.200") != "custom" || code(cu, "203.0.113.200", "/.env") != 299 || code(cu, "2001:db8:77::5", "/.env") != 299 || code(cu, "198.51.100.50", "/.env") != 200 {
		t.Fatal("AllowCrawlerCIDRs")
	}
	if NewWithOptions(Options{Disabled: true}).CrawlerOf(g) != "" {
		t.Fatal("the emergency switch must win")
	}
}

func TestCrawlerPassingRequestsNeverReachTheTable(t *testing.T) {
	v := loadCrawlerVectors(t)
	sh := NewWithOptions(Options{})
	for i := 0; i < 2000; i++ {
		ip := v.Sample["googlebot"]
		if i%2 == 0 {
			ip = fmt.Sprintf("198.51.%d.%d", i%250, i%200)
		}
		hitC(sh, ip, fmt.Sprintf("/api/orders/%d", i), map[string]string{"user-agent": googlebotUA, "cookie": "sid=abc"})
	}
	if sh.crw.table.Load() != nil || sh.crw.dns != nil || sh.Stats().Crawlers.DNS.Enabled {
		t.Fatal("the crawler table was consulted for requests that pass, or DNS is on by default")
	}
}

// ---- DNS verification (opt-in) ---------------------------------------------------------------------------------------

type fakeResolver struct {
	mu      sync.Mutex
	ptr     map[string][]string
	fwd     map[string][]string
	hang    map[string]bool
	release chan struct{} // closing it ends every lookup that hangs (without it they end at their deadline)
	log     []string
}

// patientDNS takes the time allowed for a DNS answer off the clock: the resolver of a test answers at once or hangs
// until it is released, so how busy the machine is decides nothing.
func patientDNS(sh *Shield) *Shield {
	sh.crw.dns.mu.Lock()
	sh.crw.dns.timeout = time.Hour
	sh.crw.dns.mu.Unlock()
	return sh
}

// dnsSettled waits until no lookup is running (a goroutine has to get its turn; nothing is measured).
func dnsSettled(sh *Shield) bool {
	for i := 0; i < 12000; i++ {
		if sh.Stats().Crawlers.DNS.InProgress == 0 {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

var errNX = &net.DNSError{Err: "no such host", IsNotFound: true}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	f.log = append(f.log, "ptr "+addr)
	names, ok := f.ptr[addr]
	hang := f.hang[addr]
	f.mu.Unlock()
	if hang {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.release:
			return nil, context.DeadlineExceeded
		}
	}
	if !ok {
		return nil, errNX
	}
	return names, nil
}

func (f *fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "fwd "+host)
	out, ok := f.fwd[host]
	if !ok {
		return nil, errNX
	}
	return out, nil
}

func (f *fakeResolver) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestCrawlerDNSForwardConfirmedThenUndone(t *testing.T) {
	const yeti = "198.51.100.60"
	log := &eventLog{}
	r := &fakeResolver{ptr: map[string][]string{yeti: {"crawl.198-51-100-60.web.naver.com."}}, fwd: map[string][]string{"crawl.198-51-100-60.web.naver.com": {"198.51.100.61", yeti}}}
	sh := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: r, OnEvent: log.add}))
	if code(sh, yeti, "/.env") != 200 { // not known yet: the ordinary rule
		t.Fatal("first request")
	}
	if sh.VerifyCrawler(yeti) != "naver" {
		t.Fatal("not verified")
	}
	if sh.Stats().Quarantine.IPs != 0 {
		t.Fatal("the quarantine was not undone")
	}
	if code(sh, yeti, "/.env") != 299 || code(sh, yeti, "/") != 299 || sh.CrawlerOf(yeti) != "naver" {
		t.Fatal("verified crawler not let through")
	}
	if r.count("ptr") != 1 || r.count("fwd") != 1 {
		t.Fatalf("lookups repeated: %v", r.log)
	}
	ev := log.of("crawler_verified")
	if len(ev) != 1 || ev[0].IP != yeti || ev[0].Crawler != "naver" || ev[0].Rule != "crawl.198-51-100-60.web.naver.com" {
		t.Fatalf("%+v", ev)
	}
	d := sh.Stats().Crawlers.DNS
	if d.Lookups != 1 || d.Verified != 1 || d.Cached != 1 {
		t.Fatalf("%+v", d)
	}
}

// "Verified" is answered only once the quarantine set while the lookup ran is gone.
func TestCrawlerDNSAnswerComesAfterTheQuarantineIsLifted(t *testing.T) {
	const bot = "198.51.100.61"
	name := "crawl-198-51-100-61.googlebot.com"
	r := &fakeResolver{ptr: map[string][]string{bot: {name}}, fwd: map[string][]string{name: {bot}}}
	sh := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: r}))
	sh.quarantineIP(bot, time.Minute)
	sh.mu.Lock() // the lookup can answer and cannot lift the quarantine yet
	sh.CrawlerOf(bot)
	for sh.CrawlerOf(bot) == "" {
		time.Sleep(time.Millisecond)
	}
	got := make(chan string, 1)
	go func() { got <- sh.VerifyCrawler(bot) }()
	select {
	case id := <-got:
		sh.mu.Unlock()
		t.Fatalf("answered %q while the address was still quarantined", id)
	case <-time.After(100 * time.Millisecond):
	}
	sh.mu.Unlock()
	if id := <-got; id != "googlebot" || code(sh, bot, "/") != 299 {
		t.Fatalf("answered %q", id)
	}
}

// A quarantine set by a request that asked "is this a crawler?" just before the lookup ended does not stay behind.
func TestCrawlerDNSNoQuarantineIsLeftBehind(t *testing.T) {
	const bot, neighbour = "2001:4860:4801:9::1", "2001:4860:4801:9::2"
	name := "crawl-1.googlebot.com"
	for i := 0; i < 1500; i++ {
		r := &spinResolver{fakeResolver{ptr: map[string][]string{bot: {name}}, fwd: map[string][]string{name: {bot}}}, time.Duration(i%60) * time.Microsecond}
		sh := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: r}))
		var g sync.WaitGroup
		for j := 0; j < 3; j++ {
			g.Add(1)
			go func() { defer g.Done(); code(sh, bot, "/.env") }()
		}
		g.Wait()
		if sh.VerifyCrawler(bot) != "googlebot" {
			t.Fatal("not verified")
		}
		if n := sh.Stats().Quarantine.IPs; n != 0 || code(sh, neighbour, "/") != 299 {
			t.Fatalf("round %d: %d quarantine(s) left on a verified crawler", i, n)
		}
	}
}

type spinResolver struct {
	fakeResolver
	wait time.Duration
}

func (r *spinResolver) LookupAddr(ctx context.Context, a string) ([]string, error) {
	time.Sleep(r.wait)
	return r.fakeResolver.LookupAddr(ctx, a)
}

func TestCrawlerDNSPtrAloneProvesNothing(t *testing.T) {
	cases := map[string][2]map[string][]string{
		"198.51.100.70": {{"198.51.100.70": {"crawl-66-249-66-1.googlebot.com"}}, {"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}}},
		"198.51.100.71": {{"198.51.100.71": {"googlebot.com.attacker.example"}}, {"googlebot.com.attacker.example": {"198.51.100.71"}}},
		"198.51.100.72": {{"198.51.100.72": {"notgooglebot.com"}}, {"notgooglebot.com": {"198.51.100.72"}}},
		"198.51.100.73": {{"198.51.100.73": {"googlebot.com"}}, {"googlebot.com": {"198.51.100.73"}}},
		"198.51.100.74": {{"198.51.100.74": {"crawl-1.googlebot.com"}}, {}},
		"198.51.100.75": {{"198.51.100.75": {"ec2-198-51-100-75.compute-1.amazonaws.com"}}, {"ec2-198-51-100-75.compute-1.amazonaws.com": {"198.51.100.75"}}},
		"198.51.100.76": {{"198.51.100.76": {"x y.googlebot.com"}}, {"x y.googlebot.com": {"198.51.100.76"}}},
	}
	for ip, c := range cases {
		sh := NewWithOptions(Options{CrawlerDNS: true, AllowCrawlerDomains: []string{"amazonaws.com", "com", "*.example-bot.com"}, CrawlerDNSResolver: &fakeResolver{ptr: c[0], fwd: c[1]}})
		if sh.VerifyCrawler(ip) != "" || code(sh, ip, "/.env") != 200 || code(sh, ip, "/") != 403 {
			t.Fatalf("%s was accepted", ip)
		}
		st := sh.Stats()
		sfx := strings.Join(st.Crawlers.DNS.Suffixes, " ")
		if !strings.Contains(strings.Join(st.Warnings, " "), "crawler_domain_refused") || !strings.Contains(sfx, "example-bot.com") || strings.Contains(sfx, "amazonaws.com") {
			t.Fatalf("%v %v", st.Warnings, st.Crawlers.DNS.Suffixes)
		}
	}
}

func TestCrawlerDNSOwnDomainIPv6AndTwoForwardLookups(t *testing.T) {
	const six = "2001:db8:5::9"
	r := &fakeResolver{
		ptr: map[string][]string{"198.51.100.80": {"a.example-bot.com"}, six: {"v6.fetch.example-bot.com"}, "198.51.100.81": {"n1.example-bot.com", "n2.example-bot.com", "n3.example-bot.com", "n4.example-bot.com"}},
		fwd: map[string][]string{"a.example-bot.com": {"198.51.100.80"}, "v6.fetch.example-bot.com": {"2001:DB8:5:0::9"}, "n1.example-bot.com": {"192.0.2.1"}, "n2.example-bot.com": {"192.0.2.1"}, "n3.example-bot.com": {"198.51.100.81"}},
	}
	sh := patientDNS(NewWithOptions(Options{AllowCrawlerDomains: []string{"Example-Bot.com."}, CrawlerDNSResolver: r}))
	if sh.VerifyCrawler("198.51.100.80") != "example-bot.com" || sh.VerifyCrawler(six) != "example-bot.com" {
		t.Fatal("own domain not verified")
	}
	if sh.VerifyCrawler("198.51.100.81") != "" || r.count("fwd n") != 2 {
		t.Fatalf("more than two forward lookups: %v", r.log)
	}
}

func TestCrawlerDNSSlowResolverCostsTheRequestNothing(t *testing.T) {
	// A resolver that does not answer until it is released: the decision is made while the lookup is still running.
	held := &fakeResolver{hang: map[string]bool{"198.51.100.90": true}, release: make(chan struct{})}
	wait := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: held}))
	if code(wait, "198.51.100.90", "/.env") != 200 {
		t.Fatal("the decision")
	}
	if d := wait.Stats().Crawlers.DNS; d.Lookups != 1 || d.InProgress != 1 {
		t.Fatalf("the decision waited for DNS: %+v", d)
	}
	close(held.release)
	if !dnsSettled(wait) {
		t.Fatal("the lookup did not end")
	}
	// A resolver that does not answer before its deadline.
	r := &fakeResolver{hang: map[string]bool{"198.51.100.90": true}}
	sh := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSTimeout: 60 * time.Millisecond, CrawlerDNSResolver: r})
	if code(sh, "198.51.100.90", "/.env") != 200 {
		t.Fatal("the decision")
	}
	if sh.VerifyCrawler("198.51.100.90") != "" {
		t.Fatal("verified without an answer")
	}
	if !dnsSettled(sh) {
		t.Fatal("the lookup did not end at its deadline")
	}
	d := sh.Stats().Crawlers.DNS
	if d.Failed != 1 || d.InProgress != 0 {
		t.Fatalf("%+v", d)
	}
	if code(sh, "198.51.100.90", "/") != 403 { // not verified = the ordinary rules, nothing stricter
		t.Fatal("ordinary rules")
	}
	a, _ := parseIP("198.51.100.90")
	if left := time.Until(sh.crw.dns.cache[a].until); left > 5*time.Minute {
		t.Fatalf("a failure is remembered for %v", left)
	}
	n := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: &fakeResolver{}})
	n.VerifyCrawler("198.51.100.91")
	b, _ := parseIP("198.51.100.91")
	if left := time.Until(n.crw.dns.cache[b].until); left < 50*time.Minute || n.Stats().Crawlers.DNS.Unverified != 1 {
		t.Fatalf("a definite no is remembered for %v", left)
	}
}

func TestCrawlerDNSLookupsMemoryAndRepeatsAreBounded(t *testing.T) {
	hang := map[string]bool{}
	for i := 0; i < 500; i++ {
		hang[fmt.Sprintf("198.51.%d.%d", 100+(i>>8), i&255)] = true
	}
	r := &fakeResolver{hang: hang, release: make(chan struct{})}
	sh := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: r}))
	for i := 0; i < 500; i++ {
		code(sh, fmt.Sprintf("198.51.%d.%d", 100+(i>>8), i&255), "/.env")
	}
	d := sh.Stats().Crawlers.DNS
	if d.InProgress != 8 || d.Lookups != 8 || d.Skipped != 492 {
		t.Fatalf("%+v", d)
	}
	for i := 0; i < 50; i++ {
		code(sh, "198.51.100.0", "/")
	}
	if sh.Stats().Crawlers.DNS.Lookups != 8 {
		t.Fatal("the same address was looked up twice")
	}
	close(r.release)
	if !dnsSettled(sh) {
		t.Fatal("lookups did not end")
	}
	quick := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: &fakeResolver{}})
	for i := 0; i < 4300; i++ {
		quick.crw.dns.mu.Lock()
		quick.crw.dns.tokens = 20
		quick.crw.dns.mu.Unlock()
		quick.VerifyCrawler(fmt.Sprintf("100.%d.%d.%d", 128+(i>>16), (i>>8)&255, i&255))
	}
	if n := quick.Stats().Crawlers.DNS.Cached; n != crawlerDNSCache {
		t.Fatalf("cache holds %d", n)
	}
	p := &fakeResolver{}
	priv := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: p})
	for _, ip := range []string{"10.1.2.3", "127.0.0.1", "192.168.1.1", "::1", ""} {
		priv.VerifyCrawler(ip)
	}
	if p.count("") != 0 {
		t.Fatal("a private address was looked up")
	}
}

// ---- Range updates (opt-in) ------------------------------------------------------------------------------------------

type crawlerRT struct {
	mu     sync.Mutex
	calls  []*http.Request
	answer func(url string) (int, string, error)
}

func (c *crawlerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.calls = append(c.calls, r)
	c.mu.Unlock()
	status, body, err := c.answer(r.URL.String())
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func stubCrawlerHTTP(t *testing.T, answer func(url string) (int, string, error)) *crawlerRT {
	rt := &crawlerRT{answer: answer}
	saved := crawlerHTTP
	crawlerHTTP = func(timeout time.Duration) *http.Client { return &http.Client{Transport: rt, Timeout: timeout} }
	t.Cleanup(func() { crawlerHTTP = saved })
	return rt
}

func prefixesJSON(items ...string) string {
	var rows []map[string]string
	for _, c := range items {
		key := "ipv4Prefix"
		if strings.Contains(c, ":") {
			key = "ipv6Prefix"
		}
		rows = append(rows, map[string]string{key: c})
	}
	if rows == nil {
		rows = []map[string]string{}
	}
	b, _ := json.Marshal(map[string]any{"creationTime": "x", "prefixes": rows})
	return string(b)
}

func TestCrawlerUpdateContactsOnlyPublishedURLsAndValidates(t *testing.T) {
	rt := stubCrawlerHTTP(t, func(url string) (int, string, error) {
		switch {
		case strings.Contains(url, "common-crawlers"):
			return 200, prefixesJSON("192.0.2.0/24", "2001:db8:1::/48"), nil
		case strings.Contains(url, "bingbot"):
			return 503, "", nil
		case strings.Contains(url, "applebot"):
			return 200, prefixesJSON("10.0.0.0/8"), nil
		case strings.Contains(url, "gptbot"):
			return 200, prefixesJSON("192.0.2.0/24", "0.0.0.0/0"), nil
		case strings.Contains(url, "searchbot"):
			return 200, "<html>blocked</html>", nil
		case strings.Contains(url, "chatgpt-user"):
			return 200, prefixesJSON(), nil
		case strings.Contains(url, "adsbot"):
			return 200, `{"prefixes":[{"name":"x"}]}`, nil
		case strings.Contains(url, "telegram"):
			return 200, "192.0.2.128/25\n\n# note\n2001:db8:2::/48\n", nil
		case strings.Contains(url, "perplexitybot"):
			return 200, strings.Repeat("x", 1024*1024+10), nil
		case strings.Contains(url, "discord"):
			return 0, "", errors.New("connection reset")
		}
		return 404, "nope", nil
	})
	doc := FetchCrawlerRanges(context.Background(), time.Second)
	var got, want []string
	for _, r := range rt.calls {
		got = append(got, r.URL.String())
		if r.Method != http.MethodGet || r.Body != nil || len(r.Header) != 2 || r.Header.Get("Accept") == "" ||
			!regexp.MustCompile(`^redme-shield/\d+\.\d+\.\d+ \(crawler range update\)$`).MatchString(r.Header.Get("User-Agent")) {
			t.Fatalf("unexpected request: %s %v", r.Method, r.Header)
		}
	}
	for _, o := range CrawlerOperators() {
		if o.URL != "" {
			want = append(want, o.URL)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("contacted %v", got)
	}
	if len(doc.Ops) != 2 || !reflect.DeepEqual(doc.Ops["telegram"], []string{"192.0.2.128/25", "2001:db8:2::/48"}) || len(doc.Ops["googlebot"]) != 2 {
		t.Fatalf("%v", doc.Ops)
	}
	for _, id := range []string{"bingbot", "applebot", "gptbot", "oai-searchbot", "chatgpt-user", "oai-adsbot", "perplexitybot", "discord", "anthropic"} {
		if doc.Failed[id] == "" {
			t.Fatalf("%s should have failed", id)
		}
	}
	if doc.Failed["bingbot"] != "HTTP 503" || doc.Failed["meta"] != "" {
		t.Fatalf("%v", doc.Failed)
	}
	// The real client refuses redirects.
	if err := crawlerHTTPDefault(time.Second).CheckRedirect(nil, nil); err == nil {
		t.Fatal("redirects must be refused")
	}
}

func TestCrawlerUpdateKeepsRangesOnFailureOrSharpShrink(t *testing.T) {
	v := loadCrawlerVectors(t)
	sh := NewWithOptions(Options{})
	stubCrawlerHTTP(t, func(url string) (int, string, error) {
		if strings.Contains(url, "telegram") {
			return 200, "192.0.2.0/24\n198.51.100.0/24\n91.108.4.0/22\n91.108.8.0/22\n91.108.12.0/22\n91.108.16.0/22\n91.108.56.0/22\n", nil
		}
		if strings.Contains(url, "common-crawlers") {
			return 200, prefixesJSON("192.0.2.0/24"), nil
		}
		return 500, "", nil
	})
	rep := sh.RefreshCrawlerRanges(context.Background())
	if !reflect.DeepEqual(rep.Updated, []string{"telegram"}) || !regexp.MustCompile(`^shrank from \d+ to 1 entries$`).MatchString(rep.Kept["googlebot"]) || rep.Kept["bingbot"] != "HTTP 500" {
		t.Fatalf("%+v", rep)
	}
	for ip, want := range map[string]string{v.Sample["googlebot"]: "googlebot", v.Sample["bingbot"]: "bingbot", v.Sample["meta"]: "meta", "192.0.2.77": "telegram", "149.154.160.1": ""} {
		if got := sh.CrawlerOf(ip); got != want {
			t.Fatalf("%s: %q, want %q", ip, got, want)
		}
	}
	if st := sh.Stats().Crawlers; st.Source != "refreshed" || st.Updated == CrawlerSnapshot {
		t.Fatalf("%+v", st)
	}
	stubCrawlerHTTP(t, func(url string) (int, string, error) { return 0, "", errors.New("offline") })
	if rep := sh.RefreshCrawlerRanges(context.Background()); len(rep.Updated) != 0 || sh.CrawlerOf("192.0.2.77") != "telegram" {
		t.Fatal("a failed update changed the ranges in use")
	}
	if rep := NewWithOptions(Options{KnownCrawlers: "off"}).RefreshCrawlerRanges(context.Background()); len(rep.Updated) != 0 {
		t.Fatal("update while switched off")
	}
}

func TestCrawlerRangesFile(t *testing.T) {
	v := loadCrawlerVectors(t)
	g := v.Sample["googlebot"]
	dir := t.TempDir()
	var twelve []string
	for i := 0; i < 12; i++ {
		twelve = append(twelve, fmt.Sprintf("192.0.2.%d/32", i))
	}
	good := filepath.Join(dir, "ranges.json")
	b, _ := json.Marshal(map[string]any{"format": 1, "updated": "2027-01-02T03:04:05.000Z", "ops": map[string]any{"discord": twelve, "bingbot": []string{"192.168.0.0/16"}, "nobody": []string{"192.0.2.200/32"}}})
	if err := os.WriteFile(good, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sh := NewWithOptions(Options{CrawlersFile: good})
	for ip, want := range map[string]string{"192.0.2.3": "discord", v.Sample["discord"]: "", v.Sample["bingbot"]: "bingbot", "192.0.2.200": ""} {
		if got := sh.CrawlerOf(ip); got != want {
			t.Fatalf("%s: %q, want %q", ip, got, want)
		}
	}
	st := sh.Stats()
	if st.Crawlers.Source != "file" || st.Crawlers.Updated != "2027-01-02T03:04:05.000Z" || !strings.Contains(strings.Join(st.Warnings, " "), "crawlers_file_partial") {
		t.Fatalf("%+v %v", st.Crawlers, st.Warnings)
	}
	t.Setenv("REDME_SHIELD_CRAWLERS_FILE", good)
	if FromEnv().CrawlerOf("192.0.2.3") != "discord" {
		t.Fatal("REDME_SHIELD_CRAWLERS_FILE")
	}
	t.Setenv("REDME_SHIELD_CRAWLERS_FILE", "")
	for name, text := range map[string]string{"broken.json": "{not json", "shape.json": "[1,2]", "empty.json": `{"ops":{}}`, "proto.json": `{"ops":{"__proto__":["192.0.2.0/24"],"constructor":["192.0.2.0/24"]}}`} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		bad := NewWithOptions(Options{CrawlersFile: file})
		st := bad.Stats()
		if bad.CrawlerOf(g) != "googlebot" || bad.CrawlerOf("192.0.2.1") != "" || st.Crawlers.Source != "builtin" || !strings.Contains(strings.Join(st.Warnings, " "), "crawlers_file") {
			t.Fatalf("%s: %+v %v", name, st.Crawlers, st.Warnings)
		}
	}
	if NewWithOptions(Options{CrawlersFile: filepath.Join(dir, "nope.json")}).CrawlerOf(g) != "googlebot" || NewWithOptions(Options{CrawlersFile: dir}).CrawlerOf(g) != "googlebot" {
		t.Fatal("a missing file must leave the built-in snapshot in use")
	}
}

func TestCrawlerValidationFloor(t *testing.T) {
	sh := NewWithOptions(Options{})
	var base []string
	for i := 0; i < 12; i++ {
		base = append(base, fmt.Sprintf("192.0.2.%d/32", i))
	}
	for _, bad := range []string{"10.0.0.0/8", "192.168.1.0/24", "172.16.0.0/12", "127.0.0.1", "169.254.1.0/24", "100.64.0.0/10", "224.0.0.0/4", "0.0.0.0/0", "8.0.0.0/8", "192.160.0.0/12",
		"::/0", "2000::/3", "2001::/16", "fc00::/7", "fe80::/10", "::1", "::ffff:8.8.8.8", "not-an-ip", "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/", "2001:db8::/129", " ", "1.2.3.4/24/1",
		"2001:db8::1%eth0", "1.2.3.4/٣٢", "01.2.3.4"} {
		rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"discord": append(append([]string{}, base...), bad)}}, "test")
		if len(rep.Updated) != 0 || rep.Kept["discord"] == "" {
			t.Fatalf("%q was accepted", bad)
		}
	}
	for _, text := range []string{`{"ops":{"discord":"x"}}`, `{"ops":{"discord":[1,2]}}`, `null`, `{"ops":[]}`} {
		if rep := sh.LoadCrawlerRangesJSON([]byte(text), "test"); len(rep.Updated) != 0 {
			t.Fatalf("%s was accepted", text)
		}
	}
	many := make([]string, 5001)
	for i := range many {
		many[i] = "192.0.2.1/32"
	}
	if rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"discord": many}}, "test"); len(rep.Updated) != 0 || sh.Stats().Crawlers.Source != "builtin" {
		t.Fatal("an oversized list was accepted")
	}
	// The floor is /12 and /24 per entry; what a whole list may cover is limited separately (see the next tests).
	for _, bad := range []string{"8.0.0.0/11", "2001:db8::/23"} {
		rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"meta": {bad}}}, "test")
		if !strings.Contains(rep.Kept["meta"], "malformed, not public or too broad") {
			t.Fatalf("%q: %+v", bad, rep)
		}
	}
	m := NewWithOptions(Options{})
	rep := m.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"meta": append(metaOwn(), "8.8.0.0/12", "2001:db8::/32")}}, "test")
	if !reflect.DeepEqual(rep.Updated, []string{"meta"}) || m.CrawlerOf("8.15.255.255") != "meta" || m.CrawlerOf("2001:db8:1::1") != "meta" {
		t.Fatalf("%+v", rep)
	}
}

func TestCrawlerReportsCannotCrowdOutOtherDetections(t *testing.T) {
	v := loadCrawlerVectors(t)
	log := &eventLog{}
	sh := NewWithOptions(Options{OnEvent: log.add, NoTrustProxy: true})
	var a, b, c int
	fmt.Sscanf(v.Sample["meta"], "%d.%d.%d.", &a, &b, &c)
	for i := 0; i < 300; i++ {
		ip := fmt.Sprintf("%d.%d.%d.%d", a, b, c+(i>>8), i&255)
		if sh.CrawlerOf(ip) != "meta" || code(sh, ip, "/.env") != 299 {
			t.Fatal(ip)
		}
	}
	code(sh, "198.51.100.99", "/.git/config")
	st := sh.Stats()
	told := len(log.of("crawler_pass"))
	if st.Crawlers.Passed != 300 || told < 10 || told > 11 || len(log.of("decoy_hit")) != 1 || len(log.of("quarantine")) != 1 || st.SuppressedEvents == 0 {
		t.Fatalf("passed %d, told %d, suppressed %d", st.Crawlers.Passed, told, st.SuppressedEvents)
	}
	found := false
	for _, r := range st.Recent {
		found = found || (r.Type == "decoy_hit" && r.IP == "198.51.100.99")
	}
	if !found {
		t.Fatal("the real detection was pushed out of the recent list")
	}
}

// ---- Reverse-DNS rules, refused domains, and what an update may bring in ---------------------------------------------

type crawlerPolicy struct {
	Hosts []struct {
		Host string `json:"host"`
		ID   string `json:"id"`
	} `json:"hosts"`
	Domains []struct {
		In     string `json:"in"`
		OK     bool   `json:"ok"`
		Suffix string `json:"suffix"`
		Why    string `json:"why"`
	} `json:"domains"`
	IPs []struct {
		IP string `json:"ip"`
		ID string `json:"id"`
	} `json:"ips"`
}

func loadCrawlerPolicy(t *testing.T) crawlerPolicy {
	t.Helper()
	raw, err := os.ReadFile("../tests/crawler_policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var p crawlerPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// metaOwn is a list in the size of the built-in Meta list: one /24 per published entry.
func metaOwn() []string {
	var out []string
	for _, o := range CrawlerOperators() {
		if o.ID == "meta" {
			for i := 0; i < o.Entries; i++ {
				out = append(out, fmt.Sprintf("31.13.%d.0/24", i*8))
			}
		}
	}
	return out
}

// blocksOf is n IPv4 prefixes of one size, from 11.0.0.0 up (public, never private or reserved).
func blocksOf(n, bits int) []string {
	step := uint64(1) << uint(32-bits)
	out := make([]string, n)
	for i := range out {
		a := 11*uint64(1<<24) + uint64(i)*step
		out[i] = fmt.Sprintf("%d.%d.%d.%d/%d", a>>24&255, a>>16&255, a>>8&255, a&255, bits)
	}
	return out
}

func logCodes(log *eventLog, prefix string) []string {
	var out []string
	for _, e := range log.of("log") {
		if strings.HasPrefix(e.Code, prefix) {
			out = append(out, e.Code)
		}
	}
	return out
}

func TestCrawlerDNSHostNameRulesOfTheBuiltInOperators(t *testing.T) {
	p := loadCrawlerPolicy(t)
	ptr, fwd := map[string][]string{}, map[string][]string{}
	for i, c := range p.Hosts {
		ip := fmt.Sprintf("198.51.100.%d", 100+i)
		ptr[ip] = []string{c.Host + "."}
		fwd[c.Host] = []string{ip}
	}
	sh := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: &fakeResolver{ptr: ptr, fwd: fwd}})
	for i, c := range p.Hosts {
		sh.crw.dns.mu.Lock()
		sh.crw.dns.tokens = 20
		sh.crw.dns.mu.Unlock()
		if got := sh.VerifyCrawler(fmt.Sprintf("198.51.100.%d", 100+i)); got != c.ID {
			t.Fatalf("%s: %q, want %q", c.Host, got, c.ID)
		}
	}
}

func TestCrawlerDNSAllowCrawlerDomainsTakesOnlyNamesYouCanVouchFor(t *testing.T) {
	p := loadCrawlerPolicy(t)
	for _, c := range p.Domains {
		log := &eventLog{}
		sh := NewWithOptions(Options{AllowCrawlerDomains: []string{c.In}, OnEvent: log.add})
		st := sh.Stats().Crawlers.DNS
		warned := logCodes(log, "crawler_domain_refused")
		if c.OK {
			if !st.Enabled || !contains(st.Suffixes, c.Suffix) || len(st.Refused) != 0 || len(warned) != 0 {
				t.Fatalf("%s: %+v %v", c.In, st, warned)
			}
			continue
		}
		if st.Enabled || len(warned) != 1 {
			t.Fatalf("%s: naming only refused domains must not switch the lookups on: %+v %v", c.In, st, warned)
		}
		msg := ""
		for _, e := range log.of("log") {
			if e.Code == "crawler_domain_refused" {
				msg = e.Message
			}
		}
		if !strings.Contains(msg, c.Why) || !strings.HasPrefix(msg, `Configuration error in AllowCrawlerDomains: ignored "`) {
			t.Fatalf("%s: %s", c.In, msg)
		}
		forced := NewWithOptions(Options{CrawlerDNS: true, AllowCrawlerDomains: []string{c.In}}).Stats().Crawlers.DNS
		if !forced.Enabled || len(forced.Refused) != 1 || !strings.Contains(forced.Refused[0], c.Why) {
			t.Fatalf("%s: %+v", c.In, forced)
		}
	}
	mixed := NewWithOptions(Options{AllowCrawlerDomains: []string{"compute-1.amazonaws.com", "example-bot.com", "co.uk"}}).Stats().Crawlers.DNS
	if !mixed.Enabled || len(mixed.Refused) != 2 || !contains(mixed.Suffixes, "example-bot.com") {
		t.Fatalf("%+v", mixed)
	}
	for _, x := range mixed.Suffixes {
		if strings.Contains(x, "amazonaws") || x == "co.uk" {
			t.Fatal(x)
		}
	}
	sfx := NewWithOptions(Options{CrawlerDNS: true}).Stats().Crawlers.DNS.Suffixes
	if !contains(sfx, "google-proxy-*.google.com") || !contains(sfx, "rate-limited-proxy-*.google.com") || !contains(sfx, "googlebot.com") || contains(sfx, "google.com") || !contains(sfx, "web.naver.com") {
		t.Fatal(sfx)
	}
}

func contains(list []string, want string) bool {
	for _, x := range list {
		if x == want {
			return true
		}
	}
	return false
}

func TestCrawlerDNSExcludeCrawlersAlsoSwitchesOffTheHostNameRule(t *testing.T) {
	const ip, sp = "66.102.6.9", "198.51.100.120"
	r := &fakeResolver{
		ptr: map[string][]string{ip: {"google-proxy-66-102-6-9.google.com"}, sp: {"rate-limited-proxy-198-51-100-120.google.com"}},
		fwd: map[string][]string{"google-proxy-66-102-6-9.google.com": {ip}, "rate-limited-proxy-198-51-100-120.google.com": {sp}},
	}
	on := patientDNS(NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: r}))
	if on.CrawlerOf(ip) != "google-fetchers" || on.VerifyCrawler(sp) != "google-special" {
		t.Fatal("the rules are not in effect")
	}
	off := patientDNS(NewWithOptions(Options{CrawlerDNS: true, ExcludeCrawlers: []string{"google-fetchers"}, CrawlerDNSResolver: r}))
	if off.CrawlerOf(ip) != "" || off.VerifyCrawler(ip) != "" {
		t.Fatal("an excluded operator is still recognised by its host-name rule")
	}
	if code(off, ip, "/.env") != 200 || code(off, ip, "/") != 403 {
		t.Fatal("an excluded operator did not get the ordinary rules")
	}
	if off.VerifyCrawler(sp) != "google-special" || contains(off.Stats().Crawlers.DNS.Suffixes, "google-proxy-*.google.com") {
		t.Fatal("another operator was affected")
	}
	both := NewWithOptions(Options{CrawlerDNS: true, ExcludeCrawlers: []string{"google-special", "googlebot"}, CrawlerDNSResolver: r})
	if both.VerifyCrawler(sp) != "" {
		t.Fatal("google-special still verified")
	}
	for _, x := range both.Stats().Crawlers.DNS.Suffixes {
		if strings.HasPrefix(x, "rate-limited") || x == "googlebot.com" {
			t.Fatal(x)
		}
	}
}

func TestCrawlerAddressSpellingsAZoneIdentifierExistsOnlyOnIPv6(t *testing.T) {
	p := loadCrawlerPolicy(t)
	sh := NewWithOptions(Options{})
	for _, c := range p.IPs {
		if got := sh.CrawlerOf(c.IP); got != c.ID {
			t.Fatalf("%s: %q, want %q", c.IP, got, c.ID)
		}
	}
}

func TestCrawlerUpdateAListThatSuddenlyCoversMuchOfTheAddressSpaceIsNotTaken(t *testing.T) {
	v := loadCrawlerVectors(t)
	sh := NewWithOptions(Options{})
	var flood []string
	for a := 11; len(flood) < 2000; a++ {
		for b := 0; b < 256 && len(flood) < 2000; b += 16 {
			if a != 100 && a != 127 && a != 169 && a != 172 && a != 192 {
				flood = append(flood, fmt.Sprintf("%d.%d.0.0/12", a, b))
			}
		}
	}
	load := func(s *Shield, id string, list ...string) CrawlerReport {
		return s.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{id: list}}, "test")
	}
	rep := load(sh, "discord", flood...)
	if len(rep.Updated) != 0 || rep.Kept["discord"] != "grew from 20 to 2000 entries" {
		t.Fatalf("%+v", rep)
	}
	for _, ip := range []string{"185.220.101.5", "1.1.1.1", "11.16.0.1"} {
		if sh.CrawlerOf(ip) != "" {
			t.Fatal(ip)
		}
	}
	if sh.CrawlerOf(v.Sample["discord"]) != "discord" || sh.Stats().Crawlers.Source != "builtin" {
		t.Fatal("the table changed")
	}
	want := func(s *Shield, id string, list []string, pattern string) {
		t.Helper()
		got := load(s, id, list...).Kept[id]
		if !regexp.MustCompile(pattern).MatchString(got) {
			t.Fatalf("%s: %q does not match %s", id, got, pattern)
		}
	}
	want(sh, "discord", blocksOf(60, 12), `^covers 62914560 IPv4 addresses, more than the 2097152 allowed for one operator$`)
	want(sh, "discord", blocksOf(10, 16), `^covers 655360 IPv4 addresses, more than 3 times the 20 in use$`)
	want(sh, "discord", append(blocksOf(12, 32), "11.0.0.0/17"), `more than 3 times the 20 in use$`)
	if rep := load(sh, "discord", append(blocksOf(40, 32), "11.0.0.0/19")...); !reflect.DeepEqual(rep.Updated, []string{"discord"}) || sh.CrawlerOf("11.0.8.77") != "discord" {
		t.Fatalf("%+v", rep)
	}
	if rep := load(NewWithOptions(Options{}), "meta", append(metaOwn(), "8.8.0.0/12")...); !reflect.DeepEqual(rep.Updated, []string{"meta"}) {
		t.Fatalf("%+v", rep)
	}
	want(NewWithOptions(Options{}), "meta", append(metaOwn(), "8.0.0.0/12", "9.0.0.0/12"), `^covers 2104064 IPv4 addresses, more than the 2097152 allowed for one operator$`)
	tg := []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20"}
	want(NewWithOptions(Options{}), "telegram", append(append([]string{}, tg...), "2a0a:f280::/32", "2001:db8::/24"), `^covers 1103806595072 IPv6 /64s, more than the 1099511627776 allowed for one operator$`)
	if rep := load(NewWithOptions(Options{}), "telegram", append(append([]string{}, tg...), "2a0a:f280::/32", "2001:db8::/32")...); !reflect.DeepEqual(rep.Updated, []string{"telegram"}) {
		t.Fatalf("%+v", rep)
	}
}

func TestCrawlerUpdateAllOperatorsTogetherAreHeldToALimitAsWell(t *testing.T) {
	sh := NewWithOptions(Options{})
	sh.crw.lists = map[string][]string{"meta": {"11.0.0.0/12", "11.16.0.0/12"}, "google-agents": {"12.0.0.0/12", "12.16.0.0/12"}, "telegram": {"91.108.4.0/22", "91.108.8.0/22"}}
	tg := []string{"91.108.4.0/22", "91.108.8.0/22", "149.154.160.0/20"}
	rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"telegram": tg}}, "test")
	if len(rep.Updated) != 0 || rep.Kept["telegram"] != "the combined ranges would cover 4200448 IPv4 addresses and 0 IPv6 /64s, more than the 4194304 and 2199023255552 allowed" {
		t.Fatalf("%+v", rep)
	}
	if sh.CrawlerOf("149.154.160.5") != "" {
		t.Fatal("a refused update changed the table")
	}
	sh.crw.lists["meta"] = []string{"11.0.0.0/12"}
	if rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"telegram": tg}}, "test"); !reflect.DeepEqual(rep.Updated, []string{"telegram"}) || sh.CrawlerOf("149.154.160.5") != "telegram" {
		t.Fatalf("%+v", rep)
	}
}

func TestCrawlerUpdateAListThatIsNotTakenIsReportedAndLogged(t *testing.T) {
	v := loadCrawlerVectors(t)
	var flood []string
	for i := 0; i < 200; i++ {
		flood = append(flood, fmt.Sprintf("%d.%d.0.0/12", 11+(i>>4), (i&15)*16))
	}
	stubCrawlerHTTP(t, func(url string) (int, string, error) {
		if strings.Contains(url, "discord") {
			return 200, prefixesJSON(flood...), nil
		}
		return 500, "", nil
	})
	log := &eventLog{}
	sh := NewWithOptions(Options{OnEvent: log.add})
	rep := sh.RefreshCrawlerRanges(context.Background())
	if len(rep.Updated) != 0 || rep.Kept["discord"] != "grew from 20 to 200 entries" || rep.Kept["bingbot"] != "HTTP 500" {
		t.Fatalf("%+v", rep)
	}
	if sh.CrawlerOf("11.16.0.1") != "" || sh.CrawlerOf(v.Sample["discord"]) != "discord" {
		t.Fatal("the table changed")
	}
	codes := logCodes(log, "crawlers_")
	if !reflect.DeepEqual(codes, []string{"crawlers_update_kept"}) {
		t.Fatal(codes)
	}
	for _, e := range log.of("log") {
		if e.Code == "crawlers_update_kept" && !regexp.MustCompile(`kept for discord \(grew from 20 to 200 entries\)`).MatchString(e.Message) {
			t.Fatal(e.Message)
		}
	}
}

func TestCrawlerUpdateAListThatGrewByMoreThanHalfIsTakenAndLogged(t *testing.T) {
	log := &eventLog{}
	sh := NewWithOptions(Options{OnEvent: log.add})
	rep := sh.LoadCrawlerRanges(CrawlerRanges{Ops: map[string][]string{"meta": append(metaOwn(), "8.8.0.0/12")}}, "test")
	if !reflect.DeepEqual(rep.Updated, []string{"meta"}) || !reflect.DeepEqual(logCodes(log, "crawlers_"), []string{"crawlers_list_grew"}) {
		t.Fatalf("%+v %v", rep, logCodes(log, "crawlers_"))
	}
	for _, e := range log.of("log") {
		if e.Code == "crawlers_list_grew" && !regexp.MustCompile(`^Crawler ranges: a list grew by more than half \(meta 530432 to 1055488 IPv4 addresses\)\.`).MatchString(e.Message) {
			t.Fatal(e.Message)
		}
	}
}
