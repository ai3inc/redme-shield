package redmeshield

// Reproducible in-process micro-benchmarks (no sockets): `cd go && go test -run '^$' -bench . -benchtime 200000x`
// They measure the middleware's own cost per request with httptest recorders, not network or framework time.

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const benchUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func benchBigLists() listsDoc {
	d := listsDoc{Version: "bench-1", DynamicDecoys: map[string]string{"/phpinfo.php": "env"}}
	for i := 0; i < 50000; i++ {
		d.IP = append(d.IP, fmt.Sprintf("203.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255))
	}
	for i := 0; i < 10000; i++ {
		d.CIDR = append(d.CIDR, fmt.Sprintf("45.%d.%d.0/24", (i>>8)&255, i&255))
	}
	for i := 0; i < 64; i++ {
		d.DynamicPrefixes = append(d.DynamicPrefixes, fmt.Sprintf("/cve-probe-%d/", i))
		d.DynamicUAs = append(d.DynamicUAs, fmt.Sprintf("evilscanner-%d", i))
	}
	return d
}

func benchReq(i int, target, peer, ua string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://app.example.com"+target, nil)
	if peer == "" {
		peer = fmt.Sprintf("198.51.%d.%d", (i>>8)&255, i&255)
	}
	r.RemoteAddr = peer + ":44321"
	r.Header.Set("User-Agent", ua)
	r.Header.Set("Accept", "text/html,application/json")
	r.Header.Set("Cookie", "sid=abc123def456; theme=dark")
	r.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.abcdefghijklmnopqrstuvwxyz012345")
	return r
}

type nopWriter struct{ h http.Header }

func (w *nopWriter) Header() http.Header         { return w.h }
func (w *nopWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nopWriter) WriteHeader(int)             {}

func benchRun(b *testing.B, sh *Shield, mk func(i int) *http.Request, fresh bool) {
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	reqs := make([]*http.Request, 1024)
	for i := range reqs {
		reqs[i] = mk(i)
	}
	var freshReqs []*http.Request
	if fresh {
		freshReqs = make([]*http.Request, b.N)
		for i := range freshReqs {
			freshReqs[i] = mk(i + 50000)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := &nopWriter{h: http.Header{}}
		if fresh {
			h.ServeHTTP(w, freshReqs[i])
		} else {
			h.ServeHTTP(w, reqs[i&1023])
		}
	}
}

func BenchmarkNormal(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/api/orders?id=1&page=2", "", benchUA) }, false)
}

func BenchmarkNormalBigLists(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	sh.lists = compile(benchBigLists(), false)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/api/orders?id=1&page=2", "", benchUA) }, false)
}

func BenchmarkNormalProxied(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	benchRun(b, sh, func(i int) *http.Request {
		r := benchReq(i, "/api/orders?id=1", "10.0.0.7", benchUA)
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d, 172.70.1.1", (i>>8)&255, i&255))
		return r
	}, false)
}

func BenchmarkBigHeaders8kBigLists(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	sh.lists = compile(benchBigLists(), false)
	ua := "Mozilla/5.0 " + strings.Repeat("x", 8000)
	q := "/search?q=" + strings.Repeat("a", 8000)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, q, "", ua) }, false)
}

func BenchmarkBigHeaders900kBigLists(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	sh.lists = compile(benchBigLists(), false)
	ua := "Mozilla/5.0 " + strings.Repeat("x", 900000)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/search?q=1", "", ua) }, false)
}

func BenchmarkDecoyFloodUniqueIPs(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	benchRun(b, sh, func(i int) *http.Request {
		return benchReq(i, "/.env", fmt.Sprintf("%d.%d.%d.%d", 11+(i%200), (i>>16)&255, (i>>8)&255, i&255), benchUA)
	}, true)
}

func BenchmarkBlockedIP(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	sh.quarantineIP("8.8.4.4", 3600_000_000_000)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/api/orders", "8.8.4.4", benchUA) }, false)
}

// Known crawlers: the table is consulted only when a rule is about to act, so these are the paths that pay for it.
func BenchmarkCrawlerDecoyPass(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	if sh.CrawlerOf("31.13.64.1") == "" {
		b.Skip("31.13.64.0/18 is no longer in the snapshot")
	}
	benchRun(b, sh, func(i int) *http.Request {
		return benchReq(i, "/.env", fmt.Sprintf("31.13.%d.%d", 64+((i>>8)&63), i&255), benchUA)
	}, false)
}

type benchNoPTR struct{}

func (benchNoPTR) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (benchNoPTR) LookupHost(ctx context.Context, host string) ([]string, error) { return nil, nil }

func BenchmarkBlockedIPDNSOn(b *testing.B) {
	sh := NewWithOptions(Options{CrawlerDNS: true, CrawlerDNSResolver: benchNoPTR{}})
	sh.VerifyCrawler("8.8.4.4")
	sh.quarantineIP("8.8.4.4", 3600_000_000_000)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/api/orders", "8.8.4.4", benchUA) }, false)
}

// A paired engine with a signed policy in force: 2,000 addresses shared by other servers of the workspace are
// loaded and request totals are counted.
func benchFleetShield(b *testing.B) *Shield {
	h := newRuleServer(Options{})
	q := make([]any, 0, 2000)
	for i := 0; i < 2000; i++ {
		q = append(q, []any{fmt.Sprintf("45.%d.%d.%d", (i>>14)&255, (i>>6)&255, (i&63)+1), time.Now().Unix() + 3600})
	}
	h.doc = map[string]any{"version": "bench-fleet-1", "ent": map[string]any{"plan": "pro"}, "policy": map[string]any{"rev": 1, "fleet": map[string]any{"q": q}}}
	if !h.sh.RefreshNow() || h.sh.Stats().Fleet.Addresses != 2000 {
		b.Fatal("the benchmark policy was not applied")
	}
	return h.sh
}

func BenchmarkNormalFleet2000(b *testing.B) {
	benchRun(b, benchFleetShield(b), func(i int) *http.Request { return benchReq(i, "/api/orders?id=1&page=2", "", benchUA) }, false)
}

func BenchmarkFleetRefused(b *testing.B) {
	benchRun(b, benchFleetShield(b), func(i int) *http.Request {
		return benchReq(i, "/api/orders", fmt.Sprintf("45.0.%d.%d", (i>>6)&31, (i&63)+1), benchUA)
	}, false)
}

// Response check. Each benchmark is the cost of one request AND its response through the middleware: the handler
// sets a content type and writes the body to a writer that does nothing. `Off` is an engine with the check off, `On`
// the same response with the check in swap mode and nothing to find; bench/check.py limits the difference.
// `SSEPiece` reports the cost per written piece of a 1,000-piece stream. Every prefix in the policy is made up.
func benchDLPShield(b *testing.B, o Options) *Shield {
	rules := []any{}
	for i, c := range "bcdfghjk" {
		rules = append(rules, map[string]any{"id": fmt.Sprintf("k%d", i), "kind": "prefix_token", "class": "api_key", "anchor": "zz" + string(c) + "-test-", "charset": "b64url", "min": 40, "max": 200, "act": "swap"})
	}
	rules = append(rules,
		map[string]any{"id": "f1", "kind": "fixed_token", "class": "cloud_key", "anchor": "ZZKY", "charset": "b32upper", "len": 20, "act": "swap"},
		map[string]any{"id": "p1", "kind": "pem_block", "class": "private_key", "act": "swap"},
		map[string]any{"id": "u1", "kind": "uri_password", "class": "db_uri", "schemes": []any{"zzdb", "zzcache", "zzqueue"}, "act": "swap"},
		map[string]any{"id": "c1", "kind": "luhn_card", "class": "card", "act": "mask"},
		map[string]any{"id": "v1", "kind": "vault", "class": "env_secret", "act": "swap"})
	if o.DLPEnvSwap {
		for i := 0; i < 64; i++ {
			o.DLPEnv = append(o.DLPEnv, fmt.Sprintf("ZZ_BENCH_SECRET_%d", i))
			b.Setenv(fmt.Sprintf("ZZ_BENCH_SECRET_%d", i), string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[i%62])+"zZ-Bench_0123456789-"+fmt.Sprintf("%020x", uint64(i)*0x9e3779b97f4a7c15))
		}
	}
	h := newRuleServer(o)
	h.doc = map[string]any{"version": "bench-dlp-1", "ent": map[string]any{"plan": "pro"}, "policy": map[string]any{"rev": 1, "dlp": map[string]any{"mode": "swap", "salt": "bench", "rules": rules}}}
	want := "off"
	if o.DLP != "" {
		want = o.DLP
	}
	if !h.sh.RefreshNow() || h.sh.Stats().DLP.Mode != want || (o.DLPEnvSwap && h.sh.Stats().DLP.EnvValues < 64) {
		b.Fatalf("the benchmark policy was not applied: %+v", h.sh.Stats().DLP)
	}
	return h.sh
}

func benchDLPBodies() (json10k, html1m, piece, png []byte) {
	seed := 42
	rnd := func(n int) int { seed = (seed*1103515245 + 12345) & 0x7fffffff; return seed % n }
	words := []string{"account", "report", "summary", "invoice", "project", "member", "settings", "release", "pipeline", "dashboard"}
	hx := func(n int) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteByte("0123456789abcdef"[rnd(16)])
		}
		return sb.String()
	}
	var js strings.Builder
	js.WriteString("[")
	for js.Len() < 10000 {
		fmt.Fprintf(&js, `{"id":%d,"uuid":"%s-%s-%s-%s-%s","name":"%s %s","at":%d,"price":%d.%02d,"sha":"%s"},`, 100000+rnd(899999), hx(8), hx(4), hx(4), hx(4), hx(12), words[rnd(10)], words[rnd(10)], 1765700000000+rnd(99999), rnd(999), rnd(99), hx(40))
	}
	js.WriteString("{}]")
	var ht strings.Builder
	ht.WriteString("<!doctype html><html><body>")
	for ht.Len() < 1048576 {
		fmt.Fprintf(&ht, "<div class=\"row\"><a href=\"/%s/%d\">%s %s</a><span>%s</span><p>Lorem ipsum dolor sit amet, consectetur adipiscing elit %d.</p></div>\n", words[rnd(10)], rnd(99999), words[rnd(10)], words[rnd(10)], hx(16), rnd(999))
	}
	return []byte(js.String()), []byte(ht.String()), []byte("data: {\"id\":\"msg_01\",\"index\":0,\"delta\":{\"type\":\"text\",\"text\":\" hello\"}}\n\n"), bytes.Repeat([]byte{0x89}, 10000)
}

func benchDLP(b *testing.B, sh *Shield, ctype string, body []byte, pieces int) {
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ctype)
		if pieces == 0 {
			_, _ = w.Write(body)
			return
		}
		for i := 0; i < pieces; i++ {
			_, _ = w.Write(body)
		}
	}))
	reqs := make([]*http.Request, 1024)
	for i := range reqs {
		reqs[i] = benchReq(i, "/api/orders?id=1&page=2", "", benchUA)
	}
	w := &nopWriter{h: http.Header{}}
	b.ReportAllocs()
	b.ResetTimer()
	n := b.N
	if pieces > 0 {
		n = b.N/pieces + 1 // ns/op is then the cost of one piece
	}
	for i := 0; i < n; i++ {
		h.ServeHTTP(w, reqs[i&1023])
	}
	b.StopTimer()
	if st := sh.Stats().DLP; st.Hits != 0 {
		b.Fatal("the benchmark bodies must hold nothing to find")
	}
}

func BenchmarkDLPOff10kJSON(b *testing.B) {
	j, _, _, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{}), "application/json", j, 0)
}
func BenchmarkDLPOn10kJSON(b *testing.B) {
	j, _, _, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "application/json", j, 0)
}
func BenchmarkDLPOnVault6410kJSON(b *testing.B) {
	j, _, _, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap", DLPEnvSwap: true}), "application/json", j, 0)
}
func BenchmarkDLPOff1mHTML(b *testing.B) {
	_, h, _, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{}), "text/html; charset=utf-8", h, 0)
}
func BenchmarkDLPOn1mHTML(b *testing.B) {
	_, h, _, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "text/html; charset=utf-8", h, 0)
}

// The costliest text there is for the check: a megabyte of lines that each start a key block and never end one.
func benchWorst1m() []byte {
	return bytes.Repeat([]byte("-----BEGIN A PRIVATE KEY-----\n"), 1048576/30+1)[:1048576]
}
func BenchmarkDLPOffWorst1m(b *testing.B) {
	benchDLP(b, benchDLPShield(b, Options{}), "text/plain; charset=utf-8", benchWorst1m(), 0)
}
func BenchmarkDLPOnWorst1m(b *testing.B) {
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "text/plain; charset=utf-8", benchWorst1m(), 0)
}

// The same lines, sixteen megabytes written as one piece: the end of a key block is looked for within the length of
// a block, so the time limit still ends the check close to the limit.
func BenchmarkDLPOffWorst16m(b *testing.B) {
	benchDLP(b, benchDLPShield(b, Options{}), "text/plain; charset=utf-8", bytes.Repeat(benchWorst1m(), 16), 0)
}
func BenchmarkDLPOnWorst16m(b *testing.B) {
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "text/plain; charset=utf-8", bytes.Repeat(benchWorst1m(), 16), 0)
}
func BenchmarkDLPOffSSEPiece(b *testing.B) {
	_, _, p, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{}), "text/event-stream", p, 1000)
}
func BenchmarkDLPOnSSEPiece(b *testing.B) {
	_, _, p, _ := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "text/event-stream", p, 1000)
}
func BenchmarkDLPOffNotTarget(b *testing.B) {
	_, _, _, p := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{}), "image/png", p, 0)
}
func BenchmarkDLPOnNotTarget(b *testing.B) {
	_, _, _, p := benchDLPBodies()
	benchDLP(b, benchDLPShield(b, Options{DLP: "swap"}), "image/png", p, 0)
}

// Follow-up pages. `NormalMazeOn`: an ordinary request while the section is in force (one more string comparison).
// `MazePage`: one page written for a quarantined address. `MazeRefused`: the same request once a limit is reached
// (the ordinary refusal). `MazeFloodNormal`: an ordinary request with twenty requests for pages between every two
// of them (only the ordinary request is timed).
func benchMazeShield(b *testing.B) (*Shield, []string, []string) {
	v := loadMazeVectors(b)
	wide := map[string]int{"per_ip_min": 120, "global_min": 6000, "session_reqs": 2000}
	sh := NewWithOptions(Options{Seed: v.Seed, URL: v.URL, MazeLimits: wide})
	if why := sh.mazeTry(v.section(map[string]any{"limits": map[string]any{"per_ip_min": 120.0, "global_min": 6000.0, "session_reqs": 2000.0}}), "on", "go", nil); why != "" {
		b.Fatal(why)
	}
	t0 := time.Now().Unix() - 7200
	ips, links := make([]string, 512), make([]string, 512)
	for i := range ips {
		ips[i] = fmt.Sprintf("45.%d.%d.7", 70+(i>>6), i&63)
		mazeQuarantine(sh, ips[i])
		links[i] = sh.maze.Load().prefix + sh.mazeToken(t0, sh.orig(ips[i]), fmt.Sprintf("%08x", i), 1+i%3, i)
	}
	return sh, ips, links
}

func BenchmarkNormalMazeOn(b *testing.B) {
	sh, _, _ := benchMazeShield(b)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, "/api/orders?id=1&page=2", "", benchUA) }, false)
}

func BenchmarkMazePage(b *testing.B) {
	sh, ips, links := benchMazeShield(b)
	var clock atomic.Int64
	sh.mzClock = func() time.Duration { return time.Duration(clock.Add(1)) * time.Second } // no limit is reached
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, links[i&511], ips[i&511], benchUA) }, false)
	if st := sh.Stats().Maze; st.RefusedCap != 0 || st.Served == 0 {
		b.Fatalf("the benchmark pages were not served: %+v", st)
	}
}

func BenchmarkMazeRefused(b *testing.B) {
	sh, ips, links := benchMazeShield(b)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, links[0], ips[0], benchUA) }, false)
	if b.N > 1000 && sh.Stats().Maze.RefusedCap == 0 {
		b.Fatal("the benchmark refusals did not happen")
	}
}

func BenchmarkMazeFloodNormal(b *testing.B) {
	sh, ips, links := benchMazeShield(b)
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	normal := make([]*http.Request, 1024)
	flood := make([]*http.Request, 512)
	for i := range normal {
		normal[i] = benchReq(i, "/api/orders?id=1&page=2", "", benchUA)
	}
	for i := range flood {
		flood[i] = benchReq(i, links[i], ips[i], benchUA)
	}
	k := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		for j := 0; j < 20; j++ {
			k++
			h.ServeHTTP(&nopWriter{h: http.Header{}}, flood[k&511])
		}
		b.StartTimer()
		h.ServeHTTP(&nopWriter{h: http.Header{}}, normal[i&1023])
	}
}
