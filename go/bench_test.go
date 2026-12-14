package redmeshield

// Reproducible in-process micro-benchmarks (no sockets): `cd go && go test -run '^$' -bench . -benchtime 200000x`
// They measure the middleware's own cost per request with httptest recorders, not network or framework time.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	sh.lists = compile(benchBigLists())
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
	sh.lists = compile(benchBigLists())
	ua := "Mozilla/5.0 " + strings.Repeat("x", 8000)
	q := "/search?q=" + strings.Repeat("a", 8000)
	benchRun(b, sh, func(i int) *http.Request { return benchReq(i, q, "", ua) }, false)
}

func BenchmarkBigHeaders900kBigLists(b *testing.B) {
	sh := New("https://redme.ai", "", "")
	sh.lists = compile(benchBigLists())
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
