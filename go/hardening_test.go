package redmeshield

// 6.1.0 hardening tests (Go). Pure in-process: no sockets are opened; cloud calls use a stub RoundTripper.

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		if strings.HasPrefix(k, "REDME_SHIELD_") {
			os.Unsetenv(k)
		}
	}
	os.Setenv("REDME_SHIELD_QUIET", "1")
	os.Exit(m.Run())
}

type vecStep struct {
	Peer            string            `json:"peer"`
	Path            string            `json:"path"`
	Query           string            `json:"query"`
	Want            any               `json:"want"`
	Headers         map[string]string `json:"headers"`
	CanaryFrom      *int              `json:"canary_from"`
	CanaryIn        string            `json:"canary_in"`
	Planted         []string          `json:"planted"` // [label, kind]: the canary of the step is this planted canary
	NoToken         bool              `json:"no_token"`
	Custom403       bool              `json:"custom_403"`
	CanaryQueryFrom *int              `json:"canary_query_from"`
	CanaryPad       int               `json:"canary_pad"`
	CanaryStuff     int               `json:"canary_stuff"`    // look-alike tokens sent before the canary
	CanaryStuffIn   string            `json:"canary_stuff_in"` // "same": in front of it in the Authorization value; else in an X-Pad header
	CanaryAlso      string            `json:"canary_also"`     // the canary is sent a second time: "plain_header" or "query"
	CanaryJunk      int               `json:"canary_junk"`     // this many headers "x-junk-<i>: 1" are sent as well
	BodyNotContains string            `json:"body_not_contains"`
	BodyContains    string            `json:"body_contains"`
}

type vecConfig struct {
	Mode            string   `json:"mode"`
	MirageMode      string   `json:"mirage_mode"`
	TrustProxy      *bool    `json:"trust_proxy"`
	TrustProxyHops  int      `json:"trust_proxy_hops"`
	TrustedProxies  []string `json:"trusted_proxies"`
	ClientIPHeader  string   `json:"client_ip_header"`
	AllowPaths      []string `json:"allow_paths"`
	AllowIPs        []string `json:"allow_ips"`
	ProtectedHeader string   `json:"protected_header"`
	TestToken       string   `json:"test_token"`
	Disabled        bool     `json:"disabled"`
	Seed            string   `json:"seed"`
	DecoyNotice     string   `json:"decoy_notice"`
	ScannerUA       string   `json:"scanner_ua"`
	NeverPaths      string   `json:"never_paths"`
	QuarantineScope string   `json:"quarantine_scope"`
	BlockStatus     int      `json:"block_status"`
	BlockBody       string   `json:"block_body"`
}

type vectors struct {
	HeaderShape []struct {
		Headers map[string]string `json:"headers"`
		Want    string            `json:"want"`
	} `json:"header_shape"`
	CanonicalEmail []struct{ In, Out string } `json:"canonical_email"`
	RulesTooBroad  []struct {
		Kind, Value string
		Broad       bool
	} `json:"rules_too_broad"`
	ClientIP []struct {
		Name    string            `json:"name"`
		Config  vecConfig         `json:"config"`
		Peer    string            `json:"peer"`
		Headers map[string]string `json:"headers"`
		IP      string            `json:"ip"`
		Scope   string            `json:"scope"`
	} `json:"client_ip"`
	Scenarios []struct {
		Name   string    `json:"name"`
		Config vecConfig `json:"config"`
		Lists  *listsDoc `json:"lists"`
		Steps  []vecStep `json:"steps"`
		Stats  *struct {
			WouldBlockMin    *int64 `json:"would_block_min"`
			Blocked          *int64 `json:"blocked"`
			ProtectedHitsMin *int64 `json:"protected_hits_min"`
			TestRequests     *int64 `json:"test_requests"`
			ScannerUAMin     *int64 `json:"scanner_ua_min"`
			CanarySeen       *int64 `json:"canary_seen"`
		} `json:"stats"`
		MaxMsPerStep float64 `json:"max_ms_per_step"`
	} `json:"scenarios"`
}

func loadVectors(t *testing.T) vectors {
	raw, err := os.ReadFile("../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mkShield(c vecConfig) *Shield {
	o := Options{Mode: c.Mode, MirageMode: c.MirageMode, TrustProxyHops: c.TrustProxyHops, TrustedProxies: c.TrustedProxies,
		ClientIPHeader: c.ClientIPHeader, AllowPaths: c.AllowPaths, AllowIPs: c.AllowIPs, TestToken: c.TestToken, Disabled: c.Disabled,
		Seed: c.Seed, DecoyNotice: c.DecoyNotice, ScannerUA: c.ScannerUA, NeverPaths: c.NeverPaths, QuarantineScope: c.QuarantineScope, BlockStatus: c.BlockStatus, BlockBody: c.BlockBody}
	if c.TrustProxy != nil && !*c.TrustProxy {
		o.NoTrustProxy = true
	}
	if c.ProtectedHeader != "" {
		h := c.ProtectedHeader
		o.IsProtected = func(r *http.Request) bool { return r.Header.Get(h) != "" }
	}
	return NewWithOptions(o)
}

func mkReq(peer, path, query string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	r.URL.Path = path
	r.URL.RawQuery = query
	if strings.Contains(peer, ":") {
		r.RemoteAddr = "[" + peer + "]:40000"
	} else {
		r.RemoteAddr = peer + ":40000"
	}
	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			r.Host = v
		} else {
			r.Header.Set(k, v)
		}
	}
	return r
}

func TestSharedVectorsHeaderShape(t *testing.T) {
	for _, c := range loadVectors(t).HeaderShape {
		if got := headerShape(mkReq("203.0.113.10", "/", "", c.Headers).Header); got != c.Want {
			t.Errorf("%v: %q want %q", c.Headers, got, c.Want)
		}
	}
}

func TestSharedVectorsShapePath(t *testing.T) {
	raw, err := os.ReadFile("../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ShapePath []struct {
			In, Out string
			Words   *bool
		} `json:"shape_path"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.ShapePath) < 10 {
		t.Fatal(err, len(v.ShapePath))
	}
	for _, c := range v.ShapePath {
		if got := ShapePath(c.In, c.Words == nil || *c.Words); got != c.Out {
			t.Errorf("%q: %q want %q", c.In, got, c.Out)
		}
	}
}

func TestSharedVectorsRulesTooBroad(t *testing.T) {
	for _, c := range loadVectors(t).RulesTooBroad {
		if got := RuleIsTooBroad(c.Kind, c.Value); got != c.Broad {
			t.Errorf("%s:%s broad=%v want %v", c.Kind, c.Value, got, c.Broad)
		}
	}
}

func TestSharedVectorsClientIP(t *testing.T) {
	for _, c := range loadVectors(t).ClientIP {
		sh := mkShield(c.Config)
		ip, scope := sh.ResolveClient(mkReq(c.Peer, "/", "", c.Headers))
		gotIP, gotScope := "", ""
		if ip.IsValid() {
			gotIP = ip.String()
		}
		if scope.IsValid() {
			gotScope = scope.String()
		}
		if gotIP != c.IP || gotScope != c.Scope {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", c.Name, gotIP, gotScope, c.IP, c.Scope)
		}
	}
}

// A canary is "<4-character prefix>_<32 hex>"; prefix and key derive from the installation's seed.
var canaryFind = regexp.MustCompile(`[a-z][a-z0-9]{3}_[0-9a-f]{32}`)

func TestSharedScenarios(t *testing.T) {
	for _, sc := range loadVectors(t).Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			sh := mkShield(sc.Config)
			if sc.Lists != nil {
				sh.lists = compile(*sc.Lists, false)
			}
			h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("APP-OK"))
			}))
			var bodies []string
			for i, step := range sc.Steps {
				headers := map[string]string{}
				for k, v := range step.Headers {
					headers[k] = v
				}
				pad := strings.Repeat("x", step.CanaryPad)
				query := step.Query
				var authLines []string // an Authorization header sent as two lines
				if step.CanaryFrom != nil || len(step.Planted) == 2 {
					tok := ""
					if len(step.Planted) == 2 {
						var err error
						if tok, err = sh.PlantCanary(step.Planted[0], step.Planted[1]); err != nil {
							t.Fatal(err)
						}
					} else {
						tok = canaryFind.FindString(bodies[*step.CanaryFrom])
					}
					switch step.CanaryIn {
					case "basic":
						headers["authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+tok))
					case "bearer_after_basic":
						headers["authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:pw")) + ", Bearer " + tok
					case "bearer_after_basic_lines":
						authLines = []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("ci:pw")), "Bearer " + tok}
					case "basic_after_basic":
						headers["authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:pw")) + ", Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+tok))
					case "basic_before_bearer":
						headers["authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+tok)) + ", Bearer abc"
					case "cookie":
						headers["cookie"] = "theme=dark; session=" + tok + "; x=1"
					case "header":
						headers["x-internal-token"] = tok
					case "query_encoded":
						query = "next=%2Fhome&key=" + strings.Replace(tok, "_", "%5F", 1)
					case "referer":
						headers["referer"] = "https://forum.example/t?x=" + tok
					case "plain_header":
						headers["x-request-note"] = tok
					case "path":
						step.Path = step.Path + "/" + tok + ".png"
					default:
						headers["authorization"] = "Bearer " + pad + " " + tok
					}
					if step.CanaryStuff > 0 {
						// Look-alikes: the first five characters of the token and one hex digit repeated 32 times.
						fakes := make([]string, step.CanaryStuff)
						for k := range fakes {
							fakes[k] = tok[:5] + strings.Repeat(fmt.Sprintf("%x", k%16), 32)
						}
						if step.CanaryStuffIn == "same" {
							headers["authorization"] = "Bearer " + strings.Join(fakes, " ") + " " + tok
						} else {
							headers["x-pad"] = strings.Join(fakes, " ")
						}
					}
					for k := 0; k < step.CanaryJunk; k++ {
						headers[fmt.Sprintf("x-junk-%d", k)] = "1"
					}
					switch step.CanaryAlso {
					case "plain_header":
						headers["x-request-note"] = tok
					case "query":
						query = "next=" + tok
					}
				}
				if step.CanaryQueryFrom != nil {
					query = "q=" + pad + "&k=" + canaryFind.FindString(bodies[*step.CanaryQueryFrom])
				}
				w := httptest.NewRecorder()
				t0 := time.Now()
				req := mkReq(step.Peer, step.Path, query, headers)
				if authLines != nil {
					req.Header["Authorization"] = authLines
				}
				h.ServeHTTP(w, req)
				ms := float64(time.Since(t0).Microseconds()) / 1000
				body := w.Body.String()
				bodies = append(bodies, body)
				var got any = float64(w.Code)
				if body == "APP-OK" {
					got = "pass"
				}
				if got != step.Want {
					t.Fatalf("step %d %s %.40s: got %v want %v", i, step.Peer, step.Path, got, step.Want)
				}
				if step.Want == float64(200) {
					if !step.NoToken && canaryFind.FindString(body) == "" {
						t.Fatalf("step %d: decoy must carry a canary, got %q", i, body)
					}
					if w.Header().Get("ETag") == "" || w.Header().Get("Last-Modified") == "" || w.Header().Get("Cache-Control") != "private, no-cache" || w.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
						t.Fatalf("step %d: a decoy is served like a static file, got %v", i, w.Header())
					}
					if strings.Contains(body, "rms1_") || strings.Contains(body, "83b4d270") {
						t.Fatalf("step %d: installation-independent marker in decoy", i)
					}
				}
				if step.Want == float64(403) && ((body != "Forbidden\n" && !step.Custom403) || w.Header().Get("Cache-Control") != "private, no-store") {
					t.Fatalf("step %d: a refusal is a stock 403, got %q %v", i, body, w.Header())
				}
				if step.BodyNotContains != "" && strings.Contains(body, step.BodyNotContains) {
					t.Fatalf("step %d: body must not contain %q", i, step.BodyNotContains)
				}
				if step.BodyContains != "" && !strings.Contains(body, step.BodyContains) {
					t.Fatalf("step %d: body must contain %q, got %q", i, step.BodyContains, body)
				}
				if sc.MaxMsPerStep > 0 && ms > sc.MaxMsPerStep {
					t.Fatalf("step %d took %.1fms", i, ms)
				}
			}
			st := sh.Stats()
			if sc.Stats != nil {
				if sc.Stats.WouldBlockMin != nil && st.Observe.WouldBlock < *sc.Stats.WouldBlockMin {
					t.Fatalf("would_block %d", st.Observe.WouldBlock)
				}
				if sc.Stats.Blocked != nil && st.Blocked != *sc.Stats.Blocked {
					t.Fatalf("blocked %d", st.Blocked)
				}
				if sc.Stats.ProtectedHitsMin != nil && st.ProtectedHits < *sc.Stats.ProtectedHitsMin {
					t.Fatalf("protected_hits %d", st.ProtectedHits)
				}
				if sc.Stats.TestRequests != nil && st.TestRequests != *sc.Stats.TestRequests {
					t.Fatalf("test_requests %d", st.TestRequests)
				}
				if sc.Stats.ScannerUAMin != nil && st.ScannerUA < *sc.Stats.ScannerUAMin {
					t.Fatalf("scanner_ua %d", st.ScannerUA)
				}
				if sc.Stats.CanarySeen != nil && st.CanarySeen != *sc.Stats.CanarySeen {
					t.Fatalf("canary_seen %d", st.CanarySeen)
				}
			}
		})
	}
}

// ---- cloud resilience ------------------------------------------------------------------------------------------------

type stubRT struct {
	mu      sync.Mutex
	calls   []*http.Request
	handler func(r *http.Request) (int, string, map[string]string, error)
}

func (s *stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls = append(s.calls, r)
	s.mu.Unlock()
	code, body, hdr, err := s.handler(r)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (s *stubRT) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

// signedAnswer adds the response signature the real rule server puts on a rules document (HTTP 200 of /v1/lists):
// HMAC-SHA256(secret, "resp\n<nonce>\n200\n<sha256 hex of the body>"). An answer that has a signature of its own is left as it is.
func signedAnswer(r *http.Request, code int, body string, hdr map[string]string) map[string]string {
	if code != http.StatusOK || !strings.HasSuffix(r.URL.Path, "/v1/lists") || hdr["X-Shield-Resp-Sig"] != "" {
		return hdr
	}
	sum := sha256.Sum256([]byte(body))
	mac := hmac.New(sha256.New, []byte("shs_test"))
	mac.Write([]byte(fmt.Sprintf("resp\n%s\n200\n%s", r.Header.Get("X-Shield-Nonce"), hex.EncodeToString(sum[:]))))
	out := map[string]string{"X-Shield-Resp-Sig": hex.EncodeToString(mac.Sum(nil))}
	for k, v := range hdr {
		out[k] = v
	}
	return out
}

// cloudShield returns a paired Shield with no background goroutines, wired to a stub transport. The stub rule server
// signs its rules documents, as the real one does (see cloudShieldAs for one that does not).
func cloudShield(o Options, handler func(r *http.Request) (int, string, map[string]string, error)) (*Shield, *stubRT, *[]Event) {
	return cloudShieldAs(o, true, handler)
}

// cloudShieldAs is cloudShield where `sign` says whether the stub signs the rules documents the handler gives (false: the
// handler signs them itself, or leaves the signature out).
func cloudShieldAs(o Options, sign bool, handler func(r *http.Request) (int, string, map[string]string, error)) (*Shield, *stubRT, *[]Event) {
	if sign {
		inner := handler
		handler = func(r *http.Request) (int, string, map[string]string, error) {
			code, body, hdr, err := inner(r)
			if err != nil {
				return code, body, hdr, err
			}
			return code, body, signedAnswer(r, code, body, hdr), nil
		}
	}
	var mu sync.Mutex
	events := &[]Event{}
	o.OnEvent = func(e Event) { mu.Lock(); *events = append(*events, e); mu.Unlock() }
	sh := NewWithOptions(o)
	sh.KeyID, sh.secret, sh.cloudEnabled = "sk_test_000000000000", "shs_test", true
	sh.cloud.state = "starting"
	rt := &stubRT{handler: handler}
	sh.client = &http.Client{Transport: rt, Timeout: time.Second}
	return sh, rt, events
}

func listsOK(r *http.Request) (int, string, map[string]string, error) {
	if strings.HasSuffix(r.URL.Path, "/v1/lists") {
		return 200, `{"version":"v1","ip":["198.51.100.9"],"dynamic_uas":["sqlmap"]}`, nil, nil
	}
	return 200, `{}`, nil, nil
}

func hasEvent(evs *[]Event, typ string) bool {
	for _, e := range *evs {
		if e.Type == typ {
			return true
		}
	}
	return false
}

func serve(sh *Shield, peer, path, ua string) int {
	w := httptest.NewRecorder()
	h := map[string]string{}
	if ua != "" {
		h["user-agent"] = ua
	}
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq(peer, path, "", h))
	return w.Code
}

func TestRateLimitIsNotAnOutage(t *testing.T) {
	var limited atomic.Bool
	sh, rt, _ := cloudShield(Options{}, func(r *http.Request) (int, string, map[string]string, error) {
		if limited.Load() {
			return 429, `{"error":"rate_limited"}`, map[string]string{"Retry-After": "7"}, nil
		}
		return listsOK(r)
	})
	if !sh.RefreshNow() || !sh.BlockedIP("198.51.100.9") {
		t.Fatal("lists should load")
	}
	limited.Store(true)
	for i := 0; i < 10; i++ {
		sh.cloud.pausedUntil = time.Time{}
		sh.RefreshNow()
	}
	st := sh.Stats()
	if st.Cloud.ConsecutiveFailures != 0 || st.Cloud.State == "degraded" {
		t.Fatalf("429 must never count towards 'cloud is down': %+v", st.Cloud)
	}
	if st.Cloud.PausedForS <= 5 || st.Cloud.PausedForS > 7 {
		t.Fatalf("Retry-After not honoured: %.1f", st.Cloud.PausedForS)
	}
	if !sh.BlockedIP("198.51.100.9") || serve(sh, "203.0.113.10", "/.env", "") != 200 {
		t.Fatal("received rules and local decoys stay enforced while rate limited")
	}
	n := rt.n()
	sh.autoEvent("decoy_hit", "203.0.113.99", "/.env", "", "")
	if len(sh.events) != 0 || rt.n() != n {
		t.Fatal("no telemetry while the server asked us to wait")
	}
}

func TestOutageDegradesAnnouncesAndRecovers(t *testing.T) {
	var down atomic.Bool
	sh, rt, events := cloudShield(Options{}, func(r *http.Request) (int, string, map[string]string, error) {
		if down.Load() {
			return 0, "", nil, errors.New("connection refused")
		}
		return listsOK(r)
	})
	sh.RefreshNow()
	down.Store(true)
	for i := 0; i < 3; i++ {
		sh.RefreshNow()
	}
	if sh.Stats().Cloud.State != "degraded" || !hasEvent(events, "cloud_degraded") {
		t.Fatal("expected a locally announced degraded state")
	}
	if !sh.BlockedIP("198.51.100.9") || serve(sh, "203.0.113.1", "/api", "sqlmap/1.8") != 403 || serve(sh, "203.0.113.10", "/.env", "") != 200 {
		t.Fatal("local rules and last received lists must stay enforced during an outage")
	}
	n := rt.n()
	for i := 0; i < 50; i++ {
		serve(sh, fmt.Sprintf("203.0.114.%d", i), "/.env", "")
	}
	if len(sh.events) != 0 || rt.n() != n {
		t.Fatal("no telemetry piles up while the cloud is down")
	}
	down.Store(false)
	if !sh.RefreshNow() || sh.Stats().Cloud.State != "ok" || !hasEvent(events, "cloud_recovered") {
		t.Fatal("expected announced recovery")
	}
}

func TestProbeFloodIsCoalescedAndBudgeted(t *testing.T) {
	sh, _, _ := cloudShield(Options{}, listsOK)
	sh.RefreshNow()
	for i := 0; i < 5000; i++ {
		serve(sh, fmt.Sprintf("11.%d.%d.7", (i>>8)&255, i&255), "/.env", "")
	}
	for i := 0; i < 5000; i++ {
		serve(sh, "203.0.113.10", "/.env", "")
	}
	if len(sh.events) > 21 {
		t.Fatalf("10,000 decoy hits queued %d events; the burst budget is 20", len(sh.events))
	}
	if sh.Stats().Cloud.DroppedEvents < 4000 {
		t.Fatal("dropped events should be counted")
	}
}

func TestStaleListsExpire(t *testing.T) {
	sh, _, events := cloudShield(Options{ListsMaxStale: time.Minute}, listsOK)
	sh.RefreshNow()
	if !sh.BlockedIP("198.51.100.9") {
		t.Fatal("lists should load")
	}
	sh.cloud.listsOK = time.Now().Add(-2 * time.Minute)
	sh.expireListsIfStale()
	if sh.BlockedIP("198.51.100.9") || !sh.Stats().Cloud.ListsExpired || !hasEvent(events, "lists_expired") {
		t.Fatal("stale lists must expire and be announced")
	}
	if serve(sh, "203.0.113.10", "/.env", "") != 200 {
		t.Fatal("built-in rules are unaffected")
	}
	if !sh.RefreshNow() || !sh.BlockedIP("198.51.100.9") {
		t.Fatal("a fresh update restores the lists")
	}
}

func TestResponseSignature(t *testing.T) {
	var tamper, unsigned atomic.Bool
	sh, _, _ := cloudShieldAs(Options{}, false, func(r *http.Request) (int, string, map[string]string, error) {
		body := fmt.Sprintf(`{"version":"%d","ip":["198.51.100.9"]}`, time.Now().UnixNano())
		hdr := map[string]string{}
		if !unsigned.Load() {
			bh := sha256.Sum256([]byte(body))
			m := hmac.New(sha256.New, []byte("shs_test"))
			m.Write([]byte(fmt.Sprintf("resp\n%s\n200\n%s", r.Header.Get("X-Shield-Nonce"), hex.EncodeToString(bh[:]))))
			hdr["X-Shield-Resp-Sig"] = hex.EncodeToString(m.Sum(nil))
		}
		if tamper.Load() {
			body = strings.Replace(body, "198.51.100.9", "198.51.100.8", 1)
		}
		return 200, body, hdr, nil
	})
	if !sh.RefreshNow() || !sh.Stats().Cloud.SignedLists {
		t.Fatal("a signed update should be accepted")
	}
	tamper.Store(true)
	if sh.RefreshNow() || sh.BlockedIP("198.51.100.8") {
		t.Fatal("a tampered update is never applied")
	}
	tamper.Store(false)
	unsigned.Store(true)
	if sh.RefreshNow() {
		t.Fatal("an unsigned update must be refused")
	}
}

func TestAuthFailureClockSkewAndFingerprint(t *testing.T) {
	sh, rt, _ := cloudShield(Options{}, func(r *http.Request) (int, string, map[string]string, error) {
		return 401, `{"error":"bad_signature"}`, map[string]string{"Date": time.Now().Add(-15 * time.Minute).UTC().Format(http.TimeFormat)}, nil
	})
	if sh.RefreshNow() {
		t.Fatal("401 is not success")
	}
	st := sh.Stats()
	if st.Cloud.State != "auth_failed" || st.Cloud.ClockSkewS < 895 || st.Cloud.ClockSkewS > 905 {
		t.Fatalf("unexpected cloud state %+v", st.Cloud)
	}
	if serve(sh, "203.0.113.10", "/.env", "") != 200 {
		t.Fatal("local rules stay active")
	}
	if ua := rt.calls[0].Header.Get("User-Agent"); ua != "redmeshield-go/6-oss sdk/"+SDKVersion || Version != "6-oss" {
		t.Fatalf("fingerprint UA %q", ua)
	}
}

func TestQuarantineStoreBoundedAndStats(t *testing.T) {
	sh := NewWithOptions(Options{})
	for i := 0; i < 6000; i++ {
		sh.quarantineIP(fmt.Sprintf("%d.%d.%d.9", 20+(i%150), (i>>8)&255, i&255), time.Minute)
	}
	if n := len(sh.quarantine); n > 4097 || n < 2000 {
		t.Fatalf("quarantine size %d", n)
	}
	t2 := NewWithOptions(Options{})
	for i := 0; i < 200; i++ {
		t2.quarantineIP(fmt.Sprintf("203.0.113.%d", i), time.Minute)
	}
	if len(t2.quarantine) != 64 {
		t.Fatalf("one /24 can never be quarantined wholesale, got %d", len(t2.quarantine))
	}
	ob := NewWithOptions(Options{Mode: "observe", MirageMode: "observe"})
	for i := 0; i < 4000; i++ {
		p := "/api/x"
		if i%100 == 0 {
			p = "/.env"
		}
		serve(ob, fmt.Sprintf("203.0.113.%d", i%250), p, "")
	}
	st := ob.Stats()
	if st.Requests != 4000 || st.Overhead.Samples < 100 || st.Overhead.P50Us <= 0 || st.Observe.WouldBlock < 40 || st.Blocked != 0 || len(st.Observe.TopPaths) == 0 {
		t.Fatalf("unexpected stats %+v", st)
	}
}

func TestAdversarialInputStaysBounded(t *testing.T) {
	sh := NewWithOptions(Options{})
	sh.lists = compile(listsDoc{DynamicUAs: []string{"sqlmap", "nuclei", "zgrab"}, DynamicPrefixes: []string{"/cve-2025-1/"}}, false)
	big := 1_000_000
	cases := []func() *http.Request{
		func() *http.Request { return mkReq("203.0.113.9", "/"+strings.Repeat("%2e", big/3), "", nil) },
		func() *http.Request { return mkReq("203.0.113.9", "/x", strings.Repeat("a=1&", big/4), nil) },
		func() *http.Request {
			return mkReq("203.0.113.9", "/x", "", map[string]string{"user-agent": strings.Repeat("rms1_", big/5)})
		},
		func() *http.Request {
			return mkReq("203.0.113.9", "/x", "", map[string]string{"authorization": "Bearer " + strings.Repeat("rms1_aaaaaaaa_", big/14)})
		},
		func() *http.Request {
			return mkReq("203.0.113.9", "/x", "", map[string]string{"x-forwarded-for": strings.Repeat("1.1.1.1,", big/8)})
		},
		func() *http.Request { return mkReq("203.0.113.9", "/"+strings.Repeat("A", big)+"/.env", "", nil) },
	}
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) }))
	for i, mk := range cases {
		r := mk()
		w := httptest.NewRecorder()
		t0 := time.Now()
		h.ServeHTTP(w, r)
		if d := time.Since(t0); w.Code != 299 || d > 50*time.Millisecond {
			t.Fatalf("shape %d: code %d in %s", i, w.Code, d)
		}
	}
}

func TestLargeListsLookupIsFlat(t *testing.T) {
	sh := NewWithOptions(Options{})
	sh.lists = compile(benchBigLists(), false)
	if !sh.BlockedIP("45.3.7.200") || sh.BlockedIP("46.3.7.200") {
		t.Fatal("CIDR bucket lookup is wrong")
	}
	t0 := time.Now()
	for i := 0; i < 20000; i++ {
		sh.BlockedIP(fmt.Sprintf("198.51.%d.%d", i&255, (i>>8)&255))
	}
	if us := float64(time.Since(t0).Microseconds()) / 20000; us > 20 {
		t.Fatalf("lookup took %.2fus/op", us)
	}
}

func TestShapePathAndHeaderLines(t *testing.T) {
	cases := map[string][2]string{
		"/reset/AbCdEf0123456789xyzAbCdEf01234": {"/reset/~30", "/~5/~30"},
		"/users/jane.doe@example.com/profile":   {"/users/~20/profile", "/~5/~20/~7"},
		"/wp-login.php":                         {"/wp-login.php", "/~12"},
		"/invite/ABCD-EFGH-JKLM":                {"/invite/~14", "/~6/~14"},
		"/v/123456":                             {"/v/~6", "/~1/~6"},
		"/files/\ud64d\uae38\ub3d9.pdf":         {"/files/~7", "/~5/~7"},
	}
	for in, want := range cases {
		if got := ShapePath(in, true); got != want[0] {
			t.Errorf("ShapePath(%q, true) = %q want %q", in, got, want[0])
		}
		if got := ShapePath(in, false); got != want[1] {
			t.Errorf("ShapePath(%q, false) = %q want %q", in, got, want[1])
		}
	}
	// A canary or a signature on the second line of a repeated header is still seen.
	sh := NewWithOptions(Options{})
	sh.lists = compile(listsDoc{DynamicUAs: []string{"sqlmap"}}, false)
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, mkReq("203.0.113.10", "/.env", "", nil))
	tok := canaryFind.FindString(w.Body.String())
	r := mkReq("198.51.100.77", "/api", "", nil)
	r.Header.Add("Authorization", "Bearer harmless")
	r.Header.Add("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("canary on a second Authorization line: got %d", w.Code)
	}
	r = mkReq("198.51.100.78", "/api", "", nil)
	r.Header.Add("User-Agent", "Mozilla/5.0")
	r.Header.Add("User-Agent", "sqlmap/1.8")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("signature on a second User-Agent line: got %d", w.Code)
	}
}

func hintCodes(o Options, prep func(sh *Shield)) (*Shield, map[string]string) {
	var mu sync.Mutex
	codes := map[string]string{}
	o.OnEvent = func(e Event) {
		if e.Type == "log" {
			mu.Lock()
			codes[e.Code] = e.Message
			mu.Unlock()
		}
	}
	sh := NewWithOptions(o)
	prep(sh)
	return sh, codes
}

func TestSingleProxyAdviceCannotBeInduced(t *testing.T) {
	single := func(sh *Shield, n int, one string, extra map[string]string) {
		for i := 0; i < n; i++ {
			h := map[string]string{"x-forwarded-for": one}
			if one == "" {
				h["x-forwarded-for"] = fmt.Sprintf("198.51.%d.%d", i>>8, i&255)
			}
			for k, v := range extra {
				h[k] = v
			}
			sh.ResolveClient(mkReq("10.0.0.7", "/", "", h))
		}
	}
	age := func(sh *Shield) { sh.obsFirst.Store(sh.obsFirst.Load() - int64(601*time.Second)) }
	sh, codes := hintCodes(Options{}, func(sh *Shield) { single(sh, 300, "", nil); age(sh); single(sh, 800, "", nil) })
	if !strings.Contains(codes["proxy_hint"], "ONLY IF no CDN or other proxy") || sh.explicitProxy() {
		t.Fatalf("genuine single proxy must get the advice (and only advice): %v", codes)
	}
	_, codes = hintCodes(Options{}, func(sh *Shield) {
		for i := 0; i < 20; i++ {
			sh.ResolveClient(mkReq("10.0.0.5", "/", "", map[string]string{"x-forwarded-for": fmt.Sprintf("192.0.2.%d, 198.51.100.7", i)}))
		}
		single(sh, 300, "203.0.113.66", nil)
		age(sh)
		single(sh, 2000, "203.0.113.66", nil)
	})
	if _, ok := codes["proxy_hint"]; ok {
		t.Fatal("requests straight to the origin of a CDN-fronted site must not induce the advice")
	}
	_, codes = hintCodes(Options{}, func(sh *Shield) { single(sh, 300, "203.0.113.66", nil); age(sh); single(sh, 2000, "203.0.113.66", nil) })
	if _, ok := codes["proxy_hint"]; ok {
		t.Fatal("one client address is not enough")
	}
	_, codes = hintCodes(Options{}, func(sh *Shield) { single(sh, 3000, "", nil) })
	if _, ok := codes["proxy_hint"]; ok {
		t.Fatal("not before ten minutes of observation")
	}
	_, codes = hintCodes(Options{}, func(sh *Shield) {
		single(sh, 1, "", map[string]string{"cf-ray": "8a1b2c3d4e5f-ICN"})
		single(sh, 300, "", nil)
		age(sh)
		single(sh, 800, "", nil)
	})
	if _, ok := codes["proxy_hint"]; ok || codes["cdn_hint"] == "" {
		t.Fatalf("a CDN header seen once: no HOPS=1 advice, CDN guidance instead: %v", codes)
	}
}

func TestRiskySettingsCalledOutAtStartAndBrokenBody(t *testing.T) {
	_, c := hintCodes(Options{ClientIPHeader: "cf-connecting-ip"}, func(*Shield) {})
	if c["header_no_ranges"] == "" {
		t.Fatal("header without ranges must warn")
	}
	_, c = hintCodes(Options{ClientIPHeader: "cf-connecting-ip", TrustedProxies: []string{"private", "104.16.0.0/13"}}, func(*Shield) {})
	if c["header_no_ranges"] != "" {
		t.Fatal("header with ranges must not warn")
	}
	_, c = hintCodes(Options{TrustProxyHops: 2}, func(*Shield) {})
	if c["hops_multi"] == "" {
		t.Fatal("hops >= 2 must warn")
	}
	_, c = hintCodes(Options{TrustProxyHops: 1, Seed: "unit-test-seed-0123456789"}, func(*Shield) {})
	if len(c) != 0 {
		t.Fatalf("hops=1 is quiet: %v", c)
	}
	bad, _, _ := cloudShield(Options{}, func(r *http.Request) (int, string, map[string]string, error) { return 200, `{"version":`, nil, nil })
	for i := 0; i < 3; i++ {
		if bad.RefreshNow() {
			t.Fatal("a broken body is not success")
		}
	}
	if bad.Stats().Cloud.State != "degraded" {
		t.Fatalf("a broken 200 body must count as a failure, state=%s", bad.Stats().Cloud.State)
	}
}

// ---- effectiveness review (R1-R13): same behaviour as the Node.js and Python engines ---------------------------------

func TestSeededValuesAreByteIdenticalAcrossEngines(t *testing.T) {
	raw, err := os.ReadFile("../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seeded struct {
			Seed   string `json:"seed"`
			Prefix string `json:"prefix"`
			Mint   string `json:"mint_env_203_0_113_10"`
			Cases  []struct {
				Path, IP, ETag string
				BodySHA256     string `json:"body_sha256"`
				ContentType    string `json:"content_type"`
				LastModified   string `json:"last_modified"`
			} `json:"cases"`
		} `json:"seeded"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	sv := v.Seeded
	sh := NewWithOptions(Options{Seed: sv.Seed})
	if sh.pfx != sv.Prefix || sh.MintCanary("203.0.113.10", "env") != sv.Mint {
		t.Fatalf("prefix %q mint %q", sh.pfx, sh.MintCanary("203.0.113.10", "env"))
	}
	for _, c := range sv.Cases {
		w := httptest.NewRecorder()
		NewWithOptions(Options{Seed: sv.Seed}).Middleware(http.NotFoundHandler()).ServeHTTP(w, mkReq(c.IP, c.Path, "", nil))
		sum := sha256.Sum256(w.Body.Bytes())
		if hex.EncodeToString(sum[:]) != c.BodySHA256 || w.Header().Get("Content-Type") != c.ContentType || w.Header().Get("ETag") != c.ETag || w.Header().Get("Last-Modified") != c.LastModified {
			t.Fatalf("%s: body/headers differ from the shared vector: %v %q", c.Path, w.Header(), w.Body.String())
		}
	}
}

func TestOneClientFindsTheSameMadeUpServerBehindEveryDecoy(t *testing.T) {
	raw, err := os.ReadFile("../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seeded struct {
			Seed      string `json:"seed"`
			OneClient struct {
				IP       string     `json:"ip"`
				SameBody [][]string `json:"same_body"`
				SameDate []string   `json:"same_date"`
				Files    []struct {
					Path, ETag   string
					Texts        []string
					BodySHA256   string `json:"body_sha256"`
					LastModified string `json:"last_modified"`
				} `json:"files"`
			} `json:"one_client"`
			Planted []struct{ Label, Kind, Value string } `json:"planted"`
			Refused [][]string                            `json:"planted_refused"`
		} `json:"seeded"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	sv, oc := v.Seeded, v.Seeded.OneClient
	// observe: the client is not refused after its first decoy, so it can read them all
	sh := NewWithOptions(Options{Seed: sv.Seed, Mode: "observe"})
	get := func(s *Shield, path, ip string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.Middleware(http.NotFoundHandler()).ServeHTTP(w, mkReq(ip, path, "", nil))
		return w
	}
	if len(oc.Files) < 10 {
		t.Fatal("no files")
	}
	for _, f := range oc.Files {
		w := get(sh, f.Path, oc.IP)
		body := w.Body.String()
		for _, text := range f.Texts {
			if !strings.Contains(body, text) {
				t.Errorf("%s: %q is not in the body", f.Path, text)
			}
		}
		sum := sha256.Sum256(w.Body.Bytes())
		if hex.EncodeToString(sum[:]) != f.BodySHA256 || w.Header().Get("ETag") != f.ETag || w.Header().Get("Last-Modified") != f.LastModified {
			t.Errorf("%s: differs from the shared vector: %v %q", f.Path, w.Header(), body)
		}
		// the same file again, and from another worker of the installation: the same bytes and validators
		for _, again := range []*httptest.ResponseRecorder{get(sh, f.Path, oc.IP), get(NewWithOptions(Options{Seed: sv.Seed, Mode: "observe"}), f.Path, oc.IP)} {
			if again.Body.String() != body || again.Header().Get("ETag") != f.ETag || again.Header().Get("Last-Modified") != f.LastModified {
				t.Errorf("%s: not the same answer twice", f.Path)
			}
		}
		// what the headers say about the body is true
		size, _ := strconv.ParseInt(strings.SplitN(strings.Trim(f.ETag, `"`), "-", 2)[0], 16, 64)
		if int(size) != len(body) || w.Header().Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Errorf("%s: validator %s, Content-Length %s, body %d", f.Path, f.ETag, w.Header().Get("Content-Length"), len(body))
		}
	}
	for _, group := range oc.SameBody {
		first := get(sh, group[0], oc.IP)
		for _, p := range group[1:] {
			if w := get(sh, p, oc.IP); w.Body.String() != first.Body.String() || w.Header().Get("ETag") != first.Header().Get("ETag") {
				t.Errorf("%s and %s differ", group[0], p)
			}
		}
	}
	for _, p := range oc.SameDate[1:] {
		if get(sh, p, oc.IP).Header().Get("Last-Modified") != get(sh, oc.SameDate[0], oc.IP).Header().Get("Last-Modified") {
			t.Errorf("%s: the files of a clone carry one date", p)
		}
	}
	other := get(sh, "/.env", "198.51.100.45").Body.String()
	if other == get(sh, "/.env", oc.IP).Body.String() {
		t.Error("another client gets other secrets")
	}
	for _, text := range oc.Files[0].Texts[1:] {
		if !strings.Contains(other, text) {
			t.Errorf("another client finds the same server: %q", text)
		}
	}
	for _, p := range []string{"/.env", "/wp-config.php", "/.aws/credentials"} {
		toks := canaryFind.FindAllString(get(sh, p, oc.IP).Body.String(), -1)
		seen := map[string]bool{}
		for _, tok := range toks {
			if seen[tok] {
				t.Errorf("%s: one secret stands twice", p)
			}
			seen[tok] = true
		}
	}

	// Planted canaries: the same value in every engine, and it says which one it is.
	if len(sv.Planted) < 5 {
		t.Fatal("no planted canaries")
	}
	one := NewWithOptions(Options{Seed: sv.Seed})
	for _, c := range sv.Planted {
		got, err := one.PlantCanary(c.Label, c.Kind)
		if err != nil || got != c.Value {
			t.Fatalf("%s/%s: %q %v, want %q", c.Label, c.Kind, got, err, c.Value)
		}
		core := strings.TrimPrefix(c.Value, "sk_")
		n := canaryMaxWindows
		if !one.VerifyCanary(c.Value) || !one.IsDecoyCredential(c.Value, nil) || one.canaryIn(c.Value, &n) != core[5:17]+"t"+c.Label {
			t.Errorf("%s: not recognised with its label: %q", c.Label, one.canaryIn(c.Value, &n))
		}
		if NewWithOptions(Options{Seed: "another-installation-seed-000000"}).IsDecoyCredential(c.Value, nil) {
			t.Errorf("%s: another installation takes it for its own", c.Label)
		}
	}
	for _, c := range sv.Refused {
		if got, err := one.PlantCanary(c[0], c[1]); err == nil || got != "" {
			t.Errorf("%q/%q: accepted", c[0], c[1])
		}
	}
}

func TestSeedSurvivesRestartAndWorkers(t *testing.T) {
	a := NewWithOptions(Options{Seed: "the-same-seed-on-every-instance-01"})
	w := httptest.NewRecorder()
	a.Middleware(http.NotFoundHandler()).ServeHTTP(w, mkReq("203.0.113.10", "/.env", "", nil))
	tok := canaryFind.FindString(w.Body.String())
	for i := 0; i < 4; i++ {
		worker := NewWithOptions(Options{Seed: "the-same-seed-on-every-instance-01"})
		w := httptest.NewRecorder()
		worker.Middleware(http.NotFoundHandler()).ServeHTTP(w, mkReq("198.51.100.9", "/api", "", map[string]string{"authorization": "Bearer " + tok}))
		if w.Code != 403 {
			t.Fatalf("worker %d did not recognise the canary: %d", i, w.Code)
		}
	}
	if NewWithOptions(Options{Seed: "another-installation-seed-000000"}).VerifyCanary(tok) {
		t.Fatal("another installation must not share prefix or key")
	}
	if NewWithOptions(Options{}).VerifyCanary(NewWithOptions(Options{}).MintCanary("203.0.113.10", "env")) {
		t.Fatal("unseeded processes do not share a key")
	}
	_, codes := hintCodes(Options{}, func(*Shield) {})
	if codes["no_seed"] == "" {
		t.Fatal("missing seed must be announced once")
	}
	js, _ := json.Marshal(a.Stats())
	if strings.Contains(string(js), "the-same-seed") || !a.Stats().CanarySeeded {
		t.Fatal("the seed never appears in Stats()")
	}
	if a.MintCanary("203.0.113.10", "/.env") != a.MintCanary("203.0.113.10", "/.env") || a.MintCanary("203.0.113.11", "/.env") == a.MintCanary("203.0.113.10", "/.env") {
		t.Fatal("canaries are stable per requester and differ between requesters")
	}
}

func TestConditionalRequestAndOperatorVisibility(t *testing.T) {
	var mu sync.Mutex
	var types []string
	var lines []string
	os.Unsetenv("REDME_SHIELD_QUIET")
	sh := NewWithOptions(Options{Seed: "unit-test-seed-0123456789", OnEvent: func(e Event) { mu.Lock(); types = append(types, e.Type); mu.Unlock() }, Logger: func(l, m string) { mu.Lock(); lines = append(lines, m); mu.Unlock() }})
	os.Setenv("REDME_SHIELD_QUIET", "1")
	h := sh.Middleware(http.NotFoundHandler())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, mkReq("203.0.113.10", "/.env", "", nil))
	w2 := httptest.NewRecorder()
	NewWithOptions(Options{Seed: "unit-test-seed-0123456789"}).Middleware(http.NotFoundHandler()).ServeHTTP(w2, mkReq("203.0.113.10", "/.env", "", map[string]string{"if-none-match": w.Header().Get("ETag")}))
	if w2.Code != http.StatusNotModified {
		t.Fatalf("conditional request on another instance with the same seed: %d", w2.Code)
	}
	for i := 0; i < 500; i++ {
		serve(sh, "203.0.113.10", fmt.Sprintf("/probe-%d", i), "")
	}
	for i := 0; i < 200; i++ {
		serve(sh, fmt.Sprintf("198.51.%d.7", i), "/.env", "")
	}
	// After that flood, a canary replayed in a credential header still reaches the operator (budget of its own).
	sh.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), mkReq("192.0.2.77", "/api", "", map[string]string{"authorization": "Bearer " + sh.MintCanary("203.0.113.10", "env")}))
	st := sh.Stats()
	mu.Lock()
	n := 0
	seenQ, seenC := false, false
	for _, ty := range types {
		if ty != "log" {
			n++
		}
		if ty == "quarantine" {
			seenQ = true
		}
		if ty == "canary_trip" {
			seenC = true
		}
	}
	mu.Unlock()
	if !seenQ || !seenC || n > 52 || st.SuppressedEvents < 300 || len(st.Recent) != 20 || st.Recent[0].IP == "" {
		t.Fatalf("visibility: events=%d quarantine=%v suppressed=%d recent=%d", n, seenQ, st.SuppressedEvents, len(st.Recent))
	}
	sh.mu.Lock()
	if sh.vis.timer != nil {
		sh.vis.timer.Stop()
	}
	sh.mu.Unlock()
	sh.flushSummary()
	mu.Lock()
	last := lines[len(lines)-1]
	mu.Unlock()
	if !regexp.MustCompile(`last minute: 202 address\(es\) quarantined \(203\.0\.113\.10, .*…\), 201 decoy hit\(s\), 1 canary replay\(s\), 500 request\(s\) refused`).MatchString(last) {
		t.Fatalf("summary line: %q", last)
	}
	ob := NewWithOptions(Options{Mode: "observe", MirageMode: "observe"})
	serve(ob, "203.0.113.10", "/.env", "")
	for i := 0; i < 300; i++ {
		serve(ob, "203.0.113.10", fmt.Sprintf("/noise-%d.tar.bz2", i), "")
	}
	if tp := ob.Stats().Observe.TopPaths; len(tp) != 1 || tp[0].Path != "/.env" {
		t.Fatalf("observe summary buried by follow-up noise: %v", tp)
	}
}

type hijackRecorder struct {
	*httptest.ResponseRecorder
	hijacked, flushed bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, nil
}
func (h *hijackRecorder) Flush() { h.flushed = true }

func TestBurstObservedAndOptionalInterfacesPreserved(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			if hj, ok := w.(http.Hijacker); ok {
				_, _, _ = hj.Hijack()
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	sh, codes := hintCodes(Options{Seed: "unit-test-seed-0123456789"}, func(*Shield) {})
	_ = codes
	h := sh.Middleware(app)
	rec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(rec, mkReq("203.0.113.9", "/ws", "", nil))
	if !rec.hijacked || !rec.flushed {
		t.Fatal("http.Hijacker / http.Flusher must stay reachable through the middleware (websockets, streaming)")
	}
	for i := 0; i < 300; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, mkReq("203.0.113.10", "/nope", "", nil))
		if w.Code != 404 {
			t.Fatalf("observe: never refused, got %d", w.Code)
		}
	}
	if sh.Stats().Bursts != 1 {
		t.Fatalf("bursts %d", sh.Stats().Bursts)
	}
	q := NewWithOptions(Options{Seed: "unit-test-seed-0123456789", Burst: "quarantine", BurstThreshold: 50})
	hq := q.Middleware(app)
	passed := 0
	for i := 0; i < 200; i++ {
		w := httptest.NewRecorder()
		hq.ServeHTTP(w, mkReq("203.0.113.10", "/nope", "", nil))
		if w.Code == 404 {
			passed++
		}
	}
	if passed != 50 {
		t.Fatalf("opt-in burst quarantine: %d requests passed", passed)
	}
	e := NewWithOptions(Options{Seed: "unit-test-seed-0123456789", QuarantineEscalate: true})
	serve(e, "203.0.113.10", "/.env", "")
	a, _ := parseIP("203.0.113.10")
	if left := time.Until(e.quarantine[a]); left < 100*time.Second || left > 120*time.Second {
		t.Fatalf("escalating quarantine starts at two minutes, got %s", left)
	}
}

func TestScannerUACannotStarveImportantEvents(t *testing.T) {
	var mu sync.Mutex
	count := map[string]int{}
	sh := NewWithOptions(Options{Seed: "unit-test-seed-0123456789", OnEvent: func(e Event) { mu.Lock(); count[e.Type]++; mu.Unlock() }})
	for i := 0; i < 400; i++ {
		serve(sh, "203.0.113.10", fmt.Sprintf("/dir-%d", i), "feroxbuster/2.10.4")
	}
	serve(sh, "203.0.113.10", "/wp-config.php", "feroxbuster/2.10.4")
	mu.Lock()
	defer mu.Unlock()
	if count["scanner_ua"] != 1 || count["decoy_hit"] != 1 || count["quarantine"] != 1 || sh.Stats().ScannerUA != 401 {
		t.Fatalf("events %v scannerUA %d", count, sh.Stats().ScannerUA)
	}
}

func TestC2SummaryCountsWhatItNames(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	os.Unsetenv("REDME_SHIELD_QUIET")
	sh := NewWithOptions(Options{Seed: "unit-test-seed-0123456789", Mode: "observe", MirageMode: "observe", Logger: func(level, msg string) {
		mu.Lock()
		lines = append(lines, msg)
		mu.Unlock()
	}})
	os.Setenv("REDME_SHIELD_QUIET", "1")
	for i := 0; i < 40; i++ {
		peer := "203.0.113.10"
		if i >= 30 {
			peer = "203.0.113.11"
		}
		serve(sh, peer, fmt.Sprintf("/dir-%d", i), "feroxbuster/2.10.4")
	}
	serve(sh, "203.0.113.12", "/.env", "")
	sh.flushSummary()
	mu.Lock()
	defer mu.Unlock()
	last := ""
	for _, l := range lines {
		if strings.Contains(l, "last minute:") {
			last = l
		}
	}
	for _, want := range []string{"40 request(s) with a scanner User-Agent (2 address(es) first seen this minute)", "1 address(es) would have been quarantined", "observe mode: nothing was refused"} {
		if !strings.Contains(last, want) {
			t.Fatalf("summary %q lacks %q", last, want)
		}
	}
}

func TestLocalClientsAreNotReportedAndUnappliedRulesAreAnInfoLine(t *testing.T) {
	sh, _, events := cloudShield(Options{}, func(r *http.Request) (int, string, map[string]string, error) {
		if strings.HasSuffix(r.URL.Path, "/v1/lists") {
			return 200, `{"version":"v1","cidr":["198.51.0.0/16","10.0.0.0/8","203.0.113.0/24"],"dynamic_uas":["mozilla/5.0"]}`, nil, nil
		}
		return 200, `{}`, nil, nil
	})
	if !sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	var note []Event
	for _, e := range *events {
		if e.Type == "log" && e.Code == "rules_rejected" {
			note = append(note, e)
		}
	}
	if len(note) != 1 || note[0].Level != "info" || !strings.HasPrefix(note[0].Message, "3 rule(s) from the cloud were not applied locally: 2 address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, 1 path or User-Agent rule(s) broad enough to match ordinary traffic.") {
		t.Fatalf("%+v", note)
	}
	st := sh.Stats()
	for _, w := range st.Warnings {
		if w == "rules_rejected" {
			t.Fatal("listed as a warning")
		}
	}
	if st.Cloud.RejectedRules != 3 {
		t.Fatalf("rejected rules: %d", st.Cloud.RejectedRules)
	}
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.9.9", "169.254.1.1"} {
		if code := serve(sh, ip, "/.env", ""); code != 200 {
			t.Fatalf("%s: a local client still gets the decoy, got %d", ip, code)
		}
	}
	if n := len(sh.events); n != 0 {
		t.Fatalf("%d event(s) queued about local clients", n)
	}
	if code := serve(sh, "8.8.4.4", "/.env", ""); code != 200 || len(sh.events) != 1 {
		t.Fatalf("public prober: %d, %d queued", code, len(sh.events))
	}
}

// The cost of a request does not grow with how many header lines it has: a request made of thousands of lines that look
// like the start of a canary costs about what one with a few does (what is done per line is bounded, and so is the sum).
func TestARequestWithThousandsOfHeaderLinesCostsAboutAsMuchAsOneWithAFew(t *testing.T) {
	sh := NewWithOptions(Options{Seed: "cost-seed-0123456789abcdef"})
	alloc := func(r *http.Request) uint64 {
		sh.decide(r) // the first request warms what is built once
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		for i := 0; i < 5; i++ {
			sh.decide(r)
		}
		runtime.ReadMemStats(&b)
		return (b.TotalAlloc - a.TotalAlloc) / 5
	}
	mk := func(name string, n int, val string) *http.Request {
		r := mkReq("203.0.113.30", "/", "", nil)
		for i := 0; i < n; i++ {
			if strings.HasSuffix(name, "-") { // a name of its own for every line
				r.Header.Add(fmt.Sprintf("%s%d", name, i), val)
			} else {
				r.Header.Add(name, val)
			}
		}
		return r
	}
	ordinary := alloc(mk("X-A", 1, "x"))
	for _, c := range []struct {
		name string
		n    int
		val  string
	}{
		{"X-A", 20000, sh.pfx + "%5" + strings.Repeat("a", 33)},
		{"X-A", 15, sh.pfx + strings.Repeat("%5a", 21800)},
		{"X-A", 1, sh.pfx + strings.Repeat("%5a", 300000)},
		{"Cookie", 20000, sh.pfx + "%5" + strings.Repeat("a", 33)},
		{"User-Agent", 20000, "Mozilla/5.0 " + strings.Repeat("a", 27)},
		{"X-Forwarded-For", 20000, "203.0.113.7, " + strings.Repeat("1", 26)},
		{"X-Junk-", 20000, "1"},
		{"X-Junk-", 20000, sh.pfx + "%5" + strings.Repeat("a", 33)},
		{"X-Api-Token-", 20000, sh.pfx + "%5" + strings.Repeat("a", 33)},
		{"X-Api-Token-", 20000, strings.Repeat("a", 40)},
	} {
		if got := alloc(mk(c.name, c.n, c.val)); got > ordinary+512*1024 {
			t.Errorf("%d lines of %s (%d bytes each) allocate %d bytes a request, an ordinary one %d", c.n, c.name, len(c.val), got, ordinary)
		}
	}
}

func TestUnsettledPathIsWhatTheOtherEnginesCallUnsettled(t *testing.T) {
	rx := regexp.MustCompile(`/\.{1,2}(?:/|;|$)|//|\\|%2f|%5c|%2e|%7f|%[01][0-9a-f]|[\x00-\x1f\x7f]`)
	for _, p := range []string{"", "/", "/a/b", "/a/./b", "/a/../b", "/a/.", "/a/..", "/a/...", "/a/.b", "/a//b", `/a\b`, "/a%2fb", "/a%5cb", "/a%2eb", "/a%2", "/a%", "/a.b/c", "/api/v1.2/x", "/..", "/.",
		"/a/..;/b", "/a/.;x/b", "/a/..;", "/a/.;", "/a/...;/b", "/a/b;c", "/a/;/b", "/a;/../b", "/a/\x00", "/a\x1fb", "/a\x7f", "/a\tb", "/a%00", "/a%0a", "/a%1f", "/a%7f", "/a%20b", "/a%7e", "/a%1", "/a%0", "/a%1g", "/a%80"} {
		if got, want := unsettledPath(p), rx.MatchString(p); got != want {
			t.Errorf("%q: %v, want %v", p, got, want)
		}
	}
	rnd := mrand.New(mrand.NewSource(641))
	const alphabet = "/./%25ecf\\ab;017\x00\x7f"
	for i := 0; i < 200000; i++ {
		b := make([]byte, rnd.Intn(9))
		for j := range b {
			b[j] = alphabet[rnd.Intn(len(alphabet))]
		}
		if p := string(b); unsettledPath(p) != rx.MatchString(p) {
			t.Fatalf("%q: %v, want %v", p, unsettledPath(p), rx.MatchString(p))
		}
	}
}

func TestCredentialHeaderNames(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization": true, "authorization": true, "Proxy-Authorization": true, "X-Api-Key": true, "X-API-KEY": true, "Apikey": true,
		"X-Internal-Token": true, "X-TOKEN": true, "X-Client-Secret": true, "X-Passwd": true, "X-Password": true, "X-PASSW0RD": true,
		"X-Credentials": true, "Credential": true, "X-Aut": false, "X-Pass": false, "X-Cred": false, "X-Tok": false, "X-Sec": false,
		"Cookie": false, "Referer": false, "User-Agent": false, "X-Junk-1": false, "X-Request-Note": false, "": false, "K": false, "Ke": false, "Key": true,
	} {
		if got := credentialHeader(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
		// The same as the pattern the other engines use.
		if rx := regexp.MustCompile(`auth|key|token|secret|passw|credential`); rx.MatchString(strings.ToLower(name)) != want {
			t.Errorf("%q: the pattern says otherwise", name)
		}
	}
}

func TestPct5fReadsAnEncodedUnderscoreAsTheCharacter(t *testing.T) {
	rx := strings.NewReplacer("%5f", "_", "%5F", "_")
	for _, v := range []string{"", "%", "%5", "%5f", "%5F", "%5a", "a%5fb", "a%5Fb%5fc", "%5%5f", "%5f%5f", "%%5f", "%5fx%5", "pfx%5f" + strings.Repeat("a", 32), "x%5Fy%5ay%5f"} {
		if got, want := pct5f(v), rx.Replace(v); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
	rnd := mrand.New(mrand.NewSource(5))
	const alphabet = "%5fFa_"
	for i := 0; i < 100000; i++ {
		b := make([]byte, rnd.Intn(12))
		for j := range b {
			b[j] = alphabet[rnd.Intn(len(alphabet))]
		}
		if got, want := pct5f(string(b)), rx.Replace(string(b)); got != want {
			t.Fatalf("%q: %q, want %q", b, got, want)
		}
	}
}

// A canary in a header whose name says it holds a credential is found whatever the number of other headers is, and
// wherever the map of the request puts it.
func TestACanaryInACredentialHeaderIsFoundBehindAnyNumberOfOtherHeaders(t *testing.T) {
	sh := NewWithOptions(Options{Seed: "junk-seed-0123456789abcdef"})
	can := sh.MintCanary("198.51.100.1", "env")
	for i := 0; i < 200; i++ {
		for k, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key", "X-Internal-Token", "X-Client-Secret"} {
			n := i*5 + k // a new address every time: a quarantined one is refused whatever it sends
			r := mkReq(fmt.Sprintf("192.0.%d.%d", 100+n/200, 1+n%200), "/api", "", nil)
			for j := 0; j < 1000; j++ {
				r.Header.Set(fmt.Sprintf("X-Pad-%d", j), "1")
			}
			r.Header.Set(name, "Bearer "+can)
			w := httptest.NewRecorder()
			sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatalf("round %d, %s: the canary was not found (%d)", i, name, w.Code)
			}
		}
	}
}

// ---- the browser marker ----------------------------------------------------------------------------------------------

// The pattern the hand-written check of an Origin stands for. The bytes of a header value are read as Latin-1 (one
// character each), the way the Node engine reads them; \s is HT..CR, space and the no-break space.
var browserOriginRx = regexp.MustCompile(`(?i)^(?:null|[a-z][a-z0-9+.-]{0,31}://[^\t-\r \x{a0}/]{1,255})$`)

func latin1(s string) string {
	r := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		r[i] = rune(s[i])
	}
	return string(r)
}

// browserReference is sentByBrowser written with the pattern, the way the spec says it.
func browserReference(h map[string][]string, pageLoad bool) bool {
	first := func(name string) string {
		if v := h[name]; len(v) > 0 {
			return strings.Trim(latin1(v[0]), "\t\n\v\f\r  ")
		}
		return ""
	}
	switch strings.ToLower(first("Sec-Fetch-Site")) {
	case "cross-site", "same-origin", "same-site", "none":
		return true
	}
	if v := h["Origin"]; len(v) > 0 && len(v[0]) <= 300 && browserOriginRx.MatchString(first("Origin")) {
		return true
	}
	return pageLoad && first("Upgrade-Insecure-Requests") == "1"
}

func TestSentByBrowserOnlyForTheFormABrowserWrites(t *testing.T) {
	req := func(h map[string][]string) *http.Request {
		r := mkReq("203.0.113.10", "/", "", nil)
		r.Header = http.Header(h)
		return r
	}
	for _, c := range []struct {
		h        map[string][]string
		pageLoad bool
		want     bool
	}{
		{map[string][]string{"Sec-Fetch-Site": {"cross-site"}}, false, true},
		{map[string][]string{"Sec-Fetch-Site": {" Same-Origin "}}, false, true},
		{map[string][]string{"Sec-Fetch-Site": {"SAME-SITE"}}, false, true},
		{map[string][]string{"Sec-Fetch-Site": {"none"}}, false, true},
		{map[string][]string{"Sec-Fetch-Site": {"yes"}}, true, false},
		{map[string][]string{"Sec-Fetch-Site": {"anything", "cross-site"}}, true, false}, // the first line counts
		{map[string][]string{"Sec-Fetch-Site": {""}}, true, false},
		{map[string][]string{"Origin": {"https://example.com"}}, false, true},
		{map[string][]string{"Origin": {"HTTP://example.com:8080"}}, false, true},
		{map[string][]string{"Origin": {"chrome-extension://abcdefghijklmnop"}}, false, true},
		{map[string][]string{"Origin": {"null"}}, false, true},
		{map[string][]string{"Origin": {" NULL "}}, false, true},
		{map[string][]string{"Origin": {"x"}}, true, false},
		{map[string][]string{"Origin": {"https://"}}, true, false},
		{map[string][]string{"Origin": {"https://example.com/path"}}, true, false},
		{map[string][]string{"Origin": {"https://exa mple.com"}}, true, false},
		{map[string][]string{"Origin": {"1http://example.com"}}, true, false},
		{map[string][]string{"Origin": {"https://" + strings.Repeat("a", 255)}}, false, true},
		{map[string][]string{"Origin": {"https://" + strings.Repeat("a", 256)}}, true, false},
		{map[string][]string{"Origin": {"a" + strings.Repeat("b", 31) + "://h"}}, false, true},
		{map[string][]string{"Origin": {"a" + strings.Repeat("b", 32) + "://h"}}, true, false},
		{map[string][]string{"Origin": {"https://" + strings.Repeat("a", 292)}}, true, false}, // 300 bytes, host too long
		{map[string][]string{"Upgrade-Insecure-Requests": {"1"}}, true, true},
		{map[string][]string{"Upgrade-Insecure-Requests": {" 1 "}}, true, true},
		{map[string][]string{"Upgrade-Insecure-Requests": {"1"}}, false, false},
		{map[string][]string{"Upgrade-Insecure-Requests": {"0"}}, true, false},
		{map[string][]string{"Upgrade-Insecure-Requests": {"11"}}, true, false},
		{map[string][]string{"Upgrade-Insecure-Requests": {"x"}}, true, false},
		{map[string][]string{}, true, false},
	} {
		if got := sentByBrowser(req(c.h), c.pageLoad); got != c.want {
			t.Errorf("%v pageLoad %v: %v, want %v", c.h, c.pageLoad, got, c.want)
		}
		if ref := browserReference(c.h, c.pageLoad); ref != c.want {
			t.Errorf("%v pageLoad %v: the pattern says %v, the table %v", c.h, c.pageLoad, ref, c.want)
		}
	}
	// The hand-written checks accept and refuse what the pattern does: pieces of the form put together at random, with
	// white space, a slash, bytes above 127 and lengths at the limits.
	rnd := mrand.New(mrand.NewSource(641))
	pieces := []string{"http", "HTTPS", "null", "NULL", "nul", "://", ":/", "//", "/", ":", "a", "Z", "9", "+", ".", "-", "_", " ", "\t", "\v", "\f", "\r", "\n", "\x00", "\x7f", "\x80", "\xa0", "\xc2\xa0", "\xff", "é", "example.com", "[::1]", "@", "?", "#", "same-site", "none", "1", "0"}
	long := []string{strings.Repeat("a", 31), strings.Repeat("a", 32), strings.Repeat("h", 254), strings.Repeat("h", 255), strings.Repeat("h", 256), strings.Repeat("-", 40)}
	agree := 0
	for i := 0; i < 200000; i++ {
		var sb strings.Builder
		for k := rnd.Intn(7); k >= 0; k-- {
			if rnd.Intn(12) == 0 {
				sb.WriteString(long[rnd.Intn(len(long))])
			} else {
				sb.WriteString(pieces[rnd.Intn(len(pieces))])
			}
		}
		v := sb.String()
		h := map[string][]string{"Origin": {v}, "Sec-Fetch-Site": {v}, "Upgrade-Insecure-Requests": {v}}
		if rnd.Intn(4) == 0 {
			h = map[string][]string{"Origin": {v, "https://example.com"}}
		}
		pageLoad := rnd.Intn(2) == 0
		if got, want := sentByBrowser(req(h), pageLoad), browserReference(h, pageLoad); got != want {
			t.Fatalf("%q pageLoad %v: %v, the pattern says %v", v, pageLoad, got, want)
		}
		if originForm(browserTrim(v)) {
			agree++
		}
	}
	if agree < 2000 {
		t.Fatalf("only %d of the random Origins had the form: the test does not reach it", agree)
	}
}

func TestLiveQuarantineEvictionVisibilityAndUAQuarterDrop(t *testing.T) {
	var events []Event
	var s *Shield
	s = NewWithOptions(Options{
		Seed:            "unit-test-seed-0123456789",
		QuarantineScope: "ip+ua",
		OnEvent: func(ev Event) {
			// Verify calling Stats() inside OnEvent never deadlocks
			_ = s.Stats()
			events = append(events, ev)
		},
	})

	exp := time.Now().Add(10 * time.Minute)
	s.mu.Lock()
	for i := 0; i < 2049; i++ {
		s.uaQ[fmt.Sprintf("198.51.100.%d|ua~%04d", (i%200)+1, i)] = exp
	}
	s.mu.Unlock()

	if got := s.Stats().Quarantine.Evictions; got != 0 {
		t.Fatalf("expected 0 initial evictions, got %d", got)
	}
	s.quarantineKey(netip.MustParseAddr("198.51.100.99"), netip.Addr{}, "ua~trigger", 10*time.Minute)
	st := s.Stats()
	if st.Quarantine.Evictions != 512 {
		t.Fatalf("expected 512 live uaQ evictions (quarter drop, not full wipe), got %d", st.Quarantine.Evictions)
	}
	if st.Quarantine.Scoped < 1500 {
		t.Fatalf("expected remaining live uaQ entries preserved (~1538), got %d", st.Quarantine.Scoped)
	}
	evCount := 0
	for _, ev := range events {
		if ev.Type == "quarantine_evicted" {
			evCount++
			if ev.Count != 512 || ev.Table != "scoped" {
				t.Fatalf("unexpected quarantine_evicted event: %+v", ev)
			}
		}
	}
	if evCount != 1 {
		t.Fatalf("expected 1 quarantine_evicted event, got %d", evCount)
	}
}

func TestPlainPathStripsC1AndUnicodeBidi(t *testing.T) {
	dirty := "/admin\u009b31m\u202e\u2066\u061c\r\n/한글"
	if got, want := plainPath(dirty), "/admin?31m?????/한글"; got != want {
		t.Fatalf("plainPath(%q) = %q, want %q", dirty, got, want)
	}
	for in, want := range map[string]string{
		"/a\x9b31m":              "/a?31m", // a lone byte an 8-bit terminal takes for a control sequence
		"/a\u202eb\x9b\xffc":     "/a?b??c",
		"/a\u2028b":              "/a?b",
		"/한글 \U0001f600 ok":      "/한글 \U0001f600 ok",
		"/cut\xed\x95":           "/cut??",
		"/replacement \ufffd ok": "/replacement \ufffd ok",
	} {
		if got := plainPath(in); got != want {
			t.Fatalf("plainPath(%q) = %q, want %q", in, got, want)
		}
	}
	if n := testing.AllocsPerRun(100, func() { plainPath("/an/ordinary/path") }); n != 0 {
		t.Fatalf("an ordinary path costs %v allocations", n)
	}
	var events []Event
	s := NewWithOptions(Options{
		Mode:       "observe",
		MirageMode: "observe",
		OnEvent:    func(ev Event) { events = append(events, ev) },
	})
	r := httptest.NewRequest("GET", "http://app.example.com/", nil)
	r.URL.Path = "/app/\u009b31m\u202e\u2066\u061c\r\n/.env"
	r.RemoteAddr = "198.51.100.10:12345"
	r.Header.Set("User-Agent", "curl/8.0")
	s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })).ServeHTTP(httptest.NewRecorder(), r)
	found := false
	for _, ev := range events {
		if ev.Type == "decoy_hit" {
			found = true
			if ev.Path != "/app/?31m?????/.env" {
				t.Fatalf("event path = %q, want %q", ev.Path, "/app/?31m?????/.env")
			}
		}
	}
	if !found {
		t.Fatalf("expected decoy_hit event")
	}
	st := s.Stats()
	if len(st.Observe.TopPaths) == 0 || st.Observe.TopPaths[0].Path != "/app/?31m?????/.env" {
		t.Fatalf("Observe.TopPaths = %+v", st.Observe.TopPaths)
	}
}

func TestFormatECSSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../tests/ecs_vectors.json")
	if err != nil {
		t.Fatalf("read ecs_vectors.json: %v", err)
	}
	var doc struct {
		Cases []struct {
			Name    string         `json:"name"`
			Event   map[string]any `json:"event"`
			Options struct {
				Host    string `json:"host"`
				Service string `json:"service"`
				At      string `json:"at"`
			} `json:"options"`
			Expect map[string]any `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal ecs_vectors.json: %v", err)
	}
	str := func(m map[string]any, k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		return ""
	}
	for _, c := range doc.Cases {
		ev := Event{
			Type:    str(c.Event, "type"),
			IP:      str(c.Event, "ip"),
			Path:    str(c.Event, "path"),
			Rule:    str(c.Event, "rule"),
			Crawler: str(c.Event, "crawler"),
			Section: str(c.Event, "section"),
			Reason:  str(c.Event, "reason"),
			Table:   str(c.Event, "table"),
			Message: str(c.Event, "message"),
			Code:    str(c.Event, "code"),
		}
		if n, ok := c.Event["count"].(float64); ok {
			ev.Count = int(n)
		}
		got := FormatECS(ev, ECSOptions{Host: c.Options.Host, Service: c.Options.Service, At: c.Options.At})
		gotB, _ := json.Marshal(got)
		own := c.Expect["redme_shield"].(map[string]any)
		own["edition"], own["sdk_version"] = Edition, SDKVersion
		wantB, _ := json.Marshal(c.Expect)
		if string(gotB) != string(wantB) {
			t.Fatalf("%s:\n got: %s\nwant: %s", c.Name, string(gotB), string(wantB))
		}
	}
}
