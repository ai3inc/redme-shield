package redmeshield

// Planted canaries seen by the application, and how a decoy answers a conditional request. No socket is opened.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestPlantCanaryNeedsASeed(t *testing.T) {
	for _, o := range []Options{{}, {Seed: "short"}} {
		if got, err := NewWithOptions(o).PlantCanary("crm-admin", "key"); err == nil || got != "" || !strings.Contains(err.Error(), "REDME_SHIELD_SEED is not set") {
			t.Fatalf("%+v: %q %v", o, got, err)
		}
	}
	// with a pairing secret the engines of the installation share a key, so there is a value
	paired := NewWithOptions(Options{Secret: "shs_made_up_pairing_secret_0123456789"})
	got, err := paired.PlantCanary("crm-admin", "key")
	if err != nil || !NewWithOptions(Options{Secret: "shs_made_up_pairing_secret_0123456789"}).IsDecoyCredential(got, nil) {
		t.Fatalf("%q %v", got, err)
	}
}

// ---- a planted canary that reaches the application in a request body ----------------------------------------------

func TestIsDecoyCredential(t *testing.T) {
	v := struct{ Seed string }{"made-up-seed-0123456789abcdef"}
	var events []Event
	sh := NewWithOptions(Options{Seed: v.Seed, OnEvent: func(e Event) {
		if e.Type != "log" {
			events = append(events, e)
		}
	}})
	value, err := sh.PlantCanary("crm-admin", "key")
	if err != nil {
		t.Fatal(err)
	}
	toolHeaders := map[string]string{"user-agent": "made-up-tool/1.0"}
	tool := mkReq("45.9.70.1", "/Login", "next=/", toolHeaders)
	tool.Method = http.MethodPost
	if sh.IsDecoyCredential("correct horse battery staple, and a few more words to be long enough", tool) || sh.BlockedIP("45.9.70.1") {
		t.Fatal("an ordinary value")
	}
	if !sh.IsDecoyCredential(value, tool) || !sh.BlockedIP("45.9.70.1") {
		t.Fatal("a tool that submits a planted canary is quarantined")
	}
	if len(events) != 2 || events[0].Type != "quarantine" || events[1].Type != "canary_trip" || events[1].Rule != "planted:crm-admin" || events[1].IP != "45.9.70.1" || events[1].Path != "/login" {
		t.Fatalf("events: %+v", events)
	}
	js, _ := json.Marshal(sh.Stats())
	if strings.Contains(fmt.Sprintf("%+v %s", events, js), value) {
		t.Fatal("the value is in an event or a statistic")
	}
	// a canary taken from a decoy counts as well
	w := httptest.NewRecorder()
	sh.Middleware(http.NotFoundHandler()).ServeHTTP(w, mkReq("45.9.70.3", "/.env", "", nil))
	if fromDecoy := canaryFind.FindString(w.Body.String()); fromDecoy == "" || !sh.IsDecoyCredential(fromDecoy, mkReq("45.9.70.4", "/login", "", toolHeaders)) || !sh.BlockedIP("45.9.70.4") {
		t.Fatal("a canary of a decoy")
	}

	// A request the server received is judged as it is, however few headers it carries: what a tool can send to stay
	// under the count of headers (a host and a transfer encoding, or a length) is still a tool's request.
	chunked := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/login"}, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{},
		Host: "app.example.com", TransferEncoding: []string{"chunked"}, ContentLength: -1, RemoteAddr: "45.9.76.1:40000"}
	onlyLength := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/login"}, Proto: "HTTP/1.0", ProtoMajor: 1, Header: http.Header{}, ContentLength: 25, RemoteAddr: "45.9.76.2:40000"}
	onlyHost := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/login"}, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Host: "app.example.com", RemoteAddr: "45.9.76.3:40000"}
	bareLine := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/login"}, Proto: "HTTP/1.0", ProtoMajor: 1, RequestURI: "/login", RemoteAddr: "45.9.76.4:40000"}
	for i, r := range []*http.Request{chunked, onlyLength, onlyHost, bareLine} {
		events = nil
		tool := NewWithOptions(Options{Seed: v.Seed, OnEvent: func(e Event) {
			if e.Type != "log" {
				events = append(events, e)
			}
		}})
		ip := strings.Split(r.RemoteAddr, ":")[0]
		if !tool.IsDecoyCredential(value, r) || !tool.BlockedIP(ip) || len(events) != 2 || events[1].Type != "canary_trip" || events[1].Rule != "planted:crm-admin" {
			t.Fatalf("request %d (no header in r.Header): quarantined %v, events %+v", i, tool.BlockedIP(ip), events)
		}
	}
	// Only a request value put together by hand, with nothing of a received one in it, is reported and no more.
	events = nil
	bare := NewWithOptions(Options{Seed: v.Seed, OnEvent: func(e Event) {
		if e.Type != "log" {
			events = append(events, e)
		}
	}})
	if !bare.IsDecoyCredential(value, &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/login"}, RemoteAddr: "45.9.74.1:40000"}) || bare.BlockedIP("45.9.74.1") || len(events) != 1 || events[0].Type != "canary_seen" || events[0].Rule != "body (planted:crm-admin)" {
		t.Fatalf("a request value put together by hand: %+v", events)
	}

	// Nobody is quarantined for a form a browser submitted, for a protected caller, or when no request is given.
	events = nil
	quiet := NewWithOptions(Options{Seed: v.Seed, AllowIPs: []string{"45.9.71.9"}, IsProtected: func(r *http.Request) bool { return r.Header.Get("X-Session") != "" }, OnEvent: func(e Event) {
		if e.Type != "log" {
			events = append(events, e)
		}
	}})
	reset, _ := quiet.PlantCanary("reset-row", "reset")
	if !quiet.IsDecoyCredential(reset, nil) || len(events) != 0 {
		t.Fatal("without a request nothing happens besides the answer")
	}
	for _, hd := range []map[string]string{{"origin": "https://other.example"}, {"sec-fetch-site": "same-origin"}, {"upgrade-insecure-requests": "1"}} {
		if !quiet.IsDecoyCredential(reset, mkReq("45.9.71.1", "/login", "", hd)) || quiet.BlockedIP("45.9.71.1") {
			t.Fatalf("%v: a browser's form quarantined its sender", hd)
		}
	}
	if len(events) != 3 || events[0].Type != "canary_seen" || events[0].Rule != "browser (planted:reset-row)" || quiet.Stats().CanarySeen != 3 {
		t.Fatalf("events: %+v", events)
	}
	for _, c := range []struct {
		ip string
		hd map[string]string
	}{{"45.9.71.9", toolHeaders}, {"45.9.71.2", map[string]string{"x-session": "1"}}, {"10.0.0.7", toolHeaders}, {"127.0.0.1", toolHeaders}} {
		if !quiet.IsDecoyCredential(reset, mkReq(c.ip, "/login", "", c.hd)) || quiet.BlockedIP(c.ip) {
			t.Fatalf("%s: quarantined", c.ip)
		}
	}
	quiet.mu.RLock()
	n := len(quiet.quarantine)
	quiet.mu.RUnlock()
	if n != 0 {
		t.Fatalf("%d quarantines", n)
	}

	// Never panics, and does nothing on a disabled engine or beyond reporting in observe mode.
	for _, bad := range []string{"", strings.Repeat("x", 36), strings.Repeat("x", 100000), sh.pfx + "-not-the-form-" + strings.Repeat("0", 40), sh.pfxU + strings.Repeat("0", 32)} {
		if sh.IsDecoyCredential(bad, tool) || sh.IsDecoyCredential(bad, nil) || sh.IsDecoyCredential(bad, &http.Request{}) {
			t.Fatalf("%q", cut(bad, 40))
		}
	}
	if !sh.IsDecoyCredential(value, &http.Request{}) {
		t.Fatal("a request without an address: the answer only")
	}
	off := NewWithOptions(Options{Seed: v.Seed, Disabled: true})
	if !off.IsDecoyCredential(value, mkReq("45.9.72.2", "/", "", toolHeaders)) || off.BlockedIP("45.9.72.2") {
		t.Fatal("a disabled engine answers and does nothing else")
	}
	observe := NewWithOptions(Options{Seed: v.Seed, Mode: "observe"})
	if !observe.IsDecoyCredential(value, mkReq("45.9.72.3", "/", "", toolHeaders)) || observe.Stats().Observe.WouldBlock < 1 {
		t.Fatal("observe: reported")
	}
	w = httptest.NewRecorder()
	observe.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq("45.9.72.3", "/", "", nil))
	if w.Code != 299 {
		t.Fatal("observe: nobody refused")
	}
}

// ---- a decoy answers a conditional request the way a file server does ---------------------------------------------

func TestADecoyAndItsHeadersAgree(t *testing.T) {
	v := struct{ Seed string }{"made-up-seed-0123456789abcdef"}
	sh := NewWithOptions(Options{Seed: v.Seed, Mode: "observe"})
	get := func(path, method string, hd map[string]string) *httptest.ResponseRecorder {
		r := mkReq("45.9.80.1", path, "", hd)
		r.Method = method
		w := httptest.NewRecorder()
		sh.Middleware(http.NotFoundHandler()).ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/.env", "/.git/config", "/backup.sql", "/.docker/config.json", "/wp-config.php"} {
		full := get(path, "GET", nil)
		etag, lm := full.Header().Get("ETag"), full.Header().Get("Last-Modified")
		size, _ := strconv.ParseInt(strings.SplitN(strings.Trim(etag, `"`), "-", 2)[0], 16, 64)
		if full.Code != 200 || len(full.Header()) != 6 || int(size) != full.Body.Len() || full.Header().Get("Content-Length") != strconv.Itoa(full.Body.Len()) {
			t.Fatalf("%s: %d %v, body of %d", path, full.Code, full.Header(), full.Body.Len())
		}
		if strings.HasPrefix(full.Header().Get("Content-Type"), "application/json") && !json.Valid(full.Body.Bytes()) {
			t.Fatalf("%s: not JSON", path)
		}
		if again := get(path, "GET", nil); again.Body.String() != full.Body.String() || !reflect.DeepEqual(again.Header(), full.Header()) {
			t.Fatalf("%s: not the same answer twice", path)
		}
		if head := get(path, "HEAD", nil); head.Code != 200 || head.Body.Len() != 0 || !reflect.DeepEqual(head.Header(), full.Header()) {
			t.Fatalf("%s: HEAD %d %v", path, head.Code, head.Header())
		}
		for _, inm := range []string{etag, "W/" + etag, `"zz", ` + etag, `"zz" , W/` + etag + ` , "yy"`, "*"} {
			for _, method := range []string{"GET", "HEAD"} {
				r := get(path, method, map[string]string{"if-none-match": inm})
				if r.Code != 304 || r.Body.Len() != 0 || r.Header().Get("ETag") != etag || r.Header().Get("Last-Modified") != lm || r.Header().Get("Content-Type") != "" || r.Header().Get("Content-Length") != "" {
					t.Fatalf("%s %s %s: %d %v", path, method, inm, r.Code, r.Header())
				}
			}
		}
		for _, inm := range []string{`"zz"`, etag[:len(etag)-2], etag[:len(etag)-1] + `0"`, `"` + strings.Repeat("z", 2000) + `", ` + etag} {
			if r := get(path, "GET", map[string]string{"if-none-match": inm}); r.Code != 200 {
				t.Fatalf("%s %s: %d", path, cut(inm, 30), r.Code)
			}
		}
		for hd, want := range map[*map[string]string]int{
			{"if-modified-since": lm}: 304, {"if-modified-since": "Thu, 01 Jan 1970 00:00:00 GMT"}: 200, {"if-modified-since": lm, "if-none-match": `"zz"`}: 200} {
			if r := get(path, "GET", *hd); r.Code != want {
				t.Fatalf("%s %v: %d, want %d", path, *hd, r.Code, want)
			}
		}
		if r := get(path, "POST", map[string]string{"if-none-match": etag}); r.Code != 200 {
			t.Fatalf("%s: only GET and HEAD are conditional", path)
		}
		// No ranges are offered, and a Range request gets the whole file.
		if r := get(path, "GET", map[string]string{"range": "bytes=0-9"}); r.Code != 200 || r.Body.String() != full.Body.String() || r.Header().Get("Accept-Ranges") != "" || r.Header().Get("Content-Range") != "" {
			t.Fatalf("%s: Range: %d %v", path, r.Code, r.Header())
		}
	}
}
