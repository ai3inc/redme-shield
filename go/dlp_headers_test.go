package redmeshield

// Response check (Go): which call makes the server read the headers, what the decision is taken from, which responses
// a path or a type exempts, and what happens to the headers that describe a body in which a value was replaced. Pure
// in-process: no sockets are opened. Every key and number in these tests is made up.

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// dlpServeAt runs one handler behind the middleware for a request to the given path.
func dlpServeAt(sh *Shield, path string, fn func(w http.ResponseWriter)) *dlpSink {
	sink := newDLPSink()
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fn(w) })).ServeHTTP(sink, mkReq("45.9.9.9", path, "", nil))
	return sink
}

// The first call that reaches the server makes it read the headers. When the first piece of a response waits as a
// whole, that call is never made by the timer: the application may be setting a header at that moment. (Run with
// -race: the recorder and the sink both read the header map when the first call reaches them.)
func TestDLPTheTimerNeverMakesTheFirstCallToTheServer(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	busy := func(w http.ResponseWriter, d time.Duration) {
		end := time.Now().Add(d)
		for i := 0; time.Now().Before(end); i++ {
			w.Header().Set("X-Progress", fmt.Sprint(i))
			w.Header().Del(fmt.Sprintf("X-P-%d", i%8))
			w.Header().Set(fmt.Sprintf("X-P-%d", (i+4)%8), "1")
		}
	}
	// The whole first piece is the start of a key: nothing reaches the server while the application goes on.
	rec := httptest.NewRecorder()
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(dlpKeyT[:20]))
		busy(w, 300*time.Millisecond)
		_, _ = w.Write([]byte(dlpKeyT[20:] + " end"))
	})).ServeHTTP(rec, mkReq("45.9.9.9", "/v1/stream", "", nil))
	if rec.Code != 200 || rec.Body.Len() != len(dlpKeyT)+4 || bytes.Contains(rec.Body.Bytes(), []byte(dlpKeyT)) {
		t.Errorf("status %d, %d bytes, key out whole: %v", rec.Code, rec.Body.Len(), bytes.Contains(rec.Body.Bytes(), []byte(dlpKeyT)))
	}
	if res := rec.Result(); res.Header.Get("X-Progress") == "" || res.Header.Get("Cache-Control") != "private, no-store" {
		t.Errorf("the headers that went out are not the ones of the first call: %v", res.Header)
	}

	sink := newDLPSink()
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(dlpKeyT[:20]))
		busy(w, 300*time.Millisecond)
		sink.mu.Lock()
		code, writes := sink.code, len(sink.writes)
		sink.mu.Unlock()
		if code != 0 || writes != 0 {
			t.Errorf("the server was called while the application had not written again: status %d, %d writes", code, writes)
		}
		_, _ = w.Write([]byte(dlpKeyT[20:] + " end"))
	})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
	if got := sink.body(); len(got) != len(dlpKeyT)+4 || bytes.Contains(got, []byte(dlpKeyT)) || !bytes.HasSuffix(got, []byte(" end")) {
		t.Errorf("%q", got)
	}
	if sink.sent.Get("Cache-Control") != "private, no-store" || sink.sent.Get("X-Progress") == "" {
		t.Errorf("headers sent: %v", sink.sent)
	}

	// Bytes that have waited their time go out with the application's next call: here a flush.
	sink = newDLPSink()
	before := h.sh.Stats().DLP.Partial
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(dlpKeyT[:12]))
		busy(w, 100*time.Millisecond)
		time.Sleep(1400 * time.Millisecond) // long after the 100 ms, however busy the machine is
		if sink.count() != 0 {
			t.Error("written before the application's next call")
		}
		w.(http.Flusher).Flush()
		if string(sink.body()) != dlpKeyT[:12] || sink.flushes != 1 {
			t.Errorf("after the flush: %q (%d flushes)", sink.body(), sink.flushes)
		}
		_, _ = w.Write([]byte(" and that is all"))
	})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
	if string(sink.body()) != dlpKeyT[:12]+" and that is all" || h.sh.Stats().DLP.Partial != before+1 {
		t.Errorf("%q, partial %d", sink.body(), h.sh.Stats().DLP.Partial-before)
	}

	// Once the headers are out the timer lets waiting bytes go as before, whatever the application does to the header
	// map meanwhile (the server no longer reads it).
	rec = httptest.NewRecorder()
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello " + dlpKeyT[:20]))
		busy(w, 300*time.Millisecond)
		_, _ = w.Write([]byte(dlpKeyT[20:] + " end"))
	})).ServeHTTP(rec, mkReq("45.9.9.9", "/v1/stream", "", nil))
	if got := rec.Body.Bytes(); len(got) != len(dlpKeyT)+10 || bytes.Contains(got, []byte(dlpKeyT)) || !bytes.HasPrefix(got, []byte("hello ")) {
		t.Errorf("%q", got)
	}
}

// Whether a response is looked at is decided from the headers that are sent, also when its first piece waits as a
// whole and the headers go out with a later call.
func TestDLPAResponseWhoseFirstPieceWaitsIsDecidedFromTheHeadersThatGoOut(t *testing.T) {
	v := loadDLPVectors(t)
	first, rest := []byte(dlpKeyT[:20]), []byte(dlpKeyT[20:]+" end")
	whole := dlpKeyT + " end"
	cases := []struct {
		name    string
		fn      func(w http.ResponseWriter)
		touched bool
		sent    [2]string // a header that went out, and its value
		code    int
	}{
		{"nothing changes in between", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(first)
			_, _ = w.Write(rest)
		}, true, [2]string{"Cache-Control", "private, no-store"}, 200},
		{"a type that is not looked at, set after the first piece", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(first)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(rest)
		}, false, [2]string{"Content-Type", "application/octet-stream"}, 200},
		{"a coding set after the first piece", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(first)
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(rest)
		}, false, [2]string{"Content-Encoding", "gzip"}, 200},
		{"a type that is not looked at, set after the only piece", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(whole))
			w.Header().Set("Content-Type", "image/png")
		}, true, [2]string{"Content-Type", "text/plain"}, 200}, // that piece went out at once, with the headers of that moment
		{"a type that is not looked at, set after a first piece that waits, then the end", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(whole[:20]))
			w.Header().Set("Content-Type", "image/png")
		}, false, [2]string{"Content-Type", "image/png"}, 200},
		{"a type that is not looked at, set after a first piece that waits, then a flush", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(first)
			w.Header().Set("Content-Type", "image/png")
			w.(http.Flusher).Flush()
			_, _ = w.Write(rest)
		}, false, [2]string{"Content-Type", "image/png"}, 200},
		{"a status given after the first piece", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(first)
			w.WriteHeader(http.StatusInternalServerError) // too late: the response began with the first piece
			_, _ = w.Write(rest)
		}, true, [2]string{"Content-Type", "text/plain"}, 200},
	}
	for _, c := range cases {
		h := dlpPaired(t, v, Options{}, nil)
		sink := dlpServeFn(h.sh, c.fn)
		got := string(sink.body())
		want := whole
		if strings.HasSuffix(c.name, "then the end") {
			want = whole[:20]
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d bytes, want %d: %q", c.name, len(got), len(want), got)
		}
		if touched := got != want; touched != c.touched {
			t.Errorf("%s: a value was replaced: %v, want %v", c.name, touched, c.touched)
		}
		if sink.sent.Get(c.sent[0]) != c.sent[1] || sink.code != c.code {
			t.Errorf("%s: sent status %d and %s=%q, want %d and %q", c.name, sink.code, c.sent[0], sink.sent.Get(c.sent[0]), c.code, c.sent[1])
		}
		if n, want := h.sh.Stats().DLP.Responses, map[bool]int64{true: 1, false: 0}[c.touched]; n != want {
			t.Errorf("%s: %d responses counted as looked at, want %d", c.name, n, want)
		}
	}
}

// The ending of a request path switches nothing off: a static file is known by the type of the response.
func TestDLPAPathThatEndsLikeAStaticFileIsLookedAtUnlessTheResponseIsThatKindOfFile(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	// A route that answers everything below it the same way, as a pattern ending in "/" does.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(dlpBodyT)
	})
	for _, p := range []string{"/api/me/", "/api/me/x.png", "/api/me/a.css", "/api/me/.js", "/api/me/b.mjs", "/api/me/c.svg", "/api/me/d.map", "/api/me/e.pdf", "/api/me/f.woff2"} {
		rec := httptest.NewRecorder()
		h.sh.Middleware(mux).ServeHTTP(rec, mkReq("45.9.9.9", p, "", nil))
		if rec.Code != 200 || rec.Body.Len() != len(dlpBodyT) || bytes.Contains(rec.Body.Bytes(), []byte(dlpKeyT)) {
			t.Errorf("%s: the value went out (status %d)", p, rec.Code)
		}
	}
	// A file of the kind its path names is not looked at and not counted.
	text := []byte("/* " + dlpKeyT + " */\n")
	before := h.sh.Stats().DLP.Responses
	for _, c := range [][2]string{{"/a.css", "text/css"}, {"/a.CSS", "text/css; charset=utf-8"}, {"/app.js", "text/javascript; charset=utf-8"}, {"/app.mjs", "application/javascript"},
		{"/old.js", "application/x-javascript"}, {"/i.svg", "image/svg+xml"}} {
		sink := dlpServeAt(h.sh, c[0], func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", c[1])
			_, _ = w.Write(text)
		})
		if !bytes.Equal(sink.body(), text) {
			t.Errorf("%s (%s): a static file was changed", c[0], c[1])
		}
	}
	if n := h.sh.Stats().DLP.Responses; n != before {
		t.Errorf("static files were counted as looked at: %d", n-before)
	}
	// A path that ends like one kind and is answered with another is looked at.
	for _, c := range [][2]string{{"/a.css", "text/javascript"}, {"/app.js", "text/css"}, {"/app.js", "application/json"}, {"/a.css", "text/html"}, {"/i.svg", "text/xml"}, {"/x.map", "application/json"}, {"/app.js", "text/javascript-x"}} {
		sink := dlpServeAt(h.sh, c[0], func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", c[1])
			_, _ = w.Write(text)
		})
		if bytes.Contains(sink.body(), []byte(dlpKeyT)) {
			t.Errorf("%s answered with %s: the value went out", c[0], c[1])
		}
	}
}

// A prefix whose responses are not looked at exempts a settled path only, like AllowPaths.
func TestDLPAnExcludedPrefixExemptsASettledPathOnly(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{DLPAllowPaths: []string{"/docs/"}}, nil)
	answer := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(dlpBodyT)
	}
	for _, p := range []string{"/docs/", "/docs/page", "/docs/a;b", "/docs/v1.2/x"} {
		if sink := dlpServeAt(h.sh, p, answer); !bytes.Equal(sink.body(), dlpBodyT) {
			t.Errorf("%s is no longer excluded", p)
		}
	}
	for _, p := range []string{"/docs/../api/secret", "/docs/%2e%2e/api/secret", "/docs/..;/api/secret", "/docs/.;/x", "/docs//x", "/docs/a\x00", "/docs/%00", "/docs/%7f",
		"/docs/" + strings.Repeat("a", 2048) + "/../../api/secret", "/api/secret"} {
		if sink := dlpServeAt(h.sh, p, answer); bytes.Contains(sink.body(), []byte(dlpKeyT)) {
			t.Errorf("%.40q: the value went out", p)
		}
	}
}

// A body in which a value was replaced or masked is no longer the body its validators were computed from.
func TestDLPAChangedBodyDoesNotKeepAValidatorOfTheOldOne(t *testing.T) {
	v := loadDLPVectors(t)
	validators := []string{"ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"}
	with := func(body string, raw bool, flushFirst bool) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			for _, k := range validators {
				if raw {
					w.Header()[k] = []string{`"made-up-validator"`} // a name written as it is, not in canonical form
				} else {
					w.Header().Set(k, `"made-up-validator"`)
				}
			}
			w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
			if flushFirst {
				_, _ = w.Write([]byte("{}\n"))
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write([]byte(body))
		}
	}
	kept := func(sink *dlpSink) int {
		n := 0
		for k := range sink.sent {
			for _, name := range validators {
				if strings.EqualFold(k, name) {
					n++
				}
			}
		}
		return n
	}
	card := `{"card":"4111 1111 1111 1111","n":1}`
	key := string(dlpBodyT)
	for _, raw := range []bool{false, true} {
		h := dlpPaired(t, v, Options{}, nil)
		for name, body := range map[string]string{"a masked card number": card, "a replaced key": key} {
			sink := dlpServeFn(h.sh, with(body, raw, false))
			if bytes.Equal(sink.body(), []byte(body)) {
				t.Fatalf("%s: nothing was changed", name)
			}
			if n := kept(sink); n != 0 {
				t.Errorf("%s: %d validators of the old body went out: %v", name, n, sink.sent)
			}
			if sink.sent.Get("Last-Modified") == "" || sink.sent.Get("Content-Type") != "application/json" {
				t.Errorf("%s: other headers were touched: %v", name, sink.sent)
			}
		}
		// Control: a response in which nothing was changed keeps them all.
		plain := `{"note":"nothing to see","n":1}`
		sink := dlpServeFn(h.sh, with(plain, raw, false))
		if n := kept(sink); n != len(validators) || string(sink.body()) != plain || sink.sent.Get("Cache-Control") != "" {
			t.Errorf("an unchanged response lost headers: %d of %d kept (%v)", n, len(validators), sink.sent)
		}
	}
	// With DLPKeepCaching the caching header is left alone; the validators still go.
	h := dlpPaired(t, v, Options{DLPKeepCaching: true}, nil)
	sink := dlpServeFn(h.sh, with(card, false, false))
	if kept(sink) != 0 || sink.sent.Get("Cache-Control") != "" {
		t.Errorf("DLPKeepCaching: %v", sink.sent)
	}
	// An engine that only counts changes nothing, so nothing is taken off.
	h = dlpPaired(t, v, Options{DLP: "detect"}, nil)
	sink = dlpServeFn(h.sh, with(key, false, false))
	if kept(sink) != len(validators) || string(sink.body()) != key {
		t.Errorf("detect: %v", sink.sent)
	}
	// Headers that are out already cannot be taken back (a streamed response).
	h = dlpPaired(t, v, Options{}, nil)
	sink = dlpServeFn(h.sh, with(key, false, true))
	if kept(sink) != len(validators) || bytes.Contains(sink.body(), []byte(dlpKeyT)) {
		t.Errorf("streamed: %d validators, key out: %v", kept(sink), bytes.Contains(sink.body(), []byte(dlpKeyT)))
	}
}
