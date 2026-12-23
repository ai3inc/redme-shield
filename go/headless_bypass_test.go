package redmeshield

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHeadlessUAAndBypassToken(t *testing.T) {
	headlessUAs := []string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
		"Playwright/1.50.0",
		"Mozilla/5.0 Puppeteer/23.0",
		"Selenium/4.25.0",
		"Mozilla/5.0 PhantomJS/2.1.1",
		"chromedp/0.11",
		"Cypress/13.15.0",
		"Mozilla/5.0 WebDriver/1.0",
	}
	doReq := func(sh *Shield, path, ip, ua, bypass string) (int, string) {
		h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("app-ok"))
		}))
		req := httptest.NewRequest("GET", "https://example.com"+path, nil)
		req.RemoteAddr = ip + ":12345"
		req.Header.Set("User-Agent", ua)
		if bypass != "" {
			req.Header.Set("X-Redme-Shield-Bypass", bypass)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code, rr.Body.String()
	}

	// Default observe: counts and passes
	obs := NewWithOptions(Options{})
	if code, _ := doReq(obs, "/app", "203.0.113.40", headlessUAs[0], ""); code != 200 {
		t.Fatalf("observe expected 200, got %d", code)
	}
	if obs.Stats().HeadlessUA != 1 {
		t.Fatalf("expected HeadlessUA=1, got %d", obs.Stats().HeadlessUA)
	}

	// Block mode + least-privilege HMAC bypassToken
	tok := "redme-internal-ops-bypass-2026"
	blk := NewWithOptions(Options{HeadlessUA: "block", ScannerUA: "block", AllowIPs: []string{"203.0.113.99"}, BypassToken: tok})
	for _, ua := range headlessUAs {
		if code, _ := doReq(blk, "/app", "203.0.113.40", ua, ""); code != 403 {
			t.Fatalf("expected 403 for %q, got %d", ua, code)
		}
	}
	if code, _ := doReq(blk, "/app", "203.0.113.40", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", ""); code != 200 {
		t.Fatalf("normal browser expected 200, got %d", code)
	}
	if code, _ := doReq(blk, "/app", "203.0.113.99", headlessUAs[0], ""); code != 200 {
		t.Fatalf("allowIps expected 200, got %d", code)
	}
	if code, _ := doReq(blk, "/app", "66.249.66.1", headlessUAs[0], ""); code != 200 {
		t.Fatalf("known crawler expected 200, got %d", code)
	}
	signed := MintHeadlessBypass(tok, 0)
	if !strings.HasPrefix(signed, "v1.") || strings.Contains(signed, tok) {
		t.Fatalf("bad signed bypass header: %q", signed)
	}
	if code, body := doReq(blk, "/app", "203.0.113.40", headlessUAs[1], signed); code != 200 || body != "app-ok" {
		t.Fatalf("signed bypass expected 200 app-ok, got %d %q", code, body)
	}
	if code, body := doReq(blk, "/app", "203.0.113.40", headlessUAs[0], tok); code != 200 || body != "app-ok" {
		t.Fatalf("static bypass expected 200 app-ok, got %d %q", code, body)
	}
	expired := MintHeadlessBypass(tok, time.Now().Unix()-600)
	if code, _ := doReq(blk, "/app", "203.0.113.40", headlessUAs[1], expired); code != 403 {
		t.Fatalf("expired signed bypass expected 403, got %d", code)
	}
	if code, _ := doReq(blk, "/app", "203.0.113.40", headlessUAs[1], "wrong-token-value-123456"); code != 403 {
		t.Fatalf("wrong bypass token expected 403, got %d", code)
	}
	// Least privilege: bypass NEVER skips scannerUA, decoys (/.env), or quarantine
	if code, _ := doReq(blk, "/app", "203.0.113.40", "sqlmap/1.8", signed); code != 403 {
		t.Fatalf("scannerUA must still block with bypass header, got %d", code)
	}
	if code, body := doReq(blk, "/.env", "203.0.113.40", headlessUAs[0], signed); code != 200 || body == "app-ok" {
		t.Fatalf("decoy must still fire even with bypass header, got %d %q", code, body)
	}
	if code, _ := doReq(blk, "/app", "203.0.113.40", headlessUAs[0], signed); code != 403 {
		t.Fatalf("quarantined IP must stay blocked even with bypass header, got %d", code)
	}
	// Short bypass token (<16 chars) is ignored
	weak := NewWithOptions(Options{HeadlessUA: "block", BypassToken: "short-token"})
	if code, _ := doReq(weak, "/app", "203.0.113.40", headlessUAs[0], "short-token"); code != 403 {
		t.Fatalf("short bypass token expected 403, got %d", code)
	}
}
