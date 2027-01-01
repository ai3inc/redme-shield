package redmeshield

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProtectedLoopbackAndPrivateIPs(t *testing.T) {
	sh := New("https://redme.ai", "", "")
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.9"} {
		sh.quarantineIP(ip, 60_000_000_000)
		if sh.BlockedIP(ip) {
			t.Fatalf("protected ip %s must never be blocked", ip)
		}
	}
}

// The two tests below are the 6.0.4 tests, run against the DEFAULT configuration again (no proxy settings). Each
// assertion is named for whether 6.1 still guarantees it by default, or only once the proxy topology is declared.

func decoyThenCanary(t *testing.T, sh *Shield) (h http.Handler) {
	t.Helper()
	return sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REAL_HANDLER"))
	}))
}

func proxied(path, xff, auth string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://acme.io"+path, nil)
	r.RemoteAddr = "127.0.0.1:443"
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	return r
}

func TestBehindOneProxy_DefaultGuarantees(t *testing.T) {
	sh := New("https://redme.ai", "", "")
	h := decoyThenCanary(t, sh)
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, proxied("/.env", "8.8.8.8, 203.0.113.19", ""))
	if w1.Code != http.StatusOK || canaryFind.FindString(w1.Body.String()) == "" {
		t.Fatalf("GUARANTEED by default: decoy 200 with a canary, got %d %s", w1.Code, w1.Body.String())
	}
	if sh.BlockedIP("8.8.8.8") {
		t.Fatal("GUARANTEED by default: a forged left-hand X-Forwarded-For address is never framed")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, proxied("/api/orders", "8.8.8.8, 203.0.113.19", ""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("GUARANTEED by default: the same forwarded client behind the same address is refused, got %d", w.Code)
	}
	if sh.BlockedIP("203.0.113.19") {
		t.Fatal("NOT guaranteed by default (documented limit): the proxy-appended address alone is not quarantined, " +
			"because without a declared topology it could be a CDN edge shared by many users")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, proxied("/api/orders", "203.0.113.19", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("NOT guaranteed by default (documented limit): the prober passes once it drops the forged entry, got %d", w.Code)
	}
	tok := canaryFind.FindString(w1.Body.String())
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, proxied("/api/orders", "198.51.100.88", "Bearer "+tok))
	if w2.Code != http.StatusForbidden || !sh.BlockedIP("198.51.100.88") {
		t.Fatalf("GUARANTEED by default: a canary replayed from a rotated address is refused and that address quarantined, got %d", w2.Code)
	}
}

func TestBehindOneProxy_DeclaredHopsRestoresStrict60Quarantine(t *testing.T) {
	sh := NewWithOptions(Options{TrustProxyHops: 1})
	h := decoyThenCanary(t, sh)
	h.ServeHTTP(httptest.NewRecorder(), proxied("/.env", "8.8.8.8, 203.0.113.19", ""))
	if sh.BlockedIP("8.8.8.8") {
		t.Fatal("spoofed leftmost X-Forwarded-For IP 8.8.8.8 must NEVER be framed")
	}
	if !sh.BlockedIP("203.0.113.19") {
		t.Fatal("with TrustProxyHops=1 the proxy-appended prober address is quarantined whatever it forges (6.0 behaviour)")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, proxied("/api/orders", "203.0.113.19", ""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("with TrustProxyHops=1 dropping the forged entry does not help, got %d", w.Code)
	}
}

func TestDirectClient_DefaultGuarantees(t *testing.T) {
	sh := New("https://redme.ai", "", "")
	good := sh.MintCanary("198.51.100.55", "env")
	forged := good[:len(good)-6] + "000000"
	if sh.VerifyCanary(forged) {
		t.Fatal("forged canary MAC must be rejected")
	}
	h := decoyThenCanary(t, sh)
	direct := func(peer, path, xff string) int {
		r := httptest.NewRequest(http.MethodGet, "http://acme.io"+path, nil)
		r.RemoteAddr = peer + ":54321"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// No forwarding header: quarantined by socket address, exactly as in 6.0.
	direct("198.51.100.41", "/.env", "")
	if !sh.BlockedIP("198.51.100.41") || direct("198.51.100.41", "/api", "") != http.StatusForbidden || direct("198.51.100.41", "/api", "9.9.9.9") != http.StatusForbidden {
		t.Fatal("GUARANTEED by default: a direct client that sends no forwarding header is quarantined by its socket address")
	}
	// Forged forwarding header on the probe.
	direct("198.51.100.42", "/.env", "8.8.4.4")
	if sh.BlockedIP("8.8.4.4") {
		t.Fatal("GUARANTEED by default: a direct public peer can never frame a victim via X-Forwarded-For")
	}
	if direct("198.51.100.42", "/api", "8.8.4.4") != http.StatusForbidden {
		t.Fatal("GUARANTEED by default: the same peer repeating the same forged header is refused")
	}
	if sh.BlockedIP("198.51.100.42") {
		t.Fatal("NOT guaranteed by default (documented limit): a peer that forged a header on its probe is not quarantined " +
			"as a whole, because an undeclared CDN edge looks exactly the same")
	}
	strict := NewWithOptions(Options{TrustProxyHops: 1})
	hs := strict.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest(http.MethodGet, "http://acme.io/.env", nil)
	r.RemoteAddr = "198.51.100.42:54321"
	r.Header.Set("X-Forwarded-For", "8.8.4.4")
	hs.ServeHTTP(httptest.NewRecorder(), r)
	if !strict.BlockedIP("198.51.100.42") || strict.BlockedIP("8.8.4.4") {
		t.Fatal("with TrustProxyHops=1 the direct peer is quarantined by socket address and the forged address is not (6.0 behaviour)")
	}
}

func TestCollectRuntimeSBOM(t *testing.T) {
	sbom := CollectRuntimeSBOM()
	if _, ok := sbom["running_as_root"].(bool); !ok {
		t.Fatal("expected running_as_root boolean in Runtime SBOM")
	}
	if _, ok := sbom["packages"]; !ok {
		t.Fatal("expected packages slice in Runtime SBOM")
	}
}

func TestAMisspeltSettingIsNamed(t *testing.T) {
	got := unknownSettings([]string{"REDME_SHIELD_MOED=observe-me", "REDME_SHIELD_ALOW_IPS=203.0.113.5", "REDME_SHIELD_MODE=enforce", "REDME_SHIELD_STATE_DIR=/x", "REDME_SHIELD_NO_SUCH=off", "REDME_SHIELD_EMPTY=", "REDME_SHIELD_A B=1", "HOME=/x"})
	if strings.Join(got, " ") != "REDME_SHIELD_ALOW_IPS REDME_SHIELD_MOED" {
		t.Error(got)
	}
	t.Setenv("REDME_SHIELD_MOED", "observe-me")
	var said []string
	NewWithOptions(Options{Seed: "seed-0123456789abcdef0123456789", OnEvent: func(e Event) {
		if e.Code == "setting_unknown" {
			said = append(said, e.Message)
		}
	}})
	if len(said) != 1 || !strings.HasPrefix(said[0], "REDME_SHIELD_MOED is set, but") || strings.Contains(said[0], "observe-me") {
		t.Error(said)
	}
}
