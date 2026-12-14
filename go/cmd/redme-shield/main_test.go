package main

// The Go command line. No network and no socket: the HTTP transport, the clock and the browser are replaced.
// tests/cli_vectors.json is shared with the Node.js and Python command-line tests.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	testSecret = "shs_PAIRINGSECRET_0123456789abcdef"
	testPoll   = "poll_SECRET_do_not_print"
)

type cliVectors struct {
	Slug    []struct{ In, Out string } `json:"slug"`
	BaseURL []struct {
		In     string `json:"in"`
		OK     bool   `json:"ok"`
		Origin string `json:"origin"`
	} `json:"base_url"`
	Lock      []struct{ Base, Paired, Out string } `json:"lock"`
	Printable []struct{ In, Out string }           `json:"printable"`
	Env       []struct {
		Before *string     `json:"before"`
		Set    [][2]string `json:"set"`
		After  string      `json:"after"`
	} `json:"env"`
}

func loadCLIVectors(t *testing.T) cliVectors {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/cli_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v cliVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func clearShieldEnv(t *testing.T) {
	t.Helper()
	for _, kvp := range os.Environ() {
		if k, _, ok := strings.Cut(kvp, "="); ok && strings.HasPrefix(k, "REDME_SHIELD_") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
}

// fakeServer is a pairing server in memory: it approves on the second poll.
type fakeServer struct {
	calls       []map[string]any
	urls        []string
	polls       int
	paired      map[string]any
	start       map[string]any
	pollStatus  int
	startStatus int
}

func (f *fakeServer) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	body := map[string]any{}
	_ = json.Unmarshal(raw, &body)
	f.calls = append(f.calls, body)
	f.urls = append(f.urls, r.URL.String())
	origin := r.URL.Scheme + "://" + r.URL.Host
	answer := func(status int, doc map[string]any) (*http.Response, error) {
		b, _ := json.Marshal(doc)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
	}
	if strings.HasSuffix(r.URL.Path, "/start") {
		if f.startStatus != 0 {
			return answer(f.startStatus, nil)
		}
		doc := map[string]any{"user_code": "ABCD-1234", "authorize_url": origin + "/shield/cli?code=ABCD-1234", "device_code": "dev_1", "poll_secret": testPoll, "expires_in": 60, "interval": 0}
		for k, v := range f.start {
			doc[k] = v
		}
		return answer(200, doc)
	}
	if f.pollStatus != 0 {
		return answer(f.pollStatus, nil)
	}
	f.polls++
	if f.polls < 2 {
		return answer(200, map[string]any{"status": "pending"})
	}
	doc := map[string]any{"status": "approved", "key_id": "sk_demo-app_0123456789ab", "secret": testSecret, "url": origin, "brain_tier": "pro"}
	for k, v := range f.paired {
		doc[k] = v
	}
	return answer(200, doc)
}

func runCLI(t *testing.T, srv *fakeServer, cwd string, args ...string) (int, string, error) {
	t.Helper()
	var out bytes.Buffer
	now := time.Unix(1_800_000_000, 0)
	e := &env{out: &out, errw: &out, sleep: func(d time.Duration) { now = now.Add(d) }, now: func() time.Time { return now }, openBrowser: func(string) bool { return false }}
	if srv != nil {
		e.client = &http.Client{Transport: srv}
	} else {
		e.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("no network expected"); return nil, nil })}
	}
	code, err := run(e, args, cwd)
	return code, out.String(), err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func write(t *testing.T, dir, name, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestVectorsSlugURLLockPrintable(t *testing.T) {
	v := loadCLIVectors(t)
	for _, c := range v.Slug {
		if got := sanitizeSlug(c.In); got != c.Out {
			t.Errorf("slug %q: %q, want %q", c.In, got, c.Out)
		}
	}
	for _, c := range v.BaseURL {
		got, err := checkBaseURL(c.In)
		if c.OK != (err == nil) || (c.OK && got != c.Origin) {
			t.Errorf("url %q: %q %v, want ok=%v %q", c.In, got, err, c.OK, c.Origin)
		}
	}
	for _, c := range v.Lock {
		if got := lockPairedURL(c.Base, c.Paired); got != c.Out {
			t.Errorf("lock %q <- %q: %q, want %q", c.Base, c.Paired, got, c.Out)
		}
	}
	for _, c := range v.Printable {
		if got := printable(c.In, 300); got != c.Out {
			t.Errorf("printable %q: %q, want %q", c.In, got, c.Out)
		}
	}
}

func TestEnvFileIsRewrittenTheSameWayByEveryCLI(t *testing.T) {
	v := loadCLIVectors(t)
	dir := t.TempDir()
	for i, c := range v.Env {
		p := filepath.Join(dir, "case"+string(rune('a'+i))+".env")
		if c.Before != nil {
			if err := os.WriteFile(p, []byte(*c.Before), 0o640); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(p, 0o640)
		}
		var pairs []kv
		for _, s := range c.Set {
			pairs = append(pairs, kv{s[0], s[1]})
		}
		state, _, err := upsertEnvFile(p, pairs)
		if err != nil || state != "written" {
			t.Fatalf("case %d: %s %v", i, state, err)
		}
		raw, _ := os.ReadFile(p)
		if string(raw) != c.After {
			t.Errorf("case %d: %q, want %q", i, raw, c.After)
		}
		if runtime.GOOS != "windows" {
			want := os.FileMode(0o600)
			if st, _ := os.Stat(p); st.Mode().Perm() != want {
				t.Errorf("case %d: mode %o, want %o", i, st.Mode().Perm(), want)
			}
		}
	}
}

func TestInitPairsWritesEnv0600AndPrintsNoSecret(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	write(t, dir, "go.mod", "module example.com/acme/Demo_App\n\ngo 1.21\n\nrequire (\n\tgithub.com/ai3inc/redme-shield/go/v6 v6.2.1\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n", 0o644)
	write(t, dir, ".gitignore", ".env\n", 0o644)
	srv := &fakeServer{}
	code, out, err := runCLI(t, srv, dir, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	if code != 0 || err != nil {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if srv.calls[0]["product"] != "demo-app" || srv.calls[0]["stack"] != "go" || srv.calls[1]["device_code"] != "dev_1" || srv.calls[1]["poll_secret"] != testPoll {
		t.Fatalf("%v", srv.calls)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
	envTxt := string(raw)
	for _, rx := range []string{`(?m)^REDME_SHIELD_SEED="[0-9a-f]{64}"$`, `(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$`, `(?m)^REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"$`} {
		if !regexp.MustCompile(rx).MatchString(envTxt) {
			t.Errorf(".env lacks %s", rx)
		}
	}
	if !strings.Contains(envTxt, `REDME_SHIELD_SECRET="`+testSecret+`"`) {
		t.Error("secret not written")
	}
	if st, _ := os.Stat(filepath.Join(dir, ".env")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", st.Mode().Perm())
	}
	seed := regexp.MustCompile(`REDME_SHIELD_SEED="([0-9a-f]+)"`).FindStringSubmatch(envTxt)[1]
	for _, bad := range []string{testSecret, testSecret[:8], testPoll, seed, ".gitignore"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for _, want := range []string{"  • Secret     : written to .env (not shown)", "  ✓ Installed Edge : " + modulePath + " (Go module ready, 0 dependencies)",
		"Gin: where the server is started (the router is an http.Handler):\n  import redmeshield \"" + modulePath + "\"\n  http.ListenAndServe(\":8080\", redmeshield.FromEnv().Middleware(router))", envLoadNote} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	// A second run keeps the seed and replaces the key in place.
	code, _, err = runCLI(t, &fakeServer{paired: map[string]any{"key_id": "sk_demo-app_aaaaaaaaaaaa"}}, dir, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	raw, _ = os.ReadFile(filepath.Join(dir, ".env"))
	if code != 0 || err != nil || !strings.Contains(string(raw), `REDME_SHIELD_SEED="`+seed+`"`) || strings.Count(string(raw), "REDME_SHIELD_KEY_ID=") != 1 || !strings.Contains(string(raw), "sk_demo-app_aaaaaaaaaaaa") {
		t.Fatalf("second run: %d %v\n%s", code, err, raw)
	}
}

func TestOfflineInitMakesNoCallAndSymlinkIsLeftAlone(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	code, out, err := runCLI(t, nil, dir, "init", "--offline")
	if code != 0 || err != nil || !strings.Contains(out, ".env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).") || !strings.Contains(out, "No go.mod here") {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitignore")); err == nil {
		t.Fatal(".gitignore must not be created")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir = t.TempDir()
	write(t, dir, "shared.env", "OTHER=1\n", 0o600)
	if err := os.Symlink(filepath.Join(dir, "shared.env"), filepath.Join(dir, ".env")); err != nil {
		t.Skip(err)
	}
	code, out, _ = runCLI(t, &fakeServer{}, dir, "init", "--no-browser", "--url", "http://localhost:8787")
	raw, _ := os.ReadFile(filepath.Join(dir, "shared.env"))
	if code != 1 || !strings.Contains(out, symlinkNote) || strings.Contains(out, testSecret) || string(raw) != "OTHER=1\n" {
		t.Fatalf("%d %q\n%s", code, raw, out)
	}
}

func TestServerURLMustBeHTTPSAndHostileAnswersAreNotTaken(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	if _, _, err := runCLI(t, &fakeServer{}, dir, "init", "--no-browser", "--url", "http://pair.example.com"); err == nil || !strings.Contains(err.Error(), "must start with https") {
		t.Fatalf("%v", err)
	}
	srv := &fakeServer{paired: map[string]any{"url": "https://evil.example", "key_id": "sk_demo-app_0123456789ab\x1b[2J", "brain_tier": "ultra\x07"}, start: map[string]any{"user_code": "AB\x1b[31mCD"}}
	code, out, err := runCLI(t, srv, dir, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if code != 0 || err != nil || !regexp.MustCompile(`(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$`).Match(raw) {
		t.Fatalf("%d %v\n%s", code, err, raw)
	}
	if strings.ContainsAny(out, "\x1b\x07") || !strings.Contains(out, "Verification Code : AB[31mCD") || !strings.Contains(out, "Active Plan : Redme Shield Ultra") {
		t.Fatalf("%q", out)
	}
}

func TestExpiredSessionAndStartFailureWriteNoKey(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	for want, srv := range map[string]*fakeServer{
		"pairing session expired":                {pollStatus: 410},
		"Could not start CLI pairing (HTTP 503)": {startStatus: 503},
		"unexpected answer":                      {start: map[string]any{"device_code": nil}},
	} {
		if code, _, err := runCLI(t, srv, dir, "init", "--no-browser"); code == 0 || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %d %v", want, code, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if regexp.MustCompile("KEY_ID|SECRET").Match(raw) {
		t.Fatalf("%s", raw)
	}
}

func TestDoctorOfflineSelftestAndEnvLoadNote(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	seed := "0123456789abcdef0123456789abcdef"
	write(t, dir, ".env", "REDME_SHIELD_KEY_ID=\"sk_demo-app_0123456789ab\"\nREDME_SHIELD_SECRET=\""+testSecret+"\"\nREDME_SHIELD_SEED=\""+seed+"\"\n", 0o600)
	write(t, dir, ".gitignore", ".env\n", 0o644)
	write(t, dir, "go.mod", "module example.com/demo\n\nrequire "+modulePath+" v6.2.1\n", 0o644)
	type report struct {
		OK     bool  `json:"ok"`
		Checks []row `json:"checks"`
	}
	doctor := func() (int, report, string) {
		code, out, _ := runCLI(t, nil, dir, "doctor", "--json", "--offline")
		var rep report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return code, rep, out
	}
	by := func(rep report, area string) (rows []row) {
		for _, r := range rep.Checks {
			if r.Area == area {
				rows = append(rows, r)
			}
		}
		return rows
	}
	code, rep, out := doctor()
	if code != 0 || !rep.OK || strings.Contains(out, testSecret) || strings.Contains(out, seed) {
		t.Fatalf("%d\n%s", code, out)
	}
	if st := by(rep, "self-test"); len(st) != 4 || st[0].Level != "ok" || st[1].Level != "ok" || st[2].Level != "ok" || st[3].Level != "ok" {
		t.Fatalf("%+v", st)
	}
	if el := by(rep, "env-load"); len(el) != 1 || el[0].Level != "warn" || el[0].Fix != envLoadNote {
		t.Fatalf("%+v", el)
	}
	if in := by(rep, "install"); len(in) != 1 || in[0].Level != "ok" {
		t.Fatalf("%+v", in)
	}
	t.Setenv("REDME_SHIELD_KEY_ID", "sk_demo-app_0123456789ab")
	t.Setenv("REDME_SHIELD_SECRET", testSecret)
	t.Setenv("REDME_SHIELD_SEED", seed)
	if _, rep, _ = doctor(); len(by(rep, "env-load")) != 0 {
		t.Fatal("loaded into the environment: nothing to say")
	}
	if os.Getenv("REDME_SHIELD_SEED") != seed {
		t.Fatal("the environment must be restored after the self-test")
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(filepath.Join(dir, ".env"), 0o644)
		os.Unsetenv("REDME_SHIELD_SECRET")
		if code, _, _ = doctor(); code != 1 {
			t.Fatal("a world-readable .env holding the secret must fail")
		}
	}
}

func TestSelftestAndCrawlers(t *testing.T) {
	clearShieldEnv(t)
	code, out, _ := runCLI(t, nil, t.TempDir(), "selftest")
	if code != 0 || strings.Count(out, "[ ok ]") != 5 {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out, _ = runCLI(t, nil, t.TempDir(), "crawlers", "check", "66.249.66.1"); code != 0 || out != "66.249.66.1: known crawler \"googlebot\"\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, _, _ = runCLI(t, nil, t.TempDir(), "crawlers", "check", "8.8.8.8"); code != 1 {
		t.Fatal(code)
	}
}
