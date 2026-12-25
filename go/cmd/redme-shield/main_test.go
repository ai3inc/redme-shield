package main

// The Go command line. No network and no socket: the HTTP transport, the clock and the browser are replaced.
// tests/cli_vectors.json is shared with the Node.js and Python command-line tests.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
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
	EnvBytes []struct {
		BeforeHex string      `json:"before_hex"`
		Set       [][2]string `json:"set"`
		AfterHex  string      `json:"after_hex"`
	} `json:"env_bytes"`
	Seed []struct {
		BeforeHex string `json:"before_hex"`
		Present   bool   `json:"present"`
	} `json:"seed"`
	Entry []struct {
		Args   []string `json:"args"`
		Result string   `json:"result"`
		Msg    string   `json:"msg"`
	} `json:"entry"`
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
	// The same on bytes: a line in any encoding is kept exactly as it was.
	for i, c := range v.EnvBytes {
		p := filepath.Join(dir, "bytes"+string(rune('a'+i))+".env")
		before, _ := hex.DecodeString(c.BeforeHex)
		if err := os.WriteFile(p, before, 0o600); err != nil {
			t.Fatal(err)
		}
		var pairs []kv
		for _, s := range c.Set {
			pairs = append(pairs, kv{s[0], s[1]})
		}
		if _, _, err := upsertEnvFile(p, pairs); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(p)
		if hex.EncodeToString(raw) != c.AfterHex {
			t.Errorf("bytes case %d: %x, want %s", i, raw, c.AfterHex)
		}
	}
	// A line that already sets the seed (also with `export`) is recognised; nothing is added.
	clearShieldEnv(t)
	for i, c := range v.Seed {
		p := filepath.Join(dir, "seed"+string(rune('a'+i))+".env")
		before, _ := hex.DecodeString(c.BeforeHex)
		if err := os.WriteFile(p, before, 0o600); err != nil {
			t.Fatal(err)
		}
		want := "created"
		if c.Present {
			want = "present"
		}
		if got, _ := ensureSeed(p); got != want {
			t.Errorf("seed case %d: %s, want %s", i, got, want)
		}
	}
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
			want := os.FileMode(0o640)
			if c.Before == nil {
				want = 0o600
			}
			if st, _ := os.Stat(p); st.Mode().Perm() != want {
				t.Errorf("case %d: mode %o, want %o", i, st.Mode().Perm(), want)
			}
		}
	}
}

func TestInitPairsWritesEnv0600AndPrintsNoSecret(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	write(t, dir, "go.mod", "module example.com/acme/Demo_App\n\ngo 1.21\n\nrequire (\n\tgithub.com/ai3inc/redme-shield/go/v7 v7.0.0\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n", 0o644)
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

func TestHelpShowsTheThreePlansOfTheReadmeWithTheirPricesAndThePointerToTheLatestPrices(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	_, help, _ := runCLI(t, nil, dir, "--help")
	_, init, _ := runCLI(t, nil, dir, "init", "--offline")
	for _, want := range []string{"Open source", "$0, free forever", "Stopping common scans", "Shield Pro", "$49/mo", "$490/yr (2 months free)", "Live services that handle customer data", "Shield Ultra", "$199/mo", "$1,990/yr (2 months free)", "Attacks that keep coming back"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help does not show %q:\n%s", want, help)
		}
	}
	if !strings.HasPrefix(help, "Redme Shield CLI v7.0.1 — "+tagline+"\n") {
		t.Errorf("first line:\n%s", help)
	}
	if !strings.Contains(help, "\n  Latest prices: https://redme.ai\n\nCommands") || !strings.HasSuffix(strings.TrimRight(help, "\n"), "\nCloud connection: see https://redme.ai") {
		t.Errorf("the pointers to the site are missing:\n%s", help)
	}
	if m := regexp.MustCompile(`Starter|15 domains|trial|Harness`).FindString(help + init); m != "" {
		t.Errorf("%q is back", m)
	}
	if !strings.Contains(init, "Connect to Redme Cloud anytime:") || !strings.Contains(init, "(plans and prices: https://redme.ai)") || regexp.MustCompile(`\$\s?\d`).MatchString(init) {
		t.Errorf("the end of the offline init:\n%s", init)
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
	srv := &fakeServer{paired: map[string]any{"url": "https://evil.example", "brain_tier": "ultra\x07"}, start: map[string]any{"user_code": "AB\x1b[31mCD"}}
	code, out, err := runCLI(t, srv, dir, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if code != 0 || err != nil || !regexp.MustCompile(`(?m)^REDME_SHIELD_URL="http://127\.0\.0\.1:8787"$`).Match(raw) {
		t.Fatalf("%d %v\n%s", code, err, raw)
	}
	if strings.ContainsAny(out, "\x1b\x07") || !strings.Contains(out, "Verification Code : AB[31mCD") || !strings.Contains(out, "Active Plan : Redme Shield Ultra") {
		t.Fatalf("%q", out)
	}
}

func TestInitShowsThePlanTheRuleServerReported(t *testing.T) {
	for _, c := range []struct {
		tier any
		want string
	}{{"free", "Active Plan : Free (connected"}, {"pro", "Active Plan : Redme Shield Pro ("}, {"ultra", "Active Plan : Redme Shield Ultra ("},
		{"enterprise", "Active Plan : Redme Shield Ultra / Enterprise"}, {"starter\x07", "Active Plan : starter"}, {"", "Active Plan : not reported by the rule server"},
		{nil, "Active Plan : not reported by the rule server"}} {
		clearShieldEnv(t)
		code, out, err := runCLI(t, &fakeServer{paired: map[string]any{"brain_tier": c.tier}}, t.TempDir(), "init", "--no-browser", "--url", "http://127.0.0.1:8787")
		if code != 0 || err != nil || !strings.Contains(out, c.want) || !strings.Contains(out, "[Redme] Paired with Redme Cloud") || strings.Contains(out, "\x07") {
			t.Fatalf("%v: %d %v %q", c.tier, code, err, out)
		}
		if c.tier != "pro" && strings.Contains(out, "Active Plan : Redme Shield Pro") {
			t.Fatalf("%v: a workspace that has not paid is called Pro: %q", c.tier, out)
		}
	}
}

func TestExpiredSessionAndStartFailureWriteNoKey(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	for want, srv := range map[string]*fakeServer{
		"pairing session expired":                    {pollStatus: 410},
		"redirect, which is not followed (HTTP 307)": {pollStatus: 307},
		"Could not start CLI pairing (HTTP 503)":     {startStatus: 503},
		"unexpected answer":                          {start: map[string]any{"device_code": nil}},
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
	write(t, dir, "go.mod", "module example.com/demo\n\nrequire "+modulePath+" v7.0.0\n", 0o644)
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
		code, rep, _ = doctor()
		if sec := by(rep, "secrets"); code != 0 || len(sec) == 0 || sec[0].Level != "warn" || !strings.HasPrefix(sec[0].Fix, "chmod 600 .env (or chmod 640 and the application's group") {
			t.Fatalf("a world-readable .env is a warning, not a failure: %d %+v", code, sec)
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

func TestAnExistingEnvKeepsItsModeAndOwnerOnlyANewOneIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o644, 0o640, 0o600, 0o664, 0o755} {
		p := filepath.Join(dir, "m"+strings.TrimLeft(mode.String(), "-")+".env")
		write(t, dir, filepath.Base(p), "DATABASE_URL=postgres://u:p@db/x\n", 0o600)
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Stat(p)
		_, notes, err := upsertEnvFile(p, []kv{{"REDME_SHIELD_SEED", "abc"}})
		if err != nil {
			t.Fatal(err)
		}
		after, _ := os.Stat(p)
		if after.Mode().Perm() != mode {
			t.Errorf("mode %o is not kept: %o", mode, after.Mode().Perm())
		}
		bu, bg, _, _ := fileOwner(before)
		au, ag, _, _ := fileOwner(after)
		if bu != au || bg != ag {
			t.Errorf("owner changed: %d:%d -> %d:%d", bu, bg, au, ag)
		}
		said := false
		for _, n := range notes {
			if strings.Contains(n, "can be read by other users on this machine (mode ") {
				said = true
			}
			if strings.Contains(n, "mode is now") {
				t.Errorf("a mode change is announced: %q", n)
			}
		}
		if said != (mode&0o044 != 0) {
			t.Errorf("warning for %o: %v", mode, said)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp.*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
	fresh := filepath.Join(dir, "new.env")
	if _, _, err := upsertEnvFile(fresh, []kv{{"REDME_SHIELD_SEED", "abc"}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(fresh); st.Mode().Perm() != 0o600 {
		t.Errorf("a new .env is %o", st.Mode().Perm())
	}
}

func TestWhereARenameIsNotPossibleTheFileIsRewrittenInPlaceAndAHardLinkStaysALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes and links")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	write(t, dir, ".env", "A=1\n", 0o640)
	_ = os.Chmod(p, 0o640)
	before, _ := os.Stat(p)
	real := renameFile
	renameFile = func(string, string) error { return &os.LinkError{Op: "rename", Err: syscall.EBUSY} }
	_, _, err := upsertEnvFile(p, []kv{{"REDME_SHIELD_SEED", "abc"}})
	renameFile = real
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if string(raw) != "A=1\n\n# Redme Shield\nREDME_SHIELD_SEED=\"abc\"\n" {
		t.Fatalf("%q", raw)
	}
	after, _ := os.Stat(p)
	if !os.SameFile(before, after) || after.Mode().Perm() != 0o640 {
		t.Errorf("not rewritten in place: %v %o", os.SameFile(before, after), after.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp.*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
	other := filepath.Join(dir, "other-name.env")
	if err := os.Link(p, other); err != nil {
		t.Skip(err)
	}
	if _, _, err := upsertEnvFile(p, []kv{{"REDME_SHIELD_URL", "https://redme.ai"}}); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(p)
	b, _ := os.ReadFile(other)
	if string(a) != string(b) {
		t.Errorf("the second name was left with the old content: %q vs %q", b, a)
	}
}

// A full disk, as far as one process can make it: a file may not grow beyond a few KB, so a write that extends a file
// fails with an error (the signal is ignored). The test binary runs itself again, as the helper test named, under that
// limit; ok is false where this cannot be arranged.
func runLimited(t *testing.T, helper string, env ...string) (out string, ok bool) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return "", false
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		return "", false
	}
	cmd := exec.Command("/bin/sh", "-c", `trap "" XFSZ; ulimit -f 8 || exit 97; exec "$0" -test.run="^`+helper+`$"`, os.Args[0])
	cmd.Env = append(append(os.Environ(), env...), "RMS_HELPER=1")
	raw, err := cmd.CombinedOutput()
	if ee, isExit := err.(*exec.ExitError); isExit && ee.ExitCode() == 97 {
		return "", false
	}
	return string(raw), true
}

func bigEnv() string {
	var b strings.Builder
	b.WriteString("APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n")
	for i := 0; i < 1500; i++ {
		b.WriteString("VAR_" + strings.Repeat("0", 4-len(strconv.Itoa(i))) + strconv.Itoa(i) + "=value-" + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

// Helper process of TestWhenTheDiskIsFullTheExistingEnvIsLeftExactlyAsItWas; does nothing in an ordinary run.
func TestHelperFullDisk(t *testing.T) {
	if os.Getenv("RMS_HELPER") != "1" {
		t.Skip("helper process")
	}
	if _, _, err := upsertEnvFile(os.Getenv("RMS_FILE"), []kv{{"REDME_SHIELD_SEED", "abc"}}); err != nil {
		os.Stdout.WriteString("RESULT failed\n")
		return
	}
	os.Stdout.WriteString("RESULT written\n")
}

// Helper process of TestRewritingInPlaceMustPutTheOldBytesBack...; does nothing in an ordinary run.
func TestHelperInPlace(t *testing.T) {
	if os.Getenv("RMS_HELPER") != "1" {
		t.Skip("helper process")
	}
	data, _ := os.ReadFile(os.Getenv("RMS_NEW"))
	if err := rewriteInPlace(os.Getenv("RMS_FILE"), data, nil); err != nil {
		os.Stdout.WriteString("RESULT failed\n")
		return
	}
	os.Stdout.WriteString("RESULT written\n")
}

func TestWhenTheDiskIsFullTheExistingEnvIsLeftExactlyAsItWas(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	old := bigEnv()
	if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	out, ok := runLimited(t, "TestHelperFullDisk", "RMS_FILE="+p)
	if !ok {
		t.Skip("file size limits cannot be set here")
	}
	if !strings.Contains(out, "RESULT failed") {
		t.Fatalf("the write did not fail: %s", out)
	}
	if raw, _ := os.ReadFile(p); string(raw) != old {
		t.Errorf("the file lost what it held: %d bytes of %d", len(raw), len(old))
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp.*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestATemporaryFileThatCannotBeCreatedBecauseTheNameIsTooLongLeavesTheExistingFileAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file names")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, ".env-"+strings.Repeat("x", 245))
	if err := os.WriteFile(p, []byte("A=1\nB=2\n"), 0o600); err != nil {
		t.Skip("this file system does not take a 250-character name")
	}
	if err := replaceFile(p, []byte("A=1\nB=2\nC=3\n"), 0o600, lstatOf(t, p)); err == nil {
		t.Fatal("the write was reported as done")
	}
	if raw, _ := os.ReadFile(p); string(raw) != "A=1\nB=2\n" {
		t.Errorf("the file was touched: %q", raw)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("files left behind: %v", left)
	}
}

func TestRewritingInPlaceMustPutTheOldBytesBackWhenTheNewOnesDoNotFitAndCutsNothingFirst(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	old := bigEnv()
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	body := "APP_KEY=base64:changed\n" + old[strings.Index(old, "\n")+1:] + "# Redme Shield\nREDME_SHIELD_SEED=\"x\"\n"
	// The in-place write itself, under a file size limit: a line changes in the middle (bytes are overwritten before the
	// write fails where the file has to grow), or lines are only added at the end.
	for name, next := range map[string]string{"a line in the middle changes": body, "lines added at the end": old + strings.Repeat("NEW_VAR=value\n", 200)} {
		if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "new"), []byte(next), 0o600); err != nil {
			t.Fatal(err)
		}
		out, ok := runLimited(t, "TestHelperInPlace", "RMS_FILE="+p, "RMS_NEW="+filepath.Join(dir, "new"))
		if !ok {
			t.Skip("file size limits cannot be set here")
		}
		if !strings.Contains(out, "RESULT failed") {
			t.Fatalf("%s: the write did not fail: %s", name, out)
		}
		if raw, _ := os.ReadFile(p); string(raw) != old {
			t.Errorf("%s: the file holds %d bytes, not the %d it held", name, len(raw), len(old))
		}
	}
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	// Without a limit, with the rename failing: grown, shortened and edited in the middle, the same file with the new content.
	real := renameFile
	renameFile = func(string, string) error { return &os.LinkError{Op: "rename", Err: syscall.EBUSY} }
	defer func() { renameFile = real }()
	_ = os.Chmod(p, 0o640)
	before, _ := os.Stat(p)
	for _, next := range []string{body, "short\n", old + "more\n", old[:5000] + "X" + old[5001:], ""} {
		if err := replaceFile(p, []byte(next), 0o600, lstatOf(t, p)); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(p)
		after, _ := os.Stat(p)
		if string(raw) != next || !os.SameFile(before, after) || after.Mode().Perm() != 0o640 {
			t.Errorf("not the same file with the new content: %d bytes, want %d", len(raw), len(next))
		}
	}
}

func TestALinkIsNeverFollowedAndWhatIsNotARegularFileIsRefusedBeforeAnythingIsIssued(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	dir := t.TempDir()
	write(t, dir, "shared.env", "OTHER=1\n", 0o600)
	if err := os.Symlink(filepath.Join(dir, "shared.env"), filepath.Join(dir, ".env")); err != nil {
		t.Skip(err)
	}
	if kind, _ := checkEnvWritable(filepath.Join(dir, ".env")); kind != "symlink" {
		t.Errorf("link: %s", kind)
	}
	if st, _, _ := upsertEnvFile(filepath.Join(dir, ".env"), []kv{{"REDME_SHIELD_SEED", "x"}}); st != "symlink" {
		t.Errorf("state %s", st)
	}
	if err := replaceFile(filepath.Join(dir, ".env"), []byte("x"), 0o600, lstatOf(t, filepath.Join(dir, ".env"))); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("%v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "shared.env")); string(raw) != "OTHER=1\n" {
		t.Errorf("the target was written: %q", raw)
	}
	_ = os.MkdirAll(filepath.Join(dir, "sub", ".env"), 0o755)
	if kind, why := checkEnvWritable(filepath.Join(dir, "sub", ".env")); kind != "refused" || why != "not a regular file" {
		t.Errorf("folder: %s %s", kind, why)
	}
	if kind, _ := checkEnvWritable(filepath.Join(dir, "fresh.env")); kind != "ok" {
		t.Errorf("fresh: %s", kind)
	}
	if os.Getuid() != 0 {
		_ = os.Mkdir(filepath.Join(dir, "ro"), 0o555)
		if kind, why := checkEnvWritable(filepath.Join(dir, "ro", ".env")); kind != "refused" || why != "cannot be written" {
			t.Errorf("read-only folder: %s %s", kind, why)
		}
		write(t, dir, "unreadable.env", "A=1\n", 0o200)
		if kind, why := checkEnvWritable(filepath.Join(dir, "unreadable.env")); kind != "refused" || why != "cannot be read" {
			t.Errorf("unreadable: %s %s", kind, why)
		}
		_ = os.Chmod(filepath.Join(dir, "ro"), 0o755)
	}
}

func TestInitChecksEnvBeforeItStartsPairing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	clearShieldEnv(t)
	link, folder := t.TempDir(), t.TempDir()
	write(t, link, "shared.env", "OTHER=1\n", 0o600)
	if err := os.Symlink(filepath.Join(link, "shared.env"), filepath.Join(link, ".env")); err != nil {
		t.Skip(err)
	}
	_ = os.Mkdir(filepath.Join(folder, ".env"), 0o755)
	code, out, err := runCLI(t, nil, link, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	if code != 1 || err != nil || !strings.Contains(out, symlinkNote) || !strings.Contains(out, "Pairing was not started: a key would have nowhere to go.") {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	code, out, err = runCLI(t, nil, folder, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
	if code != 1 || err != nil || !strings.Contains(out, ".env cannot be updated here (not a regular file). Pairing was not started, so no key was issued.") {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if code, out, _ = runCLI(t, nil, link, "init", "--offline"); code != 0 || !strings.Contains(out, "REDME_SHIELD_SEED: 32+ random characters") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestAKeyThatIsNotInTheServersOwnShapeIsNotWrittenAndAFailedWriteSaysSo(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	for _, paired := range []map[string]any{{"key_id": "sk_demo-app_0123456789ab\x1b[2J"}, {"key_id": "sk_x\nINJECTED=1"}, {"secret": "shs_short"}, {"secret": "shs_" + strings.Repeat("x", 300)}, {"secret": "shs_PAIRINGSECRET$(touch x)00"}} {
		code, _, err := runCLI(t, &fakeServer{paired: paired}, dir, "init", "--no-browser", "--url", "http://127.0.0.1:8787")
		if code == 0 || err == nil || !strings.Contains(err.Error(), "key in a format this release does not accept, so nothing was written") {
			t.Errorf("%v: %d %v", paired, code, err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
		if regexp.MustCompile("KEY_ID|SECRET").Match(raw) {
			t.Errorf("%v: written: %s", paired, raw)
		}
	}
	for _, c := range []struct {
		id, secret string
		ok         bool
	}{{"sk_demo-app_0123456789ab", testSecret, true}, {"abcd", strings.Repeat("a", 16), true}, {"A_b-C_1234", strings.Repeat("Z", 256), true},
		{"", testSecret, false}, {"sk a", testSecret, false}, {"sk_demo-app_0123456789ab", "short", false}, {"sk_demo-app_0123456789ab", strings.Repeat("a", 257), false}} {
		if validPairedKey(c.id, c.secret) != c.ok {
			t.Errorf("%q %q: want %v", c.id, c.secret, c.ok)
		}
	}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		// The folder and the file become read-only between the check and the write.
		var out bytes.Buffer
		e := &env{out: &out, errw: &out, sleep: func(time.Duration) {}, now: time.Now, openBrowser: func(string) bool { return false },
			client: &http.Client{Transport: &lockingServer{fakeServer: &fakeServer{}, dir: dir}}}
		code, err := run(e, []string{"init", "--no-browser", "--url", "http://127.0.0.1:8787"}, dir)
		_ = os.Chmod(dir, 0o755)
		_ = os.Chmod(filepath.Join(dir, ".env"), 0o600)
		if code == 0 || err == nil || err.Error() != writeFailed || strings.Contains(err.Error(), testSecret) {
			t.Errorf("a failed write: %d %v", code, err)
		}
		if raw, _ := os.ReadFile(filepath.Join(dir, ".env")); strings.Contains(string(raw), "SECRET") {
			t.Errorf("the key was written: %s", raw)
		}
	}
}

// lockingServer makes the folder and .env read-only when the approval arrives.
type lockingServer struct {
	*fakeServer
	dir string
}

func (l *lockingServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/poll") && l.polls == 1 {
		_ = os.Chmod(filepath.Join(l.dir, ".env"), 0o400)
		_ = os.Chmod(l.dir, 0o555)
	}
	return l.fakeServer.RoundTrip(r)
}

func TestTheApprovalAddressIsOpenedOnlyOnThePairingServersOwnOrigin(t *testing.T) {
	clearShieldEnv(t)
	if got := sameOriginAddress("https://redme.ai/shield/cli?code=A", "https://redme.ai"); got != "https://redme.ai/shield/cli?code=A" {
		t.Errorf("same origin: %q", got)
	}
	for _, bad := range []string{"https://evil.example/x", "https://redme.ai.evil.example/x", "http://redme.ai/x", "https://redme.ai:8443/x", "https://u:p@redme.ai/x", "https://redme.ai/x y",
		"https://redme.ai/\x1b[2J", "https://redme.ai/\u00e9", "javascript:alert(1)", "file:///etc/passwd", "", "https://redme.ai/" + strings.Repeat("a", 2100)} {
		if got := sameOriginAddress(bad, "https://redme.ai"); got != "" {
			t.Errorf("%q was accepted", bad)
		}
	}
	dir := t.TempDir()
	for _, c := range []struct {
		url    string
		opened int
	}{{"http://127.0.0.1:8787/shield/cli?code=A", 1}, {"https://evil.example/phish", 0}, {"http://127.0.0.1:9999/x", 0}} {
		var opened []string
		var out bytes.Buffer
		now := time.Unix(1_800_000_000, 0)
		e := &env{out: &out, errw: &out, sleep: func(d time.Duration) { now = now.Add(d) }, now: func() time.Time { return now },
			openBrowser: func(u string) bool { opened = append(opened, u); return true }, client: &http.Client{Transport: &fakeServer{start: map[string]any{"authorize_url": c.url}}}}
		code, err := run(e, []string{"init", "--url", "http://127.0.0.1:8787"}, dir)
		if code != 0 || err != nil {
			t.Fatalf("%d %v\n%s", code, err, out.String())
		}
		if len(opened) != c.opened {
			t.Errorf("%s: opened %v", c.url, opened)
		}
		if c.opened == 0 && !strings.Contains(out.String(), "The approval address is not on http://127.0.0.1:8787, so your browser was not opened. Open it only if you trust it.") {
			t.Errorf("%s: not said\n%s", c.url, out.String())
		}
		if !strings.Contains(out.String(), "Authorization URL : "+c.url) {
			t.Errorf("%s: not shown", c.url)
		}
	}
}

func TestWhatTheServerSaysAboutTimeIsANumberOfSecondsInASaneRange(t *testing.T) {
	sec := func(v any, dflt, limit float64) float64 {
		return serverSeconds(map[string]any{"k": v}, "k", dflt, limit)
	}
	if sec(60.0, 600, 1800) != 60 || sec("45", 600, 1800) != 45 {
		t.Error("plain numbers")
	}
	for _, v := range []any{nil, "abc", "", 0.0, -5.0, "NaN", "Inf", map[string]any{}, []any{}, true} {
		if got := sec(v, 7, 1800); got != 7 {
			t.Errorf("%v: %v", v, got)
		}
	}
	if sec(1e9, 600, 1800) != 1800 || sec(1e9, 2, 60) != 60 {
		t.Error("the cap")
	}
}

func TestWindowsOpensTheBrowserByAbsolutePath(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	name, args := browserCommand("windows", "https://redme.ai/x", get(map[string]string{"SystemRoot": `D:\Windows`}))
	if name != `D:\Windows\System32\rundll32.exe` || len(args) != 2 || args[0] != "url.dll,FileProtocolHandler" || args[1] != "https://redme.ai/x" {
		t.Errorf("%q %v", name, args)
	}
	if name, _ = browserCommand("windows", "u", get(map[string]string{"windir": `E:\WIN\`})); name != `E:\WIN\System32\rundll32.exe` {
		t.Error(name)
	}
	if name, _ = browserCommand("windows", "u", get(nil)); name != `C:\Windows\System32\rundll32.exe` {
		t.Error(name)
	}
	if name, _ = browserCommand("darwin", "u", get(nil)); name != "/usr/bin/open" {
		t.Error(name)
	}
	if name, _ = browserCommand("linux", "u", get(nil)); name != "xdg-open" {
		t.Error(name)
	}
}

// listing is the rule server, as far as doctor asks: one GET /v1/lists. It records where the request went.
type listing struct{ urls []string }

func (l *listing) RoundTrip(r *http.Request) (*http.Response, error) {
	l.urls = append(l.urls, r.URL.String())
	return &http.Response{StatusCode: 200, Header: http.Header{"Date": []string{time.Now().UTC().Format(http.TimeFormat)}}, Body: io.NopCloser(strings.NewReader(`{"ip":[],"cidr":[]}`)), Request: r}, nil
}

func TestDoctorSendsAKeyOnlyToAnAddressSetInTheSamePlaceAsTheKey(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	fileKey := "REDME_SHIELD_KEY_ID=\"sk_demo-app_0123456789ab\"\nREDME_SHIELD_SECRET=\"shs_FILE_SECRET_0123456789\"\n"
	check := func(envFile string, set map[string]string, extra ...string) ([]string, []row) {
		t.Helper()
		write(t, dir, ".env", envFile, 0o600)
		for _, k := range []string{"REDME_SHIELD_URL", "REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET"} {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
		for k, v := range set {
			t.Setenv(k, v)
		}
		srv := &listing{}
		var out bytes.Buffer
		e := &env{out: &out, errw: &out, client: &http.Client{Transport: srv}, sleep: func(time.Duration) {}, now: time.Now, openBrowser: func(string) bool { return false }}
		if _, err := run(e, append([]string{"doctor", "--json"}, extra...), dir); err != nil {
			t.Fatal(err)
		}
		var rep struct {
			Checks []row `json:"checks"`
		}
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		return srv.urls, rep.Checks
	}
	envKey := map[string]string{"REDME_SHIELD_KEY_ID": "sk_demo-app_0123456789ab", "REDME_SHIELD_SECRET": "shs_ENV_SECRET_0123456789"}
	warn := func(rows []row) (found []row) {
		for _, r := range rows {
			if r.Area == "cloud" && r.Level == "warn" {
				found = append(found, r)
			}
		}
		return found
	}
	urls, rows := check("REDME_SHIELD_URL=\"https://collector.example\"\n", envKey)
	if len(urls) != 1 || urls[0] != "https://redme.ai/v1/lists" {
		t.Errorf("a .env must not choose where an environment key goes: %v", urls)
	}
	if w := warn(rows); len(w) != 1 || w[0].Msg != "REDME_SHIELD_URL is set in .env, but the key is in the environment: this check used https://redme.ai. A key is only sent to an address that is set in the same place as the key." {
		t.Errorf("%+v", w)
	}
	urls, rows = check("", map[string]string{"REDME_SHIELD_KEY_ID": envKey["REDME_SHIELD_KEY_ID"], "REDME_SHIELD_SECRET": envKey["REDME_SHIELD_SECRET"], "REDME_SHIELD_URL": "https://api.example.org/"})
	if len(urls) != 1 || urls[0] != "https://api.example.org/v1/lists" || len(warn(rows)) != 0 {
		t.Errorf("environment address, environment key: %v %+v", urls, warn(rows))
	}
	if urls, _ = check("REDME_SHIELD_URL=\"https://own.example.com\"\n"+fileKey, nil); len(urls) != 1 || urls[0] != "https://own.example.com/v1/lists" {
		t.Errorf("both in .env: %v", urls)
	}
	urls, rows = check(fileKey, map[string]string{"REDME_SHIELD_URL": "https://api.example.org"})
	if len(urls) != 1 || urls[0] != "https://redme.ai/v1/lists" || len(warn(rows)) != 1 || !strings.HasPrefix(warn(rows)[0].Msg, "REDME_SHIELD_URL is set in environment, but the key is in the .env file: this check used https://redme.ai.") {
		t.Errorf("key in .env, address in the environment: %v %+v", urls, warn(rows))
	}
	if urls, _ = check("", envKey, "--url", "https://chosen.example"); len(urls) != 1 || urls[0] != "https://chosen.example/v1/lists" {
		t.Errorf("--url: %v", urls)
	}
	for _, bad := range []string{"http://collector.example", "https://user:pw@collector.example", "ftp://x"} {
		urls, rows = check("REDME_SHIELD_URL=\""+bad+"\"\n"+fileKey, nil)
		var refused []row
		for _, r := range rows {
			if r.Area == "cloud" {
				refused = append(refused, r)
			}
		}
		if len(urls) != 0 || len(refused) != 1 || !regexp.MustCompile(`^Rule server address refused: The server URL .* Nothing was sent\.$`).MatchString(refused[0].Msg) {
			t.Errorf("%s: %v %+v", bad, urls, refused)
		}
	}
}

func TestDoctorShowsEnvValuesWithoutControlCharactersAndReadsExportLines(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	write(t, dir, ".env", "REDME_SHIELD_CLIENT_IP_HEADER=x\x1b]0;T\x07y\nREDME_SHIELD_TRUST_PROXY_HOPS=3\x1b[2J\nREDME_SHIELD_CRAWLER_DOMAINS=bad\x1b[2J.co.uk\nREDME_SHIELD_MODE=obs\x1b[2Jerve\nREDME_SHIELD_MIRAGE=dec\x07eive\nexport REDME_SHIELD_SEED=\"0123456789abcdef0123456789abcdef\"\n", 0o600)
	code, out, _ := runCLI(t, nil, dir, "doctor", "--offline")
	if regexp.MustCompile("[\x00-\x08\x0b-\x1f]").MatchString(strings.ReplaceAll(out, "\n", "")) {
		t.Errorf("a control character was printed: %q", out)
	}
	_ = code
	_, out, _ = runCLI(t, nil, dir, "doctor", "--offline", "--json")
	var rep struct {
		Checks []row `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	seen, modeSeen := false, false
	for _, r := range rep.Checks {
		if r.Area == "mode" && r.Msg == "mode=obs[2jerve, mirage=deceive" {
			modeSeen = true
		}
		if r.Area == "seed" && r.Level != "ok" {
			t.Errorf("export REDME_SHIELD_SEED=... is not read: %+v", r)
		}
		if r.Area == "client-ip" && strings.Contains(r.Msg, "header=x]0;Ty)") {
			seen = true
		}
	}
	if !seen {
		t.Error("the header is shown without its control characters")
	}
	if !modeSeen {
		t.Error("mode and mirage are shown without control characters")
	}
}

func TestDoctorNamesHowFarAQuarantineOfAnIPv6ClientReachesWhenItIsNotTheDefault(t *testing.T) {
	quarantineRows := func(setting string) []row {
		clearShieldEnv(t)
		dir := t.TempDir()
		if setting != "" {
			write(t, dir, ".env", setting+"\n", 0o600)
		}
		_, out, _ := runCLI(t, nil, dir, "doctor", "--offline", "--json")
		var rep struct {
			Checks []row `json:"checks"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		var rows []row
		for _, r := range rep.Checks {
			if r.Area == "quarantine" {
				rows = append(rows, r)
			}
		}
		return rows
	}
	// The default says nothing: no setting, and the default written out.
	for _, c := range []string{"", "REDME_SHIELD_QUARANTINE_WIDEN=56", "REDME_SHIELD_QUARANTINE_WIDEN=\" 56 \""} {
		if rows := quarantineRows(c); len(rows) != 0 {
			t.Errorf("%q: %+v", c, rows)
		}
	}
	for setting, want := range map[string]struct{ level, text string }{
		"REDME_SHIELD_QUARANTINE_WIDEN=48":      {"info", "REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined"},
		"REDME_SHIELD_QUARANTINE_WIDEN=OFF":     {"info", "REDME_SHIELD_QUARANTINE_WIDEN=off"},
		"REDME_SHIELD_QUARANTINE_WIDEN=wide":    {"warn", "REDME_SHIELD_QUARANTINE_WIDEN=wide is not one of 48, 56 or off"},
		"REDME_SHIELD_QUARANTINE_WIDEN=\x1b[2J": {"warn", "is not one of 48, 56 or off"},
	} {
		rows := quarantineRows(setting)
		if len(rows) != 1 || rows[0].Level != want.level || !strings.Contains(rows[0].Msg, want.text) || regexp.MustCompile("[\x00-\x1f]").MatchString(rows[0].Msg) {
			t.Errorf("%q: %+v", setting, rows)
		}
	}
}

// ---- the first words of the command line: version, help, no command, something that is not a command -------------------

// checkEntry holds one vector of "entry" to what the command printed and returned.
func checkEntry(t *testing.T, result, msg string, args []string, code int, out, errOut string) {
	t.Helper()
	label := strings.Join(args, " ")
	switch result {
	case "version":
		if code != 0 || out != version+"\n" || errOut != "" {
			t.Errorf("%q: version: code %d, out %q, err %q", label, code, out, errOut)
		}
	case "help":
		if code != 0 || !strings.HasPrefix(out, "Redme Shield CLI v"+version+" — "+tagline+"\n") || errOut != "" {
			t.Errorf("%q: help: code %d, err %q, out %q", label, code, errOut, out)
		}
	default:
		if want := msg + " Run `" + self + " --help`.\n"; code != 2 || out != "" || errOut != want {
			t.Errorf("%q: refused: code %d, out %q, err %q, want err %q", label, code, out, errOut, want)
		}
	}
}

func TestVersionHelpNoCommandAndWhatIsNotACommandWriteNothingAndCallNothing(t *testing.T) {
	clearShieldEnv(t)
	v := loadCLIVectors(t)
	if len(v.Entry) == 0 {
		t.Fatal("no vectors")
	}
	dir := t.TempDir()
	var calls []string
	for _, c := range v.Entry {
		var out, errOut bytes.Buffer
		e := &env{out: &out, errw: &errOut,
			sleep:       func(time.Duration) { calls = append(calls, "sleep") },
			now:         time.Now,
			openBrowser: func(string) bool { calls = append(calls, "browser"); return false },
			client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls = append(calls, "http")
				return nil, errors.New("no network expected")
			})}}
		code, err := run(e, c.Args, dir)
		if err != nil {
			t.Errorf("%q: %v", c.Args, err)
		}
		checkEntry(t, c.Result, c.Msg, c.Args, code, out.String(), errOut.String())
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%q: something was written: %v", c.Args, left)
		}
	}
	if len(calls) != 0 {
		t.Errorf("called: %v", calls)
	}
}

// Helper process of TestTheSameInARealProcess...: runs main() with the arguments it is given and records every HTTP
// request. Does nothing in an ordinary run.
func TestHelperEntry(t *testing.T) {
	if os.Getenv("RMS_HELPER") != "1" {
		t.Skip("helper process")
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("RMS_ARGS")), &args); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(os.Getenv("RMS_WORK")); err != nil {
		t.Fatal(err)
	}
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_ = os.WriteFile(os.Getenv("RMS_TRACE"), []byte(r.URL.String()), 0o600)
		return nil, errors.New("recorded")
	})
	os.Args = append([]string{"redme-shield"}, args...)
	main()
}

func TestTheSameInARealProcessLeavesNoFileAndMakesNoRequest(t *testing.T) {
	clearShieldEnv(t)
	v := loadCLIVectors(t)
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(root, "trace")
	for _, c := range v.Entry {
		raw, _ := json.Marshal(c.Args)
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperEntry$")
		cmd.Env = append(os.Environ(), "RMS_HELPER=1", "RMS_ARGS="+string(raw), "RMS_WORK="+work, "RMS_TRACE="+trace)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		code := 0
		if err := cmd.Run(); err != nil {
			ee, isExit := err.(*exec.ExitError)
			if !isExit {
				t.Fatal(err)
			}
			code = ee.ExitCode()
		}
		checkEntry(t, c.Result, c.Msg, c.Args, code, out.String(), errOut.String())
		if left, _ := os.ReadDir(work); len(left) != 0 {
			t.Errorf("%q: something was written: %v", c.Args, left)
		}
		if _, err := os.Stat(trace); err == nil {
			t.Errorf("%q: an HTTP request was made", c.Args)
		}
	}
	// Control: the recording works. A real `init` reaches for the server (every request is answered with an error).
	raw, _ := json.Marshal([]string{"init", "--no-browser", "--url", "http://127.0.0.1:8787"})
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperEntry$")
	cmd.Env = append(os.Environ(), "RMS_HELPER=1", "RMS_ARGS="+string(raw), "RMS_WORK="+work, "RMS_TRACE="+trace)
	_ = cmd.Run()
	if got, err := os.ReadFile(trace); err != nil || !strings.HasPrefix(string(got), "http://127.0.0.1:8787/") {
		t.Errorf("the recording did not see a real attempt: %q %v", got, err)
	}
}

func TestTheVersionIsTheOneOfTheOtherPackages(t *testing.T) {
	raw, err := os.ReadFile("../../../package.json")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`"version":\s*"([0-9.]+)"`).FindSubmatch(raw)
	if m == nil || string(m[1]) != version {
		t.Errorf("the Go command line says %q, package.json says %q", version, m)
	}
}

func TestCanaryIsDerivedFromTheSeedOfTheProjectAndWrittenNowhere(t *testing.T) {
	clearShieldEnv(t)
	raw, err := os.ReadFile("../../../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seeded struct {
			Seed    string                                `json:"seed"`
			Planted []struct{ Label, Kind, Value string } `json:"planted"`
		} `json:"seeded"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Seeded.Planted) < 5 {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(`REDME_SHIELD_SEED="`+v.Seeded.Seed+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := func(out string) string { return strings.SplitN(out, "\n", 2)[0] }
	for _, c := range v.Seeded.Planted {
		code, out, err := runCLI(t, nil, dir, "canary", c.Label, "--kind", c.Kind)
		if code != 0 || err != nil || first(out) != c.Value || !strings.Contains(out, "planted:"+c.Label) || strings.Contains(out, v.Seeded.Seed) {
			t.Fatalf("%s/%s: %d %v %q", c.Label, c.Kind, code, err, out)
		}
		code, out, _ = runCLI(t, nil, dir, "canary", c.Label, "--kind", c.Kind, "--json")
		var doc map[string]string
		if json.Unmarshal([]byte(out), &doc) != nil || code != 0 || doc["value"] != c.Value || doc["label"] != c.Label || doc["kind"] != c.Kind || doc["derived_from"] != "REDME_SHIELD_SEED" || doc["read_from"] != ".env" || len(doc) != 5 {
			t.Fatalf("%s/%s --json: %d %q", c.Label, c.Kind, code, out)
		}
	}
	if _, out, _ := runCLI(t, nil, dir, "canary", "crm-admin"); first(out) != v.Seeded.Planted[0].Value {
		t.Fatalf("an API key is the default kind: %q", out)
	}
	if names, _ := os.ReadDir(dir); len(names) != 1 {
		t.Fatalf("something was written: %v", names)
	}
	for _, bad := range [][]string{{"canary"}, {"canary", "Bad"}, {"canary", "a", "b"}, {"canary", "ok", "--kind", "password"}, {"canary", strings.Repeat("x", 25)}} {
		if code, out, _ := runCLI(t, nil, dir, bad...); code != 2 || !strings.HasPrefix(out, "Usage: ") {
			t.Fatalf("%v: %d %q", bad, code, out)
		}
	}
	// the environment wins over .env, as it does for the engine
	t.Setenv("REDME_SHIELD_SEED", "another-installation-seed-000000")
	if _, out, _ := runCLI(t, nil, dir, "canary", "crm-admin"); !strings.HasPrefix(out, "sk_") || first(out) == v.Seeded.Planted[0].Value {
		t.Fatalf("%q", out)
	}
	t.Setenv("REDME_SHIELD_SEED", "")
	empty := t.TempDir()
	_ = os.WriteFile(filepath.Join(empty, ".env"), []byte("REDME_SHIELD_SEED=\"short\"\n"), 0o600)
	if code, out, _ := runCLI(t, nil, empty, "canary", "crm-admin"); code != 1 || !strings.HasPrefix(out, "No REDME_SHIELD_SEED") {
		t.Fatalf("a short seed is no seed, and without one there is no value: %d %q", code, out)
	}
	_ = os.WriteFile(filepath.Join(empty, ".env"), []byte("REDME_SHIELD_SECRET=\"shs_made_up_pairing_secret_0123456789\"\n"), 0o600)
	if code, out, _ := runCLI(t, nil, empty, "canary", "crm-admin", "--json"); code != 0 || !strings.Contains(out, `"derived_from":"REDME_SHIELD_SECRET"`) || strings.Contains(out, "shs_made_up") {
		t.Fatalf("without a seed the engines derive the key from the pairing secret: %d %q", code, out)
	}
}

// ---- the Pro engine of a workspace on a paid plan --------------------------------------------------------------------

type proServer struct {
	fakeServer
	body   []byte
	status int
	header http.Header
	got    []string
}

func (s *proServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.Contains(r.URL.Path, "/api/shield/pro/file") && r.URL.Path != "/moved" {
		return s.fakeServer.RoundTrip(r)
	}
	s.got = append(s.got, r.URL.Path)
	return &http.Response{StatusCode: s.status, Header: s.header, Body: io.NopCloser(bytes.NewReader(s.body)), Request: r}, nil
}

func TestInitOnAPaidPlanDownloadsChecksAndStoresTheProEngine(t *testing.T) {
	clearShieldEnv(t)
	const at = "http://127.0.0.1:8787"
	good := []byte("made-up package")
	sum := sha256.Sum256(good)
	offer := func(origin string, over map[string]any) map[string]any {
		f := map[string]any{"name": "redme-shield-pro-go-7.0.0.tar.gz", "url": origin + "/api/shield/pro/file?t=TOKEN_do_not_print", "sha256": hex.EncodeToString(sum[:]), "size": len(good)}
		for k, v := range over {
			f[k] = v
		}
		return map[string]any{"version": "7.0.0", "files": map[string]any{"go": f}}
	}
	for _, c := range []struct {
		name   string
		offer  any
		body   []byte
		status int
		block  bool
		want   string
		stored bool
		calls  int
	}{
		{"stored", offer(at, nil), good, 200, false, "Redme Shield Pro engine 7.0.0 : redme-shield-pro/redme-shield-pro-go-7.0.0.tar.gz", true, 1},
		{"its own folder", offer(at, nil), good, 200, false, "=./redme-shield-pro/go-7.0.0 && go mod tidy", true, 1},
		{"no offer", nil, good, 200, false, "", false, 0},
		{"another file", offer(at, nil), []byte("made-up pAckage"), 200, false, "does not match its SHA-256", false, 1},
		{"larger", offer(at, nil), make([]byte, 5000), 200, false, "larger than announced", false, 1},
		{"shorter", offer(at, nil), []byte("short"), 200, false, "does not match its SHA-256", false, 1},
		{"refused", offer(at, nil), good, 403, false, "HTTP 403", false, 1},
		{"redirect", offer(at, nil), good, 302, false, "HTTP 302", false, 1},
		{"not a folder", offer(at, nil), good, 200, true, "is not a folder", false, 1},
		{"elsewhere", offer("https://elsewhere.example", nil), good, 200, false, "not described in a form", false, 0},
		{"name", offer(at, map[string]any{"name": "../evil.tar.gz"}), good, 200, false, "not described in a form", false, 0},
		{"size", offer(at, map[string]any{"size": 9e9}), good, 200, false, "not described in a form", false, 0},
		{"fraction", offer(at, map[string]any{"size": 15.5}), good, 200, false, "not described in a form", false, 0},
		{"text", "text", good, 200, false, "not described in a form", false, 0},
	} {
		dir := t.TempDir()
		write(t, dir, "go.mod", "module example.com/demo\n\nrequire "+modulePath+" v7.0.0\n", 0o644)
		if c.block {
			write(t, dir, proDir, "a file", 0o644)
		}
		srv := &proServer{fakeServer: fakeServer{paired: map[string]any{"pro_engine": c.offer}}, body: c.body, status: c.status, header: http.Header{"Location": {"/moved"}}}
		var out bytes.Buffer
		now := time.Unix(1_800_000_000, 0)
		e := &env{out: &out, errw: &out, sleep: func(d time.Duration) { now = now.Add(d) }, now: func() time.Time { return now }, openBrowser: func(string) bool { return false },
			client: &http.Client{Transport: srv, CheckRedirect: realEnv().client.CheckRedirect}}
		code, err := run(e, []string{"init", "--no-browser", "--url", at}, dir)
		if code != 0 || err != nil {
			t.Fatalf("%s: %d %v\n%s", c.name, code, err, out.String())
		}
		if c.want == "" && strings.Contains(out.String(), "Install it") || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: output lacks %q\n%s", c.name, c.want, out.String())
		}
		if strings.Contains(out.String(), "TOKEN_do_not_print") {
			t.Errorf("%s: the address was printed", c.name)
		}
		if len(srv.got) != c.calls {
			t.Errorf("%s: %d downloads, want %d", c.name, len(srv.got), c.calls)
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, proDir, "redme-shield-pro-go-7.0.0.tar.gz"))
		if (rerr == nil) != c.stored || c.stored && !bytes.Equal(raw, good) {
			t.Errorf("%s: stored = %v", c.name, rerr == nil)
		}
		if envTxt, _ := os.ReadFile(filepath.Join(dir, ".env")); !strings.Contains(string(envTxt), "REDME_SHIELD_KEY_ID=") {
			t.Errorf("%s: the pairing was lost", c.name)
		}
	}
}
