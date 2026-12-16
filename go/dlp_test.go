package redmeshield

// Response check (Go). Pure in-process: no sockets are opened. Responses are written to an in-memory
// http.ResponseWriter, and the rule server is a stub RoundTripper that signs its answers with a made-up pairing
// secret. Every key, prefix and number in these tests is made up.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const dlpKeyT = "zz-test-Ab3dEf6hIj9kLmNoPqRsTuVwXyZ0123456789_-abcd"

var dlpBodyT = []byte(`{"key":"` + dlpKeyT + `"}`)

type dlpScanCase struct {
	Name         string         `json:"name"`
	Body         *string        `json:"body"`
	Hex          *string        `json:"hex"`
	Parts        [][]any        `json:"parts"`
	Pieces       []string       `json:"pieces"`
	Canary       bool           `json:"canary"`
	Env          bool           `json:"env"`
	Mode         string         `json:"mode"`
	Policy       map[string]any `json:"policy"`
	Split        string         `json:"split"`
	ClockStepUS  int            `json:"clock_step_us"`
	ReleaseAfter []int          `json:"release_after"`
	Expect       struct {
		Out     *string `json:"out"`
		OutHex  *string `json:"out_hex"`
		Same    bool    `json:"same"`
		Hits    [][]any `json:"hits"`
		Why     string  `json:"why"`
		Partial int     `json:"partial"`
	} `json:"expect"`
}

type dlpVectors struct {
	Seed   string            `json:"seed"`
	IP     string            `json:"ip"`
	Env    map[string]string `json:"env"`
	Policy map[string]any    `json:"policy"`
	Broad  [][]any           `json:"broad"`
	Words  []string          `json:"broad_words"`
	EnvN   [][]any           `json:"env_names"`
	Scan   []dlpScanCase     `json:"scan"`
}

func loadDLPVectors(t testing.TB) dlpVectors {
	raw, err := os.ReadFile("../tests/dlp_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v dlpVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func dlpEnviron(env map[string]string) []string {
	out := []string{}
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

type dlpTryResult struct {
	out     []byte
	pieces  [][]byte
	hits    map[string]int
	why     string
	partial int
	reason  string
}

// dlpTry runs the response check over pieces the way the middleware does, without a server.
func dlpTry(sh *Shield, section map[string]any, pieces [][]byte, mode, ip string, env map[string]string, clockStepUS int, releaseAfter []int) dlpTryResult {
	raw, _ := json.Marshal(section)
	var sec any
	_ = json.Unmarshal(raw, &sec)
	// The clock stands still unless the case brings its own step (the one that tests the time budget does): a slow
	// machine never ends a check early.
	if m, ok := sec.(map[string]any); ok && m["budget_us"] == nil {
		m["budget_us"] = float64(50000)
	}
	v, why := validateDLP(sec, 0)
	if why != "" {
		return dlpTryResult{reason: why}
	}
	val := v.(*DLPSection)
	if mode == "" {
		mode = "swap"
	}
	eff := val.Mode
	if mode == "off" || eff == "off" {
		eff = "off"
	} else if mode == "detect" {
		eff = "detect"
	}
	res := dlpTryResult{hits: map[string]int{}}
	if eff == "off" {
		for _, p := range pieces {
			res.out = append(res.out, p...)
		}
		res.why = "off"
		return res
	}
	var vault *dlpVault
	if env != nil {
		var names []string
		for k := range env {
			if dlpSecretRx.MatchString(k) {
				names = append(names, k)
			}
		}
		vault = newDLPVault(dlpEnviron(env), names)
		sh.dlpEnvSwap = true
	}
	eng := sh.dlpBuild(val, eff, vault)
	clock := func() time.Duration { return 0 }
	if clockStepUS > 0 {
		var t time.Duration
		clock = func() time.Duration { t += time.Duration(clockStepUS) * time.Microsecond; return t }
	}
	st := eng.begin(ip, clock)
	note := func() {
		for _, h := range st.found {
			res.hits[h.rule+"|"+h.act] += h.n
		}
		st.found = nil
	}
	emit := func(b []byte) {
		res.pieces = append(res.pieces, b)
		res.out = append(res.out, b...)
	}
	for idx, p := range pieces {
		emit(eng.feed(st, p, false))
		note()
		for _, r := range releaseAfter {
			if r == idx {
				emit(eng.release(st))
			}
		}
	}
	emit(eng.feed(st, nil, true))
	note()
	res.why, res.partial = st.why, st.partial
	return res
}

func dlpLocalShield(seed string) *Shield {
	return NewWithOptions(Options{Seed: seed})
}

func TestDLPScanVectors(t *testing.T) {
	v := loadDLPVectors(t)
	if len(v.Scan) < 50 {
		t.Fatalf("only %d scan vectors loaded", len(v.Scan))
	}
	sh := dlpLocalShield(v.Seed)
	for _, c := range v.Scan {
		var pieces [][]byte
		switch {
		case c.Hex != nil:
			b, _ := hex.DecodeString(*c.Hex)
			pieces = [][]byte{b}
		case c.Parts != nil:
			var sb strings.Builder
			for _, p := range c.Parts {
				sb.WriteString(strings.Repeat(p[0].(string), int(p[1].(float64))))
			}
			pieces = [][]byte{[]byte(sb.String())}
		case c.Pieces != nil:
			for _, p := range c.Pieces {
				pieces = append(pieces, []byte(p))
			}
		default:
			body := *c.Body
			if c.Canary {
				body = strings.Replace(body, "{CANARY}", sh.MintCanary(v.IP, "env"), 1)
			}
			pieces = [][]byte{[]byte(body)}
		}
		policy := map[string]any{}
		for k, val := range v.Policy {
			policy[k] = val
		}
		for k, val := range c.Policy {
			policy[k] = val
		}
		var env map[string]string
		if c.Env {
			env = v.Env
		}
		run := func(ps [][]byte) dlpTryResult {
			return dlpTry(sh, policy, ps, c.Mode, v.IP, env, c.ClockStepUS, c.ReleaseAfter)
		}
		whole := bytes.Join(pieces, nil)
		want := whole
		if c.Expect.OutHex != nil {
			want, _ = hex.DecodeString(*c.Expect.OutHex)
		} else if c.Expect.Out != nil {
			want = []byte(*c.Expect.Out)
		}
		wantHits := map[string]int{}
		for _, h := range c.Expect.Hits {
			wantHits[h[0].(string)+"|"+h[1].(string)] += int(h[2].(float64))
		}
		r := run(pieces)
		if len(r.out) != len(whole) {
			t.Errorf("%s: the length changed", c.Name)
		}
		if !bytes.Equal(r.out, want) {
			t.Errorf("%s: output differs: %.200s", c.Name, r.out)
			continue
		}
		if !reflect.DeepEqual(r.hits, wantHits) || r.why != c.Expect.Why || r.partial != c.Expect.Partial {
			t.Errorf("%s: hits %v why %q partial %d, want %v %q %d", c.Name, r.hits, r.why, r.partial, wantHits, c.Expect.Why, c.Expect.Partial)
		}
		if c.Split != "all" {
			continue
		}
		for i := 0; i <= len(whole); i++ {
			r2 := run([][]byte{whole[:i], whole[i:]})
			if !bytes.Equal(r2.out, want) || !reflect.DeepEqual(r2.hits, wantHits) {
				t.Errorf("%s: cut at %d differs", c.Name, i)
				break
			}
		}
		one := make([][]byte, len(whole))
		for i := range whole {
			one[i] = whole[i : i+1]
		}
		if r3 := run(one); !bytes.Equal(r3.out, want) {
			t.Errorf("%s: one byte at a time differs", c.Name)
		}
	}
}

func TestDLPSwitchedOnWithoutAPairedWorkspaceOrWithoutRulesSaysSoOnce(t *testing.T) {
	v := loadDLPVectors(t)
	count := func(ev []Event, code string) int {
		n := 0
		for _, e := range ev {
			if e.Type == "log" && e.Code == code {
				n++
			}
		}
		return n
	}
	var ev []Event
	sh := NewWithOptions(Options{Seed: v.Seed, DLP: "detect", OnEvent: func(e Event) { ev = append(ev, e) }})
	if count(ev, "dlp_unpaired") != 1 || sh.Stats().DLP.Enabled || sh.Stats().DLP.Local != "detect" {
		t.Fatalf("not paired: %d line(s), stats %+v", count(ev, "dlp_unpaired"), sh.Stats().DLP)
	}
	for _, e := range ev {
		if e.Code == "dlp_unpaired" && !strings.Contains(e.Message, "DLP=detect is set, but this engine is not paired") {
			t.Errorf("message: %s", e.Message)
		}
	}
	var none []Event
	NewWithOptions(Options{Seed: v.Seed, OnEvent: func(e Event) { none = append(none, e) }})
	if count(none, "dlp_unpaired") != 0 {
		t.Error("something is said when the check is off")
	}
	// Paired, and the policy of the workspace holds no response rules. (The engine of these tests is paired after it
	// was made, so it has written the line about pairing as well.)
	h := newRuleServer(Options{Seed: v.Seed, DLP: "swap"})
	for rev := 1; rev <= 2; rev++ {
		h.doc = map[string]any{"version": fmt.Sprintf("n%d", rev), "ent": map[string]any{"plan": "free", "features": []any{}}, "policy": map[string]any{"rev": rev}}
		if !h.sh.RefreshNow() {
			t.Fatal("refresh failed")
		}
	}
	if count(h.events, "dlp_no_policy") != 1 {
		t.Errorf("no rules: %d line(s)", count(h.events, "dlp_no_policy"))
	}
	if ok := dlpPaired(t, v, Options{}, nil); count(ok.events, "dlp_no_policy") != 0 {
		t.Error("a line is written when the rules are there")
	}
}

func TestDLPBroadWordsAreTheSharedTable(t *testing.T) {
	v := loadDLPVectors(t)
	have := make([]string, 0, len(dlpBroad))
	for w := range dlpBroad {
		have = append(have, w)
	}
	sort.Strings(have)
	if len(v.Words) < 180 || !reflect.DeepEqual(have, v.Words) {
		t.Fatalf("the table has %d words, the shared one %d", len(have), len(v.Words))
	}
	// A prefix shaped like a field name, a path or markup is refused whatever the word in it.
	for _, a := range []string{`"zzMadeUpField":"`, `'zzfield':'`, "/zz/made/up/", "zzfield=", "zz:made:", "<zzmade>", "{zzmade", "zzmade&x", "zz@made", "zz,made"} {
		if !DLPAnchorIsTooBroad(a) {
			t.Errorf("%q passed", a)
		}
	}
}

func TestDLPBroadPrefixes(t *testing.T) {
	v := loadDLPVectors(t)
	if len(v.Broad) < 20 {
		t.Fatal("broad vectors missing")
	}
	for _, c := range v.Broad {
		if got := DLPAnchorIsTooBroad(c[0].(string)); got != c[1].(bool) {
			t.Errorf("%q: %v, want %v", c[0], got, c[1])
		}
	}
}

func TestDLPPolicyVectorsCarryTheCleanedSection(t *testing.T) {
	raw, err := os.ReadFile("../tests/policy_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pv struct {
		Policy []struct {
			Name   string          `json:"name"`
			Signed bool            `json:"signed"`
			Doc    json.RawMessage `json:"doc"`
			Expect struct {
				DLP *struct {
					Mode    string   `json:"mode"`
					Rules   []string `json:"rules"`
					Dropped int      `json:"dropped"`
				} `json:"dlp"`
				Rejected map[string]string `json:"rejected"`
			} `json:"expect"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range pv.Policy {
		if !strings.HasPrefix(c.Name, "dlp: ") || !c.Signed {
			continue
		}
		// The document exactly as the file spells it (numbers written as 40.0 and 2e2 included).
		r := InspectPolicy(c.Doc, true, 1900000000, -1, []string{"dlp"})
		if c.Expect.DLP == nil {
			if want := c.Expect.Rejected["dlp"]; want != "" && r.Rejected["dlp"] != want {
				t.Errorf("%s: rejected %q, want %q", c.Name, r.Rejected["dlp"], want)
			}
			continue
		}
		n++
		sec, ok := r.Sections["dlp"].(*DLPSection)
		if !ok {
			t.Errorf("%s: no section (%v)", c.Name, r.Rejected)
			continue
		}
		if sec.Mode != c.Expect.DLP.Mode || !reflect.DeepEqual(sec.RuleNames(), c.Expect.DLP.Rules) || sec.Dropped != c.Expect.DLP.Dropped {
			t.Errorf("%s: %s %v %d", c.Name, sec.Mode, sec.RuleNames(), sec.Dropped)
		}
	}
	if n < 15 {
		t.Fatalf("only %d accepted sections checked", n)
	}
}

func TestDLPAnyCuttingGivesTheBytesOfTheUncutResponse(t *testing.T) {
	v := loadDLPVectors(t)
	sh := dlpLocalShield(v.Seed)
	seed := 7
	rnd := func(n int) int { seed = (seed*1103515245 + 12345) & 0x7fffffff; return seed % n }
	pem := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7zzTESTzz", 3) + "\n-----END PRIVATE KEY-----\n"
	bits := []string{dlpKeyT, dlpKeyT[:30], "zz-test-", "zz-te", "ZZKYABCDEFGH234567AB", "ZZKYABCDEFGH234567ABCD", "zzdb://app:S3cretPassw0rd!x@db", "zzdb://app:", "zzcache://u@h",
		"4111 1111 1111 1111", `"4111111111111111"`, "4111 1111", " 5500-0000-0000-0004 ", v.Env["ZZ_APP_SECRET"], v.Env["ZZ_APP_SECRET"][:25], v.Env["ZZ_SIGNING_TOKEN"],
		"zzm_AbCdEfGh0123456789AbCdEf", "zzd-0123456789abcdef0123456789abcdef", pem, pem[:80], "-----BEGIN ", "-----", " ", "\n", `":"`, ",", ": ", `{"a":`,
		"lorem ipsum ", "0123456789", "z", "-", "Z", "Q", "\uc548\ub155", "=", "/", "https://example.com/x?y=1 "}
	for round := 0; round < 300; round++ {
		var sb strings.Builder
		for k := 3 + rnd(14); k > 0; k-- {
			sb.WriteString(bits[rnd(len(bits))])
		}
		whole := []byte(sb.String())
		want := dlpTry(sh, v.Policy, [][]byte{whole}, "swap", v.IP, v.Env, 0, nil).out
		if len(want) != len(whole) {
			t.Fatalf("round %d: the length changed", round)
		}
		for try := 0; try < 4; try++ {
			var parts [][]byte
			for at := 0; at < len(whole); {
				n := 1 + rnd(40)
				if try == 0 {
					n = 1 + rnd(3)
				}
				if at+n > len(whole) {
					n = len(whole) - at
				}
				parts = append(parts, whole[at:at+n])
				at += n
			}
			if got := dlpTry(sh, v.Policy, parts, "swap", v.IP, v.Env, 0, nil).out; !bytes.Equal(got, want) {
				t.Fatalf("round %d: %q differs when cut", round, whole)
			}
		}
	}
}

func TestDLPOrdinaryResponsesNothingFoundNothingChanged(t *testing.T) {
	v := loadDLPVectors(t)
	sh := dlpLocalShield(v.Seed)
	raw, err := os.ReadFile("../tests/dlp_normal_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var n struct {
		Samples []struct{ Name, Body string } `json:"samples"`
	}
	if err := json.Unmarshal(raw, &n); err != nil || len(n.Samples) < 20 {
		t.Fatalf("samples: %v (%d)", err, len(n.Samples))
	}
	for _, s := range n.Samples {
		whole := []byte(s.Body)
		r := dlpTry(sh, v.Policy, [][]byte{whole}, "swap", v.IP, v.Env, 0, nil)
		if len(r.hits) != 0 || r.why != "" || !bytes.Equal(r.out, whole) {
			t.Errorf("%s: hits %v why %q", s.Name, r.hits, r.why)
		}
		if len(r.pieces[0]) == len(whole) && &r.pieces[0][0] != &whole[0] {
			t.Errorf("%s: an untouched piece must be passed on as the very slice that came in", s.Name)
		}
		var parts [][]byte
		for at := 0; at < len(whole); at += 97 {
			end := at + 97
			if end > len(whole) {
				end = len(whole)
			}
			parts = append(parts, whole[at:end])
		}
		if r2 := dlpTry(sh, v.Policy, parts, "swap", v.IP, v.Env, 0, nil); len(r2.hits) != 0 || !bytes.Equal(r2.out, whole) {
			t.Errorf("%s (in pieces): hits %v", s.Name, r2.hits)
		}
	}
}

func dlpTestEngine(t testing.TB, sh *Shield, section map[string]any, mode string, vault *dlpVault) *dlpEngine {
	raw, _ := json.Marshal(section)
	var sec any
	_ = json.Unmarshal(raw, &sec)
	sec.(map[string]any)["budget_us"] = float64(50000)
	v, why := validateDLP(sec, 0)
	if why != "" {
		t.Fatal(why)
	}
	return sh.dlpBuild(v.(*DLPSection), mode, vault)
}

func TestDLPAPieceWithoutACandidateGoesOutAtOnceAndWhole(t *testing.T) {
	v := loadDLPVectors(t)
	sh := dlpLocalShield(v.Seed)
	eng := dlpTestEngine(t, sh, v.Policy, "swap", nil)
	still := func() time.Duration { return 0 } // the clock stands still: a busy machine cannot end the check early
	st := eng.begin(v.IP, still)
	event := []byte("data: {\"delta\":\"hello\"}\n\n")
	for i := 0; i < 1000; i++ {
		out := eng.feed(st, event, false)
		if len(out) != len(event) || &out[0] != &event[0] || len(st.carry) != 0 {
			t.Fatal("a piece without a candidate was copied or held")
		}
	}
	out := eng.feed(st, []byte("data: "+dlpKeyT[:20]), false)
	if string(out) != "data: " || string(st.carry) != dlpKeyT[:20] {
		t.Fatalf("out %q carry %q", out, st.carry)
	}
	held := 0
	for i := 0; i < 40; i++ {
		eng.feed(st, []byte("Ab3dEf6hIj9kLmNoPqRsTuVwXyZ012"), false)
		if len(st.carry) > held {
			held = len(st.carry)
		}
	}
	if held > 512 {
		t.Fatalf("held %d bytes", held)
	}
	st2 := eng.begin(v.IP, still)
	eng.feed(st2, []byte("-----BEGIN PRIVATE KEY-----\n"), false)
	held = 0
	for i := 0; i < 400; i++ {
		eng.feed(st2, []byte("MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7\n"), false)
		if len(st2.carry) > held {
			held = len(st2.carry)
		}
	}
	if held > 8192 || len(st2.carry) != 0 {
		t.Fatalf("held %d bytes, still holding %d", held, len(st2.carry))
	}
	// The application's slice is never written to.
	body := append([]byte{}, dlpBodyT...)
	r := dlpTry(sh, v.Policy, [][]byte{body}, "swap", v.IP, nil, 0, nil)
	if !bytes.Equal(body, dlpBodyT) || bytes.Equal(r.out, dlpBodyT) {
		t.Fatal("the application's bytes were changed in place, or nothing was replaced")
	}
}

func TestDLPAMadeUpValueSaysNothingAboutTheValueItReplaces(t *testing.T) {
	v := loadDLPVectors(t)
	sh := dlpLocalShield(v.Seed)
	a := dlpTry(sh, v.Policy, [][]byte{[]byte("k=" + dlpKeyT + " ")}, "swap", v.IP, nil, 0, nil).out
	other := "zz-test-9z8Y7x6W5v4U3t2S1r0QpOnMlKjIhGfEdCbA_-zyxw0"
	b := dlpTry(sh, v.Policy, [][]byte{[]byte("k=" + other + " ")}, "swap", v.IP, nil, 0, nil).out
	if len(other) != len(dlpKeyT) || !bytes.Equal(a, b) || !sh.VerifyCanary(string(a)) {
		t.Fatalf("%s / %s", a, b)
	}
	c := dlpTry(dlpLocalShield("zz-another-installation-seed-000"), v.Policy, [][]byte{[]byte("k=" + dlpKeyT + " ")}, "swap", v.IP, nil, 0, nil).out
	if bytes.Equal(a, c) {
		t.Fatal("another installation made the same value")
	}
}

// ---- the middleware ---------------------------------------------------------------------------------------------------

var dlpDocN = 1

func dlpDoc(v dlpVectors, over map[string]any) map[string]any {
	dlpDocN++
	pol := map[string]any{"budget_us": 50000} // tests that are about the time budget name a smaller one
	for k, val := range v.Policy {
		pol[k] = val
	}
	for k, val := range over {
		pol[k] = val
	}
	return map[string]any{"version": fmt.Sprintf("v%d", dlpDocN), "seq": 1000 + dlpDocN, "ent": map[string]any{"plan": "pro", "features": []any{"dlp"}},
		"policy": map[string]any{"rev": dlpDocN, "dlp": pol}}
}

func dlpPaired(t *testing.T, v dlpVectors, o Options, over map[string]any) *ruleServer {
	if o.DLP == "" {
		o.DLP = "swap"
	}
	o.Seed = v.Seed
	if o.DLPLimits == nil {
		o.DLPLimits = map[string]int{"budget_us": 10000} // room for a slow machine; the test about limits names its own
	}
	h := newRuleServer(o)
	h.sh.events = make(chan eventItem, 64)
	h.doc = dlpDoc(v, over)
	if !h.sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	// The clock of the check stands still unless a test sets its own: a busy machine must not end a check early.
	if e := h.sh.dlp.Load(); e != nil {
		e.clock = func() time.Duration { return 0 }
	}
	return h
}

// dlpSink is a response writer that records what the server would have sent, and when.
type dlpSink struct {
	mu      sync.Mutex
	hdr     http.Header
	code    int
	sent    http.Header // the headers as they were when the status line went out
	writes  [][]byte
	at      []time.Time
	flushes int
	from    int
}

func newDLPSink() *dlpSink { return &dlpSink{hdr: http.Header{}} }

func (w *dlpSink) Header() http.Header { return w.hdr }
func (w *dlpSink) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		w.code, w.sent = code, w.hdr.Clone()
	}
}
func (w *dlpSink) Write(p []byte) (int, error) {
	w.WriteHeader(200)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, append([]byte{}, p...))
	w.at = append(w.at, time.Now())
	return len(p), nil
}

// Flush sends the status line first, like net/http does: the headers are the ones of that moment.
func (w *dlpSink) Flush() {
	w.WriteHeader(200)
	w.mu.Lock()
	w.flushes++
	w.mu.Unlock()
}
func (w *dlpSink) ReadFrom(r io.Reader) (int64, error) {
	w.mu.Lock()
	w.from++
	w.mu.Unlock()
	b, err := io.ReadAll(r)
	_, _ = w.Write(b)
	return int64(len(b)), err
}
func (w *dlpSink) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, nil }
func (w *dlpSink) body() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Join(w.writes, nil)
}
func (w *dlpSink) count() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.writes) }

type dlpReq struct {
	path, method, ctype string
	status              int
	headers             map[string]string // request headers
	extra               map[string]string // response headers
	body                [][]byte
	explicit            bool // call WriteHeader before the body
}

func dlpServe(sh *Shield, q dlpReq) *dlpSink {
	if q.path == "" {
		q.path = "/api/me"
	}
	if q.body == nil {
		q.body = [][]byte{dlpBodyT}
	}
	sink := newDLPSink()
	r := mkReq("45.9.9.9", q.path, "", q.headers)
	if q.method != "" {
		r.Method = q.method
	}
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if q.ctype != "-" {
			ct := q.ctype
			if ct == "" {
				ct = "application/json"
			}
			w.Header().Set("Content-Type", ct)
		}
		for k, val := range q.extra {
			w.Header().Set(k, val)
		}
		if q.explicit || q.status != 0 {
			code := q.status
			if code == 0 {
				code = 200
			}
			w.WriteHeader(code)
		}
		for _, p := range q.body {
			_, _ = w.Write(p)
		}
	})).ServeHTTP(sink, r)
	return sink
}

func TestDLPOffByDefault(t *testing.T) {
	v := loadDLPVectors(t)
	h := newRuleServer(Options{Seed: v.Seed})
	h.doc = dlpDoc(v, nil)
	h.sh.RefreshNow()
	if h.listCaps[0] != "p2;fleet1;chain1;usage1;td1" {
		t.Fatalf("caps %q", h.listCaps[0])
	}
	st := h.sh.Stats()
	if h.sh.dlp.Load() != nil || st.DLP.Enabled || st.DLP.Local != "off" || st.DLP.Mode != "off" || len(st.Cloud.Policy.Sections) != 0 {
		t.Fatalf("%+v", st.DLP)
	}
	if got := dlpServe(h.sh, dlpReq{}).body(); !bytes.Equal(got, dlpBodyT) {
		t.Fatalf("%s", got)
	}
}

func TestDLPTheLowerOfTheLocalSettingAndThePolicy(t *testing.T) {
	v := loadDLPVectors(t)
	for _, c := range [][3]string{{"swap", "swap", "swap"}, {"detect", "swap", "detect"}, {"swap", "detect", "detect"}, {"swap", "off", "off"}, {"detect", "detect", "detect"}} {
		h := dlpPaired(t, v, Options{DLP: c[0]}, map[string]any{"mode": c[1]})
		if h.listCaps[0] != "p2;fleet1;dlp1;chain1;usage1;td1" || h.sh.Stats().DLP.Mode != c[2] {
			t.Fatalf("%v: caps %q mode %q", c, h.listCaps[0], h.sh.Stats().DLP.Mode)
		}
		sink := dlpServe(h.sh, dlpReq{extra: map[string]string{"Content-Length": fmt.Sprint(len(dlpBodyT))}})
		if bytes.Equal(sink.body(), dlpBodyT) != (c[2] != "swap") || sink.sent.Get("Content-Length") != fmt.Sprint(len(dlpBodyT)) || len(sink.body()) != len(dlpBodyT) {
			t.Fatalf("%v: %s", c, sink.body())
		}
		want := int64(1)
		if c[2] == "off" {
			want = 0
		}
		if h.sh.Stats().DLP.Hits != want {
			t.Fatalf("%v: hits %d", c, h.sh.Stats().DLP.Hits)
		}
	}
	t.Setenv("REDME_SHIELD_DLP", "detect")
	if o := optionsFromEnv("", "", ""); o.DLP != "detect" {
		t.Fatal("REDME_SHIELD_DLP is not read")
	}
	if off := newRuleServer(Options{DLP: "swap", Policy: "off"}); off.sh.Stats().DLP.Enabled {
		t.Fatal("the check is on although plan and policy are ignored")
	}
}

func TestDLPAnUnsignedOrRefusedPolicyNeverReachesAResponse(t *testing.T) {
	v := loadDLPVectors(t)
	h := newRuleServer(Options{DLP: "swap", Seed: v.Seed})
	h.sign = false
	h.doc = dlpDoc(v, nil)
	h.sh.RefreshNow()
	if h.sh.dlp.Load() != nil || !bytes.Equal(dlpServe(h.sh, dlpReq{}).body(), dlpBodyT) {
		t.Fatal("a policy without a signature was used")
	}
	h.sign = true
	h.doc = dlpDoc(v, map[string]any{"rules": []any{map[string]any{"id": "x", "kind": "prefix_token", "anchor": `"key":"z`, "charset": "b64url", "min": 16, "max": 200, "act": "swap"}, map[string]any{"id": "y", "kind": "prefix_token", "anchor": "the ", "charset": "b64url", "min": 16, "max": 200, "act": "swap"}}})
	h.sh.RefreshNow()
	text := []byte("the quick brown fox jumps over the lazy dog 0123456789")
	if h.sh.dlp.Load() != nil || h.sh.Stats().Cloud.Policy.Rejected["dlp"] != "broad_anchor" || !bytes.Equal(dlpServe(h.sh, dlpReq{ctype: "text/plain", body: [][]byte{text}}).body(), text) {
		t.Fatalf("%+v", h.sh.Stats().Cloud.Policy)
	}
	// Withdrawn: the check goes with the policy.
	h2 := dlpPaired(t, v, Options{}, nil)
	if bytes.Equal(dlpServe(h2.sh, dlpReq{}).body(), dlpBodyT) {
		t.Fatal("nothing was replaced")
	}
	dlpDocN++
	h2.doc = map[string]any{"version": "v-none", "seq": 999999, "ent": map[string]any{"plan": "free"}, "policy": map[string]any{"rev": dlpDocN}}
	h2.sh.RefreshNow()
	if h2.sh.dlp.Load() != nil || !bytes.Equal(dlpServe(h2.sh, dlpReq{}).body(), dlpBodyT) {
		t.Fatal("the check outlived its policy")
	}
}

func TestDLPAReplacedValueKeepsTheLengthAndComesBackAsACanary(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	for _, explicit := range []bool{false, true} {
		sink := dlpServe(h.sh, dlpReq{explicit: explicit, extra: map[string]string{"Content-Length": fmt.Sprint(len(dlpBodyT)), "Cache-Control": "public, max-age=60"}})
		got := sink.body()
		if bytes.Equal(got, dlpBodyT) || len(got) != len(dlpBodyT) || sink.sent.Get("Content-Length") != fmt.Sprint(len(dlpBodyT)) || sink.sent.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("explicit=%v: %s %v", explicit, got, sink.sent)
		}
	}
	var doc map[string]string
	fake := dlpServe(h.sh, dlpReq{}).body()
	_ = json.Unmarshal(fake, &doc)
	if !strings.HasPrefix(doc["key"], "zz-test-") || len(doc["key"]) != len(dlpKeyT) {
		t.Fatalf("%s", fake)
	}
	if policyGet(h.sh, "45.7.7.7", map[string]string{"Authorization": "Bearer " + doc["key"]}) != 403 || policyGet(h.sh, "45.7.7.7", nil) != 403 {
		t.Fatal("the made-up value was not recognised as a canary when it came back")
	}
	// The report says that the canary is one that replaced a value in a response; any other canary does not.
	h.sh.cloud.state = "ok"
	policyGet(h.sh, "45.7.7.8", map[string]string{"Authorization": "Bearer " + h.sh.MintCanary("45.1.1.1", "env")})
	var trips []string
	for _, e := range dlpDrainEvents(h) {
		if e["kind"] == "canary_trip" {
			d := e["detail"].(map[string]any)
			trips = append(trips, fmt.Sprintf("%v %v %d", e["ip"], d["kind"], len(d)))
		}
	}
	if !reflect.DeepEqual(trips, []string{"45.7.7.7 dlp 4", "45.7.7.8 <nil> 3"}) {
		t.Fatalf("%v", trips)
	}
	if again := dlpServe(h.sh, dlpReq{body: [][]byte{fake}}).body(); !bytes.Equal(again, fake) || h.sh.Stats().DLP.Hits != 3 {
		t.Fatalf("a value this engine made was replaced again (%d hits)", h.sh.Stats().DLP.Hits)
	}
	// Nothing replaced: the headers are the application's. Streamed (no Content-Length, headers already out): never changed.
	keep := dlpServe(h.sh, dlpReq{ctype: "text/plain", body: [][]byte{[]byte("nothing here")}, extra: map[string]string{"Content-Length": "12", "Cache-Control": "public, max-age=60"}, explicit: true})
	if keep.sent.Get("Cache-Control") != "public, max-age=60" || string(keep.body()) != "nothing here" {
		t.Fatalf("%v", keep.sent)
	}
	stream := dlpServe(h.sh, dlpReq{ctype: "text/plain", explicit: true, body: [][]byte{[]byte("a="), []byte(dlpKeyT), []byte(" ")}})
	if bytes.Contains(stream.body(), []byte(dlpKeyT)) || stream.sent.Get("Cache-Control") != "" {
		t.Fatalf("%s %v", stream.body(), stream.sent)
	}
	h3 := dlpPaired(t, v, Options{DLPKeepCaching: true}, nil)
	kept := dlpServe(h3.sh, dlpReq{extra: map[string]string{"Cache-Control": "public, max-age=60"}})
	if bytes.Equal(kept.body(), dlpBodyT) || kept.sent.Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("%v", kept.sent)
	}
}

func TestDLPResponsesThatAreNotLookedAt(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{DLPAllowPaths: []string{"/account/keys"}, TestToken: "zz-test-token-0123456789"}, map[string]any{"skip_prefixes": []any{"/Downloads/"}})
	cases := map[string]dlpReq{
		"an image":                        {ctype: "image/png"},
		"no content type":                 {ctype: "-", explicit: true},
		"a type the policy does not name": {ctype: "application/octet-stream"},
		"compressed by the application":   {extra: map[string]string{"Content-Encoding": "gzip"}},
		"a part of a file":                {status: 206, extra: map[string]string{"Content-Range": "bytes 0-58/100"}},
		"a download":                      {extra: map[string]string{"Content-Disposition": `attachment; filename="export.json"`}},
		"UTF-16 text":                     {ctype: "text/html; charset=utf-16"},
		"a path the operator excluded":    {path: "/account/keys/new"},
		"a path the policy excludes":      {path: "/downloads/report"},
		"a static file":                   {path: "/assets/app.3f9a.js", ctype: "text/javascript"},
		"a request with the test token":   {headers: map[string]string{"X-Redme-Shield-Test": "zz-test-token-0123456789"}},
		"a HEAD request":                  {method: http.MethodHead},
	}
	for name, c := range cases {
		if got := dlpServe(h.sh, c).body(); !bytes.Equal(got, dlpBodyT) {
			t.Errorf("%s: %s", name, got)
		}
	}
	if st := h.sh.Stats().DLP; st.Hits != 0 || st.Responses != 0 {
		t.Fatalf("%+v", st)
	}
	// (An Upgrade header of the request decides nothing: whoever sends the request could switch the check off with it.)
	for _, c := range []dlpReq{{}, {explicit: true}, {ctype: "text/html; charset=utf-8"}, {ctype: "text/event-stream"}, {extra: map[string]string{"Content-Encoding": "identity"}}, {status: 500},
		{headers: map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}}, {headers: map[string]string{"Upgrade": "x"}}} {
		if got := dlpServe(h.sh, c).body(); bytes.Equal(got, dlpBodyT) {
			t.Errorf("%+v was not looked at", c)
		}
	}
	// What the engine answers itself (a decoy) does not pass through the check.
	w := httptest.NewRecorder()
	h.sh.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("the application was called") })).ServeHTTP(w, mkReq("45.3.3.3", "/.env", "", nil))
	if h.sh.Stats().DLP.Responses != 8 {
		t.Fatalf("%d responses", h.sh.Stats().DLP.Responses)
	}
}

func TestDLPAStreamEveryEventLeavesWhenItIsWritten(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	sink := newDLPSink()
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		if sink.code != 200 {
			t.Fatal("the status line of a stream waited")
		}
		for i := 0; i < 200; i++ {
			ev := []byte(fmt.Sprintf("data: {\"delta\":\" token%d\"}\n\n", i))
			_, _ = w.Write(ev)
			w.(http.Flusher).Flush()
			// Before Write returned, the server had these very bytes.
			if sink.count() != i+1 || !bytes.Equal(sink.writes[i], ev) || sink.flushes != i+1 {
				t.Fatalf("event %d waited", i)
			}
		}
		// A key spread over three events is still replaced.
		_, _ = w.Write([]byte("data: " + dlpKeyT[:11]))
		_, _ = w.Write([]byte(dlpKeyT[11:30]))
		_, _ = w.Write([]byte(dlpKeyT[30:] + "\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
	body := sink.body()
	if bytes.Contains(body, []byte(dlpKeyT)) || !bytes.Contains(body, []byte("data: zz-test-")) || !bytes.HasSuffix(body, []byte("data: [DONE]\n\n")) || h.sh.Stats().DLP.Swapped != 1 {
		t.Fatalf("%.300s", body[len(body)-200:])
	}
}

func TestDLPAnUnfinishedCandidateIsLetGoAfter100ms(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	sink := newDLPSink()
	h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		// Twelve bytes are short of a key (the rule wants 40) and the next piece does not go on with them: both go out as
		// they are. A value that is let go when it is long enough, or that goes on, is the next test.
		_, _ = w.Write([]byte("The key starts with " + dlpKeyT[:12]))
		w.(http.Flusher).Flush()
		if string(sink.body()) != "The key starts with " {
			t.Errorf("sent at once: %q", sink.body())
		}
		time.Sleep(1500 * time.Millisecond) // long after the 100 ms, however busy the machine is
		if string(sink.body()) != "The key starts with "+dlpKeyT[:12] || sink.flushes != 2 {
			t.Errorf("after the wait: %q (%d flushes)", sink.body(), sink.flushes)
		}
		_, _ = w.Write([]byte(" and that is all"))
	})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
	if waited := sink.at[1].Sub(sink.at[0]); waited < 90*time.Millisecond || waited > 1400*time.Millisecond {
		t.Fatalf("let go after %v", waited)
	}
	if string(sink.body()) != "The key starts with "+dlpKeyT[:12]+" and that is all" || h.sh.Stats().DLP.Partial != 1 {
		t.Fatalf("%q", sink.body())
	}
	// When the response ends first, nothing is written afterwards.
	sink2 := dlpServe(h.sh, dlpReq{ctype: "text/plain", body: [][]byte{[]byte("prefix " + dlpKeyT[:12])}})
	n := sink2.count()
	time.Sleep(150 * time.Millisecond)
	if sink2.count() != n || string(sink2.body()) != "prefix "+dlpKeyT[:12] {
		t.Fatalf("%q", sink2.body())
	}
}

// A key written in two pieces, with a flush and a pause long enough to end the wait between them: the first part goes out
// when the wait ends, and what follows of the key is replaced when it comes, so the two parts do not add up to the key.
// The pause is the writer's own timer (the clock of the check stands still, as in the tests around this one).
func TestDLPAKeyInTwoPiecesWithTheWaitEndingBetweenDoesNotGoOutWhole(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	for _, c := range []struct {
		name  string
		first int   // how much of the key is in the first piece
		hits  int64 // what was found, and counted, when the wait ended
	}{
		{"a start that is short of a key", 22, 0},
		{"a start that is long enough to be one", 44, 1},
	} {
		before, partial := h.sh.Stats().DLP.Hits, h.sh.Stats().DLP.Partial
		first, rest := "k="+dlpKeyT[:c.first], dlpKeyT[c.first:]+" and that is all"
		sink := newDLPSink()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(first))
			w.(http.Flusher).Flush()
			if string(sink.body()) != "k=" {
				t.Errorf("%s: sent at once: %q", c.name, sink.body())
			}
			// The wait ends after 100 ms: look until the server has what was held, for no longer than the tests around
			// this one wait.
			for end := time.Now().Add(1500 * time.Millisecond); sink.count() < 2 && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			got := sink.body()
			// A start that is short of a key is let go as it is; one that is long enough is a key, and is replaced.
			if sink.count() != 2 || len(got) != len(first) || !bytes.HasPrefix(got, []byte("k=zz-test-")) || bytes.Equal(got, []byte(first)) != (c.hits == 0) {
				t.Errorf("%s: after the wait: %d writes, %q", c.name, sink.count(), got)
			}
			if n := h.sh.Stats().DLP.Hits - before; n != c.hits {
				t.Errorf("%s: %d hits counted when the wait ended", c.name, n)
			}
			_, _ = w.Write([]byte(rest))
		})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
		body := sink.body()
		if len(body) != len(first)+len(rest) || !bytes.HasSuffix(body, []byte(" and that is all")) || bytes.Contains(body, []byte(dlpKeyT)) || bytes.Contains(body, []byte(dlpKeyT[c.first:])) {
			t.Errorf("%s: the key went out whole, or the length changed: %q", c.name, body)
		}
		if c.hits == 0 && !bytes.HasPrefix(body, []byte(first)) {
			t.Errorf("%s: what was short of a key did not go out as it was: %q", c.name, body)
		}
		if p := h.sh.Stats().DLP.Partial - partial; p != 1 {
			t.Errorf("%s: %d responses let go early", c.name, p)
		}
	}
}

// Ordinary text that is written in two pieces, with a pause that ends the wait between them, after a piece that ends with
// the first characters of a rule (a hyphen: the start of a key block; the start of a prefix): the first piece is let go
// when the wait ends and what follows is not touched, as nothing began that could be a value.
func TestDLPOrdinaryTextAfterAPieceThatEndsLikeTheStartOfARuleIsNotChanged(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	for _, c := range []struct{ ctype, first, held, second string }{
		{"text/plain", "Our method is state", "-", "of the art."},
		{"application/json", `{"delta":`, "-", `12345}`},
		{"text/plain", "The sleepy cat said ", "zz-", "plans for later, 1234 5678 9012 3456"},
		{"text/plain", "bring the ", "-----BEGIN ", "PRIVATE KEY-----\n"},
	} {
		partial := h.sh.Stats().DLP.Partial
		sink := newDLPSink()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", c.ctype)
			_, _ = w.Write([]byte(c.first + c.held))
			w.(http.Flusher).Flush()
			if string(sink.body()) != c.first {
				t.Errorf("%q: sent at once: %q", c.first, sink.body())
			}
			// The wait ends after 100 ms: look until the server has what was held, for no longer than the tests around
			// this one wait.
			for end := time.Now().Add(1500 * time.Millisecond); sink.count() < 2 && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			if string(sink.body()) != c.first+c.held {
				t.Errorf("%q: after the wait: %q", c.first, sink.body())
			}
			_, _ = w.Write([]byte(c.second))
		})).ServeHTTP(sink, mkReq("45.9.9.9", "/v1/stream", "", nil))
		if got, want := string(sink.body()), c.first+c.held+c.second; got != want {
			t.Errorf("the text was changed: %q, want %q", got, want)
		}
		if p := h.sh.Stats().DLP.Partial - partial; p != 1 {
			t.Errorf("%q: %d responses let go early", c.first, p)
		}
		if n := h.sh.Stats().DLP.Hits; n != 0 {
			t.Errorf("%q: %d hits counted", c.first, n)
		}
	}
}

func TestDLPFilesHijackAndPanics(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	serve := func(ct string, fn func(w http.ResponseWriter)) *dlpSink {
		sink := newDLPSink()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			fn(w)
		})).ServeHTTP(sink, mkReq("45.9.9.9", "/x", "", nil))
		return sink
	}
	// A file that is not text keeps the server's fast path; a text file is copied through the check.
	bin := serve("application/zip", func(w http.ResponseWriter) { _, _ = io.Copy(w, struct{ io.Reader }{bytes.NewReader(dlpBodyT)}) })
	if bin.from != 1 || !bytes.Equal(bin.body(), dlpBodyT) {
		t.Fatalf("fast path used %d times", bin.from)
	}
	txt := serve("text/plain", func(w http.ResponseWriter) { _, _ = io.Copy(w, struct{ io.Reader }{bytes.NewReader(dlpBodyT)}) })
	if txt.from != 0 || bytes.Equal(txt.body(), dlpBodyT) || len(txt.body()) != len(dlpBodyT) {
		t.Fatalf("%s", txt.body())
	}
	// A hijacked connection is the application's: the check writes nothing more.
	hj := serve("text/plain", func(w http.ResponseWriter) {
		_, _ = w.Write([]byte("a=" + dlpKeyT[:20]))
		_, _, _ = w.(http.Hijacker).Hijack()
	})
	time.Sleep(130 * time.Millisecond)
	if string(hj.body()) != "a=" {
		t.Fatalf("%q", hj.body())
	}
	// http.ResponseController reaches the server's writer.
	rc := serve("text/plain", func(w http.ResponseWriter) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush through the controller: %v", err)
		}
	})
	if rc.flushes != 1 {
		t.Fatal("the flush did not reach the server")
	}
	// An application that panics: what was held back is written first, and the panic is the application's.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		sink := newDLPSink()
		defer func() {
			if string(sink.body()) != "a="+dlpKeyT[:20] {
				t.Errorf("%q", sink.body())
			}
		}()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("a=" + dlpKeyT[:20]))
			panic("application error")
		})).ServeHTTP(sink, mkReq("45.9.9.9", "/x", "", nil))
	}()
	// An application that never writes: the status it set still reaches the server.
	empty := dlpServe(h.sh, dlpReq{status: 202, body: [][]byte{}, extra: map[string]string{"Content-Length": "0"}})
	if empty.code != 202 {
		t.Fatalf("status %d", empty.code)
	}
}

func TestDLPFailOpen(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, map[string]any{"budget_us": 2000})
	eng := h.sh.dlp.Load()
	body := [][]byte{[]byte("a=" + dlpKeyT + " "), []byte("b=" + dlpKeyT + " "), []byte("c=" + dlpKeyT + " ")}
	n := 0
	eng.clock = func() time.Duration {
		if n++; n > 2 {
			panic("boom")
		}
		return 0
	}
	got := dlpServe(h.sh, dlpReq{ctype: "text/plain", body: body}).body()
	if !bytes.HasSuffix(got, append(append([]byte{}, body[1]...), body[2]...)) || len(got) != 3*len(body[0]) || h.sh.Stats().DLP.Skipped["error"] != 1 {
		t.Fatalf("%s %v", got, h.sh.Stats().DLP.Skipped)
	}
	var slow time.Duration
	eng.clock = func() time.Duration { slow += 2500 * time.Microsecond; return slow }
	got = dlpServe(h.sh, dlpReq{ctype: "text/plain", body: body}).body()
	if bytes.HasPrefix(got, body[0]) || !bytes.HasSuffix(got, append(append([]byte{}, body[1]...), body[2]...)) || h.sh.Stats().DLP.Skipped["budget"] != 1 {
		t.Fatalf("%s %v", got, h.sh.Stats().DLP.Skipped)
	}
}

func dlpDrainEvents(h *ruleServer) []map[string]any {
	var out []map[string]any
	for {
		select {
		case ev := <-h.sh.events:
			before := len(h.other)
			h.sh.sendEvent(ev)
			for _, r := range h.other[before:] {
				raw, _ := io.ReadAll(r.Body)
				var doc map[string]any
				_ = json.Unmarshal(raw, &doc)
				doc["_raw"] = string(raw)
				out = append(out, doc)
			}
		default:
			return out
		}
	}
}

func TestDLPAPolicyCannotRaiseWhatOneResponseMayCost(t *testing.T) {
	v := loadDLPVectors(t)
	big := map[string]any{"budget_us": 50000, "max_scan": 16777216,
		"ct": []any{"text/", "application/json", "application/octet-stream", "application/javascript", "application/zz-made-up"}}
	have := func(o Options, over map[string]any) string {
		e := dlpPaired(t, v, o, over).sh.dlp.Load()
		return fmt.Sprintf("%d %d %s", e.budget.Microseconds(), e.maxScan, strings.Join(e.ct, ","))
	}
	want := func(got, exp string) {
		t.Helper()
		if got != exp {
			t.Errorf("got %q, want %q", got, exp)
		}
	}
	// Nothing named locally: 2 ms and 1 MiB, and only kinds of content that carry text.
	none := map[string]int{}
	h := dlpPaired(t, v, Options{DLPLimits: none}, big)
	e := h.sh.dlp.Load()
	e.clock = func() time.Duration { return 0 } // it is the size and not the time that ends the check below
	want(fmt.Sprintf("%d %d %s", e.budget.Microseconds(), e.maxScan, strings.Join(e.ct, ",")), "2000 1048576 text/,application/json")
	// The value is past the first mebibyte of the response: it leaves as the application wrote it.
	far := append(bytes.Repeat([]byte("x"), 1048576), []byte(" "+dlpKeyT+" ")...)
	if got := dlpServe(h.sh, dlpReq{path: "/big", ctype: "text/plain", body: [][]byte{far}}).body(); !bytes.Equal(got, far) || h.sh.Stats().DLP.Skipped["size"] != 1 {
		t.Errorf("a value past the limit was touched, or the cut was not counted: %v", h.sh.Stats().DLP.Skipped)
	}
	// An octet-stream is not looked at although the policy names it.
	if !bytes.Equal(dlpServe(h.sh, dlpReq{path: "/bin", ctype: "application/octet-stream"}).body(), dlpBodyT) || bytes.Equal(dlpServe(h.sh, dlpReq{}).body(), dlpBodyT) {
		t.Error("the kinds of content looked at are not the allowed ones")
	}
	// A policy that asks for less is followed.
	want(have(Options{DLPLimits: none}, map[string]any{"budget_us": 500, "max_scan": 4096, "ct": []any{"application/json"}}), "500 4096 application/json")
	// Raised locally: the lower of the local value and the policy, each cut to its fixed maximum.
	want(have(Options{DLPLimits: map[string]int{"budget_us": 5000, "max_scan": 2097152}, DLPContentTypes: []string{"application/zz-made-up", "image/png"}}, big),
		"5000 2097152 text/,application/json,application/zz-made-up")
	want(have(Options{DLPLimits: map[string]int{"budget_us": 1000000000, "max_scan": 1000000000000}}, big), "10000 4194304 text/,application/json")
	want(have(Options{DLPLimits: map[string]int{"budget_us": 3000, "max_scan": 8192}}, map[string]any{"budget_us": 1000, "max_scan": 1048576}), "1000 8192 text/,application/json,application/xml,application/x-ndjson")
	// Below the lowest value: the default stays.
	want(have(Options{DLPLimits: map[string]int{"budget_us": 5, "max_scan": -1}}, big), "2000 1048576 text/,application/json")
	t.Setenv("REDME_SHIELD_DLP_BUDGET_US", "7000")
	t.Setenv("REDME_SHIELD_DLP_MAX_SCAN", "3000000")
	t.Setenv("REDME_SHIELD_DLP_CONTENT_TYPES", "application/zz-made-up, not a type")
	o := optionsFromEnv("", "", "")
	if o.DLPLimits["budget_us"] != 7000 || o.DLPLimits["max_scan"] != 3000000 {
		t.Fatalf("the environment was not read: %v", o.DLPLimits)
	}
	want(have(Options{DLPLimits: o.DLPLimits, DLPContentTypes: o.DLPContentTypes}, big), "7000 3000000 text/,application/json,application/zz-made-up")
}

func TestDLPEnvironmentValuesOnlyNamedNeverPublicAndOnlyCountedUnlessAsked(t *testing.T) {
	v := loadDLPVectors(t)
	var environ, names []string
	var body []byte
	taken, refused := 0, 0
	for _, e := range v.EnvN {
		name, value, take := e[0].(string), e[1].(string), e[2].(bool)
		names = append(names, name)
		if value != "" {
			environ = append(environ, name+"="+value)
			if take {
				taken++
			} else {
				refused++
			}
		}
		body = append(body, []byte(strings.ToLower(name)+`: "`+value+"\"\n")...)
	}
	raw, _ := json.Marshal(v.Policy)
	var sec any
	_ = json.Unmarshal(raw, &sec)
	val, why := validateDLP(sec, 0)
	if why != "" {
		t.Fatal(why)
	}
	still := func() time.Duration { return 0 }
	run := func(names []string, swap bool) ([]byte, int) {
		sh := dlpLocalShield(v.Seed)
		sh.dlpEnvSwap = swap
		eng := sh.dlpBuild(val.(*DLPSection), "swap", newDLPVault(environ, names))
		st := eng.begin(v.IP, still)
		out := append([]byte{}, eng.feed(st, append([]byte{}, body...), false)...)
		n := 0
		for _, h := range st.found {
			if h.act != "detect" && !swap {
				t.Errorf("a value was not only counted: %+v", h)
			}
			n += h.n
		}
		return append(out, eng.feed(st, nil, true)...), n
	}
	// Every name is given, and replacing is asked for: only the values that may be taken change.
	out, _ := run(names, true)
	for _, e := range v.EnvN {
		if value := e[1].(string); value != "" && bytes.Contains(out, []byte(value)) == e[2].(bool) {
			t.Errorf("%s: taken should be %v", e[0], e[2])
		}
	}
	if len(out) != len(body) {
		t.Fatal("the length changed")
	}
	// Not asked to replace: counted, and not one byte changes. No name given: nothing is taken.
	if out, n := run(names, false); !bytes.Equal(out, body) || n != taken {
		t.Fatalf("counted %d, want %d; changed %v", n, taken, !bytes.Equal(out, body))
	}
	if out, n := run(nil, true); !bytes.Equal(out, body) || n != 0 {
		t.Fatalf("without a name %d values were found", n)
	}
	// "All of them" is not a list of names: nothing is taken and the engine says so.
	for _, e := range environ {
		kv := strings.SplitN(e, "=", 2)
		t.Setenv(kv[0], kv[1])
	}
	for _, all := range []string{"1", "true", "all", "*"} {
		h := dlpPaired(t, v, Options{DLPEnv: []string{all}, DLPEnvSwap: true}, nil)
		if st := h.sh.Stats().DLP; st.EnvValues != 0 || !st.EnvNeedsNames {
			t.Fatalf("%q: %+v", all, st)
		}
		if !bytes.Equal(dlpServe(h.sh, dlpReq{path: "/page", ctype: "text/plain", body: [][]byte{body}}).body(), body) {
			t.Fatalf("%q: a response was changed", all)
		}
	}
	t.Setenv("REDME_SHIELD_DLP_ENV", strings.Join(names, ","))
	o := optionsFromEnv("", "", "")
	h := dlpPaired(t, v, Options{DLPEnv: o.DLPEnv, DLPEnvSwap: o.DLPEnvSwap}, nil)
	if st := h.sh.Stats().DLP; st.EnvNamesRefused != refused || st.EnvNeedsNames || st.EnvSwap {
		t.Fatalf("refused %d, want %d: %+v", st.EnvNamesRefused, refused, st)
	}
	if !bytes.Equal(dlpServe(h.sh, dlpReq{path: "/page", ctype: "text/plain", body: [][]byte{body}}).body(), body) || h.sh.Stats().DLP.Hits < 4 {
		t.Fatal("named, not asked to replace: the response must be unchanged and the values counted")
	}
}

func TestDLPTheTimeLimitEndsTheCheckInsideASinglePiece(t *testing.T) {
	v := loadDLPVectors(t)
	sh := dlpLocalShield(v.Seed)
	pol := map[string]any{"budget_us": 2000}
	for k, val := range v.Policy {
		pol[k] = val
	}
	// 400 unfinished candidates in one piece of a few kilobytes; the clock moves a millisecond each time it is read.
	many := bytes.Repeat([]byte("zz-test-Ab3 "), 400)
	tail := []byte("k=" + dlpKeyT + " ")
	r := dlpTry(sh, pol, [][]byte{many, tail}, "swap", v.IP, nil, 1000, nil)
	if r.why != "budget" || !bytes.HasSuffix(r.out, tail) {
		t.Fatalf("why %q; what follows must leave as the application wrote it", r.why)
	}
	// A megabyte of lines that each start a key block and never end one, in one piece: the limit stops it after a
	// handful of looks at the clock (it moves half a millisecond per look).
	heads := bytes.Repeat([]byte("-----BEGIN A PRIVATE KEY-----\n"), 34953)
	raw, _ := json.Marshal(pol)
	var sec any
	_ = json.Unmarshal(raw, &sec)
	val, why := validateDLP(sec, 0)
	if why != "" {
		t.Fatal(why)
	}
	eng := sh.dlpBuild(val.(*DLPSection), "swap", nil)
	reads := 0
	st := eng.begin(v.IP, func() time.Duration { reads++; return time.Duration(reads) * 500 * time.Microsecond })
	out := eng.feed(st, heads, false)
	out = append(append([]byte{}, out...), eng.feed(st, nil, true)...)
	if !bytes.Equal(out, heads) || st.why != "budget" || reads > 8 {
		t.Fatalf("why %q, the clock was read %d times, changed %v", st.why, reads, !bytes.Equal(out, heads))
	}
}

func TestDLPAnEngineThatOnlyObservesReplacesNothingAndCompressedResponsesAreCounted(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{Mode: "observe"}, map[string]any{"mode": "swap"})
	if h.sh.Stats().DLP.Mode != "detect" || !bytes.Equal(dlpServe(h.sh, dlpReq{}).body(), dlpBodyT) || h.sh.Stats().DLP.Hits != 1 {
		t.Fatalf("an engine that only observes changed a response: %+v", h.sh.Stats().DLP)
	}
	h = dlpPaired(t, v, Options{}, map[string]any{"mode": "swap"})
	for _, enc := range []string{"gzip", "br"} {
		if !bytes.Equal(dlpServe(h.sh, dlpReq{extra: map[string]string{"Content-Encoding": enc}}).body(), dlpBodyT) {
			t.Fatal("a compressed response was touched")
		}
	}
	if st := h.sh.Stats().DLP; st.Skipped["encoded"] != 2 || st.Hits != 0 {
		t.Fatalf("%+v", st.Skipped)
	}
}

func TestDLPWhatIsReported(t *testing.T) {
	v := loadDLPVectors(t)
	h := dlpPaired(t, v, Options{}, nil)
	h.sh.cloud.state = "ok"
	body := []byte(`{"key":"` + dlpKeyT + `","card":"4111 1111 1111 1111","db":"zzdb://app:S3cretPassw0rd!x@db.internal/x"}`)
	for i := 0; i < 5; i++ {
		dlpServe(h.sh, dlpReq{path: fmt.Sprintf("/customers/cust-%d/secrets", 90210+i), body: [][]byte{body}})
	}
	sent := dlpDrainEvents(h)
	if len(sent) != 3 {
		t.Fatalf("%d reports, want one per rule and path shape: %v", len(sent), sent)
	}
	var kinds []string
	for _, e := range sent {
		d := e["detail"].(map[string]any)
		keys := []string{}
		for k := range d {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if e["kind"] != "dlp_hit" || e["ip"] != nil || strings.Join(keys, ",") != "act,class,n,path,rule,status" || d["path"] != "/~9/~10/~7" || d["status"] != float64(200) || d["n"] != float64(1) {
			t.Fatalf("%v", e)
		}
		kinds = append(kinds, fmt.Sprintf("%s/%s/%s", d["rule"], d["class"], d["act"]))
		// The whole report, as the rule server takes it: these keys and no others, no address, no account.
		for k := range e {
			if k != "kind" && k != "ip" && k != "detail" && k != "sdk" && k != "_raw" {
				t.Fatalf("the report has a key the rule server does not know: %s", k)
			}
		}
		for _, leak := range []string{dlpKeyT, "Ab3dEf6h", "4111 1111", "S3cret", "cust-9021", "45.9.9.9", "db.internal"} {
			if strings.Contains(e["_raw"].(string), leak) {
				t.Fatalf("the report carries %q", leak)
			}
		}
	}
	sort.Strings(kinds)
	if strings.Join(kinds, " ") != "t1/api_key/swap t4/db_uri/untracked t5/card/mask" {
		t.Fatalf("%v", kinds)
	}
	var told []Event
	for _, e := range h.events {
		if e.Type == "dlp_hit" {
			told = append(told, e)
		}
	}
	if len(told) != 3 || told[0].Path != "/customers/cust-90210/secrets" || told[0].N != 1 || told[0].Status != 200 || strings.Contains(fmt.Sprintf("%+v", told), "Ab3dEf6h") {
		t.Fatalf("%+v", told)
	}
	st := h.sh.Stats().DLP
	if st.Responses != 5 || st.Hits != 15 || st.Swapped != 5 || st.SwappedUntracked != 5 || st.Masked != 5 || !reflect.DeepEqual(st.ByClass, map[string]int64{"api_key": 5, "card": 5, "db_uri": 5}) {
		t.Fatalf("%+v", st)
	}
	if !h.sh.usageFlush() || len(h.usage) != 1 {
		t.Fatal("no usage report")
	}
	if d := h.usage[0]["dlp"].(map[string]any); d["scanned"] != float64(5) || d["hits"] != float64(15) || d["swapped"] != float64(10) || d["skipped_budget"] != float64(0) || len(d) != 4 {
		t.Fatalf("%v", d)
	}
	for _, leak := range []string{"Ab3dEf6h", "4111 1111", "cust-9021", "45.9.9.9"} {
		if strings.Contains(h.usage[0]["_raw"].(string), leak) {
			t.Fatalf("the usage report carries %q", leak)
		}
	}
	if h.sh.usageFlush() {
		t.Fatal("nothing to say, but a report was sent")
	}
	// A path that has no shape the rule server knows is reported as "/".
	dlpServe(h.sh, dlpReq{path: "/" + strings.Repeat("a/", 40) + "x"})
	odd := dlpDrainEvents(h)
	if len(odd) != 1 || !dlpShapeRx.MatchString(odd[0]["detail"].(map[string]any)["path"].(string)) {
		t.Fatalf("%v", odd)
	}
}

func TestDLPEnvironmentValuesCannotBePrintedOrSerialised(t *testing.T) {
	v := loadDLPVectors(t)
	secret := v.Env["ZZ_APP_SECRET"]
	t.Setenv("ZZ_APP_SECRET", secret)
	h := dlpPaired(t, v, Options{DLPEnv: []string{"ZZ_APP_SECRET"}, DLPEnvSwap: true}, nil)
	sh := h.sh
	if sh.Stats().DLP.EnvValues < 1 {
		t.Fatal("the environment was not read")
	}
	stats, _ := json.Marshal(sh.Stats())
	asJSON, _ := json.Marshal(sh)
	vaultJSON, _ := json.Marshal(sh.dlpVault)
	seen := []string{string(stats), string(asJSON), string(vaultJSON), fmt.Sprintf("%v %+v %#v", sh, sh, sh), fmt.Sprintf("%v %+v %#v %s", sh.dlpVault, sh.dlpVault, sh.dlpVault, sh.dlpVault),
		fmt.Sprintf("%v %+v %#v", sh.dlp.Load(), sh.dlp.Load(), sh.dlp.Load()), fmt.Sprintf("%+v", h.events), fmt.Sprintf("%+v", sh.Stats())}
	for i, text := range seen {
		if strings.Contains(text, secret) || strings.Contains(text, secret[4:24]) || strings.Contains(text, fmt.Sprint([]byte(secret[4:12]))[1:20]) {
			t.Fatalf("the environment value shows in output %d", i)
		}
	}
	body := []byte(`{"a":"` + secret + `"}`)
	if got := dlpServe(sh, dlpReq{body: [][]byte{body}}).body(); bytes.Contains(got, []byte(secret)) || len(got) != len(body) {
		t.Fatalf("%s", got)
	}
}

func TestHitReportsSayWhetherTheQuarantineWasNarrowed(t *testing.T) {
	h := newRuleServer(Options{})
	h.sh.events = make(chan eventItem, 64)
	h.sh.RefreshNow()
	app := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	get := func(peer, path string, hdr map[string]string) {
		h.sh.Middleware(app).ServeHTTP(httptest.NewRecorder(), mkReq(peer, path, "", hdr))
	}
	get("45.5.5.5", "/.env", nil)
	// A client behind an undeclared proxy: the quarantine names the address and the forwarded client.
	get("10.0.0.7", "/.env", map[string]string{"X-Forwarded-For": "45.6.6.99, 45.6.6.6"})
	tok := h.sh.MintCanary("45.5.5.5", "env")
	get("45.5.5.7", "/x", map[string]string{"Authorization": "Bearer " + tok})
	get("10.0.0.7", "/x", map[string]string{"Authorization": "Bearer " + tok, "X-Forwarded-For": "45.6.6.98, 45.6.6.7"})
	var got []string
	for _, e := range dlpDrainEvents(h) {
		if e["kind"] == "decoy_hit" || e["kind"] == "canary_trip" {
			got = append(got, fmt.Sprintf("%s %v %v", e["kind"], e["ip"], e["detail"].(map[string]any)["narrow"]))
		}
	}
	want := []string{"decoy_hit 45.5.5.5 false", "decoy_hit 45.6.6.6 true", "canary_trip 45.5.5.7 false", "canary_trip 45.6.6.7 true"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	ua := newRuleServer(Options{QuarantineScope: "ip+ua"})
	ua.sh.events = make(chan eventItem, 64)
	ua.sh.RefreshNow()
	ua.sh.Middleware(app).ServeHTTP(httptest.NewRecorder(), mkReq("45.5.5.5", "/.env", "", map[string]string{"User-Agent": "curl/8"}))
	ev := dlpDrainEvents(ua)
	if len(ev) == 0 || ev[0]["detail"].(map[string]any)["narrow"] != true {
		t.Fatalf("%v", ev)
	}
}

// dlpServeFn runs a handler written inline behind the response check.
func dlpServeFn(sh *Shield, fn func(w http.ResponseWriter)) *dlpSink {
	sink := newDLPSink()
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fn(w) })).ServeHTTP(sink, mkReq("45.9.9.9", "/api/me", "", nil))
	return sink
}

// What is looked at is decided from the headers that are sent. A response whose status line waits for its first body
// bytes (it has a Content-Length) is decided again when the line goes out; one whose status line goes out with a flush
// is decided at the flush, before the application can set anything else.
func TestDLPWhatIsLookedAtIsDecidedFromTheHeadersThatAreSent(t *testing.T) {
	v := loadDLPVectors(t)
	body := func(w http.ResponseWriter) {
		_, _ = w.Write(dlpBodyT)
	}
	cl := fmt.Sprint(len(dlpBodyT))
	cases := []struct {
		name      string
		fn        func(w http.ResponseWriter)
		touched   bool // a value was replaced
		sentCoded bool // the headers that went out name a coding
		encoded   int64
	}{
		{"a coding set after the status line was given", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", cl)
			w.WriteHeader(200)
			w.Header().Set("Content-Encoding", "gzip")
			body(w)
		}, false, true, 1},
		{"a coding set after the status line was given, then a flush", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", cl)
			w.WriteHeader(200)
			w.Header().Set("Content-Encoding", "br")
			w.(http.Flusher).Flush()
			body(w)
		}, false, true, 1},
		{"a type that is not looked at, set after the status line was given", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", cl)
			w.WriteHeader(200)
			w.Header().Set("Content-Type", "image/png")
			body(w)
		}, false, false, 0},
		{"identity set after the status line was given", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", cl)
			w.WriteHeader(200)
			w.Header().Set("Content-Encoding", "identity")
			body(w)
		}, true, false, 0},
		{"two lines of Content-Encoding, the second one a coding", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
			body(w)
		}, false, true, 1},
		{"a coding that is taken back after a flush", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.(http.Flusher).Flush()
			w.Header().Del("Content-Encoding")
			body(w)
		}, false, true, 1},
		{"a type that is changed after a flush", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "image/png")
			w.(http.Flusher).Flush()
			w.Header().Set("Content-Type", "application/json")
			body(w)
		}, false, false, 0},
		{"a flush before the first write of an ordinary response", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			body(w)
		}, true, false, 0},
		{"a flush before the first write, the response with a Content-Length", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", cl)
			w.(http.Flusher).Flush()
			body(w)
		}, true, false, 0},
	}
	for _, c := range cases {
		h := dlpPaired(t, v, Options{}, nil)
		sink := dlpServeFn(h.sh, c.fn)
		got := sink.body()
		if len(got) != len(dlpBodyT) {
			t.Errorf("%s: the length changed (%d, was %d)", c.name, len(got), len(dlpBodyT))
		}
		if touched := !bytes.Equal(got, dlpBodyT); touched != c.touched {
			t.Errorf("%s: a value was replaced: %v, want %v", c.name, touched, c.touched)
		}
		coded := false
		for _, line := range sink.sent.Values("Content-Encoding") {
			coded = coded || (line != "" && line != "identity")
		}
		if coded != c.sentCoded {
			t.Errorf("%s: the headers that went out name a coding: %v, want %v (%v)", c.name, coded, c.sentCoded, sink.sent)
		}
		st := h.sh.Stats().DLP
		if st.Skipped["encoded"] != c.encoded {
			t.Errorf("%s: %d responses counted as compressed, want %d", c.name, st.Skipped["encoded"], c.encoded)
		}
		if want := map[bool]int64{true: 1, false: 0}[c.touched]; st.Responses != want {
			t.Errorf("%s: %d responses counted as looked at, want %d", c.name, st.Responses, want)
		}
	}
}

// Text without any value in it, cut at random places with the wait ending after every piece, must come out as it went in.
// The words below are the ones that begin like a value. The generator and the seed are fixed (and those of the Node test:
// the same texts are checked), so every run checks the same texts.
func TestDLPTextWithoutAValueComesOutUnchangedHoweverItIsCutAndWhereverTheWaitEnds(t *testing.T) {
	v := loadDLPVectors(t)
	seed := uint32(0x2f6e2b1)
	rnd := func(n int) int { seed = seed*1103515245 + 12345; return int((seed >> 8) % uint32(n)) }
	words := []string{"The", "file", "starts", "with", "-----BEGIN PRIVATE KEY-----", "and", "then", "base64", "lines", "follow.", "state-of-the-art",
		`{"delta":-12345}`, "- milk", "$ ls -la", "zz-test-plan", "zz-", "zz-testing", "ZZKY", "ZZKYoto", "zzm_", "zzdb://localhost:5432/app",
		"zzcache://cache-1:6379", "zzdb://app:${DB_PASSWORD}@db/x", "zzdb://app:password@db/x", "order 5500 0000 0000 0004 1234", "2024 1215 0930 1122",
		"4111", "1111 1111", "data: {\"t\":\"-\"}\n\n", "-----BEGIN", "-----BEGIN PRIVATE KEY-----\nis the first line", "PRIVATE KEY-----", "-----END PRIVATE KEY-----",
		"Qw3rTy", "Qw3rTy-zz", "Qw3rTy-zz-violin", "eyJhbGciOi", `\n`, `"`, ",", ".", "\n", "키 머리 줄", "sk-learn", "token", "s", "z"}
	// Words are divided as in text: glued together, the ones above would add up to something that is a value in all but length.
	seps := []string{" ", " ", " ", "\n", ", ", `": "`, ". ", "/", "\t", "="}
	// Every rule that only counts replaces, cards are masked, and the values of the environment are looked for as well.
	policy := map[string]any{}
	for k, val := range v.Policy {
		policy[k] = val
	}
	var rules []any
	for _, r := range v.Policy["rules"].([]any) {
		rule := map[string]any{}
		for k, val := range r.(map[string]any) {
			rule[k] = val
		}
		if rule["act"] == "detect" {
			rule["act"] = "swap"
			if rule["kind"] == "luhn_card" {
				rule["act"] = "mask"
			}
		}
		rules = append(rules, rule)
	}
	policy["rules"] = rules
	sh := dlpLocalShield(v.Seed)
	const texts = 4000
	checked := 0
	for n := 0; n < texts; n++ {
		var sb strings.Builder
		for w := 3 + rnd(10); w > 0; w-- {
			sb.WriteString(words[rnd(len(words))])
			sb.WriteString(seps[rnd(len(seps))])
		}
		whole := []byte(sb.String())
		if r := dlpTry(sh, policy, [][]byte{whole}, "swap", v.IP, v.Env, 0, nil); !bytes.Equal(r.out, whole) {
			continue // the words happened to add up to a value
		}
		var parts [][]byte
		var every []int
		for at := 0; at < len(whole); {
			end := at + 1 + rnd(24)
			if end > len(whole) {
				end = len(whole)
			}
			parts = append(parts, append([]byte(nil), whole[at:end]...))
			every = append(every, len(every))
			at = end
		}
		r := dlpTry(sh, policy, parts, "swap", v.IP, v.Env, 0, every)
		if !bytes.Equal(r.out, whole) {
			q := make([]string, len(parts))
			for i, p := range parts {
				q[i] = string(p)
			}
			t.Fatalf("changed: %q\n got %q", q, r.out)
		}
		checked++
	}
	if checked < texts*3/4 {
		t.Fatalf("only %d texts were checked", checked)
	}
	t.Logf("%d of %d texts checked", checked, texts)
}
