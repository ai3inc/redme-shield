package redmeshield

// Signed policy, shared quarantine and usage totals (Go). Pure in-process: no sockets are opened; the rule server is
// a stub RoundTripper that signs its answers with a made-up pairing secret.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type policyVectors struct {
	Now    int64 `json:"now"`
	Policy []struct {
		Name    string         `json:"name"`
		Signed  bool           `json:"signed"`
		HeldRev *int64         `json:"held_rev"`
		Enabled *[]string      `json:"enabled"`
		Doc     map[string]any `json:"doc"`
		Gen     map[string]int `json:"gen"`
		Expect  struct {
			State    string            `json:"state"`
			Rev      *int64            `json:"rev"`
			Plan     json.RawMessage   `json:"plan"`
			Features *[]string         `json:"features"`
			Limits   *map[string]int64 `json:"limits"`
			Over     *[]string         `json:"over"`
			RefreshS *int              `json:"refresh_s"`
			Sections []string          `json:"sections"`
			Rejected map[string]string `json:"rejected"`
			Fleet    *[][]any          `json:"fleet"`
			FleetN   *int              `json:"fleet_size"`
			Maze     *struct {
				Mode    string           `json:"mode"`
				Tpl     []string         `json:"tpl"`
				Limits  map[string]int64 `json:"limits"`
				Words   int              `json:"words"`
				Central int              `json:"central"`
				Notice  int              `json:"notice"`
			} `json:"maze"`
			Chain json.RawMessage `json:"chain"`
		} `json:"expect"`
	} `json:"policy"`
	Hosts [][2]string `json:"hosts"`
}

func loadPolicyVectors(t *testing.T) policyVectors {
	raw, err := os.ReadFile("../tests/policy_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v policyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The large inputs of the shared vectors, built the same way in every language.
func generatePolicyDoc(doc map[string]any, gen map[string]int, now int64) []byte {
	if len(gen) > 0 {
		policy := doc["policy"].(map[string]any)
		fleet, _ := policy["fleet"].(map[string]any)
		until := now + 600
		if n, ok := gen["fleet_count"]; ok {
			q := make([]any, 0, n)
			for i := 0; i < n; i++ {
				q = append(q, []any{fmt.Sprintf("45.%d.%d.%d", (i>>14)&255, (i>>6)&255, (i&63)+1), until})
			}
			fleet["q"] = q
		}
		if n, ok := gen["fleet_subnet"]; ok {
			q := make([]any, 0, n)
			for i := 0; i < n; i++ {
				q = append(q, []any{fmt.Sprintf("45.9.9.%d", i+1), until})
			}
			fleet["q"] = q
		}
		if n, ok := gen["pad_bytes"]; ok {
			pad := []any{}
			for k := 0; k < n; k += 1000 {
				pad = append(pad, strings.Repeat("a", 1000))
			}
			policy["zz_pad"] = pad
		}
		if n, ok := gen["fleet_note"]; ok {
			fleet["note"] = strings.Repeat("a", n)
		}
		if n, ok := gen["fleet_deep"]; ok {
			var v any = 1
			for i := 0; i < n; i++ {
				v = []any{v}
			}
			fleet["deep"] = v
		}
		maze, _ := policy["maze"].(map[string]any)
		central := func(i int) string {
			return fmt.Sprintf("https://rules.example/c/tr1_0123456789_01234567_89abcdef_zc_%016x", i)
		}
		list := func(n int, one func(i int) any) []any {
			out := make([]any, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, one(i))
			}
			return out
		}
		if n, ok := gen["maze_tpl_count"]; ok {
			maze["tpl"] = list(n, func(i int) any {
				return map[string]any{"id": fmt.Sprintf("t%d", i), "layer": 4, "ct": "bin", "shape": "drip", "label": "made-up.bin"}
			})
		}
		if n, ok := gen["maze_fields"]; ok {
			maze["tpl"].([]any)[0].(map[string]any)["fields"] = list(n, func(i int) any { return []any{fmt.Sprintf("f%d", i), "id"} })
		}
		if n, ok := gen["maze_words"]; ok {
			maze["words"] = list(n, func(i int) any { return string([]byte{byte(97 + i%26), byte(97 + (i/26)%26), 'x'}) })
		}
		if n, ok := gen["maze_central"]; ok {
			maze["central"] = list(n, func(i int) any { return central(i) })
		}
		if n, ok := gen["maze_notice"]; ok {
			maze["notice"] = strings.Repeat("a", n)
		}
		if _, ok := gen["maze_big"]; ok {
			maze["tpl"] = list(64, func(i int) any {
				return map[string]any{"id": fmt.Sprintf("t%d", i), "layer": 1, "ct": "json", "shape": "doc", "title": "Made-up",
					"fields": list(24, func(k int) any { return []any{fmt.Sprintf("f%02d", k) + strings.Repeat("x", 37), "id"} })}
			})
		}
		if n, ok := gen["chain_count"]; ok {
			policy["chain"].(map[string]any)["oast"] = list(n, func(i int) any { return fmt.Sprintf(".zz%d.example", i) })
		}
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func TestPolicyVectors(t *testing.T) {
	v := loadPolicyVectors(t)
	if len(v.Policy) < 40 {
		t.Fatalf("only %d policy vectors loaded", len(v.Policy))
	}
	for _, c := range v.Policy {
		rev := int64(-1)
		if c.HeldRev != nil {
			rev = *c.HeldRev
		}
		var enabled []string
		if c.Enabled != nil {
			enabled = append([]string{}, *c.Enabled...)
		}
		r := InspectPolicy(generatePolicyDoc(c.Doc, c.Gen, v.Now), c.Signed, v.Now, rev, enabled)
		e := c.Expect
		if r.State != e.State {
			t.Errorf("%s: state %q, want %q", c.Name, r.State, e.State)
			continue
		}
		if e.Rev != nil && r.Rev != *e.Rev {
			t.Errorf("%s: rev %d, want %d", c.Name, r.Rev, *e.Rev)
		}
		if e.Plan != nil {
			if string(e.Plan) == "null" {
				if r.Ent != nil {
					t.Errorf("%s: a plan was accepted", c.Name)
				}
			} else if r.Ent == nil || `"`+r.Ent.Plan+`"` != string(e.Plan) {
				t.Errorf("%s: plan %+v, want %s", c.Name, r.Ent, e.Plan)
			}
		}
		if e.Features != nil && !reflect.DeepEqual(r.Ent.Features, *e.Features) {
			t.Errorf("%s: features %v", c.Name, r.Ent.Features)
		}
		if e.Limits != nil && !reflect.DeepEqual(r.Ent.Limits, *e.Limits) {
			t.Errorf("%s: limits %v", c.Name, r.Ent.Limits)
		}
		if e.Over != nil && !reflect.DeepEqual(r.Ent.Over, *e.Over) {
			t.Errorf("%s: over %v", c.Name, r.Ent.Over)
		}
		if e.RefreshS != nil && r.Ent.RefreshS != *e.RefreshS {
			t.Errorf("%s: refresh %d, want %d", c.Name, r.Ent.RefreshS, *e.RefreshS)
		}
		got := []string{}
		for name := range r.Sections {
			got = append(got, name)
		}
		sort.Strings(got)
		want := append([]string{}, e.Sections...)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: sections %v, want %v", c.Name, got, want)
		}
		wantRej := e.Rejected
		if wantRej == nil {
			wantRej = map[string]string{}
		}
		if !reflect.DeepEqual(r.Rejected, wantRej) {
			t.Errorf("%s: rejected %v, want %v", c.Name, r.Rejected, wantRej)
		}
		if e.Maze != nil {
			m, _ := r.Sections["maze"].(*MazeSection)
			if m == nil || m.Mode != e.Maze.Mode || !reflect.DeepEqual(m.TemplateIDs(), e.Maze.Tpl) || !reflect.DeepEqual(m.Limits, e.Maze.Limits) ||
				len(m.Words) != e.Maze.Words || len(m.Central) != e.Maze.Central || len(m.Notice) != e.Maze.Notice {
				t.Errorf("%s: maze %+v, want %+v", c.Name, m, *e.Maze)
			}
		}
		if e.Chain != nil {
			ch, _ := r.Sections["chain"].(*ChainSection)
			var wantN int
			var wantList []string
			if ch == nil {
				t.Errorf("%s: no chain section", c.Name)
			} else if json.Unmarshal(e.Chain, &wantN) == nil {
				if len(ch.OAST) != wantN {
					t.Errorf("%s: %d endings, want %d", c.Name, len(ch.OAST), wantN)
				}
			} else if _ = json.Unmarshal(e.Chain, &wantList); !reflect.DeepEqual(append([]string{}, ch.OAST...), append([]string{}, wantList...)) {
				t.Errorf("%s: chain %v, want %v", c.Name, ch.OAST, wantList)
			}
		}
		rows, _ := r.Sections["fleet"].([]FleetEntry)
		if e.FleetN != nil && len(rows) != *e.FleetN {
			t.Errorf("%s: %d addresses, want %d", c.Name, len(rows), *e.FleetN)
		}
		if e.Fleet != nil {
			if len(rows) != len(*e.Fleet) {
				t.Errorf("%s: fleet %v, want %v", c.Name, rows, *e.Fleet)
				continue
			}
			for i, w := range *e.Fleet {
				if rows[i].Addr.String() != w[0].(string) || rows[i].Until != int64(w[1].(float64)) {
					t.Errorf("%s: entry %d is %v, want %v", c.Name, i, rows[i], w)
				}
			}
		}
	}
}

// ---- a rule server in the test process --------------------------------------------------------------------------------

const policySecret = "shs_test"

type ruleServer struct {
	mu          sync.Mutex
	sh          *Shield
	doc         map[string]any
	sign        bool
	unsigned304 bool // a "not modified" without the signature of its own
	badSig304   bool // a "not modified" with a signature that is not the right one
	notModified bool
	down        bool
	usage       []map[string]any
	usageStatus int
	listCaps    []string
	listHeaders []http.Header
	other       []*http.Request
	bodies      []string // what the other calls carried
	etagHeader  string   // an ETag header on the answer to a rule update (not the version of the document)
	events      []Event
}

func (h *ruleServer) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down {
		return nil, errors.New("down")
	}
	answer := func(code int, body string, hdr http.Header) (*http.Response, error) {
		if hdr == nil {
			hdr = http.Header{}
		}
		return &http.Response{StatusCode: code, Header: hdr, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	if r.URL.Path == "/v1/lists" {
		h.listCaps = append(h.listCaps, r.Header.Get("X-Shield-Caps"))
		h.listHeaders = append(h.listHeaders, r.Header.Clone())
		if h.notModified {
			hdr := http.Header{}
			if h.sign && !h.unsigned304 {
				empty := sha256.Sum256(nil)
				mac := hmac.New(sha256.New, []byte(policySecret))
				mac.Write([]byte(fmt.Sprintf("resp\n%s\n304\n%s", r.Header.Get("X-Shield-Nonce"), hex.EncodeToString(empty[:]))))
				hdr.Set("X-Shield-Resp-Sig", hex.EncodeToString(mac.Sum(nil)))
			}
			if h.badSig304 {
				hdr.Set("X-Shield-Resp-Sig", strings.Repeat("0", 64))
			}
			return answer(http.StatusNotModified, "", hdr)
		}
		body, _ := json.Marshal(h.doc)
		hdr := http.Header{}
		if h.etagHeader != "" {
			hdr.Set("ETag", h.etagHeader)
		}
		if h.sign {
			sum := sha256.Sum256(body)
			mac := hmac.New(sha256.New, []byte(policySecret))
			mac.Write([]byte(fmt.Sprintf("resp\n%s\n200\n%s", r.Header.Get("X-Shield-Nonce"), hex.EncodeToString(sum[:]))))
			hdr.Set("X-Shield-Resp-Sig", hex.EncodeToString(mac.Sum(nil)))
		}
		return answer(200, string(body), hdr)
	}
	h.other = append(h.other, r)
	if r.URL.Path == "/v1/usage" {
		raw, _ := io.ReadAll(r.Body)
		var u map[string]any
		_ = json.Unmarshal(raw, &u)
		u["_raw"] = string(raw)
		h.usage = append(h.usage, u)
		if h.usageStatus == 0 {
			return nil, errors.New("down")
		}
		return answer(h.usageStatus, `{"ok":true}`, nil)
	}
	if r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		h.bodies = append(h.bodies, string(raw))
		r.Body = io.NopCloser(strings.NewReader(string(raw))) // tests that look at h.other read it again
	}
	return answer(200, `{"ok":true}`, nil)
}

func (h *ruleServer) set(f func()) {
	h.mu.Lock()
	f()
	h.mu.Unlock()
}

// newRuleServer returns a paired Shield with no background goroutines, wired to the stub rule server.
func newRuleServer(o Options) *ruleServer {
	h := &ruleServer{doc: map[string]any{"version": "v1"}, sign: true, usageStatus: 200}
	o.OnEvent = func(e Event) { h.events = append(h.events, e) }
	sh := NewWithOptions(o)
	sh.KeyID, sh.secret, sh.cloudEnabled = "sk_test_000000000000", policySecret, true
	sh.cloud.state = "starting"
	sh.client = &http.Client{Transport: h, Timeout: time.Second}
	sh.policyInit(o)
	h.sh = sh
	return h
}

var fleetDocN int

func fleetDoc(rev int, addresses ...string) map[string]any {
	fleetDocN++
	q := []any{}
	for _, a := range addresses {
		q = append(q, []any{a, time.Now().Unix() + 600})
	}
	return map[string]any{
		"version": fmt.Sprintf("v%d-%d", rev, fleetDocN), "seq": 1000 + rev,
		"ent":    map[string]any{"plan": "pro", "features": []any{"fleet"}, "refresh_s": 30},
		"policy": map[string]any{"rev": rev, "fleet": map[string]any{"ttl_s": 1800, "q": q}},
	}
}

func policyGet(sh *Shield, peer string, headers map[string]string) int {
	w := httptest.NewRecorder()
	sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq(peer, "/account", "", headers))
	return w.Code
}

var capsPartRx = regexp.MustCompile(`^([a-z]{1,12})([0-9]{1,3})$`)

// readCaps is how a rule server reads the capability header (the rule is written out in caps_vectors.json).
func readCaps(raw []byte) (bool, []string) {
	zones := []string{}
	if len(raw) == 0 || len(raw) > 200 {
		return false, zones
	}
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			return false, zones
		}
	}
	seen := map[string]int{}
	for _, part := range strings.Split(strings.ToLower(string(raw)), ";") {
		if m := capsPartRx.FindStringSubmatch(strings.Trim(part, " ")); m != nil {
			if n, _ := strconv.Atoi(m[2]); n > seen[m[1]] {
				seen[m[1]] = n
			}
		}
	}
	if seen["p"] < 2 {
		return false, zones
	}
	for _, z := range []string{"dlp", "maze", "chain", "fleet"} {
		if seen[z] >= 1 {
			zones = append(zones, z)
		}
	}
	return true, zones
}

func TestPolicyEveryCapabilityHeaderThisEngineCanBuildIsReadAsIntended(t *testing.T) {
	raw, err := os.ReadFile("../tests/caps_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Hex   string   `json:"hex"`
			Text  string   `json:"text"`
			V2    bool     `json:"v2"`
			Zones []string `json:"zones"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Cases) < 70 {
		t.Fatalf("caps vectors: %v, %d cases", err, len(file.Cases))
	}
	for _, c := range file.Cases {
		b, _ := hex.DecodeString(c.Hex)
		if v2, zones := readCaps(b); v2 != c.V2 || !reflect.DeepEqual(zones, c.Zones) {
			t.Errorf("%q: read as %v %v, want %v %v", c.Text, v2, zones, c.V2, c.Zones)
		}
	}
	headerRx := regexp.MustCompile(`^(?:[a-z]{1,12}[0-9]{1,3}(?:;[a-z]{1,12}[0-9]{1,3})*)?$`)
	built := map[string]bool{}
	// Every combination of the local switches (288).
	for _, policy := range []string{"", "off"} {
		for _, fleet := range []string{"", "off"} {
			for _, dlp := range []string{"off", "detect", "swap"} {
				for _, maze := range []string{"off", "observe", "on"} {
					for _, chain := range []string{"", "off"} {
						for _, usage := range []string{"", "off"} {
							for _, scope := range []string{"", "ip+ua"} {
								caps := newRuleServer(Options{Policy: policy, Fleet: fleet, DLP: dlp, Maze: maze, Chain: chain, Usage: usage, QuarantineScope: scope}).sh.caps
								built[caps] = true
								want := []string{}
								if policy != "off" {
									for _, z := range []struct {
										name string
										on   bool
									}{{"dlp", dlp != "off"}, {"maze", maze != "off" && scope == ""}, {"chain", chain != "off"}, {"fleet", fleet != "off" && scope == ""}} {
										if z.on {
											want = append(want, z.name)
										}
									}
								}
								v2, zones := readCaps([]byte(caps))
								hasUsage := false
								for _, p := range strings.Split(caps, ";") {
									hasUsage = hasUsage || p == "usage1"
								}
								if !headerRx.MatchString(caps) || len(caps) > 200 || v2 != (policy != "off") || !reflect.DeepEqual(zones, want) || hasUsage != (usage == "") {
									t.Errorf("%q: read as %v %v, want %v %v", caps, v2, zones, policy != "off", want)
								}
							}
						}
					}
				}
			}
		}
	}
	if !built["p2;fleet1;dlp1;maze1;chain1;usage1;td1"] || !built[""] {
		t.Errorf("the full and the empty header were not among the %d built", len(built))
	}
}

func TestPolicyCapabilitiesFollowTheLocalSwitches(t *testing.T) {
	h := newRuleServer(Options{})
	h.sh.RefreshNow()
	h.sh.sendEvent(eventItem{kind: "login", ip: "45.1.2.3"})
	if h.listCaps[0] != "p2;fleet1;chain1;usage1;td1" {
		t.Fatalf("caps %q", h.listCaps[0])
	}
	if len(h.other) != 1 || h.other[0].Header.Get("X-Shield-Caps") != "" {
		t.Fatalf("capabilities must go with rule updates only: %d other calls", len(h.other))
	}
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{Fleet: "off"}, "p2;chain1;usage1;td1"}, {Options{Usage: "off"}, "p2;fleet1;chain1;td1"}, {Options{Usage: "0"}, "p2;fleet1;chain1;td1"}, {Options{Policy: "off"}, "usage1"},
		{Options{QuarantineScope: "ip+ua"}, "p2;chain1;usage1;td1"}, {Options{Policy: "off", Usage: "off"}, ""},
		{Options{Chain: "off"}, "p2;fleet1;usage1;td1"}, {Options{Maze: "on"}, "p2;fleet1;maze1;chain1;usage1;td1"}, {Options{Maze: "observe"}, "p2;fleet1;maze1;chain1;usage1;td1"},
		{Options{Maze: "on", QuarantineScope: "ip+ua"}, "p2;chain1;usage1;td1"},
	} {
		h := newRuleServer(c.o)
		h.sh.RefreshNow()
		if h.listCaps[0] != c.want {
			t.Errorf("%+v: caps %q, want %q", c.o, h.listCaps[0], c.want)
		}
		if _, sent := h.listHeaders[0]["X-Shield-Caps"]; sent != (c.want != "") {
			t.Errorf("%+v: header presence %v", c.o, sent)
		}
	}
	t.Setenv("REDME_SHIELD_FLEET", "off")
	t.Setenv("REDME_SHIELD_USAGE", "0")
	if o := optionsFromEnv("", "", ""); o.Fleet != "off" || o.Usage != "0" || o.Policy != "" {
		t.Errorf("environment switches not read: %+v", o)
	}
	t.Setenv("REDME_SHIELD_POLICY", "off")
	if o := optionsFromEnv("", "", ""); o.Policy != "off" {
		t.Errorf("REDME_SHIELD_POLICY not read")
	}
}

func TestFleetRefusedLikeALocalQuarantine(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = fleetDoc(1, "45.1.2.3")
	if !h.sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	local := NewWithOptions(Options{})
	serve(local, "45.1.2.3", "/.env", "")
	body := func(sh *Shield) string {
		w := httptest.NewRecorder()
		sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq("45.1.2.3", "/account", "", nil))
		return fmt.Sprintf("%d|%v|%s", w.Code, w.Header(), w.Body.String())
	}
	if got, want := body(h.sh), body(local); got != want || !strings.HasPrefix(got, "403|") {
		t.Fatalf("shared quarantine answered %q, local quarantine %q", got, want)
	}
	if policyGet(h.sh, "45.1.2.4", nil) != 299 {
		t.Fatal("an unlisted address was refused")
	}
	st := h.sh.Stats()
	if !st.Fleet.Enabled || st.Fleet.Addresses != 1 || st.Fleet.Refused != 1 || st.ByRule["fleet"] != 1 {
		t.Fatalf("stats %+v by rule %v", st.Fleet, st.ByRule)
	}
	p := st.Cloud.Policy
	if !reflect.DeepEqual(p.Sections, []string{"fleet"}) || p.Plan != "pro" || p.Rev != 1 || p.RefreshS != 30 {
		t.Fatalf("policy stats %+v", p)
	}
	if !h.sh.BlockedIP("45.1.2.3") {
		t.Fatal("BlockedIP does not know the shared quarantine")
	}
}

func TestFleetUnsignedPlanAndPolicyAreIgnored(t *testing.T) {
	// With AllowUnsignedLists an unsigned rules document is still taken: its lists, not its plan and policy.
	h := newRuleServer(Options{AllowUnsignedLists: true})
	h.sign = false
	h.doc = fleetDoc(1, "45.1.2.3")
	h.doc["ip"] = []any{"45.7.7.7"}
	if !h.sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	if policyGet(h.sh, "45.1.2.3", nil) != 299 {
		t.Fatal("an unsigned policy acted")
	}
	if policyGet(h.sh, "45.7.7.7", nil) != 403 {
		t.Fatal("the blocklist of the same document must be in force as before")
	}
	st := h.sh.Stats()
	if p := st.Cloud.Policy; st.Fleet.Addresses != 0 || p.Plan != "" || p.Rev != -1 || len(p.Sections) != 0 || p.RefreshS != 0 {
		t.Fatalf("unsigned data was taken: %+v", p)
	}
	// A signed policy in force is neither replaced nor removed by an unsigned document.
	h.sign = true
	h.doc = fleetDoc(2, "45.1.2.3")
	h.sh.RefreshNow()
	h.sign = false
	h.doc = fleetDoc(3, "45.1.2.9")
	h.doc["ip"] = []any{"45.9.9.9"}
	if !h.sh.RefreshNow() {
		t.Fatal("AllowUnsignedLists: the lists of an unsigned document are taken")
	}
	if policyGet(h.sh, "45.9.9.9", nil) != 403 {
		t.Fatal("the blocklist of an unsigned document is not in force")
	}
	if policyGet(h.sh, "45.1.2.3", nil) != 403 || policyGet(h.sh, "45.1.2.9", nil) != 299 || h.sh.Stats().Cloud.Policy.Rev != 2 {
		t.Fatal("an unsigned document changed the policy in force")
	}
}

func TestFleetCrawlersAllowListProtectedQATokenAndSharedAddressesPass(t *testing.T) {
	token := "qa-token-0123456789abcdef"
	h := newRuleServer(Options{AllowIPs: []string{"45.1.2.7"}, IsProtected: func(r *http.Request) bool { return r.Header.Get("X-User") != "" }, TestToken: token})
	h.doc = fleetDoc(1, "66.249.66.1", "45.1.2.7", "45.1.2.3")
	h.sh.RefreshNow()
	if h.sh.CrawlerOf("66.249.66.1") != "googlebot" {
		t.Fatal("test address is not a known crawler")
	}
	if policyGet(h.sh, "66.249.66.1", nil) != 299 {
		t.Fatal("a known crawler was refused")
	}
	if h.sh.Stats().Crawlers.ByRule["fleet"] != 1 {
		t.Fatal("the crawler pass was not counted under the fleet rule")
	}
	if policyGet(h.sh, "45.1.2.7", nil) != 299 {
		t.Fatal("allow-listed address refused")
	}
	if policyGet(h.sh, "45.1.2.3", map[string]string{"X-User": "1"}) != 299 || h.sh.Stats().ProtectedHits != 1 {
		t.Fatal("protected caller refused")
	}
	if policyGet(h.sh, "45.1.2.3", map[string]string{"X-Redme-Shield-Test": token}) != 299 {
		t.Fatal("QA token refused")
	}
	if policyGet(h.sh, "45.1.2.3", map[string]string{"X-Forwarded-For": "45.9.9.9"}) != 299 {
		t.Fatal("an address that may be a shared intermediary was refused")
	}
	if policyGet(h.sh, "45.1.2.3", nil) != 403 || h.sh.Stats().Fleet.Refused != 1 {
		t.Fatalf("refused %d", h.sh.Stats().Fleet.Refused)
	}
}

func TestFleetObserveModeCountsAndDoesNotRefuse(t *testing.T) {
	h := newRuleServer(Options{Mode: "observe"})
	h.doc = fleetDoc(1, "45.1.2.3")
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 299 || h.sh.Stats().Observe.ByRule["fleet"] != 1 || h.sh.Stats().Fleet.Refused != 0 {
		t.Fatal("observe mode")
	}
}

func TestFleetEndsAtItsOwnTimeWhenDroppedAndWhenWithdrawn(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = fleetDoc(1, "45.1.2.3", "45.1.2.4", "45.1.2.5")
	h.doc["policy"].(map[string]any)["fleet"].(map[string]any)["q"].([]any)[0].([]any)[1] = time.Now().Unix() + 2
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 403 {
		t.Fatal("not in force")
	}
	time.Sleep(2100 * time.Millisecond)
	if policyGet(h.sh, "45.1.2.3", nil) != 299 {
		t.Fatal("did not end at its own time")
	}
	if policyGet(h.sh, "45.1.2.4", nil) != 403 {
		t.Fatal("the other entry ended too")
	}
	h.doc = fleetDoc(2, "45.1.2.5")
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.4", nil) != 299 || policyGet(h.sh, "45.1.2.5", nil) != 403 {
		t.Fatal("the list was not replaced")
	}
	h.doc = map[string]any{"version": "v-none", "seq": 5000, "ent": map[string]any{"plan": "free"}}
	h.sh.RefreshNow()
	if p := h.sh.Stats().Cloud.Policy; policyGet(h.sh, "45.1.2.5", nil) != 299 || len(p.Sections) != 0 || p.Plan != "free" {
		t.Fatalf("policy withdrawn but still in force: %+v", p)
	}
}

func TestPolicyExpiresWithTheListsAndWhenUnconfirmed(t *testing.T) {
	h := newRuleServer(Options{ListsMaxStale: time.Minute})
	h.doc = fleetDoc(4, "45.1.2.3")
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 403 {
		t.Fatal("not in force")
	}
	h.sh.cloud.listsOK = h.sh.cloud.listsOK.Add(-2 * time.Minute)
	h.sh.expireListsIfStale()
	if p := h.sh.Stats().Cloud.Policy; policyGet(h.sh, "45.1.2.3", nil) != 299 || p.Plan != "" || p.Rev != -1 || len(p.Sections) != 0 || p.RefreshS != 0 {
		t.Fatalf("lists expired, policy stayed: %+v", p)
	}
	// After expiry there is no mark left: the same revision is accepted again.
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 403 {
		t.Fatal("the same revision was not accepted after expiry")
	}
	// Updates keep arriving, but an older revision does not replace the policy in force. A signed not-modified
	// for the current document still confirms it.
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-2 * time.Minute)
	h.sign = true
	h.doc = fleetDoc(3, "45.1.2.9")
	h.doc["seq"] = 2000
	h.sh.RefreshNow()
	if h.sh.Stats().Cloud.Policy.Rejected["policy"] != "rev_rollback" || policyGet(h.sh, "45.1.2.3", nil) != 403 || policyGet(h.sh, "45.1.2.9", nil) != 299 {
		t.Fatalf("rollback handling: %+v", h.sh.Stats().Cloud.Policy)
	}
	h.notModified = true
	h.unsigned304 = false
	h.sh.RefreshNow()
	h.sh.expireListsIfStale()
	if p := h.sh.Stats().Cloud.Policy; policyGet(h.sh, "45.1.2.3", nil) != 403 || p.Rev != 4 || h.sh.etag == "" {
		t.Fatalf("a signed not-modified did not confirm the current policy: %+v etag %q", p, h.sh.etag)
	}
}

func TestPolicyUnsignedCompatibilityModeKeepsThePolicyConfirmable(t *testing.T) {
	h := newRuleServer(Options{AllowUnsignedLists: true, ListsMaxStale: time.Minute})
	h.doc = fleetDoc(6, "45.1.2.3")
	if !h.sh.RefreshNow() || policyGet(h.sh, "45.1.2.3", nil) != 403 {
		t.Fatal("the signed policy was not applied")
	}
	h.sign = false
	h.doc = map[string]any{"version": "plain", "seq": 2000}
	okAt := time.Now().Add(-50 * time.Second)
	h.sh.cloud.listsOK = time.Now()
	h.sh.pol.okAt = okAt
	if !h.sh.RefreshNow() {
		t.Fatal("the allowed unsigned document was not accepted")
	}
	if h.sh.pol.rev != 6 || !h.sh.pol.okAt.Equal(okAt) {
		t.Fatal("an unsigned document changed the signed policy")
	}
	h.notModified = true
	h.unsigned304 = true
	listsOK := h.sh.cloud.listsOK.Add(-10 * time.Second)
	h.sh.cloud.listsOK = listsOK
	if !h.sh.RefreshNow() {
		t.Fatal("the allowed unsigned 304 was not accepted")
	}
	if !h.sh.cloud.listsOK.After(listsOK) || !h.sh.pol.okAt.After(okAt) || !h.sh.pol.confirmable {
		t.Fatal("an allowed 304 did not confirm the policy in force")
	}
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-2 * time.Minute)
	h.sh.cloud.listsOK = time.Now()
	h.sh.expireListsIfStale()
	if policyGet(h.sh, "45.1.2.3", nil) != 299 {
		t.Fatal("the policy must still have a bounded lifetime when no later 304 confirms it")
	}
	h.notModified = false
	h.sign = false
	h.doc = fleetDoc(7, "45.1.2.9")
	if !h.sh.RefreshNow() {
		t.Fatal("the allowed unsigned document was not accepted")
	}
	if h.sh.pol.confirmable {
		t.Fatal("an unsigned policy body must not confirm the policy already in force")
	}
	// ... so a "not modified" answer after it does not make the old policy live longer.
	h.notModified = true
	h.sh.pol.mu.Lock()
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-10 * time.Second)
	before := h.sh.pol.okAt
	h.sh.pol.mu.Unlock()
	if !h.sh.RefreshNow() {
		t.Fatal("the not-modified answer was not accepted")
	}
	h.sh.pol.mu.Lock()
	aged := h.sh.pol.okAt.Equal(before)
	h.sh.pol.mu.Unlock()
	if !aged {
		t.Fatal("a not-modified answer after an unsigned policy body made the old policy live longer")
	}
	h.doc = map[string]any{"version": "plain-2", "seq": 2002}
	h.notModified = false
	if !h.sh.RefreshNow() {
		t.Fatal("the allowed unsigned document was not accepted")
	}
	if !h.sh.pol.confirmable {
		t.Fatal("a later document without policy data restores allowed 304 confirmation")
	}
}

func TestPolicyNotModifiedConfirmsThePolicyInForce(t *testing.T) {
	h := newRuleServer(Options{ListsMaxStale: time.Minute})
	h.doc = fleetDoc(4, "45.1.2.3")
	h.sh.RefreshNow()
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-50 * time.Second)
	h.notModified = true
	h.sh.RefreshNow()
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-50 * time.Second)
	h.sh.expireListsIfStale()
	if policyGet(h.sh, "45.1.2.3", nil) != 403 {
		t.Fatal("a confirmed policy was dropped")
	}
}

func TestRulesDocumentWithAFieldInAnotherFormIsStillApplied(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = map[string]any{"version": "forms-1", "seq": 700, "ip": []any{"45.7.7.9"}, "cidr": "none", "dynamic_prefixes": map[string]any{"/zz-made-up/": "env"},
		"dynamic_decoys": map[string]any{"/zz-made-up.txt": "env", "/zz-other.txt": 7}, "dynamic_uas": []any{"zzmadeupscanner", 7}, "server_notice": 5,
		"zz_later_addition": map[string]any{"a": []any{1, 2}}, "ent": map[string]any{"plan": "pro"}, "policy": map[string]any{"rev": 3}}
	if !h.sh.RefreshNow() {
		t.Fatalf("the document was refused: %+v", h.sh.Stats().Cloud)
	}
	if st := h.sh.Stats().Cloud; st.State != "ok" || st.Policy.Plan != "pro" {
		t.Fatalf("state %q, plan %q", st.State, st.Policy.Plan)
	}
	if policyGet(h.sh, "45.7.7.9", nil) != 403 {
		t.Fatal("the address list of that document is not in force")
	}
	get := func(ip, path string) int {
		rec := httptest.NewRecorder()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(rec, mkReq(ip, path, "", nil))
		return rec.Code
	}
	if got := get("45.7.7.10", "/zz-made-up/x"); got != 299 {
		t.Fatalf("a prefix list sent as an object was read: %d", got)
	}
	if got := get("45.7.7.11", "/zz-made-up.txt"); got != 200 {
		t.Fatalf("the decoy with a text value is not in force: %d", got)
	}
	if got := get("45.7.7.12", "/zz-other.txt"); got != 200 {
		t.Fatalf("a value that is not text should give the usual kind of decoy: %d", got)
	}
	// The same prefixes sent as a list are in force.
	h.doc = map[string]any{"version": "forms-2", "seq": 701, "dynamic_prefixes": []any{"/zz-made-up/"}}
	if !h.sh.RefreshNow() {
		t.Fatal("the second document was refused")
	}
	if got := get("45.7.7.13", "/zz-made-up/x"); got != 200 {
		t.Fatalf("a prefix list sent as a list was not read: %d", got)
	}
}

func TestRulesDocumentOlderThanTheOneInUseIsRefusedAsAWhole(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = map[string]any{"version": "a", "seq": 500, "ip": []any{"45.7.7.7"}}
	if !h.sh.RefreshNow() {
		t.Fatal("first document refused")
	}
	h.doc = map[string]any{"version": "b", "seq": 499, "ip": []any{"45.8.8.8"}}
	if h.sh.RefreshNow() {
		t.Fatal("an older document was accepted")
	}
	if policyGet(h.sh, "45.7.7.7", nil) != 403 || policyGet(h.sh, "45.8.8.8", nil) != 299 {
		t.Fatal("the older document changed the lists")
	}
	if st := h.sh.Stats().Cloud; st.State != "ok" || st.ConsecutiveFailures != 0 {
		t.Fatalf("an older document is not a connection failure: %+v", st)
	}
	h.doc = map[string]any{"version": "c", "seq": 500, "ip": []any{"45.8.8.8"}}
	if !h.sh.RefreshNow() {
		t.Fatal("the same mark is not older")
	}
	h.doc = map[string]any{"version": "d", "ip": []any{"45.6.6.6"}}
	if !h.sh.RefreshNow() {
		t.Fatal("a document without a mark is handled as before")
	}
	h.doc = map[string]any{"version": "d2", "seq": "501", "ip": []any{"45.6.6.6"}}
	if !h.sh.RefreshNow() {
		t.Fatal("a mark that is not a number is no mark")
	}
	// An unsigned document cannot raise the mark (after a signed one it is refused as a whole).
	h.sign = false
	h.doc = map[string]any{"version": "e", "seq": 9000000, "ip": []any{}}
	if h.sh.RefreshNow() {
		t.Fatal("unsigned document taken")
	}
	h.sign = true
	h.doc = map[string]any{"version": "f", "seq": 501, "ip": []any{"45.5.5.5"}}
	if !h.sh.RefreshNow() || policyGet(h.sh, "45.5.5.5", nil) != 403 {
		t.Fatal("an unsigned document raised the mark")
	}
	// A new process has no mark.
	h2 := newRuleServer(Options{})
	h2.doc = map[string]any{"version": "b", "seq": 1, "ip": []any{"45.8.8.8"}}
	if !h2.sh.RefreshNow() {
		t.Fatal("a new process refused a low mark")
	}
}

func TestPolicyFailedSectionIsDroppedAloneReportedOnceAndComesBack(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = fleetDoc(1, "45.1.2.3")
	h.sh.RefreshNow()
	h.doc = fleetDoc(2, "45.1.2.3", "10.0.0.1")
	h.doc["ip"] = []any{"45.7.7.7"}
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 299 {
		t.Fatal("the whole section must be dropped, not only the bad entry")
	}
	if policyGet(h.sh, "45.7.7.7", nil) != 403 {
		t.Fatal("everything else must work as before")
	}
	p := h.sh.Stats().Cloud.Policy
	if !reflect.DeepEqual(p.Rejected, map[string]string{"fleet": "private_address"}) || len(p.Sections) != 0 || p.Rev != 2 || p.Plan != "pro" {
		t.Fatalf("policy stats %+v", p)
	}
	count := func() (ev, logs int) {
		for _, e := range h.events {
			if e.Type == "policy_rejected" && e.Section == "fleet" && e.Reason == "private_address" {
				ev++
			}
			if e.Type == "log" && e.Code == "policy_rejected" {
				logs++
			}
		}
		return
	}
	if ev, logs := count(); ev != 1 || logs != 1 {
		t.Fatalf("%d events, %d log lines", ev, logs)
	}
	h.sh.RefreshNow()
	if ev, _ := count(); ev != 1 {
		t.Fatal("reported again on the next update")
	}
	h.doc = fleetDoc(3, "45.1.2.3")
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 403 || len(h.sh.Stats().Cloud.Policy.Rejected) != 0 {
		t.Fatal("a valid section did not come back")
	}
	// A policy refused as a whole turns every section off.
	h.doc = map[string]any{"version": "bad", "seq": 9000, "policy": "on"}
	h.sh.RefreshNow()
	if policyGet(h.sh, "45.1.2.3", nil) != 299 || !reflect.DeepEqual(h.sh.Stats().Cloud.Policy.Rejected, map[string]string{"policy": "bad_type"}) {
		t.Fatalf("%+v", h.sh.Stats().Cloud.Policy)
	}
}

func TestPolicyCallbackMayReadStats(t *testing.T) {
	h := newRuleServer(Options{})
	done := make(chan struct{})
	h.sh.onEvent = func(e Event) {
		if e.Type == "policy_rejected" {
			_ = h.sh.Stats()
			close(done)
		}
	}
	h.doc = fleetDoc(1, "10.0.0.1")
	go h.sh.RefreshNow()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("a callback that reads Stats() blocked")
	}
}

func TestRefreshIntervalFollowsTheSignedSuggestion(t *testing.T) {
	h := newRuleServer(Options{})
	next := func() int {
		t0 := time.Now()
		h.sh.RefreshNow()
		return int(h.sh.cloud.nextRefresh.Sub(t0).Seconds() + 0.5)
	}
	for _, c := range []struct {
		ent  any
		sign bool
		want int
		why  string
	}{
		{nil, true, 30, "no plan"},
		{map[string]any{"plan": "pro", "refresh_s": 60}, true, 60, "suggestion"},
		{map[string]any{"plan": "pro", "refresh_s": 2}, true, 15, "floor"},
		{map[string]any{"plan": "pro", "refresh_s": 100000}, true, 300, "ceiling"},
		{map[string]any{"plan": "pro", "refresh_s": 15}, false, 300, "an unsigned suggestion changes nothing"},
		{nil, true, 30, "no suggestion: the built-in interval"},
	} {
		fleetDocN++
		h.doc = map[string]any{"version": fmt.Sprintf("r%d", fleetDocN)}
		if c.ent != nil {
			h.doc["ent"] = c.ent
		}
		h.sign = c.sign
		if got := next(); got != c.want {
			t.Errorf("%s: next refresh in %d s, want %d", c.why, got, c.want)
		}
	}
	h.doc = map[string]any{"version": "g", "ent": map[string]any{"plan": "pro", "refresh_s": 15}}
	next()
	h.down = true
	h.sh.RefreshNow()
	if wait := time.Until(h.sh.cloud.nextRefresh).Seconds(); wait < 40 || wait > 80 {
		t.Errorf("backoff must be counted from the built-in interval, got %.0f s", wait)
	}
}

func TestUsageTotalsOnlyAndAFailedReportChangesNothing(t *testing.T) {
	h := newRuleServer(Options{AllowPaths: []string{"/healthz"}})
	h.doc = fleetDoc(1, "45.1.2.3")
	h.sh.RefreshNow()
	for i := 0; i < 5; i++ {
		policyGet(h.sh, "45.1.2.9", map[string]string{"Host": fmt.Sprintf("shop%d.example.com:8443", i%2)})
	}
	policyGet(h.sh, "45.1.2.9", map[string]string{"Host": "www.example.co.kr"})
	policyGet(h.sh, "45.1.2.9", map[string]string{"Host": "203.0.113.7"})
	policyGet(h.sh, "45.1.2.3", nil)
	for i := 0; i < 3; i++ {
		serve(h.sh, "45.1.2.9", "/healthz", "")
	}
	if !h.sh.usageFlush() || len(h.usage) != 1 {
		t.Fatalf("no report: %d", len(h.usage))
	}
	u := h.usage[0]
	raw := u["_raw"].(string)
	delete(u, "_raw")
	keys := []string{}
	for k := range u {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"dlp_local", "fleet", "from", "hosts", "inst", "policy_rejected", "req", "to"}) {
		t.Fatalf("report keys %v", keys)
	}
	if u["dlp_local"] != "off" {
		t.Errorf("dlp_local is %v: what the operator allows the response check to do here", u["dlp_local"])
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(u["inst"].(string)) || u["req"].(float64) != 8 || u["hosts"].(float64) != 2 {
		t.Fatalf("report %s", raw)
	}
	if !reflect.DeepEqual(u["fleet"], map[string]any{"applied": float64(1)}) || !strings.Contains(raw, `"policy_rejected":[]`) {
		t.Fatalf("report %s", raw)
	}
	if strings.Contains(raw, "example") {
		t.Fatalf("a host name left the process: %s", raw)
	}
	if d := u["to"].(float64) - u["from"].(float64); d < 0 || d > 60 {
		t.Fatalf("window %v", d)
	}
	if h.sh.Stats().Cloud.Usage.Reports != 1 || time.Until(h.sh.use.nextAt) < 290*time.Second {
		t.Fatal("report not counted, or the next one is due too early")
	}
	// Nothing happened since: nothing is sent.
	if h.sh.usageFlush() || len(h.usage) != 1 {
		t.Fatal("an empty report was sent")
	}
	// Failures: dropped, not added to the next report, and the connection state is untouched.
	for _, code := range []int{500, 401, 429, 0} {
		h.set(func() { h.usageStatus = code })
		policyGet(h.sh, "45.1.2.9", nil)
		policyGet(h.sh, "45.1.2.9", nil)
		if h.sh.usageFlush() {
			t.Fatalf("usage answered %d and was counted as sent", code)
		}
		if st := h.sh.Stats().Cloud; st.State != "ok" || st.ConsecutiveFailures != 0 || st.PausedForS != 0 {
			t.Fatalf("usage answered %d: %+v", code, st)
		}
		if h.usage[len(h.usage)-1]["req"].(float64) != 2 {
			t.Fatalf("usage answered %d: the failed window was carried over", code)
		}
	}
	if h.sh.Stats().Cloud.Usage.Reports != 1 || policyGet(h.sh, "45.1.2.9", nil) != 299 || !h.sh.RefreshNow() {
		t.Fatal("a failed usage report changed something else")
	}
	// A rule server that does not know the call is not asked again for six hours.
	h.set(func() { h.usageStatus = 404 })
	policyGet(h.sh, "45.1.2.9", nil)
	h.sh.usageFlush()
	if time.Until(h.sh.use.nextAt) < 5*time.Hour || h.sh.Stats().Cloud.State != "ok" {
		t.Fatal("unknown call: not backed off")
	}
}

func TestUsageRejectedSectionsAreNamedAndTheSwitchSendsNothing(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = fleetDoc(1, "10.0.0.1")
	h.sh.RefreshNow()
	h.sh.usageFlush()
	if len(h.usage) != 1 || !strings.Contains(h.usage[0]["_raw"].(string), `"policy_rejected":[{"r":"private_address","s":"fleet"}]`) || h.usage[0]["fleet"] != nil {
		t.Fatalf("report %v", h.usage)
	}
	h = newRuleServer(Options{Usage: "off"})
	h.sh.RefreshNow()
	policyGet(h.sh, "45.1.2.9", nil)
	if h.sh.usageFlush() || len(h.usage) != 0 || h.sh.use.win.Load() != nil {
		t.Fatal("usage is off but something was counted or sent")
	}
}

func TestUsageSiteNamesAreCountedByRegisteredDomainAtMost64(t *testing.T) {
	v := loadPolicyVectors(t)
	for _, c := range v.Hosts {
		if got := registeredDomain(c[0]); got != c[1] {
			t.Errorf("registeredDomain(%q) = %q, want %q", c[0], got, c[1])
		}
	}
	h := newRuleServer(Options{})
	for i := 0; i < 300; i++ {
		policyGet(h.sh, "45.1.2.9", map[string]string{"Host": fmt.Sprintf("site%d.example", i)})
	}
	w := h.sh.use.win.Load()
	if len(w.hosts) != 64 || w.seenN > 256 || !w.full.Load() {
		t.Fatalf("%d names, %d remembered", len(w.hosts), w.seenN)
	}
	// A refused request does not add a name.
	h = newRuleServer(Options{})
	w = h.sh.use.win.Load()
	serve(h.sh, "45.1.2.10", "/.env", "")
	policyGet(h.sh, "45.1.2.10", map[string]string{"Host": "probe.example"})
	if len(w.hosts) != 0 {
		t.Fatalf("a refused request added a name: %v", w.hosts)
	}
}

func TestWithoutPlanOrPolicyEverythingIsWhatItWas(t *testing.T) {
	run := func(o Options) (out []string, st Stats, queued int, names []string, usage int) {
		o.Seed = "seed-0123456789abcdef0123456789"
		h := newRuleServer(o)
		h.doc = map[string]any{"version": "v-old", "ip": []any{"45.7.7.7"}, "cidr": []any{"45.8.0.0/24"}, "dynamic_decoys": map[string]any{"/old-admin.zip": "env"}, "dynamic_uas": []any{"evilscanner/9"}}
		h.sh.RefreshNow()
		for _, c := range [][2]string{{"/", "45.1.1.1"}, {"/.env", "45.1.1.2"}, {"/", "45.1.1.2"}, {"/", "45.7.7.7"}, {"/x", "45.8.0.9"}, {"/old-admin.zip", "45.1.1.3"}, {"/", "66.249.66.1"}, {"/.git/config", "66.249.66.1"}} {
			w := httptest.NewRecorder()
			h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, mkReq(c[1], c[0], "", map[string]string{"user-agent": "curl/8"}))
			out = append(out, fmt.Sprintf("%d|%v|%s", w.Code, w.Header(), w.Body.String()))
		}
		for k := range h.listHeaders[0] {
			names = append(names, k)
		}
		sort.Strings(names)
		return out, h.sh.Stats(), len(h.sh.events), names, len(h.usage)
	}
	pOut, pSt, pQueued, pNames, _ := run(Options{Policy: "off", Usage: "off"})
	dOut, dSt, dQueued, dNames, dUsage := run(Options{})
	if !reflect.DeepEqual(dOut, pOut) {
		t.Fatalf("decisions differ:\n%v\n%v", dOut, pOut)
	}
	if !reflect.DeepEqual(dSt.ByRule, pSt.ByRule) || !reflect.DeepEqual(dSt.Observe.ByRule, pSt.Observe.ByRule) || dSt.Blocked != pSt.Blocked || dSt.Deceived != pSt.Deceived || dSt.Passed != pSt.Passed || dQueued != pQueued {
		t.Fatalf("counters differ: %+v / %+v", dSt.ByRule, pSt.ByRule)
	}
	if _, has := dSt.ByRule["fleet"]; has {
		t.Fatal("a new rule key without a policy")
	}
	if dUsage != 0 {
		t.Fatal("a usage report was sent without being due")
	}
	if !reflect.DeepEqual(pNames, []string{"Content-Type", "User-Agent", "X-Shield-Key", "X-Shield-Nonce", "X-Shield-Sig", "X-Shield-Ts"}) {
		t.Fatalf("switched off, the request must be the 6.2 one: %v", pNames)
	}
	if !reflect.DeepEqual(dNames, []string{"Content-Type", "User-Agent", "X-Shield-Caps", "X-Shield-Key", "X-Shield-Nonce", "X-Shield-Sig", "X-Shield-Ts"}) {
		t.Fatalf("the capability header must be the only addition: %v", dNames)
	}
}

func TestNotPairedMakesNoCallAndCountsNothing(t *testing.T) {
	sh := NewWithOptions(Options{})
	calls := 0
	sh.client = &http.Client{Transport: &stubRT{handler: func(r *http.Request) (int, string, map[string]string, error) {
		calls++
		return 0, "", nil, errors.New("no network")
	}}}
	for i := 0; i < 10; i++ {
		policyGet(sh, "45.1.2.9", nil)
	}
	st := sh.Stats()
	if sh.usageFlush() || calls != 0 || st.Fleet.Enabled || st.Cloud.Policy.Enabled || st.Cloud.Policy.Caps != "" || st.Cloud.Usage.Enabled || sh.use.win.Load() != nil {
		t.Fatalf("an engine that is not paired did something: %+v", st.Cloud.Policy)
	}
}

func TestSignedRuleUpdatesAreTheDefaultAnUnsignedDocumentIsRefusedFromTheFirstAnswerOn(t *testing.T) {
	// RequireSignedLists is still accepted and changes nothing: the default and the old option are the same.
	for _, o := range []Options{{}, {RequireSignedLists: true}, {RequireSignedLists: false}} {
		h := newRuleServer(o)
		h.sign = false
		h.doc = map[string]any{"version": "u", "ip": []any{"45.7.7.7"}, "dynamic_uas": []any{"zz-made-up-agent"}}
		if h.sh.RefreshNow() {
			t.Fatal("an unsigned document was taken as the first answer")
		}
		if policyGet(h.sh, "45.7.7.7", nil) != 299 {
			t.Error("the unsigned rules are in force")
		}
		h.sign = true
		if !h.sh.RefreshNow() || policyGet(h.sh, "45.7.7.7", nil) != 403 {
			t.Fatal("a signed document is not taken after the refused one")
		}
		// Once a signed one is in force, an unsigned one is refused as a whole and the rules in use stay.
		h.sign = false
		h.doc = map[string]any{"version": "b", "ip": []any{"45.8.8.8"}}
		if h.sh.RefreshNow() || policyGet(h.sh, "45.8.8.8", nil) != 299 || policyGet(h.sh, "45.7.7.7", nil) != 403 {
			t.Error("an unsigned document changed the rules in force")
		}
	}
	// Whoever runs the engine against a server that does not sign says so, and gets the 6.4.0 behaviour: the unsigned
	// document is taken from the first answer on and also after a signed one.
	for name, o := range map[string]Options{"AllowUnsignedLists": {AllowUnsignedLists: true}, "REDME_SHIELD_REQUIRE_SIGNED_LISTS=off": {}, "REDME_SHIELD_REQUIRE_SIGNED_LISTS=0": {}, "REDME_SHIELD_REQUIRE_SIGNED_LISTS=false": {}, "REDME_SHIELD_REQUIRE_SIGNED_LISTS=no": {}} {
		if i := strings.IndexByte(name, '='); i > 0 {
			t.Setenv("REDME_SHIELD_REQUIRE_SIGNED_LISTS", name[i+1:])
		} else {
			t.Setenv("REDME_SHIELD_REQUIRE_SIGNED_LISTS", "")
		}
		h := newRuleServer(o)
		h.sign = false
		h.doc = map[string]any{"version": "u", "ip": []any{"45.7.7.7"}}
		if !h.sh.RefreshNow() || policyGet(h.sh, "45.7.7.7", nil) != 403 {
			t.Errorf("%s: an unsigned document was refused", name)
		}
		h.sign = true
		h.doc = map[string]any{"version": "a", "ip": []any{"45.7.7.7"}}
		if !h.sh.RefreshNow() {
			t.Fatalf("%s: the signed document was refused", name)
		}
		h.sign = false
		h.doc = map[string]any{"version": "b", "ip": []any{"45.8.8.8"}}
		if !h.sh.RefreshNow() || policyGet(h.sh, "45.8.8.8", nil) != 403 {
			t.Errorf("%s: an unsigned document was refused after a signed one", name)
		}
	}
	// An environment word that is not an off word leaves the default as it is.
	t.Setenv("REDME_SHIELD_REQUIRE_SIGNED_LISTS", "1")
	h := newRuleServer(Options{})
	h.sign = false
	h.doc = map[string]any{"version": "u", "ip": []any{"45.7.7.7"}}
	if h.sh.RefreshNow() {
		t.Error("REDME_SHIELD_REQUIRE_SIGNED_LISTS=1: an unsigned document was taken")
	}
}

func TestNotModifiedAnUnsignedAnswerConfirmsNothingAndTheWholeDocumentIsAskedForAgain(t *testing.T) {
	h := newRuleServer(Options{ListsMaxStale: time.Minute})
	h.doc = fleetDoc(4, "45.1.2.3")
	if !h.sh.RefreshNow() {
		t.Fatal("the document was refused")
	}
	age := func() (time.Time, time.Time) {
		h.sh.pol.mu.Lock()
		defer h.sh.pol.mu.Unlock()
		h.sh.cloud.mu.Lock()
		defer h.sh.cloud.mu.Unlock()
		return h.sh.pol.okAt, h.sh.cloud.listsOK
	}
	older := func(d time.Duration) (time.Time, time.Time) {
		h.sh.pol.mu.Lock()
		defer h.sh.pol.mu.Unlock()
		h.sh.cloud.mu.Lock()
		defer h.sh.cloud.mu.Unlock()
		h.sh.pol.okAt = h.sh.pol.okAt.Add(-d)
		h.sh.cloud.listsOK = h.sh.cloud.listsOK.Add(-d)
		return h.sh.pol.okAt, h.sh.cloud.listsOK
	}
	lastHeader := func(name string) string { return h.listHeaders[len(h.listHeaders)-1].Get(name) }
	okAt, listsOK := older(50 * time.Second)
	h.notModified, h.unsigned304 = true, true
	h.sh.RefreshNow()
	if a, b := age(); !a.Equal(okAt) || !b.Equal(listsOK) {
		t.Error("an unsigned \"not modified\" gave the rules a new age")
	}
	if st := h.sh.Stats().Cloud; st.ConsecutiveFailures != 0 {
		t.Errorf("the server answered: not a connection failure: %+v", st)
	}
	if lastHeader("If-None-Match") == "" {
		t.Error("the version is no longer sent")
	}
	// After the re-check time without a signed answer the engine asks for the document itself.
	h.sh.cloud.mu.Lock()
	h.sh.cloud.signedAt = h.sh.cloud.signedAt.Add(-2 * time.Hour)
	h.sh.cloud.mu.Unlock()
	h.sh.RefreshNow()
	h.notModified = false
	if !h.sh.RefreshNow() {
		t.Fatal("the whole document was refused")
	}
	if lastHeader("If-None-Match") != "" {
		t.Error("asked with a version after the re-check")
	}
	if _, b := age(); !b.After(listsOK) {
		t.Error("the document did not give the rules a new age")
	}
	// A signed "not modified" confirms.
	h.notModified, h.unsigned304 = true, false
	_, before := older(10 * time.Second)
	h.sh.RefreshNow()
	if _, b := age(); !b.After(before) {
		t.Error("a signed \"not modified\" did not confirm")
	}
	// One whose signature is wrong is a failure, and so is one where nothing was asked about.
	h.badSig304 = true
	if h.sh.RefreshNow() || h.sh.Stats().Cloud.ConsecutiveFailures == 0 {
		t.Error("a \"not modified\" with a wrong signature was taken")
	}
	h = newRuleServer(Options{})
	h.notModified = true
	if h.sh.RefreshNow() || h.sh.Stats().Cloud.ConsecutiveFailures == 0 {
		t.Error("a \"not modified\" for a request that carried no version was taken")
	}
}

func TestTheVersionOfARulesDocumentGoesBackToTheServerOnlyAsAShortPrintableToken(t *testing.T) {
	h := newRuleServer(Options{})
	for _, bad := range []any{"v1\r\nx-injected: 1", "v\u00e9", "a b", strings.Repeat("x", 129), 7, nil, ""} {
		h.doc = map[string]any{"version": bad, "ip": []any{"45.7.7.7"}}
		if !h.sh.RefreshNow() {
			t.Fatalf("%v: refused", bad)
		}
		h.doc = map[string]any{"version": "next", "ip": []any{"45.8.8.8"}}
		if !h.sh.RefreshNow() {
			t.Fatalf("the update after %v was refused", bad)
		}
		last := h.listHeaders[len(h.listHeaders)-1]
		if _, has := last["If-None-Match"]; has || last.Get("X-Injected") != "" {
			t.Errorf("%v: sent back as %v", bad, last)
		}
		if policyGet(h.sh, "45.8.8.8", nil) != 403 {
			t.Errorf("the update after %v is not in force", bad)
		}
	}
	h.sh.RefreshNow()
	if got := h.listHeaders[len(h.listHeaders)-1].Get("If-None-Match"); got != "next" {
		t.Errorf("a plain version is sent back: %q", got)
	}
}

func TestADecoyReportCarriesThePathAsWrittenOnlyForADecoyPathAndMarksWhatABrowserSent(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = map[string]any{"version": "p", "dynamic_prefixes": []any{"/backup/"}}
	if !h.sh.RefreshNow() {
		t.Fatal("the document was refused")
	}
	get := func(ip, path string, headers map[string]string) int {
		rec := httptest.NewRecorder()
		h.sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(rec, mkReq(ip, path, "", headers))
		return rec.Code
	}
	if got := get("45.4.0.1", "/backup/jane.doe@example.com/reset/tok3nvalue99887766", nil); got != 200 {
		t.Fatalf("prefix decoy: %d", got)
	}
	if got := get("45.4.0.2", "/.env", nil); got != 200 {
		t.Fatalf("exact decoy: %d", got)
	}
	if got := get("45.4.0.3", "/.env", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"}); got != 200 {
		t.Fatalf("decoy for a browser: %d", got)
	}
	if got := get("45.4.0.3", "/account", nil); got != 299 {
		t.Errorf("the visitor a browser sent is quarantined: %d", got)
	}
	if got := get("45.4.0.2", "/account", nil); got != 403 {
		t.Errorf("the visitor that asked for the decoy itself is not quarantined: %d", got)
	}
	by := map[string]map[string]any{}
	for _, e := range dlpDrainEvents(h) {
		if e["kind"] == "decoy_hit" {
			by[fmt.Sprint(e["ip"])], _ = e["detail"].(map[string]any)
		}
	}
	if by["45.4.0.1"] == nil || by["45.4.0.2"] == nil || by["45.4.0.3"] == nil {
		t.Fatalf("a report is missing: %v", by)
	}
	if shown := fmt.Sprint(by["45.4.0.1"]); strings.Contains(shown, "jane") || strings.Contains(shown, "tok3n") {
		t.Errorf("a prefix hit reports the path as written: %s", shown)
	}
	if by["45.4.0.2"]["path"] != "/.env" || by["45.4.0.2"]["browser"] != nil {
		t.Errorf("the decoy path itself: %v", by["45.4.0.2"])
	}
	if by["45.4.0.3"]["browser"] != true || by["45.4.0.3"]["narrow"] != true {
		t.Errorf("what a browser sent: %v", by["45.4.0.3"])
	}
	if got := h.sh.Stats().DecoyBrowser; got != 1 {
		t.Errorf("decoy_browser is %d", got)
	}
	// A report says in a few fixed words how the request was put together, never a value of a header.
	if by["45.4.0.3"]["hdr_sig"] != "sf:xsite" || by["45.4.0.2"]["hdr_sig"] != nil {
		t.Errorf("hdr_sig: %v, %v", by["45.4.0.3"]["hdr_sig"], by["45.4.0.2"]["hdr_sig"])
	}
	// A canary in a credential header of a request a browser assembled: refused, nobody quarantined, and reported with
	// the mark and without what ties addresses together.
	canary := h.sh.MintCanary("45.4.0.9", "env")
	viaBrowser := map[string]string{"Authorization": "Bearer " + canary, "Origin": "https://app.example.com", "Accept": "application/json", "Accept-Language": "ko",
		"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Cookie": "sid=zz-not-reported"}
	if got := get("45.4.0.4", "/api/me", viaBrowser); got != 403 {
		t.Fatalf("a canary a browser sent: %d", got)
	}
	if got := get("45.4.0.4", "/account", nil); got != 299 {
		t.Errorf("the visitor is quarantined: %d", got)
	}
	if got := get("45.4.0.5", "/api/me", map[string]string{"Authorization": "Bearer " + canary}); got != 403 {
		t.Fatalf("a canary a tool sent: %d", got)
	}
	if got := get("45.4.0.5", "/account", nil); got != 403 {
		t.Errorf("the tool is not quarantined: %d", got)
	}
	var seen, trip []map[string]any
	for _, e := range dlpDrainEvents(h) {
		if e["kind"] == "canary_seen" {
			seen = append(seen, e)
		} else if e["kind"] == "canary_trip" {
			trip = append(trip, e)
		}
	}
	if len(seen) != 1 || seen[0]["ip"] != "45.4.0.4" {
		t.Fatalf("canary_seen: %v", seen)
	}
	raw, _ := json.Marshal(seen[0]["detail"])
	if string(raw) != `{"browser":true,"hdr_sig":"ac:json|al|sf|au|ck","narrow":true,"path":"/api/me","ua":"","where":"browser"}` {
		t.Errorf("canary_seen detail: %s", raw)
	}
	if len(trip) != 1 || trip[0]["ip"] != "45.4.0.5" || trip[0]["detail"].(map[string]any)["browser"] != nil {
		t.Errorf("canary_trip: %v", trip)
	}
}

func TestARuleUpdateIsAskedForByTheVersionTheDocumentNames(t *testing.T) {
	h := newRuleServer(Options{})
	// The answer carries an ETag header that is not the version of the document (a proxy or a cache may add one).
	h.set(func() {
		h.etagHeader = `W/"zz-added-on-the-way"`
		h.doc = map[string]any{"version": "v7-of-the-document", "seq": 7, "ip": []any{"45.3.3.3"}}
	})
	if !h.sh.RefreshNow() {
		t.Fatal("the rules document was not taken")
	}
	h.set(func() { h.notModified = true })
	if !h.sh.RefreshNow() {
		t.Fatal(`a signed "not modified" was not taken`)
	}
	if got := h.listHeaders[len(h.listHeaders)-1].Get("If-None-Match"); got != "v7-of-the-document" {
		t.Fatalf("asked with %q", got)
	}
	if policyGet(h.sh, "45.3.3.3", nil) != 403 || !h.sh.Stats().Cloud.SignedLists {
		t.Fatal(`the signed "not modified" did not confirm the rules in use`)
	}
}
