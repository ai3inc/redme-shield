package redmeshield

// Paths a rule server tailors to one workspace (the key `tailored` of the rules document), planted canaries seen by
// the application, and how a decoy answers a conditional request. No socket is opened; the rule server is a stub
// transport. tests/tailored_vectors.json is shared with the Node.js and Python tests.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type tailoredStep struct {
	Peer         string            `json:"peer"`
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	Headers      map[string]string `json:"headers"`
	App          int               `json:"app"`
	Want         any               `json:"want"`
	BodyContains string            `json:"body_contains"`
}

type tailoredReport struct {
	Stage       string `json:"stage"`
	Path        string `json:"path"`
	CV          bool   `json:"cv"`
	Method      string `json:"method"`
	StatusClass string `json:"status_class"`
	StatusCode  int    `json:"status_code"`
	IP          string `json:"ip"`
	HdrSig      string `json:"hdr_sig"`
	N           int    `json:"n"`
}

type tailoredVectors struct {
	Seed    string `json:"seed"`
	Compile []struct {
		Name     string         `json:"name"`
		Tailored any            `json:"tailored"`
		Gen      map[string]any `json:"gen"`
		Watch    int            `json:"watch"`
		Decoys   int            `json:"decoys"`
		Rejected int            `json:"rejected"`
	} `json:"compile"`
	Scenarios []struct {
		Name   string `json:"name"`
		Config struct {
			Tailored       string            `json:"tailored"`
			TelemetryPaths string            `json:"telemetry_paths"`
			TestToken      string            `json:"test_token"`
			ExtraDecoys    map[string]string `json:"extra_decoys"`
		} `json:"config"`
		Lists       map[string]any   `json:"lists"`
		Steps       []tailoredStep   `json:"steps"`
		Reports     []tailoredReport `json:"reports"`
		ProbesHave  [][]string       `json:"probes_have"`
		Quarantined []string         `json:"quarantined"`
		NeverSent   []string         `json:"never_sent"`
	} `json:"scenarios"`
}

func loadTailored(t *testing.T) tailoredVectors {
	t.Helper()
	raw, err := os.ReadFile("../tests/tailored_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v tailoredVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Compile) < 10 || len(v.Scenarios) < 10 {
		t.Fatal("the shared vectors were not read")
	}
	return v
}

// tailoredGenerate builds the large inputs of the shared vectors, the same way in every language.
func tailoredGenerate(tailored any, gen map[string]any) any {
	if gen == nil {
		return tailored
	}
	t, _ := tailored.(map[string]any)
	out := map[string]any{}
	for k, v := range t {
		out[k] = v
	}
	if lp, ok := gen["long_paths"].([]any); ok {
		w := []any{}
		for _, n := range lp {
			w = append(w, map[string]any{"p": "/" + strings.Repeat("a", int(n.(float64))-1)})
		}
		out["watch"] = w
	}
	if n, ok := gen["watch_count"].(float64); ok {
		w := []any{}
		for i := 0; i < int(n); i++ {
			w = append(w, map[string]any{"p": fmt.Sprintf("/made-up/w%d.yml", i)})
		}
		out["watch"] = w
	}
	if n, ok := gen["decoy_count"].(float64); ok {
		d := []any{}
		for i := 0; i < int(n); i++ {
			d = append(d, map[string]any{"p": fmt.Sprintf("/made-up/d%d.bak", i), "k": "env"})
		}
		out["decoys"] = d
	}
	if n, ok := gen["pad_bytes"].(float64); ok {
		out["zz_pad"] = strings.Repeat("a", int(n))
	}
	return out
}

// tailoredConnected returns an engine connected to a rule server that answers with `doc`, signed.
func tailoredConnected(t *testing.T, doc map[string]any, o Options) *ruleServer {
	t.Helper()
	h := newRuleServer(o)
	h.sh.events = make(chan eventItem, 64)
	d := map[string]any{"version": "v-test"}
	for k, v := range doc {
		d[k] = v
	}
	h.set(func() { h.doc = d })
	if !h.sh.RefreshNow() {
		t.Fatal("the rules document was not taken")
	}
	return h
}

// tailoredRequest sends one request through the middleware, in front of an application that answers `app`.
func tailoredRequest(sh *Shield, step tailoredStep) (passed bool, w *httptest.ResponseRecorder) {
	app := step.App
	if app == 0 {
		app = 404
	}
	h := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passed = true
		w.Header().Set("X-App", "1")
		w.WriteHeader(app)
		if r.Method != http.MethodHead && app != 204 && app != 304 {
			_, _ = w.Write([]byte("app:" + strconv.Itoa(app)))
		}
	}))
	r := mkReq(step.Peer, step.Path, "", step.Headers)
	if step.Method != "" {
		r.Method = step.Method
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return passed, w
}

func TestTailoredWhatIsKept(t *testing.T) {
	v := loadTailored(t)
	for _, c := range v.Compile {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			doc := map[string]any{}
			if c.Tailored != nil {
				doc["tailored"] = tailoredGenerate(c.Tailored, c.Gen)
			}
			h := tailoredConnected(t, doc, Options{Seed: v.Seed})
			st := h.sh.Stats().Cloud.Tailored
			if st.Watch != c.Watch || st.Decoys != c.Decoys || st.Rejected != c.Rejected {
				t.Fatalf("watch %d decoys %d rejected %d, want %d %d %d", st.Watch, st.Decoys, st.Rejected, c.Watch, c.Decoys, c.Rejected)
			}
		})
	}
	for _, raw := range []string{`{"v":true,"watch":[{"p":"/Team/Deploy.yml"}]}`, `{"v":1.5,"watch":[{"p":"/Team/Deploy.yml"}]}`, `{"v":"1","watch":[{"p":"/Team/Deploy.yml"}]}`, `{"v":null}`, `[1]`, `null`, `"x"`, `{`} {
		if got := compileTailored(json.RawMessage(raw)); got.watch != 0 {
			t.Errorf("%s: read as version 1", raw)
		}
	}
}

func TestTailoredScenarios(t *testing.T) {
	v := loadTailored(t)
	for _, sc := range v.Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			h := tailoredConnected(t, sc.Lists, Options{Seed: v.Seed, Tailored: sc.Config.Tailored, TelemetryPaths: sc.Config.TelemetryPaths, TestToken: sc.Config.TestToken, ExtraDecoys: sc.Config.ExtraDecoys})
			sh := h.sh
			for i, step := range sc.Steps {
				passed, w := tailoredRequest(sh, step)
				where := fmt.Sprintf("step %d %s %s", i, step.Method, step.Path)
				if want, _ := step.Want.(string); want == "pass" {
					app := step.App
					if app == 0 {
						app = 404
					}
					wantBody := "app:" + strconv.Itoa(app)
					if app == 204 {
						wantBody = ""
					}
					if !passed || w.Code != app || w.Body.String() != wantBody || len(w.Header()) != 1 || w.Header().Get("X-App") != "1" {
						t.Fatalf("%s: not the application's answer unchanged: passed %v, %d %q %v", where, passed, w.Code, w.Body.String(), w.Header())
					}
					continue
				}
				want := int(step.Want.(float64))
				if passed || w.Code != want {
					t.Fatalf("%s: passed %v, status %d, want %d", where, passed, w.Code, want)
				}
				if step.BodyContains != "" && step.Method != http.MethodHead && !strings.Contains(w.Body.String(), step.BodyContains) {
					t.Fatalf("%s: %q is not in %q", where, step.BodyContains, w.Body.String())
				}
			}
			sh.watchMu.Lock()
			got := []tailoredReport{}
			for _, k := range sh.watchOrder {
				l := sh.watchLines[k]
				got = append(got, tailoredReport{Stage: l.Stage, Path: l.Path, CV: l.CV, Method: l.Method, StatusClass: l.StatusClass, StatusCode: l.StatusCode, IP: l.IP, HdrSig: l.HdrSig, N: l.N})
			}
			sh.watchMu.Unlock()
			if len(got) != len(sc.Reports) || (len(got) > 0 && !reflect.DeepEqual(got, sc.Reports)) {
				t.Fatalf("reports:\n got  %+v\n want %+v", got, sc.Reports)
			}
			// What this engine sends about a decoy hit goes out as an event (it sends no line per 404).
			events := map[string]string{}
			var everything strings.Builder
			for len(sh.events) > 0 {
				ev := <-sh.events
				sig, _ := ev.extra["hdr_sig"].(string)
				events[ev.kind+" "+ev.path] = sig
				js, _ := json.Marshal(ev.extra)
				fmt.Fprintf(&everything, "%s %s %s %s %s\n", ev.kind, ev.ip, ev.path, ev.ua, js)
			}
			for _, ph := range sc.ProbesHave {
				if ph[0] != "decoy_hit" {
					continue
				}
				if sig, ok := events[ph[0]+" "+ph[1]]; !ok || sig != ph[2] {
					t.Fatalf("%s %s: hdr_sig %q (reported %v), want %q", ph[0], ph[1], sig, ok, ph[2])
				}
			}
			held := []string{}
			sh.mu.RLock()
			for a := range sh.quarantine {
				held = append(held, a.String())
			}
			sh.mu.RUnlock()
			sort.Strings(held)
			wantHeld := append([]string{}, sc.Quarantined...)
			sort.Strings(wantHeld)
			if !reflect.DeepEqual(held, wantHeld) {
				t.Fatalf("quarantined %v, want %v", held, wantHeld)
			}
			if n := sh.flushWatch(); n != len(sc.Reports) {
				t.Fatalf("%d lines sent, want %d", n, len(sc.Reports))
			}
			h.mu.Lock()
			for _, b := range h.bodies {
				everything.WriteString(b)
			}
			sent := len(h.bodies)
			h.mu.Unlock()
			if len(sc.Reports) > 0 {
				if sent != 1 {
					t.Fatalf("%d calls, want one", sent)
				}
				var doc struct {
					Items []map[string]any `json:"items"`
				}
				h.mu.Lock()
				_ = json.Unmarshal([]byte(h.bodies[0]), &doc)
				h.mu.Unlock()
				for _, it := range doc.Items {
					keys := []string{}
					for k := range it {
						if k != "hdr_sig" {
							keys = append(keys, k)
						}
					}
					sort.Strings(keys)
					if strings.Join(keys, ",") != "cv,ip,method,n,path,stage,status_class,status_code,ts,ua" {
						t.Fatalf("a line carries %v", keys)
					}
				}
			}
			for _, text := range sc.NeverSent {
				if strings.Contains(everything.String(), text) {
					t.Fatalf("sent: %q", text)
				}
			}
			if n := sh.Stats().Cloud.Tailored.Observed; int(n) != len(sc.Reports) {
				t.Fatalf("observed %d, want %d", n, len(sc.Reports))
			}
		})
	}
}

func TestTailoredCapabilityAndSwitches(t *testing.T) {
	v := loadTailored(t)
	has := func(caps string) bool {
		for _, p := range strings.Split(caps, ";") {
			if p == "td1" {
				return true
			}
		}
		return false
	}
	h := tailoredConnected(t, nil, Options{Seed: v.Seed})
	if !has(h.listCaps[0]) || !h.sh.Stats().Cloud.Tailored.Enabled {
		t.Fatalf("not announced: %q", h.listCaps[0])
	}
	if passed, _ := tailoredRequest(h.sh, tailoredStep{Peer: "45.9.20.1", Path: "/Team/Deploy.yml", App: 200}); !passed || h.sh.flushWatch() != 0 {
		t.Fatal("a rule server that sends no such key gets no such report")
	}
	watch := map[string]any{"tailored": map[string]any{"v": 1, "watch": []any{map[string]any{"p": "/Team/Deploy.yml"}}}}
	for _, o := range []Options{{Tailored: "off"}, {Tailored: "0"}, {Policy: "off"}} {
		o.Seed = v.Seed
		h := tailoredConnected(t, watch, o)
		if has(h.listCaps[0]) || h.sh.Stats().Cloud.Tailored.Watch != 0 {
			t.Fatalf("%+v: caps %q, watch %d", o, h.listCaps[0], h.sh.Stats().Cloud.Tailored.Watch)
		}
	}
	t.Setenv("REDME_SHIELD_TAILORED", "off")
	if o := optionsFromEnv("https://rules.invalid", "k", "s"); o.Tailored != "off" {
		t.Fatal("REDME_SHIELD_TAILORED is not read")
	}
}

func TestTailoredUnsignedAndExpiry(t *testing.T) {
	v := loadTailored(t)
	h := tailoredConnected(t, map[string]any{"tailored": map[string]any{"v": 1, "watch": []any{map[string]any{"p": "/Team/Deploy.yml"}}, "decoys": []any{map[string]any{"p": "/made-up/zz.bak", "k": "env"}}}}, Options{Seed: v.Seed})
	sh := h.sh
	h.set(func() {
		h.sign = false
		h.doc = map[string]any{"version": "v-unsigned", "tailored": map[string]any{"v": 1, "watch": []any{map[string]any{"p": "/made-up/other.yml"}}}}
	})
	sh.RefreshNow()
	sh.mu.RLock()
	_, kept := sh.lists.tailored.byPath["/team/deploy.yml"]
	_, taken := sh.lists.tailored.byPath["/made-up/other.yml"]
	sh.mu.RUnlock()
	if !kept || taken {
		t.Fatalf("an unsigned rules document changed the tailored paths: kept %v, taken %v", kept, taken)
	}
	// rules nobody could confirm for too long are dropped, and the tailored paths with them
	sh.cloud.mu.Lock()
	sh.cloud.listsOK = sh.cloud.listsOK.Add(-sh.listsMaxStale - 1e9)
	sh.cloud.mu.Unlock()
	sh.expireListsIfStale()
	if st := sh.Stats().Cloud.Tailored; st.Watch != 0 || st.Decoys != 0 {
		t.Fatalf("still in force: %+v", st)
	}
	if passed, _ := tailoredRequest(sh, tailoredStep{Peer: "45.9.21.1", Path: "/made-up/zz.bak"}); !passed {
		t.Fatal("a decoy of a rules document that is gone")
	}
}

func TestTailoredPathsComeFromASignedDocumentOnly(t *testing.T) {
	v := loadTailored(t)
	h := tailoredConnected(t, nil, Options{Seed: v.Seed, AllowUnsignedLists: true})
	h.set(func() {
		h.sign = false
		h.doc = map[string]any{"version": "v-unsigned", "ip": []any{"45.9.22.9"}, "dynamic_decoys": map[string]any{"/made-up/old.bak": "env"},
			"tailored": map[string]any{"v": 1, "watch": []any{map[string]any{"p": "/Team/Deploy.yml"}}, "decoys": []any{map[string]any{"p": "/made-up/zz.bak", "k": "env"}}}}
	})
	if !h.sh.RefreshNow() || !h.sh.BlockedIP("45.9.22.9") {
		t.Fatal("the unsigned document is taken, as this installation allows, and its block list is in force")
	}
	if st := h.sh.Stats().Cloud.Tailored; st.Watch != 0 || st.Decoys != 0 {
		t.Fatalf("tailored paths of an unsigned document are in force: %+v", st)
	}
	if passed, _ := tailoredRequest(h.sh, tailoredStep{Peer: "45.9.22.1", Path: "/made-up/zz.bak"}); !passed {
		t.Fatal("a tailored decoy of an unsigned document")
	}
	if passed, _ := tailoredRequest(h.sh, tailoredStep{Peer: "45.9.22.1", Path: "/Team/Deploy.yml"}); !passed || h.sh.flushWatch() != 0 {
		t.Fatal("a watched path of an unsigned document was reported")
	}
	if _, w := tailoredRequest(h.sh, tailoredStep{Peer: "45.9.22.2", Path: "/made-up/old.bak"}); w.Code != 200 {
		t.Fatal("the decoy paths of the other lists work as before")
	}
}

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

func TestTailoredReportsAreBounded(t *testing.T) {
	v := loadTailored(t)
	watch := []any{}
	for i := 0; i < 64; i++ {
		watch = append(watch, map[string]any{"p": fmt.Sprintf("/made-up/w%d.yml", i)})
	}
	h := tailoredConnected(t, map[string]any{"tailored": map[string]any{"v": 1, "watch": watch}}, Options{Seed: v.Seed})
	for k := 0; k < 3; k++ {
		for i := 0; i < 64; i++ {
			tailoredRequest(h.sh, tailoredStep{Peer: fmt.Sprintf("45.9.%d.%d", 30+k, i+1), Path: fmt.Sprintf("/made-up/w%d.yml", i)})
		}
	}
	h.sh.watchMu.Lock()
	n := len(h.sh.watchOrder)
	h.sh.watchMu.Unlock()
	if n != 64 || h.sh.tailoredDropped.Load() != 128 {
		t.Fatalf("%d lines waiting, %d dropped", n, h.sh.tailoredDropped.Load())
	}
}

func TestAnOrdinaryRequestIsAnsweredTheSameWithAndWithoutTailoredPaths(t *testing.T) {
	v := loadTailored(t)
	h := tailoredConnected(t, map[string]any{"tailored": map[string]any{"v": 1, "watch": []any{map[string]any{"p": "/Team/Deploy.yml"}}, "decoys": []any{map[string]any{"p": "/made-up/zz.bak", "k": "env"}}}}, Options{Seed: v.Seed})
	plain := NewWithOptions(Options{Seed: v.Seed})
	for _, c := range []tailoredStep{{Method: "GET", Path: "/", App: 200}, {Method: "POST", Path: "/api/orders", App: 201}, {Method: "GET", Path: "/Team/Other.yml", App: 200},
		{Method: "GET", Path: "/static/app.js", App: 304}, {Method: "DELETE", Path: "/api/orders/7", App: 204}, {Method: "GET", Path: "/missing", App: 404}} {
		c.Peer, c.Headers = "45.9.60.1", map[string]string{"authorization": "Bearer zz", "cookie": "sid=1"}
		p1, w1 := tailoredRequest(h.sh, c)
		p2, w2 := tailoredRequest(plain, c)
		if !p1 || !p2 || w1.Code != w2.Code || w1.Body.String() != w2.Body.String() || !reflect.DeepEqual(w1.Header(), w2.Header()) || w1.Code != c.App {
			t.Fatalf("%s %s: %d %q %v / %d %q %v", c.Method, c.Path, w1.Code, w1.Body.String(), w1.Header(), w2.Code, w2.Body.String(), w2.Header())
		}
	}
}

// ---- a planted canary that reaches the application in a request body ----------------------------------------------

func TestIsDecoyCredential(t *testing.T) {
	v := loadTailored(t)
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
	v := loadTailored(t)
	sh := NewWithOptions(Options{Seed: v.Seed, Mode: "observe"})
	get := func(path, method string, hd map[string]string) *httptest.ResponseRecorder {
		_, w := tailoredRequest(sh, tailoredStep{Peer: "45.9.80.1", Method: method, Path: path, Headers: hd})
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
