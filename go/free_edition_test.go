package redmeshield

// Tests of the open-source edition only. In the private repository this file stands outside the Go module; the tool
// that generates the public tree puts it beside the other tests.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// heldLocally reports whether the address is in the local quarantine (its own, or that of a /56 or /48 that holds it).
func (s *Shield) heldLocally(a netip.Addr) bool {
	now := time.Now()
	k := qKey(a)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if exp, ok := s.quarantine[k]; ok && now.Before(exp) {
		return true
	}
	p56, p48, named := qWideNames(k)
	if !named || len(s.qWide) == 0 {
		return false
	}
	e56, ok56 := s.qWide[p56]
	e48, ok48 := s.qWide[p48]
	return (ok56 && now.Before(e56)) || (ok48 && now.Before(e48))
}

// drainEvents sends the queued reports to the stub rule server and returns what it received.
func drainEvents(h *ruleServer) []map[string]any {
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

// planDoc is a rules document with a plan, a policy revision and no section.
func planDoc(plan string, rev int) map[string]any {
	return map[string]any{
		"version": fmt.Sprintf("%s-%d", plan, rev), "seq": 1000 + rev,
		"ent": map[string]any{"plan": plan, "refresh_s": 30}, "policy": map[string]any{"rev": rev},
	}
}

func warned(sh *Shield, code string) bool {
	for _, w := range sh.Stats().Warnings {
		if w == code {
			return true
		}
	}
	return false
}

func TestFreeEditionSaysThatASettingOfTheProEngineDoesNothing(t *testing.T) {
	for _, c := range []struct {
		dlp, maze string
		want      bool
	}{
		{"", "", false}, {"off", "0", false}, {" OFF ", "no", false}, {"false", "", false},
		{"swap", "", true}, {"", "observe", true}, {"detect", "on", true}, {"nonsense", "off", true},
	} {
		t.Setenv("REDME_SHIELD_DLP", c.dlp)
		t.Setenv("REDME_SHIELD_MAZE", c.maze)
		var messages []string
		sh := NewWithOptions(Options{Seed: "seed-0123456789abcdef0123456789", OnEvent: func(e Event) { messages = append(messages, e.Message) }})
		if got := warned(sh, "pro_engine"); got != c.want {
			t.Errorf("%q %q: warned %v, want %v", c.dlp, c.maze, got, c.want)
		}
		if c.want && !strings.Contains(strings.Join(messages, "\n"), "/go/v7/cmd/redme-shield@latest init` to install it.") {
			t.Errorf("%q %q: %v", c.dlp, c.maze, messages)
		}
	}
}

func TestFreeEditionNamesAnyOtherSettingItDoesNotHave(t *testing.T) {
	got := unknownSettings([]string{"REDME_SHIELD_MOED=1", "REDME_SHIELD_NO_SUCH=off", "REDME_SHIELD_DLP=on", "REDME_SHIELD_MODE=observe", "HOME=/x"})
	if strings.Join(got, " ") != "REDME_SHIELD_MOED" {
		t.Error(got)
	}
}

func TestFreeEditionSaysWhenThePlanHasMoreThanThisEngine(t *testing.T) {
	for _, c := range []struct {
		plan string
		sign bool
		want bool
	}{{"pro", true, true}, {"ultra", true, true}, {"free", true, false}, {"pro", false, false}} {
		h := newRuleServer(Options{AllowUnsignedLists: true})
		h.sign = c.sign
		h.doc = planDoc(c.plan, 1)
		for i := 0; i < 2; i++ {
			if !h.sh.RefreshNow() {
				t.Fatal("refresh failed")
			}
		}
		if got := warned(h.sh, "pro_engine_plan"); got != c.want {
			t.Errorf("%s signed=%v: warned %v, want %v", c.plan, c.sign, got, c.want)
		}
		n := 0
		for _, e := range h.events {
			if e.Type == "log" && e.Code == "pro_engine_plan" {
				n++
			}
		}
		if c.want && n != 1 {
			t.Errorf("%s: said %d times", c.plan, n)
		}
	}
}

func TestFreeEditionASignedPolicyWithSectionsItDoesNotHaveChangesNothing(t *testing.T) {
	const address = "45.1.2.3"
	h := newRuleServer(Options{})
	h.doc = planDoc("pro", 1)
	h.doc["policy"] = map[string]any{
		"rev":    1,
		"later1": map[string]any{"names": []any{address}},
		"later2": map[string]any{"mode": "on"},
		"later3": []any{},
	}
	if !h.sh.RefreshNow() {
		t.Fatal("refresh failed")
	}
	if got := policyGet(h.sh, address, nil); got != 299 {
		t.Fatalf("an address named by a section was answered %d", got)
	}
	st := h.sh.Stats()
	if p := st.Cloud.Policy; p.Rev != 1 || p.Plan != "pro" || len(p.Sections) != 0 || len(p.Rejected) != 0 {
		t.Fatalf("policy stats %+v", p)
	}
	raw, _ := json.Marshal(st)
	for _, key := range []string{`"fleet":`, `"dlp":`, `"maze":`, `"chain":`} {
		if strings.Contains(string(raw), key) {
			t.Errorf("stats hold %s", key)
		}
	}
	if PolicyCaps() != "p2" || h.listCaps[0] != "p2;usage1" {
		t.Fatalf("capabilities %q, sent %q", PolicyCaps(), h.listCaps[0])
	}
}

func TestFreeEditionCapabilitiesFollowTheLocalSwitches(t *testing.T) {
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{}, "p2;usage1"}, {Options{Usage: "off"}, "p2"}, {Options{Usage: "0"}, "p2"}, {Options{Policy: "off"}, "usage1"},
		{Options{QuarantineScope: "ip+ua"}, "p2;usage1"}, {Options{Policy: "off", Usage: "off"}, ""},
	} {
		h := newRuleServer(c.o)
		h.sh.RefreshNow()
		if h.listCaps[0] != c.want {
			t.Errorf("%+v: caps %q, want %q", c.o, h.listCaps[0], c.want)
		}
		if _, sent := h.listHeaders[0]["X-Shield-Caps"]; sent != (c.want != "") {
			t.Errorf("%+v: header presence %v", c.o, sent)
		}
		h.sh.sendEvent(eventItem{kind: "login", ip: "45.1.2.3"})
		if len(h.other) != 1 || h.other[0].Header.Get("X-Shield-Caps") != "" {
			t.Fatalf("capabilities must go with rule updates only: %d other calls", len(h.other))
		}
	}
	t.Setenv("REDME_SHIELD_USAGE", "0")
	if o := optionsFromEnv("", "", ""); o.Usage != "0" || o.Policy != "" {
		t.Errorf("environment switches not read: %+v", o)
	}
	t.Setenv("REDME_SHIELD_POLICY", "off")
	if o := optionsFromEnv("", "", ""); o.Policy != "off" {
		t.Errorf("REDME_SHIELD_POLICY not read")
	}
}

func TestFreeEditionPolicyExpiresAndAnOlderRevisionIsRefused(t *testing.T) {
	h := newRuleServer(Options{ListsMaxStale: time.Minute})
	h.doc = planDoc("pro", 4)
	h.sh.RefreshNow()
	h.sh.cloud.listsOK = h.sh.cloud.listsOK.Add(-2 * time.Minute)
	h.sh.expireListsIfStale()
	if p := h.sh.Stats().Cloud.Policy; p.Plan != "" || p.Rev != -1 || p.RefreshS != 0 {
		t.Fatalf("lists expired, policy stayed: %+v", p)
	}
	h.sh.RefreshNow()
	if h.sh.Stats().Cloud.Policy.Rev != 4 {
		t.Fatal("the same revision was not accepted after expiry")
	}
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-2 * time.Minute)
	h.doc = planDoc("pro", 3)
	h.doc["seq"] = 2000
	h.sh.RefreshNow()
	if p := h.sh.Stats().Cloud.Policy; p.Rejected["policy"] != "rev_rollback" || p.Rev != 4 {
		t.Fatalf("rollback handling: %+v", p)
	}
	h.notModified = true
	h.sh.RefreshNow()
	h.sh.expireListsIfStale()
	if p := h.sh.Stats().Cloud.Policy; p.Rev != 4 || h.sh.etag == "" {
		t.Fatalf("a signed not-modified did not confirm the current policy: %+v etag %q", p, h.sh.etag)
	}
}

func TestFreeEditionUnsignedDocumentsAndNotModified(t *testing.T) {
	h := newRuleServer(Options{AllowUnsignedLists: true, ListsMaxStale: time.Minute})
	h.doc = planDoc("pro", 6)
	if !h.sh.RefreshNow() || h.sh.Stats().Cloud.Policy.Rev != 6 {
		t.Fatal("the signed policy was not applied")
	}
	// An unsigned document neither changes nor confirms the policy; an allowed unsigned 304 confirms it.
	h.sign = false
	h.doc = map[string]any{"version": "plain", "seq": 2000}
	okAt := time.Now().Add(-50 * time.Second)
	h.sh.pol.okAt = okAt
	if !h.sh.RefreshNow() || h.sh.pol.rev != 6 || !h.sh.pol.okAt.Equal(okAt) {
		t.Fatal("an unsigned document changed the signed policy")
	}
	h.notModified, h.unsigned304 = true, true
	if !h.sh.RefreshNow() || !h.sh.pol.okAt.After(okAt) || !h.sh.pol.confirmable {
		t.Fatal("an allowed 304 did not confirm the policy in force")
	}
	h.sh.pol.okAt = h.sh.pol.okAt.Add(-2 * time.Minute)
	h.sh.cloud.listsOK = time.Now()
	h.sh.expireListsIfStale()
	if h.sh.Stats().Cloud.Policy.Rev != -1 {
		t.Fatal("the policy must still have a bounded lifetime")
	}
	// An unsigned policy body does not confirm, and neither does a "not modified" after it.
	h.notModified, h.sign = false, false
	h.doc = planDoc("pro", 7)
	if !h.sh.RefreshNow() || h.sh.pol.confirmable {
		t.Fatal("an unsigned policy body must not confirm the policy already in force")
	}
	h.notModified = true
	before := h.sh.pol.okAt
	if !h.sh.RefreshNow() || !h.sh.pol.okAt.Equal(before) {
		t.Fatal("a not-modified answer after an unsigned policy body made the old policy live longer")
	}
}

func TestFreeEditionUsageReportHasTotalsOnly(t *testing.T) {
	h := newRuleServer(Options{})
	policyGet(h.sh, "45.1.2.9", map[string]string{"Host": "shop.example.com"})
	if !h.sh.usageFlush() || len(h.usage) != 1 {
		t.Fatal("no report")
	}
	delete(h.usage[0], "_raw")
	keys := map[string]bool{}
	for k := range h.usage[0] {
		keys[k] = true
	}
	want := map[string]bool{"from": true, "hosts": true, "inst": true, "policy_rejected": true, "req": true, "to": true}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("report keys %v", keys)
	}
}

func TestFreeEditionIgnoresAnUnknownKeyOfARulesDocument(t *testing.T) {
	h := newRuleServer(Options{})
	h.doc = map[string]any{"version": "t1", "later4": map[string]any{"paths": []any{"/made-up/zz.bak", "/Team/Deploy.yml"}}}
	if !h.sh.RefreshNow() {
		t.Fatal("the rules document was not taken")
	}
	for _, path := range []string{"/Team/Deploy.yml", "/team/deploy.yml", "/made-up/zz.bak"} {
		if got := serve(h.sh, "45.9.30.1", path, ""); got == 403 || got != serve(NewWithOptions(Options{}), "45.9.30.1", path, "") {
			t.Errorf("%s: answered %d", path, got)
		}
	}
	raw, _ := json.Marshal(h.sh.Stats())
	if strings.Contains(string(raw), `"tailored":`) || h.listCaps[0] != "p2;usage1" || len(h.other) != 0 {
		t.Fatalf("caps %q, %d other calls, stats %s", h.listCaps[0], len(h.other), raw)
	}
}
