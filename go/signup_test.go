package redmeshield

// SignupRisk: what an application can ask about a registration. No socket is opened. tests/signup_vectors.json is
// shared with the Node.js, Python, PHP and Ruby tests.

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const signupSeed = "unit-test-seed-0123456789abcdef"

type signupStep struct {
	DT    int64      `json:"dt"`
	Email string     `json:"email"`
	Name  string     `json:"name"`
	Org   string     `json:"org"`
	IP    string     `json:"ip"`
	Want  SignupRisk `json:"want"`
}

type signupVectors struct {
	Now       int64 `json:"now"`
	Scenarios []struct {
		Name  string       `json:"name"`
		Steps []signupStep `json:"steps"`
	} `json:"scenarios"`
}

func loadSignupVectors(t *testing.T) (v signupVectors) {
	t.Helper()
	raw, err := os.ReadFile("../tests/signup_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Scenarios) == 0 {
		t.Fatalf("signup_vectors.json: %v", err)
	}
	return v
}

func signupShield(o Options) *Shield {
	o.Seed = signupSeed
	return NewWithOptions(o)
}

func askSignup(s *Shield, now time.Time, in Signup) SignupRisk {
	s.signup.clock = func() time.Time { return now }
	return s.SignupRisk(in)
}

func TestSignupSharedVectors(t *testing.T) {
	v := loadSignupVectors(t)
	for _, sc := range v.Scenarios {
		s := signupShield(Options{})
		for i, st := range sc.Steps {
			got := askSignup(s, time.Unix(v.Now+st.DT, 0), Signup{Email: st.Email, Name: st.Name, Org: st.Org, IP: st.IP})
			if !reflect.DeepEqual(got, st.Want) {
				t.Errorf("%s [%d]: got %v, want %v", sc.Name, i, got, st.Want)
			}
		}
	}
}

func TestSignupOddInputIsBounded(t *testing.T) {
	s := signupShield(Options{})
	const m = 1000000
	for _, v := range []string{"", "@", "\x00", "\xff\xfe@\xff", "\xed\xa0\x80", strings.Repeat("a1", m/2), strings.Repeat("1", m), strings.Repeat("A", m), strings.Repeat("aB", m/2),
		strings.Repeat("@", m), strings.Repeat("\x00", m), strings.Repeat("\xff", m), strings.Repeat("victim ", m/7)} {
		t0 := time.Now()
		for _, in := range []Signup{{Email: v}, {Name: v}, {Org: v}, {IP: v}, {Email: v, Name: v, Org: v, IP: v}} {
			if got := s.SignupRisk(in); got.Level != "none" || got.Reasons == nil {
				t.Errorf("%.20q: %v", v, got)
			}
		}
		if d := time.Since(t0); d > 500*time.Millisecond {
			t.Errorf("%.20q took %v", v, d)
		}
	}
	rnd := rand.New(rand.NewSource(7))
	alphabet := []string{"a", "Z", "0", "9", "@", "+", ".", "_", "-", " ", "\x00", "é", "가", "\xff", "😀"}
	text := func() string {
		var b strings.Builder
		for n := rnd.Intn(40); n > 0; n-- {
			b.WriteString(alphabet[rnd.Intn(len(alphabet))])
		}
		return b.String()
	}
	for i := 0; i < 3000; i++ {
		if got := s.SignupRisk(Signup{Email: text(), Name: text(), Org: text(), IP: "203.0.113.1"}); got.Level == "" {
			t.Fatal(got)
		}
	}
	if got := (*Shield)(nil).SignupRisk(Signup{Name: "PrivEsc"}); got.Level != "none" || got.Reasons == nil {
		t.Errorf("a nil engine: %v", got)
	}
}

func TestSignupWithoutNowTheClockCounts(t *testing.T) {
	got := signupShield(Options{}).SignupRisk(Signup{Email: fmt.Sprintf("u%d@one.example", time.Now().Unix())})
	if !reflect.DeepEqual(got, SignupRisk{"high", []string{"timestamped_mailbox"}}) {
		t.Error(got)
	}
}

// The input has no field for the time, so that no decoder can fill one from a request.
func TestSignupHoldsTextOnly(t *testing.T) {
	typ := reflect.TypeOf(Signup{})
	for i := 0; i < typ.NumField(); i++ {
		if f := typ.Field(i); f.Type.Kind() != reflect.String {
			t.Errorf("%s is a %s", f.Name, f.Type)
		}
	}
}

func TestSignupMemoryIsBoundedAndHoldsKeyedHashesOnly(t *testing.T) {
	s := signupShield(Options{})
	now := time.Unix(1580000000, 0)
	const n = signupMaxEntries + 200
	for i := 0; i < n; i++ {
		askSignup(s, now, Signup{Email: fmt.Sprintf("box%dx@one.example", 62000000+i*13), Name: "Person Example", Org: "Org Example", IP: fmt.Sprintf("198.%d.%d.9", i>>8&255, i&255)})
	}
	hash := regexp.MustCompile(`^[0-9a-f]{24}$`)
	for _, table := range []*signupTable{&s.signup.nets, &s.signup.counters} {
		if len(table.at) != signupMaxEntries || table.order.Len() != signupMaxEntries {
			t.Errorf("%d and %d entries", len(table.at), table.order.Len())
		}
		for key, el := range table.at {
			e := el.Value.(*signupEntry)
			if e.key != key || !hash.MatchString(key) || len(e.seen) != 1 || !hash.MatchString(e.seen[0].who) || e.seen[0].at != now.Unix() {
				t.Fatalf("%q: %+v", key, e)
			}
		}
	}
	// The oldest went first, and a day later everything that is looked at is gone.
	if got := askSignup(s, now, Signup{Email: "other62000000@one.example"}); got.Level != "none" {
		t.Error(got)
	}
	if got := askSignup(s, now, Signup{Email: fmt.Sprintf("other%d@one.example", 62000000+(n-1)*13)}); !reflect.DeepEqual(got.Reasons, []string{"counter_shared"}) {
		t.Error(got)
	}
	later := now.Add(24 * time.Hour)
	askSignup(s, later, Signup{Email: "late6094735@one.example", IP: "203.0.113.9"})
	if len(s.signup.nets.at) != 1 || len(s.signup.counters.at) != 1 {
		t.Errorf("%d networks and %d counters are left", len(s.signup.nets.at), len(s.signup.counters.at))
	}
	// One network keeps the latest three mailboxes, however many ask.
	for i := 0; i < 500; i++ {
		askSignup(s, later, Signup{Email: fmt.Sprintf("p%d@one.example", i), IP: "203.0.113.9"})
	}
	for _, el := range s.signup.nets.at {
		if seen := el.Value.(*signupEntry).seen; len(seen) != 3 || cap(seen) != 3 {
			t.Errorf("%d mailboxes kept (room for %d)", len(seen), cap(seen))
		}
	}
}

func TestSignupOnlyAnswers(t *testing.T) {
	events := 0
	s := signupShield(Options{OnEvent: func(Event) { events++ }, Logger: func(string, string) { events++ }})
	in := Signup{Email: "dune6094735v1580000000@one.example", Name: "Dune 6094735 PrivEsc", IP: "203.0.113.7"}
	now := time.Unix(1580000000, 0)
	for i := 0; i < 5; i++ {
		if got := askSignup(s, now, in); got.Level != "high" {
			t.Fatal(got)
		}
	}
	if st := s.Stats(); events != 0 || s.BlockedIP("203.0.113.7") || st.Requests != 0 || len(st.Recent) != 0 {
		t.Errorf("%d events, %+v", events, st)
	}
	if got := askSignup(signupShield(Options{Disabled: true}), now, in); got.Level != "none" || len(got.Reasons) != 0 {
		t.Errorf("the kill switch: %v", got)
	}
	if got := askSignup(signupShield(Options{Mode: "observe"}), now, in); got.Level != "high" {
		t.Errorf("observe mode: %v", got)
	}
}

func TestSignupConcurrentUse(t *testing.T) {
	s := signupShield(Options{})
	var wg sync.WaitGroup
	for k := 0; k < 8; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				s.SignupRisk(Signup{Email: fmt.Sprintf("t%dx%d@one.example", k, 57000+i), IP: fmt.Sprintf("203.0.%d.1", i%9)})
			}
		}(k)
	}
	wg.Wait()
	if got := s.SignupRisk(Signup{Email: "last@one.example", IP: "203.0.1.7"}); !reflect.DeepEqual(got.Reasons, []string{"address_burst"}) {
		t.Error(got)
	}
}
