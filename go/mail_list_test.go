package redmeshield

// The list of throw-away mailbox providers: IsDisposable and the disposable_mailbox reason of SignupRisk. No socket is
// opened. tests/mail_vectors.json is shared with the Node.js, Python, PHP and Ruby tests.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type mailVectors struct {
	List      string   `json:"list"`
	Count     int      `json:"count"`
	Next      string   `json:"next"`
	NextCount int      `json:"next_count"`
	Listed    []string `json:"listed"`
	NotListed []string `json:"not_listed"`
}

func mailSHA(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:20]
}

// mailServer answers for the list, and leaves the rest to ruleServer.
type mailServer struct {
	*ruleServer
	text   string
	status int
	asked  int
}

func (m *mailServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/v1/lists/disposable_domains.txt" {
		return m.ruleServer.RoundTrip(r)
	}
	m.asked++
	if r.Method != http.MethodGet || r.Header.Get("X-Shield-Sig") == "" {
		return nil, io.ErrUnexpectedEOF
	}
	return &http.Response{StatusCode: m.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(m.text)), Request: r}, nil
}

func newMailServer(t *testing.T, o Options) (mailVectors, *mailServer) {
	t.Helper()
	raw, err := os.ReadFile("../tests/mail_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v mailVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	m := &mailServer{ruleServer: newRuleServer(o), text: v.List, status: 200}
	m.doc["disposable_sha"] = mailSHA(v.List)
	m.sh.client = &http.Client{Transport: m, Timeout: time.Second}
	return v, m
}

func TestMailListSharedAddresses(t *testing.T) {
	v, m := newMailServer(t, Options{})
	for i := 0; i < 2; i++ {
		if !m.sh.RefreshNow() || m.asked != 1 {
			t.Fatalf("update %d: asked %d", i, m.asked)
		}
	}
	if n := m.sh.Stats().Cloud.MailList; n != v.Count {
		t.Fatalf("%d names", n)
	}
	for _, a := range v.Listed {
		if !m.sh.IsDisposable(a) {
			t.Errorf("%q is listed", a)
		}
	}
	for _, a := range append(v.NotListed, "\x00", "\xff@\xfe", strings.Repeat("@", 1000000), "a@"+strings.Repeat("b.", 500000), "a@"+strings.Repeat(".", 1200)) {
		if m.sh.IsDisposable(a) {
			t.Errorf("%.60q is not listed", a)
		}
	}
	var none *Shield
	if none.IsDisposable("a@throwaway.example") || NewWithOptions(Options{}).IsDisposable("a@throwaway.example") {
		t.Error("no list, no answer")
	}
}

func TestMailListIsANoteOfSignupRisk(t *testing.T) {
	_, m := newMailServer(t, Options{})
	m.sh.RefreshNow()
	m.sh.signup.clock = func() time.Time { return time.Unix(1580000000, 0) }
	for _, c := range []struct {
		in   Signup
		want SignupRisk
	}{
		{Signup{Email: "kim@throwaway.example", IP: "203.0.113.1"}, SignupRisk{"review", []string{"disposable_mailbox"}}},
		{Signup{Email: "lee@burner.example", Name: "{{7*7}}", IP: "198.51.100.1"}, SignupRisk{"review", []string{"injection_payload", "disposable_mailbox"}}},
		{Signup{Email: "kim@one.example", IP: "192.0.2.1"}, SignupRisk{"none", []string{}}},
	} {
		if got := m.sh.SignupRisk(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %+v", c.in, got)
		}
	}
}

func TestMailListIsReplacedAndKept(t *testing.T) {
	v, m := newMailServer(t, Options{})
	m.sh.RefreshNow()
	m.doc = map[string]any{"version": "v2"}
	if m.sh.RefreshNow(); m.sh.Stats().Cloud.MailList != v.Count {
		t.Error("a document that names no list leaves the one in use")
	}
	m.doc, m.text = map[string]any{"version": "v3", "disposable_sha": mailSHA(v.Next)}, v.Next
	if m.sh.RefreshNow(); m.sh.Stats().Cloud.MailList != v.NextCount || !m.sh.IsDisposable("a@other.example") || m.sh.IsDisposable("a@throwaway.example") {
		t.Error("another list replaces it")
	}
}

func TestMailListThatIsNotTheNamedTextIsNotUsed(t *testing.T) {
	for _, c := range []struct {
		extra  string
		status int
	}{{"extra.example\n", 200}, {"", 500}, {"", 403}, {"", 404}} {
		v, m := newMailServer(t, Options{})
		m.text, m.status = v.List+c.extra, c.status
		if !m.sh.RefreshNow() || !m.sh.RefreshNow() || m.asked != 1 {
			t.Errorf("%+v: one attempt in ten minutes, %d made", c, m.asked)
		}
		if st := m.sh.Stats().Cloud; st.State != "ok" || st.ConsecutiveFailures != 0 || st.MailList != 0 || m.sh.IsDisposable("a@throwaway.example") {
			t.Errorf("%+v: %+v", c, st)
		}
		m.sh.mail.next = time.Time{} // ten minutes later
		m.text, m.status = v.List, 200
		if m.sh.RefreshNow(); m.sh.Stats().Cloud.MailList != v.Count {
			t.Errorf("%+v: not fetched later", c)
		}
	}
}

func TestMailListNeedsASignedDocumentAndAWellFormedName(t *testing.T) {
	_, m := newMailServer(t, Options{AllowUnsignedLists: true})
	m.sign = false
	if !m.sh.RefreshNow() || m.asked != 0 {
		t.Error("an unsigned document fetches nothing")
	}
	for _, x := range []any{nil, 1, "", "ABCDEF0123456789abcd", strings.Repeat("a", 64), strings.Repeat("a", 20) + "\n", []string{strings.Repeat("a", 20)}, map[string]any{}} {
		_, m := newMailServer(t, Options{})
		m.doc["disposable_sha"] = x
		if !m.sh.RefreshNow() || m.asked != 0 {
			t.Errorf("%v fetched something", x)
		}
	}
}
