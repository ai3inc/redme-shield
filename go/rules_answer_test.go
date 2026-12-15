package redmeshield

// What counts as an answer of the rule server: a signed rules document (a JSON object), or a signed "not modified".
// Pure in-process: the rule server is a stub RoundTripper with a made-up pairing secret.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestARulesAnswerCountsOnlyAsASignedDocumentOrASignedNotModified(t *testing.T) {
	for _, allowUnsigned := range []bool{false, true} {
		var mu sync.Mutex
		mode := "doc"
		sign := func(r *http.Request, code int, body string) map[string]string {
			sum := sha256.Sum256([]byte(body))
			mac := hmac.New(sha256.New, []byte(policySecret))
			mac.Write([]byte(fmt.Sprintf("resp\n%s\n%d\n%s", r.Header.Get("X-Shield-Nonce"), code, hex.EncodeToString(sum[:]))))
			return map[string]string{"X-Shield-Resp-Sig": hex.EncodeToString(mac.Sum(nil))}
		}
		sh, _, _ := cloudShieldAs(Options{AllowUnsignedLists: allowUnsigned, ListsMaxStale: time.Hour}, false, func(r *http.Request) (int, string, map[string]string, error) {
			mu.Lock()
			m := mode
			mu.Unlock()
			if !strings.HasSuffix(r.URL.Path, "/v1/lists") {
				return 200, `{}`, nil, nil
			}
			switch {
			case m == "doc":
				body := `{"version":"v1","ip":["198.51.100.9"]}`
				return 200, body, sign(r, 200, body), nil
			case m == "304 signed":
				return 304, "", sign(r, 304, ""), nil
			case m == "304 unsigned":
				return 304, "", nil, nil
			case strings.HasPrefix(m, "signed "):
				body := strings.TrimPrefix(m, "signed ")
				return 200, body, sign(r, 200, body), nil
			}
			return 200, m, nil, nil // an unsigned 200 with this body
		})
		set := func(m string) {
			mu.Lock()
			mode = m
			mu.Unlock()
		}
		age := func() time.Time {
			sh.cloud.mu.Lock()
			defer sh.cloud.mu.Unlock()
			return sh.cloud.listsOK
		}
		older := func() time.Time {
			sh.cloud.mu.Lock()
			defer sh.cloud.mu.Unlock()
			sh.cloud.listsOK = sh.cloud.listsOK.Add(-10 * time.Second)
			return sh.cloud.listsOK
		}
		if !sh.RefreshNow() || !sh.BlockedIP("198.51.100.9") {
			t.Fatal("the signed document was not applied")
		}
		// A signed "not modified" confirms the rules in use.
		set("304 signed")
		at := older()
		if !sh.RefreshNow() || !age().After(at) {
			t.Fatal("a signed \"not modified\" did not confirm")
		}
		// After it, a 200 whose body is no JSON object confirms nothing and changes nothing, signed or not.
		for _, body := range []string{"null", "0", "false", `""`, "[]", `[{"version":"v2"}]`, " null ", "1e3"} {
			for _, m := range []string{body, "signed " + body} {
				set(m)
				at = older()
				if sh.RefreshNow() {
					t.Errorf("allowUnsigned=%v: %q was taken as an answer", allowUnsigned, m)
				}
				if !age().Equal(at) {
					t.Errorf("allowUnsigned=%v: %q gave the rules a new age", allowUnsigned, m)
				}
				if !sh.BlockedIP("198.51.100.9") {
					t.Fatalf("allowUnsigned=%v: %q emptied the rules in use", allowUnsigned, m)
				}
			}
		}
		// An unsigned "not modified" confirms nothing where rules documents are signed, also right after a signed one.
		set("304 signed")
		sh.RefreshNow()
		set("304 unsigned")
		at = older()
		sh.RefreshNow()
		if confirmed := age().After(at); confirmed != allowUnsigned {
			t.Errorf("allowUnsigned=%v: an unsigned \"not modified\" confirmed: %v", allowUnsigned, confirmed)
		}
		// Control: the signed one still does, and a signed object is still a document.
		set("304 signed")
		at = older()
		if !sh.RefreshNow() || !age().After(at) {
			t.Errorf("allowUnsigned=%v: a signed \"not modified\" no longer confirms", allowUnsigned)
		}
		set(`signed {"version":"v3","ip":["198.51.100.77"]}`)
		if !sh.RefreshNow() || !sh.BlockedIP("198.51.100.77") || sh.BlockedIP("198.51.100.9") {
			t.Errorf("allowUnsigned=%v: a signed document was not applied", allowUnsigned)
		}
		set(`signed {}`)
		if !sh.RefreshNow() || sh.BlockedIP("198.51.100.77") {
			t.Errorf("allowUnsigned=%v: a signed empty object is a document", allowUnsigned)
		}
	}
}
