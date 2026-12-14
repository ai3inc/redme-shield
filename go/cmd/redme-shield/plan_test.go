package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// planServer is the rule server, as far as doctor asks: one GET /v1/lists, answered with a made-up document.
type planServer struct {
	doc    string
	secret string
	sign   bool
	caps   string
}

func (p *planServer) RoundTrip(r *http.Request) (*http.Response, error) {
	p.caps = r.Header.Get("x-shield-caps")
	h := http.Header{"Date": []string{time.Now().UTC().Format(http.TimeFormat)}}
	if p.sign {
		sum := sha256.Sum256([]byte(p.doc))
		m := hmac.New(sha256.New, []byte(p.secret))
		m.Write([]byte("resp\n" + r.Header.Get("x-shield-nonce") + "\n200\n" + hex.EncodeToString(sum[:])))
		h.Set("X-Shield-Resp-Sig", hex.EncodeToString(m.Sum(nil)))
	}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(p.doc)), Request: r}, nil
}

func TestDoctorShowsThePlanAndThePolicySectionsOfASignedAnswer(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	const secret = "shs_ENV_SECRET_0123456789"
	t.Setenv("REDME_SHIELD_KEY_ID", "sk_demo-app_0123456789ab")
	t.Setenv("REDME_SHIELD_SECRET", secret)
	ask := func(doc string, sign bool) (string, [][2]string) {
		t.Helper()
		srv := &planServer{doc: doc, secret: secret, sign: sign}
		var out bytes.Buffer
		e := &env{out: &out, errw: &out, client: &http.Client{Transport: srv}, sleep: func(time.Duration) {}, now: time.Now, openBrowser: func(string) bool { return false }}
		if _, err := run(e, []string{"doctor", "--json"}, dir); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), secret) {
			t.Fatal("doctor printed the secret")
		}
		var rep struct {
			Checks []row `json:"checks"`
		}
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		rows := [][2]string{}
		for _, c := range rep.Checks {
			if c.Area == "plan" {
				rows = append(rows, [2]string{c.Level, c.Msg})
			}
		}
		return srv.caps, rows
	}
	until := time.Now().Unix() + 600
	fleet := func(plan, addr string) string {
		raw, _ := json.Marshal(map[string]any{"ip": []any{}, "ent": map[string]any{"plan": plan}, "policy": map[string]any{"rev": 3, "fleet": map[string]any{"q": []any{[]any{addr, until}}}}})
		return string(raw)
	}
	for _, c := range []struct {
		doc  string
		sign bool
		want [][2]string
	}{
		{fleet("pro", "45.1.2.3"), true, [][2]string{{"info", "Plan: pro. Policy sections received: fleet."}}},
		{fleet("ultra", "10.0.0.1"), true, [][2]string{{"warn", "Plan: ultra. Policy sections received: none. Not applied (failed a local check): fleet (private_address)."}}},
		{`{"ip":[],"ent":{"plan":"free"}}`, true, [][2]string{{"info", "Plan: free. Policy sections received: none."}}},
		{`{"ip":[],"ent":{"plan":"pro"},"policy":{"rev":3}}`, false, [][2]string{{"warn", "The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it."}}},
		{`{"ip":[],"cidr":[]}`, true, [][2]string{}},
	} {
		caps, rows := ask(c.doc, c.sign)
		if caps != "p2;fleet1;dlp1;maze1;chain1" {
			t.Errorf("capabilities %q", caps)
		}
		if len(rows) != len(c.want) || (len(rows) == 1 && rows[0] != c.want[0]) {
			t.Errorf("%s: rows %v, want %v", c.doc, rows, c.want)
		}
	}
}
