package apikeyleaks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

// Classifier: privileged types confirm, public/test/browser/
// analytics/example/redacted never do. Synthetic values only.
func TestLaneCSecretClassifier(t *testing.T) {
	if !secretControlOK() {
		t.Fatal("public/test/example controls must classify non-privileged")
	}
	cases := []struct {
		pattern, value, context, want string
	}{
		{"stripe-secret", "sk_live_" + "AbCdEfGhIjKlMnOpQrStUv", "stripe", "privileged"},
		{"stripe-secret", "sk_test_" + "AbCdEfGhIjKlMnOpQrStUv", "stripe", "public-test"},
		{"stripe-secret", "pk_live_AbCdEfGhIjKlMnOpQrStUv", "stripe", "public-test"},
		{"google-api-key", "AIza" + strings.Repeat("D", 35), "maps", "public-test"},
		{"github-pat", "ghp_AbCdEfGhIjKlMnOpQrStUvWx", "token", "privileged"},
		{"private-key-block", "-----BEGIN PRIVATE KEY-----", "", "privileged"},
		{"generic-key-assignment", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "apiKey =", "unknown"},
		{"generic-key-assignment", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "client_secret =", "privileged"},
		{"redacted-key-assignment", "[KEY-REDACTED]", "apiKey", "unknown"},
	}
	for _, tc := range cases {
		if got, _ := classifySecret(tc.pattern, tc.value, tc.context); got != tc.want {
			t.Errorf("%s %s...: class %q, want %q", tc.pattern, tc.value[:6], got, tc.want)
		}
	}
}

func TestLaneCSecretReconfirmGate(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/priv.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("const k = \"sk_live_" + "AbCdEfGhIjKlMnOpQrStUvWx\";"))
	})
	mux.HandleFunc("/pub.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("const k = \"sk_test_" + "AbCdEfGhIjKlMnOpQrStUvWx\";"))
	})
	mux.HandleFunc("/redacted.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`apiKey = "[KEY-REDACTED]"`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t)
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/priv.js", true},
		{"/pub.js", false},
		{"/redacted.js", false},
	} {
		// Build the candidate the way Run would: pattern+sample.
		res, err := c.GetFull(srv.URL + tc.path)
		if err != nil || res == nil {
			t.Fatalf("fetch %s: %v", tc.path, err)
		}
		hits := scanKeys(res.Body)
		if len(hits) != 1 {
			t.Fatalf("%s: want 1 hit, got %+v", tc.path, hits)
		}
		cd := core.Candidate{URL: srv.URL + tc.path,
			Proof: "pattern: " + hits[0].Pattern + " at " + srv.URL + tc.path + "; sample: " + hits[0].Sample + "; class: " + hits[0].Class}
		ok, why := (Hunter{}).Reconfirm(c, cd)
		if ok != tc.want {
			t.Errorf("%s: reconfirm %v (%q), want %v", tc.path, ok, why, tc.want)
		}
		if ok && !strings.Contains(why, "control:") {
			t.Errorf("%s: confirm must name control: %q", tc.path, why)
		}
		if !ok && !strings.Contains(why, "info-advisory:") {
			t.Errorf("%s: non-privileged measured class must info-advisory demote (next2 triage), got %q", tc.path, why)
		}
		if strings.Contains(why, "AbCdEfGhIjKlMnOp") {
			t.Errorf("%s: raw value leaked into reason", tc.path)
		}
	}
}
