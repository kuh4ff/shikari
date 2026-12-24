package apikeyleaks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestScanKeys(t *testing.T) {
	full := "sk-AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	cases := []struct {
		name string
		body string
		want int
	}{
		{"openai sk", `const t = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz012345";`, 1},
		{"aws key", `AKIAIOSFODNN7EXAMPLE2`, 0}, // placeholder-shaped, 20 chars but example prefix
		{"aws key real shape", `AKIAZZZZZZZZZZZZZZZZ`, 1},
		{"github pat", `token = "ghp_AbCdEfGhIjKlMnOpQrStUvWx";`, 1},
		{"slack token", `xoxb-123456789012-abcdefghij`, 1},
		{"short placeholder", `const k = "sk-test";`, 0},
		{"example key", `AKIAIOSFODNN7EXAMPLE`, 0},
		{"clean js", `function add(a,b){ return a+b; }`, 0},
		{"generic assignment", `apiKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"`, 1},
		{"redacted marker", `apiKey = "[KEY-REDACTED]"`, 1},
	}
	for _, tc := range cases {
		got := scanKeys(tc.body)
		if len(got) != tc.want {
			t.Errorf("%s: want %d hits, got %v", tc.name, tc.want, got)
		}
	}
	// Masked sample must never contain the full secret.
	hits := scanKeys(`const t = "` + full + `";`)
	if len(hits) != 1 || strings.Contains(hits[0].Sample, full) {
		t.Fatalf("sample must be masked, got %+v", hits)
	}
	if !strings.HasPrefix(hits[0].Sample, "sk... len=") || strings.Contains(hits[0].Sample, "2345") {
		t.Fatalf("sample must use first2+len+hash mask, got %q", hits[0].Sample)
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	full := "sk-AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("const token = \"" + full + "\";\n"))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("function add(a,b){ return a+b; }\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>hello</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %+v", cands)
	}
	cd := cands[0]
	if cd.Module != "bc_api-key-leaks" || cd.Severity != "Medium" {
		t.Fatalf("bad candidate %+v", cd)
	}
	if strings.Contains(cd.Proof, full) {
		t.Fatalf("proof must never contain the full key: %q", cd.Proof)
	}
	if !strings.Contains(cd.URL, "/app.js") {
		t.Fatalf("want hit on /app.js, got %q", cd.URL)
	}
	// Reconfirm: pattern still present.
	ok, _ := (Hunter{}).Reconfirm(c, cd)
	if !ok {
		t.Fatal("want reconfirm to reproduce")
	}
}
