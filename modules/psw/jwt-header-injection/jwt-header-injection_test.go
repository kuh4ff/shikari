package jwtheader

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// fake JWT: header {"alg":"RS256","jku":"https://evil.example/keys.json","kid":"x-key-1"}.
const fakeJWT = "eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8vZXZpbC5leGFtcGxlL2tleXMuanNvbiIsImtpZCI6Ingta2V5LTEifQ.eyJzdWIiOiJ0d2luLWEiLCJzZWVkZWQiOnRydWV9.RkFLRS1TSUdOQVRVUkUtU0hJS0FSSS1UV0lO"

func TestDetectJWTHeader(t *testing.T) {
	if got := detectJWTHeader(fakeJWT); got != "jku=https://evil.example/keys.json" {
		t.Errorf("want jku reason, got %q", got)
	}
	// alg:none token with no jku/kid: no surface.
	plain := "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
	if got := detectJWTHeader(plain); got != "" {
		t.Errorf("want empty for plain token, got %q", got)
	}
	if got := detectJWTHeader("not-a-jwt"); got != "" {
		t.Errorf("want empty for garbage, got %q", got)
	}
}

func TestHunterRun(t *testing.T) {
	chunk := "const TOKEN = \"" + fakeJWT + "\";\n"
	clean := "console.log(\"clean\");\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(chunk))
	})
	mux.HandleFunc("/static/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(clean))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/static/app.js", URL: srv.URL + "/static/app.js"},
		{Method: "GET", Path: "/static/clean.js", URL: srv.URL + "/static/clean.js"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_jwt-header-injection" || cd.Severity != "Info" || cd.ID != "EV-PSW12-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
}
