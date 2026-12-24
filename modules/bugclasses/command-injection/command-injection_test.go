package cmdinj

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectShellError(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit sh error", "sh: SHIKARI-MARKER: command not found", "run a command", true},
		{"hit syntax error", "syntax error near unexpected token", "run a command", true},
		{"miss no signature", "result: SHIKARI-MARKER", "run a command", false},
		{"baseline contains signature", "sh: x: command not found", "sh: y: command not found", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectShellError(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestIsCmdParam(t *testing.T) {
	for _, p := range []string{"cmd", "exec", "run", "shell", "command", "CMD"} {
		if !isCmdParam(p) {
			t.Errorf("want %q to count as a command param", p)
		}
	}
	for _, p := range []string{"q", "search", "commander", "executes"} {
		if isCmdParam(p) {
			t.Errorf("want %q not to count as a command param", p)
		}
	}
}

func TestScanJSForShellSinks(t *testing.T) {
	if got := scanJSForShellSinks(`const cp = require("child_process"); cp.execSync(cmd);`); len(got) == 0 {
		t.Fatal("want shell sinks found in child_process/execSync code")
	}
	if got := scanJSForShellSinks(`const x = 1; el.innerHTML = y;`); len(got) != 0 {
		t.Fatalf("want no sinks in plain code, got %v", got)
	}
}

func TestHunterRun(t *testing.T) {
	// Batch13: error-diff probe is payload-gated.
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/run", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cmd") == "SHIKARI-MARKER" {
			_, _ = w.Write([]byte("sh: SHIKARI-MARKER: command not found"))
			return
		}
		_, _ = w.Write([]byte("run a command"))
	})
	// Clean route: no command-like param, never a shell signature.
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/run", URL: srv.URL + "/api/run", Params: []string{"cmd"}},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_command-injection" || cd.Severity != "Info" || cd.CWE != "CWE-78" {
		t.Fatalf("want bc_command-injection/Info/CWE-78, got %+v", cd)
	}
	if cd.ID != "EV-BC09-001" {
		t.Fatalf("want ID EV-BC09-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/api/run?") {
		t.Fatalf("want hit on /api/run, got URL %q", cd.URL)
	}
	// Identify mode: Reconfirm never re-probes.
	if ok, msg := (Hunter{}).Reconfirm(c, cd); ok || msg != "identification only — no re-probe" {
		t.Fatalf("want reconfirm (false, identification only — no re-probe), got (%v, %q)", ok, msg)
	}
	m := Hunter{}.Meta()
	if m.ID != "BC09" || m.Slug != "command-injection" || m.Mode != "identify" {
		t.Fatalf("bad meta: %+v", m)
	}
}

func TestHunterRunNameOnlyPoint(t *testing.T) {
	// A cmd-named param with no error signature is still an Info
	// identification point — never more than Info.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/run", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/run", URL: srv.URL + "/api/run", Params: []string{"cmd"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 || got[0].Severity != "Info" {
		t.Fatalf("want 1 Info candidate for a name-only point, got %+v", got)
	}
}
