// Batch 5 OAST-hunter tests (wire-all Phase 2): bxss gates +
// webhook-unchecked path via a local httptest collaborator, and
// the interactsh-server readiness gates. No live OAST URL is ever
// needed: the collaborator is an httptest server, and the
// interactsh path is covered by gate tests only (a real
// interactsh session needs the client binary + a server).
package external

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// b5OASTScope returns a scope with oast_url set to raw.
func b5OASTScope(raw string) *core.Scope {
	s := testScope()
	s.OASTURL = raw
	return s
}

func TestB5BXSSPayloadGate(t *testing.T) {
	s := b5OASTScope("https://oast.example.com/hook")
	_, st, _ := RunBXSS(nil, b5Inv("https://example.com/search?q=x"), s, false, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "--approve payloads") {
		t.Fatalf("bxss without approval must skip naming --approve payloads, got %+v", st)
	}
}

func TestB5BXSSNoOASTNeverInventsURL(t *testing.T) {
	_, st, _ := RunBXSS(nil, b5Inv("https://example.com/search?q=x"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "never invents") {
		t.Fatalf("bxss without an OAST URL must skip saying it never invents one, got %+v", st)
	}
}

func TestB5BXSSMissingBinary(t *testing.T) {
	neutraliseToolsEnv(t)
	s := b5OASTScope("https://oast.example.com/hook")
	_, st, _ := RunBXSS(nil, b5Inv("https://example.com/search?q=x"), s, true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "not installed") {
		t.Fatalf("bxss with a missing binary must skip with not-installed, got %+v", st)
	}
}

func TestB5BXSSNoParamURLs(t *testing.T) {
	s := b5OASTScope("https://oast.example.com/hook")
	// An endpoint with NO params at all (b5Inv defaults Params
	// to ["q"], which would be a param URL — build it by hand).
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://example.com/", Kind: "api"},
	}}
	_, st, _ := RunBXSS(nil, inv, s, true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "no in-scope param URLs") {
		t.Fatalf("bxss without param URLs must skip, got %+v", st)
	}
}

// TestB5BXSSWebhookUnchecked: the collaborator answers 500 on
// /oast-check/, so every callback is "unchecked" immediately (no
// 60s wait): 0 candidates, Unchecked set, injection still proven
// by the fake's capture. The collaborator is a local httptest
// server — oast.Valid allows a loopback collaborator for a
// non-loopback target.
func TestB5BXSSWebhookUnchecked(t *testing.T) {
	var checked []string
	collab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oast-check/") {
			checked = append(checked, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("no check endpoint here"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collab.Close()
	capture := b5FakeToolsDir(t, "", "bxss")
	s := b5OASTScope(collab.URL)
	outDir := t.TempDir()
	cands, st, skips := RunBXSS(nil, b5Inv("https://example.com/search?q=x"), s, true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("bxss webhook-unchecked run skips = %v", skips)
	}
	if len(cands) != 0 || !st.Unchecked || st.Injected != 1 {
		t.Fatalf("bxss webhook-unchecked run cands=%d unchecked=%v injected=%d (stats=%+v)", len(cands), st.Unchecked, st.Injected, st)
	}
	if len(checked) == 0 || !strings.Contains(checked[0], "/oast-check/shikari-") {
		t.Fatalf("bxss must poll oast.Check with the token, got %v", checked)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-a") || !strings.Contains(cap, "-t") || !strings.Contains(cap, "-p") {
		t.Fatalf("bxss argv wrong (want v2 -a -t -p <script>): %q", cap)
	}
	if !strings.Contains(cap, "/oast/shikari-") {
		t.Fatalf("bxss payload must carry the /oast/<token> marker:\n%s", cap)
	}
	if _, err := os.Stat(filepath.Join(outDir, "bxss.json")); err != nil {
		t.Fatalf("bxss.json not written: %v", err)
	}
}

// TestB5BXSSWebhookHit: the collaborator answers {"hit": true},
// so the callback lands and a tools_bxss candidate is emitted.
func TestB5BXSSWebhookHit(t *testing.T) {
	collab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oast-check/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hit": true}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collab.Close()
	b5FakeToolsDir(t, "", "bxss")
	s := b5OASTScope(collab.URL)
	cands, st, _ := RunBXSS(nil, b5Inv("https://example.com/search?q=x"), s, true, t.TempDir(), nil)
	if len(cands) != 1 || st.Callbacks != 1 {
		t.Fatalf("bxss webhook-hit run cands=%d callbacks=%d, want 1/1 (stats=%+v)", len(cands), st.Callbacks, st)
	}
	if cands[0].Module != "tools_bxss" || cands[0].CWE != "CWE-79" || cands[0].Confidence != "Low" {
		t.Fatalf("bxss candidate = %+v", cands[0])
	}
	if !strings.Contains(cands[0].Proof, "param=q") || !strings.Contains(cands[0].Proof, "callback observed") {
		t.Fatalf("bxss candidate proof must carry param + callback evidence: %s", cands[0].Proof)
	}
}

func TestB5ReconfirmBXSSNoOAST(t *testing.T) {
	cd := core.Candidate{ID: "EV-BXSS-001", Module: "tools_bxss", URL: "https://example.com/search?q=x", Proof: "bxss:abc param=q | blind XSS callback observed"}
	ok, reason := ReconfirmBXSS(testScope(), cd)
	if ok || !strings.Contains(reason, "needs an OAST URL") {
		t.Fatalf("bxss re-confirm without OAST must reject naming the missing URL, got ok=%v reason=%q", ok, reason)
	}
}

func TestB5ReconfirmBXSSMissingBinary(t *testing.T) {
	neutraliseToolsEnv(t)
	s := b5OASTScope("https://oast.example.com/hook")
	cd := core.Candidate{ID: "EV-BXSS-001", Module: "tools_bxss", URL: "https://example.com/search?q=x", Proof: "bxss:abc param=q | blind XSS callback observed"}
	ok, reason := ReconfirmBXSS(s, cd)
	if ok || !strings.Contains(reason, "not installed") {
		t.Fatalf("bxss re-confirm with a missing binary must reject naming it, got ok=%v reason=%q", ok, reason)
	}
}

// --- interactsh-server readiness ---

func TestB5InteractshServerNotEnabled(t *testing.T) {
	t.Setenv("SHIKARI_OAST_SELFHOST", "")
	_, skips := RunInteractshServer(nil, b5OASTScope("https://oast.pro"), t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "SHIKARI_OAST_SELFHOST=1") {
		t.Fatalf("interactsh-server without the self-host flag must skip naming it, got %v", skips)
	}
}

func TestB5InteractshServerNoOAST(t *testing.T) {
	t.Setenv("SHIKARI_OAST_SELFHOST", "1")
	_, skips := RunInteractshServer(nil, testScope(), t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "no OAST URL") {
		t.Fatalf("interactsh-server without an OAST URL must skip, got %v", skips)
	}
}

func TestB5InteractshServerWrongKind(t *testing.T) {
	t.Setenv("SHIKARI_OAST_SELFHOST", "1")
	_, skips := RunInteractshServer(nil, b5OASTScope("https://oast.example.com/hook"), t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "not an interactsh server URL") {
		t.Fatalf("interactsh-server with a webhook OAST URL must skip naming the kind, got %v", skips)
	}
}

func TestB5InteractshServerUnreachableRecordsCommand(t *testing.T) {
	// An interactsh OAST URL against a dead server: unreachable,
	// but the VPS start command is still recorded in the summary
	// — the operator needs it, and the runner never starts a
	// local server.
	t.Setenv("SHIKARI_OAST_SELFHOST", "1")
	t.Setenv(InteractshForceEnv, "1") // own domain, not public oast.pro
	outDir := t.TempDir()
	st, _ := RunInteractshServer(nil, b5OASTScope("https://oast.example.com"), outDir, nil) // phase374 B5: oast.pro is public, never labelled self-hosted
	if st.Reachable {
		t.Fatalf("dead interactsh server must not report reachable: %+v", st)
	}
	if !strings.Contains(st.StartCommand, "interactsh-server -domain") {
		t.Fatalf("summary must record the VPS start command, got %q", st.StartCommand)
	}
	if _, err := os.Stat(filepath.Join(outDir, "interactsh-server.json")); err != nil {
		t.Fatalf("interactsh-server.json not written: %v", err)
	}
}
