// Batch 5 xsser tests (wire-all Phase 2): verdict parser, gates,
// fake-binary detection + --auto exploit runs (Linux only —
// xsser resolves through WSL on Windows), and a live localhost
// detection test.
package external

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestB5XsserVerdict(t *testing.T) {
	pos, neg, err := xsserVerdict("scan done\nXSS found in parameter q\n")
	if err != nil || !pos || neg {
		t.Fatalf("xsser positive = %v/%v err=%v", pos, neg, err)
	}
	pos, neg, err = xsserVerdict("parameter q is vulnerable to XSS\n")
	if err != nil || !pos {
		t.Fatalf("xsser vulnerable = %v err=%v", pos, err)
	}
	pos, neg, err = xsserVerdict("No XSS found in parameter q\n")
	if err != nil || pos || !neg {
		t.Fatalf("xsser negative = %v/%v err=%v", pos, neg, err)
	}
	pos, neg, err = xsserVerdict("target not vulnerable\n")
	if err != nil || pos || !neg {
		t.Fatalf("xsser not-vulnerable = %v/%v err=%v", pos, neg, err)
	}
	if _, _, err := xsserVerdict("banner only, no verdict\n"); err == nil {
		t.Fatalf("xsser output without a verdict must error")
	}
}

func TestB5XsserPayloadGate(t *testing.T) {
	_, st, _ := RunXsser(nil, b5Inv("https://example.com/search?q=x"), testScope(), false, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "--approve payloads") {
		t.Fatalf("xsser without approval must skip naming --approve payloads, got %+v", st)
	}
}

func TestB5XsserMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "xsser")
	_, st, _ := RunXsser(nil, b5Inv("https://example.com/search?q=x"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "xsser:") {
		t.Fatalf("missing xsser must skip, got %+v", st)
	}
}

func TestB5XsserFakeBinary(t *testing.T) {
	b5SkipLinuxFake(t)
	capture := b5FakeToolsDir(t, "XSS found in parameter q\n", "xsser")
	outDir := t.TempDir()
	cands, st, skips := RunXsser(nil, b5Inv("https://example.com/search?q=x"), testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("xsser fake run skips = %v", skips)
	}
	if len(cands) != 1 || cands[0].Module != "tools_xsser" || cands[0].CWE != "CWE-79" {
		t.Fatalf("xsser fake run cands=%v stats=%+v", cands, st)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-u https://example.com/search?q=XSS") {
		t.Fatalf("xsser argv wrong (want -u <url with XSS marker>):\n%s", cap)
	}
	if strings.Contains(cap, "--auto") {
		t.Fatalf("xsser detection must NOT pass --auto:\n%s", cap)
	}
	if _, err := os.Stat(filepath.Join(outDir, "xsser.json")); err != nil {
		t.Fatalf("xsser.json not written: %v", err)
	}
}

// Live: a reflecting server must yield an xsser candidate when
// the binary exists (WSL path on the laptop — hostScope pattern).
func TestB5XsserLiveLocalhost(t *testing.T) {
	if _, skip := resolveLinuxTool("xsser"); skip != "" {
		t.Skip("xsser not installed: " + skip)
	}
	scope := hostScope(t)
	base := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>you searched for %s</body></html>", r.URL.Query().Get("q"))
	}))
	inv := discovery.Inventory{Target: scope.Target, Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: base + "/search?q=test", Params: []string{"q"}, Kind: "api"},
	}}
	cands, st, _ := RunXsser(nil, inv, scope, true, t.TempDir(), nil)
	if st.Skipped && strings.Contains(st.Reason, "failed") {
		t.Fatalf("live xsser failed: %s", st.Reason)
	}
	if len(cands) != 1 {
		t.Fatalf("live xsser cands=%d, want 1 (stats=%+v)", len(cands), st)
	}
}

// --- --auto exploit mode ---

func b5H16Cand() core.Candidate {
	return core.Candidate{
		ID: "EV-H16-001", Module: "h16_payload",
		Title: "Reflected input", URL: "https://example.com/search?q=[PAYLOAD]",
		Severity: "Medium", Confidence: "Low", OWASP: "A03", CWE: "CWE-79",
		Proof: "magic:xss sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef param=q | reflected at body offset 42",
	}
}

func TestB5XsserExploitGate(t *testing.T) {
	cands := []core.Candidate{b5H16Cand()}
	st, skips := ConfirmXSSWithXsser(nil, testScope(), cands, false, t.TempDir())
	if !st.SkippedAll || len(skips) == 0 || !strings.Contains(skips[0], "--approve xsser-exploit") {
		t.Fatalf("xsser --auto without approval must skip naming the gate, got %+v skips=%v", st, skips)
	}
	if strings.Contains(cands[0].Proof, "xsser --auto") {
		t.Fatalf("gated-off exploit run must not touch the candidate: %s", cands[0].Proof)
	}
}

func TestB5XsserExploitFakeBinary(t *testing.T) {
	b5SkipLinuxFake(t)
	capture := b5FakeToolsDir(t, "XSS found in parameter q\nExploitation module executed\n", "xsser")
	cands := []core.Candidate{b5H16Cand()}
	st, skips := ConfirmXSSWithXsser(nil, testScope(), cands, true, t.TempDir())
	if len(skips) != 0 {
		t.Fatalf("xsser --auto fake run skips = %v", skips)
	}
	if st.Confirmed != 1 || st.Checked != 1 {
		t.Fatalf("xsser --auto fake run confirmed=%d checked=%d, want 1/1", st.Confirmed, st.Checked)
	}
	if !strings.Contains(cands[0].Proof, "xsser --auto: exploitation module confirmed XSS") {
		t.Fatalf("xsser --auto positive must annotate: %s", cands[0].Proof)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-u https://example.com/search?q=XSS") || !strings.Contains(cap, "--auto") {
		t.Fatalf("xsser --auto argv wrong (want -u <url> --auto):\n%s", cap)
	}
}

func TestB5XsserExploitNegativeNeverVetoes(t *testing.T) {
	b5SkipLinuxFake(t)
	b5FakeToolsDir(t, "No XSS found in parameter q\n", "xsser")
	cands := []core.Candidate{b5H16Cand()}
	st, _ := ConfirmXSSWithXsser(nil, testScope(), cands, true, t.TempDir())
	if st.Confirmed != 0 || st.Checked != 1 {
		t.Fatalf("xsser --auto negative run confirmed=%d checked=%d, want 0/1", st.Confirmed, st.Checked)
	}
	if !strings.Contains(cands[0].Proof, "xsser --auto: no exploitation (candidate unchanged)") {
		t.Fatalf("xsser --auto negative must annotate without removing: %s", cands[0].Proof)
	}
}

func TestB5XsserExploitNoPlaceholderSkips(t *testing.T) {
	b5SkipLinuxFake(t)
	b5FakeToolsDir(t, "XSS found\n", "xsser")
	cd := b5H16Cand()
	cd.Module = "post_h16_payload"
	cd.URL = "https://example.com/login"
	cands := []core.Candidate{cd}
	st, _ := ConfirmXSSWithXsser(nil, testScope(), cands, true, t.TempDir())
	if st.Checked != 0 || st.SkippedN != 1 {
		t.Fatalf("xsser --auto without a placeholder checked=%d skipped=%d, want 0/1", st.Checked, st.SkippedN)
	}
	if !strings.Contains(strings.Join(st.Details, " "), "no [PAYLOAD] placeholder") {
		t.Fatalf("xsser --auto skip must name the missing placeholder: %v", st.Details)
	}
}

func TestB5XsserExploitIgnoresOtherModules(t *testing.T) {
	b5SkipLinuxFake(t)
	b5FakeToolsDir(t, "XSS found\n", "xsser")
	cands := []core.Candidate{b5SqliCand()}
	st, _ := ConfirmXSSWithXsser(nil, testScope(), cands, true, t.TempDir())
	if st.Checked != 0 {
		t.Fatalf("xsser --auto must ignore non-h16 candidates, checked=%d", st.Checked)
	}
}
