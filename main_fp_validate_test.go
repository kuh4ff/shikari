package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FP lane 2026-12-17: candidate vs confirmed in cmdValidate.
// A plain re-GET 200 must never confirm a module without a
// signal-reproducing reconfirm (tools_*, a01 one-account), an AI
// draft must never confirm, and a credential-tool row without its
// evidence marker must not confirm on module name alone. The a05
// header recheck (actual signal re-measured) still confirms, and a
// credential row WITH its sha256 evidence marker still confirms.
func TestValidateGeneric200NeverConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	cands := `[` +
		`{"id":"EV-FP-WP","module":"tools_wpscan","title":"wp vuln","url":"` + srv.URL + `/","severity":"Medium","confidence":"Medium","owasp":"A05","cwe":"CWE-1104","proof":"wpscan: plugin x vulnerable"},` +
		`{"id":"EV-FP-AI","module":"ai_draft","title":"AI draft: h01 on ` + srv.URL + `/ (ai_draft: true)","url":"` + srv.URL + `/","severity":"Low","confidence":"Low","owasp":"A01","cwe":"CWE-200","proof":"Advisory draft from the AI Planner. Not a finding."},` +
		`{"id":"EV-FP-A01","module":"a01_access","title":"One-account object variation: id variation returns a different object body (candidate, ownership unconfirmed)","url":"` + srv.URL + `/api/deal/124","severity":"High","confidence":"Low","owasp":"A01","cwe":"CWE-639","proof":"id variation returned a different body"},` +
		`{"id":"EV-FP-JOHN-BARE","module":"tools_john","title":"john cracked a staged hash","url":"` + srv.URL + `/","severity":"Medium","confidence":"Medium","owasp":"A07","cwe":"CWE-521","proof":"trust me"},` +
		`{"id":"EV-FP-JOHN-OK","module":"tools_john","title":"john cracked a staged hash (format Raw-MD5)","url":"` + srv.URL + `/crack","severity":"Medium","confidence":"Medium","owasp":"A07","cwe":"CWE-521","proof":"john: cracked staged hash sha256:abc123 format:Raw-MD5 | password value never recorded"},` +
		`{"id":"EV-FP-A05","module":"a05_config","title":"Missing security headers (candidate)","url":"` + srv.URL + `/headers","severity":"Low","confidence":"High","owasp":"A02","cwe":"CWE-693","proof":"Missing: Strict-Transport-Security, Content-Security-Policy."}` +
		`]`
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		cands)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	findings, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	for _, id := range []string{"EV-FP-WP", "EV-FP-AI", "EV-FP-A01", "EV-FP-JOHN-BARE"} {
		if strings.Contains(string(findings), id) {
			t.Fatalf("%s must never confirm on generic 200 / advisory / bare proof, findings=%s", id, findings)
		}
	}
	for _, id := range []string{"EV-FP-JOHN-OK", "EV-FP-A05"} {
		if !strings.Contains(string(findings), id) {
			t.Fatalf("%s has reproduced signal/evidence and must confirm, findings=%s", id, findings)
		}
	}
	// Generic-200 rows land needs-review (signal 1/2), not rejected,
	// not confirmed: candidate stays candidate, visibly.
	data, err := os.ReadFile(filepath.Join(dir, "needs-review.json"))
	if err != nil {
		t.Fatalf("needs-review.json: %v", err)
	}
	var nr []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(data, &nr); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range nr {
		seen[r.ID] = true
		if !strings.Contains(r.Reason, "signal not reproduced") {
			t.Fatalf("needs-review reason must name unreproduced signal: %+v", r)
		}
	}
	for _, id := range []string{"EV-FP-WP", "EV-FP-A01", "EV-FP-JOHN-BARE"} {
		if !seen[id] {
			t.Fatalf("%s must be needs-review, got %+v", id, nr)
		}
	}
	// AI draft is a hard reject with the advisory reason.
	rej := readRejected(t, dir)
	foundAI := false
	for _, r := range rej {
		if r.ID == "EV-FP-AI" && strings.Contains(r.Reason, "ai-draft advisory") {
			foundAI = true
		}
	}
	if !foundAI {
		t.Fatalf("ai_draft must be rejected as advisory, rejected=%+v", rej)
	}
}

// FP lane 2026-12-17: auto headline confirmed count never merges
// labelled candidates leaked into findings.json.
func TestCountConfirmedFindingsSplitsLabelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "findings.json")
	rows := `[{"id":"1","module":"a01_access","title":"real finding","url":"https://example.com/","severity":"High","confidence":"High","proof":"replay proved"},` +
		`{"id":"2","module":"h16_payload","title":"Reflected input (candidate)","url":"https://example.com/s","severity":"Medium","confidence":"Low","proof":"verbatim echo (candidate)"}]`
	if err := os.WriteFile(path, []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := countConfirmedFindings(path); got != 1 {
		t.Fatalf("countConfirmedFindings = %d, want 1 (labelled candidate demoted)", got)
	}
}
