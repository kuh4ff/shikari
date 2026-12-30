package main

// NEXT128 probe: validate must have a deadline, per-candidate
// progress, and incremental save. NEXT122 lab: validate ran
// 2630s with 11 log lines (44 min andhera), no
// --validate-timeout, and findings/rejected/needs-review
// written only at the end -- a 1200s timeout kill lost the
// whole first attempt. Verdicts must not change: deadline
// leftovers land needs-review named, never silently dropped
// and never rejected.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureStdout128(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(r)
		done <- string(data)
	}()
	ferr := fn()
	_ = w.Close()
	os.Stdout = old
	out := <-done
	_ = r.Close()
	return out, ferr
}

func TestNext128ValidateProgressAndIncrementalSave(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	incrementalSeen := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Candidate 2's re-probe: candidate 1's verdict must
		// already be on disk (incremental save), not held in
		// memory until the end of the loop.
		if data, err := os.ReadFile(filepath.Join(dir, "findings.json")); err == nil &&
			strings.Contains(string(data), "EV-N128-JOHN") {
			incrementalSeen = true
		}
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	cands := `[` +
		`{"id":"EV-N128-JOHN","module":"tools_john","title":"john cracked a staged hash","url":"` + srv.URL + `/crack","severity":"Medium","confidence":"Medium","owasp":"A07","cwe":"CWE-521","proof":"john: cracked staged hash sha256:abc123 format:Raw-MD5"},` +
		`{"id":"EV-N128-WP","module":"tools_wpscan","title":"wp vuln","url":"` + srv.URL + `/","severity":"Medium","confidence":"Medium","owasp":"A05","cwe":"CWE-1104","proof":"wpscan: plugin x vulnerable"},` +
		`{"id":"EV-N128-JOHN2","module":"tools_john","title":"john cracked a staged hash","url":"` + srv.URL + `/crack2","severity":"Medium","confidence":"Medium","owasp":"A07","cwe":"CWE-521","proof":"john: cracked staged hash sha256:def456 format:Raw-MD5"}` +
		`]`
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		cands)
	out, err := captureStdout128(t, func() error { return cmdValidate(nil) })
	if err != nil {
		t.Fatalf("cmdValidate: %v\n%s", err, out)
	}
	if !incrementalSeen {
		t.Errorf("findings.json did not carry candidate 1's verdict while candidate 2 was probing: no incremental save (timeout/Ctrl-C loses the run)")
	}
	for _, want := range []string{"[1/3]", "[2/3]", "[3/3]", "EV-N128-JOHN", "EV-N128-WP"} {
		if !strings.Contains(out, want) {
			t.Errorf("validate progress missing %q in stdout:\n%s", want, out)
		}
	}
	findings, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if !strings.Contains(string(findings), "EV-N128-JOHN") {
		t.Errorf("verdict changed: EV-N128-JOHN must confirm, findings=%s", findings)
	}
	// Incremental-save partition must not lose needs-review
	// rows decided before a later save (NEXT128 lab catch:
	// needs-review.json came back empty while progress lines
	// showed needs-review verdicts).
	nr, _ := os.ReadFile(filepath.Join(dir, "needs-review.json"))
	if !strings.Contains(string(nr), "EV-N128-WP") {
		t.Errorf("needs-review row lost across incremental saves: %s", nr)
	}
}

func TestNext128ValidateTimeoutNamedNeedsReview(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	cands := `[` +
		`{"id":"EV-N128-A05","module":"a05_config","title":"Missing security headers (candidate)","url":"` + srv.URL + `/headers","severity":"Low","confidence":"High","owasp":"A02","cwe":"CWE-693","proof":"Missing: Strict-Transport-Security, Content-Security-Policy."},` +
		`{"id":"EV-N128-WP2","module":"tools_wpscan","title":"wp vuln","url":"` + srv.URL + `/","severity":"Medium","confidence":"Medium","owasp":"A05","cwe":"CWE-1104","proof":"wpscan: plugin x vulnerable"}` +
		`]`
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		cands)
	// NEXT143 fix lane (band-verify H1/H6): deadline 1ns, 1ms
	// nahi. 1ms setup ki raftaar par nirbhar tha -- tez machine
	// (tmpfs TempDir, warm cache) par setup + pehla re-probe
	// 1ms ke andar khatm hokar candidate confirm kar deta tha
	// (verifier suite do baar RED, isi line par), dheemi par
	// PASS. 1ns par deadline loop tak hamesha guzar chuki hoti
	// hai (setup me file IO lazmi hai), isliye nateeja
	// deterministic hai. Maksad kamzor nahi, aur sakht hai:
	// deadline guzarne ke baad kuch re-measure nahi hota, dono
	// row needs-review deadline named ke saath.
	out, err := captureStdout128(t, func() error {
		return cmdValidate([]string{"--validate-timeout", "1ns"})
	})
	if err != nil {
		t.Fatalf("cmdValidate --validate-timeout 1ns: %v\n%s", err, out)
	}
	// Deadline already passed: nothing re-measured, both rows
	// needs-review with the deadline named, findings empty,
	// partial files still written.
	findings, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(findings), "EV-N128") {
		t.Errorf("deadline-expired validate confirmed a finding it never re-measured: %s", findings)
	}
	data, err := os.ReadFile(filepath.Join(dir, "needs-review.json"))
	if err != nil {
		t.Fatalf("needs-review.json missing after deadline: %v", err)
	}
	var nr []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(data, &nr); err != nil {
		t.Fatal(err)
	}
	if len(nr) != 2 {
		t.Fatalf("needs-review rows = %d, want both candidates named: %+v", len(nr), nr)
	}
	for _, r := range nr {
		if !strings.Contains(strings.ToLower(r.Reason), "deadline") {
			t.Errorf("needs-review reason must name the validate deadline: %+v", r)
		}
	}
	if !strings.Contains(out, "validate-timeout") && !strings.Contains(out, "deadline") {
		t.Errorf("stdout never named the validate deadline:\n%s", out)
	}
}
