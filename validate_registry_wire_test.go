package main

// Wiring gap 1 (2026-12-18): EvaluateRegistry governs the
// bc_/psw_/payload/inj reconfirm branches + a05. These tests pin
// the adapter verdicts and the a05 HSTS-OR-CSP fix end to end
// through cmdValidate.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/detect"
)

func TestRegistryGateAdapterVerdicts(t *testing.T) {
	calibration := &detect.ResponseShape{Status: 404, Size: 120, Words: 10, Lines: 3, Hash: "aaaa1111"}
	cases := []struct {
		name    string
		cd      core.Candidate
		branch  string
		base    *detect.ResponseShape
		confirm bool
	}{
		{"bc hunter-probe with baseline", core.Candidate{ID: "EV-BC41-001", Module: "bc_virtual-hosts", Proof: "vhost diff param=host"}, "bc", calibration, true},
		{"bc hunter-probe no baseline", core.Candidate{ID: "EV-BC41-002", Module: "bc_virtual-hosts", Proof: "vhost diff param=host"}, "bc", nil, false},
		{"psw blind sqli with baseline", core.Candidate{ID: "EV-PSW01-001", Module: "psw_sql-injection-blind", Proof: "boolean pair param=id"}, "psw", calibration, true},
		{"psw oauth redirect policy-gated", core.Candidate{ID: "EV-PSW15-001", Module: "psw_oauth-redirect-uri", Proof: "redirect param=next"}, "psw", calibration, false},
		{"bc brute-force rate-limit policy-gated", core.Candidate{ID: "EV-BC03-001", Module: "bc_brute-force-rate-limit", Proof: "no lockout observed"}, "bc", calibration, false},
		{"inj sqli with baseline", core.Candidate{ID: "EV-INJ-001", Module: "inj_sqli", Proof: "param=id scenario=boolean"}, "inj_sqli", calibration, true},
		{"inj ldap with baseline", core.Candidate{ID: "EV-INJ-002", Module: "inj_ldap", Proof: "param=q scenario=error"}, "inj_ldap", calibration, true},
		{"payload h14 with baseline", core.Candidate{ID: "EV-PAY-001", Module: "h14_payload", Proof: "param=h effect=crlf"}, "payload", calibration, true},
		{"a05 config-header no baseline needed", core.Candidate{ID: "EV-A02-001", Module: "a05_config", Proof: "GET https://x/ -> HTTP 200. Missing: Strict-Transport-Security."}, "a05", nil, true},
		// Lane-C contracts: no-control hunters and pattern
		// persistence can never confirm on reconfirm alone.
		// Lane-C control hunters: reconfirm reason without a
		// measured-control marker fails closed at the gate.
		{"bc api-key no control marker", core.Candidate{ID: "EV-BC01-001", Module: "bc_api-key-leaks", Proof: "pattern: sk- sample: sk-t"}, "bc", calibration, false},
		{"bc cors no control marker", core.Candidate{ID: "EV-BC04-001", Module: "bc_cors-misconfiguration", Proof: "origin reflected with credentials"}, "bc", calibration, false},
		{"psw samesite no control marker", core.Candidate{ID: "EV-PSW07-001", Module: "psw_csrf-samesite-cookie", Proof: "session cookie no SameSite"}, "psw", calibration, false},
		{"bc ldap benign-probe tier confirms", core.Candidate{ID: "EV-BC28-001", Module: "bc_ldap-injection", Proof: "error signature param=q"}, "bc", calibration, true},
		{"candidate without proof has no signal-1", core.Candidate{ID: "EV-BC41-003", Module: "bc_virtual-hosts"}, "bc", calibration, false},
		{"nuclei re-match without matcher pair", core.Candidate{ID: "EV-NUC-001", Module: "tools_nuclei", Proof: "template: x | root: https://example.test"}, "tools_nuclei", calibration, false},
		{"nuclei matcher pair recorded", core.Candidate{ID: "EV-NUC-002", Module: "tools_nuclei", Proof: "template: x | root: https://example.test matchers=2"}, "tools_nuclei", calibration, true},
		{"trufflehog pattern persistence", core.Candidate{ID: "EV-TH-001", Module: "tools_trufflehog", Proof: "detector: x sha256:abc"}, "tools_secret", calibration, false},
		{"trufflehog JWT not privileged", core.Candidate{ID: "EV-TH-002", Module: "tools_trufflehog", Proof: "trufflehog:JWT sha256:abc file=http://x/app.js verified=false"}, "tools_secret", calibration, false},
		{"trufflehog Stripe privileged detector", core.Candidate{ID: "EV-TH-003", Module: "tools_trufflehog", Proof: "trufflehog:Stripe sha256:abc file=http://x/app.js verified=false"}, "tools_secret", calibration, true},
		{"trufflehog Google not privileged", core.Candidate{ID: "EV-TH-004", Module: "tools_trufflehog", Proof: "trufflehog:GoogleApiKey sha256:abc file=http://x/app.js verified=false"}, "tools_secret", calibration, false},
		{"dalfox h16 corroboration confirms", core.Candidate{ID: "EV-DAL-001", Module: "tools_dalfox", Proof: "reflection param=q"}, "tools_dalfox", calibration, true},
		{"dalfox verified alone needs review", core.Candidate{ID: "EV-DAL-002", Module: "tools_dalfox", Proof: "dalfox verified param=q"}, "tools_dalfox", calibration, false},
		{"xss stored scenario class", core.Candidate{ID: "EV-XSS-001", Module: "h16_payload", Proof: "param=name scenario=stored view=/profile"}, "xss_deep", calibration, true},
		{"xss blind scenario class", core.Candidate{ID: "EV-XSS-002", Module: "h16_payload", Proof: "param=name scenario=blind rung=executed"}, "xss_deep", calibration, true},
		{"xss dom scenario never confirms at gate", core.Candidate{ID: "EV-XSS-003", Module: "h16_payload", Proof: "param=name scenario=dom taint:proven"}, "xss_deep", calibration, false},
		{"h13 second-role contract", core.Candidate{ID: "EV-H13-001", Module: "h13_cache", Proof: "cache-control public + set-cookie"}, "h13_cache", calibration, true},
		{"h07 fresh-token contract", core.Candidate{ID: "EV-H07-001", Module: "h07_ssrf", Proof: "callback param=url"}, "h07_ssrf", calibration, true},
	}
	for _, tc := range cases {
		v := detect.EvaluateRegistry(registryInputForReconfirm(tc.cd, tc.branch, "reproduced", tc.base))
		if got := v.Verdict == "confirmed"; got != tc.confirm {
			t.Errorf("%s: verdict %q (reason %s), want confirm=%v", tc.name, v.Verdict, v.Reason, tc.confirm)
		}
	}
}

func TestA05StillMissingANDNotOR(t *testing.T) {
	headers := func(m map[string]string) func(string) string {
		return func(name string) string { return m[name] }
	}
	proofBoth := "GET https://x/ -> HTTP 200. Missing: Strict-Transport-Security, Content-Security-Policy. Headers alone..."
	// HSTS present, CSP absent: old OR logic confirmed; AND/named logic must not.
	if a05StillMissing(proofBoth, headers(map[string]string{"Strict-Transport-Security": "max-age=31536000"})) {
		t.Fatal("a05 must not confirm when a named header (HSTS) is present, even if CSP is absent")
	}
	if !a05StillMissing(proofBoth, headers(map[string]string{})) {
		t.Fatal("a05 must confirm when every named header is still absent")
	}
	// Candidate claiming only an Info header must not confirm on HSTS/CSP absence.
	proofInfo := "Missing: X-Frame-Options."
	if a05StillMissing(proofInfo, headers(map[string]string{"X-Frame-Options": "DENY"})) {
		t.Fatal("a05 must not confirm on headers the candidate never claimed")
	}
	// Unparseable proof: BOTH HSTS and CSP absent required.
	if a05StillMissing("no HSTS", headers(map[string]string{"Strict-Transport-Security": "max-age=1"})) {
		t.Fatal("a05 fallback must require HSTS AND CSP absent, not either")
	}
	if !a05StillMissing("no HSTS", headers(map[string]string{})) {
		t.Fatal("a05 fallback must confirm when both HSTS and CSP are absent")
	}
}

// End to end: a05 candidate claiming HSTS+CSP missing against a
// server that now sends HSTS (CSP still absent) must NOT confirm
// (the old HSTS-OR-CSP branch confirmed it).
func TestValidateA05OrFixEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	cands := `[{"id":"EV-A05-OR","module":"a05_config","title":"Missing security headers (candidate)","url":"` + srv.URL + `/headers","severity":"Low","confidence":"High","owasp":"A02","cwe":"CWE-693","proof":"Missing: Strict-Transport-Security, Content-Security-Policy."}]`
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		cands)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	findings, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(findings), "EV-A05-OR") {
		t.Fatalf("a05 HSTS-present/CSP-absent must not confirm (OR bug), findings=%s", findings)
	}
}

// Lane-C control hunters confirm at the gate only when the
// reconfirm reason names the measured control.
func TestRegistryGateLaneCControlMarker(t *testing.T) {
	calibration := &detect.ResponseShape{Status: 404, Size: 120, Words: 10, Lines: 3, Hash: "aaaa1111"}
	mods := []string{
		"bc_cors-misconfiguration", "bc_tabnabbing",
		"bc_insecure-source-code-management", "bc_insecure-management-interface",
		"bc_file-inclusion", "bc_api-key-leaks",
		"psw_csrf-samesite-cookie", "psw_information-disclosure",
	}
	for _, m := range mods {
		branch := "bc"
		if strings.HasPrefix(m, "psw_") {
			branch = "psw"
		}
		cd := core.Candidate{ID: "EV-LC-001", Module: m, Proof: "probe evidence"}
		v := detect.EvaluateRegistry(registryInputForReconfirm(cd, branch, "reproduced: signal; control: benign control measured", calibration))
		if v.Verdict != "confirmed" {
			t.Errorf("%s with control marker: verdict %q (%s), want confirmed", m, v.Verdict, v.Reason)
		}
		v = detect.EvaluateRegistry(registryInputForReconfirm(cd, branch, "reproduced: signal only", calibration))
		if v.Verdict == "confirmed" {
			t.Errorf("%s without control marker confirmed - gate must fail closed", m)
		}
	}
}

// B1: needs-review summary buckets derive from actual reasons.
func TestNeedsReviewBuckets(t *testing.T) {
	registry := "needs-review: registry gate needs-review - hunter-probe: signal 2/2, control pending - missing benign control (reconfirm reproduced its signal, but the two-signal registry contract is not met; manual review / policy qualification required)"
	unreachable := "needs-review: target unreachable / baseline fetch failed - not rejected; re-run validate when the target is up (dial tcp: connection refused)"
	signal := "needs-review: signal not reproduced - candidate URL carries an OTP value"
	policy := "needs-review: policy qualification required for open redirect"
	got := needsReviewBucketSummary([]string{registry, registry, registry, unreachable, signal, policy})
	want := "registry gate: control pending 3, target unreachable/baseline 1, signal not reproduced 1, policy qualification 1"
	if got != want {
		t.Fatalf("bucket summary = %q, want %q", got, want)
	}
	// Registry-only run must never print baseline-failed wording.
	got = needsReviewBucketSummary([]string{registry, registry})
	if got != "registry gate: control pending 2" || strings.Contains(got, "baseline") {
		t.Fatalf("registry-only summary = %q", got)
	}
	if got := needsReviewBucketSummary(nil); got != "none" {
		t.Fatalf("empty summary = %q", got)
	}
	// Wrap labels by bucket, not always unreachable.
	if w := needsReviewReasonWrap("signal not reproduced on re-probe"); !strings.HasPrefix(w, "needs-review: signal not reproduced") {
		t.Fatalf("signal wrap = %q", w)
	}
	if w := needsReviewReasonWrap("dial tcp 127.0.0.1: connection refused"); !strings.Contains(w, "target unreachable / baseline fetch failed") {
		t.Fatalf("unreachable wrap = %q", w)
	}
	if w := needsReviewReasonWrap("bugclass: needs-review: control failed - catch-all"); w != "needs-review: control failed - catch-all" {
		t.Fatalf("branch-prefixed wrap = %q", w)
	}
	if got := needsReviewBucketSummary([]string{"needs-review: pattern x classified unknown - not a privileged secret"}); got != "control/classification 1" {
		t.Fatalf("control bucket = %q", got)
	}
	if w := needsReviewReasonWrap(registry); w != registry {
		t.Fatalf("already-prefixed reason must pass through, got %q", w)
	}
}
