package detect

// Wiring gap 1 (2026-12-18): bc_/psw_ module mapping onto
// registry classes + the hunter-probe row, and TimingGuard in
// the production probeTiming path (slow-server control must
// refuse what the old baseline-vs-mutant TimingVerdict alone
// would have called a candidate).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassForModuleBcPswWiring(t *testing.T) {
	for mod, want := range map[string]string{
		"bc_virtual-hosts":          "hunter-probe",
		"bc_cors-misconfiguration":  "hunter-probe",
		"bc_xxe-injection":          "xxe",
		"bc_ldap-injection":         "injection-other",
		"bc_csv-injection":          "injection-other",
		"bc_brute-force-rate-limit": "rate-limit",
		"bc_api-key-leaks":          "secret-exposure",
		"psw_sql-injection-blind":   "sqli",
		"psw_web-cache-poisoning":   "cache-poison",
		"psw_oauth-redirect-uri":    "open-redirect",
		"psw_graphql-csrf":          "graphql",
		"psw_ssti-variants":         "hunter-probe",
		"h13_payload":               "cache-poison",
		"post_h14_payload":          "injection-other",
		"tools_futurething":         "unknown",
	} {
		if got := ClassForModule(mod); got != want {
			t.Errorf("ClassForModule(%q)=%q want %q", mod, got, want)
		}
	}
	// hunter-probe confirms only with baseline + control + two
	// distinct evidence refs, like every other class.
	good := RegistryInput{Module: "bc_virtual-hosts",
		Signals:      []Signal{SignalDifferential, SignalLiveReprobe},
		EvidenceRefs: []string{"hunt:EV-1", "reconfirm:bc:abc123"},
		Control:      ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}
	if v := EvaluateRegistry(good); v.Verdict != "confirmed" {
		t.Fatalf("hunter-probe TP must confirm: %+v", v)
	}
	good.Baseline = nil
	if v := EvaluateRegistry(good); v.Verdict == "confirmed" {
		t.Fatalf("hunter-probe without baseline calibration must not confirm: %+v", v)
	}
}

// Slow-server fixture: EVERY request is slow (2.2s), including
// the SLEEP(0) control and the benign baseline marker would be
// fast only if... baseline marker value carries no SLEEP, so to
// model a uniformly slow server the fixture delays any value
// containing SLEEP (both SLEEP(5) payload and SLEEP(0) control)
// and the baseline stays fast. Old TimingVerdict (baseline vs
// mutant) calls this a candidate; TimingGuard must refuse
// because the control is as slow as the payload.
func TestProbeTimingGuardRefusesSlowControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "SLEEP") {
			time.Sleep(2200 * time.Millisecond)
		}
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	d := testDetector(t, srv, true)
	pt := pointFor(srv)
	st, verdict, _, err := d.probeTiming(pt, "GET")
	if err != nil {
		t.Fatalf("probeTiming error: %v", err)
	}
	if verdict == "candidate" {
		t.Fatalf("slow control (SLEEP(0) as slow as SLEEP(5)) must refuse via TimingGuard, got candidate (stats %+v)", st)
	}
	if st == nil || len(st.Control) < TimingMinSamples {
		t.Fatalf("probeTiming must collect >=%d control samples, stats %+v", TimingMinSamples, st)
	}
}
