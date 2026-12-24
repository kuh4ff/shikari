package detect

import (
	"strings"
	"testing"
	"time"
)

// Lab FP/FN proof for the two-signal registry (lane C).
// FP cases MUST NOT confirm; FN/TP cases MUST confirm, so the gate
// is proven neither a rubber stamp nor a brick wall.

func shape(status, size, words, lines int, hash string) *ResponseShape {
	return &ResponseShape{Status: status, Size: size, Words: words, Lines: lines, Hash: hash}
}

var (
	calibration = shape(200, 4096, 300, 40, "aaaa1111") // catch-all / SPA shell
	realHit     = shape(200, 1200, 80, 12, "bbbb2222")  // genuinely different page
)

func TestRegistryLabFalsePositivesNeverConfirm(t *testing.T) {
	cases := []struct {
		name string
		in   RegistryInput
	}{
		{"generic 200 wpscan-style", RegistryInput{Module: "tools_wpscan", Signals: []Signal{SignalGeneric200}, EvidenceRefs: []string{"r1"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"ai draft two invented signals", RegistryInput{Module: "ai_draft", Signals: []Signal{SignalReflection, SignalRender}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"unknown module reflection+render", RegistryInput{Module: "tools_futurething", Signals: []Signal{SignalReflection, SignalRender}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"hunter note h42", RegistryInput{Module: "h42_note", Signals: []Signal{SignalReflection, SignalDifferential}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"xss reflection only (dalfox R)", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"xss encoded reflection control fires", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"a", "b"}, Control: ControlFail, Baseline: calibration, Hit: realHit}},
		{"xss same response twice", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"same", "same"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"xss no evidence refs", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"xss control pending", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"a", "b"}, Control: ControlPending, Baseline: calibration, Hit: realHit}},
		{"xss no baseline calibration", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"xss hit is SPA shell", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: shape(200, 4100, 301, 40, "cccc3333")}},
		{"blind fetch-only callback", RegistryInput{Module: "tools_bxss", Signals: []Signal{SignalOASTCallback}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"sqli substring error only", RegistryInput{Module: "inj_sqli", Signals: []Signal{SignalErrorOracle}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"ssrf callback no fresh-token reprobe", RegistryInput{Module: "h07_ssrf", Signals: []Signal{SignalOASTCallback}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"idor one-account variation", RegistryInput{Module: "a01_access", Signals: []Signal{SignalBOLA}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"idor control also reads (public)", RegistryInput{Module: "a01_access", Signals: []Signal{SignalBOLA, SignalIdentitySentinel}, EvidenceRefs: []string{"a", "b"}, Control: ControlFail}},
		{"cache own-request only", RegistryInput{Module: "h13_cache", Signals: []Signal{SignalCachePersistence}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"xxe reflection alone", RegistryInput{Class: "xxe", Signals: []Signal{SignalReflection}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"redirect no consequence/policy", RegistryInput{Class: "open-redirect", Signals: []Signal{SignalExternalRedirect, SignalConsequence}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"rate-limit policy excluded", RegistryInput{Class: "rate-limit", Signals: []Signal{SignalDifferential}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"nuclei matcher no live reprobe", RegistryInput{Module: "tools_nuclei", Signals: []Signal{SignalMatcherPair}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"nuclei catch-all hit", RegistryInput{Module: "tools_nuclei", Signals: []Signal{SignalMatcherPair, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: shape(200, 4090, 299, 41, "dddd4444")}},
		{"ffuf soft-404 shape", RegistryInput{Class: "content-discovery", Signals: []Signal{SignalShapeAnomaly, SignalContentMarker}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: shape(200, 4096, 300, 40, "aaaa1111")}},
		{"banner alone", RegistryInput{Class: "version-banner", Signals: []Signal{SignalVersionBanner}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"secret pattern public key class", RegistryInput{Module: "tools_trufflehog", Signals: []Signal{SignalContentMarker}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"graphql substring only", RegistryInput{Class: "graphql", Signals: []Signal{SignalSchemaArtefact}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"credential bare row", RegistryInput{Module: "tools_john", Signals: []Signal{SignalLiveReprobe}, EvidenceRefs: []string{"a"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"recorded summary reread", RegistryInput{Module: "tools_s3scanner", Signals: []Signal{SignalRecordedSummary, SignalRecordedSummary}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"invented signal pair", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, Signal("ai-says-yes")}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"unregistered class", RegistryInput{Class: "made-up-class", Signals: []Signal{SignalReflection, SignalRender}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
	}
	for _, tc := range cases {
		v := EvaluateRegistry(tc.in)
		if v.Verdict == "confirmed" {
			t.Errorf("FP %q CONFIRMED (class %s): %s", tc.name, v.Class, v.Reason)
		}
		if v.Reason == "" {
			t.Errorf("FP %q: empty reason", tc.name)
		}
	}
	t.Logf("FP lab: %d distinct FP cases, 0 confirmed", len(cases))
}

func TestRegistryLabTruePositivesConfirm(t *testing.T) {
	cases := []struct {
		name string
		in   RegistryInput
	}{
		{"xss reflection+executable", RegistryInput{Module: "tools_dalfox", Signals: []Signal{SignalReflection, SignalExecutableContext}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"blind callback+js beacon", RegistryInput{Module: "tools_bxss", Signals: []Signal{SignalOASTCallback, SignalJSBeacon}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"sqli boolean+error", RegistryInput{Module: "inj_sqli", Signals: []Signal{SignalBooleanPair, SignalErrorOracle}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"ssrf callback+fresh-token reprobe", RegistryInput{Module: "h07_ssrf", Signals: []Signal{SignalOASTCallback, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"idor bola+sentinel", RegistryInput{Module: "a01_access", Signals: []Signal{SignalBOLA, SignalIdentitySentinel}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"cache persistence+second requester", RegistryInput{Module: "h13_cache", Signals: []Signal{SignalCachePersistence, SignalSecondRequester}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"xxe reflection+oast", RegistryInput{Class: "xxe", Signals: []Signal{SignalReflection, SignalOASTCallback}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"redirect+consequence+policy", RegistryInput{Class: "open-redirect", Signals: []Signal{SignalExternalRedirect, SignalConsequence}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", PolicyOK: true}},
		{"nuclei matcher+live reprobe", RegistryInput{Module: "tools_nuclei", Signals: []Signal{SignalMatcherPair, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"ffuf shape+marker", RegistryInput{Class: "content-discovery", Signals: []Signal{SignalShapeAnomaly, SignalContentMarker}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"banner+behaviour probe", RegistryInput{Class: "version-banner", Signals: []Signal{SignalVersionBanner, SignalBehaviourProbe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"secret marker+privileged", RegistryInput{Module: "tools_trufflehog", Signals: []Signal{SignalContentMarker, SignalPrivilegedSecret}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"graphql schema+field auth diff", RegistryInput{Class: "graphql", Signals: []Signal{SignalSchemaArtefact, SignalFieldAuthDiff}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
		{"a05 header absence+live reprobe", RegistryInput{Module: "a05_config", Signals: []Signal{SignalHeaderAbsence, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"credential marker+live reprobe", RegistryInput{Module: "tools_john", Signals: []Signal{SignalEvidenceMarker, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"recorded+live reprobe", RegistryInput{Module: "tools_s3scanner", Signals: []Signal{SignalRecordedSummary, SignalLiveReprobe}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control"}},
		{"auth bypass protected+second account", RegistryInput{Class: "auth-bypass", Signals: []Signal{SignalProtectedAction, SignalSecondAccountReRead}, EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit}},
	}
	for _, tc := range cases {
		v := EvaluateRegistry(tc.in)
		if v.Verdict != "confirmed" {
			t.Errorf("FN %q NOT confirmed (class %s, signals %d/2): %s", tc.name, v.Class, v.SignalsPresent, v.Reason)
		}
		if v.SignalsPresent != 2 {
			t.Errorf("FN %q signals %d/2, want 2", tc.name, v.SignalsPresent)
		}
	}
	t.Logf("TP lab: %d distinct TP cases, all confirmed", len(cases))
}

func ms(vals ...int) []time.Duration {
	out := make([]time.Duration, len(vals))
	for i, v := range vals {
		out[i] = time.Duration(v) * time.Millisecond
	}
	return out
}

func TestTimingGuardLab(t *testing.T) {
	base := ms(100, 110, 105, 115, 108)
	ctrl := ms(102, 112, 107, 110, 109)
	// TP: real SLEEP-class delay on every payload sample.
	if ok, why := TimingGuard(base, ctrl, ms(5100, 5200, 5050, 5150, 5120)); !ok {
		t.Errorf("timing TP refused: %s", why)
	}
	fp := []struct {
		name                    string
		baseline, control, load []time.Duration
	}{
		{"one slow response", base, ctrl, ms(110, 105, 5200, 108, 112)},
		{"jitter only", base, ctrl, ms(300, 450, 280, 500, 350)},
		{"server slow control too", base, ms(4800, 5000, 4900, 5100, 4950), ms(5100, 5200, 5050, 5150, 5120)},
		{"too few samples", ms(100, 110), ctrl, ms(5100, 5200, 5050, 5150, 5120)},
		{"below absolute floor", ms(10, 11, 10, 12, 11), ms(10, 11, 12, 10, 11), ms(400, 420, 410, 430, 415)},
		{"overlapping IQR", ms(100, 900, 200, 1800, 300), ctrl, ms(2100, 2200, 2050, 2150, 2120)},
		{"control drifted", base, ms(400, 420, 410, 430, 415), ms(5100, 5200, 5050, 5150, 5120)},
	}
	for _, tc := range fp {
		if ok, why := TimingGuard(tc.baseline, tc.control, tc.load); ok {
			t.Errorf("timing FP %q passed guard: %s", tc.name, why)
		}
	}
	// Registry integration: sqli boolean + guarded timing confirms;
	// boolean + jitter timing does not.
	good := RegistryInput{Module: "inj_sqli", Signals: []Signal{SignalBooleanPair, SignalTiming},
		EvidenceRefs: []string{"a", "b"}, Control: ControlPass, ControlRef: "lab-measured-control", Baseline: calibration, Hit: realHit,
		Timing: &TimingSamples{Baseline: base, Control: ctrl, Payload: ms(5100, 5200, 5050, 5150, 5120)}}
	if v := EvaluateRegistry(good); v.Verdict != "confirmed" {
		t.Errorf("sqli boolean+timing TP not confirmed: %s", v.Reason)
	}
	good.Timing = &TimingSamples{Baseline: base, Control: ctrl, Payload: ms(110, 105, 5200, 108, 112)}
	if v := EvaluateRegistry(good); v.Verdict == "confirmed" {
		t.Errorf("sqli boolean+jitter timing CONFIRMED: %s", v.Reason)
	}
	good.Timing = nil
	if v := EvaluateRegistry(good); v.Verdict == "confirmed" {
		t.Errorf("sqli timing without samples CONFIRMED: %s", v.Reason)
	}
}

func TestBaselineShapeLab(t *testing.T) {
	shell := ShapeOf(200, "<html>app shell csrf_token=abc123def456 request-id: 550e8400-e29b-41d4-a716-446655440000 loading</html>")
	shell2 := ShapeOf(200, "<html>app shell csrf_token=zzz999yyy888 request-id: 660e8400-e29b-41d4-a716-446655440001 loading</html>")
	if !MatchesBaseline(shell2, shell) {
		t.Errorf("volatile-only diff must match baseline: %+v vs %+v", shell2, shell)
	}
	real := ShapeOf(200, "<html>admin users alice bob carol dave erin frank grace heidi ivan judy</html>")
	if MatchesBaseline(real, shell) {
		t.Errorf("real content page must not match shell baseline")
	}
	if MatchesBaseline(ShapeOf(403, "blocked"), shell) {
		t.Errorf("different status must not match baseline")
	}
}

func TestRegistryTableIntegrity(t *testing.T) {
	rows := Registry()
	seen := map[string]bool{}
	confirmable := 0
	for _, r := range rows {
		if seen[r.Class] {
			t.Errorf("duplicate class %q", r.Class)
		}
		seen[r.Class] = true
		if r.Control == "" {
			t.Errorf("class %q has no benign control", r.Class)
		}
		if r.Confirmable {
			confirmable++
			if r.Signal1 == "" || r.Signal2 == "" || r.Signal1 == r.Signal2 {
				t.Errorf("class %q signals %q/%q not two distinct", r.Class, r.Signal1, r.Signal2)
			}
			if !KnownSignal(r.Signal1) || !KnownSignal(r.Signal2) {
				t.Errorf("class %q uses unknown signal %q/%q", r.Class, r.Signal1, r.Signal2)
			}
		}
	}
	t.Logf("registry: %d distinct classes, %d confirmable, %d fail-closed", len(rows), confirmable, len(rows)-confirmable)
	// Module mapping spot checks incl. fail-closed defaults.
	for mod, want := range map[string]string{
		"tools_wpscan": "unknown", "tools_nikto": "unknown", "ai_draft": "ai-advisory",
		"h42_note": "hunter-note", "tools_dalfox": "xss-reflected", "bc_xss_reflected": "xss-reflected",
		"psw_sqli": "sqli", "tools_john": "credential-tool", "a05_config": "config-header",
	} {
		if got := ClassForModule(mod); got != want {
			t.Errorf("ClassForModule(%q)=%q want %q", mod, got, want)
		}
	}
	// Generic-band reason names the missing signal + control and
	// keeps the needs-review partition prefix.
	r := NeedsReviewReason("tools_wpscan")
	if !strings.HasPrefix(r, "needs-review: signal not reproduced") || !strings.Contains(r, "signal 1/2") {
		t.Errorf("NeedsReviewReason shape wrong: %s", r)
	}
	r = NeedsReviewReason("tools_nuclei")
	if !strings.Contains(r, "live-reprobe") || !strings.Contains(r, "catch-all") {
		t.Errorf("NeedsReviewReason must name signal-2 + control: %s", r)
	}
}
