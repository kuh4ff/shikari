package pack

import (
	"fmt"
	"strings"
	"testing"

	"shikari/core"
)

// Merge-lead 200-gate for ReconfirmSSTIDeep (2026-12-03): fix (c)
// gates the SSTI runner, but validate re-probes through
// ReconfirmSSTIDeep — a 403 Cloudflare page whose footer IP
// contains "49" would otherwise re-confirm the r8 false positives
// (EV-SSTI-012/016) through the exact/table paths. The baseline and
// the math probes must be live 200 content; the error-disclosure
// path keeps fix (c)'s 500 exception (baseline 200, probe 500 with
// the signature still confirms). Fixtures reuse sstiGateServer
// from the fix-(c) tests and sstiTestClient from the fix-(d) tests.

func ssti200GateMathProof() string {
	return deepProofRef("ssti", "<%= 1234*5678 %>", "q", "query", "engine=erb/ejs mode=math") +
		` | q (query) | erb/ejs engine: "<%= 1234*5678 %>" -> 7006652 and "<%= 1234*5679 %>" -> 7007886 (blind-confirmed). Confirm the template engine and the impact before reporting.`
}

func ssti200GateErrorProof() string {
	return deepProofRef("ssti", "{{1234*5678}}", "q", "query", "engine=jinja2/twig mode=error sig=jinja2") +
		` | q (query) | template error "jinja2" in the probe response, absent in the baseline. Error disclosure is not confirmed evaluation: confirm with a math probe before reporting.`
}

// TestReconfirmSSTIDeepNon200BaselineRejects: a 403 baseline whose
// Cloudflare footer contains "49" must not re-confirm (the r8
// EV-SSTI-012/016 class).
func TestReconfirmSSTIDeepNon200BaselineRejects(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	c := sstiTestClient()
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/blocked?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: ssti200GateMathProof()}
	if ok, reason := ReconfirmSSTIDeep(c, cd); ok {
		t.Fatalf("ReconfirmSSTIDeep(403 baseline) = true (%s), want false", reason)
	} else if !strings.Contains(reason, "not live 200") {
		t.Fatalf("ReconfirmSSTIDeep(403 baseline) = (false, %q), want a 'not live 200' reason", reason)
	}
}

// TestReconfirmSSTIDeepNon200ProbeRejects: a 200 baseline with 403
// probes carrying coincidental "49"/"56" must not re-confirm.
func TestReconfirmSSTIDeepNon200ProbeRejects(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	c := sstiTestClient()
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/probe403?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: ssti200GateMathProof()}
	if ok, reason := ReconfirmSSTIDeep(c, cd); ok {
		t.Fatalf("ReconfirmSSTIDeep(403 probe) = true (%s), want false", reason)
	} else if !strings.Contains(reason, "not live 200") {
		t.Fatalf("ReconfirmSSTIDeep(403 probe) = (false, %q), want a 'not live 200' reason", reason)
	}
}

// TestReconfirmSSTIDeepErrorModeStillFiresOn500: the error path
// keeps fix (c)'s exception — baseline 200, probe 500 naming the
// engine still confirms.
func TestReconfirmSSTIDeepErrorModeStillFiresOn500(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	c := sstiTestClient()
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/err500?q=%5BPAYLOAD%5D",
		Severity: "Low", Confidence: "Low", Proof: ssti200GateErrorProof()}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(error, 500 probe) = false (%s), want true", reason)
	}
}

// TestReconfirmSSTIExactNon200ProbeRejects: the exact-magic path
// (genuine {{7*7}} hash, as in r8 EV-SSTI-012/016) must also reject
// a 403 probe carrying coincidental "49" — without the gate,
// DetectSSTIMath would confirm on the Cloudflare footer IP.
func TestReconfirmSSTIExactNon200ProbeRejects(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := fmt.Sprintf("magic:ssti sha256:%s param=q", sha256Hex("{{7*7}}"))
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/probe403?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); ok {
		t.Fatalf("ReconfirmSSTIDeep(exact magic, 403 probe) = true (%s), want false", reason)
	} else if !strings.Contains(reason, "not live 200") {
		t.Fatalf("ReconfirmSSTIDeep(exact magic, 403 probe) = (false, %q), want a 'not live 200' reason", reason)
	}
}

// TestReconfirmSSTIDeepLive200StillConfirms: the gate must not
// over-reject a genuine 200 evaluation.
func TestReconfirmSSTIDeepLive200StillConfirms(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	c := sstiTestClient()
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/live?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: ssti200GateMathProof()}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(live 200) = false (%s), want true", reason)
	}
}
