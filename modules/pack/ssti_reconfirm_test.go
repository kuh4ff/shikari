package pack

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Fix (d), 2026-12-03: validate could not regenerate the magic
// payloads the SSTI deep runner claimed in its proofs, so r8
// rejected 20 of 22 SSTI candidates as "magic payload unloadable"
// (only {{7*7}} resolves — it is the first generated payload).
// All fixtures run against local httptest servers (no twin, no
// network). The template strings below are inert math probes.

// sstiEvalBody evaluates one template-engine math probe the way a
// vulnerable template engine would: 7*7 -> 49, 7*8 -> 56. Any other
// value is echoed literally (a literal reflection is not
// evaluation) on a plain page that contains neither product.
func sstiEvalBody(v string) string {
	switch v {
	case "{{7*7}}":
		return "result 49"
	case "{{1234*5678}}", "${1234*5678}", "<%= 1234*5678 %>", "#{1234*5678}":
		return "result 7006652"
	case "{{1234*5679}}", "${1234*5679}", "<%= 1234*5679 %>", "#{1234*5679}":
		return "result 7007886"
	default:
		return "echo: " + v
	}
}

// sstiEvalServer evaluates every engine's math probes on /page
// (query param q) and /render (POST form field tpl). Baseline
// values get the plain page.
func sstiEvalServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sstiEvalBody(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sstiEvalBody(r.FormValue("tpl")))
	})
	return httptest.NewServer(mux)
}

// sstiErbOnlyServer evaluates ONLY the erb/ejs engine's probes and
// echoes everything else literally: it proves the engine token
// pins the replay (a jinja2 proof must not confirm here).
func sstiErbOnlyServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		switch v {
		case "<%= 1234*5678 %>":
			fmt.Fprint(w, "result 7006652")
		case "<%= 1234*5679 %>":
			fmt.Fprint(w, "result 7007886")
		default:
			fmt.Fprint(w, "echo: "+v)
		}
	})
	return httptest.NewServer(mux)
}

// sstiErrorServer discloses a template error for the jinja2 probe
// and answers everything else with the plain page.
func sstiErrorServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "{{1234*5678}}" {
			fmt.Fprint(w, "template error: jinja2 TemplateError undefined")
			return
		}
		fmt.Fprint(w, "page ok")
	}))
}

func sstiTestClient() *core.Client {
	return core.NewClient(gateTestScope())
}

// TestSSTIDeepProofCarriesRecipe is the hunt-side half of fix (d):
// a deep-runner candidate's proof must record the payload recipe
// (engine + mode tokens via deepProofRef), not the old bare
// "magic:ssti sha256:<direct-hash>" claim that only {{7*7}} can
// ever satisfy.
func TestSSTIDeepProofCarriesRecipe(t *testing.T) {
	proof := deepProofRef("ssti", "<%= 7*7 %>", "q", "query", "engine=erb/ejs mode=math")
	if !strings.HasPrefix(proof, "deep:ssti sha256:5d2f0fc8c232615bd869191641343b142c0401aceaa9ad34c7ae5d821abc49aa") {
		t.Fatalf("deepProofRef(erb) = %q — want deep:ssti with the direct hash", proof)
	}
	for _, want := range []string{"param=q", "kind=query", "engine=erb/ejs", "mode=math"} {
		if !strings.Contains(proof, want) {
			t.Errorf("proof %q lacks token %q", proof, want)
		}
	}
	// The one genuinely generated template keeps "magic:".
	lead := deepProofRef("ssti", "{{7*7}}", "q", "query", "engine=jinja2/twig mode=math")
	if !strings.HasPrefix(lead, "magic:ssti sha256:d095461aa3182fe4bc797f2d2ae51e5f45f06bd5313d26f5791b6a1c7e9d94b8") {
		t.Fatalf("deepProofRef({{7*7}}) = %q — want magic:ssti (it resolves)", lead)
	}
}

// TestSSTIRunnerEmitsRecipeProof runs the deep runner against an
// evaluating server and checks the emitted candidate carries the
// recipe tokens validate needs.
func TestSSTIRunnerEmitsRecipeProof(t *testing.T) {
	srv := sstiEvalServer()
	defer srv.Close()
	c := sstiTestClient()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/page?q=x", Params: []string{"q"}},
	}}
	cands, _, _ := RunSSTIDeepOpts(c, inv, gateTestScope(), true, core.RunOptions{})
	if len(cands) == 0 {
		t.Fatal("runner emitted no candidates against an evaluating server")
	}
	for _, cd := range cands {
		if !strings.Contains(cd.Proof, "engine=") || !strings.Contains(cd.Proof, "mode=") {
			t.Errorf("candidate %s proof %q lacks engine=/mode= recipe tokens", cd.ID, cd.Proof)
		}
		if !strings.Contains(cd.Proof, "kind=query") {
			t.Errorf("candidate %s proof %q lacks kind=query", cd.ID, cd.Proof)
		}
	}
}

// TestReconfirmSSTIDeepNewMathProof is the validate-side half of
// fix (d): a new-format erb math proof re-probes and confirms on
// an evaluating server.
func TestReconfirmSSTIDeepNewMathProof(t *testing.T) {
	srv := sstiErbOnlyServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := deepProofRef("ssti", "<%= 7*7 %>", "q", "query", "engine=erb/ejs mode=math") +
		` | q (query) | erb/ejs engine: "<%= 7*7 %>" -> 49 and "<%= 7*8 %>" -> 56 (blind-confirmed). Confirm the template engine and the impact before reporting.`
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/page?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(new erb math) = false (%s), want true", reason)
	}
}

// TestReconfirmSSTIDeepWrongEngine confirms the engine token pins
// the replay: a jinja2 proof must NOT confirm on an erb-only
// server (the literal echo is not evaluation).
func TestReconfirmSSTIDeepWrongEngine(t *testing.T) {
	srv := sstiErbOnlyServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := deepProofRef("ssti", "{{7*7}}", "q", "query", "engine=jinja2/twig mode=math") +
		` | q (query) | jinja2/twig engine: "{{7*7}}" -> 49 and "{{7*8}}" -> 56 (blind-confirmed). Confirm the template engine and the impact before reporting.`
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/page?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); ok {
		t.Fatalf("ReconfirmSSTIDeep(jinja on erb-only) = true (%s), want false", reason)
	}
}

// TestReconfirmSSTIDeepErrorMode replays an error-disclosure
// candidate: the recorded signature must appear again (and be
// absent from the baseline).
func TestReconfirmSSTIDeepErrorMode(t *testing.T) {
	srv := sstiErrorServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := deepProofRef("ssti", "{{7*7}}", "q", "query", "engine=jinja2/twig mode=error sig=jinja2") +
		` | q (query) | template error "jinja2" in the probe response, absent in the baseline. Error disclosure is not confirmed evaluation: confirm with a math probe before reporting.`
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/page?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Low", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(error) = false (%s), want true", reason)
	}
	// Same candidate against a server with no error text: no confirm.
	srv2 := sstiEvalServer()
	defer srv2.Close()
	cd2 := cd
	cd2.URL = srv2.URL + "/page?q=%5BPAYLOAD%5D"
	if ok, reason := ReconfirmSSTIDeep(c, cd2); ok {
		t.Fatalf("ReconfirmSSTIDeep(error, clean server) = true (%s), want false", reason)
	}
}

// TestReconfirmSSTIDeepLegacyR8Proof is the r8 regression: the
// exact EV-SSTI-001 proof shape (bare magic: claim over
// "<%= 7*7 %>", no recipe tokens) must now re-probe via the engine
// table instead of dying as "magic payload unloadable".
func TestReconfirmSSTIDeepLegacyR8Proof(t *testing.T) {
	srv := sstiErbOnlyServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := `magic:ssti sha256:5d2f0fc8c232615bd869191641343b142c0401aceaa9ad34c7ae5d821abc49aa param=q | q (query) | erb/ejs engine: "<%= 7*7 %>" -> 49 and "<%= 7*8 %>" -> 56 (blind-confirmed). Confirm the template engine and the impact before reporting.`
	cd := core.Candidate{ID: "EV-SSTI-001", Module: "inj_ssti", URL: srv.URL + "/page?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	// Prove-fail control: the OLD path still cannot load it.
	if ok, reason := ReconfirmPayloadCandidate(c, cd, ""); ok || !strings.Contains(reason, "magic payload unloadable") {
		t.Fatalf("generic reconfirm = (%v, %q), want (false, magic payload unloadable)", ok, reason)
	}
	// The fix: the deep reconfirm re-probes it.
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(legacy r8 proof) = false (%s), want true", reason)
	}
}

// TestReconfirmSSTIDeepExactMagicProof covers the generic loop's
// inj_ssti candidates: a genuine magic hash resolves, so the exact
// template replays (no regression from the new dispatch).
func TestReconfirmSSTIDeepExactMagicProof(t *testing.T) {
	srv := sstiEvalServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := fmt.Sprintf("magic:ssti sha256:%s param=q", sha256Hex("{{7*7}}"))
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/page?q=%5BPAYLOAD%5D",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(genuine magic) = false (%s), want true", reason)
	}
	// Non-evaluating server: no confirm.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "page ok")
	}))
	defer srv2.Close()
	cd2 := cd
	cd2.URL = srv2.URL + "/page?q=%5BPAYLOAD%5D"
	if ok, reason := ReconfirmSSTIDeep(c, cd2); ok {
		t.Fatalf("ReconfirmSSTIDeep(genuine magic, clean server) = true (%s), want false", reason)
	}
}

// TestReconfirmSSTIDeepPostForm covers the POST shape the generic
// GET-only reconfirm could never replay: the same single-field
// body the runner sent.
func TestReconfirmSSTIDeepPostForm(t *testing.T) {
	srv := sstiEvalServer()
	defer srv.Close()
	c := sstiTestClient()
	proof := deepProofRef("ssti", "{{7*7}}", "tpl", "post-form", "engine=jinja2/twig mode=math") +
		` | tpl (post-form) | jinja2/twig engine: "{{7*7}}" -> 49 and "{{7*8}}" -> 56 (blind-confirmed). Confirm the template engine and the impact before reporting.`
	cd := core.Candidate{ID: "EV-SSTI-TEST", Module: "inj_ssti", URL: srv.URL + "/render",
		Severity: "Medium", Confidence: "Medium", Proof: proof}
	if ok, reason := ReconfirmSSTIDeep(c, cd); !ok {
		t.Fatalf("ReconfirmSSTIDeep(post-form) = false (%s), want true", reason)
	}
}
