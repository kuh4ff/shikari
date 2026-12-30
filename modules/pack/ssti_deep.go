// SSTI deep runner (plan/88): the generic probe only sends
// simple {{N*M}} math templates to GET query params. This runner
// tests GET query + POST form + POST JSON, covers several template
// engines (Jinja2/Twig {{ }}, EL/FreeMarker ${ }, ERB <%= %>,
// Thymeleaf #{ }), and adds a BLIND confirmation: two different
// math expressions must produce two different outputs. Root-cause
// lane C (2026-12-18): the old pair was 7*7=49 / 7*8=56 checked
// as bare substrings with NO baseline subtraction — a Next.js
// homepage containing "49" and "56" somewhere in its content
// blind-confirmed SSTI on 17 params across 4 engines at once
// (0.126 bundle audit). The pair is now unique-product math
// (1234*5678 / 1234*5679) whose products must be ABSENT from the
// baseline, present only under the template probe, and absent
// under a literal-text control (same digits, no template
// syntax). It also detects
// template error messages (engine names in the response). One
// candidate per point per engine. Own budget SSTIDeepCap=200.
// Live-200 baseline (fix 2026-12-03 (c)): a point whose baseline
// is not a live 200 is skipped, and a non-200 probe never counts
// as evaluation -- error/block pages carry coincidental numbers
// (a WAF footer IP contained "49" in r8). Template-error
// disclosure is the one exception: it legitimately arrives on
// 500s, so the error branch stays ungated on probe status.
package pack

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// SSTIDeepCap is the deep SSTI runner's own probe budget.
const SSTIDeepCap = 200

// SSTIDeepStats is what the deep SSTI run reports.
type SSTIDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	MathHits   int  `json:"math_hits"`
	BlindHits  int  `json:"blind_hits"`
	ErrorHits  int  `json:"error_hits"`
}

// sstiDeepPoint is one injectable point.
type sstiDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
}

// CollectSSTIDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectSSTIDeepPoints(inv discovery.Inventory) []sstiDeepPoint {
	var out []sstiDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "ssti-deep") {
		for _, p := range ep.Params {
			out = append(out, sstiDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, sstiDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, sstiDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return out
}

// sstiProbe is one template-engine probe: the template text, the
// expected evaluated output, and the literal-text control (the
// same arithmetic with no template syntax — its product must NOT
// appear, or the page is doing the maths itself / echoing a
// calculator, not evaluating a template).
type sstiProbe struct {
	engine   string
	template string
	expected string
	literal  string
}

// sstiDeepProbes returns the per-engine math probes. Each engine
// gets a 1234*5678 probe (expected 7006652) and a 1234*5679
// probe (expected 7007886) for the blind confirmation. The
// products are unique 7-digit strings: unlike 49/56 they do not
// occur coincidentally in page content, IPs or ray IDs.
func sstiDeepProbes() []sstiProbe {
	return []sstiProbe{
		{engine: "jinja2/twig", template: "{{1234*5678}}", expected: "7006652", literal: "1234*5678"},
		{engine: "jinja2/twig", template: "{{1234*5679}}", expected: "7007886", literal: "1234*5679"},
		{engine: "el/freemarker", template: "${1234*5678}", expected: "7006652", literal: "1234*5678"},
		{engine: "el/freemarker", template: "${1234*5679}", expected: "7007886", literal: "1234*5679"},
		{engine: "erb/ejs", template: "<%= 1234*5678 %>", expected: "7006652", literal: "1234*5678"},
		{engine: "erb/ejs", template: "<%= 1234*5679 %>", expected: "7007886", literal: "1234*5679"},
		{engine: "thymeleaf", template: "#{1234*5678}", expected: "7006652", literal: "1234*5678"},
		{engine: "thymeleaf", template: "#{1234*5679}", expected: "7007886", literal: "1234*5679"},
	}
}

// sstiMathHit is the one math detector runner and reconfirm
// share: the unique product appears under the template probe,
// the literal template does not, and the product was absent from
// the baseline (a product already on the page is page content,
// not evaluation).
func sstiMathHit(probeBody, baselineBody string, pr sstiProbe) bool {
	if strings.Contains(baselineBody, pr.expected) {
		return false
	}
	return strings.Contains(probeBody, pr.expected) && !strings.Contains(probeBody, pr.template)
}

// sstiLiteralControlPass sends the literal-text control for one
// probe pair and reports whether it stayed clean: neither
// product may appear when the same digits are sent without
// template syntax. A control that produces the product means
// the endpoint evaluates arithmetic from plain text (or echoes
// a computed field) — not template injection evidence.
func sstiLiteralControlPass(send func(string) *core.Result, p0, p1 sstiProbe) bool {
	ctl := send(p0.literal)
	if ctl == nil || ctl.Status != 200 {
		return false
	}
	return !strings.Contains(ctl.Body, p0.expected) && !strings.Contains(ctl.Body, p1.expected)
}

// sstiErrorSignatures are template-engine error markers. If one
// appears in the probe response but not the baseline, the template
// is being parsed (even if the math did not evaluate).
var sstiErrorSignatures = []string{
	"jinja2", "twig", "freemarker", "velocity", "thymeleaf",
	"template syntax", "undefinederror", "templateerror",
	"erb", "ejs", "smarty", "mako", "tornado",
}

// sstiDeepSend sends one value to one point and returns the response.
func sstiDeepSend(c *core.Client, scope *core.Scope, pt sstiDeepPoint, value string, approved bool) *core.Result {
	var res *core.Result
	var err error
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		body.Set(pt.param, value)
		res, err = c.PostForm(pt.action, body, approved)
	case "post-json":
		b, _ := json.Marshal(map[string]string{pt.param: value})
		res, err = c.PostJSON(pt.action, b, approved)
	default:
		_, res, err = fetchProbe(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value))
	}
	if err != nil || res == nil {
		return nil
	}
	return res
}

// RunSSTIDeep runs the deep SSTI test over the inventory's points.
// RunSSTIDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunSSTIDeepOpts.
func RunSSTIDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, SSTIDeepStats, []string) {
	return RunSSTIDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunSSTIDeepOpts is RunSSTIDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunSSTIDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, SSTIDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := SSTIDeepStats{}
	deepCap := opts.DeepCap(SSTIDeepCap)

	points := CollectSSTIDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "ssti-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	probes := sstiDeepProbes()
	sent := 0
	baseFail := 0
	n := 0
	non200Skipped := 0
	flushNon200 := func() {
		if non200Skipped > 0 {
			skips = append(skips, fmt.Sprintf("ssti-deep: %d point(s) skipped — baselines not live 200 content (error-page matches are not SSTI)", non200Skipped))
		}
	}
	cells := newCellTrack(opts, "ssti-deep", "ssti", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("ssti-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: ssti-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ssti-deep: cap reached (%d) — remaining points not probed", deepCap))
			flushNon200()
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		base := sstiDeepSend(c, scope, pt, BaselineMarker, approved)
		if base == nil {
			baseFail++
			continue
		}
		// Fix 2026-12-03 (c): a blind-math match inside an
		// error/block page is noise, not SSTI -- r8 collected
		// blind-confirmed SSTI candidates on hostinger.com
		// where the baseline was 301 and the probes 403
		// Cloudflare block pages (the "49" was the visitor IP
		// in the CF footer). A point whose baseline is not
		// live 200 content is skipped, never a candidate.
		if base.Status != 200 {
			non200Skipped++
			cells.degraded(fmt.Sprintf("baseline status %d, not live 200 content; error-page matches are not SSTI evidence", base.Status))
			continue
		}
		cells.control(base.Status)
		// NEXT146 ssti ladder band: engine kram map-order
		// (random) nahi, adaptive ladder queue hai -- baseline
		// framework signal wala engine pehle, negative feedback
		// par wahi family neeche, har rung journal row wajah
		// ke saath. Confirm jodi (dusra math + literal control)
		// usi engine rung ke andar bandhi hai, volume cap waisa
		// hi (ladder class cap 8, pool 4 engine).
		byEngine := map[string][]sstiProbe{}
		var engineOrder []string
		for _, pr := range probes {
			if _, ok := byEngine[pr.engine]; !ok {
				engineOrder = append(engineOrder, pr.engine)
			}
			byEngine[pr.engine] = append(byEngine[pr.engine], pr)
		}
		var ladderCands []LadderCandidate
		for _, engine := range engineOrder {
			ladderCands = append(ladderCands, LadderCandidate{
				Text: byEngine[engine][0].template, Family: engine,
				Framework: engine, Encoding: "plain",
			})
		}
		ladder := NewLadderQueue("ssti", ladderCands, len(ladderCands))
		lsig := baselineSignal(base)
		lsig.FrameworkHint = sstiFrameworkHint(base.Body)
		confirmed := false
		enginesTried, enginesAnswered := 0, 0
		for {
			if confirmed || sent >= deepCap {
				break
			}
			candL, reasonL, okL := ladder.Next(lsig)
			if !okL {
				if stopped, why := ladder.Stopped(); stopped {
					cells.degraded("ladder-stop: " + why)
				}
				break
			}
			engine := candL.Family
			eps := byEngine[engine]
			p0 := eps[0]
			enginesTried++
			sent++
			stats.Probes++
			t0 := time.Now()
			res0 := sstiDeepSend(c, scope, pt, p0.template, approved)
			emitProbe(t0, "ssti-deep", pt.param, "magic:ssti", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, p0.template), res0)
			if res0 == nil {
				outSig := deriveLadderSignal(base, res0, p0.template)
				emitLadderRung(opts, "ssti-deep", "ssti", pt.target, pt.param, pt.kind, enginesTried, lsig, candL, reasonL, "transport", outSig)
				ladder.Feedback(candL, "transport")
				continue
			}
			enginesAnswered++
			// Template error? (engine name in the response,
			// not in the baseline.)
			lower := strings.ToLower(res0.Body)
			baseLower := strings.ToLower(base.Body)
			for _, sig := range sstiErrorSignatures {
				if strings.Contains(lower, sig) && !strings.Contains(baseLower, sig) {
					confirmed = true
					cells.candidate("engine-error", "template error signature "+sig+" in probe response, absent in baseline (engine "+engine+")")
					stats.ErrorHits++
					n++
					candURL := pt.target
					if pt.kind == "query" {
						candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
					}
					out = append(out, cand(mkID("SSTI", n), "inj_ssti",
						"Server-side template injection: template error disclosed (candidate)",
						candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-94",
						fmt.Sprintf("%s | %s (%s) | template error %q in the probe response, absent in the baseline. Error disclosure is not confirmed evaluation: confirm with a math probe before reporting.",
							deepProofRef("ssti", p0.template, pt.param, pt.kind, "engine="+engine+" mode=error sig="+sig), pt.param, pt.kind, sig)))
					break
				}
			}
			if confirmed {
				outSig := deriveLadderSignal(base, res0, p0.template)
				emitLadderRung(opts, "ssti-deep", "ssti", pt.target, pt.param, pt.kind, enginesTried, lsig, candL, reasonL, "candidate", outSig)
				ladder.Feedback(candL, "candidate")
				break
			}
			// Math evaluation? The expected product appears and
			// the literal template does not. Same gate for the
			// probe itself: a non-200 probe against a 200
			// baseline is a WAF/error response, not template
			// evaluation (the r8 false positive was a 403
			// block page whose footer IP contained "49").
			// The error branch above is deliberately ungated
			// here: genuine template-error disclosure
			// legitimately arrives on 500s.
			if res0.Status != 200 || !sstiMathHit(res0.Body, base.Body, p0) {
				outSig := deriveLadderSignal(base, res0, p0.template)
				if hint := sstiFrameworkHint(res0.Body); hint != "" {
					outSig.FrameworkHint = hint
				}
				outcome := ladderOutcome(res0, false)
				emitLadderRung(opts, "ssti-deep", "ssti", pt.target, pt.param, pt.kind, enginesTried, lsig, candL, reasonL, outcome, outSig)
				ladder.Feedback(candL, outcome)
				lsig = mergeLadderSignal(lsig, outSig)
				if outSig.FrameworkHint != "" {
					lsig.FrameworkHint = outSig.FrameworkHint
				}
				continue
			}
			// Blind confirmation: the second probe must give its
			// own unique product, also absent from the baseline.
			if sent >= deepCap {
				break
			}
			p1 := eps[1]
			sent++
			stats.Probes++
			t1 := time.Now()
			res1 := sstiDeepSend(c, scope, pt, p1.template, approved)
			emitProbe(t1, "ssti-deep", pt.param, "magic:ssti", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, p1.template), res1)
			if res1 == nil {
				continue
			}
			// Blind confirmation needs a live 200 too: a
			// 7*7 hit followed by a blocked/errored 7*8
			// re-probe is not a clean confirmation.
			if res1.Status != 200 {
				continue
			}
			if !sstiMathHit(res1.Body, base.Body, p1) {
				// First product evaluated but second did not — not
				// a clean template evaluation.
				continue
			}
			// Benign literal control: same digits without template
			// syntax must produce neither product.
			if sent >= deepCap {
				break
			}
			sent++
			stats.Probes++
			if !sstiLiteralControlPass(func(v string) *core.Result {
				return sstiDeepSend(c, scope, pt, v, approved)
			}, p0, p1) {
				continue
			}
			confirmed = true
			cells.candidate("engine-math", "template evaluated blind-confirmed with literal control pass (engine "+engine+")")
			stats.MathHits++
			stats.BlindHits++
			n++
			candURL := pt.target
			if pt.kind == "query" {
				candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
			}
			out = append(out, cand(mkID("SSTI", n), "inj_ssti",
				"Server-side template injection: template evaluated, blind-confirmed (candidate)",
				candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-94",
				fmt.Sprintf("%s | %s (%s) | %s engine: %q -> %s and %q -> %s (blind-confirmed). Confirm the template engine and the impact before reporting.",
					deepProofRef("ssti", p0.template, pt.param, pt.kind, "engine="+engine+" mode=math"), pt.param, pt.kind, engine, p0.template, p0.expected, p1.template, p1.expected)))
			outSig := deriveLadderSignal(base, res0, p0.template)
			emitLadderRung(opts, "ssti-deep", "ssti", pt.target, pt.param, pt.kind, enginesTried, lsig, candL, reasonL, "candidate", outSig)
			ladder.Feedback(candL, "candidate")
		}
		if confirmed || (enginesTried == len(byEngine) && enginesAnswered > 0) {
			cells.methodDone("engine-error+math")
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: ssti-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ssti-deep: cap reached (%d)", deepCap))
			flushNon200()
			return out, stats, skips
		}
	}
	cells.finish()
	flushNon200()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("ssti-deep", baseFail, len(points)))
	}
	return out, stats, skips
}

// sstiFrameworkHint baseline/probe body me engine naam se
// ladder framework signal deta hai (NEXT146). Naam hi
// signal hai, candidate nahi.
func sstiFrameworkHint(body string) string {
	lower := strings.ToLower(body)
	switch {
	case strings.Contains(lower, "jinja") || strings.Contains(lower, "twig"):
		return "jinja2/twig"
	case strings.Contains(lower, "freemarker") || strings.Contains(lower, "velocity"):
		return "el/freemarker"
	case strings.Contains(lower, "thymeleaf"):
		return "thymeleaf"
	case strings.Contains(lower, "erb") || strings.Contains(lower, "ejs"):
		return "erb/ejs"
	}
	return ""
}

// ReconfirmSSTIDeep replays an inj_ssti deep-runner candidate from
// its proof tokens (fix (d), 2026-12-03): the runner's templates
// are hand-built math expressions, not generated magic payloads,
// so the generic magic-hash reconfirm cannot load them ("magic
// payload unloadable" — the r8 live repro rejected 20 of 22 SSTI
// candidates on exactly that; only {{7*7}} resolves, it is the
// first generated payload). The runner records the payload recipe
// with the candidate — engine=<engine> mode=<math|error> [sig=<sig>]
// via deepProofRef — and this replays the same probes from the
// fixed sstiDeepProbes table, so no hash lookup is needed. Legacy
// proofs (r8 and earlier, no engine token) fall back to re-running
// the whole engine table at the point; genuine magic proofs (the
// generic loop's inj_ssti candidates, whose hash resolves) replay
// the exact template. POST points replay with the same
// single-field body the runner sent (sstiDeepSend), which the
// generic GET-only reconfirm could never do. It mirrors the
// runner's own detectors exactly — no status gate here (the
// live-200 baseline gate is fix (c)'s layer, applied on top of
// this replay, not inside it).
func ReconfirmSSTIDeep(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	if param == "" {
		return false, "no param= in proof — cannot reconfirm"
	}
	kind := proofField(cd.Proof, "kind=")
	if kind == "" {
		kind = sstiLegacyKind(cd)
	}
	target := stripQuery(cd.URL)
	pt := sstiDeepPoint{target: target, param: param, kind: kind, action: target, page: target}
	base := sstiDeepSend(c, c.Scope, pt, BaselineMarker, true)
	if base == nil {
		return false, "baseline re-fetch failed"
	}
	// Merge-lead 200-gate (2026-12-03): fix (c) gates the runner, but
	// validate re-probes here -- a 403 Cloudflare page whose footer IP
	// contains "49" would otherwise re-confirm the r8 false positives
	// (EV-SSTI-012/016) through the exact/table paths. The baseline
	// must be live 200 content before any replay confirms.
	if base.Status != 200 {
		return false, fmt.Sprintf("baseline not live 200 on re-probe (status %d)", base.Status)
	}
	// New deep-runner proofs carry the recipe: replay exactly
	// the engine the hunt confirmed.
	if engine := proofField(cd.Proof, "engine="); engine != "" {
		return reconfirmSSTIEngine(c, pt, base, engine, proofField(cd.Proof, "mode="), proofField(cd.Proof, "sig="))
	}
	// Genuine magic proofs (generic loop) carry a resolvable
	// hash: replay the exact template, same detector as the
	// generic reconfirm.
	if cls, hash, _, ok := parseMagicProof(cd.Proof); ok && cls == "ssti" {
		if mp, err := resolveMagicPayload(cls, hash); err == nil {
			return reconfirmSSTIExact(c, pt, base, normalizePayload(mp.Text))
		}
	}
	// Legacy deep-runner proofs (r8): no engine token and an
	// unresolvable hash. Re-run the whole engine table at the
	// point — any engine blind-confirming (or newly disclosing
	// an error signature) re-proves template evaluation here.
	return reconfirmSSTITable(c, pt, base)
}

// sstiProbesForEngine returns the (7*7, 7*8) probe pair for one
// engine from the fixed sstiDeepProbes table, or false when the
// engine is unknown.
func sstiProbesForEngine(engine string) (sstiProbe, sstiProbe, bool) {
	var pair []sstiProbe
	for _, pr := range sstiDeepProbes() {
		if pr.engine == engine {
			pair = append(pair, pr)
		}
	}
	if len(pair) != 2 {
		return sstiProbe{}, sstiProbe{}, false
	}
	return pair[0], pair[1], true
}

// reconfirmSSTIEngine replays one engine's probe pair. Math mode
// needs both products (the blind confirmation); error mode needs
// the recorded signature in the probe but not the baseline.
func reconfirmSSTIEngine(c *core.Client, pt sstiDeepPoint, base *core.Result, engine, mode, sig string) (bool, string) {
	p0, p1, ok := sstiProbesForEngine(engine)
	if !ok {
		return false, "unknown SSTI engine in proof: " + engine
	}
	res0 := sstiDeepSend(c, c.Scope, pt, p0.template, true)
	if res0 == nil {
		return false, "first probe re-send failed"
	}
	switch mode {
	case "error":
		if sig == "" {
			return false, "error mode without sig= in proof — cannot reconfirm"
		}
		lower := strings.ToLower(res0.Body)
		baseLower := strings.ToLower(base.Body)
		if strings.Contains(lower, strings.ToLower(sig)) && !strings.Contains(baseLower, strings.ToLower(sig)) {
			return true, fmt.Sprintf("reproduced: template error %q again (%s engine)", sig, engine)
		}
		return false, "no template error on re-probe"
	default: // "math" (and absent mode on engine proofs)
		if res0.Status != 200 {
			return false, fmt.Sprintf("first probe not live 200 on re-probe (status %d)", res0.Status)
		}
		if !sstiMathHit(res0.Body, base.Body, p0) {
			return false, "no template evaluation on re-probe (unique product absent, or already present in baseline)"
		}
		res1 := sstiDeepSend(c, c.Scope, pt, p1.template, true)
		if res1 == nil {
			return false, "blind probe re-send failed"
		}
		if res1.Status != 200 {
			return false, fmt.Sprintf("blind probe not live 200 on re-probe (status %d)", res1.Status)
		}
		if !sstiMathHit(res1.Body, base.Body, p1) {
			return false, "blind confirmation failed on re-probe (first unique product evaluated but second did not)"
		}
		if !sstiLiteralControlPass(func(v string) *core.Result {
			return sstiDeepSend(c, c.Scope, pt, v, true)
		}, p0, p1) {
			return false, "literal-text control produced the product on re-probe - arithmetic echo, not template evaluation"
		}
		return true, fmt.Sprintf("reproduced: template evaluated, blind-confirmed with literal control clean (%s engine)", engine)
	}
}

// reconfirmSSTIExact replays one resolved magic template: the
// generic loop's inj_ssti candidates carry a genuine magic hash,
// so the exact text is recoverable and the generic detector
// (ParseSSTIMath + DetectSSTIMath) applies unchanged.
func reconfirmSSTIExact(c *core.Client, pt sstiDeepPoint, base *core.Result, template string) (bool, string) {
	product, ok := a05inj.ParseSSTIMath(template)
	if !ok {
		return false, "SSTI math template unparseable on re-probe"
	}
	// Baseline absence: a product already on the page (the old
	// 49/56 substring trap) is page content, not evaluation.
	if base != nil && strings.Contains(base.Body, fmt.Sprintf("%d", product)) {
		return false, "product already present in baseline on re-probe - page content, not template evaluation"
	}
	res := sstiDeepSend(c, c.Scope, pt, template, true)
	if res == nil {
		return false, "probe re-send failed"
	}
	if res.Status != 200 {
		return false, fmt.Sprintf("probe not live 200 on re-probe (status %d)", res.Status)
	}
	if a05inj.DetectSSTIMath(template, res.Body, product) {
		return true, fmt.Sprintf("reproduced: template evaluated (product %d)", product)
	}
	return false, "no template evaluation on re-probe"
}

// reconfirmSSTITable re-runs the whole engine table at the point
// (legacy proofs only): any engine blind-confirming, or any probe
// newly disclosing a template error signature, re-proves the
// claim. It mirrors the runner's per-engine loop.
func reconfirmSSTITable(c *core.Client, pt sstiDeepPoint, base *core.Result) (bool, string) {
	byEngine := map[string][]sstiProbe{}
	for _, pr := range sstiDeepProbes() {
		byEngine[pr.engine] = append(byEngine[pr.engine], pr)
	}
	for engine, eps := range byEngine {
		p0, p1 := eps[0], eps[1]
		res0 := sstiDeepSend(c, c.Scope, pt, p0.template, true)
		if res0 == nil {
			continue
		}
		lower := strings.ToLower(res0.Body)
		baseLower := strings.ToLower(base.Body)
		for _, sig := range sstiErrorSignatures {
			if strings.Contains(lower, sig) && !strings.Contains(baseLower, sig) {
				return true, fmt.Sprintf("reproduced: template error %q again (%s engine)", sig, engine)
			}
		}
		if res0.Status != 200 {
			continue
		}
		if !sstiMathHit(res0.Body, base.Body, p0) {
			continue
		}
		res1 := sstiDeepSend(c, c.Scope, pt, p1.template, true)
		if res1 == nil {
			continue
		}
		if res1.Status != 200 {
			continue
		}
		if sstiMathHit(res1.Body, base.Body, p1) && sstiLiteralControlPass(func(v string) *core.Result {
			return sstiDeepSend(c, c.Scope, pt, v, true)
		}, p0, p1) {
			return true, fmt.Sprintf("reproduced: template evaluated, blind-confirmed with literal control clean (%s engine)", engine)
		}
	}
	return false, "no template evaluation or error on re-probe"
}

// sstiLegacyKind recovers the point kind for a legacy (r8) proof,
// whose only kind record is the human tail "| <param> (<kind>) |".
// Defaults to "query": a wrong-kind legacy replay fails closed
// (no confirm) rather than confirming the wrong shape.
func sstiLegacyKind(cd core.Candidate) string {
	param := proofField(cd.Proof, "param=")
	if param != "" {
		needle := "| " + param + " ("
		if idx := strings.Index(cd.Proof, needle); idx >= 0 {
			rest := cd.Proof[idx+len(needle):]
			if end := strings.Index(rest, ")"); end > 0 {
				switch rest[:end] {
				case "query", "post-form", "post-json":
					return rest[:end]
				}
			}
		}
	}
	return "query"
}
