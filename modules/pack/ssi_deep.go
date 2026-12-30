// SSI deep runner (plan/88): the generic probe only checks one
// inert echo directive (DATE_LOCAL) on GET query params. This
// runner tests GET query + POST form + POST JSON and tries four
// echo variables (DATE_LOCAL, DATE_GMT, DOCUMENT_NAME,
// LAST_MODIFIED) — some servers enable only a subset, so one var
// proving evaluation is enough. Inert echo only: no file is
// included, no command is run. One candidate per point. Own budget
// SSIDeepCap=200.
package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// SSIDeepCap is the deep SSI runner's own probe budget.
const SSIDeepCap = 200

// SSIDeepStats is what the deep SSI run reports.
type SSIDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	EchoHits   int  `json:"echo_hits"`
}

// ssiDeepPoint is one injectable point.
type ssiDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
}

// CollectSSIDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectSSIDeepPoints(inv discovery.Inventory) []ssiDeepPoint {
	var out []ssiDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "ssi-deep") {
		for _, p := range ep.Params {
			out = append(out, ssiDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, ssiDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, ssiDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return out
}

// ssiDeepSend sends one value to one point and returns the response.
func ssiDeepSend(c *core.Client, scope *core.Scope, pt ssiDeepPoint, value string, approved bool) *core.Result {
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

// RunSSIDeep runs the deep SSI test over the inventory's points.
// RunSSIDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunSSIDeepOpts.
func RunSSIDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, SSIDeepStats, []string) {
	return RunSSIDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunSSIDeepOpts is RunSSIDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunSSIDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, SSIDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := SSIDeepStats{}
	deepCap := opts.DeepCap(SSIDeepCap)

	points := CollectSSIDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "ssi-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// Echo variables to try. DATE_LOCAL is the generic test's var;
	// the others catch servers that enable only a subset.
	echoVars := []string{"DATE_LOCAL", "DATE_GMT", "DOCUMENT_NAME", "LAST_MODIFIED"}
	sent := 0
	baseFail := 0
	n := 0
	// NEXT124 cell ledger: one cell per point, closed by the
	// tracker on the next point / finish / early return.
	cells := newCellTrack(opts, "ssi-deep", "ssi", &sent)
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("ssi-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: ssi-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ssi-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		base := ssiDeepSend(c, scope, pt, BaselineMarker, approved)
		if base == nil {
			baseFail++
			continue
		}
		cells.control(base.Status)
		emitProfileObservation(opts, pt.target, pt.param, pt.kind, "baseline", base, baselineSignal(base)) // NEXT132 charan B
		confirmed := false
		candURL := pt.target
		if pt.kind == "query" {
			candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
		}
		varsTried := 0
		echoTexts := make([]string, 0, len(echoVars))
		for _, v := range echoVars {
			echoTexts = append(echoTexts, fmt.Sprintf(`<!--#echo var="%s" -->`, v))
		}
		ladder := NewLadderQueue("ssi", ladderCandidatesFor("ssi", echoTexts), len(echoTexts))
		lsig := baselineSignal(base)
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
			val := candL.Text
			v := ""
			for _, ev := range echoVars {
				if strings.Contains(val, ev) {
					v = ev
				}
			}
			sent++
			varsTried++
			stats.Probes++
			t0 := time.Now()
			res := ssiDeepSend(c, scope, pt, val, approved)
			sum := sha256.Sum256([]byte(val))
			proof := fmt.Sprintf("magic:ssi sha256:%s param=%s", hex.EncodeToString(sum[:]), pt.param)
			emitProbe(t0, "ssi-deep", pt.param, "magic:ssi", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit := res != nil && a05inj.DetectSSI(res.Body, base.Body)
			outSig := deriveLadderSignal(base, res, val)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "ssi-deep", "ssi", pt.target, pt.param, pt.kind, varsTried, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			if hit {
				confirmed = true
				cells.candidate("echo-directive", "inert SSI echo directive var="+v+" evaluated server-side (literal directive absent, date value present that baseline does not show)")
				stats.EchoHits++
				n++
				out = append(out, cand(mkID("SSI", n), "inj_ssi",
					"SSI evaluated: inert echo directive evaluated server-side (candidate)",
					candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-97",
					fmt.Sprintf("%s | %s (%s) | inert SSI echo directive var=%q evaluated (literal directive absent, date value present that the baseline does not show). Inert echo only; no file included, no command run. Confirm the SSI engine before reporting.",
						proof, pt.param, pt.kind, v)))
			}
		}
		if confirmed || varsTried == len(echoVars) {
			cells.methodDone("echo-directive")
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: ssi-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ssi-deep: cap reached (%d)", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("ssi-deep", baseFail, len(points)))
	}
	return out, stats, skips
}
