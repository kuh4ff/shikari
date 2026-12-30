// XPath deep runner (plan/88): the generic probe only checks for
// an XPath error signature (error disclosure, not confirmed
// injection). This runner tests GET query + POST form + POST JSON
// and adds a BOOLEAN method: `' or '1'='1` (matches all) vs
// `' or '1'='2` / `' or '1'='3` (match none) — all three are 13
// chars, so a reflecting endpoint cannot "differ" by length alone.
// Error-based is kept (the generic test) so the deep runner is the
// only XPath test. One candidate per point per method. Own budget
// XPathDeepCap=200.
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
	"shikari/core/payloads"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// XPathDeepCap is the deep XPath runner's own probe budget.
const XPathDeepCap = 200

// XPathDeepStats is what the deep XPath run reports.
type XPathDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	ErrorHits  int  `json:"error_hits"`
	BoolHits   int  `json:"bool_hits"`
}

// xpathDeepPoint is one injectable point.
type xpathDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
	fields []string // full field list (POST only), for the proof
}

// xpathDeepProof builds the proof ref, appending method=/fields=
// for POST points so ReconfirmPostPayloadCandidate can replay them.
func xpathDeepProof(base string, pt xpathDeepPoint) string {
	if pt.kind == "query" {
		return base
	}
	return base + " method=POST fields=" + strings.Join(pt.fields, ",")
}

// CollectXPathDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectXPathDeepPoints(inv discovery.Inventory) []xpathDeepPoint {
	var out []xpathDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "xpath-deep") {
		for _, p := range ep.Params {
			if ok, _ := ContextGate("xpath", p, "query", ep.Path, CtxHTMLBody); !ok {
				continue // next20261222 context-mismatch named in surface selection
			}
			out = append(out, xpathDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, xpathDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL, fields: f.Inputs})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, xpathDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL, fields: ep.JSONFields})
		}
	}
	return out
}

// xpathDeepSend sends one value to one point and returns the response.
func xpathDeepSend(c *core.Client, scope *core.Scope, pt xpathDeepPoint, value string, approved bool) *core.Result {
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

// RunXPathDeep runs the deep XPath test over the inventory's points.
// RunXPathDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunXPathDeepOpts.
func RunXPathDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, XPathDeepStats, []string) {
	return RunXPathDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunXPathDeepOpts is RunXPathDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunXPathDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, XPathDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := XPathDeepStats{}
	deepCap := opts.DeepCap(XPathDeepCap)

	points := CollectXPathDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "xpath-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// Error payloads: magic XPath payloads (sampled, so the proof
	// hash resolves via resolveMagicPayload on re-confirm).
	// The deep runner sends the payload's normalized text and
	// records its SHA256, exactly like the generic probe.
	magicPs, _ := payloads.Sample("xpath", approved, 12)
	sent := 0
	baseFail := 0
	n := 0
	cells := newCellTrack(opts, "xpath-deep", "xpath", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("xpath-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: xpath-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("xpath-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		base := xpathDeepSend(c, scope, pt, BaselineMarker, approved)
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
		// (1) Error-based, adaptive ladder order (NEXT132):
		// stratified sample pool wahi 12, kram signal se.
		errTried := 0
		magicByText := map[string]payloads.Payload{}
		var magicTexts []string
		for _, mp := range magicPs {
			p := magicPayload(mp)
			val := normalizePayload(p.Text)
			magicByText[val] = p
			magicTexts = append(magicTexts, val)
		}
		ladderStopped := false
		ladder := NewLadderQueue("xpath", ladderCandidatesFor("xpath", magicTexts), len(magicTexts))
		lsig := baselineSignal(base)
		for {
			if confirmed || sent >= deepCap {
				break
			}
			candL, reasonL, okL := ladder.Next(lsig)
			if !okL {
				if stopped, why := ladder.Stopped(); stopped {
					ladderStopped = true
					cells.degraded("ladder-stop: " + why)
				}
				break
			}
			val := candL.Text
			p := magicByText[val]
			sent++
			errTried++
			stats.Probes++
			t0 := time.Now()
			res := xpathDeepSend(c, scope, pt, val, approved)
			proof := xpathDeepProof(proofRef(p, pt.param), pt)
			emitProbe(t0, "xpath-deep", pt.param, "magic:xpath", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit := false
			sig := ""
			if res != nil {
				hit, sig = a05inj.DetectXPathError(base.Body, res.Body)
			}
			outSig := deriveLadderSignal(base, res, val)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "xpath-deep", "xpath", pt.target, pt.param, pt.kind, errTried, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			if hit {
				confirmed = true
				cells.candidate("error", "XPath error signature in probe response, absent in baseline")
				stats.ErrorHits++
				n++
				out = append(out, cand(mkID("XPATH", n), "inj_xpath",
					"XPath error disclosed: XPath error signature appears after the probe (candidate)",
					candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-643",
					fmt.Sprintf("%s | %s (%s) | XPath error signature %q in the probe response, absent in the baseline. Error disclosure is not confirmed injection: confirm with a second probe before reporting.",
						proof, pt.param, pt.kind, sig)))
			}
		}
		if confirmed || errTried == len(magicPs) {
			cells.methodDone("error")
		}
		// (2) Boolean: `' or '1'='1` (matches all) vs
		// `' or '1'='2` / `' or '1'='3` (match none). All three
		// are 13 chars, so a reflecting endpoint cannot "differ"
		// by length alone. Signal: the TRUE response differs from
		// both FALSE responses, while the two FALSE responses agree.
		if !confirmed && !ladderStopped && sent+2 < deepCap {
			sent++
			stats.Probes++
			t0 := time.Now()
			resTrue := xpathDeepSend(c, scope, pt, `' or '1'='1`, approved)
			emitProbe(t0, "xpath-deep", pt.param, "magic:xpath", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `' or '1'='1`), resTrue)
			if resTrue == nil {
				continue
			}
			sent++
			stats.Probes++
			t1 := time.Now()
			resFalse1 := xpathDeepSend(c, scope, pt, `' or '1'='2`, approved)
			emitProbe(t1, "xpath-deep", pt.param, "magic:xpath", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `' or '1'='2`), resFalse1)
			if resFalse1 == nil {
				continue
			}
			sent++
			stats.Probes++
			t2 := time.Now()
			resFalse2 := xpathDeepSend(c, scope, pt, `' or '1'='3`, approved)
			emitProbe(t2, "xpath-deep", pt.param, "magic:xpath", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `' or '1'='3`), resFalse2)
			if resFalse2 == nil {
				continue
			}
			cells.methodDone("boolean")
			trueDiff := !sqliBodySimilar(resTrue, resFalse1)
			falseSame := sqliBodySimilar(resFalse1, resFalse2)
			if trueDiff && falseSame {
				confirmed = true
				cells.candidate("boolean", "boolean pair differs/agrees as evaluated XPath")
				stats.BoolHits++
				n++
				sum := sha256.Sum256([]byte(`' or '1'='1`))
				proof := xpathDeepProof(fmt.Sprintf("magic:xpath sha256:%s param=%s", hex.EncodeToString(sum[:]), pt.param), pt)
				out = append(out, cand(mkID("XPATH", n), "inj_xpath",
					"XPath injection: boolean test — TRUE differs, two FALSE values agree (candidate)",
					candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-643",
					fmt.Sprintf("%s | %s (%s) | `' or '1'='1` (len %d) differs from `' or '1'='2` (len %d), while two FALSE values agree (len %d vs %d). Confirm the query is evaluated before reporting.",
						proof, pt.param, pt.kind, resTrue.BodyLength, resFalse1.BodyLength, resFalse1.BodyLength, resFalse2.BodyLength)))
			}
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: xpath-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("xpath-deep: cap reached (%d)", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("xpath-deep", baseFail, len(points)))
	}
	return out, stats, skips
}
