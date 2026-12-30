// CRLF deep runner (plan/88): the generic probe only tests GET
// query params with a fixed payload set and checks that an
// injected header NAME appears. This runner tests GET query +
// POST form + POST JSON, uses a UNIQUE marker header name per
// point (so a hit is unambiguous), tries several CRLF encodings
// (raw, %0d%0a, %0D%0A, double-encoded, bare \n), and confirms
// that the attacker controls the header VALUE too — not just
// that a header with that name appears. A header that appears
// in the baseline is not a hit. Own budget CRLFDeepCap=200.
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
)

// CRLFDeepCap is the deep CRLF runner's own probe budget.
const CRLFDeepCap = 200

// CRLFDeepStats is what the deep CRLF run reports.
type CRLFDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	HeaderHits int  `json:"header_hits"`
	ValueHits  int  `json:"value_hits"`
}

// crlfDeepPoint is one injectable point.
type crlfDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
}

// CollectCRLFDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectCRLFDeepPoints(inv discovery.Inventory) []crlfDeepPoint {
	var out []crlfDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "crlf-deep") {
		for _, p := range ep.Params {
			out = append(out, crlfDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, crlfDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, crlfDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return out
}

// crlfDeepSend sends one value to one point and returns the response.
func crlfDeepSend(c *core.Client, scope *core.Scope, pt crlfDeepPoint, value string, approved bool) *core.Result {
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

// RunCRLFDeep runs the deep CRLF test over the inventory's
// points. For each point it sends a unique marker header via
// several CRLF encodings and confirms the header (name + value)
// appears in the response but not the baseline.
// RunCRLFDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunCRLFDeepOpts.
func RunCRLFDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, CRLFDeepStats, []string) {
	return RunCRLFDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// crlfDeepEncodings is the CRLF deep runner's fixed sent-value
// set for point index i: five encodings carrying the same unique
// marker header. Shared with resolveMagicPayload, which
// reconstructs the set to match a candidate's proof hash (the
// sent values are not generated magic payloads).
func crlfDeepEncodings(i int) []string {
	headerName := fmt.Sprintf("X-Shikari7x7-%d", i)
	headerValue := fmt.Sprintf("shikari7x7-%d", i)
	return []string{
		"\r\n" + headerName + ": " + headerValue,
		"%0d%0a" + headerName + ": " + headerValue,
		"%0D%0A" + headerName + ": " + headerValue,
		"\n" + headerName + ": " + headerValue,
		"%250d%250a" + headerName + ": " + headerValue,
	}
}

// RunCRLFDeepOpts is RunCRLFDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunCRLFDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, CRLFDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := CRLFDeepStats{}
	deepCap := opts.DeepCap(CRLFDeepCap)

	points := CollectCRLFDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "crlf-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// CRLF encodings, each carrying the same unique marker
	// header. The marker header name is unique per point so a
	// hit is unambiguous. The value is also unique (the marker)
	// so value control is proven, not just name presence.
	sent := 0
	baseFail := 0
	n := 0
	cells := newCellTrack(opts, "crlf-deep", "crlf", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for i, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[i:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("crlf-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[i:], fmt.Sprintf("budget-cap: crlf-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("crlf-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		headerName := fmt.Sprintf("X-Shikari7x7-%d", i)
		headerValue := fmt.Sprintf("shikari7x7-%d", i)
		// Baseline: the header must not be in the baseline.
		base := crlfDeepSend(c, scope, pt, BaselineMarker, approved)
		if base == nil {
			baseFail++
			continue
		}
		cells.control(base.Status)
		emitProfileObservation(opts, pt.target, pt.param, pt.kind, "baseline", base, baselineSignal(base)) // NEXT133, extra request 0
		if base.Headers.Get(headerName) != "" {
			cells.degraded("marker header already present in baseline; injection test inconclusive")
			continue
		}
		encodings := crlfDeepEncodings(i)
		confirmed := false
		encTried := 0
		// NEXT133 adaptive ladder: pool wahi 5 encoding,
		// volume wahi, kram signal se (challenge par rukna).
		ladder := NewLadderQueue("crlf", ladderCandidatesFor("crlf", encodings), len(encodings))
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
			sent++
			encTried++
			stats.Probes++
			t0 := time.Now()
			res := crlfDeepSend(c, scope, pt, val, approved)
			sum := sha256.Sum256([]byte(val))
			proof := fmt.Sprintf("magic:crlf sha256:%s param=%s", hex.EncodeToString(sum[:]), pt.param)
			emitProbe(t0, "crlf-deep", pt.param, "magic:crlf", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit := res != nil && res.Headers.Get(headerName) != ""
			outSig := deriveLadderSignal(base, res, val)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "crlf-deep", "crlf", pt.target, pt.param, pt.kind, encTried, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			got := res.Headers.Get(headerName)
			if got == "" {
				continue
			}
			// The header NAME appears. Is the VALUE attacker-
			// controlled (the marker value), or just the name?
			confirmed = true
			cells.candidate("header-injection", "injected marker header "+headerName+" present in response, absent in baseline")
			stats.HeaderHits++
			valueControlled := got == headerValue || strings.Contains(got, headerValue)
			if valueControlled {
				stats.ValueHits++
			}
			n++
			candURL := pt.target
			if pt.kind == "query" {
				candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
			}
			conf := "Low"
			detail := "header name injected; value not fully controlled"
			if valueControlled {
				conf = "Medium"
				detail = "header name AND value attacker-controlled"
			}
			// H14D namespace (follow-up to defect (e), 2026-12-04):
			// the deep runner mints its own EV-H14D-* IDs. live.go's
			// h14_smuggling hunter mints EV-H14-* from a shared
			// counter, so the deep runner sharing the H14 prefix
			// collided with it (same ID, different evidence) and
			// the partial-file merge dedups by ID. Routing is by
			// module (h14_payload), never by ID prefix, so the
			// rename changes no dispatch.
			out = append(out, cand(mkID("H14D", n), "h14_payload",
				"CRLF injection: response carries an injected header (candidate)",
				candURL, "Medium", conf, "OWASP:2025 A03", "CWE-113",
				fmt.Sprintf("%s | %s (%s) | injected header %q = %q, absent in the baseline. %s. Confirm the header is attacker-controlled before reporting.",
					proof, pt.param, pt.kind, headerName, got, detail)))
		}
		if confirmed || encTried == len(encodings) {
			cells.methodDone("header-injection")
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[i+1:], fmt.Sprintf("budget-cap: crlf-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("crlf-deep: cap reached (%d)", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("crlf-deep", baseFail, len(points)))
	}
	return out, stats, skips
}
