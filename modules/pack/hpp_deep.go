// HPP deep runner (plan/88): the generic probe only sends one
// duplication shape (`v1&v2`) on GET points and compares raw
// bodies — no noise masking, no echo masking, no POST surface,
// no classification. This runner tests GET query + POST form +
// POST JSON with several duplication shapes, compares bodies
// after per-request noise is normalised out and the probe echo
// is masked (same masking as the BC20 hunter), and classifies
// the result: join (both values reach the app) is the strongest
// evidence; first-wins / last-wins are NOT candidates. One
// candidate per point (first confirming shape wins). Own budget
// HPPDeepCap=200. Severity Low: a behaviour diff is not a
// demonstrated bypass.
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

// HPPDeepCap is the deep HPP runner's own probe budget.
const HPPDeepCap = 200

// hppV1 / hppV2 are the fixed benign markers sent twice. They are
// constants (not random) so a candidate re-confirms by replaying
// the same values.
const (
	hppV1 = "shikari-hpp-a"
	hppV2 = "shikari-hpp-b"
)

// HPPDeepStats is what the deep HPP run reports.
type HPPDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	JoinHits   int  `json:"join_hits"`
	DiffHits   int  `json:"diff_hits"`
}

// hppDeepPoint is one injectable point.
type hppDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
	fields []string // full field list (POST only), for the proof
}

// hppDeepRef is the proof reference shared by every HPP probe in
// a run: sha256 of the two markers, so the proof carries a ref
// without the marker values themselves. The `sha256:` label is
// part of the ref (proof-ref rule: every proof ref carries one).
func hppDeepRef() string {
	sum := sha256.Sum256([]byte(hppV1 + "|" + hppV2))
	return "hpp:sha256:" + hex.EncodeToString(sum[:])
}

// hppDeepProof builds the proof ref, appending method=/kind=/
// fields= for POST points so ReconfirmHPP can replay them.
func hppDeepProof(base string, pt hppDeepPoint) string {
	if pt.kind == "query" {
		return base
	}
	return base + " method=POST kind=" + pt.kind + " fields=" + strings.Join(pt.fields, ",")
}

// CollectHPPDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectHPPDeepPoints(inv discovery.Inventory) []hppDeepPoint {
	var out []hppDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "hpp-deep") {
		for _, p := range ep.Params {
			out = append(out, hppDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, hppDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL, fields: f.Inputs})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, hppDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL, fields: ep.JSONFields})
		}
	}
	return out
}

// hppQueryURL builds a URL with the param sent once per value, in
// order. Built by hand because url.Values cannot hold a duplicated
// key; the existing value is replaced, so exactly len(values)
// values are sent.
func hppQueryURL(pt hppDeepPoint, values []string) string {
	u, err := url.Parse(pt.target)
	if err != nil {
		return pt.target
	}
	q := u.Query()
	q.Del(pt.param)
	for _, v := range values {
		q.Add(pt.param, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// hppFormBody builds a raw form body with the field sent once per
// value, in order. Raw because url.Values cannot hold a duplicated
// key.
func hppFormBody(param string, values []string) []byte {
	var parts []string
	for _, v := range values {
		parts = append(parts, url.QueryEscape(param)+"="+url.QueryEscape(v))
	}
	return []byte(strings.Join(parts, "&"))
}

// hppJSONBody builds a raw JSON body with the field sent once per
// value, in order — or as one array value when array is true.
// Raw because a map cannot hold a duplicated key.
func hppJSONBody(param string, values []string, array bool) []byte {
	enc := func(v string) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	if array {
		var vs []string
		for _, v := range values {
			vs = append(vs, enc(v))
		}
		return []byte(`{"` + param + `":[` + strings.Join(vs, ",") + `]}`)
	}
	var parts []string
	for _, v := range values {
		parts = append(parts, `"`+param+`":`+enc(v))
	}
	return []byte("{" + strings.Join(parts, ",") + "}")
}

// hppDeepSend sends one value list to one point and returns the
// response. Sibling params/fields are NOT sent (same limitation
// as the other deep runners: probeURL / the POST senders set only
// the target param).
func hppDeepSend(c *core.Client, scope *core.Scope, pt hppDeepPoint, values []string, array bool, approved bool) *core.Result {
	var res *core.Result
	var err error
	switch pt.kind {
	case "post-form":
		res, err = c.PostFormRaw(pt.action, hppFormBody(pt.param, values), approved)
	case "post-json":
		res, err = c.PostJSON(pt.action, hppJSONBody(pt.param, values, array), approved)
	default:
		_, res, err = fetchProbe(c, scope, hppQueryURL(pt, values))
	}
	if err != nil || res == nil {
		return nil
	}
	return res
}

// hppLabelURL is the URL recorded on a probe event: the sent URL
// for GET, the action URL for POST.
func hppLabelURL(pt hppDeepPoint, values []string) string {
	if pt.kind == "query" {
		return hppQueryURL(pt, values)
	}
	return pt.action
}

// hppShape is one duplication shape tried per point.
type hppShape struct {
	values []string
	array  bool // post-json only: send the values as one array
	label  string
}

// RunHPPDeep runs the deep HPP test over the inventory's points.
// RunHPPDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunHPPDeepOpts.
func RunHPPDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, HPPDeepStats, []string) {
	return RunHPPDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunHPPDeepOpts is RunHPPDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunHPPDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, HPPDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := HPPDeepStats{}
	deepCap := opts.DeepCap(HPPDeepCap)

	points := CollectHPPDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "hpp-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	ref := hppDeepRef()
	sent := 0
	// fix20261221 nonsense-param control cache, per target+kind:
	// a framework that echoes searchParams diffs on ANY param
	// name, so a duplicated nonsense param diffing too proves
	// echo, not app use of both values (0.146: 27 rows, no
	// control, impact 0). Control runs once per target+kind.
	type hppControl struct{ echo, ran bool }
	controls := map[string]*hppControl{}
	runControl := func(pt hppDeepPoint) (echo, ran bool) {
		key := pt.target + "|" + pt.kind
		if ctl, ok := controls[key]; ok {
			return ctl.echo, ctl.ran
		}
		ctl := &hppControl{}
		controls[key] = ctl
		cpt := pt
		cpt.param = "zzz_shikari_control"
		cb1 := hppDeepSend(c, scope, cpt, []string{hppV1}, false, approved)
		cb2 := hppDeepSend(c, scope, cpt, []string{hppV2}, false, approved)
		cdup := hppDeepSend(c, scope, cpt, []string{hppV1, hppV2}, false, approved)
		stats.Probes += 3
		sent += 3
		if cb1 == nil || cb2 == nil || cdup == nil || cb1.Status != 200 || cb2.Status != 200 || cdup.Status != 200 {
			return false, false
		}
		ctl.ran = true
		ctl.echo = a05inj.DetectHPPMasked(cdup.Body, cb1.Body, cb2.Body, cpt.param, hppV1, hppV2)
		return ctl.echo, ctl.ran
	}
	n := 0
	non200Skipped := 0
	flushNon200 := func() {
		if non200Skipped > 0 {
			skips = append(skips, fmt.Sprintf("hpp-deep: %d point(s) skipped — baselines not live 200 content (error-page diffs are not HPP)", non200Skipped))
		}
	}
	cells := newCellTrack(opts, "hpp-deep", "hpp", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("hpp-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: hpp-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("hpp-deep: cap reached (%d) — remaining points not probed", deepCap))
			flushNon200()
			return out, stats, skips
		}
		// Two single-value baselines first: an app that takes
		// the first value answers like base1, one that takes
		// the last like base2 — neither is HPP.
		cells.begin(pt.target, pt.param, pt.kind)
		sent++
		stats.Probes++
		t0 := time.Now()
		base1 := hppDeepSend(c, scope, pt, []string{hppV1}, false, approved)
		emitProbe(t0, "hpp-deep", pt.param, ref, "", hppLabelURL(pt, []string{hppV1}), base1)
		if base1 == nil {
			continue
		}
		sent++
		stats.Probes++
		t1 := time.Now()
		base2 := hppDeepSend(c, scope, pt, []string{hppV2}, false, approved)
		emitProbe(t1, "hpp-deep", pt.param, ref, "", hppLabelURL(pt, []string{hppV2}), base2)
		if base2 == nil {
			continue
		}
		// Fix-all 2026-12-03 gap 3: a behaviour diff between
		// error pages is noise, not HPP — r6/r7 collected 100
		// HPP probes with zero 200s (403/404/301). A point
		// whose baselines are not live 200 content is skipped,
		// never a candidate.
		if base1.Status != 200 || base2.Status != 200 {
			non200Skipped++
			cells.degraded(fmt.Sprintf("single-value baselines status %d/%d, not live 200 content; error-page diffs are not HPP evidence", base1.Status, base2.Status))
			continue
		}
		cells.control(base1.Status)
		shapes := []hppShape{
			{values: []string{hppV1, hppV2}, label: "a&b"},
			{values: []string{hppV2, hppV1}, label: "b&a"},
			{values: []string{hppV1, hppV1}, label: "a&a"},
		}
		if pt.kind == "post-json" {
			shapes = append(shapes, hppShape{values: []string{hppV1, hppV2}, array: true, label: "array"})
		}
		confirmed := false
		shapesTried, shapesAnswered := 0, 0
		// NEXT133 adaptive ladder: shape pool wahi (3, JSON
		// par 4), volume wahi, kram signal + negative
		// feedback se; challenge par rukna.
		labels := make([]string, len(shapes))
		for i, sh := range shapes {
			labels[i] = sh.label
		}
		ladder := NewLadderQueue("hpp", hppShapeLadderCandidates(labels), len(shapes))
		lsig := baselineSignal(base1)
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
			sh := shapes[candL.Index]
			sent++
			shapesTried++
			stats.Probes++
			t2 := time.Now()
			res := hppDeepSend(c, scope, pt, sh.values, sh.array, approved)
			emitProbe(t2, "hpp-deep", pt.param, ref, "", hppLabelURL(pt, sh.values), res)
			hit := res != nil && res.Status == 200 &&
				a05inj.DetectHPPMasked(res.Body, base1.Body, base2.Body, pt.param, hppV1, hppV2)
			outSig := deriveLadderSignal(base1, res, hppV1)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "hpp-deep", "hpp", pt.target, pt.param, pt.kind, shapesTried, lsig, candL, reasonL, outcome, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			// Same gate for the probe itself: a non-200 probe
			// against 200 baselines is a WAF/error response,
			// not a duplicated-param behaviour diff.
			if res.Status != 200 {
				continue
			}
			shapesAnswered++
			if !hit {
				continue
			}
			confirmed = true
			cells.candidate("duplicate-param-diff", "duplicated param shape "+sh.label+" answered differently from both single-value baselines")
			class := a05inj.HPPValueUse(res.Body, hppV1, hppV2)
			if class == "join" {
				stats.JoinHits++
			} else {
				stats.DiffHits++
			}
			n++
			echo, ctlRan := runControl(pt)
			ctlLabel := "control=nonsense-not-run"
			sev := "Low"
			if ctlRan && echo {
				ctlLabel = "control=nonsense-echo"
				sev = "Info"
			} else if ctlRan {
				ctlLabel = "control=nonsense-clean"
			}
			// fix20261221 per-row hash + diff sizes: the old proof
			// carried one shared marker hash on every row.
			rowSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%d|%d|%d|%s", pt.target, pt.param, sh.label, res.Status, len(base1.Body), len(base2.Body), len(res.Body), class)))
			proof := hppDeepProof(fmt.Sprintf("%s param=%s %s row-sha256:%s diff-bytes base1=%d base2=%d dup=%d", ref, pt.param, ctlLabel, hex.EncodeToString(rowSum[:]), len(base1.Body), len(base2.Body), len(res.Body)), pt)
			candURL := pt.target
			if pt.kind == "query" {
				candURL = hppQueryURL(pt, sh.values)
			}
			out = append(out, cand(mkID("HPP", n), "inj_hpp",
				"HTTP parameter pollution: duplicated param processed differently from either single value (candidate)",
				candURL, sev, "Low", "OWASP:2025 A05", "CWE-235",
				fmt.Sprintf("%s | %s (%s) | shape %s, class %s: duplicated param %q answered differently from both single-value baselines (status %d) after per-request noise is normalised out and the probe echo is masked. A behaviour diff is not confirmed exploitation: confirm the app actually uses both values before reporting.",
					proof, pt.param, pt.kind, sh.label, class, pt.param, res.Status)))
		}
		if confirmed || (shapesTried == len(shapes) && shapesAnswered > 0) {
			cells.methodDone("duplicate-param-diff")
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: hpp-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("hpp-deep: cap reached (%d)", deepCap))
			flushNon200()
			return out, stats, skips
		}
	}
	cells.finish()
	flushNon200()
	return out, stats, skips
}
