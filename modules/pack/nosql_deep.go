// NoSQL deep runner (plan/88): the generic probe only checks for
// a NoSQL error signature (error disclosure, not confirmed
// injection). This runner tests GET query + POST form + POST JSON
// and adds a BOOLEAN method: `{"$ne":"x"}` (matches all) vs
// `{"$eq":"x"}` / `{"$eq":"y"}` (match none) — all three are 11
// chars, so a reflecting endpoint cannot "differ" by length alone.
// Error-based is kept (the generic test) so the deep runner is the
// only NoSQL test. One candidate per point per method. Own budget
// NoSQLDeepCap=200.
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

// NoSQLDeepCap is the deep NoSQL runner's own probe budget.
const NoSQLDeepCap = 200

// NoSQLDeepStats is what the deep NoSQL run reports.
type NoSQLDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	ErrorHits  int  `json:"error_hits"`
	BoolHits   int  `json:"bool_hits"`
}

// nosqlDeepPoint is one injectable point.
type nosqlDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
}

// CollectNoSQLDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectNoSQLDeepPoints(inv discovery.Inventory) []nosqlDeepPoint {
	var out []nosqlDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "nosql-deep") {
		for _, p := range ep.Params {
			if ok, _ := ContextGate("nosql", p, "query", ep.Path, CtxHTMLBody); !ok {
				continue // next20261222 context-mismatch named in surface selection
			}
			out = append(out, nosqlDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, nosqlDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, nosqlDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return out
}

// nosqlDeepSend sends one value to one point and returns the response.
func nosqlDeepSend(c *core.Client, scope *core.Scope, pt nosqlDeepPoint, value string, approved bool) *core.Result {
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

// RunNoSQLDeep runs the deep NoSQL test over the inventory's points.
// RunNoSQLDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunNoSQLDeepOpts.
func RunNoSQLDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, NoSQLDeepStats, []string) {
	return RunNoSQLDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunNoSQLDeepOpts is RunNoSQLDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunNoSQLDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, NoSQLDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := NoSQLDeepStats{}
	deepCap := opts.DeepCap(NoSQLDeepCap)

	points := CollectNoSQLDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "nosql-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// Error payloads: MongoDB operator injections. The twin's
	// /nosql fires on $ne / $gt; real stacks also error on $where,
	// $regex, $or, $in. Server-side-JS lines ($where with sleep,
	// mapReduce, function() are NOT sent — they execute code.
	errorPayloads := []string{
		`{"$ne":""}`,
		`{"$gt":""}`,
		`{"$regex":".*"}`,
		`{"$or":[{"a":"b"}]}`,
		`{"$in":[]}`,
		`{"$exists":true}`,
		`$ne`,
		`$gt`,
	}
	sent := 0
	baseFail := 0
	n := 0
	cells := newCellTrack(opts, "nosql-deep", "nosql", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("nosql-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: nosql-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("nosql-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		base := nosqlDeepSend(c, scope, pt, BaselineMarker, approved)
		if base == nil {
			baseFail++
			continue
		}
		cells.control(base.Status)
		emitProfileObservation(opts, pt.target, pt.param, pt.kind, "baseline", base, baselineSignal(base)) // NEXT132 charan B, extra request 0
		confirmed := false
		candURL := pt.target
		if pt.kind == "query" {
			candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
		}
		// (1) Error-based, adaptive ladder order (NEXT132):
		// pool wahi 8, volume wahi, kram signal se.
		errTried := 0
		ladderStopped := false
		ladder := NewLadderQueue("nosql", ladderCandidatesFor("nosql", errorPayloads), len(errorPayloads))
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
			sent++
			errTried++
			stats.Probes++
			t0 := time.Now()
			res := nosqlDeepSend(c, scope, pt, val, approved)
			sum := sha256.Sum256([]byte(val))
			proof := fmt.Sprintf("magic:nosqli sha256:%s param=%s kind=%s scenario=error", hex.EncodeToString(sum[:]), pt.param, pt.kind)
			emitProbe(t0, "nosql-deep", pt.param, "magic:nosqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit := false
			sig := ""
			if res != nil {
				hit, sig = a05inj.DetectNoSQLError(base.Body, res.Body)
			}
			outSig := deriveLadderSignal(base, res, val)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "nosql-deep", "nosql", pt.target, pt.param, pt.kind, errTried, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			if hit {
				confirmed = true
				cells.candidate("error", "NoSQL error signature "+sig+" in probe response, absent in baseline")
				stats.ErrorHits++
				n++
				out = append(out, cand(mkID("NOSQL", n), "inj_nosql",
					"NoSQL error disclosed: NoSQL error signature appears after the probe (candidate)",
					candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-943",
					fmt.Sprintf("%s | %s (%s) | NoSQL error signature %q in the probe response, absent in the baseline. Error disclosure is not confirmed injection: confirm with a second probe before reporting.",
						proof, pt.param, pt.kind, sig)))
			}
		}
		if confirmed || errTried == len(errorPayloads) {
			cells.methodDone("error")
		}
		// (2) Boolean: `{"$ne":"x"}` (matches all) vs
		// `{"$eq":"x"}` / `{"$eq":"y"}` (match none). All three
		// are 11 chars, so a reflecting endpoint cannot "differ"
		// by length alone. Signal: the $ne response differs from
		// both $eq responses, while the two $eq responses agree.
		if !confirmed && !ladderStopped && sent+2 < deepCap {
			sent++
			stats.Probes++
			t0 := time.Now()
			resTrue := nosqlDeepSend(c, scope, pt, `{"$ne":"x"}`, approved)
			emitProbe(t0, "nosql-deep", pt.param, "magic:nosqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `{"$ne":"x"}`), resTrue)
			if resTrue == nil {
				continue
			}
			sent++
			stats.Probes++
			t1 := time.Now()
			resFalse1 := nosqlDeepSend(c, scope, pt, `{"$eq":"x"}`, approved)
			emitProbe(t1, "nosql-deep", pt.param, "magic:nosqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `{"$eq":"x"}`), resFalse1)
			if resFalse1 == nil {
				continue
			}
			sent++
			stats.Probes++
			t2 := time.Now()
			resFalse2 := nosqlDeepSend(c, scope, pt, `{"$eq":"y"}`, approved)
			emitProbe(t2, "nosql-deep", pt.param, "magic:nosqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, `{"$eq":"y"}`), resFalse2)
			if resFalse2 == nil {
				continue
			}
			cells.methodDone("boolean")
			trueDiff := !sqliBodySimilar(resTrue, resFalse1)
			falseSame := sqliBodySimilar(resFalse1, resFalse2)
			if trueDiff && falseSame {
				confirmed = true
				cells.candidate("boolean", "$ne differs from both $eq responses, two $eq values agree")
				stats.BoolHits++
				n++
				sum := sha256.Sum256([]byte(`{"$ne":"x"}`))
				proof := fmt.Sprintf("magic:nosqli sha256:%s param=%s kind=%s scenario=boolean", hex.EncodeToString(sum[:]), pt.param, pt.kind)
				out = append(out, cand(mkID("NOSQL", n), "inj_nosql",
					"NoSQL injection: boolean test — $ne differs, two $eq values agree (candidate)",
					candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-943",
					fmt.Sprintf("%s | %s (%s) | `{\"$ne\":\"x\"}` (len %d) differs from `{\"$eq\":\"x\"}` (len %d), while two $eq values agree (len %d vs %d). Confirm the query is evaluated before reporting.",
						proof, pt.param, pt.kind, resTrue.BodyLength, resFalse1.BodyLength, resFalse1.BodyLength, resFalse2.BodyLength)))
			}
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: nosql-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("nosql-deep: cap reached (%d)", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("nosql-deep", baseFail, len(points)))
	}
	return out, stats, skips
}

// ReconfirmNoSQLDeep replays an inj_nosql deep-runner candidate from
// its proof tokens (plan/89): the runner's proofs carry hand-built
// operator values (`{"$ne":""}`, `{"$ne":"x"}`), not magic payloads,
// so the generic magic-hash reconfirm cannot load them ("magic
// payload unloadable" — the twin proof-88 gate lost EV-NOSQL-001 to
// exactly that). This replays the exact scenario the runner used —
// error or boolean — against a fresh baseline and confirms only if
// the signal reproduces.
func ReconfirmNoSQLDeep(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	kind := proofField(cd.Proof, "kind=")
	scenario := proofField(cd.Proof, "scenario=")
	if param == "" || kind == "" || scenario == "" {
		return false, "no param/kind/scenario in proof — cannot reconfirm"
	}
	target := stripQuery(cd.URL)
	pt := nosqlDeepPoint{target: target, param: param, kind: kind, action: target, page: target}
	send := func(v string) *core.Result {
		return nosqlDeepSend(c, c.Scope, pt, v, true)
	}
	base := send(BaselineMarker)
	if base == nil {
		return false, "baseline re-fetch failed"
	}
	switch scenario {
	case "error":
		// Same list as the runner's errorPayloads (server-side-JS
		// lines are never sent, same as the runner).
		for _, val := range []string{
			`{"$ne":""}`,
			`{"$gt":""}`,
			`{"$regex":".*"}`,
			`{"$or":[{"a":"b"}]}`,
			`{"$in":[]}`,
			`{"$exists":true}`,
			`$ne`,
			`$gt`,
		} {
			res := send(val)
			if res == nil {
				continue
			}
			if hit, sig := a05inj.DetectNoSQLError(base.Body, res.Body); hit {
				return true, fmt.Sprintf("reproduced: NoSQL error signature %q again", sig)
			}
		}
		return false, "no NoSQL error signature on re-probe"
	case "boolean":
		// Same values as the runner: all three are 11 chars, so a
		// reflecting endpoint cannot "differ" by length alone.
		resTrue := send(`{"$ne":"x"}`)
		resFalse1 := send(`{"$eq":"x"}`)
		resFalse2 := send(`{"$eq":"y"}`)
		if resTrue == nil || resFalse1 == nil || resFalse2 == nil {
			return false, "boolean re-probe failed"
		}
		if !sqliBodySimilar(resTrue, resFalse1) && sqliBodySimilar(resFalse1, resFalse2) {
			return true, "reproduced: $ne differs, two $eq values agree"
		}
		return false, "no boolean $ne/$eq contrast on re-probe"
	default:
		return false, "unknown NoSQL scenario " + scenario
	}
}
