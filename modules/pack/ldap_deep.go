// LDAP deep runner (plan/88): the generic probe only checks for
// an LDAP error signature (error disclosure, not confirmed
// injection). This runner tests GET query + POST form + POST JSON
// and adds two confirmation methods: (1) WILDCARD — sending `*`
// returns significantly MORE data than the baseline (the filter
// is evaluated, so the wildcard matches everything); (2) BOOLEAN
// — a wildcard `*` (matches all) and a nonexistent value
// (matches none) produce DIFFERENT responses, while two
// nonexistent values produce the SAME response (the filter is
// really being evaluated, not just erroring). Error-based is kept
// (the generic test) so the deep runner is the only LDAP test.
// One candidate per point per method. Own budget LDAPDeepCap=200.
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

// LDAPDeepCap is the deep LDAP runner's own probe budget.
const LDAPDeepCap = 200

// LDAPDeepStats is what the deep LDAP run reports.
type LDAPDeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
	ErrorHits  int  `json:"error_hits"`
	WildHits   int  `json:"wildcard_hits"`
	BoolHits   int  `json:"bool_hits"`
}

// ldapDeepPoint is one injectable point.
type ldapDeepPoint struct {
	target string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	action string
	page   string
}

// CollectLDAPDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields.
func CollectLDAPDeepPoints(inv discovery.Inventory) []ldapDeepPoint {
	var out []ldapDeepPoint
	for _, ep := range huntSurfaceEndpoints(inv, "ldap-deep") {
		for _, p := range ep.Params {
			if ok, _ := ContextGate("ldap", p, "query", ep.Path, CtxHTMLBody); !ok {
				continue // next20261222 context-mismatch named in surface selection
			}
			out = append(out, ldapDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, ldapDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, ldapDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return out
}

// ldapDeepSend sends one value to one point and returns the response.
func ldapDeepSend(c *core.Client, scope *core.Scope, pt ldapDeepPoint, value string, approved bool) *core.Result {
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

// RunLDAPDeep runs the deep LDAP test over the inventory's points.
// RunLDAPDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunLDAPDeepOpts.
func RunLDAPDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, LDAPDeepStats, []string) {
	return RunLDAPDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunLDAPDeepOpts is RunLDAPDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunLDAPDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, LDAPDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := LDAPDeepStats{}
	deepCap := opts.DeepCap(LDAPDeepCap)

	points := CollectLDAPDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "ldap-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// Error payloads: unbalanced parens (the classic LDAP
	// error trigger).
	errorPayloads := []string{"*", ")(", "*)(", "(((", ")))", "*)(uid=*))(&(uid=*"}
	sent := 0
	baseFail := 0
	n := 0
	cells := newCellTrack(opts, "ldap-deep", "ldap", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("ldap-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: ldap-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ldap-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		base := ldapDeepSend(c, scope, pt, BaselineMarker, approved)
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
		// (1) Error-based, adaptive ladder order (NEXT132).
		errTried := 0
		ladderStopped := false
		ladder := NewLadderQueue("ldap", ladderCandidatesFor("ldap", errorPayloads), len(errorPayloads))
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
			res := ldapDeepSend(c, scope, pt, val, approved)
			sum := sha256.Sum256([]byte(val))
			proof := fmt.Sprintf("magic:ldap sha256:%s param=%s kind=%s scenario=error", hex.EncodeToString(sum[:]), pt.param, pt.kind)
			emitProbe(t0, "ldap-deep", pt.param, "magic:ldap", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit := false
			sig := ""
			if res != nil {
				hit, sig = a05inj.DetectLDAPError(base.Body, res.Body)
			}
			outSig := deriveLadderSignal(base, res, val)
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "ldap-deep", "ldap", pt.target, pt.param, pt.kind, errTried, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if res == nil {
				continue
			}
			if hit {
				confirmed = true
				cells.candidate("error", "LDAP error signature "+sig+" in probe response, absent in baseline")
				stats.ErrorHits++
				n++
				out = append(out, cand(mkID("LDAP", n), "inj_ldap",
					"LDAP error disclosed: LDAP error signature appears after the probe (candidate)",
					candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-90",
					fmt.Sprintf("%s | %s (%s) | LDAP error signature %q in the probe response, absent in the baseline. Error disclosure is not confirmed injection: confirm with a second probe before reporting.",
						proof, pt.param, pt.kind, sig)))
			}
		}
		if confirmed || errTried == len(errorPayloads) {
			cells.methodDone("error")
		}
		// (2) Wildcard: `*` returns significantly MORE data than
		// the baseline (the filter is evaluated, so the wildcard
		// matches everything). A 50%+ body growth is the bar.
		if !confirmed && !ladderStopped && sent < deepCap {
			sent++
			stats.Probes++
			t0 := time.Now()
			res := ldapDeepSend(c, scope, pt, "*", approved)
			sum := sha256.Sum256([]byte("*"))
			proof := fmt.Sprintf("magic:ldap sha256:%s param=%s kind=%s scenario=wildcard", hex.EncodeToString(sum[:]), pt.param, pt.kind)
			emitProbe(t0, "ldap-deep", pt.param, "magic:ldap", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "*"), res)
			if res != nil {
				cells.methodDone("wildcard")
			}
			if res != nil && base.BodyLength > 0 && res.BodyLength > base.BodyLength*3/2 {
				confirmed = true
				cells.candidate("wildcard", "wildcard * returned 50%+ more data than baseline")
				stats.WildHits++
				n++
				out = append(out, cand(mkID("LDAP", n), "inj_ldap",
					"LDAP injection: wildcard returns significantly more data (candidate)",
					candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-90",
					fmt.Sprintf("%s | %s (%s) | wildcard `*` returned %d bytes vs baseline %d bytes (50%%+ growth). Confirm the filter is evaluated before reporting.",
						proof, pt.param, pt.kind, res.BodyLength, base.BodyLength)))
			}
		}
		// (3) Boolean: `*` (matches all) and a nonexistent value
		// (matches none) produce DIFFERENT responses, while two
		// different nonexistent values produce the SAME response.
		// This proves the filter is really evaluated. The
		// nonexistent values are 1 char, the same length as `*`,
		// so a reflecting endpoint cannot "differ" by length alone.
		if !confirmed && !ladderStopped && sent+2 < deepCap {
			sent++
			stats.Probes++
			t0 := time.Now()
			resWild := ldapDeepSend(c, scope, pt, "*", approved)
			emitProbe(t0, "ldap-deep", pt.param, "magic:ldap", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "*"), resWild)
			if resWild == nil {
				continue
			}
			sent++
			stats.Probes++
			t1 := time.Now()
			resNone1 := ldapDeepSend(c, scope, pt, "z", approved)
			emitProbe(t1, "ldap-deep", pt.param, "magic:ldap", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "z"), resNone1)
			if resNone1 == nil {
				continue
			}
			sent++
			stats.Probes++
			t2 := time.Now()
			resNone2 := ldapDeepSend(c, scope, pt, "y", approved)
			emitProbe(t2, "ldap-deep", pt.param, "magic:ldap", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "y"), resNone2)
			if resNone2 == nil {
				continue
			}
			cells.methodDone("boolean")
			wildDiff := !sqliBodySimilar(resWild, resNone1)
			noneSame := sqliBodySimilar(resNone1, resNone2)
			if wildDiff && noneSame {
				confirmed = true
				cells.candidate("boolean", "wildcard differs from nonexistent values, two nonexistent values agree")
				stats.BoolHits++
				n++
				sum := sha256.Sum256([]byte("*"))
				proof := fmt.Sprintf("magic:ldap sha256:%s param=%s kind=%s scenario=boolean", hex.EncodeToString(sum[:]), pt.param, pt.kind)
				out = append(out, cand(mkID("LDAP", n), "inj_ldap",
					"LDAP injection: boolean test — wildcard differs, two nonexistent values agree (candidate)",
					candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-90",
					fmt.Sprintf("%s | %s (%s) | `*` (len %d) differs from nonexistent (len %d), while two nonexistent values agree (len %d vs %d). Confirm the filter is evaluated before reporting.",
						proof, pt.param, pt.kind, resWild.BodyLength, resNone1.BodyLength, resNone1.BodyLength, resNone2.BodyLength)))
			}
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: ldap-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ldap-deep: cap reached (%d)", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("ldap-deep", baseFail, len(points)))
	}
	return out, stats, skips
}

// ReconfirmLDAPDeep replays an inj_ldap deep-runner candidate from its
// proof tokens (plan/89): the runner's proofs carry hand-built values
// (`*`, `z`, unbalanced parens), not magic payloads, so the generic
// magic-hash reconfirm cannot load them ("magic payload unloadable"
// — the twin proof-88 gate lost EV-LDAP-001 to exactly that). This
// replays the exact scenario the runner used — error, wildcard or
// boolean — against a fresh baseline and confirms only if the signal
// reproduces.
func ReconfirmLDAPDeep(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	kind := proofField(cd.Proof, "kind=")
	scenario := proofField(cd.Proof, "scenario=")
	if param == "" || kind == "" || scenario == "" {
		return false, "no param/kind/scenario in proof — cannot reconfirm"
	}
	target := stripQuery(cd.URL)
	pt := ldapDeepPoint{target: target, param: param, kind: kind, action: target, page: target}
	send := func(v string) *core.Result {
		return ldapDeepSend(c, c.Scope, pt, v, true)
	}
	base := send(BaselineMarker)
	if base == nil {
		return false, "baseline re-fetch failed"
	}
	switch scenario {
	case "error":
		// Same list as the runner's errorPayloads.
		for _, val := range []string{"*", ")(", "*)(", "(((", ")))", "*)(uid=*))(&(uid=*"} {
			res := send(val)
			if res == nil {
				continue
			}
			if hit, sig := a05inj.DetectLDAPError(base.Body, res.Body); hit {
				return true, fmt.Sprintf("reproduced: LDAP error signature %q again", sig)
			}
		}
		return false, "no LDAP error signature on re-probe"
	case "wildcard":
		res := send("*")
		if res == nil {
			return false, "wildcard re-probe failed"
		}
		if base.BodyLength > 0 && res.BodyLength > base.BodyLength*3/2 {
			return true, fmt.Sprintf("reproduced: wildcard returned %d bytes vs baseline %d bytes", res.BodyLength, base.BodyLength)
		}
		return false, "no wildcard body growth on re-probe"
	case "boolean":
		// Same values as the runner: `*` (1 char) vs two
		// nonexistent 1-char values, so a reflecting endpoint
		// cannot "differ" by length alone.
		resWild := send("*")
		resNone1 := send("z")
		resNone2 := send("y")
		if resWild == nil || resNone1 == nil || resNone2 == nil {
			return false, "boolean re-probe failed"
		}
		if !sqliBodySimilar(resWild, resNone1) && sqliBodySimilar(resNone1, resNone2) {
			return true, "reproduced: wildcard differs, two nonexistent values agree"
		}
		return false, "no boolean wildcard/nonexistent contrast on re-probe"
	default:
		return false, "unknown LDAP scenario " + scenario
	}
}
