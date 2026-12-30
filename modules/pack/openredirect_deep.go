// Open-redirect deep runner (plan/88): each redirect param gets
// its OWN environment — GET query, POST form, POST JSON — with the
// full open-redirect magic set (12 payloads per point, not the
// generic probe's 5), and a confirmation chain instead of a single
// first-Location check. The chain is followed hop by hop (up to 3)
// and the FINAL landing host must be off-scope (attacker
// controlled); a first hop that is off-scope but bounces back
// in-scope is NOT a hit, and a chain that only leaves scope after
// an in-scope hop IS a hit (the generic probe missed it). The
// baseline (benign value) must NOT redirect off-scope — the
// redirect must be param-driven, not static. The runner never
// requests an off-scope host: when a Location is off-scope the
// chain ends there, and that IS the evidence.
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
)

// H15DeepCap is the deep open-redirect runner's own probe budget,
// separate from the generic ProbeCap.
const H15DeepCap = 200

// H15DeepMaxHops is how far a redirect chain is followed.
const H15DeepMaxHops = 3

// H15DeepSample is the per-point payload count: the full
// open-redirect magic set, not the generic 5-sample.
const H15DeepSample = 12

// H15DeepStats is what the deep open-redirect run reports.
type H15DeepStats struct {
	Points     int  `json:"points"`
	Probes     int  `json:"probes"`
	Capped     bool `json:"capped"`
	POSTPoints int  `json:"post_points"`
}

// h15DeepPoint is one redirect point: where the param lives.
type h15DeepPoint struct {
	target string // URL to send to (no query for POST kinds)
	param  string // param name
	kind   string // "query" | "post-form" | "post-json"
	action string // POST target URL (post-form / post-json only)
	page   string // page the point came from
}

// h15RedirectNames are the param names that most often drive a
// redirect. Points with one of these names are tested first, so
// the budget goes to the likeliest sinks before the long tail.
var h15RedirectNames = map[string]bool{
	"next": true, "return": true, "url": true, "redirect": true,
	"continue": true, "target": true, "dest": true, "r": true,
	"u": true, "to": true, "goto": true, "back": true,
	"referer": true, "returnurl": true, "return_to": true,
	"redirect_to": true, "redirect_url": true, "next_url": true,
	"forward": true, "callback": true, "link": true, "href": true,
}

// CollectOpenRedirectDeepPoints gathers redirect points from the
// inventory: GET query params, POST form fields, and POST JSON
// fields. Redirect-named params come first; the rest follow in
// inventory order.
func CollectOpenRedirectDeepPoints(inv discovery.Inventory) []h15DeepPoint {
	var named, other []h15DeepPoint
	add := func(p h15DeepPoint) {
		if h15RedirectNames[strings.ToLower(p.param)] {
			named = append(named, p)
		} else {
			other = append(other, p)
		}
	}
	for _, ep := range huntSurfaceEndpoints(inv, "open-redirect-deep") {
		for _, p := range ep.Params {
			add(h15DeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				add(h15DeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL})
			}
		}
		for _, jf := range ep.JSONFields {
			add(h15DeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
	}
	return append(named, other...)
}

// openRedirectURLValue extracts the URL from an open-redirect
// magic payload: the generator emits `param=url` pairs, so the
// value is the part after the first "="; a bare URL passes
// through unchanged. (The generic H15 loop sets the whole pair
// as the value, which mangles the magic payloads — this runner
// does not.)
func openRedirectURLValue(text string) string {
	if i := strings.Index(text, "="); i >= 0 {
		return strings.TrimSpace(text[i+1:])
	}
	return strings.TrimSpace(text)
}

// h15DeepPayloads loads the open-redirect magic set (12 per
// point), converted to the vendored Payload shape so the proof
// carries a magic ref + SHA-256.
func h15DeepPayloads(approved bool) []payloads.Payload {
	got, err := payloads.Sample("open-redirect", approved, H15DeepSample)
	if err != nil || len(got) == 0 {
		return nil
	}
	out := make([]payloads.Payload, 0, len(got))
	for _, mp := range got {
		out = append(out, magicPayload(mp))
	}
	return out
}

// followRedirectChain follows a redirect chain starting from a
// no-redirect GET, up to maxHops. It returns the chain of
// absolute Locations and the final off-scope host ("" when the
// chain never leaves scope). It NEVER requests an off-scope host:
// when a Location is off-scope the chain ends there, and that
// host IS the evidence.
func followRedirectChain(c *core.Client, scope *core.Scope, startURL string, maxHops int) (chain []string, finalHost string, sent bool, firstStatus int) {
	chain, finalHost, sent, firstStatus, _ = followRedirectChainLoc(c, scope, startURL, maxHops)
	return chain, finalHost, sent, firstStatus
}

// followRedirectChainLoc wahi chain hai, pehle hop ka raw
// Location bhi deta hai (NEXT135 ladder signal: Location
// shape hi filter naksha hai). Off-scope host request
// kabhi nahi, waisa hi.
func followRedirectChainLoc(c *core.Client, scope *core.Scope, startURL string, maxHops int) (chain []string, finalHost string, sent bool, firstStatus int, firstLocation string) {
	current := startURL
	for i := 0; i < maxHops; i++ {
		res, err := c.GetNoRedirect(current)
		if err != nil || res == nil {
			return chain, "", sent, firstStatus, firstLocation
		}
		if !sent {
			firstStatus = res.Status // laneN6: first-hop status for the probe event
			firstLocation = res.Headers.Get("Location")
		}
		sent = true
		if res.Status < 300 || res.Status >= 400 {
			return chain, "", sent, firstStatus, firstLocation
		}
		loc := res.Headers.Get("Location")
		if loc == "" {
			return chain, "", sent, firstStatus, firstLocation
		}
		abs := resolveRef(current, loc)
		chain = append(chain, abs)
		lu, lerr := url.Parse(abs)
		if lerr != nil || lu.Host == "" {
			// Relative redirect — same host, follow it.
			current = abs
			continue
		}
		if !scope.HostAllowed(lu.Hostname()) {
			return chain, lu.Hostname(), sent, firstStatus, firstLocation
		}
		current = abs
	}
	return chain, "", sent, firstStatus, firstLocation
}

// h15DeepSend sends one redirect payload to one point and returns
// the chain + final off-scope host. GET query points go through
// the probe URL; POST form points send a form-encoded body;
// POST JSON points send a JSON body with the field set.
func h15DeepSend(c *core.Client, scope *core.Scope, pt h15DeepPoint, value string, approved bool) (chain []string, finalHost string, sent bool, firstStatus int, firstLocation string) {
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		body.Set(pt.param, value)
		res, err := c.PostForm(pt.action, body, approved)
		if err != nil || res == nil {
			return nil, "", false, 0, ""
		}
		// The POST response itself may be the redirect; follow
		// the chain from the POST target with the same body.
		if res.Status >= 300 && res.Status < 400 {
			loc := res.Headers.Get("Location")
			if loc == "" {
				return nil, "", true, res.Status, res.Headers.Get("Location")
			}
			abs := resolveRef(pt.action, loc)
			lu, lerr := url.Parse(abs)
			if lerr == nil && lu.Host != "" && !scope.HostAllowed(lu.Hostname()) {
				return []string{abs}, lu.Hostname(), true, res.Status, loc
			}
			if lerr == nil && lu.Host != "" {
				ch, fh, _, _ := followRedirectChain(c, scope, abs, H15DeepMaxHops-1)
				return ch, fh, true, res.Status, loc
			}
			ch, fh, _, _ := followRedirectChain(c, scope, abs, H15DeepMaxHops-1)
			return ch, fh, true, res.Status, loc
		}
		return nil, "", true, res.Status, res.Headers.Get("Location")
	case "post-json":
		b, _ := json.Marshal(map[string]string{pt.param: value})
		res, err := c.PostJSON(pt.action, b, approved)
		if err != nil || res == nil {
			return nil, "", false, 0, ""
		}
		if res.Status >= 300 && res.Status < 400 {
			loc := res.Headers.Get("Location")
			if loc == "" {
				return nil, "", true, res.Status, res.Headers.Get("Location")
			}
			abs := resolveRef(pt.action, loc)
			lu, lerr := url.Parse(abs)
			if lerr == nil && lu.Host != "" && !scope.HostAllowed(lu.Hostname()) {
				return []string{abs}, lu.Hostname(), true, res.Status, loc
			}
			ch, fh, _, _ := followRedirectChain(c, scope, abs, H15DeepMaxHops-1)
			return ch, fh, true, res.Status, loc
		}
		return nil, "", true, res.Status, res.Headers.Get("Location")
	default: // "query"
		return followRedirectChainLoc(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value), H15DeepMaxHops)
	}
}

// RunOpenRedirectDeep runs the deep open-redirect test over the
// inventory's points. It returns candidates, stats, and skip
// notes. A candidate needs BOTH: the payload's chain ends at an
// off-scope host, AND the baseline (benign value) does NOT.
// RunOpenRedirectDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunOpenRedirectDeepOpts.
func RunOpenRedirectDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, H15DeepStats, []string) {
	return RunOpenRedirectDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunOpenRedirectDeepOpts is RunOpenRedirectDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunOpenRedirectDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, H15DeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := H15DeepStats{}
	deepCap := opts.DeepCap(H15DeepCap)

	points := CollectOpenRedirectDeepPoints(inv)
	stats.Points = len(points)
	for _, p := range points {
		if p.kind != "query" {
			stats.POSTPoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "openredirect-deep: no injectable points in the inventory (no params, no forms, no JSON fields)")
		return out, stats, skips
	}

	payloadsList := h15DeepPayloads(approved)
	if len(payloadsList) == 0 {
		skips = append(skips, "openredirect-deep: no open-redirect magic payloads loaded")
		return out, stats, skips
	}

	sent := 0
	blocked := 0
	n := 0
	cells := newCellTrack(opts, "openredirect-deep", "open-redirect", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("open-redirect-deep"))
			return out, stats, skips
		}
		// Baseline: the same point with a benign value. If the
		// baseline ALSO redirects off-scope, the redirect is
		// static (not param-driven) and the point is skipped.
		cells.begin(pt.target, pt.param, pt.kind)
		_, baseHost, _, baseStatus, baseLoc := h15DeepSend(c, scope, pt, BaselineMarker, approved)
		if baseHost != "" {
			cells.degraded("baseline with benign value already redirects off-scope to " + baseHost + "; redirect is static, param-driven test inconclusive")
			continue
		}
		cells.control(baseStatus)
		payloadsTried, payloadsAnswered := 0, 0
		// NEXT135 adaptive ladder: wahi 12 magic value, kram
		// Location-shape signal se; volume cap pool size hi.
		values := make([]string, 0, len(payloadsList))
		byValue := map[string]int{}
		for i, p := range payloadsList {
			v := openRedirectURLValue(p.Text)
			values = append(values, v)
			if _, ok := byValue[v]; !ok {
				byValue[v] = i
			}
		}
		ladder := NewLadderQueue("open-redirect", openRedirectLadderCandidates(values), len(values))
		lsig := redirectLadderSignal(BaselineMarker, baseLoc, baseStatus, "")
		for {
			candL, reasonL, okL := ladder.Next(lsig)
			if !okL {
				if stopped, why := ladder.Stopped(); stopped {
					cells.degraded("ladder-stop: " + why)
				}
				break
			}
			p := payloadsList[byValue[candL.Text]]
			if sent >= deepCap {
				stats.Capped = true
				cells.finish()
				cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: openredirect-deep cap %d reached before this point was probed", deepCap))
				skips = append(skips, fmt.Sprintf("openredirect-deep: cap reached (%d) — remaining points not probed", deepCap))
				return out, stats, skips
			}
			val := openRedirectURLValue(p.Text)
			if val == "" {
				continue
			}
			t0 := time.Now()
			chain, finalHost, wasSent, firstStatus, firstLoc := h15DeepSend(c, scope, pt, val, approved)
			if !wasSent {
				// Lane L: circuit-blocked/transport-failed send
				// is not a sent probe; count and journal only
				// confirmed sends, name the blocked surface.
				blocked++
				ladder.Feedback(candL, "clean")
				continue
			}
			sent++
			payloadsTried++
			stats.Probes++
			// Emit one probe event per sent payload (the chain
			// is the evidence; the event carries the first
			// hop's URL).
			ref, enc := probeEventRef(p)
			emitProbeSent(t0, "h15-deep", pt.param, ref, enc, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), firstStatus)
			payloadsAnswered++
			outSig := redirectLadderSignal(val, firstLoc, firstStatus, finalHost)
			outcome := "clean"
			if finalHost != "" {
				outcome = "candidate"
			}
			emitLadderRung(opts, "open-redirect-deep", "open-redirect", pt.target, pt.param, pt.kind, payloadsTried, lsig, candL, reasonL, outcome, outSig)
			ladder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if finalHost == "" {
				continue
			}
			cells.candidate("redirect-chain", "param value drives redirect chain to off-scope host "+finalHost+"; baseline does not redirect off-scope")
			n++
			sum := sha256.Sum256([]byte(val))
			proof := fmt.Sprintf("magic:open-redirect sha256:%s param=%s", hex.EncodeToString(sum[:]), pt.param)
			candURL := pt.target
			if pt.kind == "query" {
				candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
			}
			// H15D namespace (follow-up to defect (e), 2026-12-04):
			// the deep runner mints its own EV-H15D-* IDs.
			// inventory.go's h15_oauth hunter mints EV-H15-* from
			// a shared counter, so the deep runner sharing the H15
			// prefix collided with it (same ID, different
			// evidence) and the partial-file merge dedups by ID.
			// Routing is by module (h15_payload), never by ID
			// prefix, so the rename changes no dispatch.
			out = append(out, cand(mkID("H15D", n), "h15_payload",
				"Open redirect: parameter value drives a redirect chain to an off-scope host (candidate)",
				candURL, "Medium", "Medium", "OWASP:2025 A01", "CWE-601",
				fmt.Sprintf("%s | %s (%s) | payload %s | chain %d hop(s) to off-scope host %s. Baseline does not redirect off-scope. Confirm the redirect is attacker-controlled before reporting.",
					proof, pt.param, pt.kind, val, len(chain), finalHost)))
		}
		if payloadsTried == len(payloadsList) && payloadsAnswered > 0 {
			cells.methodDone("redirect-chain")
		}
	}
	cells.finish()
	if blocked > 0 {
		skips = append(skips, baselineFailSkip("openredirect-deep", blocked, len(points)))
	}
	return out, stats, skips
}
