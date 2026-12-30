// SSRF deep runner (plan/88): each URL-sink param gets its OWN
// environment — GET query, POST form, POST JSON — with 8 markers
// per sink (2 tokens/schemes x 4 encodings), instead of the generic
// probe's 2 (OAST) or 5 (example.com) markers on GET query params
// only. Evidence is the same as the generic probe, and the same
// traps stay shut: an OAST callback is High, fetched content
// ("Example Domain" in body, not baseline) is Medium, a redirect
// to the marker host is NOT evidence (that is open redirect), and
// a mere echo of the marker URL is NOT evidence. No internal /
// metadata probing — SSRF testing is external-marker only.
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
	"shikari/core/gate"
	"shikari/core/oast"
	"shikari/discovery"
)

// SSRFDeepCap is the deep SSRF runner's own probe budget, separate
// from the generic ProbeCap, so deep SSRF cannot starve the other
// classes and vice versa.
const SSRFDeepCap = 200

// SSRFDeepStats is what the deep SSRF run reports.
type SSRFDeepStats struct {
	Sinks     int  `json:"sinks"`
	Probes    int  `json:"probes"`
	Capped    bool `json:"capped"`
	OAST      bool `json:"oast"`
	POSTSinks int  `json:"post_sinks"`
}

// ssrfDeepSink is one URL-sink point: where the param lives.
type ssrfDeepSink struct {
	target string // URL to send to (no query for POST kinds)
	param  string // sink param name
	kind   string // "query" | "post-form" | "post-json"
	action string // POST target URL (post-form / post-json only)
	page   string // page the point came from (for the candidate URL)
}

// CollectSSRFDeepSinks gathers URL-sink points from the inventory:
// GET query params, POST form fields, and POST JSON fields whose
// name is one of the 12 sink params. POST forms are no longer
// skipped (the generic probe counts but never probes them).
func CollectSSRFDeepSinks(inv discovery.Inventory) []ssrfDeepSink {
	var out []ssrfDeepSink
	// Batch14: dedupe identical sinks (the same endpoint row
	// repeated by several tools minted duplicate probe sets and
	// burned the cap) and skip static rows.
	seen := map[string]bool{}
	add := func(sink ssrfDeepSink) {
		key := strings.ToLower(sink.target + "|" + sink.param + "|" + sink.kind)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, sink)
	}
	for _, ep := range huntSurfaceEndpoints(inv, "ssrf-deep") {
		if ep.Kind == "static" {
			continue
		}
		for _, p := range ep.Params {
			if ssrfSinkParams[strings.ToLower(p)] {
				add(ssrfDeepSink{
					target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL,
				})
			}
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				if ssrfSinkParams[strings.ToLower(in)] {
					add(ssrfDeepSink{
						target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL,
					})
				}
			}
		}
		for _, jf := range ep.JSONFields {
			if ssrfSinkParams[strings.ToLower(jf)] {
				add(ssrfDeepSink{
					target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL,
				})
			}
		}
	}
	return out
}

// ssrfDeepMarker is one marker value sent to a sink, with its
// proof ref. It mirrors the generic probe's ssrfMarker (which
// stays local to RunPayloadProbe) so the two runners do not
// share a type.
type ssrfDeepMarker struct {
	value string // sent as the param value
	token string // "" for example.com markers
	ref   string // event ref
	enc   string // event encoding
	proof string // proof ref (oast ref or magic ref)
}

// ssrfDeepMarkers builds the 8 markers for one sink. With a
// collaborator configured: 2 fresh tokens x 4 variants (raw,
// URL-encoded, double-encoded, trailing path). Without one: the
// example.com marker set, 2 schemes x 4 variants. Every marker
// carries its own proof ref.
func ssrfDeepMarkers(oastURL string, oastOK bool, param string) []ssrfDeepMarker {
	var markers []ssrfDeepMarker
	if oastOK {
		// Wave4: one token per marker VARIANT (was: one token
		// shared by 4 encodings), so a callback names the exact
		// encoding that fired, not just the sink.
		encs := []string{"raw", "urlenc", "double-urlenc", "trailing-path"}
		for i := 0; i < 8; i++ {
			tok := oast.PointToken(fmt.Sprintf("s%d", i+1))
			base := oast.MarkerURL(oastURL, tok)
			v := base
			switch encs[i%4] {
			case "urlenc":
				v = url.QueryEscape(base)
			case "double-urlenc":
				v = url.QueryEscape(url.QueryEscape(base))
			case "trailing-path":
				v = base + "/p"
			}
			sum := sha256.Sum256([]byte(base))
			proof := fmt.Sprintf("oast:%s sha256:%s param=%s enc=%s", tok, hex.EncodeToString(sum[:]), param, encs[i%4])
			markers = append(markers, ssrfDeepMarker{value: v, token: tok, ref: "oast:" + tok, enc: encs[i%4], proof: proof})
		}
		return markers
	}
	// No collaborator: example.com markers, http + https, each in
	// 4 variants. The detector is the fetched content
	// ("Example Domain"), never a redirect or an echo.
	for _, scheme := range []string{"http", "https"} {
		base := scheme + "://example.com/"
		variants := []string{
			base,
			url.QueryEscape(base),
			url.QueryEscape(url.QueryEscape(base)),
			base + "x",
		}
		for _, v := range variants {
			sum := sha256.Sum256([]byte(v))
			proof := fmt.Sprintf("magic:ssrf-safe sha256:%s param=%s", hex.EncodeToString(sum[:]), param)
			markers = append(markers, ssrfDeepMarker{value: v, token: "", ref: "magic:ssrf-safe", enc: "", proof: proof})
		}
	}
	return markers
}

// ssrfDeepSend sends one marker to one sink and returns the
// response (or nil on error). GET query sinks go through the
// probe URL; POST form sinks send a form-encoded body; POST JSON
// sinks send a JSON body with the sink field set to the marker.
func ssrfDeepSend(c *core.Client, scope *core.Scope, sink ssrfDeepSink, value string, approved bool) *core.Result {
	switch sink.kind {
	case "post-form":
		body := url.Values{}
		body.Set(sink.param, value)
		res, err := c.PostForm(sink.action, body, approved)
		if err != nil || res == nil {
			return nil
		}
		return res
	case "post-json":
		payload := map[string]string{sink.param: value}
		b, _ := json.Marshal(payload)
		res, err := c.PostJSON(sink.action, b, approved)
		if err != nil || res == nil {
			return nil
		}
		return res
	default: // "query"
		// No redirect following (Wave2-N lab proof): a redirect
		// to the marker is an open redirect, not SSRF. Following
		// an in-scope hop (collaborator on the in-scope host,
		// e.g. loopback lab/twin) makes SHIKARI itself hit the
		// OAST endpoint and misreports the redirect as a fetch.
		res, err := c.GetNoRedirect(probeURL(injectPoint{target: sink.target, param: sink.param, kind: "query"}, value))
		if err != nil || res == nil {
			return nil
		}
		return res
	}
}

// RunSSRFDeep runs the deep SSRF test over the inventory's sink
// points. It returns candidates, stats, and skip notes. The
// generic probe's SSRF loop is removed (plan/88) — this runner
// is the only SSRF test, GET + POST, 8 markers per sink.
// RunSSRFDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunSSRFDeepOpts.
func RunSSRFDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool) ([]core.Candidate, SSRFDeepStats, []string) {
	return RunSSRFDeepOpts(c, inv, scope, approved, core.RunOptions{})
}

// RunSSRFDeepOpts is RunSSRFDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunSSRFDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, SSRFDeepStats, []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	var out []core.Candidate
	var skips []string
	stats := SSRFDeepStats{}
	deepCap := opts.DeepCap(SSRFDeepCap)
	// Batch14: with no gate attached (library caller) AND no
	// payload approval, GET sinks were probed ungated - the
	// gate hook allows on nil. Approval is the floor.
	if !approved && opts.Gate == nil {
		return nil, SSRFDeepStats{}, []string{"ssrf-deep: payload-gated, needs --payloads --approve payloads (no probe sent)"}
	}

	oastURL := scope.OASTURL
	oastOK := false
	if oastURL != "" {
		if err := oast.Valid(oastURL, scope.Target); err != nil {
			skips = append(skips, fmt.Sprintf("ssrf-deep: oast_url invalid: %v — falling back to example.com markers", err))
		} else {
			oastOK = true
			stats.OAST = true
		}
	}
	if !oastOK {
		skips = append(skips, "ssrf-deep: no OAST collaborator configured — fetch-evidence only (Medium), never High; set oast_url in scope.yaml or $SHIKARI_OAST_URL")
	}

	sinks := CollectSSRFDeepSinks(inv)
	stats.Sinks = len(sinks)
	for _, s := range sinks {
		if s.kind != "query" {
			stats.POSTSinks++
		}
	}
	if len(sinks) == 0 {
		skips = append(skips, "ssrf-deep: no URL-sink params in the inventory (no url/next/redirect/target/dest/continue/returnurl/u/link/fetch/callback/webhook param)")
		return out, stats, skips
	}

	// One baseline per sink (GET query sinks only — POST sinks
	// compare against their own GET baseline when the endpoint
	// also has one, else the probe response stands alone and
	// only an OAST callback can confirm it).
	sent := 0
	n := 0
	cells := newCellTrack(opts, "ssrf-deep", "ssrf", &sent) // NEXT124 cell ledger
	refs := make([]cellRef, len(sinks))
	for i, sk := range sinks {
		refs[i] = cellRef{sk.target, sk.param, sk.kind}
	}
	for pi, sink := range sinks {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this sink was probed")
			skips = append(skips, deepCancelSkip("ssrf-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: ssrf-deep cap %d reached before this sink was probed", deepCap))
			skips = append(skips, fmt.Sprintf("ssrf-deep: cap reached (%d) - remaining sinks not probed", deepCap))
			return out, stats, skips
		}
		// Baseline for the "Example Domain" detector: the same
		// sink with a benign value. POST sinks use a benign
		// marker value so the baseline is comparable.
		cells.begin(sink.target, sink.param, sink.kind)
		var base *core.Result
		if sink.kind == "query" {
			b, err := c.GetNoRedirect(probeURL(injectPoint{target: sink.target, param: sink.param, kind: "query"}, BaselineMarker))
			if err == nil {
				base = b
			}
		} else {
			// phase374 S3: POST sinks need a benign-value baseline
			// too - a page naturally containing "Example Domain"
			// otherwise confirms Medium with no fetch at all.
			base = ssrfDeepSend(c, scope, sink, BaselineMarker, approved)
		}
		// Batch 7 gate: asking the target to fetch a marker URL
		// is the target's own action (ssrf:probe, Read/write),
		// so one consult covers this sink's probe set (all its
		// markers). Deny skips the sink; Deny+stop stops the
		// runner. The card carries the first marker's value so
		// its sha256 is a real payload that will be sent.
		if base != nil {
			cells.control(base.Status)
		}
		markers := ssrfDeepMarkers(oastURL, oastOK, sink.param)
		sinkGate := gate.DecisionAllowOnce
		if len(markers) > 0 {
			method := "GET"
			if sink.kind != "query" {
				method = "POST"
			}
			card := gate.NewCard("ssrf", "probe", method, sink.target, sink.param, "magic:ssrf", markers[0].value, "asks the target to fetch a marker URL", inScopePack(scope, sink.target))
			if approved {
				card.Approve = "payloads"
			}
			sinkGate = consultGate(opts, card)
		}
		if sinkGate == gate.DecisionDeny {
			cells.notTested("approve-gate: ssrf probe gate denied for this sink; no marker sent")
			skips = append(skips, "ssrf-deep: sink "+sink.target+" ("+sink.param+"): "+GateDeniedReason)
			continue
		}
		if sinkGate == gate.DecisionDenyStop {
			cells.notTested("approve-gate: gate stopped the runner at this sink; no marker sent")
			cells.finish()
			cells.remaining(refs[pi+1:], "approve-gate: gate stopped the runner before this sink was probed")
			skips = append(skips, "ssrf-deep: "+GateStoppedReason)
			return out, stats, skips
		}
		// One candidate per sink: the markers are different
		// encodings of the same sink, and an OAST callback is
		// per-token, so several markers confirming the same sink
		// is ONE finding, not one per marker. The first marker
		// that confirms wins; the rest are still tried (different
		// encodings bypass different filters) but only until
		// the sink is proven.
		confirmed := false
		markersTried, markersAnswered := 0, 0
		// NEXT135 adaptive ladder: wahi 8 marker variant, kram
		// response signal se (url-validation/echo-only);
		// volume cap pool size hi, internal probing kabhi nahi.
		ladder := NewLadderQueue("ssrf", ssrfLadderCandidates(markers), len(markers))
		lsig := baselineSignal(base)
		emitProfileObservation(opts, sink.target, sink.param, sink.kind, "baseline", base, lsig)
		for {
			candL, reasonL, okL := ladder.Next(lsig)
			if !okL {
				if stopped, why := ladder.Stopped(); stopped {
					cells.degraded("ladder-stop: " + why)
				}
				break
			}
			m := markers[candL.Index]
			if confirmed {
				break
			}
			if sent >= deepCap {
				stats.Capped = true
				cells.finish()
				cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: ssrf-deep cap %d reached before this sink was probed", deepCap))
				skips = append(skips, fmt.Sprintf("ssrf-deep: cap reached (%d) — remaining sinks not probed", deepCap))
				return out, stats, skips
			}
			sent++
			markersTried++
			stats.Probes++
			if m.token != "" {
				_ = oast.AppendRecord(scope.OASTHome, oast.Record{Token: m.token, Class: "ssrf",
					Hunter: "h07_ssrf", Method: methodForSink(sink), Endpoint: sink.target, Param: sink.param})
			}
			t0 := time.Now()
			res := ssrfDeepSend(c, scope, sink, m.value, approved)
			emitProbe(t0, "ssrf-deep", sink.param, m.ref, m.enc, sink.target, res)
			outSig := ssrfLadderSignal(base, res, m)
			if res == nil {
				emitLadderRung(opts, "ssrf-deep", "ssrf", sink.target, sink.param, sink.kind, markersTried, lsig, candL, reasonL, "transport", outSig)
				ladder.Feedback(candL, "clean")
				lsig = mergeLadderSignal(lsig, outSig)
				continue
			}
			markersAnswered++
			emitProfileObservation(opts, sink.target, sink.param, sink.kind, "probe", res, outSig)
			// Evidence, strongest first. A redirect to the
			// marker host is NOT evidence: it is an open
			// redirect (H15's territory).
			evidence := ""
			confidence := "Medium"
			if m.token != "" {
				// Wave4: poll every observable channel (managed
				// log / interactions JSONL / /oast-check). The
				// old Check-only poll could never hit a managed
				// interactsh payload URL (no /oast-check there).
				if hit, _ := oast.WaitForHitCtx(opts.Context(), oastURL, m.token, scope.OASTLogPaths, 6*time.Second); hit != nil {
					rung := oast.RungFor(hit.Protocol, "ssrf")
					evidence = fmt.Sprintf("OAST callback observed rung=%s token=withheld | %s", rung, hit.Evidence())
					confidence = "High"
					if strings.Contains(strings.ToLower(hit.Protocol), "dns") {
						confidence = "Medium"
						evidence += " (DNS resolution only - fetch unproven)"
					}
					if fp := oast.FPTag(hit.UserAgent); fp != "" {
						evidence += " | fp-tag=" + fp
						confidence = "Medium"
					}
					_ = oast.MarkHit(scope.OASTHome, oast.Record{Token: m.token, Class: "ssrf", Hunter: "h07_ssrf",
						Method: methodForSink(sink), Endpoint: sink.target, Param: sink.param}, hit, false)
				}
			}
			if evidence == "" && m.token == "" {
				// Batch14: a failed baseline (base==nil) used to
				// confirm on any page naturally containing
				// "Example Domain", and a 3xx body is a redirect
				// page, not fetched content.
				if base != nil && res.Status >= 200 && res.Status < 300 && strings.Contains(res.Body, "Example Domain") && !strings.Contains(base.Body, "Example Domain") {
					evidence = "server returned the marker host's fetched content (\"Example Domain\")"
				}
			}
			if evidence == "" {
				outcome := ladderOutcome(res, false)
				emitLadderRung(opts, "ssrf-deep", "ssrf", sink.target, sink.param, sink.kind, markersTried, lsig, candL, reasonL, outcome, outSig)
				ladder.Feedback(candL, outcome)
				lsig = mergeLadderSignal(lsig, outSig)
				continue
			}
			emitLadderRung(opts, "ssrf-deep", "ssrf", sink.target, sink.param, sink.kind, markersTried, lsig, candL, reasonL, "candidate", outSig)
			ladder.Feedback(candL, "candidate")
			confirmed = true
			cells.candidate("marker-fetch", evidence)
			n++
			candURL := sink.target
			if sink.kind == "query" {
				candURL = probeURL(injectPoint{target: sink.target, param: sink.param, kind: "query"}, "[PAYLOAD]")
			}
			out = append(out, cand(mkID("SSRF", n), "h07_ssrf",
				"SSRF: server fetched a URL from a sink param (candidate)",
				candURL, "Medium", confidence, "OWASP:2025 A10", "CWE-918",
				fmt.Sprintf("%s | sink %s (%s) | marker <redacted> | %s. status %d. Confirm with a fresh token (validate re-probes) before reporting.",
					m.proof, sink.param, sink.kind, evidence, res.Status)))
		}
		if confirmed || (markersTried == len(markers) && markersAnswered > 0) {
			cells.methodDone("marker-fetch")
		}
	}
	cells.finish()
	return out, stats, skips
}

func methodForSink(sink ssrfDeepSink) string {
	if sink.kind == "query" {
		return "GET"
	}
	return "POST"
}
