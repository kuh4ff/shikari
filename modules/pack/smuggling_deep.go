package pack

// smuggling_deep.go — HTTP request-smuggling TIMING detector
// (bugclasses lane, 2026-12-25). The gap it closes
// (PRODUCTION-READY-RESEARCH §2: smuggling grade D/C, "sabse
// bada class gap" — only CRLF-deep and context mentions, no
// desync detection at all).
//
// Method: PortSwigger timing technique only, in their safe
// order. A CL.TE probe first; the TE.CL probe runs ONLY if
// CL.TE is negative, because a TE.CL timing probe can disrupt
// other users when the site is actually CL.TE-vulnerable.
// Verdict needs all of: baseline median (3 normal requests),
// a well-formed chunked control that does NOT delay, the
// probe delaying past threshold, and a second identical probe
// delaying again (reconfirm). One slow response is a lead,
// never a finding.
//
// What this deliberately NEVER does:
//   - differential/poison confirmation (leaving a prefix that
//     attaches to the NEXT request — that request may be a
//     real user's). Timing says "probable desync, confirm by
//     hand in a lab / with the program's blessing"; the
//     candidate confidence is Medium for exactly that reason.
//   - HTTP/2 downgrade, 0.CL, browser-powered desync probes.
//   - running ungated: explicit approval AND in-scope host are
//     both required, fail-closed. A timing probe holds a
//     backend connection open until timeout — that is a
//     Read/write effect, so the gate is sacred here.
//
// Raw socket by necessity: net/http normalises Content-Length
// / Transfer-Encoding and would erase the disagreement being
// measured. One fresh connection per request, Connection:
// close, bounded read, hard per-probe timeout.

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/gate"
)

// SmugglingOptions carries gate/scope preconditions and bounds.
type SmugglingOptions struct {
	// Approved must be true (gate card smuggling:timing-probe
	// consulted by the caller, or RunSmugglingDeepOpts below).
	Approved bool
	// ScopeOK must accept the target host. Nil = refused.
	ScopeOK func(host string) bool
	// MinDelay is the extra delay over baseline median that
	// counts as a timing signal (default 4s).
	MinDelay time.Duration
	// ProbeTimeout caps each raw request (default 12s). A probe
	// that hits the cap counts as delayed by the cap.
	ProbeTimeout time.Duration
	// TEObfuscations also tries TE.TE header spellings when the
	// plain CL.TE/TE.CL probes are negative. Each spelling is
	// one extra gated probe; default off.
	TEObfuscations bool
}

// SmugglingResult is the detector outcome for one target URL.
type SmugglingResult struct {
	URL            string
	Verdict        string // probable-cl-te | probable-te-cl | probable-te-te | none | refused
	BaselineMedian time.Duration
	ControlDelay   time.Duration
	ProbeDelays    []time.Duration
	Probes         int
	Reason         string
	// Leads are shapes that delayed once but failed reconfirm
	// (NEXT165): a lead is named, never folded into clean.
	Leads []string
	// Rungs is the adaptive-ladder journal for every probe
	// shape sent (NEXT165), in send order. Caller files them
	// to ladder.jsonl; refused/control-blocked runs carry the
	// rungs actually sent (0 when nothing was sent).
	Rungs []core.LadderRecord
}

// smugglingProbe is one raw request shape.
type smugglingProbe struct {
	kind string // cl-te | te-cl | te-te
	te   string // Transfer-Encoding header line value spelling
	body string
	cl   int
}

// clTEProbe: front-end (Content-Length) forwards only the
// first cl bytes; back-end (chunked) reads chunk "1:Z" then
// waits for a next chunk that never arrives -> delay.
func clTEProbe(te string) smugglingProbe {
	return smugglingProbe{kind: "cl-te", te: te, cl: 4, body: "1\r\nZ\r\nQ"}
}

// teCLProbe: front-end (chunked) forwards the whole body;
// back-end (Content-Length) waits for cl bytes it never gets
// in full -> delay. Only sent after a negative CL.TE probe.
func teCLProbe(te string) smugglingProbe {
	return smugglingProbe{kind: "te-cl", te: te, cl: 6, body: "0\r\n\r\nX"}
}

// teObfuscationSpellings are TE.TE header spellings one hop
// may honour while the other ignores (PortSwigger TE.TE).
// Values only; the header name stays canonical here.
var teObfuscationSpellings = []string{
	"chunked ", " chunked", "chunked\t", "xchunked",
	"chunked;", "chunked\x0b", "chunked\x0c",
}

// teSpellingFamily groups TE.TE spellings for ladder feedback
// (NEXT165): a clean whitespace-suffix spelling demotes its
// siblings, a single-delay lead promotes them (confirm shape
// upar). Family naam hi journal me jata hai, spelling hash-ref
// ke peeche rehti hai.
func teSpellingFamily(te string) string {
	switch {
	case te == "xchunked":
		return "te-prefix-junk"
	case strings.HasPrefix(te, " "):
		return "te-ws-prefix"
	case strings.HasSuffix(te, ";"):
		return "te-separator"
	default:
		return "te-ws-suffix"
	}
}

// smugglingEndpoint strips query/fragment/userinfo for journal
// + cell endpoints (NEXT165, race NEXT164 wala niyam): token
// query me ho to ledger me kabhi nahi.
func smugglingEndpoint(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return target
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u.String()
}

func smugglingRawRequest(u *url.URL, te string, cl int, body string) string {
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	b.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
	if te != "" {
		fmt.Fprintf(&b, "Transfer-Encoding: %s\r\n", te)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", cl)
	b.WriteString("Connection: close\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

// smugglingSend writes one raw request on a fresh connection
// and returns how long until the response completed (or the
// timeout cap). It reads a bounded amount; the body content
// carries no verdict, only timing does.
func smugglingSend(u *url.URL, raw string, timeout time.Duration) (time.Duration, error) {
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if u.Scheme == "https" {
		conn, err = tls.DialWithDialer(&d, "tcp", host, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.Dial("tcp", host)
	}
	if err != nil {
		return time.Since(start), err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(start.Add(timeout))
	if _, err := io.WriteString(conn, raw); err != nil {
		return time.Since(start), err
	}
	// Read until EOF/timeout, bounded. A desync delay shows up
	// as this read blocking until the backend gives up.
	_, _ = io.Copy(io.Discard, io.LimitReader(bufio.NewReader(conn), 64<<10))
	return time.Since(start), nil
}

func medianDuration(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	sorted := append([]time.Duration{}, ds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

// DetectSmuggling runs the gated timing sequence against one
// target URL. See the file header for method and refusals.
func DetectSmuggling(target string, opts SmugglingOptions) SmugglingResult {
	res := SmugglingResult{URL: target, Verdict: "refused"}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		res.Reason = "refused: target must be an http/https URL"
		return res
	}
	if !opts.Approved {
		res.Reason = "refused: smuggling:timing-probe approval required (a timing probe holds a backend connection open — gated, never implicit)"
		return res
	}
	if opts.ScopeOK == nil || !opts.ScopeOK(u.Hostname()) {
		res.Reason = "refused: target host not confirmed in scope"
		return res
	}
	minDelay := opts.MinDelay
	if minDelay <= 0 {
		minDelay = 4 * time.Second
	}
	timeout := opts.ProbeTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	if timeout <= minDelay {
		res.Reason = "refused: probe timeout must exceed the delay threshold, else a delay can never be observed"
		return res
	}

	send := func(raw string) time.Duration {
		res.Probes++
		d, _ := smugglingSend(u, raw, timeout)
		return d
	}

	// Baseline: 3 normal requests, median.
	var baselines []time.Duration
	for i := 0; i < 3; i++ {
		baselines = append(baselines, send(smugglingRawRequest(u, "", 0, "")))
	}
	res.BaselineMedian = medianDuration(baselines)
	threshold := res.BaselineMedian + minDelay

	// Control: well-formed chunked request must NOT delay. If
	// it does, the target is just slow with chunked bodies and
	// no timing verdict is possible.
	res.ControlDelay = send(smugglingRawRequest(u, "chunked", 0, "0\r\n\r\n"))
	// Note: control carries CL 0 + chunked terminator; a stack
	// that honours either completes immediately.
	if res.ControlDelay >= threshold {
		res.Verdict = "none"
		res.Reason = fmt.Sprintf("chunked control itself delayed (%s >= threshold %s) — target slow, timing verdict impossible, no claim", res.ControlDelay.Round(time.Millisecond), threshold.Round(time.Millisecond))
		return res
	}

	// NEXT165 adaptive ladder: har probe shape ek rung hai,
	// journal me wajah ke saath. Safe order HARD invariant hai —
	// ladder sirf TE.TE spellings ke andar kram badal sakta hai,
	// CL.TE -> TE.CL -> TE.TE phase kram kabhi nahi (TE.CL pehle
	// bhejna dusre users ko bigad sakta hai, file header dekho).
	endpoint := smugglingEndpoint(target)
	rung := 0
	journal := func(p smugglingProbe, family, reason, outcome string) {
		rung++
		cand := LadderCandidate{Text: p.kind + "|" + p.te, Family: family, Encoding: "plain"}
		res.Rungs = append(res.Rungs, core.LadderRecord{
			Endpoint: endpoint, Param: "Transfer-Encoding", ParamKind: "header",
			Class: "smuggling", Runner: "smuggling-deep", Rung: rung,
			SignalIn: fmt.Sprintf("baseline-median=%s control=%s threshold=%s",
				res.BaselineMedian.Round(time.Millisecond),
				res.ControlDelay.Round(time.Millisecond),
				threshold.Round(time.Millisecond)),
			VariantRef: cand.Ref(), Family: family, Reason: reason,
			Outcome: outcome,
		})
	}

	// probePair runs one shape twice; both must delay.
	// Outcome: candidate (dono delay) | lead (ek delay, reconfirm
	// fail — named, clean nahi) | clean (pehla hi tez).
	probePair := func(p smugglingProbe, family, reason string) string {
		raw := smugglingRawRequest(u, p.te, p.cl, p.body)
		d1 := send(raw)
		res.ProbeDelays = append(res.ProbeDelays, d1)
		if d1 < threshold {
			journal(p, family, reason, "clean")
			return "clean"
		}
		d2 := send(raw) // reconfirm: one slow response is a lead
		res.ProbeDelays = append(res.ProbeDelays, d2)
		if d2 >= threshold {
			journal(p, family, reason, "candidate")
			return "candidate"
		}
		res.Leads = append(res.Leads, p.kind+"/"+family)
		journal(p, family, reason+" — delayed once, reconfirm failed: lead, clean nahi", "signal")
		return "lead"
	}

	// CL.TE first (PortSwigger safe order).
	if probePair(clTEProbe("chunked"), "te-plain",
		"safe-order phase 1: CL.TE plain pehle, TE.CL se pehle hamesha") == "candidate" {
		res.Verdict = "probable-cl-te"
		res.Reason = "CL.TE timing probe delayed twice past threshold with a clean chunked control; TE.CL probe not sent (safe order). Probable desync — differential/poison confirmation is never automated; confirm by hand with program blessing."
		return res
	}
	// TE.CL only after CL.TE negative.
	if probePair(teCLProbe("chunked"), "te-plain",
		"safe-order phase 2: TE.CL sirf CL.TE negative ke baad") == "candidate" {
		res.Verdict = "probable-te-cl"
		res.Reason = "TE.CL timing probe delayed twice past threshold with a clean chunked control (CL.TE negative first). Probable desync — differential/poison confirmation is never automated; confirm by hand with program blessing."
		return res
	}
	if opts.TEObfuscations {
		// Phase 3: TE.TE spellings ladder queue se — clean family
		// demote, lead family ke sibling upar (confirm shape).
		// Cap purana max hi (9 shape), volume nahi badhta.
		var pool []LadderCandidate
		for _, te := range teObfuscationSpellings {
			pool = append(pool, LadderCandidate{
				Text: "cl-te|" + te, Family: teSpellingFamily(te), Encoding: "plain",
			})
		}
		queue := NewLadderQueue("smuggling", pool, len(pool))
		sig := LadderSignal{}
		if len(res.Leads) > 0 {
			sig.Filter = "single-delay-lead"
		}
		for {
			cand, reason, ok := queue.Next(sig)
			if !ok {
				break
			}
			te := strings.TrimPrefix(cand.Text, "cl-te|")
			outcome := probePair(clTEProbe(te), cand.Family,
				"safe-order phase 3 TE.TE ladder: "+reason)
			switch outcome {
			case "candidate":
				res.Verdict = "probable-te-te"
				res.Reason = fmt.Sprintf("TE.TE obfuscation %q produced the CL.TE timing shape twice with a clean control. Probable desync — confirm by hand, never by poisoning.", te)
				return res
			case "lead":
				queue.Feedback(cand, "signal")
				sig.Filter = "single-delay-lead"
			default:
				queue.Feedback(cand, "clean")
			}
		}
	}
	res.Verdict = "none"
	if len(res.Leads) > 0 {
		res.Reason = fmt.Sprintf("no shape delayed twice, but %d single-delay lead(s) %v — lead hai, proven-clean nahi; haath se dobara dekho", len(res.Leads), res.Leads)
	} else {
		res.Reason = "no timing delay past threshold on CL.TE/TE.CL probes with a clean control"
	}
	return res
}

// RunSmugglingDeepOpts is the pack-shaped entry: it consults
// the run gate with a smuggling:timing-probe card (unknown
// operations classify Read/write fail-closed in opclass, so
// the card pauses for confirmation) and only then detects.
// Unlike consultGate's nil-gate allowance for library callers,
// smuggling requires the explicit approved flag too: nil gate
// + not approved = refused, named in skips.
// emitSmugglingCell NEXT146 smuggling cell hai: ek target
// ek cell, fold gin-ti pin ke saath. Bina approve
// not-tested approve-gate ran 0; probable candidate;
// none proven-clean (control-backed timing); refused
// degraded wajah ke saath. Production caller hunt order/
// budget me nahi hai -- gate-seema named final hai:
// timing probe backend connection rokta hai, exploit
// approve + user-input bina order me ghusana mana hai.
func emitSmugglingCell(opts core.RunOptions, target string, res SmugglingResult) {
	rec := core.CellRecord{
		Endpoint: smugglingEndpoint(target), ParamKind: "header", Class: "smuggling",
		Method: "timing-cl-te-te-cl", Runner: "smuggling-deep",
		Probes: res.Probes,
	}
	// NEXT165: ladder rungs journal me file karo (ladder.jsonl),
	// taaki kram/wajah report bundle gin sake. Refused run me
	// rungs 0 — kuch bheja hi nahi, journal jhooth nahi bolega.
	for _, r := range res.Rungs {
		opts.EmitLadder(r)
	}
	switch {
	case strings.HasPrefix(res.Verdict, "probable-"):
		rec.Verdict = core.CellCandidate
		rec.ControlOK = true
		rec.Signal = "timing desync probable " + res.Verdict + " with clean chunked control (candidate, poison confirmation never automated)"
	case res.Verdict == "none" && len(res.Leads) > 0:
		// Ek shape ek baar delay hua: lead hai, proven-clean
		// daava jhooth hoga (NEXT165).
		rec.Verdict = core.CellDegraded
		rec.Reason = res.Reason
	case res.Verdict == "none":
		rec.Verdict = core.CellProvenClean
		rec.ControlOK = true
		rec.Signal = "timing-cl-te-te-cl completed against clean chunked control; no delay past threshold"
	case strings.Contains(res.Reason, "approval") || strings.Contains(res.Reason, "approve"):
		rec.Verdict = core.CellNotTested
		rec.Probes = 0
		rec.Reason = "approve-gate: smuggling timing probe bina per-run approve ran 0; budget approve ka badal nahi"
	default:
		rec.Verdict = core.CellDegraded
		rec.Reason = res.Reason
		if rec.Reason == "" {
			rec.Reason = "smuggling detector refused without reason named -- degraded, proven-clean nahi"
		}
	}
	opts.EmitCell(rec)
}

func RunSmugglingDeepOpts(target string, scope *core.Scope, approved bool, opts core.RunOptions) ([]core.Candidate, SmugglingResult, []string) {
	var skips []string
	if !approved {
		skips = append(skips, "smuggling-deep: payload/exploit approval not granted — timing probes not sent")
		res := SmugglingResult{URL: target, Verdict: "refused", Reason: skips[0]}
		emitSmugglingCell(opts, target, res)
		return nil, res, skips
	}
	decision := consultGate(opts, gate.NewCard("smuggling", "timing-probe", "POST", target, "", "smuggling:timing",
		"CL.TE then TE.CL timing probes (raw socket, no poison/differential)",
		"holds a backend connection open until timeout if a desync exists; never poisons the next request",
		scope != nil && scope.HostAllowed(hostOf(target))))
	if !decision.Allowed() {
		skips = append(skips, "smuggling-deep: "+GateDeniedReason+" (approve-gate)")
		res := SmugglingResult{URL: target, Verdict: "refused", Reason: skips[0]}
		emitSmugglingCell(opts, target, res)
		return nil, res, skips
	}
	res := DetectSmuggling(target, SmugglingOptions{
		Approved: true,
		ScopeOK: func(host string) bool {
			return scope != nil && scope.HostAllowed(host)
		},
	})
	emitSmugglingCell(opts, target, res)
	if res.Verdict == "none" || res.Verdict == "refused" {
		skips = append(skips, "smuggling-deep: "+res.Reason)
		return nil, res, skips
	}
	cand := core.Candidate{
		ID:         "smuggling-" + strings.TrimPrefix(res.Verdict, "probable-"),
		Module:     "smuggling_deep",
		Title:      "Probable HTTP request smuggling (" + strings.ToUpper(strings.TrimPrefix(res.Verdict, "probable-")) + ", timing)",
		URL:        target,
		Severity:   "High",
		Confidence: "Medium", // timing-only; poison confirmation never automated
		OWASP:      "A05:2021-Security Misconfiguration",
		CWE:        "CWE-444",
		Proof: fmt.Sprintf("timing: baseline median %s, chunked control %s, probe delays %v over %d probes; %s",
			res.BaselineMedian.Round(time.Millisecond), res.ControlDelay.Round(time.Millisecond), res.ProbeDelays, res.Probes, res.Reason),
	}
	return []core.Candidate{cand}, res, skips
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
