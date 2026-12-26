package core

// Lane G (19 Dec 2026, NO-SKIP/NO-EMPTY order): the empty-truth
// gate. "empty" is a claim -- the tool ran, its declared channel
// answered, the parser read that answer, a benign control ran
// where one applies, and the result was genuinely zero. Without
// that proof the honest outcome is "degraded" (learning-neutral):
// missing input, WAF silence, a channel bug and a clean scan all
// look identical from outside, and recording them as "empty"
// demotes good strategies and tells the report reader a surface
// was checked when it may never have been touched.
//
// One gate, every choke point: main.go strategy funnel,
// runNucleiWithStrategy, toolStatusOutcome, orchestrate
// finishStep. The gate only ever DOWNGRADES empty -> degraded.
// It never upgrades anything to empty, and degraded / error /
// timeout / skipped / productive / confirmed pass through
// untouched -- a failure can never be laundered into empty here.

import "strings"

// EmptyProof is the channel-contract evidence an "empty" claim
// must carry. Zero value = no proof = not empty.
type EmptyProof struct {
	RawSaved          bool   // raw output saved to disk (even 0 bytes)
	RawPath           string // where, for the report evidence link
	ParserRan         bool   // the runner parsed the declared channel
	Parsed            int    // records parsed (must be 0 for empty)
	ParsedKnown       bool   // Parsed is a real count, not a default
	ControlApplicable bool   // a benign control exists for this check
	ControlRan        bool   // ...and it ran and behaved benignly
	ExitCode          int
	TimedOut          bool
	ChannelBytes      int  // stdout+stderr+file bytes on declared channels
	SummaryVerdict    bool // summary-channel answer delivered (favirecon class)
}

// Missing lists the proof pieces absent, in report order. Empty
// slice = proven. Parsed > 0 is not "missing proof", it is a
// productive run -- callers classify that before the gate; here
// it also blocks empty (a run that parsed records is not empty).
func (p EmptyProof) Missing() []string {
	var miss []string
	if p.TimedOut {
		miss = append(miss, "timed-out")
	}
	if p.ExitCode != 0 {
		miss = append(miss, "exit-nonzero")
	}
	if !p.RawSaved {
		miss = append(miss, "raw-not-saved")
	}
	if !p.ParserRan {
		miss = append(miss, "parser-not-run")
	}
	if !p.ParsedKnown {
		miss = append(miss, "parsed-count-unknown")
	} else if p.Parsed > 0 {
		miss = append(miss, "parsed-positive")
	}
	if p.ControlApplicable && !p.ControlRan {
		miss = append(miss, "benign-control-not-run")
	}
	if p.ChannelBytes == 0 && !p.SummaryVerdict && !p.RawSaved {
		miss = append(miss, "no-channel-answer")
	}
	return miss
}

// Proven reports whether "empty" is an earned claim.
func (p EmptyProof) Proven() bool { return len(p.Missing()) == 0 }

// EmptyProofMarker is the reason-text convention a runner uses
// to carry its proof through the (candidates, skip, error)
// signatures that have no proof field:
//
//	empty-proof: raw=<path> parser=ran control=ran
//	empty-proof: raw=<path> parser=ran control=n/a
//
// The marker is parsed at the funnel; without it a hunt runner's
// "empty" is unproven by construction and records degraded.
const EmptyProofMarker = "empty-proof:"

// ParseEmptyProofMarker extracts proof from a reason/note text.
// ok=false when no marker is present.
func ParseEmptyProofMarker(reason string) (EmptyProof, bool) {
	i := strings.Index(reason, EmptyProofMarker)
	if i < 0 {
		return EmptyProof{}, false
	}
	rest := reason[i+len(EmptyProofMarker):]
	p := EmptyProof{ParsedKnown: true, Parsed: 0}
	for _, tok := range strings.Fields(rest) {
		switch {
		case strings.HasPrefix(tok, "raw="):
			p.RawPath = strings.TrimPrefix(tok, "raw=")
			p.RawSaved = p.RawPath != ""
		case tok == "parser=ran":
			p.ParserRan = true
		case tok == "control=ran":
			p.ControlApplicable = true
			p.ControlRan = true
		case tok == "control=n/a":
			p.ControlApplicable = false
		case tok == "summary=verdict":
			p.SummaryVerdict = true
		}
	}
	return p, true
}

// GateEmptyOutcome applies the gate to one strategy outcome.
// outcome values are the store taxonomy strings; core cannot
// import store (cycle), so they travel as plain strings -- the
// same convention OutcomeReason already uses.
func GateEmptyOutcome(outcome string, proof EmptyProof, reason string) (string, string) {
	if outcome != "empty" {
		return outcome, reason
	}
	// A marker in the reason is proof the runner threaded; an
	// explicit proof argument wins when the caller has one.
	if !proof.Proven() {
		if mp, ok := ParseEmptyProofMarker(reason); ok && mp.Proven() {
			return outcome, reason
		}
	}
	miss := proof.Missing()
	if len(miss) == 0 {
		return outcome, reason
	}
	note := "empty-unproven: " + strings.Join(miss, ",") +
		" (recorded degraded, learning-neutral; empty needs raw saved + parser ran + control where applicable)"
	if strings.TrimSpace(reason) != "" {
		note += "; " + strings.TrimSpace(reason)
	}
	return "degraded", note
}

// CannotRunState maps a skip/block reason to a NAMED cannot-run
// state plus exactly ONE user action. The report renders both on
// every non-ran row: a state the reader can grep and one thing
// to do, never a bare "skipped" and never a menu.
func CannotRunState(reason string) (state, action string) {
	low := strings.ToLower(reason)
	// Lane B: class marker sabse pehle. Manual note ke andar ke
	// shabd (account/credential/scope/approve) keyword-guess ko
	// galat state dete the -- awscli ko session-capture action
	// milta tha. Class named hai to state/action class ka hoga.
	switch {
	case strings.Contains(low, "class=offline-analysis") && strings.Contains(low, "manual/never-auto"):
		return "cannot-run:offline-analysis", "Pehle wo artefact do jo reason me named hai (hash/file/APK/source), phir manual offline lane me chalao. Live web target par ye auto nahi chalega; artefact bina iski surface not covered hai."
	case strings.Contains(low, "class=wireless") && strings.Contains(low, "manual/never-auto"):
		return "cannot-run:wireless", "Sirf own/authorized WiFi par, monitor-mode hardware ke saath, manual chalao. Web hunt ke liye kuch karne ki zarurat nahi -- ye surface is run me not covered hai."
	case strings.Contains(low, "class=network") && strings.Contains(low, "manual/never-auto"):
		return "cannot-run:network", "Sirf tab chalao jab program scope me network/CIDR/service surface ho aur reason wali approve/signal shart puri ho. Sirf website scope hai to kuch mat karo -- ye surface is run me not covered hai."
	case strings.Contains(low, "class=catalog-only") && strings.Contains(low, "manual/never-auto"):
		return "cannot-run:catalog-only", "Kuch install karne se ye web hunt me nahi chalega. Agar iski zarurat hai to reason me likhi manual/approve lane me khud chalao (own/in-scope only); warna iski surface is run me not covered hai."
	}
	// Integration (Lane A auto-approve x Lane B class stamp):
	// annotation shabd wajah nahi hain. Class prefix
	// ("class=catalog-only (matlab) -- ") aur auto-approve note
	// ("auto-approve was ON ... gate X auto-approved") ke andar
	// ke catalog/approve/gate shabd keyword scan ko galat state
	// dete the -- feeds-hunt hydra signal-skip par
	// cannot-run:catalog-only "no runner wired" ban jata tha,
	// aur web-pipeline auto-approved row approve-gated. Scan
	// sirf asal wajah par chalega: class prefix hatao, signal /
	// not-scheduled pehle pakdo, auto-approve note ho to
	// approve-gated kabhi nahi.
	// NEXT16B: ledger ka naam hi keyword trap hai --
	// "multiflow-accounting.jsonl" me "account" hai, isliye
	// recorded-verdict NA row (sslscan) cannot-run:session
	// ban rahi thi. File naam wajah nahi hai; scan se hatao.
	low = strings.ReplaceAll(low, "multiflow-accounting", "multiflow-ledger")
	scan := low
	if strings.HasPrefix(scan, "class=") {
		// Prefix format: class=<class> (<matlab>) -- <wajah>.
		// Matlab ke andar bhi " -- " aa sakta hai (catalog-only),
		// isliye prefix ka end ") -- " hai, pehla " -- " nahi.
		if i := strings.Index(scan, ") -- "); i >= 0 {
			scan = scan[i+len(") -- "):]
		} else if i := strings.Index(scan, " -- "); i >= 0 {
			scan = scan[i+len(" -- "):]
		}
	}
	autoApproved := strings.Contains(scan, "auto-approve was on") ||
		strings.Contains(scan, "source=auto-approve")
	switch {
	case strings.Contains(scan, "signal-gated") && strings.Contains(scan, "recorded scheduling verdict"):
		// NEXT16B: verdict multiflow-accounting.jsonl me
		// recorded hai aur reason me per-flow named hai --
		// action ab "recorded nahi hai" nahi bol sakta.
		return "cannot-run:signal", "Approval blocker nahi hai. Recorded scheduling verdict reason me per-flow named hai (multiflow-accounting.jsonl): wahi signal/key/surface shart puri karo ya deeper discover ke baad dobara chalao; tab tak ye surface not covered hai."
	case strings.Contains(scan, "signal-gated"):
		return "cannot-run:signal", "Approval blocker nahi hai. Reason me named contract deps/signal surface check karo (wahi asal shart hai); signal-vs-scheduling verdict journal me recorded nahi hai, isliye wajah guessed nahi hai. Deeper discover ke baad ya signal wali surface milne par dobara chalao; tab tak ye surface not covered hai."
	case strings.Contains(scan, "not-scheduled-this-command"):
		return "cannot-run:not-scheduled", "Ye row is command/phase me schedule hi nahi hui -- approval blocker nahi hai. Wo command/phase chalao jo ise schedule karta hai (ya deeper discover), phir hisaab dobara dekho; tab tak ye surface not covered hai."
	}
	low = scan
	// NEXT14 explicit-marker cases: the classifier/runner already
	// named the root cause in the reason prefix/marker; keyword
	// guesses below must not overrule it. NEXT13 lab proof:
	// "blocked: missing -- also approve-gated ..." (commix/john/
	// zaproxy) and "... approval is not the blocker, the missing
	// binary is" (lbd) all read cannot-run:approve-gated with a
	// re-run-with---approve action although installing is the
	// first blocker; starved BC03/BC39/PSW14 "(no-surface)"
	// reasons read cannot-run:session (login keyword) with a
	// capture-sessions action although no login surface exists;
	// skipped H10/H11/H26/H33 "(no-surface)" and H20-group
	// "no evidence in this inventory" read cannot-run:blocked
	// because only "no surface" (space) was matched.
	switch {
	case strings.Contains(low, "blocked: missing"):
		return "cannot-run:tool-missing", "Install the missing tool first (shikari tools install / setup install action), then re-run; if the reason also names an approve gate, that gate still applies after install -- exploitation stays approve-gated."
	case strings.Contains(low, "blocked: approve-gated"):
		return "cannot-run:approve-gated", "Re-run with the explicit --approve flag for this class if program scope allows; exploitation stays approve-gated."
	case strings.Contains(low, "blocked: config-missing") || strings.Contains(low, "missing-input:"):
		// NEXT16B: recorded verdict missing-input (cloud-enum
		// {keyword}, gotator {input_file}, s3enum {wordlist})
		// config/input hai, tool-missing nahi -- generic
		// "missing" keyword use install action deta tha.
		return "cannot-run:config-missing", "Tool missing nahi hai, input/config missing hai: reason me named placeholder/input (keyword/input_file/wordlist/resolvers jaisa likha hai) do, phir sirf ye row dobara chalao."
	case strings.Contains(low, "lease-uncovered"):
		// NEXT16B: cewl spider flow ka (hosts, rate) lease
		// slice derive nahi hota; chalana per-host aggregate
		// lease bypass hota. Budget/deep-discover action
		// galat tha -- ye lease lane ka named gap hai.
		return "cannot-run:lease-uncovered", "Budget badhane se nahi chalega: is flow ka per-host lease slice derive nahi hota aur bina lease chalana aggregate rate lease bypass karega. Lease lane me slice land hone tak ye surface not covered hai; manual lane me khud chalana hai to own/in-scope + rate khud sambhalo."
	case strings.Contains(low, "other-command"):
		return "cannot-run:other-command", "Ye row hunt ki hai hi nahi -- reason me named owning command chalao (shikari discover/truth/validate/report jaisa likha hai); hunt dobara chalane se ye row kabhi nahi chalegi, aur tab tak ye surface hunt se not covered hai."
	case strings.Contains(low, "no-surface") || strings.Contains(low, "no evidence in this inventory"):
		return "cannot-run:no-surface", "Nothing to do: the target exposes no surface for this check in this run; re-check after a deeper discover if the surface grows."
	case strings.Contains(low, "no skills/ dir"):
		return "cannot-run:config-missing", "Tool missing nahi hai, input missing hai: skills/ dir wale project root se chalao (ya wahan skills/ rakho), phir sirf ye row dobara chalao."
	case strings.Contains(low, "percent-encoded [payload] placeholder"):
		// NEXT15: placeholder hai, encoded hai; blocker config
		// nahi, held exploit-class gate decision hai. User ko
		// placeholder rakhne ko bolna galat action tha.
		return "cannot-run:approve-gated", "Placeholder URL me hai (percent-encoded), config adhuri nahi hai: confirmer rebuild exploit-class gate decision par held hai -- woh faisla parent/user ka hai, tab tak ye row not covered hai; khud se placeholder badal kar exploit confirmer mat chalao."
	case strings.Contains(low, "[payload] placeholder"):
		return "cannot-run:config-missing", "Tool missing nahi hai, query config adhuri hai: query URL me [PAYLOAD] placeholder rakho jahan payload jayega, phir sirf ye row dobara chalao."
	}
	// Reason-true cases before keyword guesses (23 Dec bundle:
	// getJS fallback-skip, smuggler twin-proof, secretz
	// never-auto and H08 config-missing all got "install the
	// missing tool / add API key" actions that fix nothing).
	switch {
	case strings.Contains(low, "already supplied") || strings.Contains(low, "fallback when"):
		return "cannot-run:superseded", "Kuch karne ki zarurat nahi: dusra tool/hunter ye surface pehle hi de chuka hai, ye row usi ka fallback hai. Surface covered hai; ye row duplicate kaam rokne ke liye skip hui."
	case strings.Contains(low, "twin-proof") || strings.Contains(low, "twin desync"):
		return "cannot-run:twin-proof-pending", "Tool install karne se nahi chalega: pehle twin desync proof file + program-rule check chahiye. Bina uske real target par ye kabhi nahi chalega; tab tak ye surface not covered hai."
	case strings.Contains(low, "never-auto") || strings.Contains(low, "manual only") || strings.Contains(low, "manual/never"):
		return "cannot-run:manual-only", "Ye row by design manual/never-auto hai: API key ya install se web hunt me auto nahi chalegi. Zarurat ho to reason wali manual lane me khud chalao (own/in-scope only); warna surface not covered hai."
	case strings.Contains(low, ".json missing") || strings.Contains(low, "config/") && strings.Contains(low, "missing"):
		return "cannot-run:config-missing", "Tool missing nahi hai, config file missing hai: reason me named config file banao (own/in-scope values ke saath), phir sirf ye row dobara chalao."
	case strings.Contains(low, "needs --har"):
		// NEXT13: H03 OTPwn input gate -- named state was
		// generic cannot-run:blocked beside blocked:config.
		return "cannot-run:config-missing", "Tool missing nahi hai, input missing hai: apni captured HAR trace do (--har <trace.har>, own test account ki), phir sirf ye row dobara chalao."
	}
	switch {
	case strings.Contains(low, "luna"):
		return "cannot-run:luna", "Start the Luna relay (fresh relay URL in setup) or leave Luna off -- the deterministic engine runs without it; re-run to get advisory rows."
	case strings.Contains(low, "catalog-only") || strings.Contains(low, "catalog only") || strings.Contains(low, "no runner") || strings.Contains(low, "not wired"):
		return "cannot-run:catalog-only", "No runner is wired for this row yet -- nothing to install; it is counted as not covered until a flow lands."
	case strings.Contains(low, "hardware") || strings.Contains(low, "gpu") || strings.Contains(low, "camera") || strings.Contains(low, "usb"):
		return "cannot-run:hardware", "Attach/fix the named hardware, then re-run; software cannot substitute for it."
	case strings.Contains(low, "session") || strings.Contains(low, "login") || strings.Contains(low, "test-a") || strings.Contains(low, "test-b") || strings.Contains(low, "account"):
		return "cannot-run:session", "Capture your own test-a and test-b sessions (shikari auth add --role test-a --paste, then test-b) and re-run."
	case strings.Contains(low, "api key") || strings.Contains(low, "api-key") || strings.Contains(low, "missing key") || strings.Contains(low, "no key") || strings.Contains(low, "credential") || strings.Contains(low, "token missing"):
		return "cannot-run:api-key", "Add the missing API key (shikari keys add, live-tested) and re-run."
	case strings.Contains(low, "oast") || strings.Contains(low, "interactsh") || strings.Contains(low, "callback"):
		return "cannot-run:oast", "Run shikari setup so managed OAST restarts, confirm doctor OAST PASS, then re-run."
	case strings.Contains(low, "wsl") || strings.Contains(low, "linux-only"):
		return "cannot-run:wsl", "Install/start the WSL distro named in the reason (setup offers the one install action), then re-run."
	case !autoApproved && (strings.Contains(low, "approve") || strings.Contains(low, "approval") || strings.Contains(low, "gate")):
		return "cannot-run:approve-gated", "Re-run with the explicit --approve flag for this class if program scope allows; exploitation stays approve-gated."
	case strings.Contains(low, "scope") || strings.Contains(low, "out-of-scope") || strings.Contains(low, "oos"):
		return "cannot-run:scope", "Check config/scope.yaml against the program scope verbatim; do not expand scope to make a check pass."
	case strings.Contains(low, "budget") || strings.Contains(low, "deferred"):
		return "cannot-run:budget", "Re-run with --deep-discover (or the named cap flag) to give this row its budget."
	case strings.Contains(low, "not installed") || strings.Contains(low, "not found") || strings.Contains(low, "not on path") || strings.Contains(low, "missing") || strings.Contains(low, "no such"):
		return "cannot-run:tool-missing", "Install the missing tool (shikari tools install / setup install action) and re-run."
	case strings.Contains(low, "no crawl") || strings.Contains(low, "no html") || strings.Contains(low, "no javascript") || strings.Contains(low, "no inventory") || strings.Contains(low, "no endpoints") || strings.Contains(low, "no urls") || strings.Contains(low, "no param") || strings.Contains(low, "no surface") || strings.Contains(low, "not a wordpress") || strings.Contains(low, "no wordpress") || strings.Contains(low, "no joomla") || strings.Contains(low, "not fingerprinted") || strings.Contains(low, "no iis fingerprint") || strings.Contains(low, "tech-irrelevant") || strings.Contains(low, "not-applicable"):
		return "cannot-run:no-surface", "Nothing to do: the target exposes no surface for this check in this run; re-check after a deeper discover if the surface grows."
	case strings.Contains(low, "timeout") || strings.Contains(low, "timed out") || strings.Contains(low, "stalled"):
		return "cannot-run:timeout", "Re-run this row alone at a lower rate; check target responsiveness first."
	case strings.Contains(low, "rate") || strings.Contains(low, "429"):
		return "cannot-run:rate-limited", "Lower the rate cap in scope.yaml and re-run sequentially; a 429 is a hard stop for that provider."
	case strings.TrimSpace(low) == "" || low == "skipped" || strings.Contains(low, "unspecified-reason") || strings.Contains(low, "no-record") || strings.Contains(low, "no record"):
		return "cannot-run:unspecified", "This row has no recorded reason -- that is a SHIKARI bug, not a target result; re-run and file the journal if it repeats."
	default:
		return "cannot-run:blocked", "Read the exact reason on this row, fix the named cause, and re-run only this module."
	}
}
