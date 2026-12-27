package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// registry.go — per-class two-signal registry (lane C, 2026-12-18).
//
// The FP lane (2026-12-17) made the generic validate branch
// fail-closed: a plain re-GET 200 confirms nothing. That left the
// positive contract implicit — WHICH second signal + WHICH benign
// control would confirm each hunter class lived only in research
// prose (deep-research-fp-flow §1.2). This file is that contract in
// code: every class names signal-1, an INDEPENDENT signal-2, the
// benign control that must NOT fire, and whether a baseline /
// catch-all calibration is required before either signal counts.
//
// Independence rule, enforced in EvaluateRegistry: the same
// response counted twice is ONE signal. Re-GET 200, a version
// banner, a substring, a recorded-file re-read, a tool name and an
// AI draft are never a second signal — classes built on those
// (ai-advisory, hunter-note, unknown) are Confirmable=false and
// can only ever land needs-review/refused here. A module-specific
// reconfirm that re-measures the original effect (the existing
// cmdValidate branches) remains the production path to confirmed;
// this registry is the gate/presentation model those branches and
// the generic band report against ("signal 1/2, control pending").

// Additional named signal kinds. Confirm() accepts exactly the
// KnownSignal set — an AI-invented label still never confirms.
const (
	SignalExecutableContext Signal = "executable-context"    // reflected payload parsed in an executable DOM position
	SignalJSBeacon          Signal = "js-beacon"             // blind/stored payload executed JS (beacon rung; fetch-only is not this)
	SignalDOMSink           Signal = "dom-sink-flow"         // live tainted source value reached a DOM sink in the browser (flow, not execution)
	SignalDifferential      Signal = "differential-response" // response differs from baseline in the class-specific way
	SignalIdentitySentinel  Signal = "identity-sentinel"     // the leaked object carries the other account's sentinel/identity
	SignalProtectedAction   Signal = "protected-action"      // a protected action/data was reached as the wrong principal
	SignalSecondRequester   Signal = "second-requester"      // a clean second requester received the poisoned/stored response
	SignalExternalRedirect  Signal = "external-redirect"     // redirect lands on an attacker/external host
	SignalConsequence       Signal = "consequence"           // redirect/policy consequence proven (OAuth/token flow, program rule)
	SignalMatcherPair       Signal = "matcher-pair"          // template fired >=2 independent matchers (and-condition)
	SignalShapeAnomaly      Signal = "shape-anomaly"         // response shape differs from catch-all calibration baseline
	SignalContentMarker     Signal = "content-marker"        // class-specific content marker present (not a generic word)
	SignalBehaviourProbe    Signal = "behaviour-probe"       // vulnerable behaviour probed live (banner alone is not this)
	SignalPrivilegedSecret  Signal = "privileged-secret"     // secret classified privileged in context (public key is not this)
	SignalSchemaArtefact    Signal = "schema-artefact"       // parsed schema artefact (substring in an error body is not this)
	SignalFieldAuthDiff     Signal = "field-auth-differential"
	SignalHeaderAbsence     Signal = "header-absence"   // named security header absent on a non-blocked response
	SignalEvidenceMarker    Signal = "evidence-marker"  // tool proof marker present (sha256:/valid login)
	SignalLiveReprobe       Signal = "live-reprobe"     // the original signal re-measured live, fresh
	SignalRecordedSummary   Signal = "recorded-summary" // signal exists only in a recorded discovery summary (signal 1 at best)
	SignalPolicyQualifies   Signal = "policy-qualifies" // program policy qualifies this class as payable
	SignalVersionBanner     Signal = "version-banner"   // version string observed (never confirms alone)
	SignalGeneric200        Signal = "generic-200"      // plain re-GET 200 — explicitly NOT a signal; named so it can be refused
)

// KnownSignal reports whether s is a named signal kind. Anything
// else (typo, JSON invention, AI label) counts for nothing.
func KnownSignal(s Signal) bool {
	switch s {
	case SignalReflection, SignalTiming, SignalBooleanPair,
		SignalErrorOracle, SignalBOLA, SignalSecondAccountReRead,
		SignalOASTCallback, SignalRender, SignalCachePersistence,
		SignalExecutableContext, SignalJSBeacon, SignalDOMSink, SignalDifferential,
		SignalIdentitySentinel, SignalProtectedAction,
		SignalSecondRequester, SignalExternalRedirect,
		SignalConsequence, SignalMatcherPair, SignalShapeAnomaly,
		SignalContentMarker, SignalBehaviourProbe,
		SignalPrivilegedSecret, SignalSchemaArtefact,
		SignalFieldAuthDiff, SignalHeaderAbsence,
		SignalEvidenceMarker, SignalLiveReprobe,
		SignalRecordedSummary, SignalPolicyQualifies,
		SignalVersionBanner:
		return true
	}
	return false
}

// HunterClass is one registry row: what confirms this class.
type HunterClass struct {
	Class            string
	Signal1          Signal
	Signal2          Signal // independent of Signal1; "" when the class can never confirm here
	Control          string // benign control that must NOT fire
	BaselineRequired bool   // catch-all/baseline calibration must exist and differ
	Confirmable      bool   // false = advisory/note/unknown: needs-review at best
	PolicyGate       string // non-empty = program-policy qualification also required
}

// registry is the distinct class table. Order is presentation
// order; ClassForModule maps modules onto these rows.
var registry = []HunterClass{
	{"xss-reflected", SignalReflection, SignalExecutableContext, "encoded reflection / sentinel-echo page must not count", true, true, ""},
	{"xss-blind-stored", SignalOASTCallback, SignalJSBeacon, "unmatched callback / server-side fetcher hit must not count", false, true, ""},
	{"xss-stored", SignalRender, SignalExecutableContext, "verbatim/JSON/escaped echo in the view response must not count; payload must render in an executable context", false, true, ""},
	{"sqli", SignalBooleanPair, SignalErrorOracle, "same-length benign value must show no differential", true, true, ""},
	{"injection-other", SignalBooleanPair, SignalDifferential, "benign value must show no differential (ldap/nosql/xpath/ssti/ssi/hpp)", true, true, ""},
	{"ssrf", SignalOASTCallback, SignalLiveReprobe, "stale/unmatched callback must not count (fresh token only); redirect-to-public is not SSRF", true, true, ""},
	{"idor-bola", SignalBOLA, SignalIdentitySentinel, "control object must be denied; if the control also reads, it is public", false, true, ""},
	{"auth-bypass", SignalProtectedAction, SignalSecondAccountReRead, "guest/public route and login redirect must not count (SPA shell 200)", true, true, ""},
	{"cache-poison", SignalCachePersistence, SignalSecondRequester, "own-request-only reflection must not count; cache-buster control stays clean", true, true, ""},
	{"xxe", SignalReflection, SignalOASTCallback, "entity reflection alone must not count as file/SSRF proof", true, true, ""},
	{"open-redirect", SignalExternalRedirect, SignalConsequence, "same-site / allowlisted host must not count", false, true, "program rule must qualify open redirect"},
	{"rate-limit", SignalDifferential, SignalPolicyQualifies, "policy-excluded class is DO NOT SUBMIT however real the observation", false, true, "program policy must qualify rate-limit absence"},
	{"nuclei-template", SignalMatcherPair, SignalLiveReprobe, "catch-all 200 / generic word matcher / info-tech template must not count", true, true, ""},
	{"content-discovery", SignalShapeAnomaly, SignalContentMarker, "soft-404 / SPA shell / blanket WAF 403 shape must match calibration and be dropped", true, true, ""},
	{"version-banner", SignalVersionBanner, SignalBehaviourProbe, "banner alone is a candidate, never confirmed", false, true, ""},
	{"secret-exposure", SignalContentMarker, SignalPrivilegedSecret, "analytics ID / example or test key / public key must not count; raw value never stored", false, true, ""},
	{"graphql", SignalSchemaArtefact, SignalFieldAuthDiff, "__schema substring inside an error body must not count", true, true, ""},
	{"config-header", SignalHeaderAbsence, SignalLiveReprobe, "blocked/WAF page must not count; header present on control page", false, true, ""},
	{"credential-tool", SignalEvidenceMarker, SignalLiveReprobe, "module name alone / bare or stale candidate row must not count", false, true, ""},
	{"recorded-discovery", SignalRecordedSummary, SignalLiveReprobe, "re-reading the recorded summary that produced the candidate is the same signal twice", false, true, ""},
	// hunter-probe: bc_/psw_ hunters with no more specific class
	// row. Signal-1 is the hunter's differential observable,
	// signal-2 is the validate reconfirm re-running the exact
	// safe probe live; the benign marker/control probe inside
	// Run/Reconfirm must not fire. Baseline calibration required
	// so a catch-all shell cannot supply the differential.
	{"hunter-probe", SignalDifferential, SignalLiveReprobe, "benign marker/control probe must not fire; generic re-GET 200 must not count", true, true, ""},
	// Bugclasses lane (2026-12-25): dom-xss/request-smuggling rows
	// here REPLACE the parallel xss-deep lane's same-name rows in
	// bugclasses_lane.go at merge (stronger/honester signals:
	// sink-flow+execution-beacon, timing+reprobe — never poison).
	// cors/jwt/race/lfi/command-injection rows live in that file;
	// do not duplicate them here. Classes that previously fell
	// into hunter-probe/injection-other/unknown get distinct
	// rows, so the confirm contract names their real signals.
	{"dom-xss", SignalDOMSink, SignalJSBeacon, "benign marker through the same source must not beacon; sink flow without execution is a candidate, never confirmed", false, true, ""},
	{"request-smuggling", SignalTiming, SignalLiveReprobe, "well-formed chunked control must not delay; one slow response is a lead (timing-only, poison confirmation never automated)", true, true, ""},
	// NEXT30 share-link scope-creep (dedicated hunter
	// modules/share_link): signal-1 is extra scope reached via
	// the share token (extra fields / list / cross-object /
	// edit surface / dead link still serving), signal-2 is the
	// validate reconfirm re-measuring the same angle live from
	// the run inventory. Control: clean share link and/or
	// no-token guest denied the same extra scope; guest reading
	// the shared object itself never counts.
	{"share-scope", SignalProtectedAction, SignalLiveReprobe, "clean share link / no-token guest must be denied the same extra scope; intended shared-object read alone must not count", false, true, ""},
	{"ai-advisory", "", "", "AI/Luna never confirms; run the named hunter", false, false, ""},
	{"hunter-note", "", "", "presence/status/substring note; generic re-GET 200 does not reproduce it", false, false, ""},
	{"unknown", "", "", "unregistered module: fail closed until a class row + reconfirm exist", false, false, ""},
}

// Registry returns a copy of the distinct class table.
func Registry() []HunterClass {
	out := make([]HunterClass, len(registry))
	copy(out, registry)
	return out
}

// ClassByName returns the registry row for a class name.
func ClassByName(class string) (HunterClass, bool) {
	for _, r := range registry {
		if r.Class == class {
			return r, true
		}
	}
	return HunterClass{}, false
}

// ClassForModule maps a candidate module onto its registry class.
// Fail-closed: anything unrecognised is "unknown" (or "hunter-note"
// for H-series note modules), never a confirmable class by default.
func ClassForModule(module string) string {
	m := strings.ToLower(strings.TrimSpace(module))
	switch m {
	case "ai_draft":
		return "ai-advisory"
	case "a05_config":
		return "config-header"
	case "a01_access":
		return "idor-bola"
	case "share_link":
		return "share-scope"
	case "h07_ssrf":
		return "ssrf"
	case "h13_cache", "h13_payload":
		return "cache-poison"
	case "tools_nuclei":
		return "nuclei-template"
	case "tools_dalfox", "tools_gxss", "tools_airixss", "h16_clientside", "h16_payload", "post_h16_payload", "ws_h16_payload":
		return "xss-reflected"
	case "tools_bxss":
		return "xss-blind-stored"
	case "tools_s3scanner", "tools_tlsx", "tools_dnsx_cname":
		return "recorded-discovery"
	case "tools_trufflehog", "tools_gitleaks", "tools_jsleak", "tools_jsluice", "tools_jsubfinder":
		return "secret-exposure"
	case "inj_sqli", "post_inj_sqli", "ws_inj_sqli":
		return "sqli"
	case "smuggling_deep":
		return "request-smuggling"
	case "xss_dom", "dom_xss", "h16_dom":
		return "dom-xss"
	case "bc_cors-misconfiguration":
		return "cors"
	case "psw_jwt-header-injection":
		return "jwt"
	}
	if strings.HasPrefix(m, "inj_") || strings.HasPrefix(m, "post_inj_") || strings.HasPrefix(m, "ws_inj_") ||
		m == "h14_payload" || m == "h15_payload" || strings.HasPrefix(m, "post_h1") {
		return "injection-other"
	}
	for _, cred := range []string{"john", "hashcat", "hydra"} {
		if m == "tools_"+cred {
			return "credential-tool"
		}
	}
	// Keyword mapping for bc_/psw_/future modules. Order matters:
	// blind before reflected, recorded/secret before generic.
	for _, kw := range []struct{ sub, class string }{
		{"bxss", "xss-blind-stored"}, {"blind_xss", "xss-blind-stored"},
		{"dom-xss", "dom-xss"}, {"dom_xss", "dom-xss"}, {"smuggling", "request-smuggling"},
		{"cors", "cors"},
		{"xss", "xss-reflected"}, {"sqli", "sqli"}, {"sql_injection", "sqli"}, {"sql-injection", "sqli"},
		{"ssrf", "ssrf"}, {"xxe", "xxe"}, {"idor", "idor-bola"}, {"bola", "idor-bola"},
		{"cache", "cache-poison"}, {"redirect", "open-redirect"},
		{"graphql", "graphql"}, {"rate_limit", "rate-limit"}, {"ratelimit", "rate-limit"},
		{"rate-limit", "rate-limit"}, {"brute-force", "rate-limit"},
		{"ffuf", "content-discovery"}, {"dirsearch", "content-discovery"}, {"ferox", "content-discovery"},
		{"secret", "secret-exposure"}, {"trufflehog", "secret-exposure"}, {"api-key", "secret-exposure"},
		{"nuclei", "nuclei-template"}, {"auth_bypass", "auth-bypass"}, {"authbypass", "auth-bypass"},
		// bc_/psw_ injection slugs (ldap/nosql/xpath/ssti/ssi/csv/
		// css/latex/xslt/command/jwt-header-...): after sqli/xxe so
		// those keep their specific rows.
		{"-injection", "injection-other"}, {"injection", "injection-other"},
	} {
		if strings.Contains(m, kw.sub) {
			return kw.class
		}
	}
	// bc_/psw_ hunters with no specific class row: hunter-probe
	// (differential + live exact-probe reconfirm + baseline).
	// An unknown bc_/psw_ slug still cannot confirm: its
	// Reconfirm dispatch returns ok=false before the registry
	// gate in validate ever runs.
	if strings.HasPrefix(m, "bc_") || strings.HasPrefix(m, "psw_") {
		return "hunter-probe"
	}
	if len(m) > 2 && m[0] == 'h' && m[1] >= '0' && m[1] <= '9' && strings.Contains(m, "_") {
		return "hunter-note"
	}
	if m == "burp-otp" || m == "burp_otp" {
		return "hunter-note"
	}
	return "unknown"
}

// ControlState is the benign-control outcome.
type ControlState string

const (
	ControlPending ControlState = "pending"
	ControlPass    ControlState = "pass" // control did NOT fire: signal is meaningful
	ControlFail    ControlState = "fail" // control fired too: the "signal" is normal behaviour
)

// RegistryInput is one candidate's evidence presented to the gate.
type RegistryInput struct {
	Module       string   // mapped via ClassForModule when Class is empty
	Class        string   // explicit class override (must exist in the registry)
	Signals      []Signal // signals actually observed
	EvidenceRefs []string // one ref per signal, same order; same ref twice = same response
	Control      ControlState
	ControlRef   string         // evidence ref naming the measured benign control; required when Control is ControlPass
	Baseline     *ResponseShape // catch-all/baseline calibration shape, nil = not taken
	Hit          *ResponseShape // the candidate response shape, nil = not recorded
	PolicyOK     bool           // program policy qualifies this class (PolicyGate rows)
	Timing       *TimingSamples // required when a presented signal is SignalTiming
}

// RegistryVerdict is the gate outcome. Verdict is one of
// "confirmed" | "needs-review" | "refused". SignalsPresent counts
// distinct registry slots filled (0, 1 or 2) — never event totals.
type RegistryVerdict struct {
	Class          string
	Verdict        string
	SignalsPresent int
	Control        ControlState
	Missing        []string
	Reason         string
}

// EvaluateRegistry applies the per-class two-signal + control +
// baseline contract. It never confirms on: an unconfirmable class,
// an unknown/AI-invented signal, generic-200, one signal, the same
// signal or same evidence ref twice, a pending/failed control, a
// missing or matching baseline where one is required, an unmet
// policy gate, or a timing signal that fails TimingGuard.
func EvaluateRegistry(in RegistryInput) RegistryVerdict {
	class := in.Class
	if class == "" {
		class = ClassForModule(in.Module)
	}
	row, ok := ClassByName(class)
	if !ok {
		return RegistryVerdict{Class: class, Verdict: "refused", Control: in.Control,
			Reason: fmt.Sprintf("registry refused: class %q is not registered - fail closed", class)}
	}
	v := RegistryVerdict{Class: class, Control: in.Control}
	if v.Control == "" {
		v.Control = ControlPending
	}
	if !row.Confirmable {
		v.Verdict = "needs-review"
		if class == "ai-advisory" {
			v.Verdict = "refused"
		}
		v.Missing = []string{"module reconfirm that re-checks the original signal"}
		v.Reason = fmt.Sprintf("%s: signal 0/2 - %s", class, row.Control)
		return v
	}
	// Collect presented signals with their evidence refs.
	refOf := map[Signal]string{}
	for i, s := range in.Signals {
		if s == SignalGeneric200 {
			v.Verdict = "refused"
			v.Reason = "registry refused: generic re-GET 200 is not a signal and never confirms"
			return v
		}
		if !KnownSignal(s) {
			v.Verdict = "refused"
			v.Reason = fmt.Sprintf("registry refused: unknown signal %q - only named signal kinds count", string(s))
			return v
		}
		if _, dup := refOf[s]; dup {
			continue // same signal twice is one signal
		}
		ref := ""
		if i < len(in.EvidenceRefs) {
			ref = strings.TrimSpace(in.EvidenceRefs[i])
		}
		refOf[s] = ref
	}
	// Timing presented as a signal must pass the statistical guard.
	if _, hasTiming := refOf[SignalTiming]; hasTiming {
		if in.Timing == nil {
			v.Verdict = "needs-review"
			v.Missing = append(v.Missing, "timing samples (baseline/control/payload)")
			v.Reason = class + ": timing signal presented without samples - needs-review"
			return v
		}
		if pass, why := TimingGuard(in.Timing.Baseline, in.Timing.Control, in.Timing.Payload); !pass {
			v.Verdict = "needs-review"
			v.Missing = append(v.Missing, "timing guard: "+why)
			v.Reason = class + ": timing guard failed (" + why + ") - needs-review"
			return v
		}
	}
	// Slot filling: signal-1 slot accepts row.Signal1 (or timing /
	// boolean alternatives for injection classes via SignalTiming
	// presented alongside); signal-2 slot accepts row.Signal2, or
	// SignalTiming as the independent second signal for sqli /
	// injection-other when signal-1 is the boolean pair.
	slot := func(want Signal) (Signal, bool) {
		if _, ok := refOf[want]; ok {
			return want, true
		}
		return "", false
	}
	s1, has1 := slot(row.Signal1)
	s2, has2 := slot(row.Signal2)
	if !has2 && (class == "sqli" || class == "injection-other") && has1 {
		if _, ok := refOf[SignalTiming]; ok {
			s2, has2 = SignalTiming, true
		}
	}
	if has1 {
		v.SignalsPresent++
	} else {
		v.Missing = append(v.Missing, "signal-1 "+string(row.Signal1))
	}
	if has2 {
		v.SignalsPresent++
	} else {
		v.Missing = append(v.Missing, "signal-2 "+string(row.Signal2))
	}
	// Same evidence ref for both slots = same response = one signal.
	if has1 && has2 {
		r1, r2 := refOf[s1], refOf[s2]
		if r1 == "" || r2 == "" {
			v.Missing = append(v.Missing, "distinct evidence refs for both signals")
		} else if r1 == r2 {
			v.SignalsPresent = 1
			v.Missing = append(v.Missing, "independent signal-2 evidence (same response counted twice)")
		}
	}
	if v.Control == ControlFail {
		v.Verdict = "refused"
		v.Reason = fmt.Sprintf("%s: benign control fired (%s) - signal is normal target behaviour, FP refused", class, row.Control)
		return v
	}
	if v.Control != ControlPass {
		v.Missing = append(v.Missing, "benign control: "+row.Control)
	} else if strings.TrimSpace(in.ControlRef) == "" {
		v.Missing = append(v.Missing, "benign control evidence ref (ControlPass asserted without a measured control: "+row.Control+")")
	}
	if row.BaselineRequired {
		if in.Baseline == nil {
			v.Missing = append(v.Missing, "baseline/catch-all calibration")
		} else if in.Hit != nil && MatchesBaseline(*in.Hit, *in.Baseline) {
			v.Verdict = "refused"
			v.Reason = class + ": hit shape matches catch-all baseline (soft-404/SPA shell) - FP refused"
			return v
		}
	}
	if row.PolicyGate != "" && !in.PolicyOK {
		v.Missing = append(v.Missing, "policy gate: "+row.PolicyGate)
	}
	if v.SignalsPresent == 2 && len(v.Missing) == 0 {
		v.Verdict = "confirmed"
		v.Reason = fmt.Sprintf("%s: confirmed by %s + %s, benign control passed", class, s1, s2)
		return v
	}
	v.Verdict = "needs-review"
	v.Reason = fmt.Sprintf("%s: signal %d/2, control %s - missing %s", class, v.SignalsPresent, v.Control, strings.Join(v.Missing, "; "))
	return v
}

// NeedsReviewReason is the validate generic-band reason: it names
// the class, the missing independent signal and the control, so a
// needs-review row tells the user exactly what would confirm it.
// Prefix is pinned: validateNeedsReviewReason partitions on it.
func NeedsReviewReason(module string) string {
	class := ClassForModule(module)
	row, _ := ClassByName(class)
	if !row.Confirmable {
		return "needs-review: signal not reproduced - generic re-GET 200 cannot confirm " + module +
			" (class " + class + ", signal 1/2); " + row.Control + "; needs a module reconfirm that re-checks the original signal, or manual review"
	}
	return "needs-review: signal not reproduced - generic re-GET 200 cannot confirm " + module +
		" (class " + class + ", signal 1/2); needs signal-2 " + string(row.Signal2) +
		" + benign control (" + row.Control + "), or manual review"
}

// ResponseShape is a calibration/hit fingerprint (ffuf -ac style).
type ResponseShape struct {
	Status int
	Size   int
	Words  int
	Lines  int
	Hash   string // sha256 of volatile-normalised body
}

var volatileRe = regexp.MustCompile(`(?i)(csrf|xsrf|nonce|token|request[-_ ]?id|trace[-_ ]?id|session[-_ ]?id)["'=: ]+[A-Za-z0-9._\-+/=]{6,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^"< ]*|\b1[6-9]\d{11,12}\b`)

// NormalizeVolatile strips per-request volatile values (CSRF/nonce/
// request-id/uuid/timestamp) so dynamic pages diff on content, not
// on noise. A volatile-only diff is not a signal.
func NormalizeVolatile(body string) string {
	return volatileRe.ReplaceAllString(body, "<volatile>")
}

// ShapeOf fingerprints a response for baseline comparison.
func ShapeOf(status int, body string) ResponseShape {
	norm := NormalizeVolatile(body)
	sum := sha256.Sum256([]byte(norm))
	return ResponseShape{
		Status: status,
		Size:   len(body),
		Words:  len(strings.Fields(norm)),
		Lines:  strings.Count(norm, "\n") + 1,
		Hash:   hex.EncodeToString(sum[:8]),
	}
}

// MatchesBaseline reports whether a hit is indistinguishable from
// the catch-all calibration shape: same status and size/words/lines
// within tolerance (2% or a small absolute slack), or identical
// normalised hash. Such a hit is the soft-404/SPA shell, not a find.
func MatchesBaseline(hit, baseline ResponseShape) bool {
	if hit.Status != baseline.Status {
		return false
	}
	if hit.Hash != "" && hit.Hash == baseline.Hash {
		return true
	}
	near := func(a, b, slack int) bool {
		d := a - b
		if d < 0 {
			d = -d
		}
		tol := b / 50 // 2%
		if tol < slack {
			tol = slack
		}
		return d <= tol
	}
	return near(hit.Size, baseline.Size, 16) && near(hit.Words, baseline.Words, 2) && near(hit.Lines, baseline.Lines, 1)
}

// TimingSamples carries the three sample sets a timing signal
// needs: untouched baseline, benign control (same shape, no delay
// payload) and the delay payload.
type TimingSamples struct {
	Baseline []time.Duration
	Control  []time.Duration
	Payload  []time.Duration
}

// TimingGuard is the statistical gate a timing signal must pass —
// stricter than TimingVerdict (which has no control set): n>=5 on
// all three sides, payload median >=2s and >=3x BOTH baseline and
// control medians, IQRs disjoint from both, control median still
// near baseline (a slow server delays the control too), and at
// least 80% of payload samples individually clear baseline Q3+1s
// (one slow response among fast ones is jitter, not a signal).
func TimingGuard(baseline, control, payload []time.Duration) (bool, string) {
	for name, set := range map[string][]time.Duration{"baseline": baseline, "control": control, "payload": payload} {
		if len(set) < TimingMinSamples {
			return false, fmt.Sprintf("%s has %d samples, need >=%d", name, len(set), TimingMinSamples)
		}
	}
	stats := func(set []time.Duration) (q1, med, q3 time.Duration) {
		s := append([]time.Duration(nil), set...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		return quartiles(s)
	}
	_, bmed, bq3 := stats(baseline)
	_, cmed, cq3 := stats(control)
	pq1, pmed, _ := stats(payload)
	if pmed < TimingMinAbsolute {
		return false, fmt.Sprintf("payload median %v below %v floor", pmed, TimingMinAbsolute)
	}
	if float64(pmed) < TimingMedianRatio*float64(bmed) {
		return false, fmt.Sprintf("payload median %v below %.0fx baseline median %v", pmed, TimingMedianRatio, bmed)
	}
	if float64(pmed) < TimingMedianRatio*float64(cmed) {
		return false, fmt.Sprintf("payload median %v below %.0fx control median %v (server slow, not payload)", pmed, TimingMedianRatio, cmed)
	}
	if cmed > bmed*3/2+250*time.Millisecond {
		return false, fmt.Sprintf("control median %v drifted from baseline %v (unstable target)", cmed, bmed)
	}
	if pq1 <= bq3 {
		return false, fmt.Sprintf("payload Q1 %v overlaps baseline Q3 %v", pq1, bq3)
	}
	if pq1 <= cq3 {
		return false, fmt.Sprintf("payload Q1 %v overlaps control Q3 %v", pq1, cq3)
	}
	clear := 0
	for _, d := range payload {
		if d > bq3+time.Second {
			clear++
		}
	}
	if clear*5 < len(payload)*4 {
		return false, fmt.Sprintf("only %d/%d payload samples clear baseline Q3+1s (one slow response is jitter)", clear, len(payload))
	}
	return true, fmt.Sprintf("payload median %v vs baseline %v / control %v, IQRs disjoint, %d/%d samples clear", pmed, bmed, cmed, clear, len(payload))
}
