package main

// validate_registry_wire.go — two-signal registry gate for the
// cmdValidate reconfirm branches (wiring gap 1, 2026-12-18;
// root-cause lane C rewrite, 2026-12-18).
//
// The first wiring presented the registry ROW's signal names and
// a hard-coded ControlPass for every successful reconfirm: the
// gate looked two-signal but the signals and the control were
// asserted, not measured (the 0.126 bundle failure mode in
// miniature — 40 "confirmed" whose proof text said unconfirmed).
// This rewrite presents only what each branch actually measured:
//
//   - signal-1: the hunt candidate's recorded observable. It
//     counts only when the candidate carries proof text; a bare
//     row with no proof has no recorded signal-1.
//   - signal-2: the branch reconfirm re-measured the class
//     effect with fresh requests (exact safe probe / scenario
//     replay / effect detector / fresh OAST token), never a
//     generic re-GET 200. Its evidence ref hashes the reconfirm
//     reason so the verdict is traceable to that measurement.
//   - control: per-branch/per-slug contract table below, built
//     from reading every gated reconfirm's code (root-cause lane
//     C census, 2026-12-18). A branch whose reconfirm runs a
//     benign control probe or a baseline-absence differential
//     presents ControlPass with a ref naming that measurement.
//     A branch with NO control in its reconfirm (pattern
//     persistence, static sink re-read, single-probe reflection)
//     presents ControlPending and lands needs-review with the
//     missing control named — it can never confirm until the
//     hunter grows a real control. Unknown branch/slug fails
//     closed the same way.
//   - baseline: for BaselineRequired classes, a catch-all
//     calibration shape fetched once per host (nonexistent-path
//     GET, ffuf -ac style; see calibrationShape). No calibration
//     shape -> needs-review, never confirmed.
//   - PolicyOK is always false: validate has no program-policy
//     input, so policy-gated classes (open-redirect, rate-limit)
//     land needs-review until a policy qualification is supplied
//     explicitly. Deliberate fail-closed behaviour.
//
// XSS is scenario-aware: h16_payload candidates carry
// scenario=<reflected|stored|blind|dom> in proof, and each
// scenario maps to its own registry class and signals. The old
// wiring mapped every scenario to xss-reflected, so a blind or
// stored confirm claimed a reflection signal it never measured.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/core/detect"
)

// calibrationPath is the guaranteed-nonexistent path whose
// response shape is the catch-all/SPA-shell calibration for a
// host (the same idea as ffuf -ac auto-calibration).
const calibrationPath = "/shikari-calibration-nonexistent-7x9"

// registryGate carries the validate client plus the per-host
// calibration-shape memo for one cmdValidate run.
type registryGate struct {
	client   *core.Client
	baseline map[string]*detect.ResponseShape // host -> shape, nil value = fetch failed
}

func newRegistryGate(c *core.Client) *registryGate {
	return &registryGate{client: c, baseline: map[string]*detect.ResponseShape{}}
}

// calibrationShape fetches (once per scheme+host) the catch-all
// baseline shape for the candidate's host. Returns nil when the
// calibration request fails — the registry then refuses to
// confirm baseline-required classes (needs-review), it never
// guesses a baseline.
func (g *registryGate) calibrationShape(rawURL string) *detect.ResponseShape {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || g.client == nil {
		return nil
	}
	key := u.Scheme + "://" + u.Host
	if shape, seen := g.baseline[key]; seen {
		return shape
	}
	var shape *detect.ResponseShape
	if res, err := g.client.Get(key + calibrationPath); err == nil && res != nil {
		s := detect.ShapeOf(res.Status, res.Body)
		shape = &s
	}
	g.baseline[key] = shape
	return shape
}

// reconfirmContract is what one validate branch actually
// measured, per the lane-C reconfirm census. Zero Signal fields
// fall back to the registry row's slots; ControlPending (the
// zero value is NOT used — contracts set it explicitly) means
// the reconfirm has no benign control and cannot confirm.
type reconfirmContract struct {
	class      string // registry class override, "" = ClassForModule
	signal1    detect.Signal
	signal2    detect.Signal
	control    detect.ControlState
	controlRef string // the measured control, named; required for ControlPass
}

// slugControlTier classifies bc_/psw_ hunters by the control
// their Reconfirm actually runs (census 2026-12-18, every
// Reconfirm body + its detect helper read):
//
//   - "benign-probe": baseline fetch + benign/control value probe
//     that must NOT fire (batch12 pattern), or an A/B/A flip /
//     true-false-true contrast / before-probe-after cache test.
//   - "baseline-absence": the effect signature must be absent
//     from the baseline (no-probe) response and present only
//     under the probe — the baseline is the control.
//   - absent from the map: NO control in the reconfirm (pattern
//     persistence, static sink re-read, single-probe reflection,
//     shape-only check). Those hunters land needs-review until
//     they grow a control; naming them here as pass would be
//     the fabrication this rewrite removes.
//
// Identify-only hunters (17 of 61) never reach the gate: their
// Reconfirm returns false unconditionally.
var slugControlTier = map[string]string{
	// benign-probe tier
	"csv-injection":                 "benign-probe",
	"directory-traversal":           "benign-probe",
	"latex-injection":               "benign-probe",
	"ldap-injection":                "benign-probe",
	"nosql-injection":               "benign-probe",
	"server-side-include-injection": "benign-probe",
	"xpath-injection":               "benign-probe",
	"xslt-injection":                "benign-probe",
	"xxe-injection":                 "benign-probe",
	"sql-injection-blind":           "benign-probe", // psw true/false/true
	"access-control-referer":        "benign-probe", // psw refused/200/refused flip
	"web-cache-poisoning":           "benign-probe", // psw before/probe/after marker-free
	// baseline-absence tier
	"css-injection":                   "baseline-absence",
	"headless-browser":                "baseline-absence", // normal/normal stability + headless diff
	"http-parameter-pollution":        "baseline-absence", // dup differs from both singles
	"orm-leak":                        "baseline-absence",
	"reverse-proxy-misconfigurations": "baseline-absence",
	"type-juggling":                   "baseline-absence", // baseline failure + variant success
	"virtual-hosts":                   "baseline-absence",
	"path-traversal-encoding":         "baseline-absence", // psw
	"ssti-variants":                   "baseline-absence", // psw: 49 absent in baseline
	// fixwave Lane C (2026-12-18): controls measured inside each
	// Reconfirm; the gate additionally requires the reconfirm
	// reason to carry a "control:" marker for these slugs
	// (controlMarkerSlugs), so a future Reconfirm regression
	// that returns true without measuring its control fails
	// closed to needs-review instead of confirming.
	"csrf-samesite-cookie":            "benign-probe",     // psw07 control cookies must not fire
	"tabnabbing":                      "benign-probe",     // bc38 protected/same-host control links must not fire
	"cors-misconfiguration":           "benign-probe",     // bc04 second-origin + no-origin controls
	"file-inclusion":                  "benign-probe",     // bc18 benign nonexistent-file param must not include
	"api-key-leaks":                   "benign-probe",     // bc01 privileged-secret classifier + public/test exclusion control
	"insecure-source-code-management": "baseline-absence", // bc26 calibration path must not be marker-shaped
	"insecure-management-interface":   "baseline-absence", // bc24 calibration path must not carry mgmt marker
	"information-disclosure":          "baseline-absence", // psw04 strong sig absent from homepage+calibration baselines
}

// controlMarkerSlugs are the Lane-C control hunters whose
// Reconfirm must name its measured control ("control: ...") in
// the success reason. No marker = control not proven measured =
// ControlPending, however the reconfirm returned.
var controlMarkerSlugs = map[string]bool{
	"csrf-samesite-cookie":            true,
	"tabnabbing":                      true,
	"cors-misconfiguration":           true,
	"file-inclusion":                  true,
	"api-key-leaks":                   true,
	"insecure-source-code-management": true,
	"insecure-management-interface":   true,
	"information-disclosure":          true,
}

// contractFor returns the measured-evidence contract for one
// successful reconfirm. branch is the cmdValidate branch name;
// cd carries module + proof (scenario/slug parsing).
func contractFor(cd core.Candidate, branch, reconfirmReason string) reconfirmContract {
	pending := reconfirmContract{control: detect.ControlPending}
	pass := func(ref string) reconfirmContract {
		return reconfirmContract{control: detect.ControlPass, controlRef: ref}
	}
	switch branch {
	case "inj_sqli":
		// Boolean TRUE/FALSE contrast + error-signature
		// differential against the baseline fetch.
		return pass("control:inj-sqli boolean-pair + baseline-absence (ReconfirmSQLIDeep)")
	case "inj_ldap", "inj_nosql":
		// Error signature absent in baseline; boolean scenario
		// adds two nonexistent-value controls that must agree.
		return pass("control:" + branch + " baseline-absence + nonexistent-value controls")
	case "inj_ssti":
		// Unique-product math absent in baseline + literal-text
		// control (same digits, no template syntax) must not
		// produce the product. See pack/ssti_deep.go.
		return pass("control:inj-ssti baseline-absence + literal-text control")
	case "inj_hpp":
		// fix20261221 impact gate: a behaviour diff (even with a
		// clean nonsense-param control) is not a confirmed bug
		// without a concrete consequence (redirect/auth/state/
		// cache differential recorded as impact: in proof or
		// reconfirm reason). 0.146 confirmed 27 echo rows with
		// impact 0. No impact marker = needs-review/info.
		if strings.Contains(cd.Proof, "impact:") || strings.Contains(reconfirmReason, "impact:") {
			return pass("control:inj-hpp both baselines + nonsense-param control + impact differential recorded")
		}
		return pending
	case "xss_deep":
		switch proofToken(cd.Proof, "scenario=") {
		case "stored":
			c := pass("control:xss-stored verbatim/JSON echo rejected in reconfirm; render in executable context required")
			c.class = "xss-stored"
			return c
		case "blind":
			c := pass("control:xss-blind fresh-token JS beacon rung required; fetch-only lands needs-review in reconfirm")
			c.class = "xss-blind-stored"
			return c
		case "dom":
			// ReconfirmXSSDeep never returns ok for dom (static
			// trace only); if it ever does, fail closed here.
			c := pending
			c.class = "xss-blind-stored"
			return c
		default: // reflected
			return pass("control:xss-reflected unique-marker payload in executable context on renderable response (marker cannot pre-exist)")
		}
	case "payload":
		// Effect detector re-run against a benign-value baseline
		// at the same point.
		return pass("control:payload benign-value baseline at same point (ReconfirmPayloadCandidate)")
	case "a05":
		// fix20261221: headers confirm only on text/html 200.
		if strings.Contains(reconfirmReason, "text/html 200") || strings.Contains(cd.Proof, "-> HTTP 200") {
			return pass("control:a05 every named header still absent on text/html 200 recheck")
		}
		return pending
	case "h07_ssrf":
		// Fresh-token callback: a stale or unmatched callback
		// cannot confirm. (Benign-URL no-callback probe is the
		// named follow-up; the fresh token is the control
		// against the stale-callback FP mode.)
		c := pass("control:h07-ssrf fresh-token-only callback (stale/unmatched callback cannot confirm)")
		c.signal1 = detect.SignalOASTCallback
		c.signal2 = detect.SignalLiveReprobe
		return c
	case "h13_cache":
		// Second anonymous role receives the shared session
		// value; cache-buster tie-break distinguishes cached
		// response from a deterministic server value.
		return pass("control:h13 second-role fetch + cache-buster tie-break (ReconfirmH13)")
	case "bc", "psw":
		slug := strings.TrimPrefix(strings.TrimPrefix(cd.Module, "bc_"), "psw_")
		if controlMarkerSlugs[slug] && !strings.Contains(reconfirmReason, "control:") {
			// Lane-C hunter returned true without naming a
			// measured control: fail closed.
			return pending
		}
		switch slugControlTier[slug] {
		case "benign-probe":
			return pass("control:" + cd.Module + " benign/control probe in Reconfirm (lane-C census)")
		case "baseline-absence":
			return pass("control:" + cd.Module + " baseline-absence differential in Reconfirm (lane-C census)")
		default:
			// No control in this hunter's Reconfirm: pattern
			// persistence / static re-read / single probe.
			// Needs-review until the hunter grows a control.
			return pending
		}
	case "share_link":
		// NEXT30: reconfirm re-ran the hunter from the run
		// inventory; it returns ok only when the angle
		// reproduced AND the clean control passed, naming
		// "control:" in the reason. No marker = control not
		// proven measured = pending, fail closed.
		if !strings.Contains(reconfirmReason, "control:") {
			return pending
		}
		c := pass("control:share-link clean share link / no-token guest denied the same extra scope in reconfirm")
		c.class = "share-scope"
		c.signal1 = detect.SignalProtectedAction
		c.signal2 = detect.SignalLiveReprobe
		return c
	case "tools_nuclei":
		// Same-template re-match is one signal counted twice.
		// Confirmable only when the candidate proof records a
		// matcher pair (matchers>=2, and-condition); the hunt
		// side does not record it yet (Lane B ask), so today
		// this lands needs-review with the gap named.
		if n := proofInt(cd.Proof, "matchers="); n >= 2 {
			c := pass("control:tools-nuclei matcher-pair recorded in proof + live template re-match")
			c.signal1 = detect.SignalMatcherPair
			c.signal2 = detect.SignalLiveReprobe
			return c
		}
		c := pending
		c.signal1 = detect.SignalContentMarker
		c.signal2 = detect.SignalLiveReprobe
		return c
	case "tools_secret":
		// Trufflehog / JS secret scanners: same detector, same
		// hash on re-scan = pattern persistence, not liveness.
		// Signal-2 exists only when the detector type itself
		// classifies as a privileged secret (fixwave Lane C
		// B3): a Stripe/AWS/GitHub/Slack/private-key detector
		// hit is a privileged credential type by construction,
		// while JWT / Google API key / generic detectors can be
		// public, example or session material and stay pending.
		// The benign control is the classifier exclusion set
		// (public/test/example detector types must not count);
		// the raw value is never stored or read here.
		if det := proofToken(cd.Proof, "trufflehog:"); privilegedSecretDetector(det) {
			c := pass("control:tools-secret privileged-detector classification (" + det + "); public/test/example detector types excluded by classifier")
			c.class = "secret-exposure"
			c.signal1 = detect.SignalContentMarker
			c.signal2 = detect.SignalPrivilegedSecret
			return c
		}
		c := pending
		c.class = "secret-exposure"
		c.signal1 = detect.SignalContentMarker
		c.signal2 = detect.SignalLiveReprobe
		return c
	case "tools_dalfox":
		// Corroboration by an h16 scenario candidate on the same
		// host+path+param is a second independent source;
		// dalfox-verified alone is one tool's claim.
		if strings.Contains(cd.Proof, "dalfox verified") {
			c := pending
			c.signal1 = detect.SignalReflection
			c.signal2 = detect.SignalExecutableContext
			return c
		}
		c := pass("control:tools-dalfox h16 scenario corroboration on same host+path+param")
		c.signal1 = detect.SignalReflection
		c.signal2 = detect.SignalExecutableContext
		return c
	}
	// Unknown branch: fail closed.
	return pending
}

// proofInt extracts an integer proof token like matchers=3.
func proofInt(proof, label string) int {
	tok := proofToken(proof, label)
	n := 0
	for _, r := range tok {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// registryInputForReconfirm builds the registry evidence for one
// successful branch reconfirm from the branch contract — only
// measured items are presented. baseline may be nil (not
// required, or calibration fetch failed — EvaluateRegistry
// decides).
func registryInputForReconfirm(cd core.Candidate, branch, reconfirmReason string, baseline *detect.ResponseShape) detect.RegistryInput {
	contract := contractFor(cd, branch, reconfirmReason)
	class := contract.class
	if class == "" {
		class = detect.ClassForModule(cd.Module)
	}
	row, _ := detect.ClassByName(class)
	s1, s2 := contract.signal1, contract.signal2
	if s1 == "" {
		s1 = row.Signal1
	}
	if s2 == "" {
		s2 = row.Signal2
	}
	sum := sha256.Sum256([]byte(reconfirmReason))
	in := detect.RegistryInput{
		Module:     cd.Module,
		Class:      class,
		Control:    contract.control,
		ControlRef: contract.controlRef,
		Baseline:   baseline,
		PolicyOK:   false, // no program-policy input in validate: fail closed
	}
	// Signal-1 counts only with a recorded observable (proof
	// text). Signal-2 is the reconfirm measurement itself.
	if strings.TrimSpace(cd.Proof) != "" && s1 != "" {
		in.Signals = append(in.Signals, s1)
		in.EvidenceRefs = append(in.EvidenceRefs, "hunt:"+cd.ID)
	}
	if s2 != "" && s2 != s1 {
		in.Signals = append(in.Signals, s2)
		in.EvidenceRefs = append(in.EvidenceRefs,
			"reconfirm:"+branch+":"+hex.EncodeToString(sum[:6]))
	}
	return in
}

// evaluateReconfirm runs the registry gate for one successful
// reconfirm. It returns (true, verdictReason) when the registry
// confirms, and (false, needsReviewReason) otherwise; the
// needs-review reason keeps the "needs-review:" prefix the
// validate partition keys on.
func (g *registryGate) evaluateReconfirm(cd core.Candidate, branch, reconfirmReason string) (bool, string) {
	// Lane E3 per-class gates (BC20/BC38/BC41): a generic
	// differential stamp confirmed all three in run-2. The
	// missing control is named and the row stays needs-review.
	if block := laneE3ConfirmBlock(cd, reconfirmReason); block != "" {
		// next2 triage: measured-and-not-a-finding blocks are
		// info-advisory, not needs-review. HPP diff with no
		// semantic effect and synthetic-param diffs were
		// measured; parking them needs-review (0.148: 3 rows)
		// inflates the manual queue with decided rows.
		if strings.Contains(block, "without a named semantic effect") ||
			strings.Contains(block, "synthetic-param") {
			return false, "info-advisory: laneE3 gate - " + block + " (measured diff, no impact shown - not a finding)"
		}
		return false, "needs-review: laneE3 gate - " + block
	}
	// next2 triage: static-only prototype-pollution sink with
	// no taint/payload proof is info-advisory (0.148: 6 rows
	// parked needs-review on control-pending). A sink fed by
	// a named untrusted source in proof stays needs-review.
	if strings.Contains(cd.Module, "prototype-pollution") &&
		strings.Contains(cd.Proof, "static surface only") &&
		!strings.Contains(cd.Proof, "taint:") {
		return false, "info-advisory: static prototype-pollution sink only, no untrusted-input taint or payload proof - not a finding"
	}
	contract := contractFor(cd, branch, reconfirmReason)
	class := contract.class
	if class == "" {
		class = detect.ClassForModule(cd.Module)
	}
	row, _ := detect.ClassByName(class)
	var baseline *detect.ResponseShape
	if row.BaselineRequired {
		baseline = g.calibrationShape(cd.URL)
	}
	v := detect.EvaluateRegistry(registryInputForReconfirm(cd, branch, reconfirmReason, baseline))
	if v.Verdict == "confirmed" {
		return true, v.Reason
	}
	return false, "needs-review: registry gate " + v.Verdict + " - " + v.Reason +
		" (reconfirm reproduced its signal, but the two-signal registry contract is not met; manual review / policy qualification required)"
}

// a05NamedMissingHeaders parses the header names an a05_config
// candidate claims are missing from its proof
// ("Missing: Strict-Transport-Security, Content-Security-Policy.").
// Returns nil when the proof names none.
func a05NamedMissingHeaders(proof string) []string {
	i := strings.Index(proof, "Missing:")
	if i < 0 {
		return nil
	}
	rest := proof[i+len("Missing:"):]
	if j := strings.Index(rest, "."); j >= 0 {
		rest = rest[:j]
	}
	var out []string
	for _, name := range strings.Split(rest, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// a05StillMissing reports whether the a05 signal reproduced on
// the recheck response. Wiring-gap-1 fix: the old branch
// confirmed when HSTS *or* CSP was absent, so a candidate
// claiming both headers missing confirmed on either one alone
// (and a candidate claiming only an Info header confirmed on a
// header it never claimed). Now every header the candidate
// named must still be absent; a proof naming none falls back to
// requiring BOTH HSTS and CSP absent (AND, never OR).
func a05StillMissing(proof string, headerGet func(string) string) bool {
	named := a05NamedMissingHeaders(proof)
	if len(named) == 0 {
		return headerGet("Strict-Transport-Security") == "" &&
			headerGet("Content-Security-Policy") == ""
	}
	for _, name := range named {
		if headerGet(name) != "" {
			return false
		}
	}
	return true
}

// privilegedSecretDetector reports whether a trufflehog detector
// name denotes a credential type that is privileged by
// construction (a live secret key / token / private key), as
// opposed to material that is routinely public, example or
// session-scoped (JWT, Google browser API key, generic/URI
// detectors). Conservative allowlist: an unknown detector is
// NOT privileged and the candidate stays needs-review.
func privilegedSecretDetector(detector string) bool {
	d := strings.ToLower(strings.TrimSpace(detector))
	d = strings.NewReplacer("-", "", "_", "", " ", "").Replace(d)
	switch d {
	case "stripe", "aws", "awssessiontoken", "github", "gitlab",
		"slack", "slackwebhook", "sendgrid", "openai", "anthropic",
		"privatekey", "npm", "heroku", "digitalocean", "twilio",
		"mailgun", "square", "shopify", "discord", "telegram",
		"azure", "gcpserviceaccount", "firebase":
		return true
	}
	return false
}

// needsReviewBucket classifies one needs-review reason for the
// validate summary (fixwave Lane C B1). The old summary printed
// a hard-coded "(target unreachable / baseline fetch failed)"
// for every needs-review row, including registry-gate
// control-pending rows whose reconfirm had reproduced its
// signal against a live target. Buckets are derived from the
// actual reason text; order matters because registry reasons
// mention policy qualification in their tail.
func needsReviewBucket(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "registry gate"):
		return "registry"
	case strings.Contains(r, "signal not reproduced"):
		return "signal"
	case strings.Contains(r, "policy"):
		return "policy"
	case strings.Contains(r, "control failed"), strings.Contains(r, "control unmeasured"),
		strings.Contains(r, "not a privileged secret"), strings.Contains(r, "weak disclosure"):
		return "control"
	}
	for _, pat := range []string{
		"target unreachable", "baseline fetch", "fetch failed",
		"connection refused", "no such host", "i/o timeout",
		"context deadline exceeded", "dial tcp", "tls handshake",
		"connection reset", "server closed", "re-probe failed",
		"re-probe request failed", "re-fetch failed",
		"error status 5", "inconclusive on re-probe",
	} {
		if strings.Contains(r, pat) {
			return "unreachable"
		}
	}
	return "other"
}

// needsReviewBucketSummary renders the bucket counts for the
// validate done line, e.g. "registry gate: control pending 15"
// or "registry gate: control pending 3, target
// unreachable/baseline 2". "baseline fetch failed" wording
// appears only when a row actually bucketed unreachable.
func needsReviewBucketSummary(reasons []string) string {
	counts := map[string]int{}
	for _, r := range reasons {
		counts[needsReviewBucket(r)]++
	}
	labels := []struct{ key, label string }{
		{"registry", "registry gate: control pending"},
		{"unreachable", "target unreachable/baseline"},
		{"signal", "signal not reproduced"},
		{"policy", "policy qualification"},
		{"control", "control/classification"},
		{"other", "other"},
	}
	var parts []string
	for _, l := range labels {
		if counts[l.key] > 0 {
			parts = append(parts, l.label+" "+itoa(counts[l.key]))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// needsReviewReasonWrap prefixes a needs-review reason with its
// actual bucket. The old wrap labelled every row "target
// unreachable / baseline fetch failed", including
// signal-not-reproduced rows measured against a live target.
func needsReviewReasonWrap(reason string) string {
	if strings.HasPrefix(reason, "needs-review:") {
		return reason
	}
	// Branch-prefixed needs-review ("bugclass: needs-review:
	// control failed ..."): keep the inner reason, drop the
	// branch prefix instead of double-wrapping it.
	if i := strings.Index(reason, "needs-review:"); i > 0 && i < 16 {
		return reason[i:]
	}
	switch needsReviewBucket(reason) {
	case "unreachable":
		return "needs-review: target unreachable / baseline fetch failed - not rejected; re-run validate when the target is up (" + reason + ")"
	case "signal":
		return "needs-review: signal not reproduced - not rejected (" + reason + ")"
	case "policy":
		return "needs-review: policy qualification required - not rejected (" + reason + ")"
	case "registry":
		return "needs-review: registry gate control pending - not rejected (" + reason + ")"
	case "control":
		return "needs-review: control/classification - not rejected (" + reason + ")"
	default:
		return "needs-review: could not confirm - not rejected (" + reason + ")"
	}
}
