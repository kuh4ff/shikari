// Payload probing (plan/24). Runs only when the hunt is started with
// BOTH --payloads and --approve payloads; otherwise it is never
// called and the hunt behaves exactly as before.
//
// What it does, per mapped hunter/class, on each GET injectable point
// (query param or GET-form input): send a small deterministic sample
// of safe-filtered payloads (3 per point per class, global cap 150
// probes), all through GetNoRedirect so a 3xx can never carry a
// request to an off-scope host, and evaluate a class-specific
// detector. A hit becomes a candidate — never a finding.
//
// What it never does: POST forms are recorded, never probed; no
// payload text is ever written to disk, logs, or reports — the proof
// carries a file:line reference + SHA-256 + the detection evidence
// only (see proofRef). The payload itself lives in memory and is
// re-loaded by file:line for L8 re-confirmation (ReconfirmPayloadCandidate).
package pack

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"shikari/core/events"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/payloads"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// ProbeSample is the number of payloads sent per point per class.
// The vendored lists hold thousands of lines; the tool samples
// deterministically (first N after filtering/dedup), it never sprays.
const ProbeSample = 5

// ProbeCap is the maximum number of payload probes in one hunt run.
// When reached, the run stops probing and says so in the stats.
//
// Sizing (plan/85): 10 probed classes x ProbeSample (5) = 50
// sends per injectable point. The twin has 7 points (350 sends),
// and the H13 header loop that runs after the per-point loop needs
// up to 20 endpoints x 3 headers = 60 sends, so the run needs up
// to 410 sends before the cap may bind. 600 covers the twin with
// headroom. On a larger live inventory the cap still binds and
// later points starve — that pre-existing behaviour is unchanged
// in kind; the cap bounds total probe volume per run.
const ProbeCap = 600

// BaselineMarker is the benign value sent for baseline (pre-probe)
// requests. It is distinctive so a baseline can never be mistaken
// for a payload reflection.
const BaselineMarker = "SHIKARI_BASELINE_7x9"

// ProbeStats counts a payload run. No payload contents.
type ProbeStats struct {
	Aggressive     bool // this run used --aggressive (Batch 6 depth)
	ProbeSample    int  // payloads sent per point per class this run
	PayloadsLoaded int  // safe payloads available across mapped hunters/classes
	// MagicPayloadsLoaded counts the generated (magic) payloads
	// sampled for this run (ProbeSample per mapped class, plan/59):
	// the number the prober could send, not the 13,322 generated.
	MagicPayloadsLoaded int
	Points              int // GET injectable points probed (or attempted)
	POSTForms           int // POST forms recorded, never probed
	POSTInputs          int // inputs inside those POST forms
	ProbesSent          int
	ProbesCapped        bool
	Candidates          int
}

// magicClassMap maps a vendored probe key to the magic class whose
// generated payloads share its detector (plan/59 §6.1). Classes
// whose generator shape has NO matching detector are NOT mapped:
// cache-deception emits paths ("profile.css"), not header names,
// so h13Usable (plain header-name tokens only) can never accept
// one — mapping it would load payloads that can never be sent.
// The other 21 magic classes have no prober detector at all yet;
// their generators exist, their wiring is a future step (plan/60).
// ssrf-safe left the map in plan/88: SSRF is tested only by the
// deep runner (RunSSRFDeep in ssrf_deep.go), not by this loop.
// xpath joined the map in plan/84 Batch D: its detector is the
// error-based loop below (DetectXPathError).
var magicClassMap = map[string]string{
	"H16":   "xss-reflected",
	"H15":   "open-redirect",
	"H14":   "crlf",
	"sqli":  "sqli",
	"ssti":  "ssti",
	"ldap":  "ldap",
	"nosql": "nosqli",
	"ssi":   "ssi",
	"xpath": "xpath",
}

// magicPayload converts a generated MagicPayload into the vendored
// Payload shape the probers already send. File names the magic
// class ("magic:<class>"); proofRef renders that as the
// "magic:<class> sha256:<hash>" ref (plan/59 §6.3), never file:line.
func magicPayload(mp payloads.MagicPayload) payloads.Payload {
	sum := sha256.Sum256([]byte(mp.Text))
	return payloads.Payload{File: "magic:" + mp.Class, Line: 0, SHA256: hex.EncodeToString(sum[:]), Text: mp.Text}
}

// loadMagic samples one magic class behind the approval gate.
// approved is the hunt's payloadMode boolean, passed through —
// never a literal true at a probe call site. With approved==false
// Sample errors and this returns nil: no magic payload is loaded,
// let alone sent.
func loadMagic(class string, approved bool, sampleN int) []payloads.Payload {
	got, err := payloads.Sample(class, approved, sampleN)
	if err != nil {
		return nil
	}
	out := make([]payloads.Payload, 0, len(got))
	for _, mp := range got {
		out = append(out, magicPayload(mp))
	}
	return out
}

// interleaveMagic merges vendored + magic payloads so the existing
// per-point sample(ProbeSample) draws from both: alternating
// vendored/magic keeps magic inside the unchanged probe budget
// (ProbeCap/ProbeSample untouched, plan/59 §6).
// interleaveMagic merges vendored + magic payloads so the existing
// per-point sample(ProbeSample) draws from both, MAGIC FIRST
// (plan/85): the first probe sent at every point is a generated
// magic payload, not the simple vendored line. The vendored lists
// stay as the known-good fallback behind the magic variants.
// (ProbeCap/ProbeSample budget: magic-first changes ORDER, not
// volume; the volume change is ProbeSample 3 -> 5 below.)
func interleaveMagic(vendored, magic []payloads.Payload) []payloads.Payload {
	if len(magic) == 0 {
		return vendored
	}
	out := make([]payloads.Payload, 0, len(vendored)+len(magic))
	vi, mi := 0, 0
	for vi < len(vendored) || mi < len(magic) {
		if mi < len(magic) {
			out = append(out, magic[mi])
			mi++
		}
		if vi < len(vendored) {
			out = append(out, vendored[vi])
			vi++
		}
	}
	return out
}

// magicProofRe parses a magic candidate's proof ref:
// "magic:<class> sha256:<hash> param=<param>".
var magicProofRe = regexp.MustCompile(`^magic:([a-z-]+) sha256:([0-9a-f]{64}) param=(\S+)`)

// parseMagicProof extracts class/hash/param from a magic proof ref.
func parseMagicProof(proof string) (class, hash, param string, ok bool) {
	m := magicProofRe.FindStringSubmatch(proof)
	if m == nil {
		return "", "", "", false
	}
	return m[1], m[2], m[3], true
}

// resolveMagicPayload regenerates one magic class and finds the
// payload by SHA-256. Validate runs only on candidates an approved
// hunt produced, so regeneration here is inside the approved run
// (plan/59 §6.3); no payload text is ever read from the candidate.
// The literal true is the plan-sanctioned validate-path approval:
// cmdValidate carries no --payloads flag, and the gate was already
// passed when the candidate was created.
func resolveMagicPayload(class, hash string) (payloads.Payload, error) {
	all, err := payloads.Generate(class, true)
	if err != nil {
		return payloads.Payload{}, err
	}
	for _, mp := range all {
		if p := magicPayload(mp); p.SHA256 == hash {
			return p, nil
		}
	}
	// Wave2-N lab proof: the open-redirect deep runner sends (and
	// hashes) the extracted URL value, not the generated
	// `param=url` pair, so the proof hash is the sent value's.
	// Match that shape too and return the sent value, or validate
	// rejects every h15 deep candidate as unloadable.
	if class == "open-redirect" {
		for _, mp := range all {
			val := openRedirectURLValue(mp.Text)
			sum := sha256.Sum256([]byte(val))
			if hex.EncodeToString(sum[:]) == hash {
				return payloads.Payload{File: "magic:" + class, Line: 0, SHA256: hash, Text: val}, nil
			}
		}
	}
	// The CRLF deep runner sends a fixed encoding set carrying a
	// per-point marker header; those sent values are not generated
	// magic payloads. Reconstruct the same set (shared helper) and
	// match by hash, or validate rejects every h14 deep candidate.
	if class == "crlf" {
		for i := 0; i < 512; i++ {
			for _, val := range crlfDeepEncodings(i) {
				sum := sha256.Sum256([]byte(val))
				if hex.EncodeToString(sum[:]) == hash {
					return payloads.Payload{File: "magic:" + class, Line: 0, SHA256: hash, Text: val}, nil
				}
			}
		}
	}
	return payloads.Payload{}, fmt.Errorf("magic payload sha256 %s not found in regenerated class %s", hash, class)
}

// injectPoint is one GET injectable point.
type injectPoint struct {
	pageURL string // page the point lives on (evidence)
	target  string // URL to probe (action or page URL, no query)
	param   string
	kind    string // "query" or "get-form"
}

// proofRef is the machine-readable prefix of every payload candidate's
// proof: file:line reference + payload hash + param. The payload text
// itself is never recorded. Magic payloads carry the plan/59 ref
// instead: "magic:<class> sha256:<hash> param=<param>" (no file:line
// — a generated payload has no vendored file).
func proofRef(p payloads.Payload, param string) string {
	if cls, ok := strings.CutPrefix(p.File, "magic:"); ok {
		return fmt.Sprintf("magic:%s sha256:%s param=%s", cls, p.SHA256, param)
	}
	return fmt.Sprintf("payload-ref=%q:%d sha256:%s param=%s", p.File, p.Line, p.SHA256, param)
}

var proofRefRe = regexp.MustCompile(`payload-ref="([^"]+)":(\d+) sha256:([0-9a-f]{64}) param=(\S+)`)

// probeEventRef returns the plan/83 event-stream ref + encoding for
// a payload: "magic:<class>" for generated payloads, "file:line"
// for vendored ones. The payload text is never stored in an event.
func probeEventRef(p payloads.Payload) (ref, encoding string) {
	if cls, ok := strings.CutPrefix(p.File, "magic:"); ok {
		return "magic:" + cls, "magic"
	}
	return fmt.Sprintf("%s:%d", p.File, p.Line), "vendored"
}

// emitProbe records one SENT probe in the plan/83 event stream.
// Lane L (0.145 girawat): res == nil means the request never
// reached the target (rate-limit circuit open / transport
// failure) -- journalling it as payload_sent inflated the
// probe count (435 journalled, status absent, while the
// baseline-gated runners honestly sent 0). A blocked probe is
// not a sent probe and is never counted as one; runners name
// the blocked surface in their skip notes instead.
// rawURL carries the payload value, not a secret; it is truncated
// by the event constructor.
func emitProbe(start time.Time, generator, param, ref, encoding, rawURL string, res *core.Result) {
	if res == nil {
		return
	}
	events.Emit(events.Payload(generator, param, ref, encoding, rawURL, res.Status, time.Since(start).Milliseconds()))
}

// emitProbeSent records a probe whose send the caller has
// already confirmed by a response, for runners whose send
// helper returns a chain/verdict instead of the raw Result
// (h15 open-redirect). Callers must only call it when a
// response was actually received.
func emitProbeSent(start time.Time, generator, param, ref, encoding, rawURL string, status int) {
	// laneN6: status threaded from the first response; 0 only
	// when the caller truly has no status (never faked).
	events.Emit(events.Payload(generator, param, ref, encoding, rawURL, status, time.Since(start).Milliseconds()))
}

// baselineFailSkip is the named skip every baseline-gated deep
// runner records when baseline fetches failed (Lane L): those
// points were not probed and the result is not clean.
func baselineFailSkip(runner string, failed, points int) string {
	return fmt.Sprintf("%s: baseline fetch failed for %d of %d point(s) (transport or rate-limit circuit) - those points were not probed, not a clean result", runner, failed, points)
}

// normalizePayload decodes a payload line once (percent-escapes become
// real characters) so the prober sends it single-encoded. If the line
// is not valid percent-encoding it is used as-is.
func normalizePayload(line string) string {
	if dec, err := url.QueryUnescape(line); err == nil {
		return dec
	}
	return line
}

// fetchProbe sends a no-redirect GET and, when the response is a 3xx
// to an in-scope host, follows it exactly once and returns the final
// response. The first response is returned separately so the
// open-redirect detector can inspect the Location that was actually
// sent.
//
// Why: this target's apex 307-redirects to its canonical www host.
// Without the single in-scope follow, a probe to kuashal.tech would
// stop at the 307 and never reach the app — and the redirect detector
// would misread the apex->www hop as an open redirect. The follow
// never leaves scope: an off-scope Location is returned as-is (final
// == first) and is what the detector flags.
func fetchProbe(c *core.Client, scope *core.Scope, rawURL string) (first, final *core.Result, err error) {
	first, err = c.GetNoRedirect(rawURL)
	if err != nil || first == nil {
		return first, first, err
	}
	final = first
	if first.Status < 300 || first.Status >= 400 {
		return first, final, nil
	}
	loc := first.Headers.Get("Location")
	if loc == "" {
		return first, final, nil
	}
	lu, lerr := url.Parse(loc)
	if lerr != nil {
		return first, final, nil
	}
	if lu.Host == "" {
		// Relative redirect: resolve against the probe URL.
		base, berr := url.Parse(rawURL)
		if berr != nil {
			return first, final, nil
		}
		lu = base.ResolveReference(lu)
	}
	if !scope.HostAllowed(lu.Hostname()) {
		return first, final, nil
	}
	if followed, ferr := c.GetNoRedirect(lu.String()); ferr == nil && followed != nil {
		final = followed
	}
	return first, final, nil
}

// fetchProbeHeaders is fetchProbe with extra request headers (H13).
func fetchProbeHeaders(c *core.Client, scope *core.Scope, rawURL string, headers map[string]string) (first, final *core.Result, err error) {
	first, err = c.GetNoRedirectWithHeaders(rawURL, headers)
	if err != nil || first == nil {
		return first, first, err
	}
	final = first
	if first.Status < 300 || first.Status >= 400 {
		return first, final, nil
	}
	loc := first.Headers.Get("Location")
	if loc == "" {
		return first, final, nil
	}
	lu, lerr := url.Parse(loc)
	if lerr != nil {
		return first, final, nil
	}
	if lu.Host == "" {
		base, berr := url.Parse(rawURL)
		if berr != nil {
			return first, final, nil
		}
		lu = base.ResolveReference(lu)
	}
	if !scope.HostAllowed(lu.Hostname()) {
		return first, final, nil
	}
	if followed, ferr := c.GetNoRedirectWithHeaders(lu.String(), headers); ferr == nil && followed != nil {
		final = followed
	}
	return first, final, nil
}

// probeURL builds the probe URL for a point with a decoded payload
// value (url.Values encodes it exactly once).
func probeURL(point injectPoint, value string) string {
	u, err := url.Parse(point.target)
	if err != nil {
		return point.target
	}
	q := u.Query()
	q.Set(point.param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// probeURLDup builds the probe URL for a point with the param sent
// twice (v1 then v2) — the HPP probe shape. The existing value is
// replaced, so exactly two values are sent.
func probeURLDup(point injectPoint, v1, v2 string) string {
	u, err := url.Parse(point.target)
	if err != nil {
		return point.target
	}
	q := u.Query()
	q.Del(point.param)
	q.Add(point.param, v1)
	q.Add(point.param, v2)
	u.RawQuery = q.Encode()
	return u.String()
}

// stripQuery returns a URL without its query string.
func stripQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// resolveRef resolves a possibly-relative form action against a page URL.
func resolveRef(pageURL, ref string) string {
	if ref == "" {
		return pageURL
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return pageURL
	}
	r, err := url.Parse(ref)
	if err != nil {
		return pageURL
	}
	return base.ResolveReference(r).String()
}

// collectPoints builds the GET injectable points from the inventory
// and counts the POST forms (recorded, never probed).
func collectPoints(inv discovery.Inventory) ([]injectPoint, int, int) {
	var points []injectPoint
	postForms, postInputs := 0, 0
	for _, ep := range huntSurfaceEndpoints(inv, "payload-probe") {
		for _, p := range ep.Params {
			points = append(points, injectPoint{
				pageURL: ep.URL, target: stripQuery(ep.URL), param: p, kind: "query",
			})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) == "POST" {
				postForms++
				postInputs += len(f.Inputs)
				continue
			}
			target := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				points = append(points, injectPoint{
					pageURL: ep.URL, target: stripQuery(target), param: in, kind: "get-form",
				})
			}
		}
	}
	return points, postForms, postInputs
}

// sample returns the first n payloads of the list (deterministic).
func sample(in []payloads.Payload, n int) []payloads.Payload {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// RunPayloadProbe runs the payload hunters over the inventory's GET
// injectable points. vendorRoot is the vendored tree (usually
// payloads.DefaultVendorRoot). approved is the hunt's payloadMode
// boolean (--payloads + --approve payloads): it gates ONLY the magic
// pass — the vendored pass runs exactly as before. It returns
// candidates, stats, and skip notes. When there are no injectable
// points it sends nothing and says so.
// ssrfSinkParams is the union of the H07 inventory sink list
// (inventory.go) and the ssrf-safe generator's param list
// (magic_server.go): a param by one of these names is a URL sink
// worth probing. Any other param is not probed for SSRF.
var ssrfSinkParams = map[string]bool{
	"url": true, "next": true, "redirect": true, "target": true,
	"dest": true, "continue": true, "returnurl": true, "u": true,
	"link": true, "fetch": true, "callback": true, "webhook": true,
}

// RunPayloadProbe runs the payload probe at normal depth (Batch 6:
// the zero RunOptions). For aggressive depth use RunPayloadProbeOpts.
func RunPayloadProbe(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool) ([]core.Candidate, ProbeStats, []string) {
	return RunPayloadProbeOpts(c, inv, scope, vendorRoot, approved, core.RunOptions{})
}

// RunPayloadProbeOpts is RunPayloadProbe with a plumbed-through
// run-options value (cred-lane Batch 6): aggressive mode raises
// the per-point sample (ProbeSample 5 -> 25) and the per-run cap
// (ProbeCap 600 -> 3000). It never arms payloads by itself —
// approved (the --payloads + --approve payloads gate) still
// decides whether any payload is sent at all.
func RunPayloadProbeOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool, opts core.RunOptions) ([]core.Candidate, ProbeStats, []string) {
	var out []core.Candidate
	var skips []string
	stats := ProbeStats{}
	stats.Aggressive = opts.Aggressive
	stats.ProbeSample = opts.ProbeSample()
	n := 0

	// With no vendor tree the vendored pass cannot load — but the
	// magic pass needs no vendor tree at all, so with the approval
	// gate open the run continues magic-only instead of sending
	// nothing; without approval it still stops here, as before.
	if !payloads.VendorAvailable(vendorRoot) {
		skips = append(skips, "payload vendor dir missing — payloads unavailable")
		if !approved {
			return out, stats, skips
		}
		skips = append(skips, "magic payloads only (vendored tree missing, approval gate open)")
	}

	// Load every mapped hunter/class once; record the totals.
	type classSet struct {
		key      string // hunter id or class
		module   string // candidate module
		payloads []payloads.Payload
	}
	var sets []classSet
	totalLoaded := 0
	for _, h := range []string{"H13", "H14", "H15", "H16"} {
		got, st, err := payloads.Load(h, vendorRoot)
		if err != nil {
			skips = append(skips, fmt.Sprintf("payload load %s: %v", h, err))
			continue
		}
		totalLoaded += len(got)
		sets = append(sets, classSet{key: h, module: "h" + strings.ToLower(h) + "_payload", payloads: got})
		_ = st
	}
	for _, cls := range []string{"sqli", "ssti", "ldap", "nosql", "ssi"} {
		got, st, err := payloads.LoadClass(cls, vendorRoot)
		if err != nil {
			skips = append(skips, fmt.Sprintf("payload load %s: %v", cls, err))
			continue
		}
		totalLoaded += len(got)
		sets = append(sets, classSet{key: cls, module: "inj_" + cls, payloads: got})
		_ = st
	}
	stats.PayloadsLoaded = totalLoaded
	byKey := map[string][]payloads.Payload{}
	for _, s := range sets {
		byKey[s.key] = s.payloads
	}
	// Magic pass (plan/59 §6.1): generated payloads for the mapped
	// classes, sampled behind the same approval gate and interleaved
	// with the vendored sets so the unchanged per-point sample draws
	// from both. Magic payloads share ProbeCap; they do not raise it.
	for key, class := range magicClassMap {
		magic := loadMagic(class, approved, opts.ProbeSample())
		if len(magic) == 0 {
			continue
		}
		stats.MagicPayloadsLoaded += len(magic)
		byKey[key] = interleaveMagic(byKey[key], magic)
	}

	points, postForms, postInputs := collectPoints(inv)
	stats.Points = len(points)
	stats.POSTForms = postForms
	stats.POSTInputs = postInputs
	if len(points) == 0 {
		// NEXT146 payload-probe cell band: H13 header probe
		// ko param nahi chahiye -- sirf param-less endpoint
		// wali inventory par early-return H13 ko bhi rok deta
		// tha (cell denominator gayab). Generic point 0 named
		// skip hai, H13 phir bhi chalta hai.
		skips = append(skips, "0 injectable points — generic payloads not sent; h13 header probe still runs per endpoint")
	}

	// H13 cache probing needs no param: it runs per endpoint with an
	// extra header. It is handled after the per-point loop.
	sent := 0
	baseFail := 0
	h13BaseFail := 0
	h13Checked := 0
	send := func() bool {
		if sent >= opts.ProbeCap() {
			stats.ProbesCapped = true
			return false
		}
		sent++
		return true
	}

	for _, pt := range points {
		// One baseline per point: the same param with a benign value.
		// The baseline follows an in-scope redirect hop exactly like
		// the probes, so baseline/probe stay comparable.
		baseURL := probeURL(pt, BaselineMarker)
		_, base, err := fetchProbe(c, scope, baseURL)
		if err != nil || base == nil {
			baseFail++
			continue
		}
		emitProfileObservation(opts, pt.target, pt.param, "query", "baseline", base, baselineSignal(base)) // NEXT132 charan B, extra request 0
		// H16 moved to the plan/88 deep runner
		// (RunXSSDeep in xss_deep.go): reflection + sink
		// context classification, GET + POST form + POST
		// JSON, its own budget. The generic loop no longer
		// tests it.
		// H15 open redirect moved to the plan/88 deep runner
		// (RunOpenRedirectDeep in openredirect_deep.go): 12
		// payloads per point, chain-follow confirmation, GET +
		// POST sinks, its own budget. The generic loop no longer
		// tests it.
		// H14 moved to the plan/88 deep runner
		// (RunCRLFDeep in crlf_deep.go): unique marker header
		// + value control, several CRLF encodings, GET + POST
		// form + POST JSON, its own budget. The generic loop
		// no longer tests it.
		// SQLi moved to the plan/88 deep runner
		// (RunSQLIDeep in sqli_deep.go): error + boolean +
		// time-based, GET + POST form + POST JSON, its own
		// budget. The generic loop no longer tests it.
		// SSTI moved to the plan/88 deep runner
		// (RunSSTIDeep in ssti_deep.go): several engines +
		// blind confirmation + error detection, GET + POST
		// form + POST JSON, its own budget. The generic loop
		// no longer tests it.
		// LDAP moved to the plan/88 deep runner
		// (RunLDAPDeep in ldap_deep.go): error + boolean +
		// blind, GET + POST form + POST JSON, its own budget.
		// The generic loop no longer tests it.
		// NoSQL moved to the plan/88 deep runner
		// (RunNoSQLDeep in nosql_deep.go): error + boolean,
		// GET + POST form + POST JSON, its own budget.
		// The generic loop no longer tests it.
		// XPath moved to the plan/88 deep runner
		// (RunXPathDeep in xpath_deep.go): error + boolean,
		// GET + POST form + POST JSON, its own budget.
		// The generic loop no longer tests it.
		// SSI moved to the plan/88 deep runner
		// (RunSSIDeep in ssi_deep.go): four echo vars,
		// GET + POST form + POST JSON. The generic loop no longer
		// tests it.
		// NEXT146 generic ladder gate-seema named-baki final:
		// generic payload pool production me khaali hai (sab
		// class deep runner me chale gaye, unki apni ladder
		// hai); khaali pool par ladder lagana jabardasti hoga,
		// signal hi nahi hai. Generic ladder band daava nahi,
		// seema final hai -- deep ladder (ssti NEXT146 samet)
		// asal ladder hai.
		// SSRF moved to the plan/88 deep runner (RunSSRFDeep in
		// ssrf_deep.go): 8 markers per sink, GET + POST sinks,
		// its own budget. The generic loop no longer tests it.
		if stats.ProbesCapped {
			skips = append(skips, fmt.Sprintf("probe cap reached (%d) — remaining points not probed", opts.ProbeCap()))
			break
		}
	}

	// H13 cache probing: per endpoint (cap 20), one extra header per
	// probe. A hit is a response that becomes cacheable only when the
	// unkeyed header is present.
	headers := h13UsableN(byKey["H13"], opts.ProbeSample())
	if len(headers) > 0 {
		checked := 0
		for _, ep := range inv.Endpoints {
			if ep.Method != "GET" {
				continue
			}
			if checked >= 20 || stats.ProbesCapped {
				// NEXT146 payload-probe cell: cap ke baad ke
				// endpoint not-tested cell wajah ke saath --
				// denominator chhupa nahi, fold gin-ti pin hai.
				opts.EmitCell(core.CellRecord{
					Endpoint: stripQuery(ep.URL), ParamKind: "header",
					Class: "payload-probe", Method: "h13-cache-header",
					Runner: "payload-probe", Verdict: core.CellNotTested,
					Reason: "budget-cap: h13 endpoint cap 20 / probe cap reached before this endpoint was probed",
				})
				continue
			}
			checked++
			h13Checked++
			h13Checked++
			for _, p := range headers {
				name := strings.TrimSpace(normalizePayload(p.Text))
				if !send() {
					opts.EmitCell(core.CellRecord{
						Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
						Class: "payload-probe", Method: "h13-cache-header",
						Runner: "payload-probe", Verdict: core.CellNotTested,
						Reason: "budget-cap: probe cap reached before this header was probed",
					})
					break
				}
				// phase374 H13 C1/C2: unique cache-buster key +
				// unique marker on EVERY request, so a poisoned
				// entry can only land on SHIKARI's own orphaned
				// key, never the canonical key real visitors get.
				// Candidate requires marker-free persistence on
				// that same buster key; a cacheability flip alone
				// (origin header-conditional CC) proves nothing
				// was stored or served cross-user.
				marker := uniqueCacheMarker()
				buster := h13BusterURL(ep.URL, uniqueCacheMarker())
				_, base, err := fetchProbe(c, scope, buster)
				if err != nil || base == nil {
					h13BaseFail++
					opts.EmitCell(core.CellRecord{
						Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
						Class: "payload-probe", Method: "h13-cache-header",
						Runner: "payload-probe", Verdict: core.CellDegraded, Probes: 1,
						Reason: "baseline/control did not answer; negative unproven (degraded-empty is not proven-clean)",
					})
					continue
				}
				baseCacheable, _ := cacheableResult(base)
				t0 := time.Now()
				_, res, err := fetchProbeHeaders(c, scope, buster, map[string]string{name: marker})
				ref, enc := probeEventRef(p)
				emitProbe(t0, "H13", name, ref, enc, buster, res)
				if err != nil || res == nil {
					opts.EmitCell(core.CellRecord{
						Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
						Class: "payload-probe", Method: "h13-cache-header",
						Runner: "payload-probe", Verdict: core.CellDegraded, Probes: 1,
						ControlOK: true, ControlStatus: base.Status,
						Reason: "probe transport failed mid-method; partial evidence is not proven-clean",
					})
					continue
				}
				probeCacheable, signal := cacheableResult(res)
				if baseCacheable || !probeCacheable {
					opts.EmitCell(core.CellRecord{
						Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
						Class: "payload-probe", Method: "h13-cache-header",
						Runner: "payload-probe", Verdict: core.CellProvenClean, Probes: 1,
						ControlOK: true, ControlStatus: base.Status,
						Signal: "h13-cache-header completed against answering benign control; no cacheability flip persisted",
					})
					continue
				}
				_, after, aerr := fetchProbe(c, scope, buster)
				if aerr != nil || after == nil {
					continue
				}
				afterCacheable, afterSignal := cacheableResult(after)
				persisted := afterCacheable && (strings.Contains(after.Body, marker) || afterSignal != "")
				if !persisted {
					opts.EmitCell(core.CellRecord{
						Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
						Class: "payload-probe", Method: "h13-cache-header",
						Runner: "payload-probe", Verdict: core.CellProvenClean, Probes: 1,
						ControlOK: true, ControlStatus: base.Status,
						Signal: "h13-cache-header completed against answering benign control; cacheability flip did not persist marker-free",
					})
					continue
				}
				opts.EmitCell(core.CellRecord{
					Endpoint: stripQuery(ep.URL), Param: name, ParamKind: "header",
					Class: "payload-probe", Method: "h13-cache-header",
					Runner: "payload-probe", Verdict: core.CellCandidate, Probes: 1,
					ControlOK: true, ControlStatus: base.Status,
					Signal: "unkeyed header cacheability flip persisted on buster key (candidate, confirm second-role)",
				})
				n++
				out = append(out, cand(mkID("H13", n), "h13_payload",
					"Cache behaviour changes with an unkeyed header, persisted on buster key (candidate)",
					stripQuery(ep.URL), "Low", "Low", "OWASP:2025 A05", "CWE-524",
					fmt.Sprintf("%s | buster-isolated probe (canonical URL never probed): response became cacheable only with header %q present (%s) and stayed cacheable marker-free on the same buster key (%s). Confirm with a second-role fetch before reporting.",
						proofRef(p, "header:"+name), name, signal, afterSignal)))
			}
		}
	}

	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("payload-probe", baseFail, len(points)))
	}
	if h13BaseFail > 0 {
		skips = append(skips, baselineFailSkip("payload-probe/H13", h13BaseFail, h13Checked))
	}
	// Lane L: send() counted H13 attempts before the baseline;
	// baseline-failed attempts never sent a probe.
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("payload-probe", baseFail, len(points)))
	}
	if h13BaseFail > 0 {
		skips = append(skips, baselineFailSkip("payload-probe/H13", h13BaseFail, h13Checked))
	}
	// Lane L: send() counted H13 attempts before the baseline;
	// baseline-failed attempts never sent a probe.
	stats.ProbesSent = sent - h13BaseFail - h13BaseFail
	stats.Candidates = len(out)
	return out, stats, skips
}

// crlfNormalize decodes a CRLF payload once, then converts literal
// "\r" / "\n" escape text (as written in the file) into real CR/LF
// bytes, so the probe is sent single-encoded either way.
func crlfNormalize(line string) string {
	dec := normalizePayload(line)
	dec = strings.ReplaceAll(dec, `\r`, "\r")
	dec = strings.ReplaceAll(dec, `\n`, "\n")
	return dec
}

// crlfUsable keeps the first ProbeSample lines that yield a parseable
// injected header name.
// crlfUsable keeps the first ProbeSample usable lines (normal depth).
func crlfUsable(in []payloads.Payload) []payloads.Payload {
	return crlfUsableN(in, ProbeSample)
}

// crlfUsableN keeps the first n usable lines (Batch 6: aggressive
// mode passes opts.ProbeSample so every payload class is
// exercised more deeply per point).
func crlfUsableN(in []payloads.Payload, n int) []payloads.Payload {
	var out []payloads.Payload
	for _, p := range in {
		if len(out) >= n {
			break
		}
		if _, ok := crlfHeaderName(crlfNormalize(p.Text)); ok {
			out = append(out, p)
		}
	}
	return out
}

// crlfHeaderName parses the injected header name from a decoded CRLF
// payload: the text after the last CR/LF up to the first ':'.
func crlfHeaderName(decoded string) (string, bool) {
	idx := strings.LastIndex(decoded, "\r\n")
	if idx < 0 {
		idx = strings.LastIndex(decoded, "\n")
	}
	if idx < 0 {
		return "", false
	}
	rest := decoded[idx+1:]
	if strings.HasPrefix(rest, "\r") {
		rest = rest[1:]
	}
	colon := strings.Index(rest, ":")
	if colon <= 0 {
		return "", false
	}
	name := strings.TrimSpace(rest[:colon])
	if !headerNameRe.MatchString(name) {
		return "", false
	}
	return name, true
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// cacheableResult reports whether a response is actually cacheable,
// using ONE rule applied identically to baseline and probe. A response
// counts as cacheable only when the server says so with a positive
// lifetime, or a cache reports a real HIT:
//   - Cache-Control: public AND max-age (or s-maxage) > 0, or
//   - X-Cache contains HIT, or cf-cache-status / x-vercel-cache is HIT, or
//   - Age parses to an integer > 0.
//
// Age: 0 is NOT cacheable: it means "just fetched from origin, 0
// seconds in cache". The old code counted ANY Age header (including
// Age: 0, which Cloudflare/Vercel send on every fresh response) as
// cacheable for the probe only, while the baseline checked
// Cache-Control alone — so the detector fired on every endpoint
// whose origin sends Age: 0. (plan/30: EV-H13-001/002/003 were
// false positives on kuashal.tech for exactly this reason — the
// live response is `Cache-Control: private, no-cache, no-store,
// max-age=0` with `Age: 0` on every fetch, baseline and probe alike.)
// The returned string names the observed signal for the proof.
func cacheableResult(r *core.Result) (bool, string) {
	if r == nil {
		return false, ""
	}
	cc := strings.ToLower(r.Headers.Get("Cache-Control"))
	// phase374 H13 C3: an actual shared-cache HIT outranks
	// private/no-store directives - a cache serving HIT despite
	// private is exactly the bug, and the old early-return
	// masked it as not-cacheable.
	hitSignal := ""
	if strings.Contains(strings.ToLower(r.Headers.Get("X-Cache")), "hit") {
		hitSignal = "X-Cache: " + r.Headers.Get("X-Cache")
	} else if strings.EqualFold(strings.TrimSpace(r.Headers.Get("CF-Cache-Status")), "HIT") {
		hitSignal = "cf-cache-status: HIT"
	} else if strings.EqualFold(strings.TrimSpace(r.Headers.Get("X-Vercel-Cache")), "HIT") {
		hitSignal = "x-vercel-cache: HIT"
	}
	if hitSignal != "" {
		if strings.Contains(cc, "private") || strings.Contains(cc, "no-store") {
			return true, hitSignal + " despite Cache-Control " + cc + " (shared cache ignoring private/no-store)"
		}
		return true, hitSignal
	}
	public := false
	maxAge := 0
	sMaxAge := 0
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "public":
			public = true
		case part == "private" || part == "no-store" || part == "no-cache":
			return false, ""
		case strings.HasPrefix(part, "s-maxage="):
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "s-maxage=")); err == nil && n > sMaxAge {
				sMaxAge = n
			}
		case strings.HasPrefix(part, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "max-age=")); err == nil && n > maxAge {
				maxAge = n
			}
		case strings.HasPrefix(part, "s-maxage="):
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "s-maxage=")); err == nil && n > maxAge {
				maxAge = n
			}
		}
	}
	if public && maxAge > 0 {
		return true, fmt.Sprintf("Cache-Control public, max-age=%d", maxAge)
	}
	if sMaxAge > 0 {
		// s-maxage alone is a shared-cache directive (C3).
		return true, fmt.Sprintf("Cache-Control s-maxage=%d", sMaxAge)
	}
	if ageStr := strings.TrimSpace(r.Headers.Get("Age")); ageStr != "" {
		if n, err := strconv.Atoi(ageStr); err == nil && n > 0 {
			return true, fmt.Sprintf("Age: %d", n)
		}
	}
	return false, ""
}

// uniqueCacheMarker / h13BusterURL: phase374 H13/PSW11 safety
// helpers (pack-local copy of spec.UniqueMarker/CacheBusterURL;
// pack must not import bugclasses/spec).
func uniqueCacheMarker() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "SHIKARI-MARKER-fallback"
	}
	return "SHIKARI-" + hex.EncodeToString(b[:])
}

func h13BusterURL(rawURL, token string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("shikari_cb", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// h13Usable keeps the first ProbeSample header names that are safe to
// send: a plain token, and not a hop-by-hop / auth / framing header.
// h13Usable keeps the first ProbeSample usable lines (normal depth).
func h13Usable(in []payloads.Payload) []payloads.Payload {
	return h13UsableN(in, ProbeSample)
}

// h13UsableN keeps the first n usable lines (Batch 6: aggressive
// mode passes opts.ProbeSample so every payload class is
// exercised more deeply per point).
func h13UsableN(in []payloads.Payload, n int) []payloads.Payload {
	blocked := map[string]bool{
		"host": true, "connection": true, "content-length": true,
		"content-type": true, "cookie": true, "authorization": true,
		"transfer-encoding": true, "expect": true, "upgrade": true,
	}
	var out []payloads.Payload
	for _, p := range in {
		if len(out) >= n {
			break
		}
		name := strings.TrimSpace(normalizePayload(p.Text))
		if !headerNameRe.MatchString(name) {
			continue
		}
		if blocked[strings.ToLower(name)] {
			continue
		}
		out = append(out, p)
	}
	return out
}

// sstiUsable keeps the first ProbeSample lines that are simple math
// templates (the only SSTI lines ever sent).
// sstiUsable keeps the first ProbeSample usable lines (normal depth).
func sstiUsable(in []payloads.Payload) []payloads.Payload {
	return sstiUsableN(in, ProbeSample)
}

// sstiUsableN keeps the first n usable lines (Batch 6: aggressive
// mode passes opts.ProbeSample so every payload class is
// exercised more deeply per point).
func sstiUsableN(in []payloads.Payload, n int) []payloads.Payload {
	var out []payloads.Payload
	for _, p := range in {
		if len(out) >= n {
			break
		}
		if _, ok := a05inj.ParseSSTIMath(normalizePayload(p.Text)); ok {
			out = append(out, p)
		}
	}
	return out
}

// nosqlUsable keeps the first ProbeSample lines that are safe boolean
// / operator probes. Dropped, never sent: server-side-JS lines
// ($where, mapReduce, function() calls, sleep() delays, db.*
// references) and prototype-pollution primitives (__proto__,
// constructor). What remains are operator probes ($ne, $gt, $or,
// $comment and friends) whose only signal is a driver error string
// in the response diff.
// nosqlUsable keeps the first ProbeSample usable lines (normal depth).
func nosqlUsable(in []payloads.Payload) []payloads.Payload {
	return nosqlUsableN(in, ProbeSample)
}

// nosqlUsableN keeps the first n usable lines (Batch 6: aggressive
// mode passes opts.ProbeSample so every payload class is
// exercised more deeply per point).
func nosqlUsableN(in []payloads.Payload, n int) []payloads.Payload {
	drop := []string{
		"$where", "mapreduce", "function(", "sleep(", "db.",
		"__proto__", "constructor", "process.", "require(",
	}
	var out []payloads.Payload
	for _, p := range in {
		if len(out) >= n {
			break
		}
		lower := strings.ToLower(normalizePayload(p.Text))
		bad := false
		for _, d := range drop {
			if strings.Contains(lower, d) {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ssiUsable keeps the first ProbeSample lines that are inert
// <!--#echo directives. Dropped, never sent: #exec (command
// execution), #include (file read), #config, #printenv (environment
// dump), #fsize and #flastmod (file metadata reads). An echo of a
// server variable is read-only; the detector only fires when the
// directive is evaluated to a date value the baseline does not show.
// ssiUsable keeps the first ProbeSample usable lines (normal depth).
func ssiUsable(in []payloads.Payload) []payloads.Payload {
	return ssiUsableN(in, ProbeSample)
}

// ssiUsableN keeps the first n usable lines (Batch 6: aggressive
// mode passes opts.ProbeSample so every payload class is
// exercised more deeply per point).
func ssiUsableN(in []payloads.Payload, n int) []payloads.Payload {
	var out []payloads.Payload
	for _, p := range in {
		if len(out) >= n {
			break
		}
		if strings.Contains(strings.ToLower(normalizePayload(p.Text)), "<!--#echo") {
			out = append(out, p)
		}
	}
	return out
}

// ReconfirmPayloadCandidate re-sends the payload referenced in a
// payload candidate's proof and re-runs the same detector. It is the
// L8 confirmation for payload candidates: a hit must reproduce. It
// returns confirmed=false with a reason when the ref is unparseable,
// the vendor is missing, the payload hash changed, or the detector
// no longer hits.
func ReconfirmPayloadCandidate(c *core.Client, cd core.Candidate, vendorRoot string) (bool, string) {
	// POST/WS candidates carry their own replay shape (JSON body /
	// WS handshake), so they dispatch to their own reconfirmers.
	// The proof's method=/fields=/param= tokens tell the reconfirmer
	// how to rebuild the probe; the hash check happens there. The
	// ref parse lives in each path below: magic proofs
	// ("magic:<class> sha256:<hash>") do NOT match proofRefRe, so
	// no parse may reject them before dispatch.
	if strings.HasPrefix(cd.Module, "post_") {
		return ReconfirmPostPayloadCandidate(c, c.Scope, cd, vendorRoot)
	}
	if strings.HasPrefix(cd.Module, "ws_") {
		return ReconfirmWSPayloadCandidate(c, c.Scope, cd, vendorRoot)
	}
	// Magic candidates (plan/59 §6.3) carry a "magic:<class>
	// sha256:<hash>" ref, not a file:line ref: regenerate the class
	// and find the payload by hash. Vendored candidates keep the
	// file:line path below.
	var p payloads.Payload
	var param string
	if cls, hash, prm, ok := parseMagicProof(cd.Proof); ok {
		mp, err := resolveMagicPayload(cls, hash)
		if err != nil {
			return false, "magic payload unloadable: " + core.Redact(err.Error())
		}
		p, param = mp, prm
	} else {
		m := proofRefRe.FindStringSubmatch(cd.Proof)
		if m == nil {
			return false, "payload ref unparseable — cannot re-confirm"
		}
		relFile, lineStr, hash := m[1], m[2], m[3]
		param = m[4]
		line, err := strconv.Atoi(lineStr)
		if err != nil {
			return false, "payload ref line unparseable"
		}
		loaded, err := payloads.LoadByRef(vendorRoot, relFile, line)
		if err != nil {
			return false, "payload ref unloadable: " + core.Redact(err.Error())
		}
		if loaded.SHA256 != hash {
			return false, "payload hash mismatch — vendored file changed since the probe"
		}
		p = loaded
	}
	// Rebuild the probe URL from the candidate URL: the recorded URL
	// carries "[PAYLOAD]" as the param value.
	base := cd.URL
	var probe string
	var headers map[string]string
	var h13Marker string
	if cd.Module == "h13_payload" {
		// H13: the "param" is a header name, the URL is the
		// endpoint. phase374: fresh buster key + unique marker;
		// canonical URL is never re-probed.
		h13Marker = uniqueCacheMarker()
		headers = map[string]string{strings.TrimPrefix(param, "header:"): h13Marker}
		probe = h13BusterURL(stripQuery(base), uniqueCacheMarker())
	} else {
		u, err := url.Parse(base)
		if err != nil {
			return false, "candidate URL unparseable"
		}
		q := u.Query()
		q.Set(param, normalizePayload(p.Text))
		u.RawQuery = q.Encode()
		probe = u.String()
	}
	// Baseline: same point, benign value (same in-scope follow as
	// the probe, so baseline/probe stay comparable).
	baseFetchURL := probeURLForReconfirm(base, param)
	if cd.Module == "h13_payload" {
		baseFetchURL = probe // same buster key, no marker header
	}
	_, baseRes, err := fetchProbe(c, c.Scope, baseFetchURL)
	if err != nil || baseRes == nil {
		return false, "baseline re-fetch failed"
	}
	var first, res *core.Result
	if headers != nil {
		first, res, err = fetchProbeHeaders(c, c.Scope, probe, headers)
	} else {
		first, res, err = fetchProbe(c, c.Scope, probe)
	}
	if err != nil || res == nil || first == nil {
		return false, "probe re-send failed"
	}
	val := normalizePayload(p.Text)
	switch cd.Module {
	case "h16_payload":
		if off := strings.Index(res.Body, val); off >= 0 && len(val) > 3 {
			return true, fmt.Sprintf("reproduced: reflection at body offset %d", off)
		}
		return false, "no reflection on re-probe"
	case "h15_payload":
		// The FIRST response is inspected: an in-scope hop
		// (apex -> www) is not a hit; only an off-scope Location is.
		loc := first.Headers.Get("Location")
		if first.Status >= 300 && first.Status < 400 && loc != "" {
			if lu, lerr := url.Parse(loc); lerr == nil && lu.Host != "" && !c.Scope.HostAllowed(lu.Hostname()) {
				return true, fmt.Sprintf("reproduced: %d redirect, Location host %s", first.Status, lu.Hostname())
			}
		}
		return false, "no off-scope redirect on re-probe"
	case "h14_payload":
		name, ok := crlfHeaderName(crlfNormalize(val))
		if !ok {
			return false, "CRLF header name unparseable on re-probe"
		}
		if res.Headers.Get(name) != "" && baseRes.Headers.Get(name) == "" {
			return true, fmt.Sprintf("reproduced: injected header %q present", name)
		}
		return false, "no injected header on re-probe"
	case "inj_sqli":
		if hit, sig := a05inj.DetectSQLiError(baseRes.Body, res.Body); hit {
			return true, fmt.Sprintf("reproduced: DB error signature %q", sig)
		}
		return false, "no DB error signature on re-probe"
	case "inj_ssti":
		product, ok := a05inj.ParseSSTIMath(val)
		if !ok {
			return false, "SSTI math template unparseable on re-probe"
		}
		if a05inj.DetectSSTIMath(val, res.Body, product) {
			return true, fmt.Sprintf("reproduced: template evaluated (product %d)", product)
		}
		return false, "no template evaluation on re-probe"
	case "inj_ldap":
		if hit, sig := a05inj.DetectLDAPError(baseRes.Body, res.Body); hit {
			return true, fmt.Sprintf("reproduced: LDAP error signature %q", sig)
		}
		return false, "no LDAP error signature on re-probe"
	case "inj_nosql":
		if hit, sig := a05inj.DetectNoSQLError(baseRes.Body, res.Body); hit {
			return true, fmt.Sprintf("reproduced: NoSQL error signature %q", sig)
		}
		return false, "no NoSQL error signature on re-probe"
	case "inj_xpath":
		if hit, sig := a05inj.DetectXPathError(baseRes.Body, res.Body); hit {
			return true, fmt.Sprintf("reproduced: XPath error signature %q", sig)
		}
		return false, "no XPath error signature on re-probe"
	case "inj_ssi":
		if a05inj.DetectSSI(res.Body, baseRes.Body) {
			return true, "reproduced: inert SSI directive evaluated again"
		}
		return false, "no SSI evaluation on re-probe"
	case "h13_payload":
		baseCacheable, _ := cacheableResult(baseRes)
		probeCacheable, signal := cacheableResult(res)
		if baseCacheable || !probeCacheable {
			return false, "no cache behaviour change on buster-isolated re-probe"
		}
		// Persistence: marker-free re-fetch of the SAME buster
		// key must stay cacheable (flip alone is not proof).
		_, after, aerr := fetchProbe(c, c.Scope, probe)
		if aerr != nil || after == nil {
			return false, "marker-free persistence fetch failed on re-probe"
		}
		afterCacheable, afterSignal := cacheableResult(after)
		if afterCacheable && (strings.Contains(after.Body, h13Marker) || afterSignal != "") {
			return true, fmt.Sprintf("reproduced: buster-keyed response became cacheable with the header (%s) and persisted marker-free (%s)", signal, afterSignal)
		}
		return false, "cacheability flip did not persist marker-free on buster key (origin-conditional headers, nothing stored)"
	default:
		return false, "unknown payload module " + cd.Module
	}
}

// ReconfirmHPP re-probes an inj_hpp candidate: it parses the
// duplicated param (the query key sent twice) from the candidate
// URL, re-sends both single-value baselines and the duplicated
// probe, and re-runs DetectHPP. (plan/84 Batch D)
// ReconfirmHPP re-probes an inj_hpp candidate: it parses the
// duplicated param (the query key sent twice) from the candidate
// URL, re-sends both single-value baselines and the duplicated
// probe, and re-runs the masked HPP detector. POST candidates
// (method=POST kind=... fields=... in the proof) are replayed
// through the same shapes the deep runner tried. (plan/84 Batch D,
// extended plan/88 for the HPP deep runner.)
func ReconfirmHPP(c *core.Client, cd core.Candidate) (bool, string) {
	if proofField(cd.Proof, "method=") == "POST" {
		return reconfirmHPPPost(c, cd)
	}
	u, err := url.Parse(cd.URL)
	if err != nil {
		return false, "candidate URL unparseable"
	}
	var param string
	var vals []string
	for k, vs := range u.Query() {
		if len(vs) == 2 {
			param, vals = k, vs
			break
		}
	}
	if param == "" {
		return false, "no duplicated param in candidate URL"
	}
	v1, v2 := vals[0], vals[1]
	target := stripQuery(cd.URL)
	_, base1, err := fetchProbe(c, c.Scope, probeURL(injectPoint{target: target, param: param}, v1))
	if err != nil || base1 == nil {
		return false, "first baseline re-fetch failed"
	}
	_, base2, err := fetchProbe(c, c.Scope, probeURL(injectPoint{target: target, param: param}, v2))
	if err != nil || base2 == nil {
		return false, "second baseline re-fetch failed"
	}
	_, res, err := fetchProbe(c, c.Scope, cd.URL)
	if err != nil || res == nil {
		return false, "duplicated probe re-send failed"
	}
	// Fix-all 2026-12-03 gap 3: an error-page diff is not HPP —
	// all three re-fetches must be live 200 content, same gate
	// as the deep runner.
	if base1.Status != 200 || base2.Status != 200 || res.Status != 200 {
		return false, fmt.Sprintf("non-200 on re-probe (baselines %d/%d, probe %d) — error-page diff, not HPP", base1.Status, base2.Status, res.Status)
	}
	if !a05inj.DetectHPPMasked(res.Body, base1.Body, base2.Body, param, v1, v2) {
		return false, "no HPP behaviour change on re-probe"
	}
	// fix20261221 nonsense-param control: if a made-up param
	// also diffs, this is framework searchParams echo, not app
	// use of both values. Reproduced diff, impact unproven.
	ctl := "zzz_shikari_control"
	_, cb1, _ := fetchProbe(c, c.Scope, probeURL(injectPoint{target: target, param: ctl}, v1))
	_, cb2, _ := fetchProbe(c, c.Scope, probeURL(injectPoint{target: target, param: ctl}, v2))
	_, cdup, _ := fetchProbe(c, c.Scope, target+"?"+ctl+"="+v1+"&"+ctl+"="+v2)
	if cb1 != nil && cb2 != nil && cdup != nil && cb1.Status == 200 && cb2.Status == 200 && cdup.Status == 200 &&
		a05inj.DetectHPPMasked(cdup.Body, cb1.Body, cb2.Body, ctl, v1, v2) {
		return true, "reproduced diff, control: nonsense-param also diffs (framework echo); impact unproven"
	}
	return true, "reproduced: duplicated param still answers differently from both singles; control: nonsense-param clean; impact unproven"
}

// reconfirmHPPPost replays a POST HPP candidate: the same point,
// the same fixed markers, every duplication shape the deep runner
// tried (a&b, b&a, a&a, plus the array shape for JSON). The replay
// sends only the probed field, exactly as the runner did — the
// fields= token records the point's shape for audit.
func reconfirmHPPPost(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	kind := proofField(cd.Proof, "kind=")
	fields := strings.Split(proofField(cd.Proof, "fields="), ",")
	if param == "" || kind == "" || len(fields) == 0 || fields[0] == "" {
		return false, "no method/kind/fields/param in proof — cannot reconfirm"
	}
	pt := hppDeepPoint{target: stripQuery(cd.URL), param: param, kind: kind, action: stripQuery(cd.URL), fields: fields}
	base1 := hppDeepSend(c, c.Scope, pt, []string{hppV1}, false, true)
	if base1 == nil {
		return false, "first baseline re-fetch failed"
	}
	base2 := hppDeepSend(c, c.Scope, pt, []string{hppV2}, false, true)
	if base2 == nil {
		return false, "second baseline re-fetch failed"
	}
	// Same 200-gate as the GET path (fix-all 2026-12-03 gap 3).
	if base1.Status != 200 || base2.Status != 200 {
		return false, fmt.Sprintf("non-200 baselines on re-probe (%d/%d) — error-page diff, not HPP", base1.Status, base2.Status)
	}
	shapes := []hppShape{
		{values: []string{hppV1, hppV2}},
		{values: []string{hppV2, hppV1}},
		{values: []string{hppV1, hppV1}},
	}
	if kind == "post-json" {
		shapes = append(shapes, hppShape{values: []string{hppV1, hppV2}, array: true})
	}
	for _, sh := range shapes {
		res := hppDeepSend(c, c.Scope, pt, sh.values, sh.array, true)
		if res == nil {
			continue
		}
		// Same 200-gate as the GET path: a non-200 probe is a
		// WAF/error response, not a duplicated-param diff.
		if res.Status != 200 {
			continue
		}
		if a05inj.DetectHPPMasked(res.Body, base1.Body, base2.Body, param, hppV1, hppV2) {
			return true, "reproduced: duplicated param still answers differently from both singles"
		}
	}
	return false, "no HPP behaviour change on re-probe"
}

// probeURLForReconfirm rebuilds the baseline URL for a candidate: the
// recorded URL with the param set to the benign marker.
func probeURLForReconfirm(candidateURL, param string) string {
	if strings.HasPrefix(param, "header:") {
		return stripQuery(candidateURL)
	}
	u, err := url.Parse(candidateURL)
	if err != nil {
		return candidateURL
	}
	q := u.Query()
	q.Set(param, BaselineMarker)
	u.RawQuery = q.Encode()
	return u.String()
}
