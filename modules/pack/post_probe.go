// Package pack — POST JSON probing (plan/25, Wave 8).
//
// RunPostProbe probes JSON string fields of POST/PUT/PATCH API routes
// discovered from the app's own JS chunks (discovery.ExtractAPIRoutes)
// with the same safe payloads, sampling discipline, and proof format
// as the GET prober (RunPayloadProbe): one baseline per point, 3
// sampled payloads per class, global cap of 150 probes, candidates
// flow through validate (L8) and are NOT findings.
//
// The gate is the same one: this runs only under
// `hunt --payloads --approve payloads`. The POST method itself is in
// scope.yaml `allowed` (with a comment pointing at this gate), and
// core.Client.PostJSON still requires approved=true — no other caller
// passes it.
//
// What is NEVER probed, and why:
//   - Endpoints that look state-changing or auth-related (login,
//     register, password reset, OTP, token refresh, account
//     creation, payment, delete) — sending a payload there could
//     create or mutate state. They are skipped with the reason
//     recorded in PostProbeStats.Skips.
//   - The /security/handshake crypto bootstrap — its body must be a
//     valid ECDH P-256 public key, not a JSON-field injection
//     surface; a payload there is a guaranteed 400, not a signal.
//   - Hosts outside scope (the real API backend is off-scope) — the
//     Scope Guard would refuse the request anyway; the skip is
//     recorded instead of attempted.
//   - GTM and other third-party query params — never probed, out of
//     scope (plan/24 §7).
//
// Only JSON string fields are probed. Field NAMES come from discovery;
// values are never read from the app — the baseline value is the
// SHIKARI marker and the probe values are safe payloads from the
// vendored lists (core/payloads denylist). Payload CONTENTS are never
// logged: only the file:line reference + SHA-256 (proofRef).
package pack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/core/gate"
	"shikari/core/payloads"
	"shikari/discovery"
	a05 "shikari/modules/a05_injection"
)

// PostProbeStats mirrors ProbeStats for the POST pass, with the
// skip reasons that are the honest coverage record.
type PostProbeStats struct {
	PayloadsLoaded int
	// MagicPayloadsLoaded counts the generated (magic) payloads
	// sampled for this run (ProbeSample per mapped class, plan/59).
	MagicPayloadsLoaded int
	Points              int // JSON-field points probed
	PointsSkipped       int // POST routes skipped (state-changing / out of scope)
	ProbesSent          int
	ProbesCapped        bool
	Candidates          int
	Skips               []string
}

// postPoint is one JSON-field injectable point: one field of one
// POST/PUT/PATCH route.
type postPoint struct {
	url    string // absolute API URL (no query)
	method string
	path   string
	field  string
}

// stateChangingRe lists path substrings that mark an endpoint as
// state-changing or auth-related. Any route whose path contains one
// is NEVER probed (constraint 3). The list is deliberately broad:
// a false skip is a coverage note; a false probe is a state change.
var stateChangingRe = []string{
	"login", "register", "signup", "sign-up", "signin", "sign-in",
	"auth", "otp", "verify", "forgot", "reset", "password", "token",
	"refresh", "handshake", "payment", "delete", "account", "google",
	"logout", "invite", "subscribe", "checkout", "transfer", "withdraw",
}

// postSkipReason returns the reason a POST route must be skipped, or
// "" when it may be probed.
func postSkipReason(path string) string {
	lower := strings.ToLower(path)
	for _, k := range stateChangingRe {
		if strings.Contains(lower, k) {
			return fmt.Sprintf("state-changing/auth route (%q in path) — never probed", k)
		}
	}
	return ""
}

// collectPostPoints gathers JSON-field points from the inventory:
// rows with a POST/PUT/PATCH method and JSONFields. Routes are
// skipped (with reasons) when out of scope or state-changing.
func collectPostPoints(inv discovery.Inventory, scope *core.Scope) ([]postPoint, []string) {
	var points []postPoint
	var skips []string
	for _, ep := range huntSurfaceEndpoints(inv, "post-probe") {
		if ep.Method != "POST" && ep.Method != "PUT" && ep.Method != "PATCH" {
			continue
		}
		if len(ep.JSONFields) == 0 {
			skips = append(skips, fmt.Sprintf("%s %s: no JSON fields recorded — nothing to probe", ep.Method, ep.Path))
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			skips = append(skips, fmt.Sprintf("%s %s: unparseable URL — not probed", ep.Method, ep.Path))
			continue
		}
		if !scope.HostAllowed(u.Hostname()) {
			skips = append(skips, fmt.Sprintf("%s %s: host %s out of scope — not probed", ep.Method, ep.Path, u.Hostname()))
			continue
		}
		if scope.PathBlocked(u.Path) {
			skips = append(skips, fmt.Sprintf("%s %s: path blocked by scope — not probed", ep.Method, ep.Path))
			continue
		}
		if reason := postSkipReason(ep.Path); reason != "" {
			skips = append(skips, fmt.Sprintf("%s %s: %s", ep.Method, ep.Path, reason))
			continue
		}
		for _, f := range ep.JSONFields {
			points = append(points, postPoint{url: ep.URL, method: ep.Method, path: ep.Path, field: f})
		}
	}
	return points, skips
}

// jsonBody builds a JSON object with the given fields in order, all
// set to value except the probed field, which is set to probe.
// Values are marshalled with encoding/json, so a payload containing
// quotes or control characters stays a valid JSON string and can
// never break out of the field. HTML escaping is OFF: a payload
// reaches the server exactly as written (< stays <), so reflection
// detection compares the same bytes the server saw.
func jsonBody(fields []string, probeField, value, probe string) []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(f)
		v := value
		if f == probeField {
			v = probe
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(jsonEscape(v))
	}
	b.WriteByte('}')
	return []byte(b.String())
}

// jsonEscape marshals a string as a JSON string literal without HTML
// escaping. encoding/json's default escapes <, > and & to \u003c
// etc.; a JSON API decodes those back to the same value, but sending
// the literal keeps the probe faithful (and the detector's verbatim
// comparison exact).
func jsonEscape(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// postFields returns the ordered field list of a POST point's route.
func postFields(inv discovery.Inventory, pt postPoint) []string {
	for _, ep := range inv.Endpoints {
		if ep.URL == pt.url && ep.Method == pt.method {
			return ep.JSONFields
		}
	}
	return []string{pt.field}
}

// fetchPost sends one JSON request with the given method and body
// and returns the response as-is (PostJSON/DoJSON never follow
// redirects, so a 3xx Location is inspectable without requesting
// the target). A single in-scope redirect hop is followed once with
// the same method and body, the same way fetchProbe follows an
// in-scope GET hop.
func fetchPost(c *core.Client, scope *core.Scope, method, rawURL string, body []byte) (*core.Result, error) {
	res, err := c.DoJSON(method, rawURL, body, true)
	if err != nil || res == nil {
		return res, err
	}
	if res.Status >= 300 && res.Status < 400 {
		loc := res.Headers.Get("Location")
		if loc == "" {
			return res, nil
		}
		lu, lerr := url.Parse(loc)
		if lerr != nil || lu.Host == "" || !scope.HostAllowed(lu.Hostname()) {
			return res, nil
		}
		return c.DoJSON(method, loc, body, true)
	}
	return res, nil
}

// RunPostProbe probes the JSON string fields of in-scope POST/PUT/
// PATCH routes. approved is the hunt's payloadMode boolean: it gates
// ONLY the magic pass — the vendored pass runs exactly as before.
// RunPostProbe runs at normal depth (Batch 6: the zero RunOptions).
// For aggressive depth use RunPostProbeOpts.
func RunPostProbe(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool) ([]core.Candidate, PostProbeStats, []string) {
	return RunPostProbeOpts(c, inv, scope, vendorRoot, approved, core.RunOptions{})
}

// RunPostProbeOpts is RunPostProbe with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// per-point sample via opts.ProbeSample (and, for WS, the
// handshake cap via opts.ProbeCap).
func RunPostProbeOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool, opts core.RunOptions) ([]core.Candidate, PostProbeStats, []string) {
	var out []core.Candidate
	var skips []string
	stats := PostProbeStats{}

	// No vendor tree: the vendored pass cannot load, but the magic
	// pass needs no vendor tree — with the gate open the run
	// continues magic-only; without approval it stops, as before.
	if !payloads.VendorAvailable(vendorRoot) {
		skips = append(skips, "payload vendor dir missing — payloads unavailable")
		if !approved {
			return out, stats, skips
		}
		skips = append(skips, "magic payloads only (vendored tree missing, approval gate open)")
	}

	type classSet struct {
		key      string
		module   string
		payloads []payloads.Payload
	}
	var sets []classSet
	totalLoaded := 0
	for _, h := range []string{"H16", "H15", "H14"} {
		got, st, err := payloads.Load(h, vendorRoot)
		if err != nil {
			skips = append(skips, fmt.Sprintf("payload load %s: %v", h, err))
			continue
		}
		totalLoaded += len(got)
		sets = append(sets, classSet{key: h, module: "post_" + strings.ToLower(h) + "_payload", payloads: got})
		_ = st
	}
	for _, cls := range []string{"sqli", "ssti", "ldap", "nosql", "ssi"} {
		got, st, err := payloads.LoadClass(cls, vendorRoot)
		if err != nil {
			skips = append(skips, fmt.Sprintf("payload load %s: %v", cls, err))
			continue
		}
		totalLoaded += len(got)
		sets = append(sets, classSet{key: cls, module: "post_inj_" + cls, payloads: got})
		_ = st
	}
	stats.PayloadsLoaded = totalLoaded
	byKey := map[string][]payloads.Payload{}
	for _, s := range sets {
		byKey[s.key] = s.payloads
	}
	// Magic pass (plan/59 §6.1): same mapping and interleave as the
	// GET prober — the unchanged per-point sample draws from both.
	for key, class := range magicClassMap {
		magic := loadMagic(class, approved, opts.ProbeSample())
		if len(magic) == 0 {
			continue
		}
		stats.MagicPayloadsLoaded += len(magic)
		byKey[key] = interleaveMagic(byKey[key], magic)
	}

	points, pointSkips := collectPostPoints(inv, scope)
	stats.Points = len(points)
	stats.PointsSkipped = len(pointSkips)
	skips = append(skips, pointSkips...)
	if len(points) == 0 {
		skips = append(skips, "0 POST injectable points — no POST payloads sent")
		return out, stats, skips
	}

	sent := 0

	// Group points by route so each route's baseline is sent once.
	routeFields := map[string][]string{}
	routeOrder := []string{}
	for _, pt := range points {
		key := pt.method + " " + pt.url
		if _, ok := routeFields[key]; !ok {
			routeFields[key] = postFields(inv, pt)
			routeOrder = append(routeOrder, key)
		}
	}

	for _, key := range routeOrder {
		parts := strings.SplitN(key, " ", 2)
		method, rawURL := parts[0], parts[1]
		fields := routeFields[key]
		// Batch 7 gate: POST probing submits payloads to a
		// route (form:submit-probe, Read/write — a POST may
		// change server-side state). One consult covers the
		// route's probe set; the card names the route and its
		// fields (no single payload value exists at this
		// point, so no payload hash is carried).
		routeGate := consultGate(opts, gate.NewCard("form", "submit-probe", method, rawURL, strings.Join(fields, ","), "post-probe", "", "submits POST probes to this route (state changes possible)", inScopePack(scope, rawURL)))
		if routeGate == gate.DecisionDeny {
			skips = append(skips, fmt.Sprintf("POST %s: %s", rawURL, GateDeniedReason))
			continue
		}
		if routeGate == gate.DecisionDenyStop {
			skips = append(skips, "post-probe: "+GateStoppedReason)
			return out, stats, skips
		}
		// One baseline per route: every field = the marker.
		baseBody := jsonBody(fields, "", BaselineMarker, "")
		base, err := fetchPost(c, scope, method, rawURL, baseBody)
		if err != nil || base == nil {
			skips = append(skips, fmt.Sprintf("POST %s: baseline request failed (%v) — route not probed", rawURL, err))
			continue
		}
		for _, pt := range points {
			if pt.method+" "+pt.url != key {
				continue
			}
			// H16 moved to the plan/88 deep runner
			// (RunXSSDeep in xss_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// H15 moved to the plan/88 deep runner
			// (RunOpenRedirectDeep in openredirect_deep.go):
			// the deep runner covers POST JSON too. The POST
			// prober no longer tests it.
			// H14 moved to the plan/88 deep runner
			// (RunCRLFDeep in crlf_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// SQLi moved to the plan/88 deep runner
			// (RunSQLIDeep in sqli_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// SSTI moved to the plan/88 deep runner
			// (RunSSTIDeep in ssti_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// LDAP moved to the plan/88 deep runner
			// (RunLDAPDeep in ldap_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// NoSQL moved to the plan/88 deep runner
			// (RunNoSQLDeep in nosql_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// XPath moved to the plan/88 deep runner
			// (RunXPathDeep in xpath_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
			// SSI moved to the plan/88 deep runner
			// (RunSSIDeep in ssi_deep.go): the deep runner
			// covers POST JSON too. The POST prober no longer
			// tests it.
		}
	}

	stats.ProbesSent = sent
	stats.Candidates = len(out)
	return out, stats, skips
}

// proofField returns the value of a "key=value" token in a proof
// string (keys are method=, fields=, param=), or "" when absent.
func proofField(proof, key string) string {
	idx := strings.Index(proof, key)
	if idx < 0 {
		return ""
	}
	rest := proof[idx+len(key):]
	if f := strings.Fields(rest); len(f) > 0 {
		return strings.Trim(f[0], " |")
	}
	return ""
}

// ReconfirmPostPayloadCandidate re-runs a POST payload candidate
// once, fresh, and reports whether the signal reproduces. It reloads
// the payload from the vendored file by its proof reference (never
// from the candidate text) and replays the same field, comparing the
// fresh response against a fresh baseline. Used by
// ReconfirmPayloadCandidate for post_* modules.
func ReconfirmPostPayloadCandidate(c *core.Client, scope *core.Scope, cd core.Candidate, vendorRoot string) (bool, string) {
	// Magic candidates (plan/59 §6.3) carry a "magic:<class>
	// sha256:<hash>" ref: regenerate the class and find the payload
	// by hash. Vendored candidates keep the file:line path.
	var p payloads.Payload
	if cls, hash, _, ok := parseMagicProof(cd.Proof); ok {
		mp, err := resolveMagicPayload(cls, hash)
		if err != nil {
			return false, fmt.Sprintf("magic payload reload failed: %v", err)
		}
		p = mp
	} else {
		m := proofRefRe.FindStringSubmatch(cd.Proof)
		if m == nil {
			return false, "no payload reference in proof — cannot reconfirm"
		}
		line := 0
		fmt.Sscanf(m[2], "%d", &line)
		loaded, err := payloads.LoadByRef(vendorRoot, m[1], line)
		if err != nil {
			return false, fmt.Sprintf("payload reload failed: %v", err)
		}
		if loaded.SHA256 != m[3] {
			return false, "payload hash mismatch — vendored file changed since the probe"
		}
		p = loaded
	}
	// Proof carries "method=<M> fields=<f1,f2> param=<field>" after
	// the ref (same field list the probe sent, so the reconfirm
	// replays the exact body shape). For magic proofs the ref is
	// "magic:<class> sha256:<hash> param=<field>" and the same
	// method=/fields= tokens follow it.
	field := proofField(cd.Proof, "param=")
	method := proofField(cd.Proof, "method=")
	fields := strings.Split(proofField(cd.Proof, "fields="), ",")
	if field == "" || method == "" || len(fields) == 0 || fields[0] == "" {
		return false, "no method/fields/param in proof — cannot reconfirm"
	}
	val := normalizePayload(p.Text)
	if strings.Contains(cd.Module, "ssti") {
		val = p.Text
	}
	if strings.Contains(cd.Module, "h14") {
		val = crlfNormalize(p.Text)
	}
	// Baseline first, then the probe, on the same route, with the
	// same field list the probe sent.
	baseBody := jsonBody(fields, "", BaselineMarker, "")
	base, err := fetchPost(c, scope, method, cd.URL, baseBody)
	if err != nil || base == nil {
		return false, fmt.Sprintf("reconfirm baseline failed: %v", err)
	}
	res, err := fetchPost(c, scope, method, cd.URL, jsonBody(fields, field, BaselineMarker, val))
	if err != nil || res == nil {
		return false, fmt.Sprintf("reconfirm probe failed: %v", err)
	}
	switch {
	case strings.Contains(cd.Module, "h16"):
		if off := strings.Index(res.Body, val); off >= 0 && !strings.Contains(base.Body, val) {
			return true, fmt.Sprintf("reflection reproduced at body offset %d, status %d", off, res.Status)
		}
		return false, "no reflection in fresh response"
	case strings.Contains(cd.Module, "h15"):
		loc := res.Headers.Get("Location")
		if res.Status >= 300 && res.Status < 400 && loc != "" {
			if lu, lerr := url.Parse(loc); lerr == nil && lu.Host != "" && !scope.HostAllowed(lu.Hostname()) && loc != base.Headers.Get("Location") {
				return true, fmt.Sprintf("off-scope redirect reproduced: %s", lu.Hostname())
			}
		}
		return false, "no off-scope redirect in fresh response"
	case strings.Contains(cd.Module, "h14"):
		if name, ok := crlfHeaderName(val); ok {
			if _, hit := res.Headers[name]; hit {
				return true, fmt.Sprintf("injected header %q reproduced", name)
			}
		}
		return false, "no injected header in fresh response"
	case strings.Contains(cd.Module, "sqli"):
		if hit, ev := a05.DetectSQLiError(base.Body, res.Body); hit {
			return true, ev
		}
		return false, "no SQL error signature in fresh response"
	case strings.Contains(cd.Module, "ssti"):
		product, ok := a05.ParseSSTIMath(p.Text)
		if ok && a05.DetectSSTIMath(p.Text, res.Body, product) {
			return true, fmt.Sprintf("math result %d reproduced", product)
		}
		return false, "no evaluated math in fresh response"
	case strings.Contains(cd.Module, "inj_ldap"):
		if hit, ev := a05.DetectLDAPError(base.Body, res.Body); hit {
			return true, ev
		}
		return false, "no LDAP error signature in fresh response"
	case strings.Contains(cd.Module, "inj_nosql"):
		if hit, ev := a05.DetectNoSQLError(base.Body, res.Body); hit {
			return true, ev
		}
		return false, "no NoSQL error signature in fresh response"
	case strings.Contains(cd.Module, "inj_xpath"):
		if hit, ev := a05.DetectXPathError(base.Body, res.Body); hit {
			return true, ev
		}
		return false, "no XPath error signature in fresh response"
	case strings.Contains(cd.Module, "inj_ssi"):
		if a05.DetectSSI(res.Body, base.Body) {
			return true, "inert SSI directive evaluated again"
		}
		return false, "no SSI evaluation in fresh response"
	default:
		return false, "unknown POST module — cannot reconfirm"
	}
}
