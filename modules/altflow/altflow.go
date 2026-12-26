// Package altflow is Lane H3 (20 Dec 2026) alternate flows,
// deepened by Lane J3 (20 Dec 2026) after the 0.144 muse.ai
// real test: hunters ran 82 + degraded:partial 29 +
// starved:no-surface 10 = 121 distinct, altflow 43/43
// alternate-ran, 0 candidates.
//
// Lane J3 root causes fixed here:
//   - "probes=800" counted inventory rows scanned, not HTTP
//     probes; the actual benign GETs (shared base, deduped
//     well-known) were not journaled per hunter. Probes now
//     counts attributed HTTP probe records; inventory
//     consumption is a separate ledger (endpoints / params /
//     JSON fields / forms / static JS examined, matched
//     distinct totals, not just the top-5 shown).
//   - Several Alternate texts claimed benign GETs the engine
//     never sent (BC06 Accept text/csv, BC45 Accept
//     application/xml, PSW05 Referer pair, login-page GETs).
//     The engine now actually sends ONE benign GET to the top
//     safe matched surface (plus the named header variant)
//     and ONE benign control GET, both scope-guarded and
//     rate-limited through core.Client, deduped across
//     hunters and capped. State-changing-shaped GET paths
//     (delete/logout/consume/checkout/...) are never probed.
//   - Substring matching minted false surfaces (helm/team/v2
//     inside shared-content slugs, code inside cloudflare).
//     Matching is token-boundary now and user-content slug
//     segments (/s/<slug>/..., /blog/<slug>) are not mined.
//
// Honesty contract unchanged: an alternate flow NEVER mints a
// candidate (Candidates is 0 by construction), never confirms
// (confirmation stays two-signal + benign control in the
// primary/validate path), and its detail says
// degraded:partial alternate-only, primary not tested, plus
// the ONE user action that unblocks the primary flow.
// Credential attempts, uploads, parallel race, payload bodies
// and code exchange stay gated behind that named action.
package altflow

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// Entry is one hunter's alternate flow definition.
type Entry struct {
	ID        string
	Module    string // owning hunt module, or "other"
	Patterns  []string
	WellKnown []string
	Alternate string
	Control   string
	Blocked   string // exactly one user action
	Local     string // memory|census|skills|continuity|checklist|payloads|""
}

// ProbeRecord is one benign HTTP probe actually sent (or
// deduped/shared) for this hunter. Path only, never query
// values; header NAMES and cookie flag names only, never
// cookie/header values.
type ProbeRecord struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Variant     string   `json:"variant,omitempty"`
	Status      int      `json:"status"`
	ContentType string   `json:"content_type,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`
	CookieFlags []string `json:"cookie_flags,omitempty"`
	Control     bool     `json:"control,omitempty"`
	Shared      bool     `json:"shared,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Consumption is the input ledger: what this alternate flow
// actually ate. EndpointsScanned is inventory rows examined
// (not HTTP probes); MatchedDistinct is the full distinct
// matched total (Surfaces shows only the first 5).
type Consumption struct {
	EndpointsScanned          int            `json:"endpoints_scanned"`
	ParamsExamined            int            `json:"params_examined"`
	JSONFieldsExamined        int            `json:"json_fields_examined"`
	FormsExamined             int            `json:"forms_examined"`
	FormInputsExamined        int            `json:"form_inputs_examined"`
	StaticJSScanned           int            `json:"static_js_scanned"`
	AuthEndpoints             int            `json:"auth_endpoints"`
	MatchedDistinct           int            `json:"matched_distinct"`
	MatchedParams             int            `json:"matched_params"`
	MatchedJSONFields         int            `json:"matched_json_fields"`
	MatchedForms              int            `json:"matched_forms"`
	UnsafeProbeTargetsSkipped int            `json:"unsafe_probe_targets_skipped"`
	Methods                   map[string]int `json:"methods,omitempty"`
	Kinds                     map[string]int `json:"kinds,omitempty"`
}

// Result is one alternate-flow outcome. Candidates is always
// 0 and PrimaryTested always false by construction: surface
// notes and benign shape checks are not findings.
type Result struct {
	ID            string        `json:"id"`
	Module        string        `json:"module"`
	Probes        int           `json:"probes"` // attributed HTTP probe records (incl shared)
	ProbesSentNew int           `json:"probes_sent_new"`
	Surfaces      []string      `json:"surfaces,omitempty"`
	Consumption   Consumption   `json:"consumption"`
	HTTPProbes    []ProbeRecord `json:"http_probes,omitempty"`
	Checks        []string      `json:"checks,omitempty"`
	ControlResult string        `json:"control_result,omitempty"`
	Candidates    int           `json:"candidates"`
	PrimaryTested bool          `json:"primary_tested"`
	Detail        string        `json:"detail"`
	Ran           bool          `json:"ran"`
	Blocked       string        `json:"blocked"`
	Control       string        `json:"control"`
}

// Catalog is the 43-hunter alternate-flow table, distinct IDs.
var Catalog = []Entry{
	{ID: "BC03", Module: "bugclasses", Patterns: []string{"login", "signin", "auth", "otp", "password"}, WellKnown: nil, Alternate: "auth-route mining over inventory+forms+JSON fields; single benign GET of any login page for rate-limit headers, zero credential attempts", Control: "normal single GET must answer; header absence alone never a finding", Blocked: "user supplies own test-a session and grants payload approval for low-rate own-account attempts", Local: ""},
	{ID: "BC06", Module: "bugclasses", Patterns: []string{"export", "download", "csv", "report", "statement"}, WellKnown: nil, Alternate: "export-route mining incl POST/JSON fields; benign GET with Accept text/csv on export-shaped routes, no stored field written", Control: "non-export route with same Accept must not return CSV", Blocked: "user supplies own test-a session for stored-field export arm", Local: ""},
	{ID: "BC10", Module: "bugclasses", Patterns: []string{"transfer", "payment", "settings", "profile", "delete", "update", "checkout"}, WellKnown: nil, Alternate: "state-changing route mining (POST/PUT/PATCH methods, forms, JSON fields) plus cookie-flag read from shared base GET", Control: "GET-only route counted as control, never as CSRF surface", Blocked: "user supplies own test-a session for cross-site POST proof on own account", Local: ""},
	{ID: "BC29", Module: "bugclasses", Patterns: []string{"latex", "katex", "mathjax", "tex", "formula", "render"}, WellKnown: nil, Alternate: "LaTeX/KaTeX surface mining in paths, params and static chunk names; benign GET of math-shaped routes", Control: "plain text route must not render TeX markers", Blocked: "user grants payload approval for POST rendering arm", Local: ""},
	{ID: "BC39", Module: "bugclasses", Patterns: []string{"login", "signin", "password", "auth"}, WellKnown: nil, Alternate: "login-point mining incl JSON password fields; benign GET of login page only, zero credential or type-variant attempts", Control: "login page GET is identification only, never auth proof", Blocked: "user supplies own test-a credentials and grants payload approval", Local: ""},
	{ID: "BC40", Module: "bugclasses", Patterns: []string{"upload", "multipart", "presign", "attachment", "avatar", "file"}, WellKnown: nil, Alternate: "upload-route mining incl presigned-URL and multipart form shapes; no file is uploaded", Control: "static file route is control, not upload surface", Blocked: "user supplies own test-a session and grants payload approval for own-file upload", Local: ""},
	{ID: "BC45", Module: "bugclasses", Patterns: []string{"xml", "soap", "feed", "import", "saml"}, WellKnown: nil, Alternate: "XML-surface mining plus benign GET content-negotiation check (Accept application/xml) on API routes; no entity or XML body sent", Control: "JSON-only route answering JSON is the inert control", Blocked: "user grants payload approval for POST XML-body arm with own marker", Local: ""},
	{ID: "BC46", Module: "bugclasses", Patterns: []string{"zip", "archive", "import", "backup", "extract", "restore"}, WellKnown: nil, Alternate: "archive import/extract route mining; no archive is uploaded", Control: "download-only archive route is control, not extract surface", Blocked: "user supplies own test-a session and grants payload approval for own archive", Local: ""},
	{ID: "PSW03", Module: "psw", Patterns: []string{"price", "cart", "checkout", "order", "coupon", "discount", "amount"}, WellKnown: nil, Alternate: "price/cart/checkout surface mining incl JSON amount fields; benign GET only, no order placed", Control: "catalogue price display alone is control, never logic proof", Blocked: "user supplies own test-a session and grants payload approval for own-order tamper check", Local: ""},
	{ID: "PSW05", Module: "psw", Patterns: []string{"admin", "manage", "internal", "console", "dashboard"}, WellKnown: nil, Alternate: "admin-route mining; benign unauthenticated GET of admin-shaped routes with and without a same-site Referer, status diff only", Control: "public route with both Referer variants is control", Blocked: "user supplies own test-a and test-b sessions for authenticated referer proof", Local: ""},
	{ID: "PSW13", Module: "psw", Patterns: []string{"graphql"}, WellKnown: []string{"/graphql"}, Alternate: "GraphQL endpoint mining plus benign GET /graphql with no query (shape/status only, no operation sent)", Control: "unknown path 404 shape is control", Blocked: "user grants --approve graphql for query-over-GET proof", Local: ""},
	{ID: "PSW14", Module: "psw", Patterns: []string{"login", "signin", "register", "signup", "forgot", "reset"}, WellKnown: nil, Alternate: "auth-point mining; benign GET of login/reset pages only, zero username probes", Control: "page presence alone never enumeration proof", Blocked: "user supplies own test-a account and grants payload approval for enumeration pair", Local: ""},
	{ID: "PSW15", Module: "psw", Patterns: []string{"oauth", "authorize", "oidc", "sso", "callback"}, WellKnown: []string{"/.well-known/openid-configuration"}, Alternate: "authorize-route mining plus benign GET of OIDC discovery document; no code flow driven", Control: "discovery document absence is control, not a finding", Blocked: "user supplies own IdP account for redirect_uri flow proof", Local: ""},
	{ID: "H06", Module: "h06", Patterns: []string{"graphql"}, WellKnown: []string{"/graphql"}, Alternate: "GraphQL detect-only: inventory protocol mining plus benign GET /graphql with no query; introspection not sent", Control: "unknown path 404 shape is control", Blocked: "user grants --approve graphql for introspection and node checks", Local: ""},
	{ID: "H08", Module: "h08", Patterns: []string{"transfer", "payment", "redeem", "coupon", "checkout", "vote", "claim"}, WellKnown: nil, Alternate: "race-target auto-draft from state-changing routes plus one sequential benign GET control; zero parallel requests", Control: "sequential single request is the control arm", Blocked: "user grants --approve race and creates config/race-targets.json with own-object URLs", Local: ""},
	{ID: "H09", Module: "pack-live", Patterns: []string{"login", "session", "cookie", "auth", "token"}, WellKnown: nil, Alternate: "cookie-flag audit across shared base GET and auth-shaped inventory routes; flag names only, values never stored", Control: "guest cookie flags are labelled guest, never session proof", Blocked: "user supplies own test-a session for login-response cookie check", Local: ""},
	{ID: "H14", Module: "pack-live", Patterns: []string{"proxy", "gateway", "cdn", "cache"}, WellKnown: nil, Alternate: "HTTPS-native alternate: benign HEAD and GET consistency check on base (status/header shape), no desync bytes sent", Control: "HEAD/GET agreement on same URL is control", Blocked: "user grants payload approval for desync arm", Local: ""},
	{ID: "H26", Module: "pack-live", Patterns: []string{"extension", "chrome-extension", "moz-extension", "manifest"}, WellKnown: nil, Alternate: "extension-surface mining in inventory paths and static names, separated from PWA manifest evidence", Control: "PWA manifest alone is control, never extension proof", Blocked: "user provides own browser profile with the extension installed", Local: ""},
	{ID: "H11", Module: "pack-inventory", Patterns: []string{"websocket", "websock", "socket", "ws", "sse", "events", "realtime", "stream"}, WellKnown: nil, Alternate: "realtime mining over protocol field, paths and params; no handshake upgraded", Control: "plain HTTP events page without upgrade shape is control", Blocked: "user supplies own test-a session for origin-check handshake proof", Local: ""},
	{ID: "H15", Module: "pack-inventory", Patterns: []string{"oauth", "oidc", "authorize", "sso", "saml", "callback"}, WellKnown: []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}, Alternate: "OAuth/OIDC mining plus benign GET of discovery documents; no code exchanged", Control: "discovery absence is control", Blocked: "user supplies own IdP account for live flow proof", Local: ""},
	{ID: "H20", Module: "pack-inventory", Patterns: []string{"terraform", "tfstate", "cloudformation", "kubernetes", "helm", "iac", ".tf"}, WellKnown: nil, Alternate: "IaC reference mining in inventory only; no cloud account touched", Control: "sample or docs path is control, never config proof", Blocked: "user provides repo or cloud-config scope for IaC review", Local: ""},
	{ID: "H27", Module: "pack-inventory", Patterns: []string{"wasm", "webgpu", "webassembly", ".wasm"}, WellKnown: nil, Alternate: "WASM/WebGPU asset mining in inventory incl static chunk names", Control: "JS chunk without wasm reference is control", Blocked: "user provides own browser session for memory-surface check", Local: ""},
	{ID: "H28", Module: "pack-inventory", Patterns: []string{"a2a", "webmcp", "agent-card", "mcp"}, WellKnown: []string{"/.well-known/agent-card.json", "/.well-known/agent.json"}, Alternate: "A2A/WebMCP mining plus benign GET of agent-card discovery paths; no tool called", Control: "agent-card absence is control", Blocked: "user grants payload approval for agent endpoint probe", Local: ""},
	{ID: "H29", Module: "pack-inventory", Patterns: []string{"retry", "timeout", "circuit", "queue", "health", "status"}, WellKnown: nil, Alternate: "resilience surface mining plus shared base GET timing/status recorded once; no load sent", Control: "single normal-latency GET is control, slow alone never a finding", Blocked: "user grants payload approval for measured retry arm", Local: ""},
	{ID: "H31", Module: "pack-inventory", Patterns: []string{"tenant", "org", "workspace", "team", "account"}, WellKnown: nil, Alternate: "tenant-scoped route and tenant-id param mining; no cross-tenant request sent", Control: "own-tenant-shaped route alone is control", Blocked: "user supplies own test-a and test-b sessions in separate tenants", Local: ""},
	{ID: "H33", Module: "pack-inventory", Patterns: []string{"webauthn", "passkey", "fido", "credential", "attestation"}, WellKnown: nil, Alternate: "WebAuthn endpoint mining; no ceremony started", Control: "password login route is control, not passkey surface", Blocked: "user provides own authenticator and test-a session for ceremony proof", Local: ""},
	{ID: "H47", Module: "pack-inventory", Patterns: []string{"v1", "v2", "v3", "beta", "legacy", "version"}, WellKnown: nil, Alternate: "multi-version route matrix mining deduped against H10 version groups; benign GET status shape only", Control: "single-version route set is control", Blocked: "user supplies own test-a session for cross-version authz diff", Local: ""},
	{ID: "H49", Module: "pack-inventory", Patterns: []string{"browser-agent", "computer-use", "agent", "automation", "playwright"}, WellKnown: nil, Alternate: "browser/computer-use agent surface mining; no agent action invoked", Control: "marketing agent page is control, never control surface", Blocked: "user grants payload approval for agent action probe on own session", Local: ""},
	{ID: "H50", Module: "pack-inventory", Patterns: []string{"circuit", "cascade", "dependency", "upstream", "gateway", "queue"}, WellKnown: nil, Alternate: "cascade/circuit surface mining deduped against H29 plus shared base GET status; no failure induced", Control: "healthy base GET is control", Blocked: "user grants payload approval for dependency-failure arm", Local: ""},
	{ID: "H52", Module: "pack-inventory", Patterns: []string{"consent", "confirm", "approve", "permission", "checkout", "delete"}, WellKnown: nil, Alternate: "human-trust UX surface mining over consent/confirm routes; no state changed", Control: "plain informational page is control", Blocked: "user provides own profile for victim-side UX walkthrough", Local: ""},
	{ID: "H57", Module: "pack-inventory", Patterns: nil, WellKnown: nil, Alternate: "local memory alternate via Go runtime MemStats (Windows-safe, no /proc assumption); lite-mode decision recorded with measured bytes", Control: "runtime stats present on every OS is the control", Blocked: "user sets lite-mode preference if measured memory is constrained", Local: "memory"},
	{ID: "H58", Module: "pack-inventory", Patterns: nil, WellKnown: nil, Alternate: "census alternate from scope account names and inventory host set; names and counts only, no secret material read", Control: "empty census is reported as empty, never as clean custody", Blocked: "user provides NHI/key-management surface in scope (api-keys/service-account/webhook/token routes) or repo/cloud IAM scope for custody review; secret validity stays verify-secret gate", Local: "census"},
	{ID: "H45", Module: "ai-pack", Patterns: []string{"skill", "agent", "prompt", "mcp"}, WellKnown: nil, Alternate: "local skills alternate: scan skills/ and .claude/skills directory names in working dir plus inventory skill surface; file contents not executed", Control: "absent skills dir is reported absent, never vetted-clean", Blocked: "user provides target repo scope containing skills to vet", Local: "skills"},
	{ID: "H03", Module: "other", Patterns: []string{"otp", "mfa", "2fa", "verify", "code"}, WellKnown: nil, Alternate: "detect-only in hunt: OTP surface mining over auth routes and fields; zero OTP attempts, primary stays in burp command", Control: "login route without OTP field is control", Blocked: "user runs shikari burp with own HAR trace for OTP proof", Local: ""},
	{ID: "H12", Module: "other", Patterns: []string{"admin", "api", "auth", "token", "upload"}, WellKnown: nil, Alternate: "detect-only pre-check: count candidate-shaped surfaces in inventory for triager lens; no verdict minted in hunt", Control: "surface count alone never a verdict", Blocked: "user runs shikari validate for triager verdicts", Local: ""},
	{ID: "H24", Module: "other", Patterns: nil, WellKnown: nil, Alternate: "continuity alternate: inventory generation/stage and endpoint-kind census recorded so deferred surface is named in hunt", Control: "seed-stage inventory is labelled seed, never final coverage", Blocked: "user runs shikari discover to final stage for continuity proof", Local: "continuity"},
	{ID: "H30", Module: "other", Patterns: nil, WellKnown: nil, Alternate: "remediation alternate: check for retest/spec artifacts in working dir by name; checklist itself stays in report command", Control: "absent artifact is named absent, never checklist-complete", Blocked: "user runs shikari report to write the retest checklist", Local: "checklist"},
	{ID: "H36", Module: "other", Patterns: nil, WellKnown: nil, Alternate: "self-defense alternate: inventory integrity census (rows, kinds, hosts) recorded in hunt; journal truth stays in truth command", Control: "census mismatch would be named, never silently passed", Blocked: "user runs shikari truth for journal verification", Local: "continuity"},
	{ID: "H41", Module: "other", Patterns: []string{"security", "disclosure", "vulnerability"}, WellKnown: []string{"/.well-known/security.txt"}, Alternate: "disclosure alternate: benign GET of security.txt plus disclosure-route mining; CRA checklist stays in report command", Control: "security.txt absence is control, not a finding", Blocked: "user runs shikari report for CRA/disclosure checklist", Local: ""},
	{ID: "H48", Module: "other", Patterns: []string{"admin", "auth", "upload", "graphql", "oauth", "payment"}, WellKnown: nil, Alternate: "CWE alternate: map inventory surface classes to CWE families present; mapping only, no severity minted", Control: "class presence alone never a CWE finding", Blocked: "user runs shikari validate for CWE assignment on verdicts", Local: ""},
	{ID: "H55", Module: "other", Patterns: nil, WellKnown: nil, Alternate: "payload provenance alternate: count payload files by name in local payloads dir; contents and hashes stay in truth command", Control: "absent payloads dir is named absent", Blocked: "user runs shikari truth for payload provenance verification", Local: "payloads"},
	{ID: "H59", Module: "other", Patterns: []string{"admin", "auth", "payment", "upload", "token"}, WellKnown: nil, Alternate: "scoring alternate: surface-class census for calibration input; no score or severity minted in hunt", Control: "census alone never calibration proof", Blocked: "user runs shikari validate for scoring calibration", Local: ""},
	{ID: "H60", Module: "other", Patterns: nil, WellKnown: nil, Alternate: "document-truth alternate: inventory counts recorded in hunt for bundle cross-check; document verdict stays in truth command", Control: "count record alone never document proof", Blocked: "user runs shikari truth for document verification", Local: "continuity"},
}

// IDs returns catalog IDs in table order.
func IDs() []string {
	out := make([]string, 0, len(Catalog))
	for _, e := range Catalog {
		out = append(out, e.ID)
	}
	return out
}

// Total distinct benign HTTP sends per Run (deduped across
// hunters). At the scope rate limit this is a bounded,
// named cost, never per-hunter spam.
const maxBenignSends = 64

// probeSpec is the benign-probe arm for one hunter: which
// matched surface to GET and with what benign header variant.
// Mode "none" = mining/local census only (the check is the
// census itself); the detail then claims no HTTP probe.
type probeSpec struct {
	Mode    string // surface | none
	Variant string
	Headers map[string]string
	// ControlPath overrides the default "/" control GET.
	ControlPath string
	// RefererPair sends the surface GET twice, without and
	// with a same-site Referer (PSW05 status-diff shape).
	RefererPair bool
}

var probeSpecs = map[string]probeSpec{
	"BC06":  {Mode: "surface", Variant: "Accept: text/csv", Headers: map[string]string{"Accept": "text/csv"}},
	"BC45":  {Mode: "surface", Variant: "Accept: application/xml", Headers: map[string]string{"Accept": "application/xml"}},
	"PSW05": {Mode: "surface", Variant: "referer-pair", RefererPair: true},
	"PSW13": {Mode: "surface", ControlPath: "/shikari-altflow-unknown-control"},
	"H06":   {Mode: "surface", ControlPath: "/shikari-altflow-unknown-control"},
	"H28":   {Mode: "surface", ControlPath: "/shikari-altflow-unknown-control"},
	"H41":   {Mode: "surface", ControlPath: "/shikari-altflow-unknown-control"},
	// Census/mining-only: no honest benign GET exists for the
	// primary surface; claiming one would be fake.
	"H12": {Mode: "none"}, "H20": {Mode: "none"}, "H45": {Mode: "none"},
	"H48": {Mode: "none"}, "H59": {Mode: "none"},
}

func specFor(e Entry) probeSpec {
	if s, ok := probeSpecs[e.ID]; ok {
		return s
	}
	if len(e.Patterns) == 0 {
		return probeSpec{Mode: "none"}
	}
	return probeSpec{Mode: "surface"}
}

// unsafeProbeTokens are state-changing-shaped path tokens: a
// benign GET must never touch them, even unauthenticated.
var unsafeProbeTokens = map[string]bool{
	"delete": true, "logout": true, "signout": true, "remove": true,
	"destroy": true, "consume": true, "redeem": true, "approve": true,
	"confirm": true, "checkout": true, "payment": true, "transfer": true,
	"purchase": true, "claim": true, "vote": true, "unsubscribe": true,
	"revoke": true, "withdraw": true, "send": true, "create": true,
	"update": true, "edit": true, "cancel": true, "reset": true,
	"reboot": true, "restart": true, "shutdown": true, "kill": true,
	"purge": true, "wipe": true, "trigger": true, "execute": true,
	"open": true, "start": true, "launch": true, "invoke": true,
}

func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// minePath truncates user-content slug segments: /s/<slug>/...
// and /blog/<slug> are shared content, not app surface, so a
// pattern inside the slug (helm, team, v2) is not a surface.
func minePath(path string) string {
	parts := strings.Split(path, "/")
	// parts[0] is "" for absolute paths.
	if len(parts) > 2 && (parts[1] == "s" || parts[1] == "blog") {
		return "/" + parts[1]
	}
	return path
}

func patternMatch(pattern string, tokens []string, hay string) bool {
	p := strings.ToLower(pattern)
	if strings.ContainsAny(p, "-/.") {
		return strings.Contains(hay, p)
	}
	for _, tok := range tokens {
		if tok == p {
			return true
		}
		// Long patterns may sit inside a compound token
		// (authorization~authorize, uploads~upload); short
		// ones (ws, tex, code, team, v2) must be whole tokens.
		if len(p) >= 6 && strings.Contains(tok, p) {
			return true
		}
		if len(p) >= 5 && strings.HasPrefix(tok, p) {
			return true
		}
	}
	return false
}

// inventoryCensus is the shared consumption ledger over the
// whole inventory, computed once per Run.
func inventoryCensus(inv discovery.Inventory) Consumption {
	c := Consumption{Methods: map[string]int{}, Kinds: map[string]int{}}
	params := map[string]bool{}
	fields := map[string]bool{}
	for _, ep := range inv.Endpoints {
		c.EndpointsScanned++
		m := strings.ToUpper(strings.TrimSpace(ep.Method))
		if m == "" {
			m = "GET"
		}
		c.Methods[m]++
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		c.Kinds[kind]++
		if kind == "static" && strings.HasSuffix(strings.ToLower(strings.SplitN(ep.Path, "?", 2)[0]), ".js") {
			c.StaticJSScanned++
		}
		if ep.Auth {
			c.AuthEndpoints++
		}
		for _, p := range ep.Params {
			params[ep.Method+" "+ep.Path+"?"+p] = true
		}
		for _, f := range ep.JSONFields {
			fields[ep.Method+" "+ep.Path+"#"+f] = true
		}
		c.FormsExamined += len(ep.Forms)
		for _, f := range ep.Forms {
			c.FormInputsExamined += len(f.Inputs)
		}
	}
	c.ParamsExamined = len(params)
	c.JSONFieldsExamined = len(fields)
	return c
}

type sender struct {
	c      *core.Client
	base   string
	budget int
	cache  map[string]ProbeRecord
}

func (s *sender) send(method, path, variant string, headers map[string]string, control bool) (ProbeRecord, bool) {
	// bool = actually sent now (false = deduped/shared or not sent)
	rec := ProbeRecord{Method: method, Path: path, Variant: variant, Control: control}
	if s.c == nil || strings.TrimSpace(s.base) == "" {
		rec.Status = 0
		rec.Error = "not sent (offline)"
		return rec, false
	}
	key := method + " " + path + " " + variant
	if prev, ok := s.cache[key]; ok {
		prev.Control = control
		prev.Shared = true
		return prev, false
	}
	if s.budget <= 0 {
		rec.Status = 0
		rec.Error = "not sent (altflow benign-send cap reached)"
		return rec, false
	}
	s.budget--
	url := strings.TrimSuffix(s.base, "/") + path
	var res *core.Result
	var err error
	if method == "HEAD" {
		res, err = s.c.Do("HEAD", url, false)
	} else if len(headers) > 0 {
		res, err = s.c.GetNoRedirectWithHeaders(url, headers)
	} else {
		res, err = s.c.GetNoRedirect(url)
	}
	if err != nil || res == nil {
		rec.Status = -1
		rec.Error = "request failed (scope/transport); shape unknown, not a finding"
		s.cache[key] = rec
		return rec, true
	}
	rec.Status = res.Status
	rec.ContentType = res.Headers.Get("Content-Type")
	for name := range res.Headers {
		rec.HeaderNames = append(rec.HeaderNames, name)
	}
	sort.Strings(rec.HeaderNames)
	if len(rec.HeaderNames) > 24 {
		rec.HeaderNames = rec.HeaderNames[:24]
	}
	for _, ck := range res.Headers.Values("Set-Cookie") {
		parts := strings.Split(ck, ";")
		name := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		if name == "" {
			continue
		}
		flags := []string{name}
		low := strings.ToLower(ck)
		if strings.Contains(low, "; secure") {
			flags = append(flags, "Secure")
		}
		if strings.Contains(low, "; httponly") {
			flags = append(flags, "HttpOnly")
		}
		if i := strings.Index(low, "samesite="); i >= 0 {
			v := strings.TrimSpace(strings.SplitN(low[i+len("samesite="):], ";", 2)[0])
			flags = append(flags, "SameSite="+v)
		}
		rec.CookieFlags = append(rec.CookieFlags, strings.Join(flags, ":"))
	}
	sort.Strings(rec.CookieFlags)
	s.cache[key] = rec
	return rec, true
}

func probeSummary(p ProbeRecord) string {
	s := fmt.Sprintf("%s %s", p.Method, p.Path)
	if p.Variant != "" {
		s += " [" + p.Variant + "]"
	}
	if p.Error != "" {
		return s + " -> " + p.Error
	}
	s += fmt.Sprintf(" -> %d", p.Status)
	if p.ContentType != "" {
		s += " ct=" + p.ContentType
	}
	if len(p.CookieFlags) > 0 {
		s += fmt.Sprintf(" cookies=%v", p.CookieFlags)
	}
	if p.Shared {
		s += " (shared/deduped)"
	}
	return s
}

// Run executes alternate flows for entries whose owning module
// was selected. "other" entries run only in a full hunt
// context (bugclasses or psw selected). c may be nil
// (offline): inventory and local arms run, HTTP probe records
// say not-sent, and the detail says so.
func Run(c *core.Client, inv discovery.Inventory, scope *core.Scope, base string, modules map[string]bool) []Result {
	fullHunt := modules["bugclasses"] || modules["psw"]
	census := inventoryCensus(inv)
	snd := &sender{c: c, base: base, budget: maxBenignSends, cache: map[string]ProbeRecord{}}

	var out []Result
	for _, e := range Catalog {
		if e.Module == "other" {
			if !fullHunt {
				continue
			}
		} else if !modules[e.Module] {
			continue
		}
		r := Result{ID: e.ID, Module: e.Module, Blocked: e.Blocked, Control: e.Control, Candidates: 0, PrimaryTested: false}
		spec := specFor(e)
		consumed := false

		// Inventory mining arm with full consumption ledger.
		var matched []discovery.Endpoint
		if len(e.Patterns) > 0 {
			r.Consumption = census
			seen := map[string]bool{}
			mParams := map[string]bool{}
			mFields := map[string]bool{}
			for _, ep := range inv.Endpoints {
				mp := minePath(ep.Path)
				hayParts := []string{mp, ep.Protocol}
				hayParts = append(hayParts, ep.Params...)
				hayParts = append(hayParts, ep.JSONFields...)
				for _, f := range ep.Forms {
					hayParts = append(hayParts, f.Action, f.Method)
					hayParts = append(hayParts, f.Inputs...)
				}
				hay := strings.ToLower(strings.Join(hayParts, " "))
				tokens := tokenize(hay)
				hit := false
				for _, p := range e.Patterns {
					if patternMatch(p, tokens, hay) {
						hit = true
						break
					}
				}
				if !hit {
					continue
				}
				key := ep.Method + " " + ep.Path
				if seen[key] {
					continue
				}
				seen[key] = true
				matched = append(matched, ep)
				for _, p := range ep.Params {
					mParams[key+"?"+p] = true
				}
				for _, f := range ep.JSONFields {
					mFields[key+"#"+f] = true
				}
				r.Consumption.MatchedForms += len(ep.Forms)
			}
			r.Consumption.MatchedDistinct = len(matched)
			r.Consumption.MatchedParams = len(mParams)
			r.Consumption.MatchedJSONFields = len(mFields)
			// Surfaces: first 5 distinct, labelled shown-of-total.
			for i, ep := range matched {
				if i >= 5 {
					break
				}
				r.Surfaces = append(r.Surfaces, ep.Method+" "+ep.Path)
			}
			if census.EndpointsScanned > 0 {
				consumed = true
			}
			r.Checks = append(r.Checks, fmt.Sprintf(
				"mined %d endpoints (%d params, %d json fields, %d forms/%d inputs, %d static JS, kinds=%v methods=%v) by patterns %v: %d distinct matched (%d params, %d json fields, %d forms on matched)",
				census.EndpointsScanned, census.ParamsExamined, census.JSONFieldsExamined,
				census.FormsExamined, census.FormInputsExamined, census.StaticJSScanned,
				census.Kinds, census.Methods, e.Patterns,
				r.Consumption.MatchedDistinct, r.Consumption.MatchedParams,
				r.Consumption.MatchedJSONFields, r.Consumption.MatchedForms))
		}

		// Well-known benign GET arm (deduped across hunters).
		for _, wk := range e.WellKnown {
			rec, sentNew := snd.send("GET", wk, "", nil, false)
			r.HTTPProbes = append(r.HTTPProbes, rec)
			if sentNew {
				r.ProbesSentNew++
			}
			if rec.Status != 0 {
				consumed = true
			}
			r.Checks = append(r.Checks, "well-known benign "+probeSummary(rec)+" (shape only, no operation sent)")
			if rec.Status == 200 || rec.Status == 401 || rec.Status == 403 {
				r.Surfaces = append(r.Surfaces, "GET "+wk)
			}
		}

		// Benign surface probe + control arm. This is the arm
		// the Alternate text describes; it now really sends.
		if spec.Mode == "surface" {
			target, unsafe := pickProbeTarget(matched)
			r.Consumption.UnsafeProbeTargetsSkipped = unsafe
			if target == "" {
				r.Checks = append(r.Checks, fmt.Sprintf(
					"benign surface probe: no safe GET target among %d matched (%d unsafe/templated skipped); mining-only alternate, no HTTP probe claimed",
					len(matched), unsafe))
			} else {
				if spec.RefererPair {
					rec1, n1 := snd.send("GET", target, "no-referer", nil, false)
					hdr := map[string]string{"Referer": strings.TrimSuffix(base, "/") + "/"}
					rec2, n2 := snd.send("GET", target, "same-site-referer", hdr, false)
					r.HTTPProbes = append(r.HTTPProbes, rec1, rec2)
					if n1 {
						r.ProbesSentNew++
					}
					if n2 {
						r.ProbesSentNew++
					}
					if rec1.Status != 0 || rec2.Status != 0 {
						consumed = true
					}
					r.Checks = append(r.Checks, "benign referer pair (unauthenticated, status shape only): "+
						probeSummary(rec1)+" vs "+probeSummary(rec2))
					r.ControlResult = "no-referer arm is the control for the same-site-referer arm; status diff alone is never a finding"
				} else {
					rec, sentNew := snd.send("GET", target, spec.Variant, spec.Headers, false)
					r.HTTPProbes = append(r.HTTPProbes, rec)
					if sentNew {
						r.ProbesSentNew++
					}
					if rec.Status != 0 {
						consumed = true
					}
					r.Checks = append(r.Checks, "benign surface probe: "+probeSummary(rec)+" (shape only)")
				}
			}
			// Benign control GET: same variant on a control path.
			ctlPath := spec.ControlPath
			if ctlPath == "" {
				ctlPath = "/"
			}
			if target != ctlPath {
				ctl, sentNew := snd.send("GET", ctlPath, spec.Variant, spec.Headers, true)
				r.HTTPProbes = append(r.HTTPProbes, ctl)
				if sentNew {
					r.ProbesSentNew++
				}
				if ctl.Status != 0 {
					consumed = true
				}
				if r.ControlResult == "" {
					r.ControlResult = "control " + probeSummary(ctl) + "; probe-vs-control shape diff alone is never a finding"
				}
				r.Checks = append(r.Checks, "benign control: "+probeSummary(ctl))
			}
		}

		// Shared base header/cookie arm.
		if e.ID == "H09" || e.ID == "H14" || e.ID == "H29" || e.ID == "H50" || e.ID == "BC10" {
			rec, sentNew := snd.send("GET", "/", "", nil, true)
			// Avoid duplicating the identical control record.
			dup := false
			for _, p := range r.HTTPProbes {
				if p.Method == rec.Method && p.Path == rec.Path && p.Variant == rec.Variant {
					dup = true
				}
			}
			if !dup {
				r.HTTPProbes = append(r.HTTPProbes, rec)
				if sentNew {
					r.ProbesSentNew++
				}
			}
			if rec.Status != 0 {
				consumed = true
			}
			r.Checks = append(r.Checks, "shared base control: "+probeSummary(rec)+
				fmt.Sprintf(" header-names=%v (cookie flag names only, values never stored; guest cookies are not session proof)", rec.HeaderNames))
			if e.ID == "H14" {
				head, sentNew := snd.send("HEAD", "/", "", nil, false)
				r.HTTPProbes = append(r.HTTPProbes, head)
				if sentNew {
					r.ProbesSentNew++
				}
				if head.Status != 0 {
					consumed = true
				}
				r.Checks = append(r.Checks, "benign HEAD/GET consistency: "+probeSummary(head)+
					fmt.Sprintf(" vs GET control %d (agreement is control; no desync bytes sent)", rec.Status))
				r.ControlResult = "HEAD/GET agreement on base is the control; disagreement alone is never a finding"
			}
		}

		// Local arm.
		if e.Local != "" {
			note, localConsumed := localArm(e.Local, inv, scope, &r)
			r.Checks = append(r.Checks, note)
			if localConsumed {
				consumed = true
			}
		}

		r.Probes = len(r.HTTPProbes)
		r.Ran = consumed
		if r.Ran {
			r.Detail = fmt.Sprintf(
				"degraded:partial alternate-only (%s): consumed endpoints=%d params=%d json_fields=%d forms=%d static_js=%d matched=%d distinct (surfaces shown %d of %d: %v); http_probes=%d attributed (%d sent new, rest shared/deduped); checks=[%s]; benign control: %s; control result: %s; candidates=0, primary flow not tested, next: %s",
				e.Alternate,
				r.Consumption.EndpointsScanned, r.Consumption.ParamsExamined,
				r.Consumption.JSONFieldsExamined, r.Consumption.FormsExamined,
				r.Consumption.StaticJSScanned, r.Consumption.MatchedDistinct,
				len(r.Surfaces), r.Consumption.MatchedDistinct, r.Surfaces,
				r.Probes, r.ProbesSentNew,
				strings.Join(r.Checks, "; "), e.Control, r.ControlResult, e.Blocked)
		} else {
			r.Detail = fmt.Sprintf("no-surface: alternate flow had nothing to consume (empty inventory, offline, no local arm); candidates=0, primary flow not tested, next: %s", e.Blocked)
		}
		out = append(out, r)
	}
	return out
}

// pickProbeTarget chooses the safest matched GET surface:
// GET method, non-templated path, no state-changing token,
// api/route before static, shorter path first. Returns the
// path (query stripped) and how many matched targets were
// skipped as unsafe/templated/non-GET.
func pickProbeTarget(matched []discovery.Endpoint) (string, int) {
	type cand struct {
		path  string
		score int
	}
	var cands []cand
	unsafe := 0
	for _, ep := range matched {
		path := strings.SplitN(ep.Path, "?", 2)[0]
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		if method != "" && method != "GET" {
			unsafe++
			continue
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "{}:") {
			unsafe++
			continue
		}
		bad := false
		for _, tok := range tokenize(path) {
			if unsafeProbeTokens[tok] {
				bad = true
				break
			}
		}
		if bad {
			unsafe++
			continue
		}
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(path, ep.Protocol)
		}
		score := len(path)
		if kind == "static" {
			score += 10000
		}
		cands = append(cands, cand{path: path, score: score})
	}
	if len(cands) == 0 {
		return "", unsafe
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].score < cands[j].score })
	return cands[0].path, unsafe
}

func localArm(kind string, inv discovery.Inventory, scope *core.Scope, r *Result) (string, bool) {
	switch kind {
	case "memory":
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return fmt.Sprintf("local check: runtime memory measured sys=%dMiB alloc=%dMiB (Windows-safe, no /proc); lite-mode decision input only", ms.Sys>>20, ms.Alloc>>20), true
	case "census":
		r.Consumption = inventoryCensus(inv)
		hosts := map[string]bool{}
		for _, ep := range inv.Endpoints {
			if ep.Subdomain != "" {
				hosts[ep.Subdomain] = true
			}
		}
		accounts := []string{}
		if scope != nil {
			accounts = scope.Accounts
		}
		return fmt.Sprintf("local census check: %d inventory host(s), %d named account(s) %v, auth endpoints=%d (names/counts only, no secret material read; empty census is empty, never clean custody)",
			len(hosts), len(accounts), accounts, r.Consumption.AuthEndpoints), true
	case "skills":
		found := []string{}
		for _, dir := range []string{"skills", ".claude/skills"} {
			if ents, err := os.ReadDir(dir); err == nil {
				for _, en := range ents {
					found = append(found, dir+"/"+en.Name())
				}
			}
		}
		sort.Strings(found)
		total := len(found)
		if len(found) > 8 {
			found = found[:8]
		}
		return fmt.Sprintf("local check: skills dirs scanned by name, %d entries (shown %v); contents not executed, absent dir is absent, never vetted-clean", total, found), true
	case "continuity":
		r.Consumption = inventoryCensus(inv)
		return fmt.Sprintf("local census check: inventory generation=%d stage=%q endpoints=%d kinds=%v methods=%v params=%d (seed stage is labelled seed, never final coverage)",
			inv.Generation, inv.Stage, len(inv.Endpoints), r.Consumption.Kinds, r.Consumption.Methods, r.Consumption.ParamsExamined), len(inv.Endpoints) > 0
	case "checklist":
		found := []string{}
		for _, p := range []string{"config/spec.yaml", "config/flows.json", "config/race-targets.json"} {
			if _, err := os.Stat(p); err == nil {
				found = append(found, p)
			}
		}
		return fmt.Sprintf("local check: config artifacts present by name %v (absent artifact is named absent, never checklist-complete)", found), true
	case "payloads":
		n := 0
		if ents, err := os.ReadDir("payloads"); err == nil {
			n = len(ents)
		}
		return fmt.Sprintf("local check: payloads dir entries counted by name: %d (contents/hashes stay in truth command)", n), true
	}
	return "local arm unknown", false
}
