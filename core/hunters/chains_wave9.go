package hunters

// Wave9 Phase 3: 122 hunters interconnected + bug-combination
// chains as a conditional DAG.
//
// Substrate: the brains registry (122 = 61 H + 46 BC + 15 PSW).
// Every hunter gets a contract — family (6), consumes (asset kinds
// + predicates), emits (candidate kinds + unlocked positions),
// needs (sessions/OAST/approve). A hunter with empty consumes
// (sprays everything) or empty emits fails registry validation.
//
// Chains are data: 22 named bug-combination flows whose steps are
// registry hunters, edges are preconditions -> granted positions.
// Edge states: hypothesised -> probed -> evidenced -> confirmed,
// or refuted. Chain impact is claimed ONLY when every hop is
// confirmed; a hypothesised chain is a hunting plan, never a
// finding (MulVAL discipline: path in graph != path proven).
//
// Execution semantics: multi-entry (seed / inventory / session
// pair / candidate import), explicit tech/service branch
// conditions, parallel lanes F1-F6 with bounded queues
// (backpressure), bounded feedback (new surface re-queues matching
// hunters, stage-once, depth limit), deterministic strategy
// scoring. Exploitation stays approve-gated; stop guards prove
// position and stop — no credential use, no third-party data.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"shikari/core/paramroute"
)

// Six hunter families.
const (
	FamRecon    = "F1-recon-surface"
	FamInject   = "F2-injection"
	FamAuth     = "F3-auth-session"
	FamAuthz    = "F4-authz-idor"
	FamJSAPI    = "F5-js-api"
	FamValidate = "F6-validate-report"
)

var Families = []string{FamRecon, FamInject, FamAuth, FamAuthz, FamJSAPI, FamValidate}

// HunterContract is one hunter's interconnection contract.
type HunterContract struct {
	ID          string   `json:"id"`
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Family      string   `json:"family"`
	Consumes    []string `json:"consumes"` // asset kinds / predicates
	Emits       []string `json:"emits"`    // candidate kinds / positions
	Sessions    string   `json:"sessions"` // none|one|pair|triple
	OAST        bool     `json:"oast"`
	Approve     string   `json:"approve"` // none|payload|exploit|write|race|graphql
	Passive     bool     `json:"passive"`
	Granularity string   `json:"granularity"`
	Feedback    []string `json:"feedback"` // events it can raise
	// ParamClasses is the per-hunter routing predicate (flow P0):
	// which parameter classes this hunter may be queued for.
	// Empty only for non-param families; "any-param" is explicit.
	ParamClasses []string `json:"param_classes,omitempty"`
}

// explicitFamily overrides the keyword heuristic where research
// lane C proved misplacement (mode=inventory winning over bug
// class). Reviewed table, CI denylist in tests.
var explicitFamily = map[string]string{
	"H07": FamInject, "BC09": FamInject, "BC10": FamInject,
	"BC23": FamInject, "BC40": FamInject, "PSW11": FamInject,
	"H16": FamInject, "H13": FamInject, "H14": FamInject,
	"PSW04": FamRecon, "BC04": FamRecon, "H32": FamRecon,
	"H01": FamAuthz, "H31": FamAuthz, "BC30": FamAuthz, "BC24": FamAuthz, "PSW05": FamAuthz,
	"H61": FamAuthz,
	"H15": FamAuth, "H09": FamAuth, "PSW15": FamAuth, "PSW12": FamAuth,
	"H06": FamJSAPI, "H02": FamJSAPI, "BC01": FamJSAPI, "PSW06": FamJSAPI,
}

func familyFor(b Brain) string {
	if f, ok := explicitFamily[b.ID]; ok {
		return f
	}
	s := strings.ToLower(b.ID + " " + b.Slug + " " + b.Name + " " + b.Module)
	switch {
	case b.Mode == "report" || strings.Contains(s, "validate") ||
		strings.Contains(s, "triager") || strings.Contains(s, "scoring") ||
		strings.Contains(s, "remediation") || strings.Contains(s, "disclosure") ||
		strings.Contains(s, "truth") || strings.Contains(s, "schema hunter"):
		return FamValidate
	case strings.Contains(s, "bola") || strings.Contains(s, "tenant") ||
		strings.Contains(s, "access-control") || strings.Contains(s, "mass-assignment") ||
		strings.Contains(s, "management-interface") || strings.Contains(s, "a01"):
		return FamAuthz
	case strings.Contains(s, "oauth") || strings.Contains(s, "jwt") ||
		strings.Contains(s, "session") || strings.Contains(s, "otp") ||
		strings.Contains(s, "account-takeover") || strings.Contains(s, "saml") ||
		strings.Contains(s, "passkey") || strings.Contains(s, "webauthn") ||
		strings.Contains(s, "username-enumeration") || strings.Contains(s, "brute") ||
		strings.Contains(s, "auth"):
		return FamAuth
	case strings.Contains(s, "graphql") || strings.Contains(s, "api") ||
		strings.Contains(s, "bundle") || strings.Contains(s, "websocket") ||
		strings.Contains(s, "js") || strings.Contains(s, "dom-") ||
		strings.Contains(s, "client-side") || strings.Contains(s, "mcp") ||
		strings.Contains(s, "llm") || strings.Contains(s, "agent"):
		return FamJSAPI
	case b.Mode == "inventory" || b.Mode == "identify" ||
		strings.Contains(s, "discover") || strings.Contains(s, "dns") ||
		strings.Contains(s, "cors") || strings.Contains(s, "cache") ||
		strings.Contains(s, "information-disclosure") ||
		strings.Contains(s, "virtual-host") || strings.Contains(s, "edge") ||
		strings.Contains(s, "continuity"):
		return FamRecon
	default:
		return FamInject
	}
}

// paramClassesFor is the reviewed per-hunter param-class routing
// table (flow-audit-A P0.5): family-identical consumes sprayed
// every injection hunter at every param. Classes are matched
// against classified params (url-like, redirect, reflective,
// object-id, file-path, xml, json, header, auth, state-changing,
// upload, search, any-param). Keyword rules key on slug+name;
// explicit IDs win where the slug is generic (H07 SSRF etc).
var explicitParamClasses = map[string][]string{
	"H07": {"url-like"}, "H16": {"reflective", "stored-input"},
	"H13": {"header", "cacheable"}, "H14": {"header"},
	"H01": {"object-id"}, "H31": {"object-id"}, "H06": {"graphql", "object-id"},
	"H15": {"redirect", "auth"}, "H09": {"auth", "header"},
	"BC09": {"command", "any-param"}, "BC10": {"state-changing"},
	"BC45": {"xml", "url-like"}, "BC18": {"file-path", "url-like"},
	"BC15": {"file-path"}, "PSW02": {"file-path"},
	"PSW09": {"redirect"}, "PSW15": {"redirect", "auth"},
	"PSW01": {"injectable", "object-id", "search"},
	"BC31":  {"injectable", "json"}, "BC28": {"injectable", "auth"},
	"BC42": {"injectable"}, "BC44": {"xml"}, "BC37": {"file-path"},
	"PSW10": {"reflective", "search"}, "BC05": {"reflective"},
	"BC40": {"upload"}, "BC30": {"json", "object-id"},
	"BC33": {"json"}, "BC23": {"json", "header"},
	"PSW11": {"header", "cacheable"}, "BC04": {"header"},
	"BC20": {"any-param"}, "BC22": {"any-param"},
}

func paramClassesFor(b Brain, fam string) []string {
	if v, ok := explicitParamClasses[b.ID]; ok {
		return append([]string{}, v...)
	}
	s := strings.ToLower(b.Slug + " " + b.Name)
	switch {
	case strings.Contains(s, "ssrf") || strings.Contains(s, "xxe"):
		return []string{"url-like", "xml"}
	case strings.Contains(s, "redirect"):
		return []string{"redirect"}
	case strings.Contains(s, "xss") || strings.Contains(s, "dom-") || strings.Contains(s, "client-side"):
		return []string{"reflective"}
	case strings.Contains(s, "sql") || strings.Contains(s, "injection"):
		return []string{"injectable"}
	case strings.Contains(s, "traversal") || strings.Contains(s, "file-inclusion") || strings.Contains(s, "path"):
		return []string{"file-path"}
	case strings.Contains(s, "upload"):
		return []string{"upload"}
	case strings.Contains(s, "csrf"):
		return []string{"state-changing"}
	case strings.Contains(s, "bola") || strings.Contains(s, "tenant") || strings.Contains(s, "access-control") || strings.Contains(s, "mass-assignment"):
		return []string{"object-id"}
	case strings.Contains(s, "oauth") || strings.Contains(s, "jwt") || strings.Contains(s, "session") || strings.Contains(s, "otp") || strings.Contains(s, "saml") || strings.Contains(s, "auth"):
		return []string{"auth"}
	case strings.Contains(s, "graphql"):
		return []string{"graphql", "object-id"}
	case strings.Contains(s, "cache") || strings.Contains(s, "cors") || strings.Contains(s, "smuggling"):
		return []string{"header", "cacheable"}
	case fam == FamInject:
		// Explicit, reviewed default: generic injection hunters
		// accept any param, but the predicate is stated, not
		// implied by an identical family consumes list.
		return []string{"any-param"}
	}
	return nil
}

// ParamClassMatches reports whether a contract may be queued for
// a classified param. Fail-closed: no classes = no param queue.
func ParamClassMatches(c HunterContract, class string) bool {
	for _, pc := range c.ParamClasses {
		if pc == class || pc == "any-param" {
			return true
		}
	}
	return false
}

func contractForBrain(b Brain) HunterContract {
	fam := familyFor(b)
	c := HunterContract{ID: b.ID, Slug: b.Slug, Name: b.Name, Family: fam, ParamClasses: paramClassesFor(b, fam),
		Sessions: "none", Approve: "none", Granularity: "per-endpoint"}
	switch fam {
	case FamRecon:
		c.Consumes = []string{"Host", "Service", "Tech"}
		c.Emits = []string{"Endpoint", "Tech", "Candidate:config"}
		c.Granularity = "per-host"
		c.Feedback = []string{"new-endpoint", "new-tech", "new-host"}
	case FamInject:
		// Per-hunter predicate, not family spray: consumes names
		// the param classes this hunter actually tests.
		c.Consumes = nil
		for _, pc := range c.ParamClasses {
			c.Consumes = append(c.Consumes, "Endpoint[paramClass:"+pc+"]")
		}
		if len(c.Consumes) == 0 {
			c.Consumes = []string{"Endpoint[paramClass:any-param]"}
			c.ParamClasses = []string{"any-param"}
		}
		c.Emits = []string{"Candidate:" + b.Slug}
		c.Granularity = "per-param"
		c.Feedback = []string{"candidate-evidenced", "position-granted"}
	case FamAuth:
		c.Consumes = []string{"Endpoint:login/oauth/reset"}
		c.Emits = []string{"Candidate:auth", "position:auth"}
		c.Feedback = []string{"session-acquired", "candidate-evidenced"}
	case FamAuthz:
		c.Consumes = []string{"Endpoint:object-id", "SessionPair"}
		c.Emits = []string{"Candidate:idor/authz", "position:other-user-data"}
		c.Sessions = "pair"
		c.Feedback = []string{"candidate-evidenced", "position-granted"}
	case FamJSAPI:
		c.Consumes = []string{"Endpoint:js/api", "Tech"}
		c.Emits = []string{"Endpoint:new", "Secret", "Candidate:api"}
		c.Feedback = []string{"new-endpoint", "new-secret", "new-param-class"}
	case FamValidate:
		c.Consumes = []string{"Candidate"}
		c.Emits = []string{"Finding:confirmed/rejected/needs-review"}
		c.Passive = true
		c.Feedback = []string{"candidate-evidenced"}
	}
	if b.ID == "H61" {
		// NEXT31 share-link contract, exact shape (generic FamAuthz
		// object-id/SessionPair would misstate it): consumes ONLY
		// own inventory share links + inventory sibling /api/
		// resources, guest/test-a/test-b matrix (sessions optional,
		// guest-only named thinner), write probe approve-gated.
		c.Consumes = []string{"Endpoint:share-link-own", "Endpoint:api-sibling-inventory"}
		c.Emits = []string{"Candidate:share-scope", "position:other-user-data"}
		c.Sessions = "triple"
		c.Approve = "write"
		c.Granularity = "per-share-link"
		c.Feedback = []string{"candidate-evidenced", "position-granted"}
		c.ParamClasses = nil // inventory share-link queued, never param-sprayed
	}
	// Needs from the brain's own env/payload declarations.
	for _, e := range b.Env {
		switch e.Kind {
		case "session":
			if c.Sessions == "none" {
				c.Sessions = "one"
			}
			if strings.Contains(strings.ToLower(e.Name+e.Detail), "role-b") ||
				strings.Contains(strings.ToLower(e.Detail), "two") {
				c.Sessions = "pair"
			}
		case "oast":
			c.OAST = true
		case "approval":
			if c.Approve == "none" {
				c.Approve = "payload"
			}
		}
	}
	if b.Payloads.Approval != "" {
		c.Approve = b.Payloads.Approval
	}
	if strings.Contains(strings.ToLower(b.Slug+b.Name), "ssrf") ||
		strings.Contains(strings.ToLower(b.Slug), "xxe") {
		c.OAST = true
		c.Emits = appendUnique(c.Emits, "position:internal-net")
	}
	if b.Mode == "identify" || b.Mode == "advisory" {
		c.Passive = true
	}
	return c
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// HunterContracts generates contracts for all 122 registry hunters.
func HunterContracts() ([]HunterContract, error) {
	reg, err := LoadEmbedded()
	if err != nil {
		return nil, err
	}
	out := make([]HunterContract, 0, len(reg.Hunters))
	for _, b := range reg.Hunters {
		out = append(out, contractForBrain(b))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ValidateHunterContracts: 122/122, family counts sum to 122,
// empty consumes/emits = 0.
func ValidateHunterContracts(all []HunterContract) (map[string]int, error) {
	if len(all) != 122 {
		return nil, fmt.Errorf("hunters: contracts %d want 122", len(all))
	}
	fam := map[string]int{}
	seen := map[string]bool{}
	for _, c := range all {
		if seen[c.ID] {
			return nil, fmt.Errorf("hunters: duplicate contract %s", c.ID)
		}
		seen[c.ID] = true
		if len(c.Consumes) == 0 {
			return nil, fmt.Errorf("hunters: %s empty consumes (sprays everything)", c.ID)
		}
		if len(c.Emits) == 0 {
			return nil, fmt.Errorf("hunters: %s empty emits", c.ID)
		}
		ok := false
		for _, f := range Families {
			if c.Family == f {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("hunters: %s bad family %q", c.ID, c.Family)
		}
		if c.Family == FamInject && len(c.ParamClasses) == 0 {
			return nil, fmt.Errorf("hunters: %s injection hunter without param-class predicate (spray)", c.ID)
		}
		fam[c.Family]++
	}
	sum := 0
	for _, n := range fam {
		sum += n
	}
	if sum != 122 {
		return nil, fmt.Errorf("hunters: family counts sum %d want 122", sum)
	}
	return fam, nil
}

// Closed position enum (research lane C S3.3). A new position is
// a schema change + chain review, never free text: ValidateChains
// and the AI compiler reject grants outside this set (the local
// deepening invented position:validated-data / validated-race).
var ValidPositions = map[string]bool{
	"position:unauth": true, "position:auth": true,
	"position:oauth-code": true, "position:redirect-control": true,
	"position:subdomain-control": true, "position:victim-browser": true,
	"position:self-xss": true, "position:internal-net": true,
	"position:cloud-creds": true, "position:admin-surface": true,
	"position:other-user-data": true, "position:pii": true,
	"position:data-access": true, "position:credentialed-read": true,
	"position:cache-control": true, "position:desync": true,
	"position:session-forge": true, "position:stored-file": true,
	"position:secret-shape": true, "position:api-auth": true,
	"position:graphql-schema": true, "position:double-spend": true,
	"position:info-disclosure": true, "position:auth-action": true,
}

// PositionToken is a granted position WITH bindings (lane C S3.1):
// internal-net on host A must not unlock a hop on host B, auth
// from account A must not unlock account B. Hops join on Bind.
type PositionToken struct {
	Position string            `json:"position"`
	Bind     map[string]string `json:"bind"` // host|endpoint|account|sessionRole
	ProofRef string            `json:"proof_ref,omitempty"`
	State    string            `json:"state"` // evidenced|confirmed
	// ExpiresAt is unix seconds; 0 = no expiry recorded, which
	// Satisfies treats as expired (fail-closed, flow P0.3).
	ExpiresAt int64 `json:"expires_at,omitempty"`
}

// Satisfies reports whether token grants require under the hop's
// required bindings: every required bind key must match exactly.
// A hop declaring no bind for a key accepts any value for it;
// cross-host joins must be declared explicitly by the chain spec,
// never implied by an unbound position string.
func (tok PositionToken) Satisfies(require string, wantBind map[string]string) bool {
	return tok.SatisfiesAt(require, wantBind, time.Now().Unix())
}

// SatisfiesAt is Satisfies with an explicit clock (tests/lab).
// Fail-closed: an unbound token (no host), a proof-less token,
// or an expired/unrecorded-expiry token satisfies nothing --
// host A internal-net must never unlock host B by omission.
func (tok PositionToken) SatisfiesAt(require string, wantBind map[string]string, nowUnix int64) bool {
	if tok.Position != require {
		return false
	}
	if tok.State != "evidenced" && tok.State != "confirmed" {
		return false
	}
	if tok.Bind["host"] == "" || tok.ProofRef == "" {
		return false
	}
	if tok.ExpiresAt <= 0 || nowUnix >= tok.ExpiresAt {
		return false
	}
	for k, v := range wantBind {
		if v == "" || tok.Bind[k] != v {
			return false
		}
	}
	return true
}

// ChainStep is one hop: a registry hunter with preconditions
// (requires) and granted positions on evidenced success.
// Bind names the binding keys the granted position is scoped to
// (host/endpoint/account/sessionRole). A validate-* terminal hop
// may grant nothing: validation is a verdict, not a new position.
type ChainStep struct {
	ID       string   `json:"id"`
	Hunter   string   `json:"hunter"` // registry ID H07/BC45/PSW15...
	Requires []string `json:"requires"`
	Grants   []string `json:"grants"`
	Bind     []string `json:"bind,omitempty"`
	Stop     string   `json:"stop,omitempty"`
}

// Chain is one bug-combination flow (data, schema-validated).
type Chain struct {
	ID      string      `json:"id"`
	Title   string      `json:"title"`
	Entries []string    `json:"entries"` // multi-entry predicates
	Steps   []ChainStep `json:"steps"`
	Impact  string      `json:"impact"`
}

// Chains returns the 22 bug-combination flows. Every step maps to
// a real registry hunter ID (validated in tests); stop guards
// encode own/test-accounts-only, prove-position-and-stop.
func Chains() []Chain {
	chains := []Chain{
		{ID: "chain.ssrf-cloud", Title: "SSRF -> cloud metadata -> credential position",
			Entries: []string{"candidate:ssrf", "endpoint:url-like-param"},
			Steps: []ChainStep{
				{ID: "confirm-ssrf", Hunter: "H07", Requires: []string{"endpoint:url-like-param"}, Grants: []string{"position:internal-net"}},
				{ID: "metadata-shape", Hunter: "H07", Requires: []string{"position:internal-net", "tech:cloud-hosted"}, Grants: []string{"position:cloud-creds"}, Stop: "credential-shape-detected: prove position, never use creds"},
			}, Impact: "cloud-credential-exposure"},
		{ID: "chain.ssrf-internal", Title: "SSRF -> internal service -> admin surface",
			Entries: []string{"candidate:ssrf"},
			Steps: []ChainStep{
				{ID: "confirm-ssrf", Hunter: "H07", Requires: []string{"endpoint:url-like-param"}, Grants: []string{"position:internal-net"}},
				{ID: "internal-fingerprint", Hunter: "H19", Requires: []string{"position:internal-net"}, Grants: []string{"position:admin-surface"}},
			}, Impact: "internal-admin-exposure"},
		{ID: "chain.xxe-ssrf", Title: "XXE -> SSRF -> internal/cloud",
			Entries: []string{"endpoint:xml"},
			Steps: []ChainStep{
				{ID: "confirm-xxe", Hunter: "BC45", Requires: []string{"endpoint:xml"}, Grants: []string{"position:internal-net"}},
				{ID: "metadata-shape", Hunter: "H07", Requires: []string{"position:internal-net", "tech:cloud-hosted"}, Grants: []string{"position:cloud-creds"}, Stop: "credential-shape-detected"},
			}, Impact: "cloud-credential-exposure"},
		{ID: "chain.redirect-oauth", Title: "Open redirect -> OAuth redirect_uri -> code -> ATO (own accounts)",
			Entries: []string{"candidate:open-redirect", "endpoint:oauth"},
			Steps: []ChainStep{
				{ID: "confirm-redirect", Hunter: "PSW09", Requires: []string{"endpoint:redirect-param"}, Grants: []string{"position:redirect-control"}},
				{ID: "oauth-code", Hunter: "PSW15", Requires: []string{"position:redirect-control", "endpoint:oauth"}, Grants: []string{"position:oauth-code"}, Stop: "own test accounts only"},
				{ID: "session", Hunter: "H15", Requires: []string{"position:oauth-code"}, Grants: []string{"position:auth"}, Stop: "own test accounts only"},
			}, Impact: "account-takeover"},
		{ID: "chain.takeover-oauth", Title: "Dangling CNAME -> takeover -> cookie/OAuth trust",
			Entries: []string{"candidate:takeover"},
			Steps: []ChainStep{
				{ID: "confirm-dangling", Hunter: "H32", Requires: []string{"host:dangling-cname"}, Grants: []string{"position:subdomain-control"}, Stop: "do not claim third-party service; candidate proof only"},
				{ID: "trust-abuse", Hunter: "H15", Requires: []string{"position:subdomain-control", "endpoint:oauth"}, Grants: []string{"position:oauth-code"}},
			}, Impact: "account-takeover"},
		{ID: "chain.xss-csrf", Title: "XSS -> CSRF-token bypass -> sensitive action (own account)",
			Entries: []string{"candidate:xss"},
			Steps: []ChainStep{
				{ID: "confirm-xss", Hunter: "H16", Requires: []string{"endpoint:reflective-param"}, Grants: []string{"position:victim-browser"}},
				{ID: "sensitive-action", Hunter: "BC10", Requires: []string{"position:victim-browser", "endpoint:state-changing"}, Grants: []string{"position:auth-action"}, Stop: "own test account action only"},
			}, Impact: "authenticated-action"},
		{ID: "chain.xss-admin", Title: "Stored XSS -> admin view -> admin action position",
			Entries: []string{"candidate:stored-xss"},
			Steps: []ChainStep{
				{ID: "confirm-stored", Hunter: "H16", Requires: []string{"endpoint:stored-input"}, Grants: []string{"position:victim-browser"}},
				{ID: "admin-surface", Hunter: "BC24", Requires: []string{"position:victim-browser", "endpoint:admin"}, Grants: []string{"position:admin-surface"}, Stop: "own admin/test account only"},
			}, Impact: "privilege-escalation"},
		{ID: "chain.selfxss-logincsrf", Title: "Self-XSS -> login CSRF -> victim-context XSS",
			Entries: []string{"candidate:self-xss"},
			Steps: []ChainStep{
				{ID: "confirm-selfxss", Hunter: "H16", Requires: []string{"endpoint:profile-input"}, Grants: []string{"position:self-xss"}},
				{ID: "login-csrf", Hunter: "PSW07", Requires: []string{"position:self-xss", "endpoint:login"}, Grants: []string{"position:victim-browser"}},
			}, Impact: "authenticated-xss"},
		{ID: "chain.idor-authz", Title: "IDOR read -> write sibling -> mass-assignment -> priv-esc position",
			Entries: []string{"candidate:idor", "session:pair"},
			Steps: []ChainStep{
				{ID: "idor-read", Hunter: "H01", Requires: []string{"endpoint:object-id", "session:pair"}, Grants: []string{"position:other-user-data"}, Stop: "own test accounts only"},
				{ID: "mass-assign", Hunter: "BC30", Requires: []string{"position:other-user-data", "endpoint:object-id"}, Grants: []string{"position:admin-surface"}, Stop: "own test account role field only, revert after proof"},
			}, Impact: "privilege-escalation"},
		{ID: "chain.idor-pii-reset", Title: "IDOR PII -> reset-flow weakness -> ATO (own accounts)",
			Entries: []string{"candidate:idor"},
			Steps: []ChainStep{
				{ID: "idor-pii", Hunter: "H01", Requires: []string{"endpoint:object-id", "session:pair"}, Grants: []string{"position:pii"}, Stop: "own test accounts only; mask PII in report"},
				{ID: "reset-weakness", Hunter: "BC02", Requires: []string{"position:pii", "endpoint:reset"}, Grants: []string{"position:auth"}, Stop: "own test account only"},
			}, Impact: "account-takeover"},
		{ID: "chain.sqli-auth", Title: "SQLi -> auth/data position (detection-only)",
			Entries: []string{"candidate:sqli"},
			Steps: []ChainStep{
				{ID: "confirm-sqli", Hunter: "PSW01", Requires: []string{"endpoint:param"}, Grants: []string{"position:data-access"}, Stop: "detection-only; extraction needs --approve exploit"},
				{ID: "validate-data-position", Hunter: "H12", Requires: []string{"position:data-access"}, Stop: "validate re-probe only; no extraction; verdict hop grants no position"},
			}, Impact: "data-exposure"},
		{ID: "chain.cors-cred", Title: "CORS reflect+creds -> credentialed read position",
			Entries: []string{"candidate:cors"},
			Steps: []ChainStep{
				{ID: "confirm-cors", Hunter: "BC04", Requires: []string{"endpoint:api"}, Grants: []string{"position:credentialed-read"}},
				{ID: "credentialed-read-proof", Hunter: "H01", Requires: []string{"position:credentialed-read", "session:pair"}, Grants: []string{"position:other-user-data"}, Stop: "own test accounts only"},
			}, Impact: "authenticated-data-read"},
		{ID: "chain.cache-xss", Title: "Cache poisoning -> stored XSS / auth-page cache",
			Entries: []string{"candidate:cache"},
			Steps: []ChainStep{
				{ID: "confirm-cache", Hunter: "H13", Requires: []string{"endpoint:cacheable"}, Grants: []string{"position:cache-control"}},
				{ID: "poison-xss", Hunter: "PSW11", Requires: []string{"position:cache-control"}, Grants: []string{"position:victim-browser"}},
			}, Impact: "stored-xss"},
		{ID: "chain.smuggling-auth", Title: "Request smuggling -> auth/cache desync position",
			Entries: []string{"candidate:smuggling"},
			Steps: []ChainStep{
				{ID: "confirm-smuggling", Hunter: "H14", Requires: []string{"host:front-end"}, Grants: []string{"position:desync"}, Stop: "approve-gated, lab-first, own requests only"},
				{ID: "validate-desync", Hunter: "H14", Requires: []string{"position:desync"}, Stop: "lab-first, own requests only, no victim traffic; timing alone never claims impact"},
			}, Impact: "auth-desync"},
		{ID: "chain.jwt-session", Title: "JWT weakness -> session forge position (own token)",
			Entries: []string{"candidate:jwt"},
			Steps: []ChainStep{
				{ID: "jwt-weakness", Hunter: "H09", Requires: []string{"token:jwt"}, Grants: []string{"position:session-forge"}, Stop: "own token only"},
				{ID: "header-injection", Hunter: "PSW12", Requires: []string{"position:session-forge"}, Grants: []string{"position:auth"}, Stop: "own test account only"},
			}, Impact: "account-takeover"},
		{ID: "chain.oauth-session", Title: "OAuth state/PKCE/code-reuse -> session position",
			Entries: []string{"endpoint:oauth"},
			Steps: []ChainStep{
				{ID: "oauth-weakness", Hunter: "H15", Requires: []string{"endpoint:oauth"}, Grants: []string{"position:oauth-code"}, Stop: "own test accounts only"},
				{ID: "session", Hunter: "H09", Requires: []string{"position:oauth-code"}, Grants: []string{"position:auth"}},
			}, Impact: "account-takeover"},
		{ID: "chain.upload-xss", Title: "Upload -> stored XSS / parser SSRF-XXE",
			Entries: []string{"endpoint:upload"},
			Steps: []ChainStep{
				{ID: "upload-bypass", Hunter: "BC40", Requires: []string{"endpoint:upload"}, Grants: []string{"position:stored-file"}, Stop: "harmless marker file only"},
				{ID: "stored-xss", Hunter: "H16", Requires: []string{"position:stored-file"}, Grants: []string{"position:victim-browser"}},
			}, Impact: "stored-xss"},
		{ID: "chain.secret-api", Title: "JS secret -> API auth position (shape only, own keys)",
			Entries: []string{"candidate:secret", "endpoint:js"},
			Steps: []ChainStep{
				{ID: "secret-found", Hunter: "BC01", Requires: []string{"endpoint:js"}, Grants: []string{"position:secret-shape"}, Stop: "redact secret; validate shape only, never use third-party keys"},
				{ID: "api-position", Hunter: "PSW06", Requires: []string{"position:secret-shape", "endpoint:api"}, Grants: []string{"position:api-auth"}, Stop: "own keys only"},
			}, Impact: "api-auth-exposure"},
		{ID: "chain.graphql-idor", Title: "GraphQL introspection -> node(id) IDOR -> authz",
			Entries: []string{"endpoint:graphql"},
			Steps: []ChainStep{
				{ID: "introspection", Hunter: "H06", Requires: []string{"endpoint:graphql", "tech:graphql"}, Grants: []string{"position:graphql-schema"}},
				{ID: "node-idor", Hunter: "H01", Requires: []string{"position:graphql-schema", "session:pair"}, Grants: []string{"position:other-user-data"}, Stop: "own test accounts only"},
			}, Impact: "authz-bypass"},
		{ID: "chain.race-financial", Title: "Race condition -> double-spend/coupon position (own account)",
			Entries: []string{"endpoint:state-changing"},
			Steps: []ChainStep{
				{ID: "race", Hunter: "H08", Requires: []string{"endpoint:state-changing", "session:one"}, Grants: []string{"position:double-spend"}, Stop: "approve-gated, own account, revert state"},
				{ID: "validate-race", Hunter: "H12", Requires: []string{"position:double-spend"}, Stop: "validate from own-account ledger only; verdict hop grants no position"},
			}, Impact: "financial-integrity"},
		{ID: "chain.subdomain-cookie", Title: "Takeover/cookie-scope -> session position",
			Entries: []string{"candidate:takeover", "cookie:domain-scoped"},
			Steps: []ChainStep{
				{ID: "dangling", Hunter: "H32", Requires: []string{"host:dangling-cname"}, Grants: []string{"position:subdomain-control"}, Stop: "candidate proof only"},
				{ID: "cookie-scope", Hunter: "H09", Requires: []string{"position:subdomain-control", "cookie:domain-scoped"}, Grants: []string{"position:auth"}, Stop: "own session cookie only"},
			}, Impact: "session-hijack-position"},
		{ID: "chain.proto-pollution", Title: "Prototype pollution -> DOM XSS shape (own session)",
			Entries: []string{"candidate:prototype-pollution", "endpoint:json-merge"},
			Steps: []ChainStep{
				{ID: "confirm-pollution", Hunter: "BC33", Requires: []string{"endpoint:json-merge"}, Grants: []string{"position:info-disclosure"}, Bind: []string{"host", "endpoint"}, Stop: "own session only; harmless marker property, revert"},
				{ID: "dom-xss-shape", Hunter: "H16", Requires: []string{"position:info-disclosure", "endpoint:reflective-param"}, Grants: []string{"position:victim-browser"}, Bind: []string{"host", "account"}, Stop: "own test account execution shape only"},
			}, Impact: "authenticated-xss"},
	}
	// Bound positions (flow P0.3): every granting hop declares
	// the binding keys its position is scoped to. Default is
	// host+endpoint; auth/account positions also bind account.
	// Explicit Bind in the table above wins.
	for ci := range chains {
		for si := range chains[ci].Steps {
			st := &chains[ci].Steps[si]
			if len(st.Grants) == 0 || len(st.Bind) > 0 {
				continue
			}
			st.Bind = []string{"host", "endpoint"}
			for _, g := range st.Grants {
				switch g {
				case "position:auth", "position:oauth-code", "position:other-user-data",
					"position:pii", "position:session-forge", "position:double-spend",
					"position:auth-action", "position:victim-browser":
					st.Bind = []string{"host", "endpoint", "account"}
				}
			}
		}
	}
	return chains
}

// ValidateChains: 18-22 chains, every step hunter exists in the
// registry, feedback strictly information-increasing (grants are
// new positions, never a step's own requirement), no cycles in
// step order.
func ValidateChains(chains []Chain) error {
	if len(chains) < 18 || len(chains) > 22 {
		return fmt.Errorf("hunters: chains %d want 18-22", len(chains))
	}
	contracts, err := HunterContracts()
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, c := range contracts {
		known[c.ID] = true
	}
	seenChain := map[string]bool{}
	for _, ch := range chains {
		if seenChain[ch.ID] {
			return fmt.Errorf("hunters: duplicate chain %s", ch.ID)
		}
		seenChain[ch.ID] = true
		if len(ch.Steps) == 0 || len(ch.Entries) == 0 || ch.Impact == "" {
			return fmt.Errorf("hunters: chain %s incomplete", ch.ID)
		}
		if len(ch.Steps) < 2 {
			return fmt.Errorf("hunters: chain %s has %d hop(s); a chain claim needs >=2 evidenced hops or a DEMOTE label", ch.ID, len(ch.Steps))
		}
		granted := map[string]bool{}
		seenStep := map[string]bool{}
		for _, st := range ch.Steps {
			if seenStep[st.ID] {
				return fmt.Errorf("hunters: chain %s duplicate step %s", ch.ID, st.ID)
			}
			seenStep[st.ID] = true
			if !known[st.Hunter] {
				return fmt.Errorf("hunters: chain %s step %s unknown hunter %s", ch.ID, st.ID, st.Hunter)
			}
			if len(st.Grants) == 0 && !strings.HasPrefix(st.ID, "validate-") {
				return fmt.Errorf("hunters: chain %s step %s grants nothing and is not a validate-* verdict hop", ch.ID, st.ID)
			}
			if len(st.Grants) > 0 {
				hasHost := false
				for _, bk := range st.Bind {
					if bk == "host" {
						hasHost = true
					}
				}
				if !hasHost {
					return fmt.Errorf("hunters: chain %s step %s grants %v without host binding (unbound position)", ch.ID, st.ID, st.Grants)
				}
			}
			for _, g := range st.Grants {
				if !ValidPositions[g] {
					return fmt.Errorf("hunters: chain %s step %s grants %q outside closed position enum", ch.ID, st.ID, g)
				}
				for _, r := range st.Requires {
					if g == r {
						return fmt.Errorf("hunters: chain %s step %s grants its own requirement %s (feedback not information-increasing)", ch.ID, st.ID, g)
					}
				}
				granted[g] = true
			}
		}
	}
	return nil
}

// StoreState is the asset-store snapshot strategy/planning reads.
type StoreState struct {
	Predicates map[string]int // predicate -> distinct asset count
	Tech       map[string]bool
	Sessions   int
	OAST       bool
	Approve    map[string]bool
	Entry      string // seed|inventory|session-pair|candidate-import|js-bundle
	// Host/Account/Role bind chain positions (flow P0.3). When
	// Host is set, ExecuteChains runs bound: a position granted
	// on another host/account does not unlock a hop here.
	Host    string
	Account string
	Role    string
}

// Has reports whether a predicate is evidenced in the store.
func (s StoreState) Has(pred string) bool {
	if strings.HasPrefix(pred, "tech:") {
		return s.Tech[strings.TrimPrefix(pred, "tech:")]
	}
	if pred == "session:pair" {
		return s.Sessions >= 2
	}
	if pred == "session:one" {
		return s.Sessions >= 1
	}
	return s.Predicates[pred] > 0
}

// ChainPlan is one chain's strategy decision.
type ChainPlan struct {
	Chain   Chain
	Score   int
	Blocked []string // missing preconditions, named
	Arrows  []string // per-arrow counts for TUI/CLI viz
}

// PlanChains scores every chain deterministically against the
// store: evidenced preconditions + tech match + sessions + impact
// tier - approve penalty. Blocked chains name the missing
// precondition. AI advisory may re-weight later behind the
// compiler gate; it never invents a chain edge.
func PlanChains(state StoreState) []ChainPlan {
	var plans []ChainPlan
	for _, ch := range Chains() {
		p := ChainPlan{Chain: ch}
		positions := map[string]bool{}
		for _, st := range ch.Steps {
			for _, req := range st.Requires {
				if positions[req] {
					p.Score += 2
					continue
				}
				if state.Has(req) {
					p.Score += 3
				} else {
					p.Blocked = appendUnique(p.Blocked, req)
				}
			}
			for _, g := range st.Grants {
				positions[g] = true
			}
		}
		// entry match bonus (multi-entry: any entry evidenced)
		for _, e := range ch.Entries {
			if state.Has(e) {
				p.Score += 4
				break
			}
		}
		if state.Sessions >= 2 {
			p.Score++
		}
		// per-arrow counts: assets feeding each hop
		prev := "entry"
		for _, st := range ch.Steps {
			n := 0
			for _, req := range st.Requires {
				n += state.Predicates[req]
			}
			p.Arrows = append(p.Arrows, fmt.Sprintf("%s -[%d]-> %s(%s)", prev, n, st.ID, st.Hunter))
			prev = st.ID
		}
		p.Arrows = append(p.Arrows, fmt.Sprintf("%s -> impact:%s", prev, ch.Impact))
		plans = append(plans, p)
	}
	sort.Slice(plans, func(i, j int) bool {
		if len(plans[i].Blocked) != len(plans[j].Blocked) {
			return len(plans[i].Blocked) < len(plans[j].Blocked)
		}
		if plans[i].Score != plans[j].Score {
			return plans[i].Score > plans[j].Score
		}
		return plans[i].Chain.ID < plans[j].Chain.ID
	})
	return plans
}

// HopOutcome is lab/validate evidence for one hop.
type HopOutcome string

const (
	HopConfirmed HopOutcome = "confirmed"
	HopEvidenced HopOutcome = "evidenced"
	HopRefuted   HopOutcome = "refuted"
)

// ChainResult is one executed chain's honest verdict.
type ChainResult struct {
	ChainID       string
	HopStates     map[string]string // step -> hypothesised|probed|evidenced|confirmed|refuted|blocked
	ImpactClaimed bool              // only when every hop confirmed
	Blocked       []string
	Arrows        []string
}

// ExecuteChains runs the DAG deterministically over evidence:
// evidence[chainID][stepID] = outcome from hunter/validate (lab
// planted combos or real hunt results). A hop runs only when its
// preconditions are evidenced (store) or granted by a confirmed/
// evidenced earlier hop; a refuted hop refutes the chain and no
// impact is claimed. Feedback events and lane counts are returned
// for TUI viz. Queue caps enforce backpressure: at most capPerLane
// hops queued per family lane per generation.
func ExecuteChains(state StoreState, evidence map[string]map[string]HopOutcome, capPerLane int) (results []ChainResult, laneCounts map[string]int, feedback []string) {
	return ExecuteChainsBound(state, evidence, capPerLane, nil)
}

// ExecuteChainsBound is ExecuteChains with bound position
// tokens (flow P0.3). When state.Host is set (real execution),
// a position:* requirement is satisfied ONLY by a token whose
// host (and account, when the hop binds account) matches this
// state -- a store predicate or a token minted on host A never
// unlocks a hop on host B. Grants mint tokens bound to
// state.Host/Account with proof ref chain/step and 1h expiry.
// With no Host it is the labelled planning simulation.
func ExecuteChainsBound(state StoreState, evidence map[string]map[string]HopOutcome, capPerLane int, seedTokens []PositionToken) (results []ChainResult, laneCounts map[string]int, feedback []string) {
	results, laneCounts, feedback, _ = ExecuteChainsBoundReceived(state, evidence, capPerLane, seedTokens)
	return results, laneCounts, feedback
}

// ExecuteChainsBoundReceived (NEXT143 Seam B): ExecuteChainsBound
// + per-hunter received gin-ti asal routing se — jahan hop
// blocked se aage badhta hai (laneCounts badhne wali jagah)
// wahi received[st.Hunter]++. Matlab saaf: "hop is hunter tak
// pahuncha (blocked nahi raha)" — asset-routing ka pura saboot
// nahi, contract-starved ka sanket hai. Dusra srot
// (candidate-mapped/cell hunter) named-baki, ghada nahi.
func ExecuteChainsBoundReceived(state StoreState, evidence map[string]map[string]HopOutcome, capPerLane int, seedTokens []PositionToken) (results []ChainResult, laneCounts map[string]int, feedback []string, received map[string]int) {
	if capPerLane <= 0 {
		capPerLane = 64
	}
	contracts, _ := HunterContracts()
	familyOf := map[string]string{}
	for _, c := range contracts {
		familyOf[c.ID] = c.Family
	}
	laneCounts = map[string]int{}
	received = map[string]int{}
	for _, ch := range Chains() {
		res := ChainResult{ChainID: ch.ID, HopStates: map[string]string{}}
		positions := map[string]bool{}
		tokens := append([]PositionToken{}, seedTokens...)
		allConfirmed := len(ch.Steps) > 0
		prevEvidenced := false
		prev := "entry"
		for _, st := range ch.Steps {
			missing := []string{}
			for _, req := range st.Requires {
				if state.Host != "" && strings.HasPrefix(req, "position:") {
					want := map[string]string{"host": state.Host}
					bindsAccount := false
					for _, bk := range st.Bind {
						if bk == "account" {
							bindsAccount = true
						}
					}
					if bindsAccount {
						want["account"] = state.Account // empty = fail-closed in Satisfies
					}
					ok := false
					for _, tok := range tokens {
						if tok.Satisfies(req, want) {
							ok = true
							break
						}
					}
					if !ok {
						missing = append(missing, req+"@"+state.Host)
					}
					continue
				}
				if !positions[req] && !state.Has(req) {
					missing = append(missing, req)
				}
			}
			n := 0
			for _, req := range st.Requires {
				n += state.Predicates[req]
			}
			res.Arrows = append(res.Arrows, fmt.Sprintf("%s -[%d]-> %s(%s)", prev, n, st.ID, st.Hunter))
			prev = st.ID
			if len(missing) > 0 {
				res.HopStates[st.ID] = "blocked"
				res.Blocked = append(res.Blocked, missing...)
				allConfirmed = false
				continue
			}
			lane := familyOf[st.Hunter]
			if laneCounts[lane] >= capPerLane {
				res.HopStates[st.ID] = "blocked:backpressure"
				allConfirmed = false
				continue
			}
			laneCounts[lane]++
			received[st.Hunter]++
			outcome, ok := evidence[ch.ID][st.ID]
			if !ok {
				// Lane E3: hypothesised requires a real probe
				// behind it. A queued next hop after an
				// evidenced/confirmed hop is hypothesised
				// (that probe is the evidence); a hop with no
				// evidenced predecessor and no probe of its own
				// is blocked:no-probe, never hypothesised from
				// a predicate count (BC45/BC01 run-2).
				if prevEvidenced {
					res.HopStates[st.ID] = "hypothesised"
				} else {
					res.HopStates[st.ID] = "blocked:no-probe"
				}
				allConfirmed = false
				continue
			}
			switch outcome {
			case HopConfirmed, HopEvidenced:
				prevEvidenced = true
				res.HopStates[st.ID] = string(outcome)
				for _, g := range st.Grants {
					positions[g] = true
					tokens = append(tokens, PositionToken{
						Position: g, State: string(outcome),
						Bind:     map[string]string{"host": state.Host, "endpoint": st.ID, "account": state.Account, "sessionRole": state.Role},
						ProofRef: ch.ID + "/" + st.ID, ExpiresAt: time.Now().Unix() + 3600,
					})
					feedback = appendUnique(feedback, "position-granted:"+g)
				}
				if outcome != HopConfirmed {
					allConfirmed = false
				}
			case HopRefuted:
				res.HopStates[st.ID] = "refuted"
				allConfirmed = false
			default:
				res.HopStates[st.ID] = "probed"
				allConfirmed = false
			}
		}
		res.ImpactClaimed = allConfirmed
		results = append(results, res)
	}
	return results, laneCounts, feedback, received
}

// ClassifyParamClass maps a param name / asset key to its
// legacy routing class (flow P0.5, lane B). It delegates to
// core/paramroute: token-exact matching replaces the old
// substring/suffix spray (valid/grid/paid are not object ids,
// curl is not url-like, page is pagination not file-path).
// Unknown params are "any-param" only -- class-specific
// hunters are not sprayed.
func ClassifyParamClass(assetKey string) string {
	return paramroute.ClassifyAssetKey(assetKey).LegacyClass
}

// ClassifyParamClasses returns every hunter-contract class an
// asset feeds. One param can feed several contracts: a search
// param is both reflective (XSS) and injectable (SQLi) — the
// old single "search" class matched NO contract, so search
// surface silently queued only generic hunters. Secret params
// feed nothing (no credential spray).
func ClassifyParamClasses(assetKey string) []string {
	r := paramroute.ClassifyAssetKey(assetKey)
	out := append([]string{}, r.RouteClasses...)
	// Endpoint-shape classes the non-injection families key on.
	switch r.LegacyClass {
	case "auth", "redirect", "object-id", "graphql", "js-api":
		found := false
		for _, c := range out {
			if c == r.LegacyClass {
				found = true
			}
		}
		if !found {
			out = append(out, r.LegacyClass)
		}
	}
	return out
}

// FeedbackQueue re-queues CONSUMERS of a feedback event (never
// producers), bounded: stage-once per (asset,hunter,matcher),
// generation depth <=3, queue cap. assetKeys are distinct asset
// fingerprints; an empty asset list queues nothing (fail-closed:
// no surface, no spray). alreadyRun keys are
// "asset|hunter|matcher"; legacy "asset|hunter" counts as run
// for every matcher (conservative). For new-endpoint /
// new-param-class, injection hunters queue only when their
// param-class predicate matches a classified asset; auth/authz/
// js-api hunters queue only for their endpoint shapes.
func FeedbackQueue(event string, assetKeys []string, alreadyRun map[string]bool, depth, cap int) (queued []string, distinctAssets, dropped int) {
	if depth < 0 || depth > 3 {
		return nil, 0, len(assetKeys)
	}
	if cap <= 0 {
		cap = 256
	}
	seen := map[string]bool{}
	classes := map[string]bool{}
	for _, k := range assetKeys {
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		distinctAssets++
		for _, class := range ClassifyParamClasses(k) {
			classes[class] = true
		}
	}
	if distinctAssets == 0 {
		return nil, 0, 0
	}
	contracts, _ := HunterContracts()
	for _, c := range contracts {
		match := false
		switch event {
		case "new-endpoint", "new-param-class":
			if c.Family == FamInject {
				for class := range classes {
					if ParamClassMatches(c, class) {
						match = true
					}
				}
			} else {
				for _, cons := range c.Consumes {
					switch cons {
					case "Endpoint:login/oauth/reset":
						match = match || classes["auth"] || classes["redirect"]
					case "Endpoint:object-id":
						match = match || classes["object-id"] || classes["graphql"]
					case "Endpoint:js/api":
						match = match || classes["js-api"] || classes["graphql"]
					}
				}
			}
		case "new-host", "new-tech":
			for _, cons := range c.Consumes {
				if cons == "Host" || cons == "Tech" || cons == "Service" {
					match = true
				}
			}
		case "new-secret":
			match = c.Family == FamJSAPI
		case "candidate-evidenced":
			match = c.Family == FamValidate
		case "position-granted", "session-acquired":
			for _, cons := range c.Consumes {
				if cons == "SessionPair" || cons == "Endpoint:object-id" {
					match = true
				}
			}
		default:
			match = false // unknown event queues nothing
		}
		if !match {
			continue
		}
		fresh := 0
		for k := range seen {
			if alreadyRun[k+"|"+c.ID+"|"+event] || alreadyRun[k+"|"+c.ID] {
				dropped++
			} else {
				fresh++
			}
		}
		if fresh == 0 {
			continue
		}
		if len(queued) >= cap {
			dropped++
			continue
		}
		queued = append(queued, c.ID)
	}
	sort.Strings(queued)
	return queued, distinctAssets, dropped
}

// RenderChainPlan renders chain viz lines with counts per arrow
// (TUI chain screen + CLI share this grammar).
func RenderChainPlan(plans []ChainPlan) []string {
	lines := []string{"chains: entry -[assets]-> hop(hunter) -> impact [score/blocked]"}
	for _, p := range plans {
		state := fmt.Sprintf("score %d", p.Score)
		if len(p.Blocked) > 0 {
			state = "BLOCKED:" + strings.Join(p.Blocked, ",")
		}
		lines = append(lines, fmt.Sprintf("%s %s [%s]", p.Chain.ID, strings.Join(p.Arrows, " "), state))
	}
	return lines
}
