package discovery

// Endpoint profile, offline charan (NEXT126, advanced-approach
// design 2 priority 1, 28 Dec 2026).
//
// Param ka class tha, endpoint ka profile nahi tha: hypothesis
// wajah sirf paramroute class bolti thi, ladder signal-blind
// sample chalata tha. Profile woh khana hai -- ek andaza-record
// per non-static endpoint, har record provenance + confidence ke
// saath, kabhi finding nahi, kabhi report headline me sach
// bankar nahi.
//
// Ye wave sirf charan A (offline) hai: inventory + schema signal
// se, koi naya request nahi. Live enrichment (charan B: baseline
// shape, reflection context, error oracle, auth boundary) named
// baki hai -- Stage="offline", LiveEnriched=false har row par,
// auth-state offline me anon-ok kabhi daava nahi hota (bina
// live baseline ke woh jhooth hoga): Auth bool true =>
// auth-required, warna auth-unknown wajah ke saath.
//
// Seema design se band: observed value profile me kabhi nahi
// (sirf param naam + route verdict + shape-hint naam se), cookie/
// header value kabhi nahi (role naam hi), secret param note hota
// hai spray route kabhi nahi (paramroute budget 0 waisa hi).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/paramroute"
)

// ParamProfile is one parameter's offline record: paramroute ka
// poora verdict sama hua, object/sensitivity hint naam se.
type ParamProfile struct {
	Name            string           `json:"name"`
	Location        string           `json:"location"`   // query|path|body-json|body-form
	ParamKind       string           `json:"param_kind"` // cell-ledger vocabulary: query|post-json|post-form|path
	Route           paramroute.Route `json:"route"`
	ValueShape      string           `json:"value_shape,omitempty"` // uuid|integer|decimal|email|date|url|path|file|text (shape hi, value kabhi nahi)
	SchemaType      string           `json:"schema_type,omitempty"` // schema se string|integer|number|boolean|file|ID jab mile
	ObjectTypeHint  string           `json:"object_type_hint,omitempty"`
	SensitivityHint string           `json:"sensitivity_hint,omitempty"` // financial|identity|credential-adjacent|none
}

// ReflectionPoint is one param ka live reflection context
// (NEXT132 charan B): script|event-handler|attr-quoted|
// attr-unquoted|href-src|html-text|style|comment|json-value|header.
type ReflectionPoint struct {
	Param   string `json:"param"`
	Context string `json:"context"`
}

// EndpointProfile is one endpoint's offline andaza-record.
type EndpointProfile struct {
	EndpointKey   string         `json:"endpoint_key"` // METHOD host path-template
	Method        string         `json:"method"`
	Host          string         `json:"host,omitempty"`
	PathTemplate  string         `json:"path_template"`
	Kind          string         `json:"kind"` // route|api (static profile banta hi nahi)
	Protocol      string         `json:"protocol,omitempty"`
	Operation     string         `json:"operation,omitempty"`
	Sources       []string       `json:"sources,omitempty"`
	AuthState     string         `json:"auth_state"` // anon-ok|auth-required|auth-unknown|mixed (chaar-state; offline sirf required/unknown)
	AuthRoles     []string       `json:"auth_roles,omitempty"`
	AuthBoundary  []string       `json:"auth_boundary_evidence,omitempty"` // role status+shape-hash, value/cookie kabhi nahi
	StateVerb     string         `json:"state_verb_hint,omitempty"`
	StateChanging string         `json:"state_changing"` // yes|no|unknown
	MethodSet     []string       `json:"method_set,omitempty"`
	Params        []ParamProfile `json:"params,omitempty"`
	// GraphQLFields (NEXT144): endpoint row wali field list
	// ka copy, sorted -- profile mirror, naya endpoint nahi.
	GraphQLFields []GraphQLField `json:"graphql_fields,omitempty"`
	// Live enrichment (charan B, NEXT132): maujooda probe
	// observation se hi, alag request 0. Content kabhi nahi --
	// shape fingerprint + key naam + length bucket hi.
	StatusSet        []int             `json:"status_set,omitempty"`
	ContentType      string            `json:"content_type,omitempty"` // json|html|xml|text|redirect
	ShapeFingerprint string            `json:"shape_fingerprint,omitempty"`
	ShapeKeys        []string          `json:"shape_keys,omitempty"`
	LengthBucket     string            `json:"length_bucket,omitempty"` // small|medium|large
	ReflectionPoints []ReflectionPoint `json:"reflection_points,omitempty"`
	ErrorShape       string            `json:"error_shape,omitempty"` // json-error-code|html-error-page|stack-trace-hint|generic-500|validation-message
	OracleType       string            `json:"oracle_type,omitempty"` // verbose-db|verbose-framework|validation-specific|generic|silent|waf-fronted
	DBMSHint         string            `json:"dbms_hint,omitempty"`
	FrameworkHint    string            `json:"framework_hint,omitempty"`
	FilterBehaviour  string            `json:"filter_behaviour,omitempty"` // quote-blocked|keyword-blocked|angle-blocked|length-capped|encoding-stripped|none-observed|waf-block
	SecurityHeaders  []string          `json:"security_headers_present,omitempty"`
	CacheHeaders     []string          `json:"cache_headers,omitempty"`
	TechHints        []string          `json:"tech_hints,omitempty"`
	Stage            string            `json:"stage"` // offline (charan A) | live (charan B enriched)
	LiveEnriched     bool              `json:"live_enriched"`
	EnrichmentNote   string            `json:"enrichment_note"`
	Confidence       string            `json:"confidence"` // high|medium|low
	Provenance       []string          `json:"provenance"`
	TS               string            `json:"ts"`
	PrevHash         string            `json:"prev_hash,omitempty"`
	RecordHash       string            `json:"record_hash,omitempty"`
}

// ProfileSummary is the distinct-profile headline hisaab. Sum
// judna chahiye: Profiles = AuthRequired + AuthUnknown, aur
// Total = Profiles + StaticSkipped.
type ProfileSummary struct {
	Total           int
	Profiles        int
	StaticSkipped   int
	AuthRequired    int
	AuthUnknown     int
	AnonOK          int // NEXT132 chaar-state
	Mixed           int
	LiveEnriched    int
	OracleCounts    map[string]int
	StateChanging   int
	Params          int
	SecretParams    int
	EmptyProvenance int
}

var stateVerbs = []string{"create", "update", "delete", "pay", "confirm", "cancel", "approve", "export", "download", "login", "reset", "verify", "upload", "transfer", "checkout", "refund"}

var objectHints = []string{"order", "user", "invoice", "document", "account", "payment", "transaction", "ticket", "profile", "cart", "booking", "chat", "message", "file", "project", "team", "org", "customer", "product", "post", "comment"}

// BuildProfiles builds offline profiles from the inventory.
// Deterministic: inventory order, params sorted per location,
// duplicate endpoint keys folded (pehla jeeta, sources/roles
// union). Static rows named-skip gin-ti me, profile nahi.
func BuildProfiles(inv Inventory) ([]EndpointProfile, ProfileSummary) {
	var sum ProfileSummary
	sum.Total = len(inv.Endpoints)
	byKey := map[string]int{}
	var out []EndpointProfile
	now := time.Now().Format(time.RFC3339)
	for _, ep := range inv.Endpoints {
		kind := ep.Kind
		if kind == "" {
			kind = EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "static" {
			sum.StaticSkipped++
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		methodNormalized := false
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			// Kharab inventory row (twin seed me method=path
			// mila): unknown method ko GET mano, provenance
			// me named -- kharab pehchan profile key me nahi.
			method = "GET"
			methodNormalized = true
		}
		path := ep.Path
		host := ep.Subdomain
		if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
			host = u.Host
			if path == "" {
				path = u.Path
			}
		}
		if path == "" {
			path = "/"
		}
		template := pathTemplate(path)
		key := method + " " + host + " " + template
		if idx, dup := byKey[key]; dup {
			out[idx].Sources = unionSorted(out[idx].Sources, ep.Sources)
			out[idx].AuthRoles = unionSorted(out[idx].AuthRoles, ep.AuthRoles)
			// NEXT144 fold union: GraphQLFields bhi union
			// (aaj sirf Sources/AuthRoles hota tha).
			if len(ep.GraphQLFields) > 0 {
				merged, _ := MergeGraphQLFields(out[idx].GraphQLFields, ep.GraphQLFields)
				out[idx].GraphQLFields = merged
			}
			if ep.Auth {
				out[idx].AuthState = "auth-required"
			}
			continue
		}
		p := EndpointProfile{
			EndpointKey: key, Method: method, Host: host,
			PathTemplate: template, Kind: kind, Protocol: ep.Protocol,
			Operation: ep.Operation, Sources: unionSorted(nil, ep.Sources),
			AuthRoles: unionSorted(nil, ep.AuthRoles),
			Stage:     "offline", LiveEnriched: false,
			EnrichmentNote: "offline charan: live enrichment maujooda probe observation se hunt-end par (charan B NEXT132); observation na mile to offline hi rahega, andaza sach nahi",
			MethodSet:      []string{method},
			TS:             now,
		}
		prov := []string{"inventory"}
		if methodNormalized {
			prov = append(prov, "method-normalized-unknown-to-get")
		}
		if ep.Operation != "" {
			prov = append(prov, "schema-operation")
		}
		if len(ep.AuthRoles) > 0 {
			prov = append(prov, "auth-roles-seen")
		}
		if ep.Auth {
			p.AuthState = "auth-required"
			prov = append(prov, "inventory-auth-flag")
		} else {
			p.AuthState = "auth-unknown"
			prov = append(prov, "no-live-baseline-offline")
		}
		p.StateVerb = stateVerbHint(template, ep.Operation)
		p.Params = paramProfiles(ep, template)
		if len(ep.GraphQLFields) > 0 {
			merged, _ := MergeGraphQLFields(nil, ep.GraphQLFields)
			p.GraphQLFields = merged
			prov = append(prov, "graphql-fields-preserved")
		}
		p.StateChanging = stateChangingVerdict(method, p.StateVerb, p.Params)
		p.Provenance = prov
		p.Confidence = "medium"
		if ep.Operation != "" && len(p.Params) > 0 {
			p.Confidence = "high"
		} else if len(p.Params) == 0 && ep.Operation == "" {
			p.Confidence = "low"
		}
		byKey[key] = len(out)
		out = append(out, p)
	}
	for _, p := range out {
		sum.Profiles++
		switch p.AuthState {
		case "auth-required":
			sum.AuthRequired++
		case "anon-ok":
			sum.AnonOK++
		case "mixed":
			sum.Mixed++
		default:
			sum.AuthUnknown++
		}
		if p.LiveEnriched {
			sum.LiveEnriched++
		}
		if p.OracleType != "" {
			if sum.OracleCounts == nil {
				sum.OracleCounts = map[string]int{}
			}
			sum.OracleCounts[p.OracleType]++
		}
		if p.StateChanging == "yes" {
			sum.StateChanging++
		}
		if len(p.Provenance) == 0 {
			sum.EmptyProvenance++
		}
		for _, pp := range p.Params {
			sum.Params++
			if pp.Route.Class == paramroute.ClassSecret {
				sum.SecretParams++
			}
		}
	}
	return out, sum
}

func paramProfiles(ep Endpoint, template string) []ParamProfile {
	type loc struct{ name, location, kind string }
	seen := map[string]bool{}
	var locs []loc
	add := func(names []string, location, kind string) {
		sorted := append([]string{}, names...)
		sort.Strings(sorted)
		for _, n := range sorted {
			n = strings.TrimSpace(n)
			if n == "" || seen[location+"\x00"+n] {
				continue
			}
			seen[location+"\x00"+n] = true
			locs = append(locs, loc{n, location, kind})
		}
	}
	add(ep.Params, "query", "query")
	add(ep.JSONFields, "body-json", "post-json")
	for _, f := range ep.Forms {
		if strings.EqualFold(f.Method, "POST") {
			add(f.Inputs, "body-form", "post-form")
		} else {
			add(f.Inputs, "query", "query")
		}
	}
	// Path template params {id} bhi surface point hain.
	for _, seg := range strings.Split(template, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			add([]string{strings.Trim(seg, "{}")}, "path", "path")
		}
	}
	// NEXT132 value_shape: inventory URL ke query value + path
	// segment se shape hi (value retain kabhi nahi), schema_type
	// ParamTypes se jab schema discovery ne diya ho.
	queryVals := map[string]string{}
	pathVals := []string{}
	if u, err := url.Parse(ep.URL); err == nil {
		for k, vs := range u.Query() {
			if len(vs) > 0 {
				queryVals[k] = vs[0]
			}
		}
		for _, seg := range strings.Split(u.Path, "/") {
			if isIDSegment(seg) {
				pathVals = append(pathVals, seg)
			}
		}
	}
	var out []ParamProfile
	for _, l := range locs {
		observed := queryVals[l.name]
		if l.location == "path" && len(pathVals) > 0 {
			observed = pathVals[0]
			pathVals = pathVals[1:]
		}
		schemaType := ep.ParamTypes[l.name]
		route := paramroute.Classify(paramroute.Input{Name: l.name, Value: observed, Location: l.location, Path: template, Type: schemaType})
		pp := ParamProfile{Name: l.name, Location: l.location, ParamKind: l.kind, Route: route,
			ValueShape: paramroute.ValueShape(observed), SchemaType: schemaType}
		pp.ObjectTypeHint = objectTypeHint(l.name, template)
		pp.SensitivityHint = sensitivityHint(l.name, route)
		out = append(out, pp)
	}
	// NEXT144 graphql-arg arm: har field arg ka ParamProfile
	// Name field.arg, Location graphql-arg, SchemaType arg
	// type, Route paramroute Classify (Name=arg, Location
	// graphql-arg, Type=arg type). ParamKind graphql-arg
	// named (cell vocabulary NEXT140 adapter badlega).
	for _, f := range ep.GraphQLFields {
		for _, a := range f.Args {
			name := f.Name + "." + a.Name
			if seen["graphql-arg\x00"+name] {
				continue
			}
			seen["graphql-arg\x00"+name] = true
			route := paramroute.Classify(paramroute.Input{Name: a.Name, Location: "graphql-arg", Path: template, Type: a.Type})
			pp := ParamProfile{Name: name, Location: "graphql-arg", ParamKind: "graphql-arg", Route: route, SchemaType: a.Type}
			pp.ObjectTypeHint = objectTypeHint(a.Name, template)
			pp.SensitivityHint = sensitivityHint(a.Name, route)
			out = append(out, pp)
		}
	}
	return out
}

func pathTemplate(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" || strings.HasPrefix(s, "{") {
			continue
		}
		if isIDSegment(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func isIDSegment(s string) bool {
	if len(s) >= 32 { // uuid/hex-ish
		hexish := true
		for _, r := range s {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '-') {
				hexish = false
				break
			}
		}
		if hexish {
			return true
		}
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}

func stateVerbHint(template, operation string) string {
	toks := paramroute.Tokens(strings.ReplaceAll(template, "/", " ") + " " + operation)
	for _, v := range stateVerbs {
		for _, t := range toks {
			if t == v {
				return v
			}
		}
	}
	return ""
}

func stateChangingVerdict(method, verb string, params []ParamProfile) string {
	for _, pp := range params {
		if pp.Route.StateChangingHint {
			return "yes"
		}
	}
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return "yes"
	case "GET", "HEAD", "OPTIONS":
		if verb != "" && verb != "download" && verb != "export" {
			return "unknown" // GET par state verb: andaza, daava nahi
		}
		return "no"
	}
	return "unknown"
}

func objectTypeHint(name, template string) string {
	toks := paramroute.Tokens(name + " " + strings.ReplaceAll(template, "/", " "))
	for _, h := range objectHints {
		for _, t := range toks {
			if t == h {
				return h
			}
		}
	}
	return ""
}

func sensitivityHint(name string, route paramroute.Route) string {
	if route.Class == paramroute.ClassSecret {
		return "credential-adjacent"
	}
	toks := paramroute.Tokens(name)
	has := func(wants ...string) bool {
		for _, t := range toks {
			for _, w := range wants {
				if t == w {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has("amount", "balance", "price", "total", "payment", "salary", "fee"):
		return "financial"
	case has("email", "phone", "name", "address", "dob", "ssn", "aadhaar", "pan"):
		return "identity"
	case has("token", "password", "secret", "otp", "pin"):
		return "credential-adjacent"
	}
	return "none"
}

func unionSorted(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// WriteProfiles appends profiles hash-chained to
// runDir/profiles.jsonl (cell-ledger wala pattern). Supersede
// fold se hota hai, purani row journal me rehti hai.
func WriteProfiles(runDir string, profiles []EndpointProfile) (int, error) {
	if strings.TrimSpace(runDir) == "" {
		return 0, fmt.Errorf("profiles: empty run dir")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return 0, err
	}
	path := filepath.Join(runDir, "profiles.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	prev := core.LastChainHash(path)
	n := 0
	for _, p := range profiles {
		if len(p.Provenance) == 0 || p.EndpointKey == "" {
			return n, fmt.Errorf("profiles: provenance/endpoint-key khaali row refused (%q)", p.EndpointKey)
		}
		p.PrevHash, p.RecordHash = prev, ""
		prev = core.WriteChainedJSONL(f, p, prev)
		n++
	}
	return n, nil
}

// ReadProfiles parses profiles.jsonl + chain verify. Missing
// file = named gap, error nahi (purana run dir valid rahe).
func ReadProfiles(runDir string) (records []EndpointProfile, verify core.ChainVerify, corrupt int, err error) {
	path := filepath.Join(runDir, "profiles.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, core.ChainVerify{OK: true}, 0, nil
		}
		return nil, core.ChainVerify{}, 0, err
	}
	records, verify, corrupt = ReadProfilesBytes(data)
	return records, verify, corrupt, nil
}

// ReadProfilesBytes is ReadProfiles over bytes (NEXT139
// epoch slice / bundle regen).
func ReadProfilesBytes(data []byte) (records []EndpointProfile, verify core.ChainVerify, corrupt int) {
	verify = core.VerifyJSONLChainBytes(data, "")
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var p EndpointProfile
		if json.Unmarshal([]byte(line), &p) != nil || p.EndpointKey == "" {
			corrupt++
			continue
		}
		records = append(records, p)
	}
	return records, verify, corrupt
}

// FoldProfiles distinct endpoint hisaab: latest row jeeta.
func FoldProfiles(records []EndpointProfile) []EndpointProfile {
	latest := map[string]EndpointProfile{}
	for _, p := range records {
		latest[p.EndpointKey] = p
	}
	out := make([]EndpointProfile, 0, len(latest))
	for _, p := range latest {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EndpointKey < out[j].EndpointKey })
	return out
}

// SummarizeProfiles folded hisaab (bundle headline).
func SummarizeProfiles(records []EndpointProfile) ProfileSummary {
	folded := FoldProfiles(records)
	var sum ProfileSummary
	sum.Total = len(folded)
	for _, p := range folded {
		sum.Profiles++
		switch p.AuthState {
		case "auth-required":
			sum.AuthRequired++
		case "anon-ok":
			sum.AnonOK++
		case "mixed":
			sum.Mixed++
		default:
			sum.AuthUnknown++
		}
		if p.LiveEnriched {
			sum.LiveEnriched++
		}
		if p.OracleType != "" {
			if sum.OracleCounts == nil {
				sum.OracleCounts = map[string]int{}
			}
			sum.OracleCounts[p.OracleType]++
		}
		if p.StateChanging == "yes" {
			sum.StateChanging++
		}
		if len(p.Provenance) == 0 {
			sum.EmptyProvenance++
		}
		for _, pp := range p.Params {
			sum.Params++
			if pp.Route.Class == paramroute.ClassSecret {
				sum.SecretParams++
			}
		}
	}
	return sum
}

// AssertProfileAccounting fail-closed gate: sum judna, khaali
// provenance 0, offline row live daava kabhi nahi.
func AssertProfileAccounting(records []EndpointProfile) error {
	sum := SummarizeProfiles(records)
	if sum.Profiles != sum.AuthRequired+sum.AuthUnknown+sum.AnonOK+sum.Mixed {
		return fmt.Errorf("profile accounting: %d profiles != %d auth-required + %d auth-unknown + %d anon-ok + %d mixed", sum.Profiles, sum.AuthRequired, sum.AuthUnknown, sum.AnonOK, sum.Mixed)
	}
	if sum.EmptyProvenance > 0 {
		return fmt.Errorf("profile accounting: %d profile bina provenance", sum.EmptyProvenance)
	}
	for _, p := range FoldProfiles(records) {
		if p.Stage == "offline" && p.LiveEnriched {
			return fmt.Errorf("profile accounting: offline row live-enriched daava (%s)", p.EndpointKey)
		}
		if (p.AuthState == "anon-ok" || p.AuthState == "mixed") && !p.LiveEnriched {
			return fmt.Errorf("profile accounting: %s bina live baseline (%s)", p.AuthState, p.EndpointKey)
		}
	}
	return nil
}
