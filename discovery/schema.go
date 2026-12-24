package discovery

// schema.go — schema-first API discovery (next-wave lane B,
// 18 Dec 2026). OpenAPI/Swagger and GraphQL introspection are
// parsed into typed operations (core/schema), every param is
// param-class routed (core/paramroute), and operations land in
// the inventory as method-correct, role-tagged endpoints.
//
// Auth posture (own-account only): SchemaOptions carries ONE
// own test account's headers + role (test-a/test-b). Headers
// are sent only to in-scope hosts, redirects are never followed
// with auth attached (a same-host redirect is re-fetched once
// explicitly; a cross-host redirect drops the auth fetch), and
// header values are never logged or stored — only the role tag
// lands in the inventory (Source/AuthRoles). GraphQL
// introspection additionally needs Approved (the existing
// --approve graphql gate); without it the GraphQL arm records
// skipped, never silently probes.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/paramroute"
	"shikari/core/schema"
	"shikari/core/sessions"
)

// SchemaOptions configures one schema-discovery pass.
type SchemaOptions struct {
	// Role is the own-account role tag ("test-a"/"test-b"/"").
	// Empty = unauthenticated pass.
	Role string
	// Headers are the own account's auth headers (Cookie /
	// Authorization / CSRF). Secret: never logged/stored.
	// When Session is set, headers are recomputed per crawl
	// base (AuthHeadersForSession) and this static map is
	// only the first-base view.
	Headers map[string]string
	// Session is the own test account behind Headers. When
	// set, auth is bound per base host: a base the session
	// was not captured for gets NO auth headers and NO role
	// tag (anon pass for that base), so a host-only cookie
	// or Bearer never rides to a sibling subdomain.
	Session *sessions.Session
	// Approved gates GraphQL introspection (--approve graphql).
	Approved bool
	// GraphQLPaths overrides the candidate GraphQL paths.
	GraphQLPaths []string
}

// SchemaResult is the honest denominator of one pass: distinct
// operations/params, endpoints actually added vs merged.
type SchemaResult struct {
	SpecsFound      int                `json:"specs_found"`
	GraphQLFound    int                `json:"graphql_found"`
	Operations      int                `json:"operations"`
	DistinctParams  int                `json:"distinct_params"`
	SecretExcluded  int                `json:"secret_excluded"`
	EndpointsAdded  int                `json:"endpoints_added"`
	EndpointsMerged int                `json:"endpoints_merged"`
	ByClass         map[string]int     `json:"by_class,omitempty"`
	Role            string             `json:"role,omitempty"`
	Notes           []string           `json:"notes,omitempty"`
	Ops             []schema.Operation `json:"-"`
}

// AuthHeadersForSession builds schema/crawl auth headers for
// one own session against one URL: cookie header domain/path
// filtered for that URL (HeaderForURL), plus captured Bearer/
// CSRF headers. Returns nil when the URL host is out of scope
// or the session target binding mismatches — auth material
// never rides to a host it was not captured for.
func AuthHeadersForSession(sess sessions.Session, s *core.Scope, rawURL string) map[string]string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || s == nil || !s.HostAllowed(u.Hostname()) {
		return nil
	}
	if sess.Target != "" && !strings.EqualFold(sess.Target, u.Hostname()) &&
		!strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(sess.Target)) {
		return nil
	}
	headers := map[string]string{}
	if cookie := sess.HeaderForURL(rawURL); cookie != "" {
		headers["Cookie"] = cookie
	}
	for name, value := range sess.Headers {
		if value != "" {
			headers[name] = value
		}
	}
	if len(headers) == 0 {
		return nil
	}
	return headers
}

// SchemaOptionsForSession is the own-account constructor:
// refuses (ok=false) when the session is expired, has no
// auth material usable on any crawl base, or its target
// binding mismatches every base. Callers that requested auth
// must treat ok=false as an error, never an anonymous
// fallback. The returned options carry the session so
// RunSchemaDiscovery can bind auth per base host.
func SchemaOptionsForSession(sess sessions.Session, s *core.Scope, approved bool) (SchemaOptions, bool) {
	if s == nil || sess.Role == "" || sess.Expired() {
		return SchemaOptions{}, false
	}
	for _, base := range s.CrawlBases() {
		if headers := AuthHeadersForSession(sess, s, base); headers != nil {
			sessCopy := sess
			return SchemaOptions{
				Role: sess.Role, Headers: headers,
				Approved: approved, Session: &sessCopy,
			}, true
		}
	}
	return SchemaOptions{}, false
}

// schemaOptionsForBase binds one pass's options to one crawl
// base. With a session set, auth headers are recomputed for
// that base host; a base with no usable auth material drops
// to an anonymous, untagged pass for that base only (the
// second return reports the drop so the caller can note it).
func schemaOptionsForBase(opts SchemaOptions, s *core.Scope, base string) (SchemaOptions, bool) {
	if opts.Session == nil {
		return opts, false
	}
	headers := AuthHeadersForSession(*opts.Session, s, base)
	if headers == nil {
		opts.Role = ""
		opts.Headers = nil
		return opts, true
	}
	opts.Headers = headers
	return opts, false
}

var graphQLCandidatePaths = []string{
	"/graphql", "/api/graphql", "/graphql/v1", "/api/v1/graphql",
	"/query", "/api/query",
}

// RunSchemaDiscovery runs OpenAPI + (approved) GraphQL schema
// discovery over the scope crawl bases and merges operations
// into inv. It is the schema-first replacement for substring
// spec guessing; RunOpenAPI delegates here.
func RunSchemaDiscovery(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory, opts SchemaOptions) SchemaResult {
	res := SchemaResult{Role: opts.Role, ByClass: map[string]int{}}
	type roleOp struct {
		op   schema.Operation
		role string
	}
	var allOps []roleOp
	withheld := map[string]bool{}

	for _, b := range s.CrawlBases() {
		base := strings.TrimSuffix(b, "/")
		baseOpts, dropped := schemaOptionsForBase(opts, s, base)
		if dropped {
			if u, err := url.Parse(base); err == nil && !withheld[u.Hostname()] {
				withheld[u.Hostname()] = true
				res.Notes = append(res.Notes, fmt.Sprintf("schema auth withheld on %s: session binding/domain mismatch (anonymous pass, no role tag)", u.Hostname()))
			}
		}
		for _, sp := range openAPISpecPaths {
			body, status := fetchSchemaBody(c, s, base+sp, baseOpts)
			if status != 200 || !strings.Contains(body, "paths") {
				continue
			}
			ops := schema.ParseOpenAPI(body)
			if len(ops) == 0 {
				// YAML/text spec: path-level fallback, honestly
				// labelled, GET assumed only for inventory.
				for _, p := range ExtractOpenAPIPaths(body) {
					ops = append(ops, schema.Operation{
						Protocol: "rest", Method: "GET", Path: p.Path,
						Source: "yaml-fallback",
					})
				}
			}
			if len(ops) == 0 {
				continue
			}
			res.SpecsFound++
			for _, op := range ops {
				allOps = append(allOps, roleOp{op: op, role: baseOpts.Role})
			}
			// One real spec per base is enough; sibling paths
			// usually alias the same document and would double
			// the denominator.
			break
		}

		if !baseOpts.Approved {
			continue
		}
		paths := baseOpts.GraphQLPaths
		if len(paths) == 0 {
			paths = graphQLCandidatePaths
		}
		for _, gp := range paths {
			ops, status := fetchGraphQLSchema(c, s, base+gp, baseOpts)
			if status == 200 && len(ops) > 0 {
				res.GraphQLFound++
				for _, op := range ops {
					allOps = append(allOps, roleOp{op: op, role: baseOpts.Role})
				}
				break // one GraphQL endpoint per base
			}
		}
	}
	if !opts.Approved {
		res.Notes = append(res.Notes, "graphql introspection skipped: needs --approve graphql")
	}

	// Distinct operations only (same op from two spec aliases
	// counts once in the denominator). The same op seen anon
	// and as a role still merges its role tag into the one
	// inventory row, so dedup is per (op, role) for merging
	// and per op for the denominator.
	seen := map[string]bool{}
	seenOp := map[string]bool{}
	for _, ro := range allOps {
		if !seenOp[ro.op.Key()] {
			seenOp[ro.op.Key()] = true
			res.Ops = append(res.Ops, ro.op)
		}
		if seen[ro.op.Key()+"|"+ro.role] {
			continue
		}
		seen[ro.op.Key()+"|"+ro.role] = true
		added := addSchemaOperation(inv, s, ro.op, ro.role)
		if added {
			res.EndpointsAdded++
		} else {
			res.EndpointsMerged++
		}
	}
	sum := schema.Summarize(res.Ops)
	res.Operations = sum.Operations
	res.DistinctParams = sum.DistinctParams
	res.SecretExcluded = sum.SecretExcluded
	res.ByClass = sum.ByClass

	if bus != nil {
		bus.Publish(core.Event{Kind: "discovery.schema",
			Summary: fmt.Sprintf("schema: %d spec(s), %d graphql, %d distinct operation(s), %d distinct routed param(s), %d endpoint(s) added, %d merged (role=%s)",
				res.SpecsFound, res.GraphQLFound, res.Operations, res.DistinctParams,
				res.EndpointsAdded, res.EndpointsMerged, roleOrAnon(opts.Role))})
	}
	return res
}

func roleOrAnon(role string) string {
	if role == "" {
		return "anon"
	}
	return role
}

// fetchSchemaBody GETs one spec URL (4 MiB cap: real specs
// exceed the 64 KiB evidence cap and truncated JSON parses as
// "no spec"). Auth headers ride only in-scope; redirects are
// not auto-followed with auth — one explicit same-host hop.
func fetchSchemaBody(c *core.Client, s *core.Scope, rawURL string, opts SchemaOptions) (string, int) {
	res, err := c.GetFullNoRedirectWithHeaders(rawURL, opts.Headers)
	if err != nil || res == nil {
		return "", 0
	}
	if res.Status >= 300 && res.Status < 400 {
		loc := res.Headers.Get("Location")
		next := resolve(rawURL, loc)
		u, perr := url.Parse(next)
		cur, _ := url.Parse(rawURL)
		if perr != nil || u.Hostname() == "" || !s.HostAllowed(u.Hostname()) ||
			!strings.EqualFold(u.Hostname(), cur.Hostname()) {
			return "", res.Status // cross-host: auth never follows
		}
		res, err = c.GetFullNoRedirectWithHeaders(next, opts.Headers)
		if err != nil || res == nil {
			return "", 0
		}
	}
	return res.Body, res.Status
}

// fetchGraphQLSchema POSTs the bounded introspection query.
// The POST is read-only schema discovery, engine-approved only
// when the caller passed Approved (--approve graphql); scope
// guard + rate limiter still apply inside the client.
func fetchGraphQLSchema(c *core.Client, s *core.Scope, rawURL string, opts SchemaOptions) ([]schema.Operation, int) {
	payload, _ := json.Marshal(map[string]string{"query": schema.IntrospectionQuery})
	headers := map[string]string{"Content-Type": "application/json"}
	for k, v := range opts.Headers {
		headers[k] = v
	}
	res, err := c.PostJSONFullWithHeaders(rawURL, payload, headers, true)
	if err != nil || res == nil {
		return nil, 0
	}
	if res.Status != 200 {
		return nil, res.Status
	}
	return schema.ParseGraphQLIntrospection(res.Body), res.Status
}

// addSchemaOperation merges one operation into the inventory:
// method-correct row, query+path params as injectable points,
// body fields as JSONFields, security -> Auth, role tagged.
// Returns true when a new row was added.
func addSchemaOperation(inv *Inventory, s *core.Scope, op schema.Operation, role string) bool {
	base := ""
	if bases := s.CrawlBases(); len(bases) > 0 {
		base = strings.TrimSuffix(bases[0], "/")
	}
	if base == "" {
		return false
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || !s.HostAllowed(u.Hostname()) {
		return false
	}
	path := op.Path
	method := strings.ToUpper(op.Method)
	proto := "rest"
	if op.Protocol == "graphql" {
		proto = "graphql"
		path = "/graphql"
		method = "POST"
	}
	var params, jsonFields []string
	for _, p := range op.Params {
		switch p.In {
		case "query", "path":
			params = append(params, p.Name)
		case "body":
			jsonFields = append(jsonFields, p.Name)
		}
	}
	source := op.Source
	if role != "" {
		source = op.Source + ":" + role
	}
	for i := range inv.Endpoints {
		ep := &inv.Endpoints[i]
		if endpointHost(*ep) == strings.ToLower(u.Hostname()) && ep.Method == method && ep.Path == path {
			ep.Params = MergeParams(ep.Params, params)
			ep.JSONFields = MergeParams(ep.JSONFields, jsonFields)
			ep.Sources = mergeStrs(ep.Sources, source)
			if len(op.Security) > 0 {
				ep.Auth = true
			}
			if role != "" {
				ep.AuthRoles = mergeStrs(ep.AuthRoles, role)
			}
			if ep.Operation == "" {
				ep.Operation = op.ID
			}
			return false
		}
	}
	full := base + path
	ep := Endpoint{
		Subdomain: u.Hostname(), Method: method, Path: path, URL: full,
		Params: params, JSONFields: jsonFields,
		Auth: len(op.Security) > 0, Source: source, Sources: []string{source},
		FirstSeen: "schema", Protocol: proto, Kind: EndpointKind(path, proto),
		Operation: op.ID,
	}
	if role != "" {
		ep.AuthRoles = []string{role}
	}
	inv.Endpoints = append(inv.Endpoints, ep)
	return true
}

// RouteInventoryParams routes every inventory endpoint's params
// (query + JSON fields + form inputs) through paramroute:
// distinct (endpoint,param) denominator + class counts. This is
// the coverage denominator hunt routing should report, instead
// of raw endpoint rows.
func RouteInventoryParams(inv Inventory) (items []schema.HuntItem, byClass map[string]int) {
	byClass = map[string]int{}
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" {
			continue
		}
		names := append(append([]string{}, ep.Params...), ep.JSONFields...)
		for _, f := range ep.Forms {
			names = append(names, f.Inputs...)
		}
		for _, r := range paramroute.RouteParams(names, ep.Path) {
			key := ep.Method + " " + ep.Path + "|" + r.Name
			if seen[key] || r.Class == paramroute.ClassSecret {
				continue
			}
			seen[key] = true
			items = append(items, schema.HuntItem{
				Operation: ep.Method + " " + ep.Path, Param: r.Name, Route: r,
			})
			byClass[string(r.Class)]++
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].Route.Budget > items[j].Route.Budget
	})
	return items, byClass
}

// DiffRoleSurface diffs two roles' endpoint key sets
// ("METHOD host/path?param-names"): onlyA is the IDOR/BOLA
// seed surface (visible to A, not B), both is shared surface.
// Param VALUES never enter keys — names only.
func DiffRoleSurface(a, b []string) (onlyA, onlyB, both []string) {
	setA, setB := map[string]bool{}, map[string]bool{}
	for _, k := range a {
		setA[k] = true
	}
	for _, k := range b {
		setB[k] = true
	}
	for k := range setA {
		if setB[k] {
			both = append(both, k)
		} else {
			onlyA = append(onlyA, k)
		}
	}
	for k := range setB {
		if !setA[k] {
			onlyB = append(onlyB, k)
		}
	}
	sort.Strings(onlyA)
	sort.Strings(onlyB)
	sort.Strings(both)
	return onlyA, onlyB, both
}

// InventoryRoleKeys renders inventory rows seen by one role as
// diff keys (method + host + path + sorted param names).
func InventoryRoleKeys(inv Inventory, role string) []string {
	var out []string
	for _, ep := range inv.Endpoints {
		seen := role == ""
		for _, r := range ep.AuthRoles {
			if r == role {
				seen = true
			}
		}
		if !seen {
			continue
		}
		names := append(append([]string{}, ep.Params...), ep.JSONFields...)
		sort.Strings(names)
		out = append(out, ep.Method+" "+ep.Subdomain+ep.Path+"?"+strings.Join(names, ","))
	}
	sort.Strings(out)
	return out
}
