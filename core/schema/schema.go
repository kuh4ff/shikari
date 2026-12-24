// Package schema is SHIKARI's schema-first API surface parser
// (next-wave lane B, 18 Dec 2026): OpenAPI/Swagger documents and
// GraphQL introspection/SDL are parsed into typed operations
// (method, path/field, params with location+type+required,
// request-body fields, security) instead of substring/brute
// guessing. Every operation's params are routed through
// core/paramroute, so the hunt list is param-class ordered with
// an honest distinct denominator.
//
// Parsing is pure and offline: no fetching here. Callers fetch
// only in-scope, own-account surfaces (discovery.RunSchema /
// core/api GraphQL arm) and hand the body in. A spec is a map
// the target published; parsing it sends nothing. Mutations and
// state-changing operations are marked, never auto-probed.
package schema

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"shikari/core/paramroute"
)

// Param is one typed parameter/argument/field of an operation.
type Param struct {
	Name     string           `json:"name"`
	In       string           `json:"in"` // query|path|header|cookie|body|graphql-arg
	Type     string           `json:"type,omitempty"`
	Required bool             `json:"required,omitempty"`
	Route    paramroute.Route `json:"route"`
}

// Operation is one schema-declared operation: a REST
// method+path or a GraphQL query/mutation field.
type Operation struct {
	Protocol string  `json:"protocol"` // rest | graphql
	Method   string  `json:"method"`   // GET/POST/... or QUERY/MUTATION
	Path     string  `json:"path"`     // /api/users/{id} or field name
	ID       string  `json:"operation_id,omitempty"`
	Params   []Param `json:"params,omitempty"`
	// BodyFields are request-body JSON field names (dotted for
	// one nesting level), routed as body params in Params too.
	BodyFields []string `json:"body_fields,omitempty"`
	Security   []string `json:"security,omitempty"` // scheme names; empty = none declared
	Deprecated bool     `json:"deprecated,omitempty"`
	// StateChanging: non-GET REST or GraphQL mutation. Probing
	// needs --approve; schema discovery itself never sends it.
	StateChanging bool   `json:"state_changing,omitempty"`
	Source        string `json:"source"` // openapi|swagger|graphql-introspection|graphql-sdl|yaml-fallback
}

// Key is the distinct-operation identity: protocol+method+path.
func (o Operation) Key() string {
	return o.Protocol + " " + strings.ToUpper(o.Method) + " " + o.Path
}

// HuntItem is one routed param on one operation: the unit of
// schema-first hunt coverage. Distinct = distinct
// (operation, param) pairs.
type HuntItem struct {
	Operation string           `json:"operation"`
	Param     string           `json:"param"`
	In        string           `json:"in"`
	Route     paramroute.Route `json:"route"`
}

// HuntList flattens operations into budget-ordered routed
// params. Secret params are excluded (no spray) and counted
// separately by HuntSummary. Deprecated operations sort last
// within a budget tier (still surface, lower value).
func HuntList(ops []Operation) []HuntItem {
	seen := map[string]bool{}
	var out []HuntItem
	for _, op := range ops {
		for _, p := range op.Params {
			key := op.Key() + "|" + p.In + "|" + p.Name
			if seen[key] || p.Route.Class == paramroute.ClassSecret {
				continue
			}
			seen[key] = true
			out = append(out, HuntItem{Operation: op.Key(), Param: p.Name, In: p.In, Route: p.Route})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Route.Budget != out[j].Route.Budget {
			return out[i].Route.Budget > out[j].Route.Budget
		}
		return out[i].Operation < out[j].Operation
	})
	return out
}

// Summary is the honest schema denominator: distinct operations
// and distinct routed params, never raw rows.
type Summary struct {
	Operations     int            `json:"operations"`
	DistinctParams int            `json:"distinct_params"`
	SecretExcluded int            `json:"secret_excluded"`
	StateChanging  int            `json:"state_changing_ops"`
	ByClass        map[string]int `json:"by_class,omitempty"`
	ByMethod       map[string]int `json:"by_method,omitempty"`
}

func Summarize(ops []Operation) Summary {
	s := Summary{ByClass: map[string]int{}, ByMethod: map[string]int{}}
	seenOp := map[string]bool{}
	seenParam := map[string]bool{}
	for _, op := range ops {
		if !seenOp[op.Key()] {
			seenOp[op.Key()] = true
			s.Operations++
			s.ByMethod[strings.ToUpper(op.Method)]++
			if op.StateChanging {
				s.StateChanging++
			}
		}
		for _, p := range op.Params {
			key := op.Key() + "|" + p.In + "|" + p.Name
			if seenParam[key] {
				continue
			}
			seenParam[key] = true
			if p.Route.Class == paramroute.ClassSecret {
				s.SecretExcluded++
				continue
			}
			s.DistinctParams++
			s.ByClass[string(p.Route.Class)]++
		}
	}
	return s
}

func routeParam(name, in, typ, path string, required bool) Param {
	loc := in
	if in == "graphql-arg" {
		loc = "graphql-arg"
	}
	return Param{
		Name: name, In: in, Type: typ, Required: required,
		Route: paramroute.Classify(paramroute.Input{
			Name: name, Location: loc, Path: path, Type: typ,
		}),
	}
}

// ---------- OpenAPI / Swagger ----------

type oaParam struct {
	Name     string    `json:"name"`
	In       string    `json:"in"`
	Required bool      `json:"required"`
	Ref      string    `json:"$ref"`
	Schema   *oaSchema `json:"schema"`
	Type     string    `json:"type"` // swagger 2.0 inline
}

type oaSchema struct {
	Ref        string               `json:"$ref"`
	Type       string               `json:"type"`
	Format     string               `json:"format"`
	Properties map[string]*oaSchema `json:"properties"`
	Items      *oaSchema            `json:"items"`
	AllOf      []*oaSchema          `json:"allOf"`
	Required   []string             `json:"required"`
}

type oaOperation struct {
	OperationID string    `json:"operationId"`
	Deprecated  bool      `json:"deprecated"`
	Parameters  []oaParam `json:"parameters"`
	RequestBody *struct {
		Ref     string `json:"$ref"`
		Content map[string]struct {
			Schema *oaSchema `json:"schema"`
		} `json:"content"`
	} `json:"requestBody"`
	Security []map[string][]string `json:"security"`
}

type oaDoc struct {
	OpenAPI  string `json:"openapi"`
	Swagger  string `json:"swagger"`
	BasePath string `json:"basePath"`
	Servers  []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components *struct {
		Parameters map[string]oaParam   `json:"parameters"`
		Schemas    map[string]*oaSchema `json:"schemas"`
	} `json:"components"`
	Parameters  map[string]oaParam    `json:"parameters"` // swagger 2.0
	Definitions map[string]*oaSchema  `json:"definitions"`
	Security    []map[string][]string `json:"security"`
}

var httpMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true,
	"options": true, "head": true, "patch": true, "trace": true,
}

// ParseOpenAPI parses an OpenAPI 3 / Swagger 2 JSON document
// into operations. Path-level parameters merge into every
// operation on that path (operation-level wins on name+in),
// $ref parameters/schemas resolve against components/definitions
// (local refs only — a remote $ref is never fetched), request
// bodies contribute routed body fields, and servers[0]/basePath
// prefixes relative paths. Returns nil when the body is not a
// JSON spec with paths (caller may try the YAML fallback).
func ParseOpenAPI(body string) []Operation {
	var doc oaDoc
	if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Paths) == 0 {
		return nil
	}
	source := "openapi"
	if doc.Swagger != "" {
		source = "swagger"
	}
	prefix := doc.BasePath
	if prefix == "" && len(doc.Servers) > 0 {
		prefix = serverPathPrefix(doc.Servers[0].URL)
	}
	globalSec := securityNames(doc.Security)

	var paths []string
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var ops []Operation
	for _, p := range paths {
		item := doc.Paths[p]
		var pathParams []oaParam
		if raw, ok := item["parameters"]; ok {
			_ = json.Unmarshal(raw, &pathParams)
		}
		var methods []string
		for m := range item {
			if httpMethods[strings.ToLower(m)] {
				methods = append(methods, strings.ToLower(m))
			}
		}
		sort.Strings(methods)
		fullPath := joinPath(prefix, p)
		for _, m := range methods {
			var oa oaOperation
			if err := json.Unmarshal(item[m], &oa); err != nil {
				continue
			}
			op := Operation{
				Protocol: "rest", Method: strings.ToUpper(m), Path: fullPath,
				ID: oa.OperationID, Deprecated: oa.Deprecated, Source: source,
				StateChanging: m != "get" && m != "head" && m != "options",
			}
			if oa.Security != nil {
				op.Security = securityNames(oa.Security)
			} else {
				op.Security = globalSec
			}
			// Merge params: path-level first, operation wins.
			merged := map[string]oaParam{}
			var order []string
			for _, prm := range append(append([]oaParam{}, pathParams...), oa.Parameters...) {
				prm = doc.resolveParam(prm)
				if prm.Name == "" || prm.In == "" {
					continue
				}
				key := prm.In + "|" + prm.Name
				if _, ok := merged[key]; !ok {
					order = append(order, key)
				}
				merged[key] = prm
			}
			sort.Strings(order)
			for _, key := range order {
				prm := merged[key]
				typ := prm.Type
				if prm.Schema != nil && prm.Schema.Type != "" {
					typ = prm.Schema.Type
				}
				if prm.In == "body" && prm.Schema != nil {
					// Swagger 2.0 body param: fields, not the
					// wrapper name, are the injectable points.
					for _, f := range doc.schemaFields(prm.Schema, 0) {
						op.BodyFields = append(op.BodyFields, f)
						op.Params = append(op.Params, routeParam(lastField(f), "body", "", fullPath, false))
					}
					continue
				}
				op.Params = append(op.Params, routeParam(prm.Name, prm.In, typ, fullPath, prm.Required))
			}
			if oa.RequestBody != nil {
				for _, ct := range sortedKeys(oa.RequestBody.Content) {
					if !strings.Contains(ct, "json") && !strings.Contains(ct, "form") {
						continue
					}
					sch := oa.RequestBody.Content[ct].Schema
					for _, f := range doc.schemaFields(sch, 0) {
						if !contains(op.BodyFields, f) {
							op.BodyFields = append(op.BodyFields, f)
							op.Params = append(op.Params, routeParam(lastField(f), "body", "", fullPath, false))
						}
					}
				}
			}
			ops = append(ops, op)
		}
	}
	return ops
}

func (d *oaDoc) resolveParam(p oaParam) oaParam {
	if p.Ref == "" {
		return p
	}
	name := refName(p.Ref)
	if d.Components != nil {
		if r, ok := d.Components.Parameters[name]; ok {
			return r
		}
	}
	if r, ok := d.Parameters[name]; ok {
		return r
	}
	return oaParam{} // unresolvable (incl. remote) ref: dropped, never fetched
}

func (d *oaDoc) resolveSchema(s *oaSchema) *oaSchema {
	if s == nil || s.Ref == "" {
		return s
	}
	name := refName(s.Ref)
	if d.Components != nil {
		if r, ok := d.Components.Schemas[name]; ok {
			return r
		}
	}
	if r, ok := d.Definitions[name]; ok {
		return r
	}
	return nil
}

// schemaFields returns property names (one dotted nesting level,
// allOf merged), cycle-bounded by depth.
func (d *oaDoc) schemaFields(s *oaSchema, depth int) []string {
	s = d.resolveSchema(s)
	if s == nil || depth > 3 {
		return nil
	}
	var out []string
	for _, sub := range s.AllOf {
		out = append(out, d.schemaFields(sub, depth+1)...)
	}
	var names []string
	for n := range s.Properties {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, n)
		child := d.resolveSchema(s.Properties[n])
		if child != nil && depth == 0 && len(child.Properties) > 0 {
			for _, sub := range d.schemaFields(child, depth+1) {
				out = append(out, n+"."+sub)
			}
		}
	}
	if s.Items != nil {
		out = append(out, d.schemaFields(s.Items, depth+1)...)
	}
	return dedup(out)
}

func refName(ref string) string {
	if !strings.HasPrefix(ref, "#/") {
		return "" // remote ref: never resolved, never fetched
	}
	parts := strings.Split(ref, "/")
	return parts[len(parts)-1]
}

func serverPathPrefix(raw string) string {
	// Only the path part of a same-origin relative/absolute
	// server URL prefixes paths; a foreign host is the caller's
	// scope decision, not silently adopted here.
	if strings.HasPrefix(raw, "/") {
		return strings.TrimSuffix(raw, "/")
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return strings.TrimSuffix(rest[j:], "/")
		}
	}
	return ""
}

func joinPath(prefix, p string) string {
	if prefix == "" || prefix == "/" {
		return p
	}
	if strings.HasPrefix(p, prefix+"/") || p == prefix {
		return p
	}
	return prefix + p
}

func securityNames(sec []map[string][]string) []string {
	var out []string
	for _, m := range sec {
		for name := range m {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return dedup(out)
}

// ---------- GraphQL ----------

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

// typeString renders a GraphQL type ref: [ID!]! etc.
func (t *gqlTypeRef) typeString() string {
	if t == nil {
		return ""
	}
	switch t.Kind {
	case "NON_NULL":
		return t.OfType.typeString() + "!"
	case "LIST":
		return "[" + t.OfType.typeString() + "]"
	default:
		return t.Name
	}
}

func (t *gqlTypeRef) namedType() string {
	for t != nil && t.Name == "" {
		t = t.OfType
	}
	if t == nil {
		return ""
	}
	return t.Name
}

func (t *gqlTypeRef) required() bool { return t != nil && t.Kind == "NON_NULL" }

// IntrospectionQuery is the schema-first introspection query:
// query/mutation roots with args and types (the old arm asked
// for field names only, so args — the BOLA surface — were
// invisible). Bounded: roots only, no recursive type walk.
const IntrospectionQuery = `query ShikariSchema { __schema { queryType { name fields { name isDeprecated args { name type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } type { kind name ofType { kind name } } } } mutationType { name fields { name isDeprecated args { name type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } type { kind name ofType { kind name } } } } } }`

type gqlField struct {
	Name         string `json:"name"`
	IsDeprecated bool   `json:"isDeprecated"`
	Args         []struct {
		Name string      `json:"name"`
		Type *gqlTypeRef `json:"type"`
	} `json:"args"`
	Type *gqlTypeRef `json:"type"`
}

// ParseGraphQLIntrospection parses an introspection response
// body into query/mutation operations with routed args.
// Returns nil when introspection is disabled/absent (no
// __schema data) — the caller records that honestly.
func ParseGraphQLIntrospection(body string) []Operation {
	var doc struct {
		Data *struct {
			Schema *struct {
				QueryType *struct {
					Fields []gqlField `json:"fields"`
				} `json:"queryType"`
				MutationType *struct {
					Fields []gqlField `json:"fields"`
				} `json:"mutationType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil ||
		doc.Data == nil || doc.Data.Schema == nil {
		return nil
	}
	var ops []Operation
	add := func(method string, fields []gqlField) {
		for _, f := range fields {
			if f.Name == "" || strings.HasPrefix(f.Name, "__") {
				continue
			}
			op := Operation{
				Protocol: "graphql", Method: method, Path: f.Name,
				Deprecated: f.IsDeprecated, Source: "graphql-introspection",
				StateChanging: method == "MUTATION",
			}
			for _, a := range f.Args {
				typ := a.Type.namedType()
				p := routeParam(a.Name, "graphql-arg", typ, "/graphql", a.Type.required())
				p.Type = a.Type.typeString()
				op.Params = append(op.Params, p)
			}
			ops = append(ops, op)
		}
	}
	if doc.Data.Schema.QueryType != nil {
		add("QUERY", doc.Data.Schema.QueryType.Fields)
	}
	if doc.Data.Schema.MutationType != nil {
		add("MUTATION", doc.Data.Schema.MutationType.Fields)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Key() < ops[j].Key() })
	return ops
}

var (
	sdlTypeRe  = regexp.MustCompile(`(?m)^\s*type\s+(Query|Mutation)\s*\{`)
	sdlFieldRe = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([\[\]A-Za-z0-9_!]+)`)
	sdlArgRe   = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([\[\]A-Za-z0-9_!]+)`)
)

// ParseGraphQLSDL parses `type Query { ... }` /
// `type Mutation { ... }` blocks from an SDL document (the
// fallback when introspection is disabled but SDL is published,
// e.g. in a JS bundle or docs page). Brace-matched block
// extraction; directives/defaults are ignored, never executed.
func ParseGraphQLSDL(sdl string) []Operation {
	var ops []Operation
	for _, m := range sdlTypeRe.FindAllStringSubmatchIndex(sdl, -1) {
		kind := sdl[m[2]:m[3]]
		block := braceBlock(sdl, m[1]-1)
		method := "QUERY"
		if kind == "Mutation" {
			method = "MUTATION"
		}
		for _, fm := range sdlFieldRe.FindAllStringSubmatch(block, -1) {
			name := fm[1]
			if name == "type" || strings.HasPrefix(name, "__") {
				continue
			}
			op := Operation{
				Protocol: "graphql", Method: method, Path: name,
				Source: "graphql-sdl", StateChanging: method == "MUTATION",
			}
			for _, am := range sdlArgRe.FindAllStringSubmatch(fm[2], -1) {
				typ := strings.Trim(am[2], "[]!")
				p := routeParam(am[1], "graphql-arg", typ, "/graphql", strings.HasSuffix(am[2], "!"))
				p.Type = am[2]
				op.Params = append(op.Params, p)
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Key() < ops[j].Key() })
	return ops
}

// braceBlock returns the contents inside the brace at openIdx.
func braceBlock(s string, openIdx int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return ""
	}
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		}
	}
	return s[openIdx+1:]
}

func lastField(f string) string {
	if i := strings.LastIndex(f, "."); i >= 0 {
		return f[i+1:]
	}
	return f
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
