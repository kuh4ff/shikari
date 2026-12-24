// OpenAPI/Swagger discovery (plan/88): an API spec is the most
// direct endpoint source a target can publish. Fetch the common
// spec locations, parse the `paths` object, and add every path as
// an endpoint with its query parameters as injectable points.
// JSON specs are parsed properly; a YAML/text spec falls back to
// extracting path-like strings. Only same-host, in-scope URLs are
// added. Runs in the --deep path only (it is a network fetch per
// candidate location).
package discovery

import (
	"encoding/json"
	"regexp"
	"strings"

	"shikari/core"
)

// openAPISpecPaths are the common locations an OpenAPI/Swagger spec
// is published at, in the order to try them.
var openAPISpecPaths = []string{
	"/openapi.json",
	"/openapi.yaml",
	"/openapi.yml",
	"/swagger.json",
	"/swagger.yaml",
	"/swagger.yml",
	"/api-docs",
	"/v2/api-docs",
	"/v3/api-docs",
	"/docs/openapi.json",
	"/api/openapi.json",
	"/api/swagger.json",
}

// openAPIPathRe finds path-like strings in a spec body (fallback
// for YAML/text specs that are not parsed as JSON).
var openAPIPathRe = regexp.MustCompile("[\"'`](/(?:[A-Za-z0-9][A-Za-z0-9_\\-]*/?)+)[\"'`]")

// openAPIYAMLKeyRe finds bare YAML path keys: a path at the start
// of a line (after whitespace) followed by a colon, as in
// "  /api/deals:".
var openAPIYAMLKeyRe = regexp.MustCompile(`(?m)^[ \t]*(/[A-Za-z0-9_\-/{}]+)[ \t]*:`)

// OpenAPIPath is one path from a spec, with its query params.
type OpenAPIPath struct {
	Path   string
	Params []string
}

// openAPISpec is the minimal shape of an OpenAPI document we read:
// paths -> { "/users/{id}": { "get": { parameters: [...] } } }.
type openAPISpec struct {
	Paths map[string]map[string]struct {
		Parameters []struct {
			Name string `json:"name"`
			In   string `json:"in"`
		} `json:"parameters"`
	} `json:"paths"`
}

// ExtractOpenAPIPaths parses an OpenAPI/Swagger document body and
// returns its paths with their query-param names. JSON is parsed
// properly; anything else falls back to path-like strings with no
// params.
func ExtractOpenAPIPaths(body string) []OpenAPIPath {
	var out []OpenAPIPath
	var spec openAPISpec
	if err := json.Unmarshal([]byte(body), &spec); err == nil && len(spec.Paths) > 0 {
		for p, methods := range spec.Paths {
			params := map[string]bool{}
			for _, m := range methods {
				for _, prm := range m.Parameters {
					if prm.In == "query" && prm.Name != "" {
						params[prm.Name] = true
					}
				}
			}
			var names []string
			for n := range params {
				names = append(names, n)
			}
			out = append(out, OpenAPIPath{Path: p, Params: names})
		}
		return out
	}
	// Fallback: path-like strings in the body (quoted), plus bare
	// YAML path keys ("/api/deals:").
	seen := map[string]bool{}
	add := func(p string) {
		if !strings.HasPrefix(p, "/") || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, OpenAPIPath{Path: p})
	}
	for _, m := range openAPIPathRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	for _, m := range openAPIYAMLKeyRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	return out
}

// RunOpenAPI is the schema-first OpenAPI pass (lane B): it
// delegates to RunSchemaDiscovery, which parses operations
// (method, path/query/body params, security) instead of adding
// every path as a GET with "=1" query strings. The variadic
// options keep the existing main.go caller compiling unchanged
// (unauthenticated, GraphQL unapproved by default); an
// own-account caller passes SchemaOptions with role+headers
// and/or Approved for GraphQL introspection. Returns
// (specs found, endpoints added) for caller compatibility.
func RunOpenAPI(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory, opts ...SchemaOptions) (specs, added int) {
	var o SchemaOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	res := RunSchemaDiscovery(c, s, bus, inv, o)
	return res.SpecsFound, res.EndpointsAdded
}
