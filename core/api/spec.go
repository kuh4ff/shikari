// spec.go - OpenAPI/Swagger discovery + minimal parsing
// (DESIGN.md section 8.2/8.3).
//
// Field-name source order (Q-R8-2): spec, then response body,
// then the built-in list. The JS-bundle source is UNAVAILABLE
// before R6: R6 does not exist in this tree, so no bundle
// harvesting is attempted and the gap is recorded in the run
// output (see loadSpecs) instead of pretending the source
// exists.
package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core/intercept"
	"shikari/core/schema"
)

// specPaths are the known spec locations probed per recorded
// API host (DESIGN.md section 8.2).
var specPaths = []string{"/swagger.json", "/openapi.json", "/v2/api-docs"}

// specFetchRow is one row of api/spec.jsonl: names and statuses
// only, never spec bodies.
type specFetchRow struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Fields int    `json:"fields"`
	Note   string `json:"note,omitempty"`
}

// loadSpecs discovers spec URLs from the recorded traffic and
// fetches the known spec paths per API host. Fetched field
// names land in e.specFields (spec-first source order). A
// failed fetch is a note in e.skipped, never fatal: the engine
// still runs on the built-in list.
func (e *Engine) loadSpecs(recs []*intercept.RecordedRequest) {
	urls := discoverSpecURLs(recs)
	for _, u := range urls {
		fields, status, err := e.fetchSpec(u)
		row := specFetchRow{URL: u, Status: status, Fields: len(fields)}
		if err != nil {
			row.Note = err.Error()
			e.skipped = append(e.skipped, fmt.Sprintf("spec %s: %s", u, err.Error()))
		} else {
			for _, f := range fields {
				if !containsFold(e.specFields, f) {
					e.specFields = append(e.specFields, f)
				}
			}
		}
		_ = e.appendJSONL("spec.jsonl", row)
	}
	e.skipped = append(e.skipped, "field-name source JS bundle unavailable pre-R6 (no bundle harvesting attempted)")
}

// discoverSpecURLs returns the spec URLs to fetch: the known
// spec paths on every distinct API host, plus spec URLs seen in
// the recorded traffic itself. Order is deterministic: hosts
// sorted, known paths in specPaths order, traffic URLs after.
func discoverSpecURLs(recs []*intercept.RecordedRequest) []string {
	seen := map[string]bool{}
	var out []string
	hosts := map[string]bool{}
	var traffic []string
	for _, r := range recs {
		hosts[r.Host] = true
		lp := strings.ToLower(r.Path)
		if strings.HasSuffix(lp, ".json") &&
			(strings.Contains(lp, "swagger") || strings.Contains(lp, "openapi") || strings.Contains(lp, "api-docs")) {
			if !seen[r.URL] {
				seen[r.URL] = true
				traffic = append(traffic, r.URL)
			}
		}
	}
	var sortedHosts []string
	for h := range hosts {
		sortedHosts = append(sortedHosts, h)
	}
	sort.Strings(sortedHosts)
	for _, h := range sortedHosts {
		scheme := "https"
		for _, r := range recs {
			if r.Host == h {
				if u, err := url.Parse(r.URL); err == nil && u.Scheme != "" {
					scheme = u.Scheme
				}
				break
			}
		}
		for _, p := range specPaths {
			u := scheme + "://" + h + p
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	out = append(out, traffic...)
	return out
}

// fetchSpec GETs one spec URL (read-only, no --approve) and
// parses field names from it. The HTTP status is returned even
// on a parse failure so the caller can record it.
func (e *Engine) fetchSpec(rawURL string) ([]string, int, error) {
	res, err := e.send("GET", rawURL, nil, nil, false)
	if err != nil {
		return nil, 0, err
	}
	if res.Status != 200 {
		return nil, res.Status, fmt.Errorf("status %d", res.Status)
	}
	return parseSpecFieldNames([]byte(res.Body)), res.Status, nil
}

// parseSpecFieldNames extracts JSON request-body field names
// from a minimal OpenAPI/Swagger document: every operation's
// requestBody schema properties, plus every component /
// definition schema's properties. Numbers decode as float64
// in encoding/json, but only object keys are read here, so no
// numeric comparison is ever attempted.
func parseSpecFieldNames(data []byte) []string {
	// Schema-first (lane B): operation request-body fields
	// from the typed parser ($ref/allOf resolved) come first;
	// the component-schema walk below supplements with
	// unreferenced schema properties.
	var schemaFirst []string
	for _, op := range schema.ParseOpenAPI(string(data)) {
		schemaFirst = append(schemaFirst, op.BodyFields...)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			RequestBody *struct {
				Content map[string]struct {
					Schema *schemaNode `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
		Components *struct {
			Schemas map[string]*schemaNode `json:"schemas"`
		} `json:"components"`
		Definitions map[string]*schemaNode `json:"definitions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(names []string) {
		for _, n := range names {
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	add(schemaFirst)
	// Deterministic order: sort paths, then methods.
	var paths []string
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		var methods []string
		for m := range doc.Paths[p] {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		for _, m := range methods {
			op := doc.Paths[p][m]
			if op.RequestBody == nil {
				continue
			}
			for _, ct := range []string{"application/json", "application/*+json"} {
				if c, ok := op.RequestBody.Content[ct]; ok && c.Schema != nil {
					add(schemaFieldNames(c.Schema))
				}
			}
			// Any other JSON-ish content type in the body.
			for ct, c := range op.RequestBody.Content {
				if strings.Contains(ct, "json") && c.Schema != nil {
					add(schemaFieldNames(c.Schema))
				}
			}
		}
	}
	if doc.Components != nil {
		var names []string
		for n := range doc.Components.Schemas {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			add(schemaFieldNames(doc.Components.Schemas[n]))
		}
	}
	var defs []string
	for n := range doc.Definitions {
		defs = append(defs, n)
	}
	sort.Strings(defs)
	for _, n := range defs {
		add(schemaFieldNames(doc.Definitions[n]))
	}
	return out
}

// schemaNode is a minimal JSON-schema node: properties plus a
// single level of nested object properties.
type schemaNode struct {
	Properties map[string]*schemaNode `json:"properties"`
	Items      *schemaNode            `json:"items"`
}

// schemaFieldNames returns a schema's property names plus one
// level of nested object property names (dotted).
func schemaFieldNames(s *schemaNode) []string {
	if s == nil {
		return nil
	}
	var names []string
	for n := range s.Properties {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		out = append(out, n)
		if child := s.Properties[n]; child != nil && len(child.Properties) > 0 {
			for _, sub := range schemaFieldNames(child) {
				out = append(out, n+"."+sub)
			}
		}
	}
	if s.Items != nil {
		out = append(out, schemaFieldNames(s.Items)...)
	}
	return out
}

// responseFieldNames extracts top-level JSON keys from a
// response body: the response-body field source (Q-R8-2,
// after the spec). Only keys are returned, never values.
func responseFieldNames(body string) []string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			var keys []string
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if !seen[k] {
					seen[k] = true
					out = append(out, k)
				}
				walk(t[k])
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func containsFold(list []string, s string) bool {
	for _, item := range list {
		if strings.EqualFold(item, s) {
			return true
		}
	}
	return false
}
