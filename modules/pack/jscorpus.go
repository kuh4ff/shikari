package pack

// jscorpus.go — next20261222 JS full-corpus shared extraction.
// One staged pass over every fetched chunk: routes, GraphQL
// operations, sourcemap refs, param names, with chunk
// provenance. Hunters read the artifact instead of each
// re-parsing bodies. Counts always sum:
// scanned + deduped + failed + deferred = total.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

type JSCorpus struct {
	Total     int      `json:"total"`
	Scanned   int      `json:"scanned_unique"`
	Deduped   int      `json:"deduped"`
	Failed    int      `json:"failed"`
	Deferred  int      `json:"deferred"`
	Routes    []string `json:"routes"`
	GraphQL   []string `json:"graphql_operations"`
	Fragments []string `json:"graphql_fragments,omitempty"`
	GQLEndpts []string `json:"graphql_endpoints,omitempty"`
	Persisted []string `json:"graphql_persisted_ids,omitempty"`
	SourceMap []string `json:"sourcemap_refs"`
	Params    []string `json:"params"`
	Chunks    []string `json:"chunk_urls"`
}

var (
	jsRouteRe     = regexp.MustCompile(`["'` + "`" + `](/(?:api|v\d)/[A-Za-z0-9/_.\-{}$:?&=+%]+)["'` + "`" + `]`)
	jsGraphQLRe   = regexp.MustCompile(`(?i)(?:operationName\\?["']?\s*[:=]\s*\\?["']([A-Za-z0-9_]+)\\?["']|\b(?:query|mutation|subscription)\s+([A-Za-z0-9_]+)\s*[({])`)
	jsSourceMapRe = regexp.MustCompile(`sourceMappingURL=([^\s'"]+)`)
	jsParamRe     = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_]{1,40})=`)
	// next2 GraphQL depth: 0.148 extracted 0 ops from 171
	// chunks with only operationName/query-name patterns.
	// Relay persisted queries (doc_id + operation name in
	// params), Apollo gql templates, fragment definitions,
	// anonymous operations and /graphql endpoints are the
	// shapes real bundles carry.
	jsGraphQLFragmentRe = regexp.MustCompile(`\bfragment\s+([A-Za-z0-9_]+)\s+on\s+[A-Za-z0-9_]+`)
	jsGraphQLEndpointRe = regexp.MustCompile(`["'` + "`" + `]((?:https?://[^"'` + "`" + `\s]+)?/graphql[A-Za-z0-9/_.\-]*)(?:\?[^"'` + "`" + `\s]*)?["'` + "`" + `]`)
	jsGraphQLDocIDRe    = regexp.MustCompile(`(?i)(?:doc_id|persistedQuery|sha256Hash)\\?["']?\s*[:=]\s*\\?["']([A-Za-z0-9_\-]{8,64})\\?["']`)
	jsGraphQLAnonRe     = regexp.MustCompile(`(?:gql|graphql)\s*(?:\(\s*)?` + "`" + `\s*(query|mutation|subscription)\s*[({]`)
)

// BuildJSCorpus extracts from fetched chunks. total is the
// in-scope chunk universe; failed/deferred supplied by caller
// so the headline arithmetic is exact.
func BuildJSCorpus(chunks []JSChunk, total, failed, deferred int) JSCorpus {
	c := JSCorpus{Total: total, Failed: failed, Deferred: deferred}
	seenHash := map[string]bool{}
	routes, gql, maps, params := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	frags, gqlEps, persisted := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, ch := range chunks {
		c.Chunks = append(c.Chunks, ch.URL)
		if ch.SHA256 != "" && seenHash[ch.SHA256] {
			c.Deduped++
			continue
		}
		seenHash[ch.SHA256] = true
		c.Scanned++
		for _, m := range jsRouteRe.FindAllStringSubmatch(ch.Body, -1) {
			routes[m[1]] = true
		}
		for _, m := range jsGraphQLRe.FindAllStringSubmatch(ch.Body, -1) {
			name := m[1]
			if name == "" {
				name = m[2]
			}
			if name != "" {
				gql[name] = true
			}
		}
		for _, m := range jsGraphQLFragmentRe.FindAllStringSubmatch(ch.Body, -1) {
			frags[m[1]] = true
		}
		for _, m := range jsGraphQLEndpointRe.FindAllStringSubmatch(ch.Body, -1) {
			gqlEps[m[1]] = true
		}
		for _, m := range jsGraphQLDocIDRe.FindAllStringSubmatch(ch.Body, -1) {
			persisted[m[1]] = true
		}
		for _, m := range jsGraphQLAnonRe.FindAllStringSubmatch(ch.Body, -1) {
			gql["anonymous-"+m[1]] = true
		}
		for _, m := range jsSourceMapRe.FindAllStringSubmatch(ch.Body, -1) {
			maps[m[1]] = true
		}
		for _, m := range jsParamRe.FindAllStringSubmatch(ch.Body, -1) {
			params[m[1]] = true
		}
	}
	if c.Total < c.Scanned+c.Deduped+c.Failed+c.Deferred {
		c.Total = c.Scanned + c.Deduped + c.Failed + c.Deferred
	}
	c.Routes = sortedKeys(routes)
	c.GraphQL = sortedKeys(gql)
	c.Fragments = sortedKeys(frags)
	c.GQLEndpts = sortedKeys(gqlEps)
	c.Persisted = sortedKeys(persisted)
	c.SourceMap = sortedKeys(maps)
	c.Params = sortedKeys(params)
	sort.Strings(c.Chunks)
	return c
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// Headline is the honest coverage line.
func (c JSCorpus) Headline() string {
	return "js corpus: scanned " + itoa(c.Scanned) + " unique + deduped " + itoa(c.Deduped) +
		" + failed " + itoa(c.Failed) + " + deferred " + itoa(c.Deferred) + " = " + itoa(c.Total) +
		" total; routes " + itoa(len(c.Routes)) + ", graphql ops " + itoa(len(c.GraphQL)) +
		", sourcemaps " + itoa(len(c.SourceMap))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

// WriteJSCorpus writes js-corpus.json + graphql-surface.json.
func WriteJSCorpus(dir string, c JSCorpus) error {
	if dir == "" {
		dir = "."
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "js-corpus.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	surface := map[string]any{
		"operations":     c.GraphQL,
		"fragments":      c.Fragments,
		"endpoints":      c.GQLEndpts,
		"persisted_ids":  c.Persisted,
		"chunks_scanned": c.Scanned,
		"chunks_total":   c.Total,
		"note":           "passive extraction only; no operation sent without consent gate",
	}
	sdata, _ := json.MarshalIndent(surface, "", "  ")
	return os.WriteFile(filepath.Join(dir, "graphql-surface.json"), append(sdata, '\n'), 0o644)
}
