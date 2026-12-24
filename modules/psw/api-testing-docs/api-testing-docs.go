// Package apidocs implements PSW06: exposed API documentation.
// Mode is identify: safe GETs of well-known documentation paths.
// Reading a public document is not an exploit and no documented
// endpoint is called by this hunter.
//
// Batch13 (P160): strict document detection (was substrings
// openapi/swagger + paths anywhere - a blog/HTML page fired);
// documented paths parsed as paths-object keys incl. templated
// {id} routes (was any "/..." string in the doc counted hidden,
// templated routes excluded entirely, exact-path known check);
// inventory origins probed, not only apex (api.example.com docs
// were missed), with a total request cap; duplicate docs deduped
// by body hash; proof path list capped (was unbounded join of
// the whole API map into the candidate); loopback base derivation
// via url.Parse (was string slicing that broke without a slash).
package apidocs

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW06", Slug: "api-testing-docs", Name: "API Testing (Exposed Documentation)",
		CWE: "CWE-200", Ceiling: "Medium", Mode: "identify",
		Summary: "Public OpenAPI/Swagger document found; documented paths missing from the inventory are hidden API surface.",
	}
}

var docPaths = []string{
	"/openapi.json", "/swagger.json", "/api-docs",
	"/v3/api-docs", "/api/openapi.json", "/api/swagger.json",
	"/api/docs", "/swagger/v1/swagger.json",
	"/.well-known/openapi.json", "/openapi.yaml",
}

var (
	openAPIKeyRe = regexp.MustCompile(`"(openapi|swagger)"\s*:`)
	pathsKeyRe   = regexp.MustCompile(`"paths"\s*:\s*\{`)
	yamlDocRe    = regexp.MustCompile(`(?m)^openapi\s*:.*\n(?:.*\n)*?^paths\s*:`)
	// A documented path is a paths-object key: "/x": {
	docPathKeyRe = regexp.MustCompile(`"(/[A-Za-z0-9_/{}.\\-]*)"\s*:\s*\{`)
)

// detectDoc requires document structure, not word mentions.
func detectDoc(body string) bool {
	if openAPIKeyRe.MatchString(body) && pathsKeyRe.MatchString(body) {
		return true
	}
	return yamlDocRe.MatchString(body)
}

func normPath(p string) string {
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// pathKnown: exact, trailing-slash, /api-prefix, or templated
// segment match (/users/{id} known if /users/123 inventoried).
func pathKnown(doc string, known map[string]bool, knownList []string) bool {
	doc = normPath(doc)
	if known[doc] || known["/api"+doc] || known[strings.TrimPrefix(doc, "/api")] {
		return true
	}
	if !strings.Contains(doc, "{") {
		return false
	}
	docSegs := strings.Split(doc, "/")
	for _, k := range knownList {
		kSegs := strings.Split(normPath(k), "/")
		if len(kSegs) != len(docSegs) {
			continue
		}
		match := true
		for i := range docSegs {
			if strings.HasPrefix(docSegs[i], "{") {
				continue
			}
			if docSegs[i] != kSegs[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// hiddenPaths returns documented paths not in the inventory,
// sorted for deterministic proof.
func hiddenPaths(body string, inv discovery.Inventory) []string {
	known := map[string]bool{}
	var knownList []string
	for _, ep := range inv.Endpoints {
		known[normPath(ep.Path)] = true
		knownList = append(knownList, ep.Path)
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range docPathKeyRe.FindAllStringSubmatch(body, -1) {
		p := normPath(m[1])
		if seen[p] || pathKnown(p, known, knownList) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// docOrigins: inventory origins (api subdomains included) first,
// then the apex base. Scope-checked when scope is present.
func docOrigins(inv discovery.Inventory, scope *core.Scope) []string {
	seen := map[string]bool{}
	var out []string
	add := func(origin string) {
		if origin == "" || seen[origin] || len(out) >= 4 {
			return
		}
		if scope != nil {
			if u, err := url.Parse(origin); err == nil && !scope.HostAllowed(u.Hostname()) {
				return
			}
		}
		seen[origin] = true
		out = append(out, origin)
	}
	for _, ep := range inv.Endpoints {
		if u, err := url.Parse(ep.URL); err == nil && u.Scheme != "" && u.Host != "" {
			add(u.Scheme + "://" + u.Host)
		}
	}
	if scope != nil && scope.Target != "" {
		if scope.Target == "127.0.0.1" || scope.Target == "localhost" {
			add("http://" + scope.Target)
		} else {
			add(spec.BaseURL(scope))
		}
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	origins := docOrigins(inv, scope)
	if len(origins) == 0 {
		return nil, []string{"api-testing-docs: no-surface (no in-scope origin to probe)"}
	}
	const maxRequests = 24
	requests := 0
	authGated := 0
	seenDoc := map[string]bool{}
	for _, base := range origins {
		for _, p := range docPaths {
			if requests >= maxRequests || len(out) >= 5 {
				break
			}
			requests++
			res, err := c.GetNoRedirect(base + p)
			if err != nil || res == nil {
				continue
			}
			if res.Status == 401 || res.Status == 403 {
				authGated++
				continue
			}
			if res.Status != 200 || !detectDoc(res.Body) {
				continue
			}
			sum := sha256.Sum256([]byte(res.Body))
			hash := hex.EncodeToString(sum[:8])
			if seenDoc[hash] {
				continue
			}
			seenDoc[hash] = true
			hidden := hiddenPaths(res.Body, inv)
			show := hidden
			if len(show) > 10 {
				show = show[:10]
			}
			proof := "probe: GET " + base + p + " returned an OpenAPI/Swagger document; " +
				spec.Itoa(len(hidden)) + " documented path(s) not in inventory"
			if len(show) > 0 {
				proof += ": " + strings.Join(show, ", ")
				if len(hidden) > len(show) {
					proof += " (+" + spec.Itoa(len(hidden)-len(show)) + " more, list capped)"
				}
			}
			proof += "; identification only - no documented endpoint was called, NOT secret-api chain-eligible"
			n++
			out = append(out, spec.Cand(spec.IDFor("PSW06", n), "psw_api-testing-docs",
				"Exposed API documentation at "+p, base+p,
				"Info", "Low", "A01:2021-Broken Access Control", "CWE-200", proof))
		}
	}
	skips = append(skips, "api-testing-docs: probed "+spec.Itoa(requests)+" doc paths across "+spec.Itoa(len(origins))+" origin(s) (cap 24), "+spec.Itoa(authGated)+" auth-gated")
	if len(out) == 0 {
		skips = append(skips, "api-testing-docs: no public OpenAPI/Swagger document found")
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
