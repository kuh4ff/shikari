// Package dependencyconfusion implements BC14: dependency confusion
// (CWE-829). IDENTIFY ONLY, severity Info. Reads sbom.json in the
// run directory (if present) and lists private-scope package names.
// The public registry is NEVER checked — no network claim is made
// offline. A scoped/private name is an identification note, not a
// finding.
package dependencyconfusion

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC14.
type Hunter struct{}

// Meta returns the BC14 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC14", Slug: "dependency-confusion", Name: "Dependency Confusion",
		CWE: "CWE-829", Ceiling: "Low", Mode: "identify",
		Summary: "Identify only: private-scope package names listed from sbom.json; public registry never checked.",
	}
}

// sbomPath is the SBOM location relative to the run directory.
// Overridden in tests.
var sbomPath = "sbom.json"

type sbomComponent struct {
	Name    string `json:"name"`
	Group   string `json:"group"` // CycloneDX: scope lives here, name is bare
	Version string `json:"version"`
	PURL    string `json:"purl"`
}

type sbomDoc struct {
	Components []sbomComponent `json:"components"` // CycloneDX
	Packages   []sbomComponent `json:"packages"`   // SPDX
}

// fullName reconstructs @scope/name from group/purl when the SBOM
// split it (the old code only saw bare names and missed every
// CycloneDX scoped package whose group carried the scope).
func (c sbomComponent) fullName() string {
	name := strings.TrimSpace(c.Name)
	if strings.HasPrefix(name, "@") {
		return name
	}
	g := strings.TrimSpace(c.Group)
	if g != "" {
		if !strings.HasPrefix(g, "@") {
			g = "@" + g
		}
		return g + "/" + name
	}
	if c.PURL != "" {
		if u, err := url.PathUnescape(c.PURL); err == nil {
			// pkg:npm/%40scope/name@1.0.0
			if i := strings.Index(u, "@"); i >= 0 {
				rest := u[i:]
				if j := strings.LastIndex(rest, "@"); j > 0 {
					rest = rest[:j]
				}
				return rest
			}
		}
	}
	return name
}

// knownPublicScopes are scopes that are public by construction;
// listing @angular/core as a private-scope confusion candidate was
// pure noise. Unknown scopes stay listed with the caveat that a
// scope alone does not prove privacy.
var knownPublicScopes = map[string]bool{
	"@types": true, "@angular": true, "@babel": true, "@vue": true,
	"@react": true, "@microsoft": true, "@google": true, "@aws-sdk": true,
	"@azure": true, "@nestjs": true, "@emotion": true, "@mui": true,
	"@testing-library": true, "@storybook": true, "@eslint": true,
	"@typescript-eslint": true, "@rollup": true, "@vitejs": true,
	"@next": true, "@nuxt": true, "@sveltejs": true, "@tailwindcss": true,
}

func scopeOf(name string) string {
	if i := strings.Index(name, "/"); i > 0 {
		return strings.ToLower(name[:i])
	}
	return ""
}

// loadSBOM reads and parses an SBOM file.
func loadSBOM(path string) (sbomDoc, error) {
	var doc sbomDoc
	data, err := os.ReadFile(path)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, err
	}
	return doc, nil
}

// isPrivateScopeName reports whether a package name looks private:
// npm-style @scope/name, or a name containing internal/private.
func isPrivateScopeName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "@") {
		return true
	}
	return strings.Contains(l, "internal") || strings.Contains(l, "private")
}

// privateScopeNames returns distinct private-scope components,
// sorted, known-public scopes excluded.
func privateScopeNames(doc sbomDoc) []sbomComponent {
	seen := map[string]bool{}
	var out []sbomComponent
	for _, c := range append(doc.Components, doc.Packages...) {
		full := c.fullName()
		if full == "" || !isPrivateScopeName(full) {
			continue
		}
		if knownPublicScopes[scopeOf(full)] {
			continue
		}
		key := strings.ToLower(full) + "@" + c.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		c.Name = full
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Run lists private-scope names from sbom.json. Batch16: missing
// vs unparseable vs empty SBOM are distinct skips (a corrupt SBOM
// read as "not present"), SPDX packages[] and CycloneDX group/purl
// scopes are read, known-public scopes excluded, cap denominator
// named, component denominator named.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	doc, err := loadSBOM(sbomPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, []string{"sbom.json not present in run dir - dependency-confusion identification skipped (config-missing)"}
		}
		return nil, []string{"sbom.json present but unreadable/unparseable (" + err.Error() + ") - identification inconclusive, not clean"}
	}
	total := len(doc.Components) + len(doc.Packages)
	if total == 0 {
		return nil, []string{"sbom.json has 0 components/packages - nothing to identify (no-surface, starved SBOM)"}
	}
	priv := privateScopeNames(doc)
	if len(priv) == 0 {
		return nil, []string{fmt.Sprintf("no private-scope package names among %d SBOM component(s) (known-public scopes excluded)", total)}
	}
	var names []string
	for i, pc := range priv {
		if i >= 10 {
			break
		}
		v := pc.Version
		if v == "" {
			v = "unknown"
		}
		names = append(names, pc.Name+"@"+v)
	}
	proof := fmt.Sprintf("identification only - public registry NOT checked; %d private-scope name(s) among %d SBOM component(s); a scope alone does not prove privacy (unknown scopes may be public - verify ownership manually, never publish a placeholder): %s", len(priv), total, strings.Join(names, ", "))
	var skips []string
	if len(priv) > len(names) {
		skips = append(skips, spec.CapNote("bc14", len(priv), len(names)))
	}
	base := ""
	if scope != nil {
		base = spec.BaseURL(scope)
	}
	return []core.Candidate{spec.Cand(spec.IDFor("BC14", 1), "bc_dependency-confusion",
		"Private-scope packages in SBOM (identify only)", base,
		"Info", "Low", "OWASP:2025 A06", "CWE-829", proof)}, skips
}

// Reconfirm for identify-mode hunters never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
