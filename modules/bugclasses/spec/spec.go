// Package spec is the shared contract for every bug-class hunter
// (plan/38). One package per class lives in a subdirectory of
// modules/bugclasses/ and implements Hunter. The registry
// (modules/bugclasses/registry.go, owned by the coordinator) collects
// them; hunters never import the registry and never import each other.
package spec

import (
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// Marker is the benign value every probe hunter sends. It is inert
// text, never a real payload, and it is the same value the Digital
// Twin recognises (twin.MarkerValue).
const Marker = "SHIKARI-MARKER"

// Entry is the static metadata of one bug-class hunter.
type Entry struct {
	ID      string // "BC01" .. "BC46"
	Slug    string // "xxe-injection" — directory name and --modules name
	Name    string // human name, e.g. "XXE Injection"
	CWE     string // "CWE-611"
	Ceiling string // highest severity this hunter may emit
	Mode    string // "probe" | "identify"
	Summary string // one-line detection summary
}

// Hunter is the uniform interface. Run returns candidates (never
// findings) and skip notes. Reconfirm re-runs the exact same safe
// probe the candidate was built from and reports whether the signal
// reproduces; it is what `shikari validate` calls for bc_*
// candidates instead of the generic 200-confirm (plan/20 trap:
// a generic re-GET would "confirm" header/probe candidates that
// never reproduce).
type Hunter interface {
	Meta() Entry
	Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string)
	Reconfirm(c *core.Client, cd core.Candidate) (bool, string)
}

// Cand builds one candidate. IDs are EV-<BCID>-<n> (n per hunter run).
func Cand(id, module, title, url, sev, conf, owasp, cwe, proof string) core.Candidate {
	return core.Candidate{
		ID: id, Module: module, Title: title, URL: url,
		Severity: sev, Confidence: conf, OWASP: owasp, CWE: cwe, Proof: proof,
	}
}

// BaseURL is the target base, e.g. https://kuashal.tech.
func BaseURL(scope *core.Scope) string {
	return "https://" + scope.Target
}

// ProbeURL returns base URL u with query param set to value.
func ProbeURL(u, param, value string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	q := parsed.Query()
	q.Set(param, value)
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

// FirstEndpoints returns up to n inventory endpoints (in order).
func FirstEndpoints(inv discovery.Inventory, n int) []discovery.Endpoint {
	if len(inv.Endpoints) <= n {
		return inv.Endpoints
	}
	return inv.Endpoints[:n]
}

// JSChunks fetches up to maxChunks inventory endpoints whose path
// ends in .js (the same selection pack.RunH16 uses) with GetFull.
// Returns url -> body and skip notes. Bodies are redacted by the
// client; never log a full chunk.
//
// Scope (2026-11-27, hostinger.com run): an endpoint whose host is
// out of scope is SKIPPED, never fetched. The inventory can carry
// third-party script URLs (tag managers, analytics, CAPTCHA
// widgets), and the fetcher must not attempt them: the Go client
// guard would refuse the request anyway, so without this check the
// refusal was mis-recorded as "js chunk fetch failed" noise on the
// hunter board. The skip note names the reason. Skipped URLs do
// not consume the maxChunks budget. A nil scope keeps the old
// behaviour (fetch) for callers that have no scope; every hunter
// passes its Run scope.
func JSChunks(c *core.Client, inv discovery.Inventory, scope *core.Scope, maxChunks int) (map[string]string, []string) {
	out := map[string]string{}
	var skips []string
	n := 0
	for _, ep := range inv.Endpoints {
		if n >= maxChunks {
			break
		}
		// A .js path — or a browse-captured bundle (Source
		// "browse-js", fix-all 2026-12-03 gap 1: proven scripts
		// whose URL carries no .js suffix, e.g. /cake/).
		if !strings.HasSuffix(strings.ToLower(ep.Path), ".js") && ep.Source != "browse-js" {
			continue
		}
		if scope != nil {
			u, err := url.Parse(ep.URL)
			if err != nil {
				skips = append(skips, "js chunk skipped (unparseable URL): "+ep.URL)
				continue
			}
			if !scope.HostAllowed(u.Hostname()) {
				skips = append(skips, "js chunk skipped (out of scope): "+ep.URL)
				continue
			}
		}
		res, err := c.GetFull(ep.URL)
		if err != nil || res == nil {
			skips = append(skips, "js chunk fetch failed: "+ep.URL)
			continue
		}
		out[ep.URL] = res.Body
		n++
	}
	return out, skips
}

// IDFor builds the candidate ID for the nth candidate of a hunter.
func IDFor(bcID string, n int) string {
	return fmt.Sprintf("EV-%s-%03d", bcID, n)
}
