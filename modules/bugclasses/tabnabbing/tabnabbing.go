// Package tabnabbing implements BC38: external links opening a
// new tab without rel=noopener/noreferrer, plus window.open
// equivalents. Honest ceiling: modern browsers imply noopener
// for target=_blank, so a plain missing-rel link is a legacy
// surface (Low); an explicit rel="opener" re-enables opener and
// is the stronger signal.
package tabnabbing

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC38", Slug: "tabnabbing", Name: "Tabnabbing",
		CWE: "CWE-1022", Ceiling: "Low", Mode: "probe",
		Summary: "Static HTML/JS analysis: external links with target=_blank and no rel=noopener/noreferrer."}
}

var (
	anchorRe     = regexp.MustCompile(`(?is)<a\b([^>]*)>`)
	hrefRe       = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	targetRe     = regexp.MustCompile(`(?i)\btarget\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	relRe        = regexp.MustCompile(`(?i)\brel\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	windowOpenRe = regexp.MustCompile(`(?i)window\.open\s*\(\s*["']([^"']+)["']\s*,\s*["']_blank["']([^)]*)\)`)
)

func firstAttr(re *regexp.Regexp, attrs string) string {
	m := re.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return strings.TrimSpace(g)
		}
	}
	return ""
}

func isExternal(href string) bool {
	l := strings.ToLower(href)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "//")
}

// relTokens tokenises rel: rel="noopeners" is not noopener, and
// rel="opener" explicitly re-enables window.opener.
func relTokens(rel string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.Fields(strings.ToLower(rel)) {
		out[t] = true
	}
	return out
}

// findUnprotectedLinks returns entries for unprotected external
// links; explicit-opener entries are prefixed "opener: ".
func findUnprotectedLinks(html string) []string {
	return findUnprotectedLinksForHost(html, "")
}

func findUnprotectedLinksForHost(html, pageHost string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(entry string) {
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	sameHost := func(href string) bool {
		if pageHost == "" {
			return false
		}
		u, err := url.Parse(href)
		return err == nil && u.Hostname() != "" && strings.EqualFold(u.Hostname(), pageHost)
	}
	for _, m := range anchorRe.FindAllStringSubmatch(html, -1) {
		attrs := m[1]
		href := strings.ReplaceAll(firstAttr(hrefRe, attrs), "&amp;", "&")
		if href == "" || !isExternal(href) || sameHost(href) {
			continue // same-origin absolute links are not tabnabbing
		}
		if !strings.EqualFold(firstAttr(targetRe, attrs), "_blank") {
			continue
		}
		rel := relTokens(firstAttr(relRe, attrs))
		if rel["noopener"] || rel["noreferrer"] {
			continue
		}
		link := spec.StripQueryFrag(href)
		if rel["opener"] {
			add("opener: " + link)
		} else {
			add(link)
		}
	}
	for _, m := range windowOpenRe.FindAllStringSubmatch(html, -1) {
		if !isExternal(m[1]) || sameHost(m[1]) {
			continue
		}
		feat := strings.ToLower(m[2])
		if strings.Contains(feat, "noopener") || strings.Contains(feat, "noreferrer") {
			continue
		}
		add("window.open: " + spec.StripQueryFrag(m[1]))
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	pages, eligible, _ := spec.PageEndpoints(inv, scope, 8)
	n, total := 0, 0
	seen := map[string]bool{}
	fetched, failed := 0, 0
	for _, ep := range pages {
		res, err := c.Get(spec.StripQueryFrag(ep.URL))
		if err != nil || res == nil {
			failed++
			continue
		}
		fetched++
		host := ""
		if u, err := url.Parse(ep.URL); err == nil {
			host = u.Hostname()
		}
		for _, link := range findUnprotectedLinksForHost(res.Body, host) {
			if seen[link] {
				continue
			}
			seen[link] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			conf, note := "Low", "modern browsers imply noopener for target=_blank; legacy-browser surface only"
			if strings.HasPrefix(link, "opener: ") {
				conf, note = "Medium", "explicit rel=opener re-enables window.opener in modern browsers"
			}
			u := spec.StripQueryFrag(ep.URL)
			out = append(out, spec.Cand(spec.IDFor("BC38", n), "bc_tabnabbing",
				"Tabnabbing: external link opens new tab without noopener", u, "Low", conf,
				"A05:2021-Security Misconfiguration", "CWE-1022",
				"link: "+link+"; target=_blank without rel=noopener/noreferrer; "+note))
		}
	}
	if eligible > len(pages) {
		skips = append(skips, spec.CapNote("bc38 pages", eligible, len(pages)))
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc38", total, n))
	}
	if len(out) == 0 {
		if fetched == 0 && failed > 0 {
			skips = append(skips, fmt.Sprintf("bc38: inconclusive — all %d page fetch(es) failed", failed))
		} else {
			skips = append(skips, fmt.Sprintf("bc38: no unprotected external target=_blank link on %d fetched page(s) (%d eligible)", fetched, eligible))
		}
	}
	return out, skips
}

// tabnabbingControlOK measures the benign control for BC38
// (fixwave Lane C B2): control elements that must NOT fire --
// an external target=_blank link WITH rel=noopener, one with
// rel=noreferrer, an external link without target=_blank, and
// a same-host target=_blank link -- are run through the same
// detector. Any control firing means no confirm.
func tabnabbingControlOK(pageHost string) bool {
	control := `<a href="https://control.example/a" target="_blank" rel="noopener">a</a>` +
		`<a href="https://control.example/b" target="_blank" rel="noreferrer">b</a>` +
		`<a href="https://control.example/c">c</a>`
	if pageHost != "" {
		control += `<a href="https://` + pageHost + `/self" target="_blank">self</a>`
	}
	return len(findUnprotectedLinksForHost(control, pageHost)) == 0
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	link := ""
	if idx := strings.Index(cd.Proof, "link: "); idx >= 0 {
		rest := cd.Proof[idx+len("link: "):]
		if semi := strings.Index(rest, ";"); semi >= 0 {
			link = strings.TrimSpace(rest[:semi])
		} else {
			link = strings.TrimSpace(rest)
		}
	}
	if link == "" {
		return false, "cannot rebuild probe: no link in candidate proof"
	}
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	host := ""
	if u, err := url.Parse(cd.URL); err == nil {
		host = u.Hostname()
	}
	if !tabnabbingControlOK(host) {
		return false, "needs-review: control failed - rel=noopener/noreferrer, no-target or same-host control link fired the detector"
	}
	for _, l := range findUnprotectedLinksForHost(res.Body, host) {
		if l == link {
			return true, "reproduced: link still unprotected: " + link + "; control: rel=noopener/noreferrer + no-target + same-host control links did not fire the detector"
		}
	}
	return false, "link no longer unprotected on re-fetch"
}
