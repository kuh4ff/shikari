package browser

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CandidateEndpoint is one endpoint string found in a JS bundle
// (DESIGN.md §10.3, jsendpoints.go). Confidence is always
// "candidate": a string in a bundle is a LEAD for R1 replay, not
// a confirmed endpoint, until a request to it succeeds. Source
// is "js-bundle" (or "js-bundle-spec" for an API spec URL —
// harvested for R8). A string that is not a URL is never emitted.
type CandidateEndpoint struct {
	URL        string `json:"url"`
	Method     string `json:"method,omitempty"` // fetch method when the bundle states one, else ""
	Source     string `json:"source"`           // "js-bundle" | "js-bundle-spec"
	Confidence string `json:"confidence"`       // always "candidate"
	BundleURL  string `json:"bundle_url"`
}

// urlStringRe matches the URL-looking strings inside a bundle:
// absolute http(s) URLs and root-relative paths. It deliberately
// does NOT match bare words, template fragments, or relative
// paths without a leading slash — those are not endpoints.
var urlStringRe = regexp.MustCompile(`(?:"|'|` + "`" + `)((?:https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+)|(?:/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+))(?:\"|'|` + "`" + `)`)

// fetchCallRe matches fetch("/path", {method: "POST"}) style
// calls and records the method when the bundle states one.
var fetchCallRe = regexp.MustCompile(`fetch\s*\(\s*(?:"|'|` + "`" + `)([^"'` + "`" + `]+)(?:"|'|` + "`" + `)\s*(?:,\s*\{[^}]*?method\s*:\s*["']([A-Za-z]+)["'])?`)

// routeTableRe matches route-table entries: { path: "/users" }
// or route: "/admin" — the SPA route tables bundles carry.
var routeTableRe = regexp.MustCompile(`(?:path|route|url)\s*:\s*(?:"|'|` + "`" + `)(/[^"'` + "`" + ` ]+)(?:"|'|` + "`" + `)`)

// apiSpecRe matches API spec URLs harvested for R8 (OpenAPI /
// Swagger / GraphQL endpoints).
var apiSpecRe = regexp.MustCompile(`(?i)(?:https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*?(?:openapi\.json|swagger\.json|swagger\.yaml|graphql)|/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*?(?:openapi\.json|swagger\.json|swagger\.yaml|graphql))`)

// ExtractJSEndpoints extracts candidate endpoints from one JS
// bundle's bytes. bundleURL is the URL the bundle was fetched
// from (recorded as provenance); pageURL is the page that loaded
// it (used to resolve relative endpoints). The rules:
//
//   - Only strings that parse as absolute http(s) URLs or
//     root-relative paths are emitted. A string that is not a
//     URL (a word, a template fragment, a relative path) is
//     dropped, never emitted.
//   - Query strings and fragments are stripped: the endpoint is
//     the (method, host, path) triple.
//   - Duplicates collapse: one (method, url) pair is emitted
//     once per bundle, in first-seen order.
//   - Spec URLs (OpenAPI/Swagger/GraphQL) are emitted with
//     source "js-bundle-spec" for R8; everything else is
//     "js-bundle".
func ExtractJSEndpoints(bundle []byte, bundleURL, pageURL string) []CandidateEndpoint {
	if len(bundle) == 0 {
		return nil
	}
	text := string(bundle)
	seen := map[string]bool{}
	out := []CandidateEndpoint{}
	emit := func(raw string, method string) {
		ep, ok := normaliseEndpoint(raw, bundleURL, pageURL)
		if !ok {
			return
		}
		key := method + "\x00" + ep
		if seen[key] {
			return
		}
		seen[key] = true
		src := "js-bundle"
		if apiSpecRe.MatchString(ep) {
			src = "js-bundle-spec"
		}
		out = append(out, CandidateEndpoint{
			URL:        ep,
			Method:     method,
			Source:     src,
			Confidence: "candidate",
			BundleURL:  bundleURL,
		})
	}
	for _, m := range fetchCallRe.FindAllStringSubmatch(text, -1) {
		emit(m[1], strings.ToUpper(m[2]))
	}
	for _, m := range routeTableRe.FindAllStringSubmatch(text, -1) {
		emit(m[1], "")
	}
	for _, m := range urlStringRe.FindAllStringSubmatch(text, -1) {
		emit(m[1], "")
	}
	// Deterministic order for the file: sort by URL, then
	// method (first-seen order is input order, which varies
	// with the bundle — the file must be stable).
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// normaliseEndpoint resolves raw (a URL string from a bundle)
// against bundleURL/pageURL and returns the canonical endpoint
// URL, or ok=false when raw is not a URL at all. Rules: absolute
// http(s) URLs pass through (fragment + query stripped);
// root-relative paths resolve against the bundle's origin;
// anything else (bare words, relative paths, data: / blob: /
// javascript: URLs, template placeholders like ${...}) is
// rejected. The returned URL has no query, no fragment, no
// userinfo.
func normaliseEndpoint(raw, bundleURL, pageURL string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "${") || strings.Contains(raw, " ") {
		return "", false
	}
	if strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "blob:") ||
		strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") {
		return "", false
	}
	var u *url.URL
	var err error
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		u, err = url.Parse(raw)
	} else if strings.HasPrefix(raw, "/") {
		base := bundleURL
		if base == "" {
			base = pageURL
		}
		b, err2 := url.Parse(base)
		if err2 != nil || b.Scheme == "" || b.Host == "" {
			return "", false
		}
		u, err = url.Parse(raw)
		if err != nil {
			return "", false
		}
		u = b.ResolveReference(u)
	} else {
		// Bare word or relative path without a leading slash:
		// not a URL, not an endpoint.
		return "", false
	}
	if err != nil || u == nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	// A path of just "/" with no other structure is the site
	// root, not an endpoint.
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), true
}

// FetchBundle fetches one JS bundle over HTTP with a short
// timeout and a size cap. It is scope-guarded by the caller (the
// bundle URL must already have passed the scope check) and does
// not follow redirects — a redirecting bundle URL is skipped,
// not chased. A non-200 status or an over-cap body returns an
// error; the crawl continues with the other bundles.
func FetchBundle(client *http.Client, bundleURL string) ([]byte, error) {
	if client == nil {
		client = httpClientForBundles()
	}
	resp, err := client.Get(bundleURL)
	if err != nil {
		return nil, fmt.Errorf("browser: fetch bundle %s: %w", bundleURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("browser: fetch bundle %s: status %d", bundleURL, resp.StatusCode)
	}
	// 8 MiB cap: a bundle bigger than that is not a bundle the
	// extractor can usefully mine in one pass.
	const maxBundle = 8 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	if err != nil {
		return nil, fmt.Errorf("browser: fetch bundle %s: %w", bundleURL, err)
	}
	if len(body) > maxBundle {
		return nil, fmt.Errorf("browser: fetch bundle %s: over 8 MiB cap", bundleURL)
	}
	return body, nil
}

// BrowseJSLoadStats counts what LoadBrowseJSURLs saw in one run
// dir. BadLines are JSONL rows that did not parse (a row with an
// embedded newline, a truncated write on an operator stop) —
// skipped, counted, never fatal. JunkSkipped are URL strings
// that failed validation (template fragments, concatenations).
type BrowseJSLoadStats struct {
	RequestsRows  int `json:"requests_rows"`
	JSRequestURLs int `json:"js_request_urls"`
	BundleURLs    int `json:"bundle_urls"`
	JunkSkipped   int `json:"junk_skipped"`
	BadLines      int `json:"bad_lines"`
}

// MaxBrowseJSURLs bounds LoadBrowseJSURLs: a deep crawl records
// thousands of chunk fetches (r7: 540 distinct .js URLs); the
// hunters only ever fetch the first 20, so returning more is
// inventory bloat, not depth.
const MaxBrowseJSURLs = 500

// validBrowseJSURL validates one browse-captured JS URL and
// returns its canonical form (query + fragment stripped) or
// ok=false. The junk filter (fix-all 2026-12-03, gap 1): a
// bundle string is a LEAD until proven a URL — template
// fragments (`https://'+e+'/` from JS string concat), bare
// words, non-http(s) schemes, and out-of-scope hosts are
// dropped, never returned. A `+` in the URL is rejected: real
// chunk URLs (Nuxt/Vite hashes) never carry one, and the
// observed junk class always does.
func validBrowseJSURL(raw string, hostAllowed func(string) bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.Contains(raw, " ") || strings.Contains(raw, `"`) ||
		strings.Contains(raw, "'") || strings.Contains(raw, "`") ||
		strings.Contains(raw, "<") || strings.Contains(raw, ">") ||
		strings.Contains(raw, "+") || strings.Contains(raw, "${") {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	if hostAllowed != nil && !hostAllowed(u.Hostname()) {
		return "", false
	}
	if u.Path == "" || u.Path == "/" {
		// The site root is not a bundle (same rule as
		// normaliseEndpoint above: "/" carries no structure).
		return "", false
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String(), true
}

// LoadBrowseJSURLs returns the distinct JS bundle URLs a `browse`
// run captured in dir, in first-seen order — the layer-2 wiring
// the r6/r7 hunts were missing (fix-all 2026-12-03, gap 1).
// Hunters consume JS chunks from the inventory, never from
// browse output, so browse output was write-only evidence; this
// loader is what the hunt's inventory enrichment reads.
//
// Two sources, both proven-live (the browser actually fetched
// them, they are not strings mined from a bundle):
//   - requests.jsonl rows whose URL ends in .js (r7: 540 distinct
//     on hostinger.com; T2c depth-0: 146).
//   - js-endpoints.jsonl distinct bundle_url values (r7: 5 —
//     four /cake/ URLs with NO .js suffix, one _nuxt .js; the
//     /cake/ URLs are application/javascript live, so the suffix
//     is not the test — the browser having fetched them is).
//
// js-endpoints.jsonl `url` rows ending in .js are included too
// (a .js file found inside a bundle is itself a chunk).
//
// A missing file is an empty source, not an error (a hunt run
// dir with no prior browse simply enriches nothing). A file
// that exists but cannot be opened is an error.
func LoadBrowseJSURLs(dir string, hostAllowed func(string) bool) ([]string, BrowseJSLoadStats, error) {
	var stats BrowseJSLoadStats
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= MaxBrowseJSURLs {
			return
		}
		canon, ok := validBrowseJSURL(raw, hostAllowed)
		if !ok {
			stats.JunkSkipped++
			return
		}
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, canon)
	}
	// requests.jsonl: .js URLs the browser actually fetched.
	if f, err := os.Open(filepath.Join(dir, "requests.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" {
				continue
			}
			stats.RequestsRows++
			var row struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				stats.BadLines++
				continue
			}
			u, err := url.Parse(row.URL)
			if err != nil || u.Hostname() == "" {
				stats.JunkSkipped++
				continue
			}
			if !strings.HasSuffix(strings.ToLower(u.Path), ".js") {
				continue
			}
			stats.JSRequestURLs++
			add(row.URL)
		}
		_ = f.Close()
	} else if !os.IsNotExist(err) {
		return nil, stats, fmt.Errorf("browser: load requests.jsonl: %w", err)
	}
	// js-endpoints.jsonl: bundle_url values + .js endpoint rows.
	if f, err := os.Open(filepath.Join(dir, "js-endpoints.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" {
				continue
			}
			var row struct {
				URL       string `json:"url"`
				BundleURL string `json:"bundle_url"`
			}
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				stats.BadLines++
				continue
			}
			if row.BundleURL != "" {
				stats.BundleURLs++
				add(row.BundleURL)
			}
			if row.URL != "" {
				if u, err := url.Parse(row.URL); err == nil && strings.HasSuffix(strings.ToLower(u.Path), ".js") {
					add(row.URL)
				}
			}
		}
		_ = f.Close()
	} else if !os.IsNotExist(err) {
		return nil, stats, fmt.Errorf("browser: load js-endpoints.jsonl: %w", err)
	}
	return out, stats, nil
}
