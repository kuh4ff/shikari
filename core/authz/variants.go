package authz

// variants.go — variant expansion (improvement 7).
//
// The same own object through alternate code paths: export /
// download / print / share suffixes, format params, and the
// neighbouring API version (/v1 <-> /v2). Every variant keeps
// the exact harvested own-object id and host - variants never
// invent ids. List/search responses are scanned for the
// other account's marker/object (ScanListBody).

import (
	"net/url"
	"regexp"
	"strings"
)

// Variant is one alternate-path URL for the same object.
type Variant struct {
	Name string
	URL  string
}

var apiVersionRe = regexp.MustCompile(`/v(\d+)(/|$)`)

// VariantURLs builds capped alternate-path variants of rawURL.
func VariantURLs(rawURL string) []Variant {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil
	}
	var out []Variant
	seen := map[string]bool{rawURL: true}
	add := func(name string, mutate func(*url.URL)) {
		cp := *u
		q := cp.Query()
		cp.RawQuery = q.Encode()
		mutate(&cp)
		s := cp.String()
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, Variant{Name: name, URL: s})
	}
	base := strings.TrimSuffix(u.Path, "/")
	for _, suf := range []string{"export", "download", "print", "share"} {
		suf := suf
		if strings.HasSuffix(base, "/"+suf) {
			continue
		}
		add(suf, func(cp *url.URL) { cp.Path = base + "/" + suf })
	}
	if m := apiVersionRe.FindStringSubmatch(u.Path); m != nil {
		other := "2"
		if m[1] == "2" {
			other = "1"
		}
		add("api-v"+other, func(cp *url.URL) {
			cp.Path = apiVersionRe.ReplaceAllString(cp.Path, "/v"+other+"$2")
		})
	}
	add("format-csv", func(cp *url.URL) {
		q := cp.Query()
		q.Set("format", "csv")
		cp.RawQuery = q.Encode()
	})
	add("format-pdf", func(cp *url.URL) {
		q := cp.Query()
		q.Set("format", "pdf")
		cp.RawQuery = q.Encode()
	})
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// ScanListBody scans a list/search/export response for owner
// markers or known own-object ids. Returns the hit or "".
func ScanListBody(body string, markers []string) string {
	for _, mk := range markers {
		if mk != "" && len(mk) >= 4 && strings.Contains(body, mk) {
			return mk
		}
	}
	return ""
}

// IsListPath reports list/search/export-shaped paths.
func IsListPath(path string) bool {
	p := strings.ToLower(path)
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "list", "search", "export", "index", "all":
			return true
		}
	}
	return false
}
