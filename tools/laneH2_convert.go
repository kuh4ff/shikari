package tools

// Lane H2 (20 Dec 2026): the three convert-34 flows whose argv is
// "shikari-internal ..." (burpsuite.f3, interactsh-server.f3,
// sqlmap.f3) had NO importer behind the name -- fixture-proven argv,
// nothing to execute. These parsers are that importer: staged file
// in, context records out, candidates never minted from import
// alone, secret-bearing values hash-only (laneE2Rec discipline).
// Benign control = staged benign export yields context only.

import (
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var laneH2URLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// laneH2ScopeFilter keeps only URLs whose host is in scopeHosts
// (exact or subdomain). Empty scopeHosts keeps nothing: import
// without a scope is refused, never silently unfiltered.
func laneH2ScopeFilter(raw string, scopeHosts []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range laneH2URLRe.FindAllString(raw, -1) {
		u = strings.TrimRight(u, ".,;)")
		parsed, err := url.Parse(u)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		ok := false
		for _, s := range scopeHosts {
			s = strings.ToLower(strings.TrimSpace(s))
			if host == s || strings.HasSuffix(host, "."+s) {
				ok = true
				break
			}
		}
		if !ok || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

type laneH2BurpExport struct {
	XMLName xml.Name `xml:"items"`
	Items   []struct {
		URL string `xml:"url"`
	} `xml:"item"`
}

// ParseLaneH2Internal executes one shikari-internal convert flow
// over staged bytes. scopeHosts is required for URL-bearing
// imports. Returns context records only; candidate count is 0 by
// construction (import is evidence, not a finding).
func ParseLaneH2Internal(flowID string, data []byte, scopeHosts []string) (LaneE2ParseResult, error) {
	if len(data) == 0 {
		return LaneE2ParseResult{Status: "degraded-empty"}, nil
	}
	switch flowID {
	case "burpsuite.f3-import-burp-site-map":
		if len(scopeHosts) == 0 {
			return LaneE2ParseResult{}, fmt.Errorf("laneH2 burp-import: scope hosts required, unfiltered import refused")
		}
		var urls []string
		var exp laneH2BurpExport
		if err := xml.Unmarshal(data, &exp); err == nil && len(exp.Items) > 0 {
			var sb strings.Builder
			for _, it := range exp.Items {
				sb.WriteString(it.URL)
				sb.WriteString("\n")
			}
			urls = laneH2ScopeFilter(sb.String(), scopeHosts)
		} else {
			urls = laneH2ScopeFilter(string(data), scopeHosts)
		}
		var recs []LaneE2Record
		for _, u := range urls {
			recs = append(recs, laneE2Rec("context", u))
		}
		if len(recs) == 0 {
			return LaneE2ParseResult{Status: "no-records"}, nil
		}
		return LaneE2ParseResult{Records: recs, Status: "parsed"}, nil
	case "interactsh-server.f3-callback-store-review":
		// Staged OAST log lines: protocol + hash of the payload
		// field only. A callback row is context for validate,
		// never a candidate by itself.
		var recs []LaneE2Record
		for _, l := range laneE2Lines(string(data)) {
			proto := "unknown"
			for _, p := range []string{"dns", "http", "https", "smtp", "ldap", "smb", "ftp"} {
				if strings.Contains(strings.ToLower(l), p) {
					proto = p
					break
				}
			}
			recs = append(recs, laneE2Rec("context", "oast-callback:"+proto+":"+laneE2Hash(l)))
		}
		if len(recs) == 0 {
			return LaneE2ParseResult{Status: "no-records"}, nil
		}
		return LaneE2ParseResult{Records: recs, Status: "parsed"}, nil
	default:
		return LaneE2ParseResult{}, fmt.Errorf("laneH2 internal: %s is not a shikari-internal convert flow", flowID)
	}
}
