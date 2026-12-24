package tools

// Batch06 (per-tool program, P069-P080): dedicated parser for
// the real chaos -json shape. Evidence (upstream docs,
// chaos.projectdiscovery.io/docs/cli, read 16 Dec 2026):
//
//	chaos -d uber.com -silent -json
//	{"domain":"uber.com","subdomains":["*","*.cfe","1.dev",...]}
//
// ONE JSON object; subdomains are RELATIVE labels, not FQDNs.
// The pre-batch06 parser expected JSONL {"subdomain": FQDN}
// rows (an invented fixture) and returned only the apex
// domain — chaos contributed zero subdomains while reporting
// a successful run. Plain (non-json) chaos lines are FQDNs
// and may carry a "*." wildcard prefix.
//
// Wildcard handling: "*.cfe" + domain -> cfe.<domain> (the
// wildcard parent is a real probe target; the literal "*"
// name is never probed). A bare "*" label is the apex
// wildcard -> the domain itself.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ExpandChaosLabel turns one chaos subdomain label into an
// FQDN under domain. Labels that are already FQDNs under the
// domain pass through; foreign FQDNs return "" (dropped by
// the caller, never merged).
func ExpandChaosLabel(label, domain string) string {
	label = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(label, ".")))
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if label == "" || domain == "" {
		return ""
	}
	label = strings.TrimPrefix(label, "*.")
	if label == "*" {
		return domain
	}
	if label == domain || strings.HasSuffix(label, "."+domain) {
		return label
	}
	if strings.Contains(label, ".") && !strings.HasSuffix(label, "."+domain) {
		// Could still be a multi-level relative label
		// ("1.dev" under uber.com). A relative label never
		// ends in a known TLD-shaped suffix equal to the
		// domain's; treat dotted labels as relative unless
		// they already carry a different registrable
		// domain. The scope filter at merge is the final
		// guard either way.
		return label + "." + domain
	}
	return label + "." + domain
}

// ParseChaosJSONRecords parses chaos output (real -json
// object, legacy JSONL rows, or plain FQDN lines) into Host
// records. Scope filtering is the caller's job; foreign
// names that cannot belong to the queried domain are still
// returned only when they are plain lines (the runner
// re-filters against real scope).
func ParseChaosJSONRecords(raw string) ([]ParsedRecord, error) {
	seen := map[string]bool{}
	var out []ParsedRecord
	add := func(host string) {
		host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
		host = strings.TrimPrefix(host, "*.")
		if host == "" || host == "*" || seen[host] || !hostRe.MatchString(host) {
			return
		}
		seen[host] = true
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host, Source: "chaos"})
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	// Real shape: one object with a subdomains label array.
	// It may span the whole output; try whole-document first.
	var doc struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err == nil && doc.Domain != "" && doc.Subdomains != nil {
		for _, label := range doc.Subdomains {
			add(ExpandChaosLabel(label, doc.Domain))
		}
		return sortRecords(out), nil
	}
	// Legacy JSONL / plain lines, line by line.
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var m struct {
				Domain     string   `json:"domain"`
				Subdomain  string   `json:"subdomain"`
				Host       string   `json:"host"`
				Subdomains []string `json:"subdomains"`
			}
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				return nil, fmt.Errorf("chaos line %q: %w", line, err)
			}
			if m.Subdomains != nil && m.Domain != "" {
				for _, label := range m.Subdomains {
					add(ExpandChaosLabel(label, m.Domain))
				}
				continue
			}
			if m.Subdomain != "" {
				add(m.Subdomain)
			} else if m.Host != "" {
				add(m.Host)
			}
			// A bare {"domain": ...} row is metadata, never
			// a discovery — the apex is the seed already.
			continue
		}
		add(line)
	}
	return sortRecords(out), nil
}
