package tools

// Batch02 (per-tool program, contract-only P021-P032): dedicated
// parsers for tools whose real output shape the generic adapter
// silently dropped (masscan -oJ JSON array, rustscan greppable
// list, dnsrecon -j JSON) or could not scope-filter (findomain).
// Wrong-format input errors loudly (nmap lesson); an honest empty
// result parses to zero records without error.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func inScopeHost(host, target string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	return host == target || strings.HasSuffix(host, "."+target)
}

// ParseFindomain parses `findomain -t <target> -q` stdout: one
// subdomain per line, but -q still prints fatal / not-found
// messages. Only in-scope hostnames become Host records;
// out-of-scope names (related-domain expansion) are dropped and
// counted by the caller via the input/output difference.
func ParseFindomain(raw, target string) ([]ParsedRecord, error) {
	if strings.TrimSpace(target) == "" {
		return nil, fmt.Errorf("tools: findomain parse needs the target for scope filtering")
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, line := range strings.Split(raw, "\n") {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if host == "" || seen[host] || !hostRe.MatchString(host) {
			continue
		}
		if !inScopeHost(host, target) {
			continue
		}
		seen[host] = true
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host, Source: "findomain"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out, nil
}

// ParseDnsreconJSON parses `dnsrecon -d <target> -t std,axfr
// -j <file>` output: a JSON array of record objects. Host records
// are the in-scope names (domain field, plus NS/MX/CNAME targets
// that are in scope); addresses ride along as a field. Console
// text ([*]/[+] lines) is the wrong format and errors.
func ParseDnsreconJSON(data []byte, target string) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("tools: dnsrecon -j output is a JSON array (wrong format? console text fed to parser)")
	}
	var rows []struct {
		Domain  string `json:"domain"`
		Type    string `json:"type"`
		Target  string `json:"target"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("tools: dnsrecon JSON unparsable: %w", err)
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	add := func(host, typ, addr string) {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || seen[host] || !hostRe.MatchString(host) || !inScopeHost(host, target) {
			return
		}
		seen[host] = true
		fields := map[string]string{"record_type": typ}
		if addr != "" {
			fields["address"] = addr
		}
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host, Source: "dnsrecon", Fields: fields})
	}
	axfr := 0
	for _, r := range rows {
		if strings.EqualFold(r.Type, "AXFR") {
			axfr++
			continue
		}
		add(r.Domain, r.Type, r.Address)
		if r.Target != "" {
			add(r.Target, r.Type, "")
		}
	}
	if axfr > 0 {
		// Zone-transfer success is candidate-grade; proof is
		// count only, zone contents are never stored verbatim.
		out = append(out, ParsedRecord{Kind: KindCandidate,
			Value: "dnsrecon AXFR zone transfer succeeded for " + strings.ToLower(target),
			Host:  strings.ToLower(target), Source: "dnsrecon",
			Fields: map[string]string{"class": "dns", "axfr_records": strconv.Itoa(axfr)}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out, nil
}
