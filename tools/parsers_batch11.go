package tools

// Batch11 P129-P136 generic-parser real shapes (live lab 16 Dec
// 2026, .invalid hosts + fake buckets):
//   - subjack/subzy -o .json: array of {subdomain,vulnerable,
//     service,nonexist_domain}; only vulnerable rows are candidates.
//   - subzy --output JSON: rows {subdomain,status,service,
//     vulnerable}; lab proved rows can be FEWER than targets
//     (1 row for 2 targets) -- parser never invents the missing.
//   - SubOver stdout: [VULNERABLE] host lines only; silence with
//     a valid providers.json is the clean shape (runner gates).
//   - sslyze --json_out: server_scan_results[] with per-command
//     accepted_cipher_suites; TLS context, never a candidate.
//   - cloudlist -json JSONL: own-account assets; dns_name/IP are
//     Context (recorded, scope-flagged by runner, never probed
//     from here), private IPs dropped.
//   - s3scanner -json JSONL: nested {bucket:{name,exists,
//     perm_all_users_read,...}}; perm is tri-state (1 allowed,
//     0 denied, 2 unknown -- lab fake buckets: exists 0, perms 2).
//     Only exists=1 + perm_all_users_read=1 is public-read.
//     owner_id/display_name are never carried.
//   - interactsh-client -json JSONL interactions: callback
//     evidence Context; raw-request first line only, token in
//     path is the attribution (runner matches, parser records).

import (
	"encoding/json"
	"fmt"
	"strings"
)

func ParseBatch11(c ToolContract, raw string) []ParsedRecord {
	seen := map[string]bool{}
	var out []ParsedRecord
	add := func(r ParsedRecord) {
		key := r.Kind + "|" + strings.ToLower(r.Value)
		if r.Value == "" || seen[key] {
			return
		}
		seen[key] = true
		r.Source = c.Name
		out = append(out, r)
	}
	switch c.ParserKind {
	case "subjack-json", "subzy-json":
		var rows []struct {
			Subdomain  string `json:"subdomain"`
			Target     string `json:"target"`
			Host       string `json:"host"`
			Service    string `json:"service"`
			Status     string `json:"status"`
			Vulnerable *bool  `json:"vulnerable"`
		}
		if json.Unmarshal([]byte(raw), &rows) != nil {
			return nil
		}
		for _, r := range rows {
			host := strings.ToLower(strings.TrimSpace(r.Subdomain))
			if host == "" {
				host = strings.ToLower(strings.TrimSpace(r.Target))
			}
			if host == "" {
				host = strings.ToLower(strings.TrimSpace(r.Host))
			}
			vuln := r.Vulnerable != nil && *r.Vulnerable
			if r.Status != "" {
				vuln = strings.EqualFold(r.Status, "vulnerable")
			}
			if host == "" || !vuln {
				continue
			}
			add(ParsedRecord{Kind: KindCandidate, Value: "https://" + host, Host: host,
				Fields: map[string]string{"class": "subdomain-takeover", "service": r.Service}})
		}
	case "subover-lines":
		for _, line := range strings.Split(raw, "\n") {
			up := strings.ToUpper(line)
			if !strings.Contains(up, "VULNERABLE") || strings.Contains(up, "NOT VULNERABLE") {
				continue
			}
			for _, f := range strings.Fields(line) {
				h := strings.ToLower(strings.Trim(f, ".,;)]}/\\\"'"))
				h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
				if hostRe.MatchString(h) {
					add(ParsedRecord{Kind: KindCandidate, Value: "https://" + h, Host: h,
						Fields: map[string]string{"class": "subdomain-takeover"}})
					break
				}
			}
		}
	case "sslyze-json":
		var doc struct {
			Results []struct {
				Location struct {
					Hostname string `json:"hostname"`
					Port     int    `json:"port"`
				} `json:"server_location"`
				ScanResult map[string]struct {
					Status string `json:"status"`
					Result *struct {
						Accepted []struct {
							CipherSuite struct {
								Name string `json:"name"`
							} `json:"cipher_suite"`
						} `json:"accepted_cipher_suites"`
						IsVulnerable *bool `json:"is_vulnerable_to_heartbleed"`
					} `json:"result"`
				} `json:"scan_result"`
			} `json:"server_scan_results"`
		}
		if json.Unmarshal([]byte(raw), &doc) != nil {
			return nil
		}
		protoName := map[string]string{
			"ssl_2_0_cipher_suites": "SSLv2", "ssl_3_0_cipher_suites": "SSLv3",
			"tls_1_0_cipher_suites": "TLSv1.0", "tls_1_1_cipher_suites": "TLSv1.1",
			"tls_1_2_cipher_suites": "TLSv1.2", "tls_1_3_cipher_suites": "TLSv1.3",
		}
		for _, r := range doc.Results {
			host := strings.ToLower(r.Location.Hostname)
			if host == "" {
				continue
			}
			var protos []string
			heartbleed := ""
			for key, name := range protoName {
				if cmd, ok := r.ScanResult[key]; ok && cmd.Result != nil && len(cmd.Result.Accepted) > 0 {
					protos = append(protos, fmt.Sprintf("%s:%d", name, len(cmd.Result.Accepted)))
				}
			}
			if cmd, ok := r.ScanResult["heartbleed"]; ok && cmd.Result != nil && cmd.Result.IsVulnerable != nil {
				heartbleed = fmt.Sprintf("%v", *cmd.Result.IsVulnerable)
			}
			add(ParsedRecord{Kind: KindContext, Value: host, Host: host,
				Fields: map[string]string{"class": "tls", "protocols": strings.Join(protos, ","), "heartbleed": heartbleed}})
		}
	case "cloudlist-jsonl":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var r struct {
				Provider   string `json:"provider"`
				Service    string `json:"service"`
				DNSName    string `json:"dns_name"`
				PublicIPv4 string `json:"public_ipv4"`
				Public     bool   `json:"public"`
			}
			if json.Unmarshal([]byte(line), &r) != nil {
				continue
			}
			val := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.DNSName), "."))
			if val == "" {
				val = strings.TrimSpace(r.PublicIPv4)
			}
			if val == "" {
				continue
			}
			add(ParsedRecord{Kind: KindContext, Value: val, Host: val,
				Fields: map[string]string{"class": "cloud-asset", "provider": r.Provider, "service": r.Service}})
		}
	case "s3scanner-jsonl":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var r struct {
				Bucket struct {
					Name         string `json:"name"`
					Region       string `json:"region"`
					Exists       int    `json:"exists"`
					PermAllRead  int    `json:"perm_all_users_read"`
					PermAllWrite int    `json:"perm_all_users_write"`
					PermAuthRead int    `json:"perm_auth_users_read"`
				} `json:"bucket"`
			}
			if json.Unmarshal([]byte(line), &r) != nil || r.Bucket.Name == "" {
				continue
			}
			if r.Bucket.Exists != 1 || r.Bucket.PermAllRead != 1 {
				continue // not-exists / denied / unknown(2) never public
			}
			add(ParsedRecord{Kind: KindCandidate, Value: strings.ToLower(r.Bucket.Name),
				Fields: map[string]string{"class": "s3-public-read", "region": r.Bucket.Region,
					"all_write": fmt.Sprintf("%d", r.Bucket.PermAllWrite), "auth_read": fmt.Sprintf("%d", r.Bucket.PermAuthRead)}})
		}
	case "interactsh-jsonl":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var r struct {
				Protocol      string `json:"protocol"`
				FullID        string `json:"full-id"`
				RemoteAddress string `json:"remote-address"`
				Timestamp     string `json:"timestamp"`
			}
			if json.Unmarshal([]byte(line), &r) != nil || r.Protocol == "" {
				continue
			}
			add(ParsedRecord{Kind: KindContext, Value: r.Protocol + " " + r.FullID,
				Fields: map[string]string{"class": "oast-callback", "remote": r.RemoteAddress, "at": r.Timestamp}})
		}
	}
	return out
}
