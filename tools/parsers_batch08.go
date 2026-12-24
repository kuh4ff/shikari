package tools

// Batch08 P093-P104 generic-parser real shapes (live lab 16 Dec
// 2026, loopback). Dedicated runner parsers stay primary; this
// adapter must not drop or misroute the same records:
//   - origin IPs (cdnstrip/cut-cdn) are Context, never Host --
//     a Host record routes to probers and an origin may be OOS.
//   - katana JSONL nests the URL under request.url.
//   - tlsx SANs become Host records only as context here; the
//     runner re-filters against real scope before routing.
//   - shortscan/wafme0w/webanalyze/wpprobe/nextr4y/favirecon
//     shapes below are the installed binaries' output, not the
//     tech-lines/url-lines guesses they carried before.

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func b8Maps(raw string) []map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var arr []map[string]any
	if json.Unmarshal([]byte(raw), &arr) == nil {
		return arr
	}
	var one map[string]any
	if json.Unmarshal([]byte(raw), &one) == nil && len(one) > 0 {
		return []map[string]any{one}
	}
	var out []map[string]any
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func b8Str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case float64:
			return strconv.FormatInt(int64(v), 10)
		case bool:
			if v {
				return "true"
			}
			return "false"
		}
	}
	return ""
}

func b8List(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case []any:
			var out []string
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				} else if mm, ok := item.(map[string]any); ok {
					if s := b8Str(mm, "name", "title", "value"); s != "" {
						out = append(out, s)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		case string:
			if strings.TrimSpace(v) != "" {
				return []string{strings.TrimSpace(v)}
			}
		}
	}
	return nil
}

func b8HostOf(rawurl string) string {
	if u, err := url.Parse(rawurl); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// ParseBatch08 parses the batch08 tools' real output shapes.
func ParseBatch08(c ToolContract, raw string) []ParsedRecord {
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
	case "origin-ip-lines":
		for _, line := range strings.Split(raw, "\n") {
			ip := strings.TrimSpace(line)
			if net.ParseIP(ip) != nil {
				add(ParsedRecord{Kind: KindContext, Value: ip, Host: ip,
					Fields: map[string]string{"class": "origin-ip-context-only"}})
			}
		}
	case "katana-jsonl":
		for _, m := range b8Maps(raw) {
			u := b8Str(m, "url")
			method := "GET"
			if req, ok := m["request"].(map[string]any); ok {
				if v := b8Str(req, "url", "endpoint"); v != "" { // batch08: katana v1.8 endpoint field
					u = v
				}
				if v := b8Str(req, "method"); v != "" {
					method = strings.ToUpper(v)
				}
			}
			if u != "" {
				add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: b8HostOf(u),
					Fields: map[string]string{"method": method}})
			}
		}
	case "tlsx-jsonl":
		for _, m := range b8Maps(raw) {
			host := strings.ToLower(b8Str(m, "host"))
			if host == "" {
				continue
			}
			ver := b8Str(m, "tls_version", "version")
			cipher := b8Str(m, "cipher")
			add(ParsedRecord{Kind: KindContext, Value: host + "|" + ver + "|" + cipher,
				Host: host, Fields: map[string]string{"class": "tls", "tls_version": ver, "cipher": cipher}})
			for _, san := range b8List(m, "san", "subject_an", "subject_alt_names") {
				san = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(san, "*."), "."))
				if san != "" && san != host {
					add(ParsedRecord{Kind: KindHost, Value: san, Host: san,
						Fields: map[string]string{"class": "tls-san-scope-recheck"}})
				}
			}
		}
	case "uncover-jsonl":
		for _, m := range b8Maps(raw) {
			host := strings.ToLower(b8Str(m, "host"))
			if host == "" {
				host = b8HostOf(b8Str(m, "url"))
			}
			if host == "" {
				host = b8Str(m, "ip")
			}
			host = strings.TrimSuffix(host, ".")
			if host != "" {
				add(ParsedRecord{Kind: KindHost, Value: host, Host: host,
					Fields: map[string]string{"source": b8Str(m, "source"), "port": b8Str(m, "port")}})
			}
		}
	case "favirecon-json":
		for _, m := range b8Maps(raw) {
			host := strings.ToLower(b8Str(m, "host"))
			if host == "" {
				host = b8HostOf(b8Str(m, "url", "input"))
			}
			hash := b8Str(m, "favicon_hash", "hash", "mmh3", "md5")
			techs := b8List(m, "tech", "technology", "technologies", "name")
			if host != "" && len(techs) > 0 {
				add(ParsedRecord{Kind: KindTech, Value: host + "|" + strings.Join(techs, ","),
					Host: host, Fields: map[string]string{"tech": strings.Join(techs, ","), "favicon_hash": hash}})
			} else if hash != "" {
				add(ParsedRecord{Kind: KindContext, Value: host + "|" + hash, Host: host,
					Fields: map[string]string{"class": "favicon-hash", "favicon_hash": hash}})
			}
		}
	case "nextr4y-json":
		for _, m := range b8Maps(raw) {
			base := b8Str(m, "BaseURL", "base_url", "url")
			host := b8HostOf(base)
			if strings.EqualFold(b8Str(m, "DetectionStatus"), "detected") && host != "" {
				add(ParsedRecord{Kind: KindTech, Value: host + "|Next.js", Host: host,
					Fields: map[string]string{"tech": "Next.js"}})
			}
			if v := b8Str(m, "DetectedNextVersion", "next_version"); v != "" && host != "" {
				add(ParsedRecord{Kind: KindTech, Value: host + "|Next.js " + v, Host: host,
					Fields: map[string]string{"tech": "Next.js " + v}})
			}
			if routes, ok := m["Routes"].(map[string]any); ok {
				for route := range routes {
					if strings.HasPrefix(route, "/") && base != "" {
						u := strings.TrimSuffix(base, "/") + route
						add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: host,
							Fields: map[string]string{"class": "nextjs-route"}})
					}
				}
			}
			for _, u := range b8List(m, "DiscoveredURLs", "discovered_urls") {
				add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: b8HostOf(u),
					Fields: map[string]string{"class": "nextjs-discovered"}})
			}
		}
	case "shortscan-jsonl":
		for _, m := range b8Maps(raw) {
			if t := b8Str(m, "type"); t != "" && t != "status" {
				continue
			}
			vuln := b8Str(m, "vulnerable") == "true"
			paths := b8List(m, "paths", "files", "found", "short_paths")
			if vuln {
				add(ParsedRecord{Kind: KindCandidate, Value: "iis-short-filename:" + strings.Join(paths, ","),
					Fields: map[string]string{"class": "iis-8.3", "paths": strings.Join(paths, ",")}})
			} else {
				add(ParsedRecord{Kind: KindContext, Value: "iis-short-filename:not-vulnerable",
					Fields: map[string]string{"class": "iis-8.3-negative"}})
			}
		}
	case "wafme0w-json":
		var walk func(v any, base string)
		walk = func(v any, base string) {
			switch t := v.(type) {
			case map[string]any:
				b := b8Str(t, "target", "url", "base", "host")
				if b == "" {
					b = base
				}
				names := b8List(t, "waf", "waf_name", "detected_waf", "wafs", "detections", "matches", "product") // batch08: outcome.matches[].product
				host := b8HostOf(b)
				if host == "" {
					host = strings.ToLower(b)
				}
				for _, n := range names {
					if host != "" && !strings.EqualFold(n, "none") {
						add(ParsedRecord{Kind: KindTech, Value: host + "|WAF:" + n, Host: host,
							Fields: map[string]string{"tech": "WAF:" + n}})
					}
				}
				for _, child := range t {
					walk(child, b)
				}
			case []any:
				for _, child := range t {
					walk(child, base)
				}
			}
		}
		var doc any
		if json.Unmarshal([]byte(strings.TrimSpace(raw)), &doc) == nil {
			walk(doc, "")
		}
	case "webanalyze-json":
		// Text fallback: older/text output shape "host [Tech1, Tech2]"
		// (the JSON shape below is primary; -output json runner).
		if len(b8Maps(raw)) == 0 {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(line)
				i := strings.Index(line, " [")
				if i <= 0 || !strings.HasSuffix(line, "]") {
					continue
				}
				host := strings.ToLower(strings.TrimSpace(line[:i]))
				tech := strings.TrimSpace(line[i+2 : len(line)-1])
				if host != "" && tech != "" {
					add(ParsedRecord{Kind: KindTech, Value: host + "|" + tech,
						Host: host, Fields: map[string]string{"tech": tech}})
					add(ParsedRecord{Kind: KindHost, Value: host, Host: host})
				}
			}
		}
		for _, m := range b8Maps(raw) {
			host := strings.ToLower(b8Str(m, "hostname", "host"))
			if host == "" {
				host = b8HostOf(b8Str(m, "url"))
			}
			techs := b8List(m, "technologies", "apps", "matches", "tech")
			// rverton shape: {"hostname":..,"matches":[{"app_name":..}]}
			if arr, ok := m["matches"].([]any); ok {
				techs = nil
				for _, item := range arr {
					if mm, ok := item.(map[string]any); ok {
						if s := b8Str(mm, "app_name", "name"); s != "" {
							techs = append(techs, s)
						}
					}
				}
			}
			if host != "" && len(techs) > 0 {
				add(ParsedRecord{Kind: KindTech, Value: host + "|" + strings.Join(techs, ","),
					Host: host, Fields: map[string]string{"tech": strings.Join(techs, ",")}})
				add(ParsedRecord{Kind: KindHost, Value: host, Host: host})
			}
		}
	case "wpprobe-json":
		var walk func(v any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				if arr, ok := t["vulnerabilities"].([]any); ok {
					for _, item := range arr {
						if mm, ok := item.(map[string]any); ok {
							title := b8Str(mm, "title", "name")
							if title != "" {
								add(ParsedRecord{Kind: KindCandidate, Value: title,
									Fields: map[string]string{"class": "wordpress", "severity": b8Str(mm, "severity")}})
							}
						}
					}
				}
				for _, child := range t {
					walk(child)
				}
			case []any:
				for _, child := range t {
					walk(child)
				}
			}
		}
		var doc any
		if json.Unmarshal([]byte(strings.TrimSpace(raw)), &doc) == nil {
			walk(doc)
		}
	}
	return out
}
