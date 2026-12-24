package tools

// Lane N4 parser for the 14 naye tools + Metasploit aux flow.
// One bound parser id, per-tool output shapes inside: JSON where
// the tool emits JSON (wafw00f, retire, graphql-cop, corsy,
// schemathesis report, titus), marker lines where it emits text
// (crlfuzz [VLN], smuggler [+], msfconsole [+]/[-]/[*] inside
// SHIKARI_MSF sentinels), URL lines for paramspider/xnlinkfinder.
// Candidate records stay candidates: a benign twin control must
// confirm before any confirmed claim. Secret values hash-only.

import (
	"encoding/json"
	"strings"
)

func parseLaneN4(tool string, f ToolFlow, raw string) []ParsedRecord {
	raw = stripANSI(raw)
	switch tool {
	case "metasploit":
		return parseMSFConsole(raw)
	case "smuggler":
		return markerLines(raw, "[+]", "candidate:desync")
	case "crlfuzz":
		return markerLines(raw, "[VLN]", "candidate:crlf")
	case "paramspider", "xnlinkfinder":
		return parseURLLines(tool, f, raw)
	case "graphw00f":
		return keywordLines(raw, []string{"engine", "detected", "fingerprint"}, "tech")
	case "jwt_tool":
		return keywordLines(raw, []string{"alg", "none", "weak", "cracked", "vulnerable", "accepted"}, "candidate:jwt")
	case "xsstrike":
		return keywordLines(raw, []string{"vulnerable", "payload", "xss", "reflection"}, "candidate:xss")
	case "clairvoyance":
		return keywordLines(raw, []string{"query", "mutation", "field", "type"}, "asset")
	default:
		if recs := parseLaneN4JSON(tool, raw); len(recs) > 0 {
			return recs
		}
		return parseCandidateRows(tool, f, raw)
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= 'a' && s[j] <= 'z')) {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func markerLines(raw, marker, kind string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, marker) {
			out = append(out, ParsedRecord{Kind: kind, Value: line})
		}
	}
	return out
}

func keywordLines(raw string, keys []string, kind string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		low := strings.ToLower(l)
		if l == "" {
			continue
		}
		for _, k := range keys {
			if strings.Contains(low, k) {
				out = append(out, ParsedRecord{Kind: kind, Value: l})
				break
			}
		}
	}
	return out
}

// parseMSFConsole: only sentinel-bounded marker lines count;
// banner/cache text outside SHIKARI_MSF_BEGIN/END is journal raw,
// never a finding. [+] = observation, [-] = negative control
// evidence, [*] = info. No sentinel END = no records (degraded
// upstream), never clean.
func parseMSFConsole(raw string) []ParsedRecord {
	begin := strings.Index(raw, "SHIKARI_MSF_BEGIN")
	end := strings.Index(raw, "SHIKARI_MSF_END")
	if begin < 0 || end < 0 || end <= begin {
		return nil
	}
	body := raw[begin:end]
	var out []ParsedRecord
	for _, line := range strings.Split(body, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "[+]"):
			out = append(out, ParsedRecord{Kind: "observation", Value: l})
		case strings.HasPrefix(l, "[-]"):
			out = append(out, ParsedRecord{Kind: "negative", Value: l})
		case strings.HasPrefix(l, "[!]"):
			out = append(out, ParsedRecord{Kind: "warning", Value: l})
		}
	}
	return out
}

func parseLaneN4JSON(tool, raw string) []ParsedRecord {
	trim := strings.TrimSpace(raw)
	// retire / corsy / titus / schemathesis: JSON document or array.
	var doc any
	if err := json.Unmarshal([]byte(trim), &doc); err != nil {
		// graphql-cop may emit python-literal style; fall back
		// to keyword lines rather than inventing records.
		if tool == "graphql-cop" {
			return keywordLines(raw, []string{"introspection", "suggestion", "batching", "alias", "mutation", "depth", "vulnerable", "enabled"}, "candidate:graphql-misconfig")
		}
		return nil
	}
	var out []ParsedRecord
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case map[string]any:
			// wafw00f row / retire component / titus rule shapes
			if name, ok := x["waf_name"].(string); ok && name != "" {
				url, _ := x["url"].(string)
				out = append(out, ParsedRecord{Kind: "tech", Value: name, Host: hostOf(url)})
				return
			}
			if comp, ok := x["component"].(string); ok {
				ver, _ := x["version"].(string)
				out = append(out, ParsedRecord{Kind: "candidate:known-cve", Value: comp + "@" + ver})
				return
			}
			if rule, ok := x["rule_id"].(string); ok {
				loc, _ := x["location"].(string)
				out = append(out, ParsedRecord{Kind: "candidate:secret-exposure", Value: rule + "@" + loc})
				return
			}
			for k, vv := range x {
				walk(vv, path+"/"+k)
			}
		case []any:
			for _, vv := range x {
				walk(vv, path)
			}
		case string:
			if strings.HasPrefix(x, "http://") || strings.HasPrefix(x, "https://") {
				out = append(out, ParsedRecord{Kind: "url", Value: x, Host: hostOf(x)})
			}
		}
	}
	walk(doc, "")
	return out
}
