package tools

// Batch10 P117-P128 generic-parser real shapes (live lab 16 Dec
// 2026, loopback). Dedicated runner parsers stay primary; this
// adapter must not drop or misroute the same records, and must
// never carry a secret value:
//   - qsreplace/subjs/page-fetch/sourcemapper emit URL lines
//     (fuzzable / JS / extracted endpoints).
//   - jsluice urls/secrets are JSONL; secrets carry raw values
//     in data/context -- hashed here, never stored.
//   - trufflehog filesystem --json is NDJSON with Raw -- hashed.
//   - bxss stdout alone is never a candidate (callback is the
//     evidence); injected URLs are Context only.
//   - nuclei -jsonl: template-id + matched-at + info.severity.
//   - afrog -json is a JSON ARRAY file (not JSONL).
//   - afrog stdout finding lines carry a bracketed severity;
//     banner/info lines without a URL are not findings.
//   - mapcidr emits bare IPs: Context (inventory for port
//     routing, never a Host record that routes to probers
//     without scope-CIDR authorisation).
//   - s3enum emits bare bucket names: Host-shaped candidates
//     for s3scanner, existence is not public-read.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"regexp"
	"sort"
	"strings"
)

var (
	b10BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{2,62}$`)
)

func b10Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseBatch10 parses the batch10 tools' real output shapes.
func ParseBatch10(c ToolContract, raw string) []ParsedRecord {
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
	lines := strings.Split(raw, "\n")
	switch c.ParserKind {
	case "qsreplace-lines", "subjs-lines", "pagefetch-lines", "sourcemapper-lines":
		for _, line := range lines {
			for _, u := range urlRe.FindAllString(line, -1) {
				u = strings.TrimRight(u, ".,;")
				add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: b8HostOf(u)})
			}
		}
	case "jsluice-jsonl":
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) != nil {
				continue
			}
			if u, _ := m["url"].(string); u != "" {
				// Relative paths stay relative here; the runner
				// resolves against the staged file's origin and
				// scope-checks. EXPR placeholders are context,
				// never a routable endpoint.
				kind := KindEndpoint
				if strings.Contains(u, "EXPR") {
					kind = KindContext
				}
				add(ParsedRecord{Kind: kind, Value: u, Host: b8HostOf(u),
					Fields: map[string]string{"class": "jsluice-url"}})
				continue
			}
			if kind, _ := m["kind"].(string); kind != "" {
				data, _ := m["data"].(map[string]any)
				if len(data) == 0 {
					continue
				}
				keys := make([]string, 0, len(data))
				for k := range data {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				var parts []string
				for _, k := range keys {
					b, _ := json.Marshal(data[k])
					parts = append(parts, k+"="+string(b))
				}
				add(ParsedRecord{Kind: KindSecret, Value: b10Hash(strings.Join(parts, "\n")),
					Fields: map[string]string{"class": kind, "verified": "false"}})
			}
		}
	case "trufflehog-jsonl":
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var m struct {
				DetectorName string `json:"DetectorName"`
				Raw          string `json:"Raw"`
				Verified     bool   `json:"Verified"`
			}
			if json.Unmarshal([]byte(line), &m) != nil || m.Raw == "" || m.DetectorName == "" {
				continue
			}
			// Verified must be false by construction
			// (--no-verification); record what the tool said,
			// never upgrade it here.
			v := "false"
			if m.Verified {
				v = "true"
			}
			add(ParsedRecord{Kind: KindSecret, Value: b10Hash(m.Raw),
				Fields: map[string]string{"class": m.DetectorName, "verified": v}})
		}
	case "bxss-lines":
		// Injection log lines only. A candidate requires an
		// OAST callback observed by the runner; stdout URLs
		// are Context so they can never route as findings.
		for _, line := range lines {
			for _, u := range urlRe.FindAllString(line, -1) {
				u = strings.TrimRight(u, ".,;")
				add(ParsedRecord{Kind: KindContext, Value: u, Host: b8HostOf(u),
					Fields: map[string]string{"class": "bxss-injected-no-callback-evidence"}})
			}
		}
	case "nuclei-jsonl":
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var m struct {
				TemplateID string `json:"template-id"`
				MatchedAt  string `json:"matched-at"`
				Info       struct {
					Name     string `json:"name"`
					Severity string `json:"severity"`
				} `json:"info"`
			}
			if json.Unmarshal([]byte(line), &m) != nil || m.TemplateID == "" || m.MatchedAt == "" {
				continue
			}
			add(ParsedRecord{Kind: KindCandidate, Value: m.MatchedAt, Host: b8HostOf(m.MatchedAt),
				Fields: map[string]string{"class": m.TemplateID, "severity": m.Info.Severity, "name": m.Info.Name}})
		}
	case "afrog-json":
		trimmed := strings.TrimSpace(raw)
		var hits []struct {
			Target     string `json:"target"`
			FullTarget string `json:"fulltarget"`
			ID         string `json:"id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if json.Unmarshal([]byte(trimmed), &hits) != nil {
			// Truncated stream: close the array and retry once
			// (same tolerance as the runner parser).
			if strings.HasPrefix(trimmed, "[") && !strings.HasSuffix(trimmed, "]") {
				_ = json.Unmarshal([]byte(trimmed+"]"), &hits)
			}
		}
		for _, h := range hits {
			target := h.FullTarget
			if target == "" {
				target = h.Target
			}
			if target == "" || h.ID == "" {
				continue
			}
			add(ParsedRecord{Kind: KindCandidate, Value: target, Host: b8HostOf(target),
				Fields: map[string]string{"class": h.ID, "severity": h.Info.Severity, "name": h.Info.Name}})
		}
	case "mapcidr-lines":
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if net.ParseIP(line) == nil {
				continue
			}
			add(ParsedRecord{Kind: KindContext, Value: line, Host: line,
				Fields: map[string]string{"class": "mapcidr-ip-inventory-not-probed"}})
		}
	case "s3enum-lines":
		for _, line := range lines {
			b := strings.ToLower(strings.TrimSpace(line))
			if !b10BucketRe.MatchString(b) {
				continue
			}
			add(ParsedRecord{Kind: KindHost, Value: b, Host: b,
				Fields: map[string]string{"class": "s3-bucket-candidate-existence-only"}})
		}
	}
	return out
}
