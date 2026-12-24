package tools

// Batch09 P105-P116 generic-parser real shapes (live lab 16 Dec
// 2026, loopback + archive probes). Dedicated runner parsers stay
// primary; this adapter must not drop or misroute the same
// records:
//   - gospider JS lines are "[url] - [code-200] - <url>".
//   - ffuf -s prints bare found words (no host/status); JSON
//     form carries results[].url/status.
//   - dirsearch report is {info, results:[{url,status,...}]}.
//   - nosqli get-parameter verdict is FP-prone (fired on a safe
//     reflecting endpoint) -> Context, never Candidate.
//   - x8 real lines are "param: page N -> M" + GET summary.
//   - arjun -oJ is {url:{method,params:[...]}} (list shape).
//   - gf lines may carry grep prefixes; non-URL noise dropped.
//   - unfurl keys/paths/apexes/formatted are Param/Context/
//     Endpoint, never Host/Tech.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

var (
	b9X8Diff    = regexp.MustCompile(`^([A-Za-z0-9_\-\.]+)(=[^:\s]*)?: page \d+ -> \d+`)
	b9X8Summary = regexp.MustCompile(`^GET\s+(\S+)\s+%\s+(.+)$`)
	b9X8Legacy  = regexp.MustCompile(`^\[\+\]\s+(\S+)\s+\(([^)]*)\)`)
)

// ParseBatch09 parses the batch09 tools' real output shapes.
func ParseBatch09(c ToolContract, raw string) []ParsedRecord {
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
	case "archive-url-lines", "crawl-url-lines", "gf-lines":
		for _, line := range lines {
			for _, u := range urlRe.FindAllString(line, -1) {
				u = strings.TrimRight(u, ".,;")
				add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: b8HostOf(u)})
			}
		}
	case "ffuf-lines":
		// JSON form first: {results:[{url,status,...}]}
		var rep struct {
			Results []struct {
				URL    string `json:"url"`
				Status int    `json:"status"`
			} `json:"results"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(raw)), &rep) == nil && len(rep.Results) > 0 {
			for _, r := range rep.Results {
				add(ParsedRecord{Kind: KindEndpoint, Value: r.URL, Host: b8HostOf(r.URL),
					Fields: map[string]string{"status": strconv.Itoa(r.Status)}})
			}
			break
		}
		for _, line := range lines {
			w := strings.TrimSpace(line)
			if w == "" || strings.Contains(w, " ") {
				continue
			}
			if strings.HasPrefix(w, "http://") || strings.HasPrefix(w, "https://") {
				add(ParsedRecord{Kind: KindEndpoint, Value: w, Host: b8HostOf(w)})
				continue
			}
			// Bare found word: path context only, no host is
			// invented (the runner joins it to its base).
			add(ParsedRecord{Kind: KindContext, Value: "/" + strings.TrimPrefix(w, "/"),
				Fields: map[string]string{"class": "ffuf-found-path"}})
		}
	case "dirsearch-json":
		var rep struct {
			Results []struct {
				URL    string `json:"url"`
				Status int    `json:"status"`
				Length int    `json:"content-length"`
			} `json:"results"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(raw)), &rep) == nil {
			for _, r := range rep.Results {
				add(ParsedRecord{Kind: KindEndpoint, Value: r.URL, Host: b8HostOf(r.URL),
					Fields: map[string]string{"status": strconv.Itoa(r.Status),
						"content-length": strconv.Itoa(r.Length)}})
			}
		}
	case "nosqli-verdict-lines":
		lower := strings.ToLower(raw)
		strong := strings.Contains(lower, "found error based nosql injection") ||
			strings.Contains(lower, "found boolean based nosql injection") ||
			strings.Contains(lower, "found time based nosql injection")
		weak := strings.Contains(lower, "found get parameter nosql injection")
		// URL/param lines ride with the verdict block.
		u, param := "", ""
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "URL:") {
				u = strings.TrimSpace(strings.TrimPrefix(t, "URL:"))
			}
			if strings.HasPrefix(t, "param:") {
				param = strings.TrimSpace(strings.TrimPrefix(t, "param:"))
			}
		}
		if strong && u != "" {
			add(ParsedRecord{Kind: KindCandidate, Value: u, Host: b8HostOf(u),
				Fields: map[string]string{"class": "nosql-injection", "param": param}})
		} else if weak && u != "" {
			add(ParsedRecord{Kind: KindContext, Value: u, Host: b8HostOf(u),
				Fields: map[string]string{"class": "nosqli-get-parameter-weak-fp-prone", "param": param}})
		}
	case "x8-lines":
		// JSON form: [{url, found_params:[{name}]}]
		var arr []struct {
			URL         string `json:"url"`
			FoundParams []struct {
				Name string `json:"name"`
			} `json:"found_params"`
		}
		trimmed := strings.TrimSpace(raw)
		if i := strings.Index(trimmed, "[{"); i >= 0 {
			if json.Unmarshal([]byte(trimmed[i:]), &arr) == nil && len(arr) > 0 {
				for _, e := range arr {
					for _, p := range e.FoundParams {
						add(ParsedRecord{Kind: KindParam, Value: p.Name, Host: b8HostOf(e.URL),
							Fields: map[string]string{"url": e.URL}})
					}
				}
				break
			}
		}
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if m := b9X8Diff.FindStringSubmatch(t); m != nil {
				add(ParsedRecord{Kind: KindParam, Value: m[1]})
				continue
			}
			if m := b9X8Legacy.FindStringSubmatch(t); m != nil {
				add(ParsedRecord{Kind: KindParam, Value: m[1]})
				continue
			}
			if m := b9X8Summary.FindStringSubmatch(t); m != nil {
				for _, p := range strings.Split(m[2], ",") {
					p = strings.TrimSpace(p)
					if i := strings.Index(p, "="); i > 0 {
						p = p[:i]
					}
					add(ParsedRecord{Kind: KindParam, Value: p, Host: b8HostOf(m[1]),
						Fields: map[string]string{"url": m[1]}})
				}
			}
		}
	case "arjun-json":
		var obj map[string]struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(raw)), &obj) == nil {
			for u, e := range obj {
				var list []string
				if json.Unmarshal(e.Params, &list) != nil {
					var dict map[string]any
					if json.Unmarshal(e.Params, &dict) == nil {
						for k := range dict {
							list = append(list, k)
						}
					}
				}
				for _, p := range list {
					add(ParsedRecord{Kind: KindParam, Value: p, Host: b8HostOf(u),
						Fields: map[string]string{"url": u, "method": e.Method}})
				}
			}
		}
	case "unfurl-lines":
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			switch {
			case strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://"):
				add(ParsedRecord{Kind: KindEndpoint, Value: t, Host: b8HostOf(t)})
			case strings.HasPrefix(t, "/"):
				add(ParsedRecord{Kind: KindContext, Value: t,
					Fields: map[string]string{"class": "unfurl-path"}})
			case hostRe.MatchString(strings.ToLower(t)):
				add(ParsedRecord{Kind: KindContext, Value: t,
					Fields: map[string]string{"class": "unfurl-apex"}})
			default:
				add(ParsedRecord{Kind: KindParam, Value: t})
			}
		}
	}
	return out
}
