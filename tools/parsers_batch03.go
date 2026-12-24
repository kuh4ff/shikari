package tools

// Batch03 (per-tool program, contract-only P033-P044): dedicated
// parsers for tools whose real output shape the generic adapter
// misread. Evidence: loopback lab 16 Dec (kxss/sqlmap/ghauri live
// shapes), upstream docs for the not-installed tools (whatweb
// --log-json, wpscan --format json, searchsploit --json
// RESULTS_EXPLOIT, joomscan [+] section / [++] finding lines).
// Wrong-format input errors loudly; an honest empty result parses
// to zero records without error. No parser here ever creates a
// finding from a banner/header line.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ParseWhatWebJSON parses `whatweb -a=1 --log-json=<file>` output:
// a JSON array of {target, http_status, plugins:{Name:{string,
// version}}}. One Tech record per plugin (Email dropped: scraped
// addresses are third-party personal data, never fingerprint
// input). Brief-log text is the wrong format and errors.
func ParseWhatWebJSON(data []byte) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("tools: whatweb --log-json output is a JSON array (wrong format? brief log fed to parser)")
	}
	var rows []struct {
		Target  string `json:"target"`
		Plugins map[string]struct {
			String  []string `json:"string"`
			Version []string `json:"version"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("tools: whatweb JSON unparsable: %w", err)
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, r := range rows {
		host := ""
		if u, err := url.Parse(r.Target); err == nil {
			host = u.Hostname()
		}
		if host == "" {
			host = strings.ToLower(strings.TrimSpace(r.Target))
		}
		names := make([]string, 0, len(r.Plugins))
		for name := range r.Plugins {
			if !strings.EqualFold(name, "Email") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			tech := name
			p := r.Plugins[name]
			if len(p.Version) > 0 {
				tech += "[" + strings.Join(p.Version, ", ") + "]"
			}
			value := host + "|" + tech
			if seen[value] {
				continue
			}
			seen[value] = true
			out = append(out, ParsedRecord{Kind: KindTech, Value: value, Host: host,
				Source: "whatweb", Fields: map[string]string{"tech": tech}})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out, nil
}

var kxssLineRe = regexp.MustCompile(`^URL: (\S+) Param: (\S+) Unfiltered: \[(.*)\]$`)

// ParseKXSSLines parses Emoe/kxss stdout (live loopback shape
// 16 Dec): "URL: <url> Param: <p> Unfiltered: [<chars>]". One
// Candidate per (url,param) with the unfiltered char set as a
// routing field — the generic URL extractor dropped both. A line
// that is not this shape is ignored (kxss prints nothing else);
// empty input is an honest zero.
func ParseKXSSLines(raw string) ([]ParsedRecord, error) {
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, line := range strings.Split(raw, "\n") {
		m := kxssLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		key := m[1] + "\n" + m[2]
		if seen[key] {
			continue
		}
		seen[key] = true
		host := ""
		if u, err := url.Parse(m[1]); err == nil {
			host = u.Hostname()
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: m[1], Host: host,
			Source: "kxss",
			Fields: map[string]string{"class": "xss", "param": m[2], "unfiltered": strings.TrimSpace(m[3])}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out, nil
}

// ParseSQLITechniques parses sqlmap/ghauri confirmer stdout: the
// "Parameter: <p> (<place>)" block followed by "Type: <technique>"
// lines (live loopback shape 16 Dec, both tools). Only Type lines
// under the requested param count. The explicit negative ("do not
// appear to be injectable" / "does not seem to be injectable")
// parses to zero without error; output with neither a Parameter
// block nor the negative marker errors — a banner is not a zero.
func ParseSQLITechniques(raw, param string) ([]ParsedRecord, error) {
	if strings.TrimSpace(param) == "" {
		return nil, fmt.Errorf("tools: sqli technique parse needs the tested param")
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	cur := ""
	sawBlock := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Parameter:") {
			sawBlock = true
			cur = ""
			if f := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "Parameter:"))); len(f) > 0 {
				cur = f[0]
			}
			continue
		}
		if strings.HasPrefix(line, "Type:") && cur == param {
			tech := strings.TrimSpace(strings.TrimPrefix(line, "Type:"))
			if tech != "" && !seen[tech] {
				seen[tech] = true
				out = append(out, ParsedRecord{Kind: KindCandidate, Value: param + "|" + tech,
					Source: "sqli-confirmer",
					Fields: map[string]string{"class": "sqli", "param": param, "technique": tech}})
			}
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "do not appear to be injectable") ||
		strings.Contains(lower, "does not seem to be injectable") ||
		strings.Contains(lower, "not injectable") {
		return nil, nil // honest negative
	}
	if !sawBlock {
		return nil, fmt.Errorf("tools: sqli confirmer output has no Parameter block and no negative verdict (banner/error fed to parser?)")
	}
	return nil, nil
}

// ParseSearchsploitJSON parses `searchsploit --json <product>`
// output: ONE object {SEARCH, DB_PATH_EXPLOIT, RESULTS_EXPLOIT:
// [{Title, EDB-ID, Date, Type, Platform, Path}], RESULTS_SHELLCODE,
// RESULTS_PAPER}. The pre-batch03 runner parser expected a bare
// array, so every real lookup parsed to zero and errored. Rows
// are Context (correlation reference), never Candidates: a
// known-exploit title for a fingerprinted version is not a
// finding. Empty RESULTS_* is an honest zero.
func ParseSearchsploitJSON(data []byte) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("tools: searchsploit --json output empty (database installed?)")
	}
	if !strings.HasPrefix(trimmed, "{") {
		return nil, fmt.Errorf("tools: searchsploit --json output is one object with RESULTS_EXPLOIT (wrong format? table fed to parser)")
	}
	var doc struct {
		ResultsExploit []map[string]any `json:"RESULTS_EXPLOIT"`
		ResultsPaper   []map[string]any `json:"RESULTS_PAPER"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("tools: searchsploit JSON unparsable: %w", err)
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	add := func(rows []map[string]any, kind string) {
		for _, m := range rows {
			title, _ := m["Title"].(string)
			title = strings.TrimSpace(title)
			if title == "" || seen[title] {
				continue
			}
			seen[title] = true
			fields := map[string]string{"result_kind": kind}
			for _, k := range []string{"EDB-ID", "Date", "Type", "Platform", "Path"} {
				if v, ok := m[k].(string); ok && v != "" {
					fields[strings.ToLower(k)] = v
				}
			}
			out = append(out, ParsedRecord{Kind: KindContext, Value: truncate(title, 200),
				Source: "exploitdb", Fields: fields})
		}
	}
	add(doc.ResultsExploit, "exploit")
	add(doc.ResultsPaper, "paper")
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out, nil
}

// ParseJoomscanLines parses joomscan stdout (Kali documented
// shape): "[+] <section>" headers, "[++] <finding>" result lines.
// The pre-batch03 runner took [+] headers as candidates and
// dropped every [++] finding — exactly inverted. Negative result
// lines ("not vulnerable", "are not found", "not found") are
// honest negatives, not candidates.
func ParseJoomscanLines(raw string) ([]ParsedRecord, error) {
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[++]") {
			continue
		}
		text := strings.TrimSpace(strings.TrimPrefix(line, "[++]"))
		lower := strings.ToLower(text)
		if text == "" || strings.Contains(lower, "not vulnerable") ||
			strings.Contains(lower, "are not found") ||
			strings.Contains(lower, "not found") ||
			strings.Contains(lower, "no vulnerabilities") {
			continue
		}
		if seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: truncate(text, 200),
			Source: "joomscan", Fields: map[string]string{"class": "joomla"}})
	}
	return out, nil
}
