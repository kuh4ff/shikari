package tools

// Batch01 (per-tool program, broken-20): dedicated parsers for the
// tools whose generic shape parser silently misread real output.
// Each parser fails loudly on the wrong format (nmap lesson:
// grepable parser fed XML = silent zero) and never stores a raw
// secret value (fingerprint only).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ParseGitleaksJSON parses a `gitleaks dir|git --report-format
// json` report (JSON array; "[]" = clean). Records carry rule +
// file + line + fingerprint; the Secret/Match value is hashed
// and dropped, never stored. Wrong format (e.g. JSONL or the
// old detect banner) is an error, not zero records.
func ParseGitleaksJSON(data []byte) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("tools: gitleaks report is not a JSON array (wrong format?)")
	}
	var rows []struct {
		RuleID      string `json:"RuleID"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		Secret      string `json:"Secret"`
		Fingerprint string `json:"Fingerprint"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("tools: gitleaks report unparsable: %w", err)
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, r := range rows {
		fp := r.Fingerprint
		if fp == "" && r.Secret != "" {
			sum := sha256.Sum256([]byte(r.Secret))
			fp = "sha256:" + hex.EncodeToString(sum[:])[:16]
		}
		if fp == "" || seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, ParsedRecord{
			Kind: KindSecret, Value: fp, Source: "gitleaks",
			Fields: map[string]string{
				"class": r.RuleID, "file": r.File,
				"line": strconv.Itoa(r.StartLine),
			},
		})
	}
	return out, nil
}

// ParseFeroxJSONL parses `feroxbuster --json` output: JSONL
// (one object per line, NOT a JSON array). Only type=response
// records become endpoints; log/config records are dropped.
// A JSON-array input is the wrong format and errors loudly.
func ParseFeroxJSONL(data []byte) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("tools: feroxbuster --json is JSONL, not a JSON array (wrong format)")
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return nil, fmt.Errorf("tools: feroxbuster JSONL line unparsable: %w", err)
		}
		if m["type"] != "response" {
			continue
		}
		u, _ := m["url"].(string)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		status := ""
		if s, ok := m["status"].(float64); ok {
			status = strconv.Itoa(int(s))
		}
		out = append(out, ParsedRecord{
			Kind: KindEndpoint, Value: u, Source: "feroxbuster",
			Fields: map[string]string{"status": status},
		})
	}
	return out, nil
}

var gobusterLineRe = regexp.MustCompile(`^(\S+)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?`)

// ParseGobusterLines parses `gobuster dir -q --no-progress -e`
// output: "<full-url> (Status: N) [Size: N]" per line. Banner /
// config lines are dropped; a line that looks like a result but
// does not match the grammar is skipped, never guessed.
func ParseGobusterLines(data []byte) []ParsedRecord {
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, line := range strings.Split(string(data), "\n") {
		m := gobusterLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, ParsedRecord{
			Kind: KindEndpoint, Value: m[1], Source: "gobuster",
			Fields: map[string]string{"status": m[2], "size": m[3]},
		})
	}
	return out
}

// RateArithmetic is the budget translation for one tool: the
// argv fragment plus the effective requests/sec it produces at
// the given global per-host budget. Contract rate flags that
// are per-thread / per-directory / concurrency-only must go
// through here so the effective rate never exceeds budget.
func RateArithmetic(tool string, budget int) (argv string, effectiveRPS float64, ok bool) {
	if budget <= 0 {
		budget = 5
	}
	switch strings.ToLower(tool) {
	case "gobuster":
		// --delay is per-thread: rps = threads / delay.
		// 2 threads, delay = 2/budget s -> exactly budget rps.
		delayMs := 2000 / budget
		if delayMs < 1 {
			delayMs = 1
		}
		return fmt.Sprintf("-t 2 --delay %dms", delayMs),
			2.0 / (float64(delayMs) / 1000.0), true
	case "feroxbuster":
		// --rate-limit is per-directory: pin scan-limit 1 so
		// per-directory == global; threads capped at 10.
		return fmt.Sprintf("-t 10 -L 1 --rate-limit %d", budget),
			float64(budget), true
	case "kiterunner":
		// -x conns/host, -j parallel hosts: pin -j 1 (one host
		// at a time under the global limiter), -x 3.
		return "-x 3 -j 1", 0, true // delay-bound; rps not derivable
	case "dalfox":
		// v2 pin: --worker 1 --delay 200ms -> <=5 rps.
		return "--worker 1 --delay 200", 5, true
	case "cariddi":
		// -c concurrency + -d whole-second delay: -c 1 -d 1
		// is <=1 page/sec, inside any budget >= 1.
		return "-c 1 -d 1", 1, true
	case "jsubfinder":
		return "-t 2", 0, true // concurrency-only; limiter in front
	}
	return "", 0, false
}
