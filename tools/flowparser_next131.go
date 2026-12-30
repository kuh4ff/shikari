package tools

// NEXT131 staged-tool parsers: bandit/gosec/grype/syft/
// trivy write a pretty-printed JSON document to their
// output file; the generic candidate-row parser read it
// line by line and minted a candidate per JSON line
// (braces, keys) -- count junk, no typed row, and a
// clean document was indistinguishable from findings.
// These parsers read the whole document shape per tool:
// finding rows become candidates with rule/package
// identity, a shape-proven clean document becomes one
// counted negative record (ran proof, never a safe
// claim), and an unrecognised shape yields nothing
// (no-records upstream, format drift named).
// govulncheck streams JSON messages; exiftool emits a
// JSON array; hashid/apktool/jadx/ghidra emit text
// verdict lines. Secret material never enters a value:
// trivy secret rows carry rule+file only.

import (
	"encoding/json"
	"strings"
)

func stagedJSONDoc(raw string) (map[string]any, bool) {
	// Output may carry stdout noise before/after the
	// document (tool banner + appended output file).
	// Take the outermost {...} span and decode it.
	start := strings.Index(raw, "{")
	end := strings.LastIndex(raw, "}")
	if start < 0 || end <= start {
		return nil, false
	}
	var doc map[string]any
	if json.Unmarshal([]byte(raw[start:end+1]), &doc) != nil {
		return nil, false
	}
	return doc, true
}

func stagedRows(doc map[string]any, key string) ([]any, bool) {
	v, ok := doc[key]
	if !ok {
		return nil, false
	}
	rows, ok := v.([]any)
	return rows, ok
}

func stagedRowMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func stagedNegative(tool, detail string) []ParsedRecord {
	return []ParsedRecord{{Kind: "negative",
		Value:  tool + "-clean:" + detail,
		Fields: map[string]string{"class": "staged-clean"}}}
}

func parseStagedNext131(tool string, f ToolFlow, raw string) ([]ParsedRecord, bool) {
	switch tool {
	case "bandit", "gosec", "grype", "syft", "trivy",
		"govulncheck", "exiftool", "hashid", "apktool",
		"jadx", "ghidra", "interactsh-server":
	default:
		return nil, false
	}
	// JSON-document tools par non-JSON raw (generic
	// fixture/endpoint rows) generic parser ka hai;
	// JSON shape drift par neeche nil,true hi rehta hai
	// (junk candidate per JSON line kabhi nahi).
	switch tool {
	case "bandit", "gosec", "grype", "syft", "trivy",
		"govulncheck", "exiftool", "interactsh-server":
		trim := strings.TrimSpace(raw)
		if !strings.HasPrefix(trim, "{") &&
			!strings.HasPrefix(trim, "[") {
			return nil, false
		}
	}
	class := consumerClass(f)
	cand := func(value string, fields map[string]string) ParsedRecord {
		if fields == nil {
			fields = map[string]string{}
		}
		fields["class"] = class
		return ParsedRecord{Kind: KindCandidate, Value: value, Fields: fields}
	}
	switch tool {
	case "bandit":
		doc, ok := stagedJSONDoc(raw)
		if !ok {
			return nil, true
		}
		rows, ok := stagedRows(doc, "results")
		if !ok {
			return nil, true
		}
		var out []ParsedRecord
		for _, r := range rows {
			m := stagedRowMap(r)
			id := jstr(m, "test_id")
			if id == "" {
				continue
			}
			out = append(out, cand("bandit:"+id+"@"+jstr(m, "filename"),
				map[string]string{
					"severity":   jstr(m, "issue_severity"),
					"confidence": jstr(m, "issue_confidence"),
					"line":       jnum(m, "line_number"),
				}))
		}
		if len(out) == 0 {
			return stagedNegative(tool, "0-results"), true
		}
		return out, true
	case "gosec":
		doc, ok := stagedJSONDoc(raw)
		if !ok {
			return nil, true
		}
		rows, ok := stagedRows(doc, "Issues")
		if !ok {
			return nil, true
		}
		var out []ParsedRecord
		for _, r := range rows {
			m := stagedRowMap(r)
			id := jstr(m, "rule_id")
			if id == "" {
				continue
			}
			out = append(out, cand("gosec:"+id+"@"+jstr(m, "file"),
				map[string]string{
					"severity":   jstr(m, "severity"),
					"confidence": jstr(m, "confidence"),
					"line":       jstr(m, "line"),
				}))
		}
		if len(out) == 0 {
			return stagedNegative(tool, "0-issues"), true
		}
		return out, true
	case "grype":
		doc, ok := stagedJSONDoc(raw)
		if !ok {
			return nil, true
		}
		rows, ok := stagedRows(doc, "matches")
		if !ok {
			return nil, true
		}
		var out []ParsedRecord
		for _, r := range rows {
			m := stagedRowMap(r)
			vuln := stagedRowMap(m["vulnerability"])
			art := stagedRowMap(m["artifact"])
			id := jstr(vuln, "id")
			if id == "" {
				continue
			}
			out = append(out, cand("grype:"+id+"@"+
				jstr(art, "name")+"@"+jstr(art, "version"),
				map[string]string{"severity": jstr(vuln, "severity")}))
		}
		if len(out) == 0 {
			return stagedNegative(tool, "0-matches"), true
		}
		return out, true
	case "syft":
		doc, ok := stagedJSONDoc(raw)
		if !ok {
			return nil, true
		}
		// CycloneDX: components[]; SPDX: packages[];
		// syft-json: artifacts[]. Packages are asset
		// records feeding grype, not candidates.
		for _, key := range []string{"components", "packages", "artifacts"} {
			rows, ok := stagedRows(doc, key)
			if !ok {
				continue
			}
			var out []ParsedRecord
			for _, r := range rows {
				m := stagedRowMap(r)
				name := jstr(m, "name")
				if name == "" {
					continue
				}
				ver := jstr(m, "version", "versionInfo")
				out = append(out, ParsedRecord{
					Kind: "package", Value: name + "@" + ver,
					Fields: map[string]string{"class": class}})
			}
			if len(out) == 0 {
				return stagedNegative(tool, "0-packages"), true
			}
			return out, true
		}
		return nil, true
	case "trivy":
		doc, ok := stagedJSONDoc(raw)
		if !ok {
			return nil, true
		}
		if jstr(doc, "bomFormat") != "" {
			// f2 CycloneDX SBOM output: package rows.
			rows, _ := stagedRows(doc, "components")
			var out []ParsedRecord
			for _, r := range rows {
				m := stagedRowMap(r)
				if name := jstr(m, "name"); name != "" {
					out = append(out, ParsedRecord{
						Kind:   "package",
						Value:  name + "@" + jstr(m, "version"),
						Fields: map[string]string{"class": class}})
				}
			}
			if len(out) == 0 {
				return stagedNegative(tool, "0-components"), true
			}
			return out, true
		}
		rows, ok := stagedRows(doc, "Results")
		if !ok {
			return nil, true
		}
		var out []ParsedRecord
		for _, r := range rows {
			m := stagedRowMap(r)
			target := jstr(m, "Target")
			for _, key := range []string{
				"Vulnerabilities", "Misconfigurations", "Secrets",
			} {
				sub, _ := stagedRows(m, key)
				for _, sr := range sub {
					sm := stagedRowMap(sr)
					id := jstr(sm, "VulnerabilityID", "ID", "RuleID")
					if id == "" {
						continue
					}
					// Secret rows: rule+target only,
					// never the matched material.
					out = append(out, cand("trivy:"+id+"@"+target,
						map[string]string{
							"severity": jstr(sm, "Severity"),
							"class2":   key,
						}))
				}
			}
		}
		if len(out) == 0 {
			return stagedNegative(tool, "0-results"), true
		}
		return out, true
	case "govulncheck":
		// JSON message stream: {config|osv|finding|...}
		// one object per message, pretty or compact.
		var out []ParsedRecord
		sawConfig := false
		dec := json.NewDecoder(strings.NewReader(raw))
		for {
			var m map[string]any
			if dec.Decode(&m) != nil {
				break
			}
			if _, ok := m["config"]; ok {
				sawConfig = true
			}
			if osv := stagedRowMap(m["osv"]); osv != nil {
				if id := jstr(osv, "id"); id != "" {
					out = append(out, cand("govulncheck:"+id, nil))
				}
			}
			if finding := stagedRowMap(m["finding"]); finding != nil {
				if id := jstr(finding, "osv"); id != "" {
					out = append(out, cand(
						"govulncheck-finding:"+id, nil))
				}
			}
		}
		if len(out) == 0 && sawConfig {
			return stagedNegative(tool, "0-findings"), true
		}
		return out, true
	case "exiftool":
		start := strings.Index(raw, "[")
		end := strings.LastIndex(raw, "]")
		if start < 0 || end <= start {
			return nil, true
		}
		var rows []map[string]any
		if json.Unmarshal([]byte(raw[start:end+1]), &rows) != nil {
			return nil, true
		}
		var out []ParsedRecord
		for _, m := range rows {
			src := jstr(m, "SourceFile")
			if src == "" {
				continue
			}
			fields := map[string]string{"class": class}
			// Metadata-leak identity: field names only,
			// values (author/GPS/serial) never recorded.
			var present []string
			for _, k := range []string{
				"Author", "Creator", "GPSPosition",
				"GPSLatitude", "GPSLongitude", "SerialNumber",
				"Software", "Make", "Model",
			} {
				if _, ok := m[k]; ok {
					present = append(present, k)
				}
			}
			fields["metadata_fields"] = strings.Join(present, ",")
			kind := KindCandidate
			if len(present) == 0 {
				kind = "negative"
			}
			out = append(out, ParsedRecord{Kind: kind,
				Value: "exiftool:" + src, Fields: fields})
		}
		return out, true
	case "hashid":
		// Text: "Analyzing '<hash>'" then "[+] Mode
		// [Hashcat Mode: N]" rows; -j JSON variant
		// carries name/hashcat fields. Hash value
		// itself never enters a record.
		var out []ParsedRecord
		for _, line := range flowLines(raw) {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "[+]") {
				out = append(out, cand(
					"hashid:"+truncate(strings.TrimSpace(
						strings.TrimPrefix(l, "[+]")), 120), nil))
			}
		}
		if len(out) == 0 {
			for _, m := range jsonObjects(raw) {
				if name := jstr(m, "name", "mode"); name != "" {
					out = append(out, cand("hashid:"+name, nil))
				}
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	case "apktool", "jadx", "ghidra":
		// Decode/decompile/analysis verdict lines:
		// completion markers are the ran proof; error
		// lines are candidates for review, never clean.
		var out []ParsedRecord
		for _, line := range flowLines(raw) {
			l := strings.TrimSpace(line)
			low := strings.ToLower(l)
			switch {
			case strings.Contains(low, "error") ||
				strings.Contains(low, "exception") ||
				strings.Contains(low, "failed"):
				out = append(out, cand(tool+":"+truncate(l, 160), nil))
			case strings.Contains(low, "done") ||
				strings.Contains(low, "finished") ||
				strings.Contains(low, "analysis succeeded") ||
				strings.Contains(low, "copying original files") ||
				strings.Contains(low, "building resources"):
				out = append(out, ParsedRecord{Kind: "negative",
					Value:  tool + "-complete:" + truncate(l, 120),
					Fields: map[string]string{"class": class}})
			}
		}
		if len(out) == 0 {
			// Verdict marker nahi: generic candidate
			// parser ko mauka do (fixture/endpoint rows).
			return nil, false
		}
		return out, true
	case "interactsh-server":
		// f3 callback-store review over a staged log:
		// interaction rows are evidence records with
		// protocol only; raw payloads never recorded.
		var out []ParsedRecord
		for _, m := range jsonObjects(raw) {
			proto := jstr(m, "protocol")
			if proto == "" {
				continue
			}
			out = append(out, ParsedRecord{Kind: "evidence",
				Value:  "oast-callback:" + proto,
				Fields: map[string]string{"class": class}})
		}
		if len(out) == 0 && strings.TrimSpace(raw) != "" {
			return stagedNegative(tool, "0-callbacks"), true
		}
		return out, true
	}
	return nil, true
}

func jnum(m map[string]any, key string) string {
	if v, ok := m[key].(float64); ok {
		return strings.TrimSuffix(strings.TrimRight(
			strings.TrimSpace(jsonNumber(v)), "0"), ".")
	}
	return jstr(m, key)
}

func jsonNumber(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
