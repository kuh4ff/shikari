package tools

// Batch05 (per-tool program, contract-only P057-P068): dedicated
// parsers for service-enum / cloud / OSINT shapes the generic
// adapter misread (banners became Host/Tech/Candidate lines).
// Evidence: upstream docs 16 Dec 2026 (onesixtyone host
// [community] sysDescr; smbclient Sharename table; smbmap
// Disk/Permissions table; smtp-user-enum "host: user exists";
// snmp-check labelled fields; snmpwalk OID = TYPE: value and
// -On numeric form; swaks <- reply transcript; cloud_enum
// OPEN/PROTECTED lines + json log; theHarvester hosts host:ip).
// Runner parsers in modules/external stay primary.

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	b05CloudLineRe = regexp.MustCompile(`(?i)\b(OPEN|PROTECTED)\b[^:]*:\s*(\S+)`)
)

// ParseBatch05 dispatches the batch05 parser kinds by tool name.
func ParseBatch05(tool, raw string) ([]ParsedRecord, error) {
	switch strings.ToLower(tool) {
	case "swaks":
		return parseSwaksRecords(raw), nil
	case "cloud-enum":
		return parseCloudEnumRecords(raw), nil
	case "theharvester":
		return parseHarvesterRecords(raw)
	}
	return nil, fmt.Errorf("tools: unknown batch05 tool %q", tool)
}

// parseSwaksRecords: STARTTLS absence is a candidate ONLY when an
// EHLO 250 reply was actually seen (a dead connection is not a
// plaintext-SMTP finding). RCPT 250/251 is Context here: relay
// judgement needs the scope/to-domain check only the runner has.
func parseSwaksRecords(raw string) []ParsedRecord {
	ehloOK, startTLS := false, false
	var auth []string
	rcpt := ""
	lines := strings.Split(raw, "\n")
	clean := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		for _, p := range []string{"<-", "->", "<<<", ">>>", "<~", "~>", "<**"} {
			if strings.HasPrefix(l, p) {
				l = strings.TrimSpace(strings.TrimPrefix(l, p))
				break
			}
		}
		clean = append(clean, l)
	}
	for i, l := range clean {
		if strings.HasPrefix(l, "250") {
			ehloOK = true
			if strings.Contains(strings.ToUpper(l), "STARTTLS") {
				startTLS = true
			}
			if strings.HasPrefix(l, "250-AUTH") || strings.HasPrefix(l, "250 AUTH") {
				auth = append(auth, strings.Fields(l[8:])...)
			}
		}
		if strings.Contains(strings.ToUpper(l), "RCPT TO:") && rcpt == "" {
			for _, n := range clean[i+1:] {
				if len(n) >= 3 && n[0] >= '2' && n[0] <= '5' {
					rcpt = n[:3]
					break
				}
			}
		}
	}
	var out []ParsedRecord
	if ehloOK && !startTLS {
		out = append(out, ParsedRecord{Kind: KindCandidate,
			Value: "smtp no STARTTLS offered", Source: "swaks",
			Fields: map[string]string{"class": "cleartext", "auth": strings.Join(auth, ",")}})
	}
	if rcpt != "" {
		out = append(out, ParsedRecord{Kind: KindContext,
			Value: "smtp rcpt reply " + rcpt, Source: "swaks",
			Fields: map[string]string{"rcpt_code": rcpt}})
	}
	if ehloOK && startTLS {
		out = append(out, ParsedRecord{Kind: KindContext,
			Value: "smtp STARTTLS offered", Source: "swaks",
			Fields: map[string]string{"auth": strings.Join(auth, ",")}})
	}
	return sortRecords(out)
}

// parseCloudEnumRecords parses OPEN/PROTECTED lines and json-log
// objects. Names are candidates for s3scanner verification,
// never findings; PROTECTED stays Context.
func parseCloudEnumRecords(raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	add := func(kind, name, state string) {
		name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
		name = strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		if name == "" || seen[kind+"|"+name] {
			return
		}
		seen[kind+"|"+name] = true
		out = append(out, ParsedRecord{Kind: kind, Value: name,
			Host: name, Source: "cloud-enum",
			Fields: map[string]string{"class": "exposed-storage", "state": state}})
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				state := "open"
				kind := KindCandidate
				for _, k := range []string{"state", "status", "access"} {
					if v, ok := m[k].(string); ok &&
						strings.Contains(strings.ToLower(v), "protect") {
						state, kind = "protected", KindContext
					}
				}
				for _, k := range []string{"bucket", "name", "url", "resource", "storage_account"} {
					if v, ok := m[k].(string); ok && v != "" {
						add(kind, v, state)
						break
					}
				}
				continue
			}
		}
		if m := b05CloudLineRe.FindStringSubmatch(line); m != nil {
			kind := KindCandidate
			if strings.EqualFold(m[1], "PROTECTED") {
				kind = KindContext
			}
			add(kind, m[2], strings.ToLower(m[1]))
		}
	}
	return sortRecords(out)
}

// parseHarvesterRecords parses theHarvester -f JSON: hosts
// entries are "host:ip" (colon suffix stripped), emails are
// counted in a Context record, never stored as values.
func parseHarvesterRecords(raw string) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		// Stdout fallback shape: bare host lines.
		var out []ParsedRecord
		seen := map[string]bool{}
		for _, line := range strings.Split(raw, "\n") {
			h := harvesterHost(strings.TrimSpace(line))
			if h != "" && !seen[h] {
				seen[h] = true
				out = append(out, ParsedRecord{Kind: KindHost, Value: h,
					Host: h, Source: "theharvester"})
			}
		}
		return sortRecords(out), nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("tools: theharvester JSON unparsable: %w", err)
	}
	var out []ParsedRecord
	seen := map[string]bool{}
	for _, key := range []string{"hosts", "hostnames", "subdomains"} {
		var arr []string
		if rawArr, ok := doc[key]; ok && json.Unmarshal(rawArr, &arr) == nil {
			for _, e := range arr {
				h := harvesterHost(e)
				if h != "" && !seen[h] {
					seen[h] = true
					out = append(out, ParsedRecord{Kind: KindHost, Value: h,
						Host: h, Source: "theharvester"})
				}
			}
		}
	}
	if rawArr, ok := doc["emails"]; ok {
		var arr []string
		if json.Unmarshal(rawArr, &arr) == nil && len(arr) > 0 {
			out = append(out, ParsedRecord{Kind: KindContext,
				Value:  fmt.Sprintf("emails counted: %d (never stored)", len(arr)),
				Source: "theharvester",
				Fields: map[string]string{"emails_count": fmt.Sprintf("%d", len(arr))}})
		}
	}
	return sortRecords(out), nil
}

func harvesterHost(e string) string {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(e, ".")))
	if i := strings.LastIndex(h, ":"); i > 0 {
		if net.ParseIP(h[i+1:]) != nil {
			h = h[:i]
		}
	}
	if h == "" || strings.ContainsAny(h, " \t/@") || !strings.Contains(h, ".") {
		return ""
	}
	return h
}
