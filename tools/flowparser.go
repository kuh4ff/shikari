package tools

// Per-flow parser binding (Lane A, 19 Dec 2026).
//
// Before this file the flow registry named a parser id per flow
// (RegisteredParsers, a bool set) but no Go function was bound to
// any id: 586 seeded flows, 24 distinct parser ids, 0 executable
// flow parsers. The only real parser was the per-tool contract
// adapter ParseToolOutput, which knows nothing about flows.
//
// This file binds every registered parser id to a real, fixture-
// tested implementation and adds ParseFlowOutput, the single
// entry point a flow executor must use:
//
//   - gate=manual flows are never auto-parsed: status manual-gap
//     with the flow's named ManualReason, zero records. A manual
//     flow is a task card, not an execution, so it can never
//     produce parsed coverage.
//   - empty/whitespace raw output is degraded-empty, never a
//     clean scan and never parsed=0 proof (same semantics as
//     core.ToolStatusDegradedEmpty).
//   - non-empty output that yields zero typed records is
//     no-records: the parser ran and recognised nothing, which
//     is a format-drift signal, not proof of no findings.
//   - secret-bearing flows (Evidence.SecretHandling set) get
//     hash-only record values; raw secret material never enters
//     a ParsedRecord. Dedicated secret parsers (gitleaks,
//     trufflehog, hydra, hashcat) redact unconditionally.
//
// Parser classes, kept distinct in every count:
//   - dedicated: one tool's real output shape (16 ids).
//   - family-generic: shared line/JSON shapes for the seeded
//     recon/scan families (6 ids). Generic parsing extracts
//     typed records only; it never upgrades a line to a
//     confirmed finding -- candidate records stay candidates
//     for the consumer/hunter to validate with a control.
//   - manual-import: operator-staged evidence lines imported
//     as Context records (1 id). Not tool output parsing.
//
// A fixture-proven flow is still only fixture-proven: no live
// target was contacted and routing stays behind
// SHIKARI_ROUTING=flows (default off).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// FlowParseStatus values returned by ParseFlowOutput.
const (
	FlowParseParsed        = "parsed"
	FlowParseDegradedEmpty = "degraded-empty"
	FlowParseNoRecords     = "no-records"
	FlowParseManualGap     = "manual-gap"
	FlowParseUnknownParser = "unknown-parser"
)

// FlowParserClass classifies a parser id for honest counting.
func FlowParserClass(parserID string) string {
	switch parserID {
	case "parseHostLines", "parseURLLines", "parseJSONLines",
		"parseDNSRecords", "parsePortLines", "parseCandidateRows":
		return "family-generic"
	case "parseManualImport":
		return "manual-import"
	default:
		if _, ok := flowParserImpls[parserID]; ok {
			return "dedicated"
		}
		return "unknown"
	}
}

// FlowParseResult is one flow parse outcome. GapReason is set
// for manual-gap / unknown-parser and names the exact reason;
// it is empty for parsed, degraded-empty and no-records (the
// status itself is the reason there).
type FlowParseResult struct {
	Records   []ParsedRecord
	Status    string
	GapReason string
}

// flowParserFunc parses raw tool output for one flow. Source on
// returned records is stamped by ParseFlowOutput.
type flowParserFunc func(tool string, f ToolFlow, raw string) []ParsedRecord

var flowParserImpls = map[string]flowParserFunc{
	// dedicated (17)
	"parseSubfinderJSON":  parseSubfinderJSON,
	"parseHttpxJSON":      parseHttpxJSON,
	"parseDnsxJSON":       parseDnsxJSON,
	"parseNaabuJSON":      parseNaabuJSON,
	"parseNmapXML":        parseNmapXML,
	"parseKatanaJSONL":    parseKatanaJSONL,
	"parseFfufJSON":       parseFfufJSON,
	"parseArjunJSON":      parseArjunJSON,
	"parseNucleiJSONL":    parseNucleiJSONL,
	"parseDalfoxJSON":     parseDalfoxJSON,
	"parseSqlmapLog":      parseSqlmapLog,
	"parseGitleaksJSON":   parseGitleaksJSON,
	"parseTrufflehogJSON": parseTrufflehogJSON,
	"parseInteractshJSON": parseInteractshJSON,
	"parseHydraJSON":      parseHydraJSON,
	"parseHashcatPotfile": parseHashcatPotfile,
	"parseX8Lines":        parseX8Lines,
	// family-generic (6)
	"parseHostLines":     parseHostLines,
	"parseURLLines":      parseURLLines,
	"parseJSONLines":     parseJSONLines,
	"parseDNSRecords":    parseDNSRecords,
	"parsePortLines":     parsePortLines,
	"parseCandidateRows": parseCandidateRows,
	// manual-import (1)
	"parseManualImport": parseManualImport,
	// lane N4 naye tools + metasploit aux (1)
	"parseLaneN4": parseLaneN4,
}

// FlowParserIDs returns the sorted parser ids with a bound
// implementation. The fixture harness asserts this set equals
// RegisteredParsers exactly, so a newly registered id without
// an implementation (or vice versa) fails loudly.
func FlowParserIDs() []string {
	ids := make([]string, 0, len(flowParserImpls))
	for id := range flowParserImpls {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ParseFlowOutput is the only flow-output entry point. It
// enforces manual-gap and degraded-empty semantics before any
// parser runs, stamps Source, dedups records and applies
// hash-only redaction for secret-bearing flows.
func ParseFlowOutput(tool string, f ToolFlow, raw string) FlowParseResult {
	if f.Gate == FlowGateManual {
		reason := f.ManualReason
		if reason == "" {
			reason = "unnamed-manual-reason"
		}
		return FlowParseResult{Status: FlowParseManualGap, GapReason: "manual:" + reason}
	}
	impl, ok := flowParserImpls[f.Parser]
	if !ok {
		return FlowParseResult{Status: FlowParseUnknownParser,
			GapReason: fmt.Sprintf("no-parser-yet:%s", f.Parser)}
	}
	if strings.TrimSpace(raw) == "" {
		return FlowParseResult{Status: FlowParseDegradedEmpty}
	}
	recs := impl(tool, f, raw)
	secret := f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none"
	seen := map[string]bool{}
	out := recs[:0]
	for _, r := range recs {
		if strings.TrimSpace(r.Value) == "" {
			continue
		}
		if secret && (strings.HasPrefix(r.Value, "http://") || strings.HasPrefix(r.Value, "https://")) {
			// A URL on a secret-bearing flow may carry a token
			// in its query: keep scheme/host/path, drop query.
			if pu, err := url.Parse(r.Value); err == nil {
				pu.RawQuery, pu.Fragment = "", ""
				r.Value = pu.String()
			}
		}
		if secret && FlowParserClass(f.Parser) != "dedicated" && !looksLikeLocator(r.Value) {
			// Dedicated parsers construct identity/hash-only
			// values themselves (rule@file, host|username,
			// cracked:<hash>) and redact secret material at
			// parse time; hashing their values would destroy
			// consumer routing. Unstructured generic/import
			// values on a secret-bearing flow are hash-only,
			// except locators (URL/host/host:port), which are
			// routing data, not secret material.
			r.Value = hashOnly(r.Value)
			if r.Fields != nil {
				delete(r.Fields, "evidence")
			}
		}
		key := r.Kind + "|" + strings.ToLower(r.Value)
		if seen[key] {
			continue
		}
		seen[key] = true
		r.Source = tool
		out = append(out, r)
	}
	if len(out) == 0 {
		return FlowParseResult{Status: FlowParseNoRecords}
	}
	return FlowParseResult{Records: out, Status: FlowParseParsed}
}

// FlowParserAudit is the distinct-count census of a registry's
// parser binding. Seeded, parser-bound, fixture-proven and
// gap-named are separate numbers and are never merged.
type FlowParserAudit struct {
	FlowsTotal       int
	ToolsTotal       int
	ByGateClass      map[string]int // auto | approve | manual
	ByParser         map[string]int
	ByParserClass    map[string]int // dedicated | family-generic | manual-import | unknown
	ParserBound      int            // non-manual flows whose parser id has an implementation
	ManualGapNamed   int            // manual flows with a named ManualReason
	ManualGapUnnamed int
	UnboundNonManual int // non-manual flows with no implementation (must stay 0)
}

// AuditFlowParsers counts a registry without executing anything.
func AuditFlowParsers(reg *FlowRegistry) FlowParserAudit {
	a := FlowParserAudit{
		ByGateClass:   map[string]int{},
		ByParser:      map[string]int{},
		ByParserClass: map[string]int{},
	}
	if reg == nil {
		return a
	}
	a.ToolsTotal = len(reg.Sets)
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			a.FlowsTotal++
			gate := f.Gate
			if strings.HasPrefix(gate, "approve:") {
				gate = "approve"
			}
			a.ByGateClass[gate]++
			a.ByParser[f.Parser]++
			a.ByParserClass[FlowParserClass(f.Parser)]++
			_, bound := flowParserImpls[f.Parser]
			switch {
			case f.Gate == FlowGateManual && f.ManualReason != "":
				a.ManualGapNamed++
			case f.Gate == FlowGateManual:
				a.ManualGapUnnamed++
			case bound:
				a.ParserBound++
			default:
				a.UnboundNonManual++
			}
		}
	}
	return a
}

// ---- shared helpers ----

func looksLikeLocator(v string) bool {
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		return hostOf(v) != ""
	}
	low := strings.ToLower(v)
	return hostRe.MatchString(low) || ipRe.MatchString(low) || naabuLineRe.MatchString(low)
}

func hashOnly(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

func flowLines(raw string) []string {
	var out []string
	for _, l := range strings.Split(raw, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func jsonObjects(raw string) []map[string]any {
	var out []map[string]any
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if json.Unmarshal([]byte(trimmed), &arr) == nil {
			return arr
		}
		return nil
	}
	for _, l := range flowLines(raw) {
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func jstr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func jlist(m map[string]any, key string) []string {
	var out []string
	if arr, ok := m[key].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

func hostOf(rawURL string) string {
	if pu, err := url.Parse(rawURL); err == nil {
		return strings.ToLower(pu.Hostname())
	}
	return ""
}

func consumerClass(f ToolFlow) string {
	if strings.HasPrefix(f.Consumer, "candidate:") {
		return strings.TrimPrefix(f.Consumer, "candidate:")
	}
	return f.Consumer
}

var (
	flowHostTokRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
	flowIPRe      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// ---- family-generic parsers ----

func parseHostLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		if h := jstr(m, "host", "hostname", "input", "domain"); h != "" {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, l := range flowLines(raw) {
		for _, tok := range strings.Fields(l) {
			tok = strings.ToLower(strings.Trim(tok, ".,;:[]()\"'"))
			if hostRe.MatchString(tok) || ipRe.MatchString(tok) {
				out = append(out, ParsedRecord{Kind: KindHost, Value: tok, Host: tok})
				break
			}
		}
	}
	return out
}

func parseURLLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		if urls := urlRe.FindAllString(l, -1); len(urls) > 0 {
			for _, u := range urls {
				u = strings.TrimRight(u, ".,;")
				out = append(out, ParsedRecord{Kind: KindEndpoint, Value: u, Host: hostOf(u)})
			}
			continue
		}
		if m := jsonObjects(l); len(m) == 1 {
			if u := jstr(m[0], "url", "endpoint", "matched-at", "matched_at"); u != "" {
				out = append(out, ParsedRecord{Kind: KindEndpoint, Value: u, Host: hostOf(u)})
				continue
			}
		}
		tok := strings.Fields(l)[0]
		if strings.HasPrefix(tok, "/") && len(tok) > 1 {
			out = append(out, ParsedRecord{Kind: KindEndpoint, Value: tok})
		}
	}
	return out
}

func parseJSONLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	// Strict: only JSON lines count. A plain-text line here is
	// format drift and must surface as no-records, not a guess.
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		u := jstr(m, "url", "matched-at", "matched_at", "endpoint")
		host := strings.ToLower(jstr(m, "host", "hostname", "input"))
		name := jstr(m, "template-id", "template_id", "name", "title", "id")
		switch {
		case u != "":
			kind := KindEndpoint
			if strings.HasPrefix(f.Consumer, "candidate:") {
				kind = KindCandidate
			}
			h := hostOf(u)
			if h == "" {
				h = host
			}
			out = append(out, ParsedRecord{Kind: kind, Value: u, Host: h,
				Fields: map[string]string{"class": firstNonEmpty(name, consumerClass(f))}})
		case host != "":
			out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host,
				Fields: map[string]string{"class": name}})
		case name != "":
			out = append(out, ParsedRecord{Kind: KindContext, Value: name,
				Fields: map[string]string{"class": consumerClass(f)}})
		}
	}
	return out
}

var dnsRecordRe = regexp.MustCompile(`(?i)^(\S+)\.?\s+\d+\s+IN\s+(A|AAAA|CNAME|MX|NS|TXT|SOA|SRV|PTR)\s+(\S+)`)

func parseDNSRecords(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		host := strings.ToLower(jstr(m, "host", "hostname", "domain", "name"))
		if host == "" {
			continue
		}
		fields := map[string]string{}
		for _, k := range []string{"a", "aaaa", "cname", "mx", "ns", "txt"} {
			if vals := jlist(m, k); len(vals) > 0 {
				fields[k] = strings.Join(vals, ",")
			} else if v := jstr(m, k); v != "" {
				fields[k] = v
			}
		}
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host, Fields: fields})
	}
	if len(out) > 0 {
		return out
	}
	for _, l := range flowLines(raw) {
		if m := dnsRecordRe.FindStringSubmatch(l); m != nil {
			host := strings.ToLower(strings.TrimSuffix(m[1], "."))
			out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host,
				Fields: map[string]string{"type": strings.ToUpper(m[2]), "value": strings.TrimSuffix(m[3], ".")}})
			continue
		}
		// "host -> target" / "host 1.2.3.4" / bare host or IP
		// (alterx/asnmap/cdncheck family shapes).
		hosts := flowHostTokRe.FindAllString(strings.ToLower(l), -1)
		ips := flowIPRe.FindAllString(l, -1)
		switch {
		case len(hosts) > 0:
			fields := map[string]string{}
			if len(ips) > 0 {
				fields["a"] = strings.Join(ips, ",")
			}
			if len(hosts) > 1 {
				fields["cname"] = hosts[1]
			}
			out = append(out, ParsedRecord{Kind: KindHost, Value: hosts[0], Host: hosts[0], Fields: fields})
		case len(ips) > 0:
			out = append(out, ParsedRecord{Kind: KindHost, Value: ips[0], Host: ips[0]})
		}
	}
	return out
}

var (
	portOpenRe  = regexp.MustCompile(`^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)`)
	naabuLineRe = regexp.MustCompile(`^([a-z0-9.-]+):(\d{1,5})$`)
)

func parsePortLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	lastHost := ""
	for _, l := range flowLines(raw) {
		low := strings.ToLower(l)
		if strings.HasPrefix(l, "{") {
			continue // JSON handled by dedicated parsers; drift here = no-records
		}
		if m := naabuLineRe.FindStringSubmatch(low); m != nil {
			out = append(out, ParsedRecord{Kind: KindService, Value: low, Host: m[1],
				Fields: map[string]string{"port": m[2]}})
			lastHost = m[1]
			continue
		}
		if strings.HasPrefix(low, "nmap scan report for ") {
			lastHost = strings.Fields(low)[4]
			continue
		}
		if m := portOpenRe.FindStringSubmatch(low); m != nil && lastHost != "" {
			out = append(out, ParsedRecord{Kind: KindService,
				Value: lastHost + ":" + m[1], Host: lastHost,
				Fields: map[string]string{"port": m[1], "proto": m[2], "service": m[3]}})
		}
	}
	return out
}

func parseCandidateRows(tool string, f ToolFlow, raw string) []ParsedRecord {
	// The largest family (template/injection/xss/offline scans).
	// Typed extraction first; a remaining non-empty line becomes
	// a Candidate row carrying its consumer class -- a candidate
	// for validation, never a confirmed finding. Banner/status
	// noise with no URL/host/JSON shape is dropped when the
	// consumer is asset-store/evidence so recon families do not
	// invent assets from prose.
	var out []ParsedRecord
	class := consumerClass(f)
	for _, l := range flowLines(raw) {
		if tool == "s3scanner" && (strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[")) {
			// Lane E1: s3scanner -json is LOG format, not result
			// JSON. level/msg log lines must never become
			// candidates; only a bucket result row counts.
			for _, m := range jsonObjects(l) {
				bucket := jstr(m, "bucket", "name")
				if bucket == "" || jstr(m, "level", "msg", "message") != "" && jstr(m, "public", "exists", "status") == "" {
					continue
				}
				out = append(out, ParsedRecord{Kind: KindCandidate, Value: bucket,
					Fields: map[string]string{"class": class, "public": jstr(m, "public", "exists", "status")}})
			}
			continue
		}
		if l == "[]" || l == "{}" {
			continue
		}
		if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") {
			if recs := parseJSONLines(tool, f, l); len(recs) > 0 {
				out = append(out, recs...)
				continue
			}
		}
		if urls := urlRe.FindAllString(l, -1); len(urls) > 0 {
			for _, u := range urls {
				u = strings.TrimRight(u, ".,;")
				out = append(out, ParsedRecord{Kind: KindCandidate, Value: u, Host: hostOf(u),
					Fields: map[string]string{"class": class, "evidence": truncate(l, 160)}})
			}
			continue
		}
		low := strings.ToLower(l)
		if m := naabuLineRe.FindStringSubmatch(low); m != nil {
			out = append(out, ParsedRecord{Kind: KindService, Value: low, Host: m[1],
				Fields: map[string]string{"port": m[2], "class": class}})
			continue
		}
		if hostRe.MatchString(low) || ipRe.MatchString(low) {
			out = append(out, ParsedRecord{Kind: KindHost, Value: low, Host: low,
				Fields: map[string]string{"class": class}})
			continue
		}
		if strings.HasPrefix(f.Consumer, "candidate:") || strings.HasPrefix(f.Consumer, "hunter:") {
			out = append(out, ParsedRecord{Kind: KindCandidate, Value: truncate(l, 200),
				Fields: map[string]string{"class": class}})
		}
	}
	return out
}

func parseManualImport(tool string, f ToolFlow, raw string) []ParsedRecord {
	// Operator-staged evidence import: each line is a Context
	// record. Lines that look secret-bearing are hash-only.
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		v := truncate(l, 200)
		if looksSecretLine(l) {
			v = hashOnly(l)
		}
		out = append(out, ParsedRecord{Kind: KindContext, Value: v,
			Fields: map[string]string{"class": "manual-import", "consumer": f.Consumer}})
	}
	return out
}

var secretLineRe = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]`)

func looksSecretLine(l string) bool { return secretLineRe.MatchString(l) }

// ---- dedicated parsers ----

func parseSubfinderJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		if h := jstr(m, "host"); h != "" {
			h = strings.ToLower(h)
			out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h,
				Fields: map[string]string{"source": jstr(m, "source")}})
		}
	}
	if len(out) == 0 {
		out = parseHostLines(tool, f, raw) // -silent plain shape
	}
	return out
}

func parseHttpxJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		u := jstr(m, "url")
		host := strings.ToLower(jstr(m, "host", "input"))
		if u == "" && host == "" {
			continue
		}
		fields := map[string]string{}
		if techs := jlist(m, "tech"); len(techs) > 0 {
			fields["tech"] = strings.Join(techs, ",")
		}
		if sc, ok := m["status_code"].(float64); ok {
			fields["status"] = strconv.Itoa(int(sc))
		}
		fields["title"] = jstr(m, "title")
		v := u
		if v == "" {
			v = host
		}
		h := hostOf(u)
		if h == "" {
			h = host
		}
		out = append(out, ParsedRecord{Kind: KindEndpoint, Value: v, Host: h, Fields: fields})
	}
	return out
}

func parseDnsxJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	return parseDNSRecords(tool, f, raw)
}

func parseNaabuJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		host := strings.ToLower(jstr(m, "host", "ip"))
		pf, ok := m["port"].(float64)
		if host == "" || !ok || pf < 1 || pf > 65535 {
			continue
		}
		p := strconv.Itoa(int(pf))
		out = append(out, ParsedRecord{Kind: KindService, Value: host + ":" + p, Host: host,
			Fields: map[string]string{"port": p, "proto": jstr(m, "protocol")}})
	}
	if len(out) == 0 {
		out = parsePortLines(tool, f, raw)
	}
	return out
}

type nmapXML struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			PortID string `xml:"portid,attr"`
			Proto  string `xml:"protocol,attr"`
			State  struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseNmapXML(tool string, f ToolFlow, raw string) []ParsedRecord {
	var doc nmapXML
	if xml.Unmarshal([]byte(raw), &doc) != nil {
		return nil
	}
	var out []ParsedRecord
	for _, h := range doc.Hosts {
		host := ""
		if len(h.Hostnames) > 0 {
			host = strings.ToLower(h.Hostnames[0].Name)
		}
		for _, a := range h.Addresses {
			if host == "" && a.AddrType == "ipv4" {
				host = a.Addr
			}
		}
		if host == "" {
			continue
		}
		for _, p := range h.Ports {
			if p.State.State != "" && p.State.State != "open" {
				continue
			}
			out = append(out, ParsedRecord{Kind: KindService,
				Value: host + ":" + p.PortID, Host: host,
				Fields: map[string]string{"port": p.PortID, "proto": p.Proto,
					"service": p.Service.Name,
					"product": strings.TrimSpace(p.Service.Product + " " + p.Service.Version)}})
		}
	}
	return out
}

func parseKatanaJSONL(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil {
			continue
		}
		u := jstr(m, "url", "endpoint")
		if req, ok := m["request"].(map[string]any); ok && u == "" {
			u = jstr(req, "endpoint", "url")
		}
		if u != "" {
			out = append(out, ParsedRecord{Kind: KindEndpoint, Value: u, Host: hostOf(u)})
		}
	}
	if len(out) == 0 {
		out = parseURLLines(tool, f, raw) // plain crawl shape
	}
	return out
}

func parseFfufJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var doc struct {
		Results []struct {
			URL    string `json:"url"`
			Status int    `json:"status"`
			Length int    `json:"length"`
		} `json:"results"`
	}
	var out []ParsedRecord
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &doc) == nil {
		for _, r := range doc.Results {
			if r.URL == "" {
				continue
			}
			out = append(out, ParsedRecord{Kind: KindCandidate, Value: r.URL, Host: hostOf(r.URL),
				Fields: map[string]string{"class": consumerClass(f),
					"status": strconv.Itoa(r.Status), "length": strconv.Itoa(r.Length)}})
		}
		return out
	}
	// ffuf -s -json NDJSON shape (next10 builder): ek line
	// ek result object {url,status,length,...}.
	for _, l := range flowLines(raw) {
		var rec struct {
			URL    string `json:"url"`
			Status int    `json:"status"`
			Length int    `json:"length"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(l)), &rec) == nil && rec.URL != "" {
			out = append(out, ParsedRecord{Kind: KindCandidate, Value: rec.URL, Host: hostOf(rec.URL),
				Fields: map[string]string{"class": consumerClass(f),
					"status": strconv.Itoa(rec.Status), "length": strconv.Itoa(rec.Length)}})
		}
	}
	if len(out) > 0 {
		return out
	}
	// ffuf -s / line shape: bare word or URL per line.
	for _, l := range flowLines(raw) {
		if urls := urlRe.FindAllString(l, -1); len(urls) > 0 {
			u := strings.TrimRight(urls[0], ".,;")
			out = append(out, ParsedRecord{Kind: KindCandidate, Value: u, Host: hostOf(u),
				Fields: map[string]string{"class": consumerClass(f)}})
		}
	}
	return out
}

func parseArjunJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	// Real shape: {"https://host/path": ["param", ...]} or
	// {"url": ..., "params": [...]}.
	var out []ParsedRecord
	var byURL map[string][]string
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &byURL) == nil {
		for u, params := range byURL {
			for _, p := range params {
				out = append(out, ParsedRecord{Kind: KindParam, Value: u + "?" + p,
					Host: hostOf(u), Fields: map[string]string{"param": p, "class": consumerClass(f)}})
			}
		}
		if len(out) > 0 {
			sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
			return out
		}
	}
	for _, m := range jsonObjects(raw) {
		u := jstr(m, "url", "endpoint")
		for _, p := range jlist(m, "params") {
			v := p
			if u != "" {
				v = u + "?" + p
			}
			out = append(out, ParsedRecord{Kind: KindParam, Value: v, Host: hostOf(u),
				Fields: map[string]string{"param": p, "class": consumerClass(f)}})
		}
	}
	return out
}

func parseNucleiJSONL(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		u := jstr(m, "matched-at", "matched_at", "url", "host")
		tid := jstr(m, "template-id", "template_id", "templateID")
		if u == "" || tid == "" {
			continue // a nuclei row without template+target is not a candidate
		}
		sev := ""
		if info, ok := m["info"].(map[string]any); ok {
			sev = jstr(info, "severity", "name")
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: u, Host: hostOf(u),
			Fields: map[string]string{"class": consumerClass(f), "template": tid,
				"severity": sev, "verdict": "tool-reported-unvalidated"}})
	}
	return out
}

func parseDalfoxJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		u := jstr(m, "data", "url", "poc", "target")
		if u == "" {
			continue
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: truncate(u, 300), Host: hostOf(u),
			Fields: map[string]string{"class": consumerClass(f),
				"type": jstr(m, "type", "inject_type"), "verdict": "tool-reported-unvalidated"}})
	}
	if len(out) == 0 {
		// dalfox plain shape: [POC][...] url lines. "[]" alone
		// is a proven-empty result set, handled as no-records
		// by the caller, never as a candidate.
		for _, l := range flowLines(raw) {
			if strings.Contains(l, "[POC]") {
				if urls := urlRe.FindAllString(l, -1); len(urls) > 0 {
					u := strings.TrimRight(urls[0], ".,;")
					out = append(out, ParsedRecord{Kind: KindCandidate, Value: u, Host: hostOf(u),
						Fields: map[string]string{"class": consumerClass(f), "verdict": "tool-reported-unvalidated"}})
				}
			}
		}
	}
	return out
}

var (
	sqlmapParamRe = regexp.MustCompile(`(?i)^\s*Parameter:\s*(\S+)\s*\((\w+)\)`)
	sqlmapTypeRe  = regexp.MustCompile(`(?i)^\s*Type:\s*(.+)$`)
	sqlmapURLRe   = regexp.MustCompile(`(?i)^\s*(?:URL|Target URL):\s*(\S+)`)
)

func parseSqlmapLog(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	target, param, method := "", "", ""
	flush := func() {
		if param == "" {
			return
		}
		v := param
		if target != "" {
			v = target + " [" + param + "]"
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: v, Host: hostOf(target),
			Fields: map[string]string{"class": consumerClass(f), "param": param,
				"method": method, "verdict": "tool-reported-unvalidated"}})
		param, method = "", ""
	}
	for _, l := range flowLines(raw) {
		if m := sqlmapURLRe.FindStringSubmatch(l); m != nil {
			target = m[1]
		}
		if m := sqlmapParamRe.FindStringSubmatch(l); m != nil {
			flush()
			param, method = m[1], m[2]
		}
	}
	flush()
	return out
}

func parseGitleaksJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		rule := jstr(m, "RuleID", "ruleID", "rule")
		file := jstr(m, "File", "file")
		if rule == "" && file == "" {
			continue
		}
		fields := map[string]string{"class": consumerClass(f), "rule": rule, "file": file}
		if ln, ok := m["StartLine"].(float64); ok {
			fields["line"] = strconv.Itoa(int(ln))
		}
		// Secret/Match values are hashed, never stored.
		secret := jstr(m, "Secret", "Match", "secret")
		v := rule + "@" + file
		if secret != "" {
			fields["fingerprint"] = hashOnly(secret)
		}
		out = append(out, ParsedRecord{Kind: KindSecret, Value: v, Fields: fields})
	}
	return out
}

func parseTrufflehogJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		detector := jstr(m, "DetectorName", "detector", "Detector")
		if detector == "" {
			continue
		}
		fields := map[string]string{"class": consumerClass(f), "detector": detector}
		if v, ok := m["Verified"].(bool); ok {
			fields["verified"] = strconv.FormatBool(v)
		}
		if rawSecret := jstr(m, "Raw", "raw"); rawSecret != "" {
			fields["fingerprint"] = hashOnly(rawSecret)
		}
		out = append(out, ParsedRecord{Kind: KindSecret, Value: "trufflehog:" + detector, Fields: fields})
	}
	return out
}

func parseInteractshJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		proto := jstr(m, "protocol", "Protocol")
		full := jstr(m, "full-id", "fullId", "unique-id")
		if proto == "" && full == "" {
			continue
		}
		out = append(out, ParsedRecord{Kind: KindCandidate,
			Value: "oob:" + proto + ":" + full,
			Fields: map[string]string{"class": consumerClass(f), "protocol": proto,
				"remote": jstr(m, "remote-address", "remoteAddress")}})
	}
	return out
}

var hydraLineRe = regexp.MustCompile(`(?i)\[\d+\]\[([^\]]+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S+)`)

func parseHydraJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	// Username-only evidence: the password is hashed at parse
	// time and never stored (approve:credential flows).
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		user := jstr(m, "login", "username", "user")
		host := strings.ToLower(jstr(m, "host", "target"))
		if user == "" {
			continue
		}
		fields := map[string]string{"class": consumerClass(f), "username": user}
		if pw := jstr(m, "password", "pass"); pw != "" {
			fields["fingerprint"] = hashOnly(pw)
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: host + "|" + user,
			Host: host, Fields: fields})
	}
	if len(out) > 0 {
		return out
	}
	for _, l := range flowLines(raw) {
		if m := hydraLineRe.FindStringSubmatch(l); m != nil {
			out = append(out, ParsedRecord{Kind: KindCandidate,
				Value: strings.ToLower(m[2]) + "|" + m[3], Host: strings.ToLower(m[2]),
				Fields: map[string]string{"class": consumerClass(f), "service": m[1],
					"username": m[3], "fingerprint": hashOnly(m[4])}})
		}
	}
	return out
}

func parseHashcatPotfile(tool string, f ToolFlow, raw string) []ParsedRecord {
	// Potfile "hash:plain" -- the plaintext is hashed, never
	// stored; the record proves a crack happened, hash-only.
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		idx := strings.LastIndex(l, ":")
		if idx <= 0 || idx == len(l)-1 {
			continue
		}
		hash, plain := l[:idx], l[idx+1:]
		out = append(out, ParsedRecord{Kind: KindSecret,
			Value: "cracked:" + hashOnly(hash),
			Fields: map[string]string{"class": consumerClass(f),
				"fingerprint": hashOnly(plain)}})
	}
	return out
}

// parseX8Lines is the dedicated x8 parser (lane E1/F1): the
// pipeline argv uses the default "standart" output, whose real
// shape is "param: <name> <code> -> <code>" diff lines plus a
// GET summary (batch09 live lab) -- parseJSONLines on that shape
// is a guaranteed no-records. JSON output (-O json) is also
// accepted so a future argv pin does not break parsing. Only a
// param diff line is a candidate; summary/banner lines are not.
var x8ParamRe = regexp.MustCompile(`(?i)^param:\s*(\S+)\s+(\d{3})\s*->\s*(\d{3})`)

func parseX8Lines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		if m := x8ParamRe.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			out = append(out, ParsedRecord{Kind: KindCandidate, Value: m[1],
				Fields: map[string]string{"class": "hidden-param", "baseline_status": m[2], "probe_status": m[3]}})
			continue
		}
		if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") {
			for _, m := range jsonObjects(l) {
				name := jstr(m, "param", "name", "parameter")
				if name != "" {
					out = append(out, ParsedRecord{Kind: KindCandidate, Value: name,
						Fields: map[string]string{"class": "hidden-param"}})
				}
			}
		}
	}
	return out
}
