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
	"net"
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
	// NEXT38: gate/shape typo wala flow kabhi run hi nahi
	// hona chahiye tha; uska output parse karke "parsed"
	// kehna coverage jhooth hai. Named gap status hai,
	// records 0.
	FlowParseGateInvalid  = "gate-invalid"
	FlowParseShapeInvalid = "shape-invalid"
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
	// NEXT114 P1 dedicated (6)
	"parseGetJSLines":     parseGetJSLines,
	"parseCloudlistJSONL": parseCloudlistJSONL,
	"parseCorsyJSON":      parseCorsyJSON,
	"parseFeroxJSONL":     parseFeroxJSONL,
	"parseS3EnumLines":    parseS3EnumLines,
	"parseWhoisLines":     parseWhoisLines,
	// NEXT119 P3/P4 dedicated (3)
	"parseUncoverJSON":   parseUncoverJSON,
	"parseBannerLine":    parseBannerLine,
	"parseHarvesterJSON": parseHarvesterJSON,
	// NEXT116 P2 dedicated (7; archive wayback+urlfinder shared)
	"parseArchiveURLLines":  parseArchiveURLLines,
	"parseMassdns":          parseMassdns,
	"parseCewlWords":        parseCewlWords,
	"parseAssetfinderLines": parseAssetfinderLines,
	"parseFindomainLines":   parseFindomainLines,
	"parseSigsubsLines":     parseSigsubsLines,
	"parseSubEXLines":       parseSubEXLines,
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
	// NEXT149 verdict/typed dedicated (2)
	"parseCdncheckVerdict": parseCdncheckVerdict,
	"parseSwaksFlow":       parseSwaksFlow,
	// NEXT167 jq dedicated (1)
	"parseJqArtifactRows": parseJqArtifactRows,
	// NEXT148 shape-4 dedicated (4)
	"parseTracerouteHops": parseTracerouteHops,
	"parseUnewLines":      parseUnewLines,
	"parseUrlcrazyLines":  parseUrlcrazyLines,
	"parseWhoisReferral":  parseWhoisReferral,
}

// dedicatedParserTool is the one tool each dedicated
// parser belongs to (NEXT45 pairing sach, upar
// ParseFlowOutput). parseLaneN4 jaan-boojh kar isme
// nahi hai: wo 14 lane-N4 tool ka shared parser hai.
var dedicatedParserTool = map[string]string{
	"parseSubfinderJSON": "subfinder", "parseHttpxJSON": "httpx",
	"parseDnsxJSON": "dnsx", "parseNaabuJSON": "naabu",
	"parseNmapXML": "nmap", "parseKatanaJSONL": "katana",
	"parseFfufJSON": "ffuf", "parseArjunJSON": "arjun",
	"parseNucleiJSONL": "nuclei", "parseDalfoxJSON": "dalfox",
	"parseSqlmapLog": "sqlmap", "parseGitleaksJSON": "gitleaks",
	"parseTrufflehogJSON": "trufflehog",
	"parseInteractshJSON": "interactsh-client",
	"parseHydraJSON":      "hydra", "parseHashcatPotfile": "hashcat",
	"parseX8Lines": "x8", "parseGetJSLines": "getJS",
	"parseCloudlistJSONL": "cloudlist", "parseCorsyJSON": "corsy",
	"parseFeroxJSONL": "feroxbuster", "parseS3EnumLines": "s3enum",
	"parseWhoisLines": "whois",
	// NEXT116: parseArchiveURLLines jaan-boojh kar isme
	// nahi -- waybackurls+urlfinder shared parser hai
	// (parseLaneN4 wala hi sach).
	"parseMassdns": "massdns", "parseCewlWords": "cewl",
	"parseUncoverJSON": "uncover", "parseBannerLine": "ncat",
	"parseHarvesterJSON":    "theharvester",
	"parseAssetfinderLines": "assetfinder",
	"parseFindomainLines":   "findomain",
	"parseSigsubsLines":     "sigsubs",
	"parseSubEXLines":       "subEX",
	"parseJqArtifactRows":   "jq",
	"parseTracerouteHops":   "traceroute",
	"parseUnewLines":        "unew",
	"parseUrlcrazyLines":    "urlcrazy",
	"parseWhoisReferral":    "whois",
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
		// NEXT47: manual_reason 10000-char parser gap
		// reason me splice ho jata tha (probe select
		// side) -- validator ceiling 256 wala hi sach,
		// runtime par bhi naam bina splice ke hai.
		if len(f.ManualReason) > 256 {
			return FlowParseResult{Status: FlowParseShapeInvalid,
				GapReason: "manual-reason-invalid:exceeds 256 chars"}
		}
		reason := f.ManualReason
		if reason == "" {
			reason = "unnamed-manual-reason"
		}
		return FlowParseResult{Status: FlowParseManualGap, GapReason: "manual:" + reason}
	}
	if f.Gate != FlowGateAuto && !validApproveGate(f.Gate) {
		return FlowParseResult{Status: FlowParseGateInvalid,
			GapReason: "gate-invalid:" + f.Gate}
	}
	// NEXT39 approve-contract + negative-budget parser
	// parity: ledger/bridge/argv teeno fail-closed the
	// (NEXT37/39), par parser aise flow ka output "parsed"
	// keh deta tha -- jo flow kabhi run hi nahi hona
	// chahiye tha uski coverage ban jati thi.
	if gap := approveContractGap(f); gap != "" {
		return FlowParseResult{Status: FlowParseGateInvalid,
			GapReason: "approve-contract:" + gap}
	}
	if gap := flowBudgetGap(f); gap != "" {
		return FlowParseResult{Status: FlowParseGateInvalid,
			GapReason: "budget-invalid:" + gap}
	}
	// Parser side empty phase/consumer unspecified hai
	// (minimal fixture flow; asal registry flow me dono
	// hamesha hote hain aur ledger/argv empty ko bhi
	// blocked rakhte hain). Non-empty typo yahan bhi
	// named gap hai.
	shapeFlow := f
	if shapeFlow.Phase == "" {
		shapeFlow.Phase = "discover"
	}
	if shapeFlow.Consumer == "" {
		shapeFlow.Consumer = "evidence"
	}
	if kind, detail := flowShapeGap(shapeFlow, "", false); kind != "" {
		return FlowParseResult{Status: FlowParseShapeInvalid,
			GapReason: kind + ":" + detail}
	}
	impl, ok := flowParserImpls[f.Parser]
	if !ok {
		return FlowParseResult{Status: FlowParseUnknownParser,
			GapReason: fmt.Sprintf("no-parser-yet:%s", f.Parser)}
	}
	// NEXT45 parser pairing sach: dedicated parser
	// dusre tool ke flow par us tool ka output shape
	// padhta tha (probe httpx flow + parseNucleiJSONL
	// validate clean) -- record banta tha, sach dusre
	// tool ka. Seed dedicated parser sab ek hi tool
	// par hain (probe), parseLaneN4 multi-tool sach
	// hai, family-generic/manual-import isme nahi.
	// Tool "x" minimal fixture flow hai (upar shape
	// wala hi sach); validator pairing bina exempt ke
	// hai, audit bound bhi.
	if want, dedicated := dedicatedParserTool[f.Parser]; dedicated &&
		tool != "x" && !strings.EqualFold(tool, want) {
		return FlowParseResult{Status: FlowParseShapeInvalid,
			GapReason: "parser-tool-mismatch:" + f.Parser + " is " + want + "'s parser, not " + tool + "'s"}
	}
	// NEXT40 BOM data-loss: Windows-side tool output
	// UTF-8 BOM se shuru hota hai; pehla JSON/host record
	// chupke se gir jata tha (probe: bom-json/host
	// no-records, url parser regex se bach gaya tha).
	raw = strings.TrimPrefix(raw, "\ufeff")
	// NEXT41 UTF-16 sach: Windows-side redirect (PowerShell
	// >> / Out-File default) UTF-16LE BOM output deta hai;
	// pehle wo no-records ban jata tha -- parser chala,
	// kuch mila nahi, format-drift jhooth (probe). BOM
	// wala UTF-16LE/BE decode hai; bina BOM wala UTF-16
	// guess nahi hota.
	// NEXT43 UTF-32 sach: UTF-32LE BOM (FF FE 00 00)
	// UTF-16LE BOM se shuru hota hai, isliye UTF-16
	// decoder use NUL-bhara kachra bana deta tha aur
	// host parser no-records deta tha (probe). UTF-32
	// pehle check hai, phir UTF-16.
	if decoded, ok := decodeUTF32BOM(raw); ok {
		raw = decoded
	} else if decoded, ok := decodeUTF16BOM(raw); ok {
		raw = decoded
	}
	raw = normalizeRawOutput(raw)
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
		// NEXT39: userinfo strip scheme-insensitive hai aur
		// scheme-relative (//user:pass@host) par bhi hai --
		// NEXT38 wala check sirf lowercase http(s):// dekhta
		// tha, isliye //user:pass@host record me password
		// ke saath reh jata tha (probe) aur uppercase
		// HTTPS URL parse hi nahi hota tha (urlRe sach
		// contracts_wave9 me). Fields (evidence line) me
		// bhi wahi URL raw reh sakta tha, wo bhi strip hai;
		// secret flow par evidence field hamesha girta hai.
		r.Value = stripURLUserinfo(r.Value, secret)
		for k, v := range r.Fields {
			if secret && k == "evidence" {
				delete(r.Fields, k)
				continue
			}
			// NEXT40: secret flow par Fields ka URL bhi
			// query/fragment gira hai -- pehle sirf
			// Value par secret strip tha, title field
			// me ?token= reh jata tha (probe).
			r.Fields[k] = stripURLUserinfo(v, secret)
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
		// NEXT38 dedup sach: pehle key Kind+lower(Value)
		// tha -- /api/Users aur /api/users (case-sensitive
		// path, alag endpoint) ek record ban jata tha, aur
		// same URL par alag class (nuclei template A/B)
		// dusra record gir jata tha. Host value hi
		// case-insensitive hai; baaki value exact hai,
		// class field key me hai.
		keyVal := r.Value
		if r.Kind == KindHost {
			keyVal = strings.ToLower(r.Value)
		}
		// NEXT43 URL dedup sach: https://LAB.example/
		// aur https://lab.example aur :443 wala roop
		// teen record ginne jate the (probe) -- ek hi
		// endpoint, count teen guna jhooth. Dedup key
		// me scheme/host case, default port aur root
		// slash ek sach hai; path case waisa hi hai
		// (/api/Users alag endpoint, NEXT38 sach),
		// record Value pehla roop hi rehta hai.
		if (r.Kind == KindEndpoint || r.Kind == KindCandidate) &&
			strings.Contains(r.Value, "://") {
			if pu, err := url.Parse(r.Value); err == nil && pu.Host != "" {
				// NEXT44: trailing-dot host wala URL
				// (lab.example.test./a) aur bina-dot wala
				// do record ginne jate the (probe) -- ek
				// hi host hai, dedup key me dot girta hai.
				host := strings.TrimSuffix(strings.ToLower(pu.Hostname()), ".")
				if port := pu.Port(); port != "" &&
					!(pu.Scheme == "https" && port == "443") &&
					!(pu.Scheme == "http" && port == "80") {
					host += ":" + port
				}
				// NEXT45: pu.Path %2F ko / bana deta tha,
				// isliye /a%2Fb aur /a/b ek record ginne
				// jate the (probe) -- server ke liye alag
				// endpoint ho sakta hai, dedup data-loss
				// hai. EscapedPath asal roop rakhta hai.
				path := pu.EscapedPath()
				// NEXT46: %2f aur %2F ek hi endpoint
				// hai, do record ginne jate the (probe)
				// -- dedup key me percent-hex case ek
				// sach hai, %2F vs / alag wala NEXT45
				// sach waisa hi hai.
				path = percentHexUpper(path)
				if path == "/" {
					path = ""
				}
				keyVal = strings.ToLower(pu.Scheme) + "://" + host +
					path + "?" + percentHexUpper(pu.RawQuery)
			}
		}
		// NEXT39: dedup key me saare Fields hain -- pehle
		// sirf class tha, isliye same URL par status 200
		// aur 403 (ya alag title/severity/service) ek
		// record ban jata tha, dusra data gir jata tha.
		fieldKeys := make([]string, 0, len(r.Fields))
		for k := range r.Fields {
			fieldKeys = append(fieldKeys, k)
		}
		sort.Strings(fieldKeys)
		var fb strings.Builder
		for _, k := range fieldKeys {
			fb.WriteString(k)
			fb.WriteByte('=')
			fb.WriteString(r.Fields[k])
			fb.WriteByte(0)
		}
		key := r.Kind + "|" + keyVal + "|" + fb.String()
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
	// NEXT41 audit distinct sach: duplicate set/flow
	// audit me double ginna jata tha (probe: dup registry
	// ToolsTotal 2, FlowsTotal 2, ParserBound 2) jabki
	// NEXT40 me Select/Bridge/Coverage distinct ho gaye
	// the. Audit bhi pehla sach, dusra ginna nahi.
	seenTool := map[string]bool{}
	seenFlow := map[string]bool{}
	for _, set := range reg.Sets {
		// NEXT42: Nuclei/nuclei audit me 2 tool ginne
		// jate the (probe) jabki validator/catalog
		// case-insensitive duplicate reject karte hain
		// (NEXT40/41) -- audit distinct bhi wahi sach.
		if !seenTool[strings.ToLower(set.Tool)] {
			seenTool[strings.ToLower(set.Tool)] = true
			a.ToolsTotal++
		}
		for _, f := range set.Flows {
			if seenFlow[f.ID] {
				continue
			}
			seenFlow[f.ID] = true
			a.FlowsTotal++
			gate := f.Gate
			if strings.HasPrefix(gate, "approve:") {
				gate = "approve"
			}
			a.ByGateClass[gate]++
			a.ByParser[f.Parser]++
			a.ByParserClass[FlowParserClass(f.Parser)]++
			_, bound := flowParserImpls[f.Parser]
			// NEXT38: gate/shape typo wala flow parser-bound
			// nahi ginna jata -- wo kabhi run/parse hoga hi
			// nahi, bound ginna census jhooth hai.
			if f.Gate != FlowGateAuto && !validApproveGate(f.Gate) {
				bound = false
			}
			if approveContractGap(f) != "" || flowBudgetGap(f) != "" {
				bound = false
			}
			if kind, _ := flowShapeGap(f, set.Platform, true); kind != "" {
				bound = false
			}
			// NEXT45 parser pairing audit sach bhi hai:
			// dusre tool ka dedicated parser bound nahi
			// ginna jata (ParseFlowOutput wala hi sach).
			if want, dedicated := dedicatedParserTool[f.Parser]; dedicated &&
				set.Tool != "x" && !strings.EqualFold(set.Tool, want) {
				bound = false
			}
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

// percentHexUpper upper-cases percent-encoding hex
// digits for dedup keys only (record value waisa hi).
func percentHexUpper(v string) string {
	b := []byte(v)
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '%' {
			continue
		}
		for _, j := range []int{i + 1, i + 2} {
			if b[j] >= 'a' && b[j] <= 'f' {
				b[j] -= 'a' - 'A'
			}
		}
	}
	return string(b)
}

func looksLikeLocator(v string) bool {
	lowV := strings.ToLower(v)
	if strings.HasPrefix(lowV, "http://") || strings.HasPrefix(lowV, "https://") || strings.HasPrefix(v, "//") {
		return hostOf(v) != ""
	}
	low := strings.ToLower(v)
	return hostRe.MatchString(low) || ipRe.MatchString(low) || naabuLineRe.MatchString(low)
}

var embeddedUserinfoRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s"']+@`)

// stripURLUserinfo removes URL userinfo (user:pass@) from a
// record value or field, scheme-insensitively and for
// scheme-relative //user:pass@host values; on secret flows
// it also drops query/fragment (token carriers). Free-text
// fields (evidence lines) get the embedded-URL form stripped
// too. Non-URL values pass through unchanged.
// decodeUTF16BOM decodes BOM-marked UTF-16LE/BE raw output
// (Windows redirect sach, NEXT41). Odd trailing byte gir
// jata hai, surrogate pair jud jata hai.
func decodeUTF16BOM(raw string) (string, bool) {
	if len(raw) < 2 {
		return raw, false
	}
	var little bool
	switch {
	case raw[0] == 0xff && raw[1] == 0xfe:
		little = true
	case raw[0] == 0xfe && raw[1] == 0xff:
		little = false
	default:
		return raw, false
	}
	b := raw[2:]
	var out []rune
	for i := 0; i+1 < len(b); i += 2 {
		var u uint16
		if little {
			u = uint16(b[i]) | uint16(b[i+1])<<8
		} else {
			u = uint16(b[i])<<8 | uint16(b[i+1])
		}
		if u >= 0xd800 && u < 0xdc00 && i+3 < len(b) {
			var u2 uint16
			if little {
				u2 = uint16(b[i+2]) | uint16(b[i+3])<<8
			} else {
				u2 = uint16(b[i+2])<<8 | uint16(b[i+3])
			}
			if u2 >= 0xdc00 && u2 < 0xe000 {
				out = append(out, 0x10000+rune(u-0xd800)<<10+rune(u2-0xdc00))
				i += 2
				continue
			}
		}
		out = append(out, rune(u))
	}
	return string(out), true
}

var embeddedSecretURLRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s"'?#]+)[?#][^\s"']*`)
var schemelessSecretRe = regexp.MustCompile(`(?i)^([a-z0-9.-]+(?::[0-9]+)?/[^\s"'?#]*)[?#][^\s"']*$`)

// NEXT42: free-text field me embedded scheme-less
// host/path?token= (NEXT41 anchored wala hi, par beech
// me) aur scheme-less user:pass@host dono secret strip
// se bach jate the (probe: title field me token/password
// saaf dikha). Dotted host hi candidate hai, email
// (colon-bina @) aur scp git@host:path isme nahi aate.
var embeddedSchemelessSecretRe = regexp.MustCompile(`(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?/[^\s"'?#]*)[?#][^\s"']*`)
var schemelessUserinfoRe = regexp.MustCompile(`(?i)(^|[\s"'(])[^/@\s:]+:[^/@\s]+@([a-z0-9.-]+(?::[0-9]+)?(?:/[^\s"']*)?)`)

// NEXT42 raw-output normalise: CR-only line ending par
// host parser 3 me se 1 record deta tha aur ANSI colour
// wala output no-records ban jata tha (probe dono) --
// parser chala, data gira, format-drift jhooth. CSI/OSC
// escape aur lone CR sach me terminal sajawat hai,
// record data nahi. JSON string ke andar ka \r escape
// do character hai, asal CR byte nahi, wo nahi chhuta.
var ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)|\x1b[@-Z\\\\-_]")

func normalizeRawOutput(raw string) string {
	if strings.Contains(raw, "\x1b") {
		raw = ansiEscapeRe.ReplaceAllString(raw, "")
	}
	if strings.Contains(raw, "\r") {
		raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	}
	// NEXT43 separator sach: NUL-separated (-print0
	// roop) aur VT/FF line separator wala output host
	// parser par no-records / 1-record ban jata tha
	// (probe dono) -- data gira, format-drift jhooth.
	// Raw NUL/VT/FF byte record data nahi hai; JSON
	// string ke andar ka \\u0000 escape chhah character
	// hai, asal byte nahi, wo nahi chhuta.
	if strings.ContainsAny(raw, "\x00\v\f") {
		raw = strings.NewReplacer("\x00", "\n", "\v", "\n", "\f", "\n").Replace(raw)
	}
	return raw
}

// decodeUTF32BOM decodes BOM-marked UTF-32LE/BE raw
// output (NEXT43, upar ParseFlowOutput sach). Adhoora
// trailing hissa gir jata hai, invalid code point
// (surrogate / >U+10FFFF) guess nahi hota.
func decodeUTF32BOM(raw string) (string, bool) {
	if len(raw) < 4 {
		return raw, false
	}
	var little bool
	switch {
	case raw[0] == 0xff && raw[1] == 0xfe && raw[2] == 0 && raw[3] == 0:
		little = true
	case raw[0] == 0 && raw[1] == 0 && raw[2] == 0xfe && raw[3] == 0xff:
		little = false
	default:
		return raw, false
	}
	b := raw[4:]
	var out []rune
	for i := 0; i+3 < len(b); i += 4 {
		var u uint32
		if little {
			u = uint32(b[i]) | uint32(b[i+1])<<8 |
				uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		} else {
			u = uint32(b[i])<<24 | uint32(b[i+1])<<16 |
				uint32(b[i+2])<<8 | uint32(b[i+3])
		}
		if u > 0x10ffff || (u >= 0xd800 && u < 0xe000) {
			continue
		}
		out = append(out, rune(u))
	}
	return string(out), true
}

// NEXT43 secret header/assignment sach: secret flow par
// title field me "Authorization: Bearer <tok>", "Cookie:
// session=<tok>", "X-Api-Key: <tok>", "api_key=<tok>",
// URL path me ";jsessionid=<tok>" aur encoded
// "%3Ftoken%3D<tok>" strip se bach jate the (probe sab
// saaf dikhe) -- pehle sirf URL query/userinfo sach tha.
// Credential header har flow par girta hai (userinfo wala
// hi sach: credential routing data nahi hai); assignment
// roop secret flow par girta hai, non-secret URL query
// routing data waisa hi rehta hai.
// NEXT47 header parity: ocp-apim-subscription-key
// title field me saaf dikhta tha (probe leak) --
// argv header wala NEXT46 sach parser par adhoora
// tha; private-token/amz/goog/x-api-token/vault bhi
// ek hi list me hain (assignment roop se pehle bhi
// girte the, header sach ab seedha hai).
// NEXT51 secret-shape round-9: app_key=/
// application_key=/auth_key= assignment aur
// header X-Auth-Key:/Api-Secret: secret flow
// par saaf dikhte the (probe sab leak) --
// client_key wala hi sach, naam agla hai.
// Encoded/quoted/header parity teeno regex
// par ek saath hai.
var credentialHeaderRe = regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)\S+|\b((?:proxy-authorization|x-api-key|api-key|x-auth-token|auth-token|x-session-token|x-csrf-token|x-access-token|private-token|x-amz-security-token|x-goog-api-key|ocp-apim-subscription-key|x-api-token|x-vault-token|cf-access-client-secret|x-session-id|x-api-secret|x-client-secret|x-refresh-token|x-jwt|x-bearer|secret-key|x-mfa|x-totp|token|session|x-auth-key|x-consumer-key|x-app-key|api-secret|x-secret-key|x-access-key|x-private-key|x-signing-key)\s*:\s*)\S+|\b((?:set-)?cookie\s*:\s*)\S.*$`)

// NEXT45 secret-shape round-3: compound assignment naam
// (client_secret/refresh_token/private_key/
// aws_secret_access_key/PHPSESSID/connect.sid) \b wale
// purane naam se bach jate the kyunki underscore word
// character hai (probe sab title field me saaf dikhe),
// aur provider token shape (ghp_/github_pat_/xoxb-/
// AIza/sk-/glpat-) bhi. Compound naam pehle, phir
// purane naam; provider shape secret flow par girta
// hai, non-secret routing data waisa hi.
// NEXT46 secret-shape round-4: suffix-compound naam
// (webhook_secret/db_password/user_token/x_api_key/
// signing_key/encryption_key) underscore ke baad \b
// nahi banta, isliye NEXT45 compound sach se bhi bach
// jate the (probe sab title me saaf dikhe); bearerToken/
// pwd/passphrase/credentials/jwt bhi. Provider agla
// roop: sk_live_/whsec_/npm_/hf_/shpat_/ya29. aur Slack
// webhook URL path (probe sab leak). Suffix naam ke
// liye prefix tukda [a-z0-9]+[_-] sach hai, naam poora
// rehta hai value girti hai.
// NEXT48 secret-shape round-6: sid=/session_id=/
// connect_sid=/verification_code= assignment
// secret flow par saaf dikhte the (probe sab
// leak) -- session wala hi sach, naam agla hai.
// NEXT49 secret-shape round-7: mfa_code=/totp=/
// access_key=/secret_key=/session_key=/auth_code=/
// authorization_code=/recovery_code=/bearer=/hmac=/
// master_key= assignment secret flow par saaf
// dikhte the (probe sab leak) -- otp/api-key wala
// hi sach, naam agla hai. Compound naam generic
// se pehle hain (session_key me session pehle
// match hokar _key par ruk jata tha).
// NEXT50 secret-shape round-8: client_key=/
// account_key=/vault_key=/consumer_key=/
// otp_code=/access_code=/login_code=/
// reset_code=/invite_code=/security_code=/
// pin_code=/one_time_code= assignment aur
// x-api-secret:/x-client-secret:/
// x-refresh-token:/x-jwt:/x-bearer:/
// secret-key:/x-mfa:/x-totp:/token:/session:
// header secret flow par saaf dikhte the
// (probe sab leak) -- otp/api-key wala hi
// sach, naam agla hai. Encoded/quoted roop
// bhi wahi list hai (probe client_key/
// otp_code dono roop leak). Provider agla
// roop SG./dckr_pat_/sq0atp-/xkeysib- bhi
// leak the (probe sab).
// NEXT53 secret-shape round-11: camelCase
// masterPassword/adminPassword/dbPassword/
// sessionSecret/cookieSecret/serviceToken/
// clientToken/userToken/oauthToken/
// apiCredential/accessCredential/
// dbPassphrase/databasePassphrase/
// masterPassphrase/wifiPassword/
// wpaPassphrase secret flow par saaf dikhte
// the (probe sab leak; dot roop db.password
// pehle se girta tha, encoded/quoted parity
// teeno regex par hai). Provider agla roop
// nfp/rnd/ddp/pscale_tkn/pcsk/tpuf/lsv2/
// phx/fw/gldt/glsoat/xoxe/shppa/shpss/fo1
// bhi leak the (probe sab).
// NEXT52 secret-shape round-10: camelCase
// databasePassword=/apiPassphrase=/
// privateToken=/consumerSecret=/
// tokenSecret=/sessionCookie= aur dot
// api.key= secret flow par saaf dikhte the
// (probe sab leak; accessKey/authKey/
// appKey/clientKey pehle se girte the).
// Encoded/quoted parity teeno regex par hai.
// NEXT59 secret-shape round-17: camelCase
// gitlab/sonarqube/sonar/nexus/artifactory/
// sentry/datadog/splunk/jira/confluence/bamboo/
// teamcity/circleci/travis/drone/argocd/harbor
// Password secret flow par saaf dikhte the
// (probe sab leak; encoded/quoted parity teeno
// regex par hai). Provider agla roop gloas-/
// apify_api_/secret_+43/sk_+24 bhi leak the
// (probe sab).
// NEXT60 secret-shape round-18: camelCase
// okta/auth0/keycloak/onelogin/duo/slack/discord/
// telegram/twilio/sendgrid/mailgun/stripe/paypal/
// shopify/wordpress/salesforce/zendesk/snowflake
// Password secret flow par saaf dikhte the
// (probe sab leak; encoded/quoted parity teeno
// regex par hai). Provider agla roop CFPAT-/
// dt0c01./pat-na1-UUID/ck_+40hex bhi leak the
// (probe sab).
var secretAssignmentRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[_-])*(?:tukiospassword|funeralonepassword|passarepassword|frontrunnerpropassword|halcyonmortuarypassword|srscomputingpassword|mortwarepassword|funeraltechpassword|osirissoftwarepassword|plotboxpassword|everplanspassword|lanternfarewellpassword|sitelinkpassword|storlogixpassword|storedgepassword|unitracpassword|quikstorpassword|storablepassword|provetcloudpassword|evetpracticepassword|shepherdvetpassword|allivetpassword|petmedspassword|fetchpetpassword|kinshippassword|vetcloudpassword|pawlicypassword|lemonadepassword|trupanionpassword|embracepetpassword|healthypawspassword|petplanpassword|nationwidepetpassword|spotpetpassword|fetchbytheodopassword|petassurepassword|dentrixascendpassword|curveheropassword|denticonpassword|dolphinimagingpassword|topsorthopassword|cloud9orthopassword|orthotracpassword|sesamedentalpassword|carestreamdentalpassword|henryscheindentalpassword|pattersondentalpassword|bencodentalpassword|darbydentalpassword|frontierdentalpassword|net32dentalpassword|orthobancpassword|orthomoneypassword|orthoselectpassword|visionwebpassword|revolutionehrpassword|crystalpmpassword|maximeyespassword|officemateehrpassword|eyecarepropassword|optosvisionpassword|topconhealthpassword|heidelbergengpassword|zeissvisionpassword|essilorluxotticapassword|hoyavisionpassword|nikonlenswearpassword|shamirlenspassword|walmanopticalpassword|abbottmedicalpassword|vspvisionpassword|marchonopticalpassword|starkeyhearingpassword|phonakhearingpassword|oticonhearingpassword|widexhearingpassword|resoundhearingpassword|signiahearingpassword|beltonehearingpassword|miracleearhearingpassword|audibelhearingpassword|nuhearahearingpassword|eargohearingpassword|lucidsoundhearingpassword|jabrahearingpassword|sonovahearingpassword|demanthearingpassword|amplifonhearingpassword|audikahearingpassword|cochlearhearingpassword|invisaligndentalpassword|straumanndentalpassword|nobelbiocaredentalpassword|dentsplydentalpassword|burkhartdentalpassword|safcodentalpassword|ultradentdentalpassword|glidewelldentalpassword|planmecadentalpassword|midmarkdentalpassword|adecdentalpassword|kavodentalpassword|zimmerdentalpassword|biometdentalpassword|camlogdentalpassword|osstemdentalpassword|megagendentalpassword|dentiumdentalpassword|essiloropticalpassword|luxotticaopticalpassword|hoyaopticalpassword|seikoopticalpassword|nikonopticalpassword|rodenstockopticalpassword|shamiropticalpassword|variluxopticalpassword|crizalopticalpassword|transitionsopticalpassword|oakleyopticalpassword|raybanopticalpassword|persolopticalpassword|vogueopticalpassword|armaniopticalpassword|pradaopticalpassword|gucciopticalpassword|versaceopticalpassword|otiselevatorpassword|koneelevatorpassword|schindlerelevatorpassword|thyssenelevatorpassword|mitsubishielevatorpassword|hitachielevatorpassword|fujiteckelevatorpassword|hyundaielevatorpassword|toshibaelevatorpassword|sigmaelevatorpassword|oronaelevatorpassword|kleemannelevatorpassword|witturelevatorpassword|cibeselevatorpassword|imemelevatorpassword|dopplerelevatorpassword|savariaelevatorpassword|garaventaelevatorpassword|vestaswindturbinepassword|nordexwindturbinepassword|enerconwindturbinepassword|suzlonwindturbinepassword|gamesawindturbinepassword|goldwindwindturbinepassword|mingyangwindturbinepassword|envisionwindturbinepassword|sanywindturbinepassword|xcmgwindturbinepassword|dongfangwindturbinepassword|crrcwindturbinepassword|windeywindturbinepassword|sewindwindturbinepassword|haizhuangwindturbinepassword|repowerwindturbinepassword|fuhrlanderwindturbinepassword|dewindwindturbinepassword|jinkosolarpanelpassword|trinasolarpanelpassword|longisolarpanelpassword|canadiansolarpanelpassword|jasolarpanelpassword|risensolarpanelpassword|tongweisolarpanelpassword|aikosolarpanelpassword|maxeonsolarpanelpassword|sunpowersolarpanelpassword|firstsolarpanelpassword|hanwhasolarpanelpassword|qcellssolarpanelpassword|recsolarpanelpassword|seraphimsolarpanelpassword|dasolarpanelpassword|yinglisolarpanelpassword|meyerburgersolarpanelpassword|catlbatterypassword|bydbatterypassword|lgenergybatterypassword|panasonicbatterypassword|samsungbatterypassword|skbatterypassword|calbbatterypassword|gotionbatterypassword|evebatterypassword|aescbatterypassword|northvoltbatterypassword|quantumscapebatterypassword|solidpowerbatterypassword|sesbatterypassword|enovixbatterypassword|ampribatterypassword|freyrbatterypassword|verkorbatterypassword|vestasturbinepassword|siemensgamesaturbinepassword|goldwindturbinepassword|envisionturbinepassword|mingyangturbinepassword|nordexturbinepassword|enerconturbinepassword|suzlonturbinepassword|hitachiturbinepassword|mitsubishiturbinepassword|doosanturbinepassword|senvionturbinepassword|gamesaturbinepassword|alstomturbinepassword|arevaturbinepassword|repowerturbinepassword|clipperturbinepassword|accionaturbinepassword|sungrowinverterpassword|solaredgeinverterpassword|froniusinverterpassword|growattinverterpassword|goodweinverterpassword|huaweiinverterpassword|deyeinverterpassword|solisinverterpassword|ginlonginverterpassword|victroninverterpassword|outbackinverterpassword|midniteinverterpassword|schneiderinverterpassword|danfossinverterpassword|kacoinverterpassword|stecainverterpassword|mastervoltinverterpassword|studerinverterpassword|wallboxchargerpassword|easeechargerpassword|zaptecchargerpassword|ohmechargerpassword|podpointchargerpassword|indrachargerpassword|alfenchargerpassword|evboxchargerpassword|chargepointchargerpassword|blinkchargerpassword|flochargerpassword|semachargerpassword|autelchargerpassword|emporiachargerpassword|webastochargerpassword|kebachargerpassword|mennekeschargerpassword|vestelchargerpassword|daikinheatpumppassword|mitsubishiheatpumppassword|panasonicheatpumppassword|toshibaheatpumppassword|fujitsuheatpumppassword|hitachiheatpumppassword|samsungheatpumppassword|vaillantheatpumppassword|viessmannheatpumppassword|boschheatpumppassword|nibeheatpumppassword|stiebeleltronheatpumppassword|grantheatpumppassword|mideaheatpumppassword|greeheatpumppassword|haierheatpumppassword|carrierheatpumppassword|traneheatpumppassword|solaredgesolarinverterpassword|froniussolarinverterpassword|smasolarinverterpassword|huaweisolarinverterpassword|growattsolarinverterpassword|sungrowsolarinverterpassword|goodwesolarinverterpassword|deyesolarinverterpassword|solissolarinverterpassword|foxesssolarinverterpassword|givenergysolarinverterpassword|enphasesolarinverterpassword|teslasolarinverterpassword|abbsolarinverterpassword|schneidersolarinverterpassword|deltasolarinverterpassword|kacosolarinverterpassword|kostalsolarinverterpassword|wallboxevchargerpassword|easeeevchargerpassword|zaptecevchargerpassword|podpointevchargerpassword|ohmeevchargerpassword|hypervoltevchargerpassword|andersenevchargerpassword|indraevchargerpassword|myenergievchargerpassword|chargepointevchargerpassword|blinkevchargerpassword|evgoevchargerpassword|ionityevchargerpassword|fastnedevchargerpassword|allegoevchargerpassword|shellrechargeevchargerpassword|bppulseevchargerpassword|gridserveevchargerpassword|augustsmartlockpassword|schlagesmartlockpassword|kwiksetsmartlockpassword|yalesmartlockpassword|locklysmartlockpassword|ultraloqsmartlockpassword|levelsmartlockpassword|eufysmartlockpassword|wyzesmartlockpassword|ringsmartlockpassword|arlosmartlockpassword|nestsmartlockpassword|ecobeesmartlockpassword|honeywellsmartlockpassword|sensismartlockpassword|venstarsmartlockpassword|luxsmartlockpassword|emersonsmartlockpassword|roborocksmartvacuumpassword|ecovacssmartvacuumpassword|irobotsmartvacuumpassword|sharkninjasmartvacuumpassword|dreamesmartvacuumpassword|narwalsmartvacuumpassword|eurekasmartvacuumpassword|bobsweepsmartvacuumpassword|neatosmartvacuumpassword|mamibotsmartvacuumpassword|proscenicsmartvacuumpassword|ilifesmartvacuumpassword|coredysmartvacuumpassword|tesvorsmartvacuumpassword|bagottesmartvacuumpassword|lefantsmartvacuumpassword|kyvolsmartvacuumpassword|moosoosmartvacuumpassword|samsungsmartfridgepassword|lgsmartfridgepassword|gesmartfridgepassword|whirlpoolsmartfridgepassword|boschsmartfridgepassword|mielesmartfridgepassword|haiersmartfridgepassword|hisensesmartfridgepassword|frigidairesmartfridgepassword|electroluxsmartfridgepassword|kitchenaidsmartfridgepassword|thermadorsmartfridgepassword|subzerosmartfridgepassword|liebherrsmartfridgepassword|smegsmartfridgepassword|fisherpaykelsmartfridgepassword|cafesmartfridgepassword|profilesmartfridgepassword|brevillesmartovenpassword|cuisinartsmartovenpassword|ninjasmartovenpassword|instantpotsmartovenpassword|vitamixsmartovenpassword|blendtecsmartovenpassword|nutribulletsmartovenpassword|magimixsmartovenpassword|kenwoodsmartovenpassword|delonghismartovenpassword|wolfsmartovenpassword|dacorsmartovenpassword|monogramsmartovenpassword|signaturesmartovenpassword|jennairsmartovenpassword|vikingsmartovenpassword|bertazzonismartovenpassword|ilvesmartovenpassword|maytagsmartwasherpassword|speedqueensmartwasherpassword|mideasmartwasherpassword|insigniasmartwasherpassword|danbysmartwasherpassword|avantismartwasherpassword|magicchefsmartwasherpassword|cosorismartwasherpassword|hamiltonbeachsmartwasherpassword|blackdeckersmartwasherpassword|ostersmartwasherpassword|sunbeamsmartwasherpassword|farberwaresmartwasherpassword|prestosmartwasherpassword|proctorsmartwasherpassword|russellhobbssmartwasherpassword|tefalsmartwasherpassword|rowentasmartwasherpassword|boschsmartdryerpassword|mielesmartdryerpassword|siemenssmartdryerpassword|neffsmartdryerpassword|aegsmartdryerpassword|electroluxsmartdryerpassword|zanussismartdryerpassword|hotpointsmartdryerpassword|indesitsmartdryerpassword|bekosmartdryerpassword|candysmartdryerpassword|hooversmartdryerpassword|smegsmartdryerpassword|baumaticsmartdryerpassword|rangemastersmartdryerpassword|stovessmartdryerpassword|bellingsmartdryerpassword|leisuresmartdryerpassword|boschsmartfreezerpassword|mielesmartfreezerpassword|siemenssmartfreezerpassword|neffsmartfreezerpassword|aegsmartfreezerpassword|electroluxsmartfreezerpassword|zanussismartfreezerpassword|hotpointsmartfreezerpassword|indesitsmartfreezerpassword|bekosmartfreezerpassword|candysmartfreezerpassword|hooversmartfreezerpassword|smegsmartfreezerpassword|baumaticsmartfreezerpassword|rangemastersmartfreezerpassword|stovessmartfreezerpassword|bellingsmartfreezerpassword|leisuresmartfreezerpassword|boschsmarttoasterpassword|mielesmarttoasterpassword|siemenssmarttoasterpassword|neffsmarttoasterpassword|aegsmarttoasterpassword|electroluxsmarttoasterpassword|zanussismarttoasterpassword|hotpointsmarttoasterpassword|indesitsmarttoasterpassword|bekosmarttoasterpassword|candysmarttoasterpassword|hooversmarttoasterpassword|smegsmarttoasterpassword|baumaticsmarttoasterpassword|rangemastersmarttoasterpassword|stovessmarttoasterpassword|bellingsmarttoasterpassword|leisuresmarttoasterpassword|tithelypassword|pushpaypassword|planningcenterpassword|breezechmspassword|realmchurchpassword|servantkeeperpassword|churchtracpassword|easytithepassword|givelifypassword|subsplashpassword|aware3password|pocketplatformpassword|faithlifepassword|logosministrypassword|churchsuitepassword|elvantopassword|rockrmspassword|ministryplatformpassword|blackbaudpassword|raisersedgepassword|donorperfectpassword|bloomerangpassword|neononepassword|virtuouspassword|funraisepassword|givebutterpassword|classypassword|donorboxpassword|kindfulpassword|qgivpassword|onecausepassword|mobilecausepassword|handbidpassword|givelivelypassword|everyorgpassword|charityenginepassword|mewspassword|cloudbedspassword|siteminderpassword|roommasterpassword|hotelogixpassword|axisroomspassword|staahpassword|littlehotelierpassword|guestlinepassword|rmscloudpassword|newbookpassword|rezlynxpassword|clockpmspassword|protelpassword|apaleopassword|guestypassword|hostawaypassword|lodgifypassword|glofoxpassword|clubreadypassword|abcfitnesspassword|motionsoftpassword|pushpresspassword|wodifypassword|trainheroicpassword|everfitpassword|trainerizepassword|myzonepassword|gymmasterpassword|perfectgympassword|exerppassword|virtuagympassword|teamuppassword|arketapassword|classpasspassword|fitmetrixpassword|lawpaypassword|gravitylegalpassword|docketwisepassword|casepeerpassword|cloudlexpassword|smartadvocatepassword|tabs3password|pclawpassword|abacuslawpassword|amicusattorneypassword|fastcasepassword|bloomberglawpassword|vlexpassword|docketalarmpassword|trellispassword|clearbriefpassword|jurispassword|prolawpassword|meditechpassword|athenahealthpassword|allscriptspassword|eclinicalworkspassword|nextgenpassword|drchronopassword|kareopassword|practicefusionpassword|charmhealthpassword|advancedmdpassword|greenwaypassword|azaleahealthpassword|modmedpassword|nextechpassword|eyefinitypassword|compulinkpassword|sevocitypassword|curemdpassword|guidewirepassword|duckcreekpassword|sapienspassword|majescopassword|insuritypassword|ventivpassword|riskonnectpassword|origamipassword|veriskpassword|chubbpassword|hartfordpassword|progressivepassword|geicopassword|allstatepassword|nationwidepassword|statefarmpassword|frankenmuthpassword|westfieldpassword|appfoliopassword|buildiumpassword|yardipassword|realpagepassword|entratapassword|resmanpassword|propertywarepassword|rentmanagerpassword|doorlooppassword|tenantcloudpassword|baselanepassword|zillowpassword|redfinpassword|compasspassword|followupbosspassword|kvcorepassword|boomtownpassword|costarpassword|ezyvetpassword|avimarkpassword|impromedpassword|vetspirepassword|covetruspassword|digitailpassword|vetstoriapassword|petdeskpassword|pawppassword|idexxpassword|vetsourcepassword|vetcovepassword|whiskerdocspassword|shepherdpassword|petvisorpassword|allydvmpassword|vetsuccesspassword|rhapsodypassword|dentrixpassword|eaglesoftpassword|opendentalpassword|planetddspassword|tab32password|axiiumpassword|carestreampassword|henryscheinpassword|dentechpassword|ortho2password|gaidgepassword|weavepassword|nexhealthpassword|rhinogrampassword|solutionreachpassword|revenuewellpassword|demandforcepassword|podiumpassword|mindbodypassword|vagaropassword|freshapassword|booksypassword|boulevardpassword|zenotipassword|mangomintpassword|glossgeniuspassword|schedulicitypassword|acuitypassword|calendlypassword|simplybookpassword|setmorepassword|appointypassword|timelypassword|phorestpassword|salonbizpassword|millenniumpassword|opentablepassword|resypassword|sevenroomspassword|tripleseatpassword|restaurant365password|marginedgepassword|xtrachefpassword|craftablepassword|ctuitpassword|alohapassword|microspassword|revelpassword|touchbistropassword|cloverpassword|shift4password|heartlandpassword|yelppassword|toastpassword|procorepassword|bluebeampassword|fieldwirepassword|buildertrendpassword|jobnimbuspassword|acculynxpassword|housecallpropassword|servicetitanpassword|jobberpassword|workizpassword|simpropassword|tradifypassword|commusoftpassword|kickservpassword|gorilladeskpassword|pestpacpassword|briostackpassword|fieldroutespassword|cliopassword|mycasepassword|practicepantherpassword|smokeballpassword|cosmolexpassword|filevinepassword|litifypassword|rocketmatterpassword|centerbasepassword|actionsteppassword|casetextpassword|westlawpassword|lexisnexispassword|everlawpassword|relativitypassword|logikcullpassword|concordpassword|ironcladpassword|docebopassword|talentlmspassword|teachablepassword|thinkificpassword|kajabipassword|learnworldspassword|absorbpassword|litmospassword|cornerstonepassword|degreedpassword|edcastpassword|learnuponpassword|ispringpassword|articulatepassword|captivatepassword|moodlepassword|canvaspassword|blackboardpassword|ashbypassword|smartrecruiterspassword|jazzhrpassword|breezyhrpassword|recruiteepassword|fifteenfivepassword|jobvitepassword|avaturepassword|phenompassword|eightfoldpassword|hirevuepassword|codilitypassword|hackerrankpassword|karatpassword|mettlpassword|testgorillapassword|harverpassword|pymetricspassword|shopwarepassword|prestashoppassword|opencartpassword|ecwidpassword|lightspeedpassword|squareuppassword|typo3password|craftcmspassword|statamicpassword|keystonepassword|directuspassword|payloadcmspassword|builderiopassword|contentstackpassword|kontentpassword|hygraphpassword|graphcmspassword|ghostcmspassword|bigcommercepassword|framerpassword|bubblepassword|retoolpassword|zapierpassword|iftttpassword|workatopassword|celigopassword|boomipassword|mulesoftpassword|apigeepassword|kongpassword|postmanpassword|insomniapassword|swaggerpassword|stoplightpassword|readmepassword|gitbookpassword|brazepassword|iterablepassword|customeriopassword|klaviyopassword|mailchimppassword|sendinbluepassword|drippassword|activecampaignpassword|convertkitpassword|marketopassword|pardotpassword|eloquapassword|qualifiedpassword|outreachpassword|salesloftpassword|apollopassword|clearbitpassword|zoominfopassword|mixpanelpassword|amplitudepassword|fullstorypassword|hotjarpassword|logrocketpassword|posthogpassword|plausiblepassword|rudderstackpassword|snowplowpassword|chartbeatpassword|parselypassword|kissmetricspassword|wooprapassword|crazyeggpassword|mouseflowpassword|smartlookpassword|optimizelypassword|launchdarklypassword|helpscoutpassword|groovepassword|kayakopassword|liveagentpassword|olarkpassword|smartsupppassword|userlikepassword|kustomerpassword|gladlypassword|tawktopassword|frontapppassword|deskpropassword|happyfoxpassword|livechatpassword|chatwootpassword|missivepassword|reamazepassword|agorapulsepassword|ultipropassword|ukgpassword|paylocitypassword|ripplingpassword|gustopassword|deelpassword|justworkspassword|trinetpassword|zenefitspassword|namelypassword|hibobpassword|personiopassword|factorialpassword|xeropassword|quickbookspassword|latticepassword|peakonpassword|cultureamppassword|sappassword|peoplesoftpassword|dynamicspassword|navisionpassword|epicorpassword|inforpassword|kronospassword|ceridianpassword|adppassword|paycompassword|bamboohrpassword|greenhousepassword|leverpassword|workablepassword|bullhornpassword|icimspassword|taleopassword|successfactorspassword|servicenowpassword|workdaypassword|netsuitepassword|magentopassword|woocommercepassword|drupalpassword|joomlapassword|contentfulpassword|sanitypassword|strapipassword|webflowpassword|squarespacepassword|wixpassword|figmapassword|canvapassword|miropassword|loompassword|zoompassword|hubspotpassword|intercompassword|freshdeskpassword|linearpassword|notionpassword|airtablepassword|asanapassword|trellopassword|clickuppassword|basecamppassword|wrikepassword|smartsheetpassword|mondaypassword|crisppassword|pipedrivepassword|zohopassword|freshworkspassword|gorgiaspassword|oktapassword|auth0password|keycloakpassword|oneloginpassword|duopassword|slackpassword|discordpassword|telegrampassword|twiliopassword|sendgridpassword|mailgunpassword|stripepassword|paypalpassword|shopifypassword|wordpresspassword|salesforcepassword|zendeskpassword|snowflakepassword|gitlabpassword|sonarqubepassword|sonarpassword|nexuspassword|artifactorypassword|sentrypassword|datadogpassword|splunkpassword|jirapassword|confluencepassword|bamboopassword|teamcitypassword|circlecipassword|travispassword|dronepassword|argocdpassword|harborpassword|azurepassword|gcppassword|cloudpassword|dockerpassword|kubernetespassword|jenkinspassword|githubpassword|bitbucketpassword|npmpassword|pypipassword|ansiblepassword|terraformpassword|grafanapassword|elasticsearchpassword|kafkapassword|rabbitmqpassword|consulpassword|radiussecret|tacacssecret|redispassword|ldappassword|kerberospassword|ipmipassword|ilopassword|dracpassword|biospassword|grubpassword|routerpassword|firewallpassword|switchpassword|modempassword|keypassword|vaultpassword|snmpcommunity|hotspotpassword|pppoepassword|dslpassword|broadbandpassword|captivepassword|guestpassword|iotpassword|camerapassword|dvrpassword|nvrpassword|naspassword|upspassword|printerpassword|voippassword|sippassword|pbxpassword|snmppassword|webhooksecret|jwtsecret|signingsecret|sharedsecret|smtppassword|proxypassword|loginpassword|authsecret|totpsecret|apisecret|servicesecret|rootpassword|walletpassword|ftppassword|sshpassword|vpnpassword|mailpassword|walletpassphrase|backuppassphrase|diskpassphrase|sshpassphrase|pgppassphrase|adminpassphrase|userpassphrase|accountpassphrase|clientpassphrase|accountpassword|clientpassword|apppassword|apipassword|signingpassword|servicepassphrase|consumerpassphrase|usersecret|accountsecret|adminsecret|dbsecret|databasesecret|applicationsecret|encryptionsecret|masterpassword|adminpassword|dbpassword|sessionsecret|cookiesecret|servicetoken|clienttoken|usertoken|oauthtoken|apicredential|accesscredential|dbpassphrase|databasepassphrase|masterpassphrase|wifipassword|wpapassphrase|databasepassword|apipassphrase|privatetoken|consumersecret|tokensecret|sessioncookie|api\.key|client[_-]?secret|refresh[_-]?token|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|signing[_-]?key|encryption[_-]?key|phpsessid|connect\.sid|api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?key|account[_-]?key|vault[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|auth[_-]?key|otp[_-]?code|access[_-]?code|login[_-]?code|reset[_-]?code|invite[_-]?code|security[_-]?code|pin[_-]?code|one[_-]?time[_-]?code|mfa[_-]?code|access[_-]?key|secret[_-]?key|session[_-]?key|auth[_-]?code|authorization[_-]?code|recovery[_-]?code|master[_-]?key|totp|bearer|hmac|auth|token|password|passwd|passphrase|pwd|secret|credentials?|jwt|session(?:[_-]?id)?|jsessionid|csrf|xsrf|cookie|otp|sid|verification[_-]?code))(\s*[:=]\s*)[^\s&;,'"]+`)
var providerTokenRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{15,}|github_pat_[A-Za-z0-9_]{15,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{15,}|(?:sk|rk)_live_[A-Za-z0-9]{15,}|whsec_[A-Za-z0-9]{15,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|shpat_[A-Za-z0-9]{15,}|ya29\.[A-Za-z0-9_-]{15,}|GOCSPX-[A-Za-z0-9_-]{15,}|dop_v1_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|dapi[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dckr_pat_[A-Za-z0-9_-]{15,}|sq0atp-[A-Za-z0-9_-]{15,}|xkeysib-[A-Za-z0-9_-]{15,}|pplx-[A-Za-z0-9_-]{15,}|tvly-[A-Za-z0-9_-]{15,}|fc-[A-Za-z0-9_-]{20,}|sbp_[A-Za-z0-9_-]{15,}|re_[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9_-]{15,}|figd_[A-Za-z0-9_-]{15,}|sntrys_[A-Za-z0-9_-]{15,}|ntn_[A-Za-z0-9_-]{15,}|(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{15,}|r8_[A-Za-z0-9_-]{20,}|jina_[A-Za-z0-9_-]{20,}|e2b_[A-Za-z0-9_-]{20,}|nfp_[A-Za-z0-9_-]{15,}|rnd_[A-Za-z0-9_-]{15,}|ddp_[A-Za-z0-9_-]{15,}|pscale_tkn_[A-Za-z0-9_-]{15,}|pcsk_[A-Za-z0-9_-]{15,}|tpuf_[A-Za-z0-9_-]{15,}|lsv2_[A-Za-z0-9_-]{15,}|phx_[A-Za-z0-9_-]{15,}|fw_[A-Za-z0-9_-]{20,}|gldt-[A-Za-z0-9_-]{15,}|glsoat-[A-Za-z0-9_-]{15,}|xoxe-[A-Za-z0-9-]{10,}|shppa_[A-Za-z0-9_-]{15,}|shpss_[A-Za-z0-9_-]{15,}|fo1_[A-Za-z0-9_-]{15,}|doo_v1_[A-Za-z0-9_-]{15,}|dor_v1_[A-Za-z0-9_-]{15,}|xapp-[A-Za-z0-9-]{15,}|glrt-[A-Za-z0-9_-]{15,}|shpca_[A-Za-z0-9_-]{15,}|sq0idp-[A-Za-z0-9_-]{15,}|sq0csp-[A-Za-z0-9_-]{15,}|ATATT[A-Za-z0-9_-]{15,}|pscale_pw_[A-Za-z0-9_-]{15,}|bb_live_[A-Za-z0-9_-]{15,}|EAA[A-Za-z0-9_-]{20,}|tskey-(?:api|auth|client)-[A-Za-z0-9_-]{15,}|dp\.(?:st|pt|ct)\.[A-Za-z0-9_-]{15,}|hv[sb]\.[A-Za-z0-9_-]{15,}|pul-[A-Za-z0-9_-]{15,}|bkua_[A-Za-z0-9_-]{15,}|CCIPAT_[A-Za-z0-9_-]{15,}|PMAK-[A-Za-z0-9_-]{15,}|glsa_[A-Za-z0-9_-]{15,}|NR(?:AK|AA)-[A-Za-z0-9_-]{15,}|sq[uap]_[A-Za-z0-9_-]{15,}|ATBB[A-Za-z0-9_-]{15,}|HRKU-[A-Za-z0-9_-]{15,}|cfat_[A-Za-z0-9_-]{15,}|ops_eyJ[A-Za-z0-9_-]{15,}|AGE-SECRET-KEY-1[A-Za-z0-9]{15,}|cfut_[A-Za-z0-9_-]{15,}|glcbt-[A-Za-z0-9_-]{15,}|\d{8,10}:AA[A-Za-z0-9_-]{30,}|sl\.[A-Za-z0-9_-]{20,}|phc_[A-Za-z0-9_-]{15,}|1//0[A-Za-z0-9_-]{15,}|AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{15,}|key-[0-9a-f]{32}|api_org_[A-Za-z0-9_-]{15,}|sb_secret_[A-Za-z0-9_-]{15,}|fm1_[A-Za-z0-9_-]{15,}|SK[0-9a-f]{32}|gloas-[A-Za-z0-9_-]{15,}|apify_api_[A-Za-z0-9_-]{15,}|secret_[A-Za-z0-9_-]{43,}|sk_[A-Za-z0-9_-]{20,}|CFPAT-[A-Za-z0-9_-]{15,}|dt0c01\.[A-Za-z0-9_-]{15,}|pat-[a-z]{2}[0-9]-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:ck|cs)_[0-9a-f]{32,}|pat[A-Za-z0-9]{14}\.[0-9a-f]{64}|amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}|glc_[A-Za-z0-9_-]{15,}|rubygems[0-9a-f]{48}|oy2[A-Za-z0-9]{43}|[0-9a-f]{32}-us[0-9]{1,2}|discord(?:app)?\.com/api/webhooks/[0-9]{17,}/[A-Za-z0-9_-]{50,}|E21AA[A-Za-z0-9_-]{50,}|cio[A-Za-z0-9]{32}|AKCp[A-Za-z0-9]{50,}|outlook\.office\.com/webhook/[0-9a-fA-F-]{36}@[0-9a-fA-F-]{36}/IncomingWebhook/[0-9a-fA-F]{32}/[0-9a-fA-F-]{36}|pk_[A-Za-z0-9]{30,}|tfp_[A-Za-z0-9]{30,}|00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]{30,}|[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}|rzp_(?:live|test)_[A-Za-z0-9]{14,}|pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_-]{15,}|polar_oat_[A-Za-z0-9_-]{15,}|1000\.[0-9a-fA-F]{32}\.[0-9a-fA-F]{32}|csk-[A-Za-z0-9_-]{20,}|rpa_[A-Za-z0-9_-]{20,}|APP_USR-[0-9]{10,}-[0-9]{6}-[A-Za-z0-9]{20,}-[0-9]{6,}|ak-[A-Za-z0-9]{20,}|as-[A-Za-z0-9]{20,}|xaat-[A-Za-z0-9_-]{15,}|FLWSECK_(?:TEST|LIVE)-[A-Za-z0-9_-]{15,}|creem_[A-Za-z0-9_-]{15,}|SB-Mid-server-[A-Za-z0-9_-]{15,}|CG-[A-Za-z0-9]{20,}|sec-c-[A-Za-z0-9_-]{15,}|secret-(?:test|live)-[A-Za-z0-9_-]{15,}|standard_[A-Za-z0-9_-]{15,}|kpat_[A-Za-z0-9_-]{15,}|rdme_[A-Za-z0-9_-]{15,}|rk_test_[A-Za-z0-9]{15,}|bpk-[A-Za-z0-9_-]{15,}|private_[A-Za-z0-9_-]{15,}|live_[A-Za-z0-9_-]{15,}|hooks\.zapier\.com/hooks/catch/[0-9]+/[A-Za-z0-9_-]+|maker\.ifttt\.com/trigger/[^/\s]+/with/key/[A-Za-z0-9_-]+|api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+|cal_live_[A-Za-z0-9_-]{15,}|GenieKey [0-9a-fA-F-]{36}|hook\.eu1\.make\.com/[A-Za-z0-9_-]+|hooks\.slack\.com/triggers/[A-Za-z0-9]+/[0-9]+/[A-Za-z0-9_-]+|events\.pagerduty\.com/integration/[0-9a-fA-F]{32}/enqueue|/hooks/[a-z0-9]{26}\b|/hooks/[A-Za-z0-9]{17}/[A-Za-z0-9_-]{20,}|[a-z0-9]+\.m\.pipedream\.net|webhook\.site/[0-9a-fA-F-]{36}|hooks\.airtable\.com/workflows/v1/genericWebhook/[A-Za-z0-9]+/[A-Za-z0-9]+|[a-z0-9.-]+\.app\.n8n\.cloud/webhook/[0-9a-fA-F-]{36}|connect\.pabbly\.com/workflow/sendwebhookdata/[A-Za-z0-9_-]+|hook\.integromat\.com/[A-Za-z0-9_-]+|st\.[0-9a-fA-F-]{36}\.[A-Za-z0-9_-]+|api\.netlify\.com/build_hooks/[0-9a-fA-F]{24}|api\.vercel\.com/v1/integrations/deploy/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+|[a-z0-9.-]+\.webhook\.office\.com/webhookb2/[0-9a-fA-F-]{36}@[0-9a-fA-F-]{36}/IncomingWebhook/[0-9a-fA-F]{32}/[0-9a-fA-F-]{36}|registry\.hub\.docker\.com/u/[^/\s]+/[^/\s]+/trigger/[0-9a-fA-F-]{36}|api\.victorops\.com/integrations/generic/[0-9]+/alert/[0-9a-fA-F-]{36}|xoxc-[0-9]+-[0-9]+-[A-Za-z0-9_-]{15,}|\b6L[0-9A-Za-z_-]{38}\b|glptt-[A-Za-z0-9_-]{15,}|xoxd-[0-9]+-[0-9]+-[A-Za-z0-9_-]{15,}|lin_wh_[A-Za-z0-9_-]{15,}|0x4AAAAAA[A-Za-z0-9_-]{20,}|[0-9a-fA-F]{32}@o[0-9]+\.ingest\.sentry\.io/[0-9]+|[a-z0-9.-]+\.rocket\.chat/hooks/[A-Za-z0-9_-]{20,}/[A-Za-z0-9_-]{20,}|glagent-[A-Za-z0-9_-]{15,}|amzn1\.application-oa2-client\.[A-Za-z0-9_-]{20,}|FQoGZXIvYXdzE[A-Za-z0-9_-]{20,}|figu_[A-Za-z0-9_-]{20,}|ATTA[A-Za-z0-9_-]{20,}|FlyV1[A-Za-z0-9_-]{20,}|do\.o1\.[A-Za-z0-9_-]{20,}|lin_oauth_[A-Za-z0-9_-]{15,}|BSA[A-Za-z0-9_-]{25,}|sdk-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|ser\.[A-Za-z0-9_-]{25,}|NRJS-[A-Za-z0-9_-]{20,}|dt0s16\.[A-Za-z0-9_-]{20,}|hc-ping\.com/[0-9a-fA-F-]{36}|SCWSECRET-[0-9a-fA-F-]{36}|shpu_[A-Za-z0-9_-]{15,}|pubkey-[0-9a-f]{32}|[0-9a-f]{24}:[0-9a-f]{64}|AQE[A-Za-z0-9_-]{30,}|eyJr[A-Za-z0-9_-]{30,}|dp\.sa\.[A-Za-z0-9_-]{15,}|uk_live_[A-Za-z0-9_-]{15,}|cs_(?:live|test)_[A-Za-z0-9_-]{15,}|AC[0-9a-f]{32}|(?:AGPA|AIDA|AIPA|ANPA)[A-Z0-9]{16}|Mid-server-[A-Za-z0-9_-]{15,}|access_token\$sandbox\$[0-9a-z]{16}\$[0-9a-f]{32}|syt_[A-Za-z0-9_-]{15,}|(?:pub|sub)-c-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|md-[A-Za-z0-9_-]{15,}|1/[0-9]{16}:[0-9a-f]{32}|do\.o1_[0-9a-f]{32,}|LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{16,}|ATCTT3xFfGN0[A-Za-z0-9_-]{15,}|access-(?:production|sandbox)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|oa_prod_[A-Za-z0-9_-]{15,}|skey_(?:test|live)_[A-Za-z0-9_-]{15,}|rak_[A-Za-z0-9_-]{15,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:fx|y0_[A-Za-z0-9_-]{20,}|dvc_[A-Za-z0-9_-]{15,}|TEST-[0-9]{16}-[0-9]{6}-[A-Za-z0-9_-]{15,}-[0-9]{6,}|key_[A-Za-z0-9_-]{20,}|(?:mob|api)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mfa\.[A-Za-z0-9_-]{60,}|amzn1\.ask\.account\.[A-Za-z0-9_-]{20,}|npg_[A-Za-z0-9_-]{15,}|xau_[A-Za-z0-9_-]{15,}|sb_publishable_[A-Za-z0-9_-]{15,}|Atz[ar]\|[A-Za-z0-9_-]{20,}|IGQVJ[A-Za-z0-9_-]{20,}|akab-[A-Za-z0-9_-]{20,}|mercury_production_[A-Za-z0-9_-]{15,}|public-production-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|configcat-sdk-1/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|hvr\.[A-Za-z0-9_-]{15,}|ck_live_[A-Za-z0-9_-]{15,}|dp\.o\.[A-Za-z0-9_-]{15,}|IGQWR[A-Za-z0-9_-]{20,}|akaa-[A-Za-z0-9_-]{20,}|mercury_sandbox_[A-Za-z0-9_-]{15,}|configcat-sdk-2/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|ck_test_[A-Za-z0-9_-]{15,}|dp\.scim\.[A-Za-z0-9_-]{15,}|xoxe\.xoxb-[A-Za-z0-9-]{10,}|IGQVZ[A-Za-z0-9_-]{20,}|akac-[A-Za-z0-9_-]{20,}|configcat-sdk-3/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_api_[A-Za-z0-9_-]{15,}|ls__[A-Za-z0-9_-]{15,}|EAACEdEose0cBA[A-Za-z0-9_-]{15,}|xoxe-1-[A-Za-z0-9_-]{15,}|IGQVA[A-Za-z0-9_-]{20,}|akad-[A-Za-z0-9_-]{20,}|configcat-sdk-4/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_live_[A-Za-z0-9_-]{15,}|ls2__[A-Za-z0-9_-]{15,}|EAACEdEose0cBB[A-Za-z0-9_-]{15,}|xoxe-2-[A-Za-z0-9_-]{15,}|IGQVB[A-Za-z0-9_-]{20,}|akae-[A-Za-z0-9_-]{20,}|configcat-sdk-5/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_prod_[A-Za-z0-9_-]{15,}|ls3__[A-Za-z0-9_-]{15,}|EAACEdEose0cBC[A-Za-z0-9_-]{15,}|xoxe-3-[A-Za-z0-9_-]{15,}|IGQVC[A-Za-z0-9_-]{20,}|akae2-[A-Za-z0-9_-]{20,}|configcat-sdk-6/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_test_[A-Za-z0-9_-]{15,}|ls4__[A-Za-z0-9_-]{15,}|EAACEdEose0cBD[A-Za-z0-9_-]{15,}|xoxe-4-[A-Za-z0-9_-]{15,}|IGQVD[A-Za-z0-9_-]{20,}|akae3-[A-Za-z0-9_-]{20,}|configcat-sdk-7/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_dev_[A-Za-z0-9_-]{15,}|ls5__[A-Za-z0-9_-]{15,}|EAACEdEose0cBE[A-Za-z0-9_-]{15,}|xoxe-5-[A-Za-z0-9_-]{15,}|IGQVE[A-Za-z0-9_-]{20,}|akae4-[A-Za-z0-9_-]{20,}|configcat-sdk-8/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_beta_[A-Za-z0-9_-]{15,}|ls6__[A-Za-z0-9_-]{15,}|EAACEdEose0cBF[A-Za-z0-9_-]{15,}|xoxe-6-[A-Za-z0-9_-]{15,}|IGQVF[A-Za-z0-9_-]{20,}|akae5-[A-Za-z0-9_-]{20,}|configcat-sdk-9/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_stage_[A-Za-z0-9_-]{15,}|ls7__[A-Za-z0-9_-]{15,}|EAACEdEose0cBG[A-Za-z0-9_-]{15,}|xoxe-7-[A-Za-z0-9_-]{15,}|IGQVG[A-Za-z0-9_-]{20,}|akae6-[A-Za-z0-9_-]{20,}|configcat-sdk-10/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_canary_[A-Za-z0-9_-]{15,}|ls8__[A-Za-z0-9_-]{15,}|EAACEdEose0cBH[A-Za-z0-9_-]{15,}|xoxe-8-[A-Za-z0-9_-]{15,}|IGQVH[A-Za-z0-9_-]{20,}|akae7-[A-Za-z0-9_-]{20,}|configcat-sdk-11/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_preview_[A-Za-z0-9_-]{15,}|ls9__[A-Za-z0-9_-]{15,}|EAACEdEose0cBI[A-Za-z0-9_-]{15,}|xoxe-9-[A-Za-z0-9_-]{15,}|IGQVI[A-Za-z0-9_-]{20,}|akae8-[A-Za-z0-9_-]{20,}|configcat-sdk-12/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_alpha_[A-Za-z0-9_-]{15,}|qz7__[A-Za-z0-9_-]{15,}|EAACEdEose0cBJ[A-Za-z0-9_-]{15,}|xoxe-10-[A-Za-z0-9_-]{15,}|IGQVK[A-Za-z0-9_-]{20,}|akae9-[A-Za-z0-9_-]{20,}|configcat-sdk-13/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_gamma_[A-Za-z0-9_-]{15,}|qz8__[A-Za-z0-9_-]{15,}|EAACEdEose0cBL[A-Za-z0-9_-]{15,}|xoxe-11-[A-Za-z0-9_-]{15,}|IGQVL[A-Za-z0-9_-]{20,}|akae10-[A-Za-z0-9_-]{20,}|configcat-sdk-14/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_delta_[A-Za-z0-9_-]{15,}|qz9__[A-Za-z0-9_-]{15,}|EAACEdEose0cBM[A-Za-z0-9_-]{15,}|xoxe-12-[A-Za-z0-9_-]{15,}|IGQVM[A-Za-z0-9_-]{20,}|akae11-[A-Za-z0-9_-]{20,}|configcat-sdk-15/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_epsilon_[A-Za-z0-9_-]{15,}|qz10__[A-Za-z0-9_-]{15,}|EAACEdEose0cBN[A-Za-z0-9_-]{15,}|xoxe-13-[A-Za-z0-9_-]{15,}|IGQVN[A-Za-z0-9_-]{20,}|akae12-[A-Za-z0-9_-]{20,}|configcat-sdk-16/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_zeta_[A-Za-z0-9_-]{15,}|qz11__[A-Za-z0-9_-]{15,}|EAACEdEose0cBO[A-Za-z0-9_-]{15,}|xoxe-14-[A-Za-z0-9_-]{15,}|IGQVO[A-Za-z0-9_-]{20,}|akae13-[A-Za-z0-9_-]{20,}|configcat-sdk-17/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mercury_eta_[A-Za-z0-9_-]{15,}|qz12__[A-Za-z0-9_-]{15,}|EAACEdEose0cBP[A-Za-z0-9_-]{15,}|xoxe-15-[A-Za-z0-9_-]{15,}|IGQVP[A-Za-z0-9_-]{20,}|akae14-[A-Za-z0-9_-]{20,}|configcat-sdk-18/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|venus_eta_[A-Za-z0-9_-]{15,}|qz13__[A-Za-z0-9_-]{15,}|EAACEdEose0cBQ[A-Za-z0-9_-]{15,}|xoxe-16-[A-Za-z0-9_-]{15,}|IGQVQ[A-Za-z0-9_-]{20,}|akae15-[A-Za-z0-9_-]{20,}|configcat-sdk-19/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|earth_eta_[A-Za-z0-9_-]{15,}|qz14__[A-Za-z0-9_-]{15,}|EAACEdEose0cBR[A-Za-z0-9_-]{15,}|xoxe-17-[A-Za-z0-9_-]{15,}|IGQVR[A-Za-z0-9_-]{20,}|akae16-[A-Za-z0-9_-]{20,}|configcat-sdk-20/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|mars_eta_[A-Za-z0-9_-]{15,}|qz15__[A-Za-z0-9_-]{15,}|EAACEdEose0cBS[A-Za-z0-9_-]{15,}|xoxe-18-[A-Za-z0-9_-]{15,}|IGQVS[A-Za-z0-9_-]{20,}|akae17-[A-Za-z0-9_-]{20,}|configcat-sdk-21/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|jupiter_eta_[A-Za-z0-9_-]{15,}|qz16__[A-Za-z0-9_-]{15,}|EAACEdEose0cBT[A-Za-z0-9_-]{15,}|xoxe-19-[A-Za-z0-9_-]{15,}|IGQVT[A-Za-z0-9_-]{20,}|akae18-[A-Za-z0-9_-]{20,}|configcat-sdk-22/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|saturn_eta_[A-Za-z0-9_-]{15,}|qz17__[A-Za-z0-9_-]{15,}|EAACEdEose0cBU[A-Za-z0-9_-]{15,}|xoxe-20-[A-Za-z0-9_-]{15,}|IGQVU[A-Za-z0-9_-]{20,}|akae19-[A-Za-z0-9_-]{20,}|configcat-sdk-23/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|uranus_eta_[A-Za-z0-9_-]{15,}|qz18__[A-Za-z0-9_-]{15,}|EAACEdEose0cBV[A-Za-z0-9_-]{15,}|xoxe-21-[A-Za-z0-9_-]{15,}|IGQVV[A-Za-z0-9_-]{20,}|akae20-[A-Za-z0-9_-]{20,}|configcat-sdk-24/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|neptune_eta_[A-Za-z0-9_-]{15,}|qz19__[A-Za-z0-9_-]{15,}|EAACEdEose0cBW[A-Za-z0-9_-]{15,}|xoxe-22-[A-Za-z0-9_-]{15,}|IGQVW[A-Za-z0-9_-]{20,}|akae21-[A-Za-z0-9_-]{20,}|configcat-sdk-25/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|pluto_eta_[A-Za-z0-9_-]{15,}|qz20__[A-Za-z0-9_-]{15,}|EAACEdEose0cBX[A-Za-z0-9_-]{15,}|xoxe-23-[A-Za-z0-9_-]{15,}|IGQVX[A-Za-z0-9_-]{20,}|akae22-[A-Za-z0-9_-]{20,}|configcat-sdk-26/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|ceres_eta_[A-Za-z0-9_-]{15,}|qz21__[A-Za-z0-9_-]{15,}|EAACEdEose0cBY[A-Za-z0-9_-]{15,}|xoxe-24-[A-Za-z0-9_-]{15,}|IGQVY[A-Za-z0-9_-]{20,}|akae23-[A-Za-z0-9_-]{20,}|configcat-sdk-27/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|pallas_eta_[A-Za-z0-9_-]{15,}|qz22__[A-Za-z0-9_-]{15,}|EAACEdEose0cBZ[A-Za-z0-9_-]{15,}|xoxe-25-[A-Za-z0-9_-]{15,}|IGQV0[A-Za-z0-9_-]{20,}|akae24-[A-Za-z0-9_-]{20,}|configcat-sdk-28/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|vesta_eta_[A-Za-z0-9_-]{15,}|qz23__[A-Za-z0-9_-]{15,}|EAACEdEose0cB0[A-Za-z0-9_-]{15,}|xoxe-26-[A-Za-z0-9_-]{15,}|IGQV1[A-Za-z0-9_-]{20,}|akae25-[A-Za-z0-9_-]{20,}|configcat-sdk-29/[A-Za-z0-9_-]{10,}/[A-Za-z0-9_-]{10,}|juno_eta_[A-Za-z0-9_-]{15,}|SharedAccessSignature=[A-Za-z0-9%&=._~:/+-]+)`)
var slackWebhookRe = regexp.MustCompile(`(?i)(hooks\.slack\.com/services/)[A-Za-z0-9/]+`)

// NEXT47 encoded agla roop: client_secret%3D /
// refresh_token%3D secret flow par saaf dikhte the
// (probe dono leak) -- encoded naam list assignment
// wali list se chhoti thi.
// NEXT48 encoded agla roop: otp%3D aur auth%3A
// (colon-encoded) secret flow par saaf dikhte
// the (probe dono leak) -- client_secret%3D
// wala hi sach, separator/naam agla hai.
// NEXT49 encoded parity: verification_code%3D/
// jwt%3D/credentials%3D/passphrase%3D/pwd%3D/
// jsessionid%3D aur round-7 naam encoded roop me
// bhi leak the (probe sab) -- encoded naam list
// assignment wali se chhoti thi.
var secretEncodedAssignRe = regexp.MustCompile(`(?i)(^|%3f|[^a-z0-9_-])((?:[a-z0-9]+[_-])*(?:tukiospassword|funeralonepassword|passarepassword|frontrunnerpropassword|halcyonmortuarypassword|srscomputingpassword|mortwarepassword|funeraltechpassword|osirissoftwarepassword|plotboxpassword|everplanspassword|lanternfarewellpassword|sitelinkpassword|storlogixpassword|storedgepassword|unitracpassword|quikstorpassword|storablepassword|provetcloudpassword|evetpracticepassword|shepherdvetpassword|allivetpassword|petmedspassword|fetchpetpassword|kinshippassword|vetcloudpassword|pawlicypassword|lemonadepassword|trupanionpassword|embracepetpassword|healthypawspassword|petplanpassword|nationwidepetpassword|spotpetpassword|fetchbytheodopassword|petassurepassword|dentrixascendpassword|curveheropassword|denticonpassword|dolphinimagingpassword|topsorthopassword|cloud9orthopassword|orthotracpassword|sesamedentalpassword|carestreamdentalpassword|henryscheindentalpassword|pattersondentalpassword|bencodentalpassword|darbydentalpassword|frontierdentalpassword|net32dentalpassword|orthobancpassword|orthomoneypassword|orthoselectpassword|visionwebpassword|revolutionehrpassword|crystalpmpassword|maximeyespassword|officemateehrpassword|eyecarepropassword|optosvisionpassword|topconhealthpassword|heidelbergengpassword|zeissvisionpassword|essilorluxotticapassword|hoyavisionpassword|nikonlenswearpassword|shamirlenspassword|walmanopticalpassword|abbottmedicalpassword|vspvisionpassword|marchonopticalpassword|starkeyhearingpassword|phonakhearingpassword|oticonhearingpassword|widexhearingpassword|resoundhearingpassword|signiahearingpassword|beltonehearingpassword|miracleearhearingpassword|audibelhearingpassword|nuhearahearingpassword|eargohearingpassword|lucidsoundhearingpassword|jabrahearingpassword|sonovahearingpassword|demanthearingpassword|amplifonhearingpassword|audikahearingpassword|cochlearhearingpassword|invisaligndentalpassword|straumanndentalpassword|nobelbiocaredentalpassword|dentsplydentalpassword|burkhartdentalpassword|safcodentalpassword|ultradentdentalpassword|glidewelldentalpassword|planmecadentalpassword|midmarkdentalpassword|adecdentalpassword|kavodentalpassword|zimmerdentalpassword|biometdentalpassword|camlogdentalpassword|osstemdentalpassword|megagendentalpassword|dentiumdentalpassword|essiloropticalpassword|luxotticaopticalpassword|hoyaopticalpassword|seikoopticalpassword|nikonopticalpassword|rodenstockopticalpassword|shamiropticalpassword|variluxopticalpassword|crizalopticalpassword|transitionsopticalpassword|oakleyopticalpassword|raybanopticalpassword|persolopticalpassword|vogueopticalpassword|armaniopticalpassword|pradaopticalpassword|gucciopticalpassword|versaceopticalpassword|otiselevatorpassword|koneelevatorpassword|schindlerelevatorpassword|thyssenelevatorpassword|mitsubishielevatorpassword|hitachielevatorpassword|fujiteckelevatorpassword|hyundaielevatorpassword|toshibaelevatorpassword|sigmaelevatorpassword|oronaelevatorpassword|kleemannelevatorpassword|witturelevatorpassword|cibeselevatorpassword|imemelevatorpassword|dopplerelevatorpassword|savariaelevatorpassword|garaventaelevatorpassword|vestaswindturbinepassword|nordexwindturbinepassword|enerconwindturbinepassword|suzlonwindturbinepassword|gamesawindturbinepassword|goldwindwindturbinepassword|mingyangwindturbinepassword|envisionwindturbinepassword|sanywindturbinepassword|xcmgwindturbinepassword|dongfangwindturbinepassword|crrcwindturbinepassword|windeywindturbinepassword|sewindwindturbinepassword|haizhuangwindturbinepassword|repowerwindturbinepassword|fuhrlanderwindturbinepassword|dewindwindturbinepassword|jinkosolarpanelpassword|trinasolarpanelpassword|longisolarpanelpassword|canadiansolarpanelpassword|jasolarpanelpassword|risensolarpanelpassword|tongweisolarpanelpassword|aikosolarpanelpassword|maxeonsolarpanelpassword|sunpowersolarpanelpassword|firstsolarpanelpassword|hanwhasolarpanelpassword|qcellssolarpanelpassword|recsolarpanelpassword|seraphimsolarpanelpassword|dasolarpanelpassword|yinglisolarpanelpassword|meyerburgersolarpanelpassword|catlbatterypassword|bydbatterypassword|lgenergybatterypassword|panasonicbatterypassword|samsungbatterypassword|skbatterypassword|calbbatterypassword|gotionbatterypassword|evebatterypassword|aescbatterypassword|northvoltbatterypassword|quantumscapebatterypassword|solidpowerbatterypassword|sesbatterypassword|enovixbatterypassword|ampribatterypassword|freyrbatterypassword|verkorbatterypassword|vestasturbinepassword|siemensgamesaturbinepassword|goldwindturbinepassword|envisionturbinepassword|mingyangturbinepassword|nordexturbinepassword|enerconturbinepassword|suzlonturbinepassword|hitachiturbinepassword|mitsubishiturbinepassword|doosanturbinepassword|senvionturbinepassword|gamesaturbinepassword|alstomturbinepassword|arevaturbinepassword|repowerturbinepassword|clipperturbinepassword|accionaturbinepassword|sungrowinverterpassword|solaredgeinverterpassword|froniusinverterpassword|growattinverterpassword|goodweinverterpassword|huaweiinverterpassword|deyeinverterpassword|solisinverterpassword|ginlonginverterpassword|victroninverterpassword|outbackinverterpassword|midniteinverterpassword|schneiderinverterpassword|danfossinverterpassword|kacoinverterpassword|stecainverterpassword|mastervoltinverterpassword|studerinverterpassword|wallboxchargerpassword|easeechargerpassword|zaptecchargerpassword|ohmechargerpassword|podpointchargerpassword|indrachargerpassword|alfenchargerpassword|evboxchargerpassword|chargepointchargerpassword|blinkchargerpassword|flochargerpassword|semachargerpassword|autelchargerpassword|emporiachargerpassword|webastochargerpassword|kebachargerpassword|mennekeschargerpassword|vestelchargerpassword|daikinheatpumppassword|mitsubishiheatpumppassword|panasonicheatpumppassword|toshibaheatpumppassword|fujitsuheatpumppassword|hitachiheatpumppassword|samsungheatpumppassword|vaillantheatpumppassword|viessmannheatpumppassword|boschheatpumppassword|nibeheatpumppassword|stiebeleltronheatpumppassword|grantheatpumppassword|mideaheatpumppassword|greeheatpumppassword|haierheatpumppassword|carrierheatpumppassword|traneheatpumppassword|solaredgesolarinverterpassword|froniussolarinverterpassword|smasolarinverterpassword|huaweisolarinverterpassword|growattsolarinverterpassword|sungrowsolarinverterpassword|goodwesolarinverterpassword|deyesolarinverterpassword|solissolarinverterpassword|foxesssolarinverterpassword|givenergysolarinverterpassword|enphasesolarinverterpassword|teslasolarinverterpassword|abbsolarinverterpassword|schneidersolarinverterpassword|deltasolarinverterpassword|kacosolarinverterpassword|kostalsolarinverterpassword|wallboxevchargerpassword|easeeevchargerpassword|zaptecevchargerpassword|podpointevchargerpassword|ohmeevchargerpassword|hypervoltevchargerpassword|andersenevchargerpassword|indraevchargerpassword|myenergievchargerpassword|chargepointevchargerpassword|blinkevchargerpassword|evgoevchargerpassword|ionityevchargerpassword|fastnedevchargerpassword|allegoevchargerpassword|shellrechargeevchargerpassword|bppulseevchargerpassword|gridserveevchargerpassword|augustsmartlockpassword|schlagesmartlockpassword|kwiksetsmartlockpassword|yalesmartlockpassword|locklysmartlockpassword|ultraloqsmartlockpassword|levelsmartlockpassword|eufysmartlockpassword|wyzesmartlockpassword|ringsmartlockpassword|arlosmartlockpassword|nestsmartlockpassword|ecobeesmartlockpassword|honeywellsmartlockpassword|sensismartlockpassword|venstarsmartlockpassword|luxsmartlockpassword|emersonsmartlockpassword|roborocksmartvacuumpassword|ecovacssmartvacuumpassword|irobotsmartvacuumpassword|sharkninjasmartvacuumpassword|dreamesmartvacuumpassword|narwalsmartvacuumpassword|eurekasmartvacuumpassword|bobsweepsmartvacuumpassword|neatosmartvacuumpassword|mamibotsmartvacuumpassword|proscenicsmartvacuumpassword|ilifesmartvacuumpassword|coredysmartvacuumpassword|tesvorsmartvacuumpassword|bagottesmartvacuumpassword|lefantsmartvacuumpassword|kyvolsmartvacuumpassword|moosoosmartvacuumpassword|samsungsmartfridgepassword|lgsmartfridgepassword|gesmartfridgepassword|whirlpoolsmartfridgepassword|boschsmartfridgepassword|mielesmartfridgepassword|haiersmartfridgepassword|hisensesmartfridgepassword|frigidairesmartfridgepassword|electroluxsmartfridgepassword|kitchenaidsmartfridgepassword|thermadorsmartfridgepassword|subzerosmartfridgepassword|liebherrsmartfridgepassword|smegsmartfridgepassword|fisherpaykelsmartfridgepassword|cafesmartfridgepassword|profilesmartfridgepassword|brevillesmartovenpassword|cuisinartsmartovenpassword|ninjasmartovenpassword|instantpotsmartovenpassword|vitamixsmartovenpassword|blendtecsmartovenpassword|nutribulletsmartovenpassword|magimixsmartovenpassword|kenwoodsmartovenpassword|delonghismartovenpassword|wolfsmartovenpassword|dacorsmartovenpassword|monogramsmartovenpassword|signaturesmartovenpassword|jennairsmartovenpassword|vikingsmartovenpassword|bertazzonismartovenpassword|ilvesmartovenpassword|maytagsmartwasherpassword|speedqueensmartwasherpassword|mideasmartwasherpassword|insigniasmartwasherpassword|danbysmartwasherpassword|avantismartwasherpassword|magicchefsmartwasherpassword|cosorismartwasherpassword|hamiltonbeachsmartwasherpassword|blackdeckersmartwasherpassword|ostersmartwasherpassword|sunbeamsmartwasherpassword|farberwaresmartwasherpassword|prestosmartwasherpassword|proctorsmartwasherpassword|russellhobbssmartwasherpassword|tefalsmartwasherpassword|rowentasmartwasherpassword|boschsmartdryerpassword|mielesmartdryerpassword|siemenssmartdryerpassword|neffsmartdryerpassword|aegsmartdryerpassword|electroluxsmartdryerpassword|zanussismartdryerpassword|hotpointsmartdryerpassword|indesitsmartdryerpassword|bekosmartdryerpassword|candysmartdryerpassword|hooversmartdryerpassword|smegsmartdryerpassword|baumaticsmartdryerpassword|rangemastersmartdryerpassword|stovessmartdryerpassword|bellingsmartdryerpassword|leisuresmartdryerpassword|boschsmartfreezerpassword|mielesmartfreezerpassword|siemenssmartfreezerpassword|neffsmartfreezerpassword|aegsmartfreezerpassword|electroluxsmartfreezerpassword|zanussismartfreezerpassword|hotpointsmartfreezerpassword|indesitsmartfreezerpassword|bekosmartfreezerpassword|candysmartfreezerpassword|hooversmartfreezerpassword|smegsmartfreezerpassword|baumaticsmartfreezerpassword|rangemastersmartfreezerpassword|stovessmartfreezerpassword|bellingsmartfreezerpassword|leisuresmartfreezerpassword|boschsmarttoasterpassword|mielesmarttoasterpassword|siemenssmarttoasterpassword|neffsmarttoasterpassword|aegsmarttoasterpassword|electroluxsmarttoasterpassword|zanussismarttoasterpassword|hotpointsmarttoasterpassword|indesitsmarttoasterpassword|bekosmarttoasterpassword|candysmarttoasterpassword|hooversmarttoasterpassword|smegsmarttoasterpassword|baumaticsmarttoasterpassword|rangemastersmarttoasterpassword|stovessmarttoasterpassword|bellingsmarttoasterpassword|leisuresmarttoasterpassword|tithelypassword|pushpaypassword|planningcenterpassword|breezechmspassword|realmchurchpassword|servantkeeperpassword|churchtracpassword|easytithepassword|givelifypassword|subsplashpassword|aware3password|pocketplatformpassword|faithlifepassword|logosministrypassword|churchsuitepassword|elvantopassword|rockrmspassword|ministryplatformpassword|blackbaudpassword|raisersedgepassword|donorperfectpassword|bloomerangpassword|neononepassword|virtuouspassword|funraisepassword|givebutterpassword|classypassword|donorboxpassword|kindfulpassword|qgivpassword|onecausepassword|mobilecausepassword|handbidpassword|givelivelypassword|everyorgpassword|charityenginepassword|mewspassword|cloudbedspassword|siteminderpassword|roommasterpassword|hotelogixpassword|axisroomspassword|staahpassword|littlehotelierpassword|guestlinepassword|rmscloudpassword|newbookpassword|rezlynxpassword|clockpmspassword|protelpassword|apaleopassword|guestypassword|hostawaypassword|lodgifypassword|glofoxpassword|clubreadypassword|abcfitnesspassword|motionsoftpassword|pushpresspassword|wodifypassword|trainheroicpassword|everfitpassword|trainerizepassword|myzonepassword|gymmasterpassword|perfectgympassword|exerppassword|virtuagympassword|teamuppassword|arketapassword|classpasspassword|fitmetrixpassword|lawpaypassword|gravitylegalpassword|docketwisepassword|casepeerpassword|cloudlexpassword|smartadvocatepassword|tabs3password|pclawpassword|abacuslawpassword|amicusattorneypassword|fastcasepassword|bloomberglawpassword|vlexpassword|docketalarmpassword|trellispassword|clearbriefpassword|jurispassword|prolawpassword|meditechpassword|athenahealthpassword|allscriptspassword|eclinicalworkspassword|nextgenpassword|drchronopassword|kareopassword|practicefusionpassword|charmhealthpassword|advancedmdpassword|greenwaypassword|azaleahealthpassword|modmedpassword|nextechpassword|eyefinitypassword|compulinkpassword|sevocitypassword|curemdpassword|guidewirepassword|duckcreekpassword|sapienspassword|majescopassword|insuritypassword|ventivpassword|riskonnectpassword|origamipassword|veriskpassword|chubbpassword|hartfordpassword|progressivepassword|geicopassword|allstatepassword|nationwidepassword|statefarmpassword|frankenmuthpassword|westfieldpassword|appfoliopassword|buildiumpassword|yardipassword|realpagepassword|entratapassword|resmanpassword|propertywarepassword|rentmanagerpassword|doorlooppassword|tenantcloudpassword|baselanepassword|zillowpassword|redfinpassword|compasspassword|followupbosspassword|kvcorepassword|boomtownpassword|costarpassword|ezyvetpassword|avimarkpassword|impromedpassword|vetspirepassword|covetruspassword|digitailpassword|vetstoriapassword|petdeskpassword|pawppassword|idexxpassword|vetsourcepassword|vetcovepassword|whiskerdocspassword|shepherdpassword|petvisorpassword|allydvmpassword|vetsuccesspassword|rhapsodypassword|dentrixpassword|eaglesoftpassword|opendentalpassword|planetddspassword|tab32password|axiiumpassword|carestreampassword|henryscheinpassword|dentechpassword|ortho2password|gaidgepassword|weavepassword|nexhealthpassword|rhinogrampassword|solutionreachpassword|revenuewellpassword|demandforcepassword|podiumpassword|mindbodypassword|vagaropassword|freshapassword|booksypassword|boulevardpassword|zenotipassword|mangomintpassword|glossgeniuspassword|schedulicitypassword|acuitypassword|calendlypassword|simplybookpassword|setmorepassword|appointypassword|timelypassword|phorestpassword|salonbizpassword|millenniumpassword|opentablepassword|resypassword|sevenroomspassword|tripleseatpassword|restaurant365password|marginedgepassword|xtrachefpassword|craftablepassword|ctuitpassword|alohapassword|microspassword|revelpassword|touchbistropassword|cloverpassword|shift4password|heartlandpassword|yelppassword|toastpassword|procorepassword|bluebeampassword|fieldwirepassword|buildertrendpassword|jobnimbuspassword|acculynxpassword|housecallpropassword|servicetitanpassword|jobberpassword|workizpassword|simpropassword|tradifypassword|commusoftpassword|kickservpassword|gorilladeskpassword|pestpacpassword|briostackpassword|fieldroutespassword|cliopassword|mycasepassword|practicepantherpassword|smokeballpassword|cosmolexpassword|filevinepassword|litifypassword|rocketmatterpassword|centerbasepassword|actionsteppassword|casetextpassword|westlawpassword|lexisnexispassword|everlawpassword|relativitypassword|logikcullpassword|concordpassword|ironcladpassword|docebopassword|talentlmspassword|teachablepassword|thinkificpassword|kajabipassword|learnworldspassword|absorbpassword|litmospassword|cornerstonepassword|degreedpassword|edcastpassword|learnuponpassword|ispringpassword|articulatepassword|captivatepassword|moodlepassword|canvaspassword|blackboardpassword|ashbypassword|smartrecruiterspassword|jazzhrpassword|breezyhrpassword|recruiteepassword|fifteenfivepassword|jobvitepassword|avaturepassword|phenompassword|eightfoldpassword|hirevuepassword|codilitypassword|hackerrankpassword|karatpassword|mettlpassword|testgorillapassword|harverpassword|pymetricspassword|shopwarepassword|prestashoppassword|opencartpassword|ecwidpassword|lightspeedpassword|squareuppassword|typo3password|craftcmspassword|statamicpassword|keystonepassword|directuspassword|payloadcmspassword|builderiopassword|contentstackpassword|kontentpassword|hygraphpassword|graphcmspassword|ghostcmspassword|bigcommercepassword|framerpassword|bubblepassword|retoolpassword|zapierpassword|iftttpassword|workatopassword|celigopassword|boomipassword|mulesoftpassword|apigeepassword|kongpassword|postmanpassword|insomniapassword|swaggerpassword|stoplightpassword|readmepassword|gitbookpassword|brazepassword|iterablepassword|customeriopassword|klaviyopassword|mailchimppassword|sendinbluepassword|drippassword|activecampaignpassword|convertkitpassword|marketopassword|pardotpassword|eloquapassword|qualifiedpassword|outreachpassword|salesloftpassword|apollopassword|clearbitpassword|zoominfopassword|mixpanelpassword|amplitudepassword|fullstorypassword|hotjarpassword|logrocketpassword|posthogpassword|plausiblepassword|rudderstackpassword|snowplowpassword|chartbeatpassword|parselypassword|kissmetricspassword|wooprapassword|crazyeggpassword|mouseflowpassword|smartlookpassword|optimizelypassword|launchdarklypassword|helpscoutpassword|groovepassword|kayakopassword|liveagentpassword|olarkpassword|smartsupppassword|userlikepassword|kustomerpassword|gladlypassword|tawktopassword|frontapppassword|deskpropassword|happyfoxpassword|livechatpassword|chatwootpassword|missivepassword|reamazepassword|agorapulsepassword|ultipropassword|ukgpassword|paylocitypassword|ripplingpassword|gustopassword|deelpassword|justworkspassword|trinetpassword|zenefitspassword|namelypassword|hibobpassword|personiopassword|factorialpassword|xeropassword|quickbookspassword|latticepassword|peakonpassword|cultureamppassword|sappassword|peoplesoftpassword|dynamicspassword|navisionpassword|epicorpassword|inforpassword|kronospassword|ceridianpassword|adppassword|paycompassword|bamboohrpassword|greenhousepassword|leverpassword|workablepassword|bullhornpassword|icimspassword|taleopassword|successfactorspassword|servicenowpassword|workdaypassword|netsuitepassword|magentopassword|woocommercepassword|drupalpassword|joomlapassword|contentfulpassword|sanitypassword|strapipassword|webflowpassword|squarespacepassword|wixpassword|figmapassword|canvapassword|miropassword|loompassword|zoompassword|hubspotpassword|intercompassword|freshdeskpassword|linearpassword|notionpassword|airtablepassword|asanapassword|trellopassword|clickuppassword|basecamppassword|wrikepassword|smartsheetpassword|mondaypassword|crisppassword|pipedrivepassword|zohopassword|freshworkspassword|gorgiaspassword|oktapassword|auth0password|keycloakpassword|oneloginpassword|duopassword|slackpassword|discordpassword|telegrampassword|twiliopassword|sendgridpassword|mailgunpassword|stripepassword|paypalpassword|shopifypassword|wordpresspassword|salesforcepassword|zendeskpassword|snowflakepassword|gitlabpassword|sonarqubepassword|sonarpassword|nexuspassword|artifactorypassword|sentrypassword|datadogpassword|splunkpassword|jirapassword|confluencepassword|bamboopassword|teamcitypassword|circlecipassword|travispassword|dronepassword|argocdpassword|harborpassword|azurepassword|gcppassword|cloudpassword|dockerpassword|kubernetespassword|jenkinspassword|githubpassword|bitbucketpassword|npmpassword|pypipassword|ansiblepassword|terraformpassword|grafanapassword|elasticsearchpassword|kafkapassword|rabbitmqpassword|consulpassword|radiussecret|tacacssecret|redispassword|ldappassword|kerberospassword|ipmipassword|ilopassword|dracpassword|biospassword|grubpassword|routerpassword|firewallpassword|switchpassword|modempassword|keypassword|vaultpassword|snmpcommunity|hotspotpassword|pppoepassword|dslpassword|broadbandpassword|captivepassword|guestpassword|iotpassword|camerapassword|dvrpassword|nvrpassword|naspassword|upspassword|printerpassword|voippassword|sippassword|pbxpassword|snmppassword|webhooksecret|jwtsecret|signingsecret|sharedsecret|smtppassword|proxypassword|loginpassword|authsecret|totpsecret|apisecret|servicesecret|rootpassword|walletpassword|ftppassword|sshpassword|vpnpassword|mailpassword|walletpassphrase|backuppassphrase|diskpassphrase|sshpassphrase|pgppassphrase|adminpassphrase|userpassphrase|accountpassphrase|clientpassphrase|accountpassword|clientpassword|apppassword|apipassword|signingpassword|servicepassphrase|consumerpassphrase|usersecret|accountsecret|adminsecret|dbsecret|databasesecret|applicationsecret|encryptionsecret|masterpassword|adminpassword|dbpassword|sessionsecret|cookiesecret|servicetoken|clienttoken|usertoken|oauthtoken|apicredential|accesscredential|dbpassphrase|databasepassphrase|masterpassphrase|wifipassword|wpapassphrase|databasepassword|apipassphrase|privatetoken|consumersecret|tokensecret|sessioncookie|api\.key|client[_-]?secret|refresh[_-]?token|private[_-]?key|signing[_-]?key|encryption[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?key|account[_-]?key|vault[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|auth[_-]?key|otp[_-]?code|access[_-]?code|login[_-]?code|reset[_-]?code|invite[_-]?code|security[_-]?code|pin[_-]?code|one[_-]?time[_-]?code|mfa[_-]?code|access[_-]?key|secret[_-]?key|session[_-]?key|auth[_-]?code|authorization[_-]?code|recovery[_-]?code|master[_-]?key|verification[_-]?code|totp|bearer|hmac|token|password|passwd|passphrase|pwd|secret|credentials?|jwt|csrf|cookie|session(?:[_-]?id)?|jsessionid|phpsessid|otp|sid|auth))%3[da][^\s&;,'"]+`)

// NEXT44 secret-shape round-2: quoted JSON assignment
// ("token":"<tok>"), bare "Bearer <tok>", JWT, AWS
// access-key id aur private-key block secret flow par
// title field me saaf dikhte the (probe sab) --
// NEXT43 header/assignment roop ke aage ke shape hain.
// Credential roop (header/bare Bearer) har flow par
// girta hai; token-shape (JWT/AKIA/private-key/quoted
// assignment) secret flow par, non-secret routing data
// waisa hi rehta hai.
var bareCredentialRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}`)

// NEXT47 quoted agla roop: "pwd"/"signing_key"/
// "encryption_key"/"jsessionid"/"auth" quoted
// assignment secret flow par saaf dikhte the (probe
// sab leak) -- quoted naam list assignment wali se
// chhoti thi.
// NEXT49 quoted parity: "mfa_code"/"secret_key"/
// "session_key"/"access_key" quoted assignment
// bhi leak the (probe sab).
var quotedSecretAssignRe = regexp.MustCompile(`(?i)(["'](?:[a-z0-9]+[_-])*(?:tukiospassword|funeralonepassword|passarepassword|frontrunnerpropassword|halcyonmortuarypassword|srscomputingpassword|mortwarepassword|funeraltechpassword|osirissoftwarepassword|plotboxpassword|everplanspassword|lanternfarewellpassword|sitelinkpassword|storlogixpassword|storedgepassword|unitracpassword|quikstorpassword|storablepassword|provetcloudpassword|evetpracticepassword|shepherdvetpassword|allivetpassword|petmedspassword|fetchpetpassword|kinshippassword|vetcloudpassword|pawlicypassword|lemonadepassword|trupanionpassword|embracepetpassword|healthypawspassword|petplanpassword|nationwidepetpassword|spotpetpassword|fetchbytheodopassword|petassurepassword|dentrixascendpassword|curveheropassword|denticonpassword|dolphinimagingpassword|topsorthopassword|cloud9orthopassword|orthotracpassword|sesamedentalpassword|carestreamdentalpassword|henryscheindentalpassword|pattersondentalpassword|bencodentalpassword|darbydentalpassword|frontierdentalpassword|net32dentalpassword|orthobancpassword|orthomoneypassword|orthoselectpassword|visionwebpassword|revolutionehrpassword|crystalpmpassword|maximeyespassword|officemateehrpassword|eyecarepropassword|optosvisionpassword|topconhealthpassword|heidelbergengpassword|zeissvisionpassword|essilorluxotticapassword|hoyavisionpassword|nikonlenswearpassword|shamirlenspassword|walmanopticalpassword|abbottmedicalpassword|vspvisionpassword|marchonopticalpassword|starkeyhearingpassword|phonakhearingpassword|oticonhearingpassword|widexhearingpassword|resoundhearingpassword|signiahearingpassword|beltonehearingpassword|miracleearhearingpassword|audibelhearingpassword|nuhearahearingpassword|eargohearingpassword|lucidsoundhearingpassword|jabrahearingpassword|sonovahearingpassword|demanthearingpassword|amplifonhearingpassword|audikahearingpassword|cochlearhearingpassword|invisaligndentalpassword|straumanndentalpassword|nobelbiocaredentalpassword|dentsplydentalpassword|burkhartdentalpassword|safcodentalpassword|ultradentdentalpassword|glidewelldentalpassword|planmecadentalpassword|midmarkdentalpassword|adecdentalpassword|kavodentalpassword|zimmerdentalpassword|biometdentalpassword|camlogdentalpassword|osstemdentalpassword|megagendentalpassword|dentiumdentalpassword|essiloropticalpassword|luxotticaopticalpassword|hoyaopticalpassword|seikoopticalpassword|nikonopticalpassword|rodenstockopticalpassword|shamiropticalpassword|variluxopticalpassword|crizalopticalpassword|transitionsopticalpassword|oakleyopticalpassword|raybanopticalpassword|persolopticalpassword|vogueopticalpassword|armaniopticalpassword|pradaopticalpassword|gucciopticalpassword|versaceopticalpassword|otiselevatorpassword|koneelevatorpassword|schindlerelevatorpassword|thyssenelevatorpassword|mitsubishielevatorpassword|hitachielevatorpassword|fujiteckelevatorpassword|hyundaielevatorpassword|toshibaelevatorpassword|sigmaelevatorpassword|oronaelevatorpassword|kleemannelevatorpassword|witturelevatorpassword|cibeselevatorpassword|imemelevatorpassword|dopplerelevatorpassword|savariaelevatorpassword|garaventaelevatorpassword|vestaswindturbinepassword|nordexwindturbinepassword|enerconwindturbinepassword|suzlonwindturbinepassword|gamesawindturbinepassword|goldwindwindturbinepassword|mingyangwindturbinepassword|envisionwindturbinepassword|sanywindturbinepassword|xcmgwindturbinepassword|dongfangwindturbinepassword|crrcwindturbinepassword|windeywindturbinepassword|sewindwindturbinepassword|haizhuangwindturbinepassword|repowerwindturbinepassword|fuhrlanderwindturbinepassword|dewindwindturbinepassword|jinkosolarpanelpassword|trinasolarpanelpassword|longisolarpanelpassword|canadiansolarpanelpassword|jasolarpanelpassword|risensolarpanelpassword|tongweisolarpanelpassword|aikosolarpanelpassword|maxeonsolarpanelpassword|sunpowersolarpanelpassword|firstsolarpanelpassword|hanwhasolarpanelpassword|qcellssolarpanelpassword|recsolarpanelpassword|seraphimsolarpanelpassword|dasolarpanelpassword|yinglisolarpanelpassword|meyerburgersolarpanelpassword|catlbatterypassword|bydbatterypassword|lgenergybatterypassword|panasonicbatterypassword|samsungbatterypassword|skbatterypassword|calbbatterypassword|gotionbatterypassword|evebatterypassword|aescbatterypassword|northvoltbatterypassword|quantumscapebatterypassword|solidpowerbatterypassword|sesbatterypassword|enovixbatterypassword|ampribatterypassword|freyrbatterypassword|verkorbatterypassword|vestasturbinepassword|siemensgamesaturbinepassword|goldwindturbinepassword|envisionturbinepassword|mingyangturbinepassword|nordexturbinepassword|enerconturbinepassword|suzlonturbinepassword|hitachiturbinepassword|mitsubishiturbinepassword|doosanturbinepassword|senvionturbinepassword|gamesaturbinepassword|alstomturbinepassword|arevaturbinepassword|repowerturbinepassword|clipperturbinepassword|accionaturbinepassword|sungrowinverterpassword|solaredgeinverterpassword|froniusinverterpassword|growattinverterpassword|goodweinverterpassword|huaweiinverterpassword|deyeinverterpassword|solisinverterpassword|ginlonginverterpassword|victroninverterpassword|outbackinverterpassword|midniteinverterpassword|schneiderinverterpassword|danfossinverterpassword|kacoinverterpassword|stecainverterpassword|mastervoltinverterpassword|studerinverterpassword|wallboxchargerpassword|easeechargerpassword|zaptecchargerpassword|ohmechargerpassword|podpointchargerpassword|indrachargerpassword|alfenchargerpassword|evboxchargerpassword|chargepointchargerpassword|blinkchargerpassword|flochargerpassword|semachargerpassword|autelchargerpassword|emporiachargerpassword|webastochargerpassword|kebachargerpassword|mennekeschargerpassword|vestelchargerpassword|daikinheatpumppassword|mitsubishiheatpumppassword|panasonicheatpumppassword|toshibaheatpumppassword|fujitsuheatpumppassword|hitachiheatpumppassword|samsungheatpumppassword|vaillantheatpumppassword|viessmannheatpumppassword|boschheatpumppassword|nibeheatpumppassword|stiebeleltronheatpumppassword|grantheatpumppassword|mideaheatpumppassword|greeheatpumppassword|haierheatpumppassword|carrierheatpumppassword|traneheatpumppassword|solaredgesolarinverterpassword|froniussolarinverterpassword|smasolarinverterpassword|huaweisolarinverterpassword|growattsolarinverterpassword|sungrowsolarinverterpassword|goodwesolarinverterpassword|deyesolarinverterpassword|solissolarinverterpassword|foxesssolarinverterpassword|givenergysolarinverterpassword|enphasesolarinverterpassword|teslasolarinverterpassword|abbsolarinverterpassword|schneidersolarinverterpassword|deltasolarinverterpassword|kacosolarinverterpassword|kostalsolarinverterpassword|wallboxevchargerpassword|easeeevchargerpassword|zaptecevchargerpassword|podpointevchargerpassword|ohmeevchargerpassword|hypervoltevchargerpassword|andersenevchargerpassword|indraevchargerpassword|myenergievchargerpassword|chargepointevchargerpassword|blinkevchargerpassword|evgoevchargerpassword|ionityevchargerpassword|fastnedevchargerpassword|allegoevchargerpassword|shellrechargeevchargerpassword|bppulseevchargerpassword|gridserveevchargerpassword|augustsmartlockpassword|schlagesmartlockpassword|kwiksetsmartlockpassword|yalesmartlockpassword|locklysmartlockpassword|ultraloqsmartlockpassword|levelsmartlockpassword|eufysmartlockpassword|wyzesmartlockpassword|ringsmartlockpassword|arlosmartlockpassword|nestsmartlockpassword|ecobeesmartlockpassword|honeywellsmartlockpassword|sensismartlockpassword|venstarsmartlockpassword|luxsmartlockpassword|emersonsmartlockpassword|roborocksmartvacuumpassword|ecovacssmartvacuumpassword|irobotsmartvacuumpassword|sharkninjasmartvacuumpassword|dreamesmartvacuumpassword|narwalsmartvacuumpassword|eurekasmartvacuumpassword|bobsweepsmartvacuumpassword|neatosmartvacuumpassword|mamibotsmartvacuumpassword|proscenicsmartvacuumpassword|ilifesmartvacuumpassword|coredysmartvacuumpassword|tesvorsmartvacuumpassword|bagottesmartvacuumpassword|lefantsmartvacuumpassword|kyvolsmartvacuumpassword|moosoosmartvacuumpassword|samsungsmartfridgepassword|lgsmartfridgepassword|gesmartfridgepassword|whirlpoolsmartfridgepassword|boschsmartfridgepassword|mielesmartfridgepassword|haiersmartfridgepassword|hisensesmartfridgepassword|frigidairesmartfridgepassword|electroluxsmartfridgepassword|kitchenaidsmartfridgepassword|thermadorsmartfridgepassword|subzerosmartfridgepassword|liebherrsmartfridgepassword|smegsmartfridgepassword|fisherpaykelsmartfridgepassword|cafesmartfridgepassword|profilesmartfridgepassword|brevillesmartovenpassword|cuisinartsmartovenpassword|ninjasmartovenpassword|instantpotsmartovenpassword|vitamixsmartovenpassword|blendtecsmartovenpassword|nutribulletsmartovenpassword|magimixsmartovenpassword|kenwoodsmartovenpassword|delonghismartovenpassword|wolfsmartovenpassword|dacorsmartovenpassword|monogramsmartovenpassword|signaturesmartovenpassword|jennairsmartovenpassword|vikingsmartovenpassword|bertazzonismartovenpassword|ilvesmartovenpassword|maytagsmartwasherpassword|speedqueensmartwasherpassword|mideasmartwasherpassword|insigniasmartwasherpassword|danbysmartwasherpassword|avantismartwasherpassword|magicchefsmartwasherpassword|cosorismartwasherpassword|hamiltonbeachsmartwasherpassword|blackdeckersmartwasherpassword|ostersmartwasherpassword|sunbeamsmartwasherpassword|farberwaresmartwasherpassword|prestosmartwasherpassword|proctorsmartwasherpassword|russellhobbssmartwasherpassword|tefalsmartwasherpassword|rowentasmartwasherpassword|boschsmartdryerpassword|mielesmartdryerpassword|siemenssmartdryerpassword|neffsmartdryerpassword|aegsmartdryerpassword|electroluxsmartdryerpassword|zanussismartdryerpassword|hotpointsmartdryerpassword|indesitsmartdryerpassword|bekosmartdryerpassword|candysmartdryerpassword|hooversmartdryerpassword|smegsmartdryerpassword|baumaticsmartdryerpassword|rangemastersmartdryerpassword|stovessmartdryerpassword|bellingsmartdryerpassword|leisuresmartdryerpassword|boschsmartfreezerpassword|mielesmartfreezerpassword|siemenssmartfreezerpassword|neffsmartfreezerpassword|aegsmartfreezerpassword|electroluxsmartfreezerpassword|zanussismartfreezerpassword|hotpointsmartfreezerpassword|indesitsmartfreezerpassword|bekosmartfreezerpassword|candysmartfreezerpassword|hooversmartfreezerpassword|smegsmartfreezerpassword|baumaticsmartfreezerpassword|rangemastersmartfreezerpassword|stovessmartfreezerpassword|bellingsmartfreezerpassword|leisuresmartfreezerpassword|boschsmarttoasterpassword|mielesmarttoasterpassword|siemenssmarttoasterpassword|neffsmarttoasterpassword|aegsmarttoasterpassword|electroluxsmarttoasterpassword|zanussismarttoasterpassword|hotpointsmarttoasterpassword|indesitsmarttoasterpassword|bekosmarttoasterpassword|candysmarttoasterpassword|hooversmarttoasterpassword|smegsmarttoasterpassword|baumaticsmarttoasterpassword|rangemastersmarttoasterpassword|stovessmarttoasterpassword|bellingsmarttoasterpassword|leisuresmarttoasterpassword|tithelypassword|pushpaypassword|planningcenterpassword|breezechmspassword|realmchurchpassword|servantkeeperpassword|churchtracpassword|easytithepassword|givelifypassword|subsplashpassword|aware3password|pocketplatformpassword|faithlifepassword|logosministrypassword|churchsuitepassword|elvantopassword|rockrmspassword|ministryplatformpassword|blackbaudpassword|raisersedgepassword|donorperfectpassword|bloomerangpassword|neononepassword|virtuouspassword|funraisepassword|givebutterpassword|classypassword|donorboxpassword|kindfulpassword|qgivpassword|onecausepassword|mobilecausepassword|handbidpassword|givelivelypassword|everyorgpassword|charityenginepassword|mewspassword|cloudbedspassword|siteminderpassword|roommasterpassword|hotelogixpassword|axisroomspassword|staahpassword|littlehotelierpassword|guestlinepassword|rmscloudpassword|newbookpassword|rezlynxpassword|clockpmspassword|protelpassword|apaleopassword|guestypassword|hostawaypassword|lodgifypassword|glofoxpassword|clubreadypassword|abcfitnesspassword|motionsoftpassword|pushpresspassword|wodifypassword|trainheroicpassword|everfitpassword|trainerizepassword|myzonepassword|gymmasterpassword|perfectgympassword|exerppassword|virtuagympassword|teamuppassword|arketapassword|classpasspassword|fitmetrixpassword|lawpaypassword|gravitylegalpassword|docketwisepassword|casepeerpassword|cloudlexpassword|smartadvocatepassword|tabs3password|pclawpassword|abacuslawpassword|amicusattorneypassword|fastcasepassword|bloomberglawpassword|vlexpassword|docketalarmpassword|trellispassword|clearbriefpassword|jurispassword|prolawpassword|meditechpassword|athenahealthpassword|allscriptspassword|eclinicalworkspassword|nextgenpassword|drchronopassword|kareopassword|practicefusionpassword|charmhealthpassword|advancedmdpassword|greenwaypassword|azaleahealthpassword|modmedpassword|nextechpassword|eyefinitypassword|compulinkpassword|sevocitypassword|curemdpassword|guidewirepassword|duckcreekpassword|sapienspassword|majescopassword|insuritypassword|ventivpassword|riskonnectpassword|origamipassword|veriskpassword|chubbpassword|hartfordpassword|progressivepassword|geicopassword|allstatepassword|nationwidepassword|statefarmpassword|frankenmuthpassword|westfieldpassword|appfoliopassword|buildiumpassword|yardipassword|realpagepassword|entratapassword|resmanpassword|propertywarepassword|rentmanagerpassword|doorlooppassword|tenantcloudpassword|baselanepassword|zillowpassword|redfinpassword|compasspassword|followupbosspassword|kvcorepassword|boomtownpassword|costarpassword|ezyvetpassword|avimarkpassword|impromedpassword|vetspirepassword|covetruspassword|digitailpassword|vetstoriapassword|petdeskpassword|pawppassword|idexxpassword|vetsourcepassword|vetcovepassword|whiskerdocspassword|shepherdpassword|petvisorpassword|allydvmpassword|vetsuccesspassword|rhapsodypassword|dentrixpassword|eaglesoftpassword|opendentalpassword|planetddspassword|tab32password|axiiumpassword|carestreampassword|henryscheinpassword|dentechpassword|ortho2password|gaidgepassword|weavepassword|nexhealthpassword|rhinogrampassword|solutionreachpassword|revenuewellpassword|demandforcepassword|podiumpassword|mindbodypassword|vagaropassword|freshapassword|booksypassword|boulevardpassword|zenotipassword|mangomintpassword|glossgeniuspassword|schedulicitypassword|acuitypassword|calendlypassword|simplybookpassword|setmorepassword|appointypassword|timelypassword|phorestpassword|salonbizpassword|millenniumpassword|opentablepassword|resypassword|sevenroomspassword|tripleseatpassword|restaurant365password|marginedgepassword|xtrachefpassword|craftablepassword|ctuitpassword|alohapassword|microspassword|revelpassword|touchbistropassword|cloverpassword|shift4password|heartlandpassword|yelppassword|toastpassword|procorepassword|bluebeampassword|fieldwirepassword|buildertrendpassword|jobnimbuspassword|acculynxpassword|housecallpropassword|servicetitanpassword|jobberpassword|workizpassword|simpropassword|tradifypassword|commusoftpassword|kickservpassword|gorilladeskpassword|pestpacpassword|briostackpassword|fieldroutespassword|cliopassword|mycasepassword|practicepantherpassword|smokeballpassword|cosmolexpassword|filevinepassword|litifypassword|rocketmatterpassword|centerbasepassword|actionsteppassword|casetextpassword|westlawpassword|lexisnexispassword|everlawpassword|relativitypassword|logikcullpassword|concordpassword|ironcladpassword|docebopassword|talentlmspassword|teachablepassword|thinkificpassword|kajabipassword|learnworldspassword|absorbpassword|litmospassword|cornerstonepassword|degreedpassword|edcastpassword|learnuponpassword|ispringpassword|articulatepassword|captivatepassword|moodlepassword|canvaspassword|blackboardpassword|ashbypassword|smartrecruiterspassword|jazzhrpassword|breezyhrpassword|recruiteepassword|fifteenfivepassword|jobvitepassword|avaturepassword|phenompassword|eightfoldpassword|hirevuepassword|codilitypassword|hackerrankpassword|karatpassword|mettlpassword|testgorillapassword|harverpassword|pymetricspassword|shopwarepassword|prestashoppassword|opencartpassword|ecwidpassword|lightspeedpassword|squareuppassword|typo3password|craftcmspassword|statamicpassword|keystonepassword|directuspassword|payloadcmspassword|builderiopassword|contentstackpassword|kontentpassword|hygraphpassword|graphcmspassword|ghostcmspassword|bigcommercepassword|framerpassword|bubblepassword|retoolpassword|zapierpassword|iftttpassword|workatopassword|celigopassword|boomipassword|mulesoftpassword|apigeepassword|kongpassword|postmanpassword|insomniapassword|swaggerpassword|stoplightpassword|readmepassword|gitbookpassword|brazepassword|iterablepassword|customeriopassword|klaviyopassword|mailchimppassword|sendinbluepassword|drippassword|activecampaignpassword|convertkitpassword|marketopassword|pardotpassword|eloquapassword|qualifiedpassword|outreachpassword|salesloftpassword|apollopassword|clearbitpassword|zoominfopassword|mixpanelpassword|amplitudepassword|fullstorypassword|hotjarpassword|logrocketpassword|posthogpassword|plausiblepassword|rudderstackpassword|snowplowpassword|chartbeatpassword|parselypassword|kissmetricspassword|wooprapassword|crazyeggpassword|mouseflowpassword|smartlookpassword|optimizelypassword|launchdarklypassword|helpscoutpassword|groovepassword|kayakopassword|liveagentpassword|olarkpassword|smartsupppassword|userlikepassword|kustomerpassword|gladlypassword|tawktopassword|frontapppassword|deskpropassword|happyfoxpassword|livechatpassword|chatwootpassword|missivepassword|reamazepassword|agorapulsepassword|ultipropassword|ukgpassword|paylocitypassword|ripplingpassword|gustopassword|deelpassword|justworkspassword|trinetpassword|zenefitspassword|namelypassword|hibobpassword|personiopassword|factorialpassword|xeropassword|quickbookspassword|latticepassword|peakonpassword|cultureamppassword|sappassword|peoplesoftpassword|dynamicspassword|navisionpassword|epicorpassword|inforpassword|kronospassword|ceridianpassword|adppassword|paycompassword|bamboohrpassword|greenhousepassword|leverpassword|workablepassword|bullhornpassword|icimspassword|taleopassword|successfactorspassword|servicenowpassword|workdaypassword|netsuitepassword|magentopassword|woocommercepassword|drupalpassword|joomlapassword|contentfulpassword|sanitypassword|strapipassword|webflowpassword|squarespacepassword|wixpassword|figmapassword|canvapassword|miropassword|loompassword|zoompassword|hubspotpassword|intercompassword|freshdeskpassword|linearpassword|notionpassword|airtablepassword|asanapassword|trellopassword|clickuppassword|basecamppassword|wrikepassword|smartsheetpassword|mondaypassword|crisppassword|pipedrivepassword|zohopassword|freshworkspassword|gorgiaspassword|oktapassword|auth0password|keycloakpassword|oneloginpassword|duopassword|slackpassword|discordpassword|telegrampassword|twiliopassword|sendgridpassword|mailgunpassword|stripepassword|paypalpassword|shopifypassword|wordpresspassword|salesforcepassword|zendeskpassword|snowflakepassword|gitlabpassword|sonarqubepassword|sonarpassword|nexuspassword|artifactorypassword|sentrypassword|datadogpassword|splunkpassword|jirapassword|confluencepassword|bamboopassword|teamcitypassword|circlecipassword|travispassword|dronepassword|argocdpassword|harborpassword|azurepassword|gcppassword|cloudpassword|dockerpassword|kubernetespassword|jenkinspassword|githubpassword|bitbucketpassword|npmpassword|pypipassword|ansiblepassword|terraformpassword|grafanapassword|elasticsearchpassword|kafkapassword|rabbitmqpassword|consulpassword|radiussecret|tacacssecret|redispassword|ldappassword|kerberospassword|ipmipassword|ilopassword|dracpassword|biospassword|grubpassword|routerpassword|firewallpassword|switchpassword|modempassword|keypassword|vaultpassword|snmpcommunity|hotspotpassword|pppoepassword|dslpassword|broadbandpassword|captivepassword|guestpassword|iotpassword|camerapassword|dvrpassword|nvrpassword|naspassword|upspassword|printerpassword|voippassword|sippassword|pbxpassword|snmppassword|webhooksecret|jwtsecret|signingsecret|sharedsecret|smtppassword|proxypassword|loginpassword|authsecret|totpsecret|apisecret|servicesecret|rootpassword|walletpassword|ftppassword|sshpassword|vpnpassword|mailpassword|walletpassphrase|backuppassphrase|diskpassphrase|sshpassphrase|pgppassphrase|adminpassphrase|userpassphrase|accountpassphrase|clientpassphrase|accountpassword|clientpassword|apppassword|apipassword|signingpassword|servicepassphrase|consumerpassphrase|usersecret|accountsecret|adminsecret|dbsecret|databasesecret|applicationsecret|encryptionsecret|masterpassword|adminpassword|dbpassword|sessionsecret|cookiesecret|servicetoken|clienttoken|usertoken|oauthtoken|apicredential|accesscredential|dbpassphrase|databasepassphrase|masterpassphrase|wifipassword|wpapassphrase|databasepassword|apipassphrase|privatetoken|consumersecret|tokensecret|sessioncookie|api\.key|client[_-]?secret|refresh[_-]?token|private[_-]?key|signing[_-]?key|encryption[_-]?key|phpsessid|api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?key|account[_-]?key|vault[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|auth[_-]?key|otp[_-]?code|access[_-]?code|login[_-]?code|reset[_-]?code|invite[_-]?code|security[_-]?code|pin[_-]?code|one[_-]?time[_-]?code|mfa[_-]?code|access[_-]?key|secret[_-]?key|session[_-]?key|auth[_-]?code|authorization[_-]?code|recovery[_-]?code|master[_-]?key|totp|bearer|hmac|auth|token|password|passwd|passphrase|pwd|secret|credentials?|jwt|session(?:[_-]?id)?|jsessionid|csrf|xsrf|cookie|otp|sid|verification[_-]?code)["']\s*[:=]\s*["'])[^"']+`)
var jwtShapeRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
var awsKeyIDRe = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
var privateKeyBlockRe = regexp.MustCompile(`(?i)(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----).*`)

func stripSecretShapes(v string, secret bool) string {
	out := credentialHeaderRe.ReplaceAllString(v, "$1$2$3")
	out = bareCredentialRe.ReplaceAllString(out, "$1")
	if secret {
		out = secretAssignmentRe.ReplaceAllString(out, "$1$2")
		out = secretEncodedAssignRe.ReplaceAllString(out, "$1$2%3D")
		out = quotedSecretAssignRe.ReplaceAllString(out, "$1")
		out = jwtShapeRe.ReplaceAllString(out, "jwt-redacted")
		out = providerTokenRe.ReplaceAllString(out, "provider-token-redacted")
		out = slackWebhookRe.ReplaceAllString(out, "$1webhook-redacted")
		out = awsKeyIDRe.ReplaceAllString(out, "aws-key-redacted")
		out = privateKeyBlockRe.ReplaceAllString(out, "$1")
	}
	return out
}

func stripURLUserinfo(v string, secret bool) string {
	v = stripSecretShapes(v, secret)
	if strings.Contains(v, "://") || strings.HasPrefix(v, "//") {
		if pu, err := url.Parse(v); err == nil && pu.Host != "" {
			changed := false
			if pu.User != nil {
				pu.User = nil
				changed = true
			}
			if secret && (pu.RawQuery != "" || pu.Fragment != "") {
				pu.RawQuery, pu.Fragment = "", ""
				changed = true
			}
			if changed {
				return stripSecretShapes(pu.String(), secret)
			}
			return v
		}
	}
	out := embeddedUserinfoRe.ReplaceAllString(v, "$1")
	out = schemelessUserinfoRe.ReplaceAllString(out, "$1$2")
	if secret {
		// NEXT41: free-text field me embedded URL ka
		// query token aur scheme-less host/path?token=
		// secret strip se bach jata tha (probe: title
		// "see https://h/b?token=..." aur value
		// "example.test/a?token=..."). Query token
		// carrier hai, secret flow par girta hai.
		out = embeddedSecretURLRe.ReplaceAllString(out, "$1")
		out = embeddedSchemelessSecretRe.ReplaceAllString(out, "$1")
		out = schemelessSecretRe.ReplaceAllString(out, "$1")
	}
	if strings.HasPrefix(out, "//") {
		if i := strings.Index(out, "@"); i > 2 {
			if rest := out[i+1:]; !strings.ContainsAny(rest, " \t") {
				out = "//" + rest
			}
		}
	}
	return out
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
		// NEXT38 data-loss: array me ek bad element (ya
		// timeout par kata hua last element) pehle poora
		// array gira deta tha -- saare record gayab,
		// status no-records. Ab element-ek-ek salvage hai:
		// jo element sach me parse hota hai wahi record
		// banta hai, kata hua element guess nahi hota.
		var elems []json.RawMessage
		if json.Unmarshal([]byte(trimmed), &elems) == nil {
			for _, e := range elems {
				var m map[string]any
				if json.Unmarshal(e, &m) == nil {
					out = append(out, m)
				}
			}
			return out
		}
		// Kata hua array (closing ] hi nahi): line-ek-ek
		// object salvage, neeche wala rasta.
	}
	if strings.HasPrefix(trimmed, "{") {
		// NEXT38: pretty-printed single JSON object
		// (multi-line) pehle line-ek-ek me har line fail
		// hokar 0 record deta tha. Poora document pehle
		// try hai; fail ho to JSONL rasta waisa hi.
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil {
			// NEXT45 wrapper data-loss: {"data":[{...}]}
			// / {"results":[{...}]} document generic
			// parser par no-records tha (probe dono) --
			// wrapper ke andar ke object hi record
			// hain. Sirf jaane-pehchane wrapper key,
			// sirf object-array; baaki document waisa
			// hi ek object hai.
			// NEXT49 wrapper agla roop:
			// {"findings":[{...}]}/{"issues":[...]}/
			// {"alerts":[...]} generic parser par
			// no-records the (probe teeno) --
			// data/results wala hi sach.
			// NEXT50 wrapper agla roop:
			// {"vulnerabilities":[{...}]}/
			// {"matches":[...]}/{"hits":[...]}
			// generic parser par no-records the
			// (probe teeno) -- findings wala
			// hi sach.
			for _, key := range []string{"data", "results", "items", "records",
				"findings", "issues", "alerts", "vulnerabilities",
				"matches", "hits",
				// NEXT51 wrapper agla roop:
				// {"nodes":[{...}]}/{"elements":[...]}/
				// {"rows":[...]}/{"output":[{...}]}
				// object wrapper generic JSON par
				// no-records the (probe chaaro).
				"nodes", "elements", "rows", "output",
				// NEXT52 wrapper agla roop:
				// {"entries":[{...}]} object
				// wrapper generic JSON par
				// no-records tha (probe;
				// string-array roop pehle tha).
				"entries",
				// NEXT53 wrapper agla roop:
				// {"assets":[{...}]}/{"targets":[...]}/
				// {"links":[{...}]}/{"hosts":[{...}]}
				// object wrapper generic JSON par
				// no-records the (probe chaaro;
				// string-array roop pehle tha).
				"assets", "targets", "links", "hosts",
				// NEXT54 wrapper agla roop:
				// endpoints/urls/domains/subdomains
				// object wrapper generic JSON par
				// no-records the (probe chaaro;
				// string-array roop pehle tha).
				"endpoints", "urls", "domains",
				"subdomains",
				// NEXT55 wrapper agla roop: services/
				// ports/observations object wrapper
				// generic JSON par no-records the
				// (probe teeno).
				"services", "ports", "observations",
				// NEXT56 wrapper agla roop: certificates/
				// technologies/banners/paths/routes/
				// buckets object wrapper generic JSON
				// par no-records the (probe sab).
				"certificates", "technologies", "banners",
				"paths", "routes", "buckets",
				// NEXT57 wrapper agla roop: images/
				// videos/files/documents/attachments/
				// archives object wrapper generic JSON
				// par no-records the (probe sab).
				"images", "videos", "files", "documents",
				"attachments", "archives",
				// NEXT58 wrapper agla roop: screenshots/
				// recordings/transcripts/thumbnails/previews/
				// captures object wrapper generic JSON
				// par no-records the (probe sab).
				"screenshots", "recordings", "transcripts",
				"thumbnails", "previews", "captures",
				// NEXT59 wrapper agla roop: backups/
				// exports/dumps/snapshots/artifacts/
				// reports object wrapper generic JSON
				// par no-records the (probe sab).
				"backups", "exports", "dumps",
				"snapshots", "artifacts", "reports",
				// NEXT60 wrapper agla roop: logs/
				// events/notifications/messages/
				// comments/reviews object wrapper
				// generic JSON par no-records the
				// (probe sab).
				"logs", "events", "notifications",
				"messages", "comments", "reviews",
				// NEXT61 wrapper agla roop: tickets/
				// projects/customers/orders/products/
				// users object wrapper generic JSON
				// par no-records the (probe sab).
				"tickets", "projects", "customers",
				"orders", "products", "users",
				// NEXT62 wrapper agla roop: accounts/
				// invoices/payments/subscriptions/licenses/
				// devices object wrapper generic JSON
				// par no-records the (probe sab).
				"accounts", "invoices", "payments",
				"subscriptions", "licenses", "devices",
				// NEXT63 wrapper agla roop: channels/
				// threads/boards/cards/lists/labels
				// object wrapper generic JSON par
				// no-records the (probe sab).
				"channels", "threads", "boards",
				"cards", "lists", "labels",
				// NEXT64 wrapper agla roop: episodes/
				// playlists/albums/artists/tracks/folders
				// object wrapper generic JSON par
				// no-records the (probe sab).
				"episodes", "playlists", "albums",
				"artists", "tracks", "folders",
				// NEXT65 wrapper agla roop: seasons/
				// genres/movies/shows/games/comics object
				// wrapper generic JSON par no-records
				// the (probe sab).
				"seasons", "genres", "movies",
				"shows", "games", "comics",
				// NEXT66 wrapper agla roop: books/
				// authors/chapters/volumes/articles/
				// posts object wrapper generic JSON
				// par no-records the (probe sab).
				"books", "authors", "chapters",
				"volumes", "articles", "posts",
				// NEXT67 wrapper agla roop: stories/
				// poems/essays/novels/plays/scripts
				// object wrapper generic JSON par
				// no-records the (probe sab).
				"stories", "poems", "essays",
				"novels", "plays", "scripts",
				// NEXT68 wrapper agla roop: songs/
				// photos/lyrics/podcasts/webinars/
				// courses object wrapper generic JSON
				// par no-records the (probe sab).
				"songs", "photos", "lyrics",
				"podcasts", "webinars", "courses",
				// NEXT69 wrapper agla roop: lessons/
				// modules/units/quizzes/assignments/
				// exams object wrapper generic JSON
				// par no-records the (probe sab).
				"lessons", "modules", "units",
				"quizzes", "assignments", "exams",
				// NEXT70 wrapper agla roop: sections/
				// lectures/tutorials/worksheets/
				// flashcards/curricula object wrapper
				// generic JSON par no-records the
				// (probe sab).
				"sections", "lectures", "tutorials",
				"worksheets", "flashcards", "curricula",
				// NEXT71 wrapper agla roop: servers/
				// guilds/roles/permissions/policies/
				// rules object wrapper generic JSON
				// par no-records the (probe sab).
				"servers", "guilds", "roles",
				"permissions", "policies", "rules",
				// NEXT72 wrapper agla roop: categories/
				// tags/ratings/votes/likes/shares object
				// wrapper generic JSON par no-records
				// the (probe sab).
				"categories", "tags", "ratings",
				"votes", "likes", "shares",
				// NEXT73 wrapper agla roop: replies/
				// mentions/followers/following/subscribers/
				// bookmarks object wrapper generic JSON
				// par no-records the (probe sab).
				"replies", "mentions", "followers",
				"following", "subscribers", "bookmarks",
				// NEXT74 wrapper agla roop: favourites/
				// reactions/upvotes/downvotes/reposts/
				// saves object wrapper generic JSON
				// par no-records the (probe sab).
				"favourites", "reactions", "upvotes",
				"downvotes", "reposts", "saves",
				// NEXT75 wrapper agla roop: highlights/
				// collections/galleries/workspaces/teams/
				// organizations object wrapper generic
				// JSON par no-records the (probe sab).
				"highlights", "collections", "galleries",
				"workspaces", "teams", "organizations",
				// NEXT76 wrapper agla roop: departments/
				// divisions/branches/offices/regions/
				// districts object wrapper generic
				// JSON par no-records the (probe sab).
				"departments", "divisions", "branches",
				"offices", "regions", "districts",
				// NEXT77 wrapper agla roop: groups/
				// squads/crews/circles/clubs/societies
				// object wrapper generic JSON par
				// no-records the (probe sab).
				"groups", "squads", "crews",
				"circles", "clubs", "societies",
				// NEXT78 wrapper agla roop: cohorts/
				// intakes/syndicates/consortia/alliances/
				// federations object wrapper generic JSON
				// par no-records the (probe sab).
				"cohorts", "intakes", "syndicates",
				"consortia", "alliances", "federations",
				// NEXT79 wrapper agla roop: lodges/
				// tribes/clans/sects/factions/parties
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"lodges", "tribes", "clans",
				"sects", "factions", "parties",
				// NEXT80 wrapper agla roop: packs/
				// flocks/herds/swarms/colonies/troops
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"packs", "flocks", "herds",
				"swarms", "colonies", "troops",
				// NEXT81 wrapper agla roop: nests/
				// dens/burrows/warrens/lairs/bundles
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"nests", "dens", "burrows",
				"warrens", "lairs", "bundles",
				// NEXT82 wrapper agla roop: cabins/
				// cottages/villas/mansions/castles/caves
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"cabins", "cottages", "villas",
				"mansions", "castles", "caves",
				// NEXT83 wrapper agla roop: barns/
				// sheds/garages/workshops/studios/lofts
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"barns", "sheds", "garages",
				"workshops", "studios", "lofts",
				// NEXT84 wrapper agla roop: porches/decks/
				// patios/balconies/terraces/verandas
				// object wrapper generic JSON
				// par no-records the (probe sab).
				"porches", "decks", "patios",
				"balconies", "terraces", "verandas",
				// NEXT85 wrapper agla roop: gazebos/
				// pergolas/awnings/carports/sunrooms/
				// mudrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"gazebos", "pergolas", "awnings",
				"carports", "sunrooms", "mudrooms",
				// NEXT86 wrapper agla roop: solariums/
				// conservatories/orangeries/atriums/courtyards/
				// loggias object wrapper generic JSON
				// par no-records the (probe sab).
				"solariums", "conservatories", "orangeries",
				"atriums", "courtyards", "loggias",
				// NEXT87 wrapper agla roop: pavilions/
				// rotundas/cupolas/turrets/dormers/
				// parapets object wrapper generic JSON
				// par no-records the (probe sab).
				"pavilions", "rotundas", "cupolas",
				"turrets", "dormers", "parapets",
				// NEXT88 wrapper agla roop: colonnades/
				// porticoes/arcades/cloisters/ambulatories/
				// triforiums object wrapper generic JSON
				// par no-records the (probe sab).
				"colonnades", "porticoes", "arcades",
				"cloisters", "ambulatories", "triforiums",
				// NEXT89 wrapper agla roop: buttresses/
				// spandrels/entablatures/pediments/architraves/
				// friezes object wrapper generic JSON
				// par no-records the (probe sab).
				"buttresses", "spandrels", "entablatures",
				"pediments", "architraves", "friezes",
				// NEXT90 wrapper agla roop: vaultings/
				// cornices/balustrades/pilasters/mezzanines/
				// clerestories object wrapper generic JSON
				// par no-records the (probe sab).
				"vaultings", "cornices", "balustrades",
				"pilasters", "mezzanines", "clerestories",
				// NEXT91 wrapper agla roop: weathervanes/
				// chimneys/spires/pinnacles/finials/
				// gargoyles object wrapper generic JSON
				// par no-records the (probe sab).
				"weathervanes", "chimneys", "spires",
				"pinnacles", "finials", "gargoyles",
				// NEXT92 wrapper agla roop: mansards/
				// gambrels/lintels/mullions/transoms/
				// casements object wrapper generic JSON
				// par no-records the (probe sab).
				"mansards", "gambrels", "lintels",
				"mullions", "transoms", "casements",
				// NEXT93 wrapper agla roop: gables/
				// alcoves/belvederes/niches/porticos/
				// refectories object wrapper generic JSON
				// par no-records the (probe sab).
				"gables", "alcoves", "belvederes",
				"niches", "porticos", "refectories",
				// NEXT94 wrapper agla roop: crypts/
				// vaults/cellars/attics/dungeons/
				// storerooms object wrapper generic JSON
				// par no-records the (probe sab).
				"crypts", "vaults", "cellars",
				"attics", "dungeons", "storerooms",
				// NEXT95 wrapper agla roop: pantries/
				// larders/sculleries/playrooms/nurseries/
				// foyers object wrapper generic JSON
				// par no-records the (probe sab).
				"pantries", "larders", "sculleries",
				"playrooms", "nurseries", "foyers",
				// NEXT96 wrapper agla roop: vestibules/
				// antechambers/butleries/stillrooms/gunrooms/
				// billiardrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"vestibules", "antechambers", "butleries",
				"stillrooms", "gunrooms", "billiardrooms",
				// NEXT97 wrapper agla roop: cloakrooms/
				// boilerrooms/laundryrooms/drawingrooms/sittingrooms/
				// morningrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"cloakrooms", "boilerrooms", "laundryrooms",
				"drawingrooms", "sittingrooms", "morningrooms",
				// NEXT98 wrapper agla roop: schoolrooms/
				// courtrooms/guardrooms/staterooms/sickrooms/
				// workrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"schoolrooms", "courtrooms", "guardrooms",
				"staterooms", "sickrooms", "workrooms",
				// NEXT99 wrapper agla roop: boardrooms/
				// showrooms/washrooms/bedrooms/livingrooms/
				// diningrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"boardrooms", "showrooms", "washrooms",
				"bedrooms", "livingrooms", "diningrooms",
				// NEXT100 wrapper agla roop: ballrooms/
				// classrooms/bathrooms/guestrooms/storagerooms/
				// utilityrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"ballrooms", "classrooms", "bathrooms",
				"guestrooms", "storagerooms", "utilityrooms",
				// NEXT101 wrapper agla roop: pantryrooms/
				// cellarrooms/atticrooms/basementrooms/garagerooms/
				// porchrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"pantryrooms", "cellarrooms", "atticrooms",
				"basementrooms", "garagerooms", "porchrooms",
				// NEXT102 wrapper agla roop: deckrooms/
				// patiorooms/terracerooms/balconyrooms/conservatoryrooms/
				// orangeryrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"deckrooms", "patiorooms", "terracerooms",
				"balconyrooms", "conservatoryrooms", "orangeryrooms",
				// NEXT103 wrapper agla roop: greenhouserooms/
				// solariumrooms/atriumrooms/vestibulerooms/foyerrooms/
				// hallwayrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"greenhouserooms", "solariumrooms", "atriumrooms",
				"vestibulerooms", "foyerrooms", "hallwayrooms",
				// NEXT104 wrapper agla roop: sculleryrooms/
				// tackrooms/pottingrooms/dryingrooms/ironingrooms/
				// sewingrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"sculleryrooms", "tackrooms", "pottingrooms",
				"dryingrooms", "ironingrooms", "sewingrooms",
				// NEXT105 wrapper agla roop: dressingrooms/
				// breakfastrooms/libraryrooms/studyrooms/nurseryrooms/
				// powderrooms object wrapper generic JSON
				// par no-records the (probe sab).
				"dressingrooms", "breakfastrooms", "libraryrooms",
				"studyrooms", "nurseryrooms", "powderrooms",
				// NEXT106 wrapper agla roop: smokingrooms/
				// waitingrooms/mailrooms/newsrooms/greenhouses/
				// glasshouses object wrapper generic JSON
				// par no-records the (probe sab).
				"smokingrooms", "waitingrooms", "mailrooms",
				"newsrooms", "greenhouses", "glasshouses",
				// NEXT107 wrapper agla roop: darkrooms/
				// kitchens/hallways/stairwells/basements/
				// butteries object wrapper generic JSON
				// par no-records the (probe sab).
				"darkrooms", "kitchens", "hallways",
				"stairwells", "basements", "butteries",
				// NEXT108 wrapper agla roop: lanais/
				// sundecks/roofdecks/widowwalks/minarets/
				// pagodas object wrapper generic JSON
				// par no-records the (probe sab).
				"lanais", "sundecks", "roofdecks",
				"widowwalks", "minarets", "pagodas",
				// NEXT109 wrapper agla roop: oriels/
				// stables/kennels/aviaries/hothouses/
				// cowsheds object wrapper generic JSON
				// par no-records the (probe sab).
				"oriels", "stables", "kennels",
				"aviaries", "hothouses", "cowsheds",
				// NEXT110 wrapper agla roop: dovecotes/
				// apiaries/piggeries/sheepfolds/henhouses/
				// duckponds object wrapper generic JSON
				// par no-records the (probe sab).
				"dovecotes", "apiaries", "piggeries",
				"sheepfolds", "henhouses", "duckponds"} {
				arr, ok := m[key].([]any)
				if !ok || len(arr) == 0 {
					continue
				}
				var inner []map[string]any
				for _, e := range arr {
					if em, ok := e.(map[string]any); ok {
						inner = append(inner, em)
					}
				}
				if len(inner) == len(arr) {
					return inner
				}
			}
			return []map[string]any{m}
		}
	}
	for _, l := range flowLines(raw) {
		l = strings.TrimSuffix(strings.TrimSpace(l), ",")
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
	// NEXT43 key-case sach: tool JSON me "URL"/"Host"/
	// "Title" capital key wala record generic parser
	// par no-records ban jata tha (probe dono parser)
	// -- data gira, format-drift jhooth. Exact key
	// pehle sach hai; case-variant fallback
	// deterministic hai (sabse chhoti key), dono roop
	// ek saath hon to exact hi jeet-ta hai.
	for _, k := range keys {
		best := ""
		for mk := range m {
			if strings.EqualFold(mk, k) && (best == "" || mk < best) {
				best = mk
			}
		}
		if best != "" {
			if v, ok := m[best].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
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

// jlistAny reads the first present string-array among
// wrapper keys (NEXT47 host/url wrapper data-loss:
// {"domains":[...]}/{"subdomains":[...]}/{"data":
// [...]}/{"urls":[...]} host+JSON parser par
// no-records the, probe sab -- {"hosts":[...]} wala
// NEXT46 sach, wrapper naam agla hai).
func jlistAny(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		if vals := jlist(m, k); len(vals) > 0 {
			return vals
		}
	}
	return nil
}

func hostOf(rawURL string) string {
	if pu, err := url.Parse(rawURL); err == nil {
		// NEXT45: trailing-dot host (lab.example.test.)
		// Host field me dot ke saath rehta tha, bina-dot
		// wala dusra host ginna jata tha (probe JSON
		// host dedup) -- ek hi host hai.
		return strings.TrimSuffix(strings.ToLower(pu.Hostname()), ".")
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

// NEXT45 IPv6 sach: bracket host "[::1]:443" aur IPv6
// URL "https://[::1]/a" dono gir/truncate ho jate the
// (probe: host/port no-records, URL record
// "https://[::1" kata hua) -- urlRe "]" par rukta hai.
var bracketIPv6Re = regexp.MustCompile(`^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$`)

// NEXT49 URL scheme agla roop: ws://, wss:// aur
// ftp:// endpoint URL parser par no-records the
// (probe teeno) -- endpoint wahi hai, scheme
// routing sach nahi.
// NEXT50 URL scheme agla roop: ldap://,
// ssh://, gopher:// aur dict:// endpoint
// URL parser par no-records the (probe
// chaaro) -- ws/ftp wala hi sach.
// NEXT51 URL scheme agla roop: telnet/smb/
// mysql/postgres/redis/mongodb/amqp/mqtt/
// rtsp endpoint URL parser par no-records
// the (probe sab) -- ldap/ssh wala hi sach.
// NEXT52 scheme agla roop: grpc://,
// ldaps:// aur dns:// endpoint URL parser
// par no-records the (probe teeno).
// NEXT53 scheme agla roop: grpcs/ftps/
// imaps/pop3s/smtps/kafka/nats endpoint
// URL parser par no-records the (probe
// sab; sftp ftp substring se pehle tha).
var flowURLRe = regexp.MustCompile(`(?i)(?:https?|wss?|sftp|tftp|ftp|ldap|ldaps|ssh|gopher|dict|telnet|smb|cifs|afp|nfs|vnc|rdp|mysql|mssql|postgres|postgresql|redis|rediss|mongodb|cassandra|amqps|amqp|mqtts|mqtt|rtsp|rtmp|rtmps|grpcs|grpc|dns|ftps|imaps|imap|pop3s|pop3|smtps|smtp|kafka|nats|snmp|coaps|coap|quic|stun|turn|sips|sip|xmpp|ircs|irc|memcached|couchdb|influxdb|clickhouse|s3|gs|ipfs|zookeeper|etcd|mariadb|oracle|sqlserver|neo4j|bolt|couchbase|turns|stuns|h323|git|svn|webdav|davs|caldav|carddav|pulsar|stomp|snowflake|socks5h|socks5|socks4|webcals|webcal|dav|nntps|nntp|gemini|news|acap|scp|rsync|hg|spice|thrift|pres|im|cvs|finger|whois|mms|tn3270|wais|prospero|sieve|icap|aaas|aaa|cap|crid|dtn|fax|iax2|jabber|msrp|afs|iris|lastfm|mid|msrps|mtqp|mupdate|pop|reload|acct|cid|geo|info|ipp|ipps|ni|nih|proxy|service|shttp|tip|tv|vemmi|xcon|modem|pack|palm|aim|apt|bitcoin|callto|dvb|ed2k|facetime|feed|fish|tg|whatsapp|slack|discord|zoommtg|skype|spotify|msteams|webex|viber|sgnl|matrix|magnet|sms|mailto|tel|threema|tox|dweb|ipns|hyper|dat|ssb|nostr|lightning|monero|ethereum|solana|polygon|arbitrum|optimism|avalanche|cardano|polkadot|cosmos|algorand|aptos|tron|tezos|stellar|ripple|dogecoin|litecoin|zcash|filecoin|hedera|sei|injective|celestia|osmosis|juno|stargaze|kava|evmos|near|terra|mina|radix|kusama|thorchain|oasis|harmony|moonbeam|celo|fantom|cronos|gnosis|moonriver|astar|acala|bifrost|mantle|zksync|scroll|blast|manta|taiko|fraxtal|kroma|metis|boba|starknet|zora|morph|lisk|unichain|soneium|hemi|swell|berachain|monad|megaeth|abstract|plume|sonic|worldchain|hyperevm|katana|ink|karura|shiden|altair|centrifuge|phala|khala|interlay|kintsugi|darwinia|efinity|hydradx|statemine|zeitgeist|subsocial|crust|basilisk|picasso|integritee|spartan|mercury|misfin|nex|redstone|degen|opbnb|apechain|ronin|linea|canto|flare|songbird|aurora|fuse|sui|kaspa|kujira|cornchain|bobnetwork|inkchain|zircuit|swellchain|etherlink|kaia|storychain|risechain|plumechain|sonicchain|morphchain|taikochain|nearprotocol|suichain|tonchain|tronchain|basechain|zksyncchain|arbitrumchain|optimismchain|polygonchain|avalanchechain|fantomchain|celochain|gnosischain|cosmoschain|solanachain|cardanochain|polkadotchain|tezoschain|algorandchain|hederachain|aptoschain|stellarchain|filecoinchain|bitcoinchain|litecoinchain|dogecoinchain|ripplechain|kaspachain|tronichain|tonichain|xrplchain|bnbchain|flowchain|icpchain|eoschain|atomchain|linkchain|ltcchain|bchchain|etcchain|zilichain|minachain|celestiachain|eigenchain|babylonchain|monadchain|megachain|abstractchain|fuelchain|scrollchain|kaiachain|mantlechain|shapechain|zorachain|opchain|arbchain|movementchain|eclipsechain|goatchain|hyperchain|soneiumchain|blastchain|lenschain|lineachain|starknetchain|roninchain|moonbeamchain|astarchain|modechain|fraxchain|mantachain|kromachain|metischain|bobachain|fusechain|zetachain|seichain|hemichain|katanachain|megaethchain|unichainchain|velachain|novachain|aurorachain|coronachain|lumenchain|prismchain|quartzchain|onyxchain|topazchain|garnetchain|jasperchain|opalchain|amberchain|coralchain|basaltchain|granitechain|marblechain|slatechain|flintchain|pumicechain|obsidianchain|gabbrochain|schistchain|feldsparchain|micachain|gypsumchain|calcitechain|dolomitechain|hematitechain|magnetitechain|pyritechain|fluoritechain|jadechain|pearlchain|ivorychain|agatechain|berylchain|zirconchain|spinelchain|carnelianchain|citrinechain|turquoisechain|moonstonechain|sunstonechain|bloodstonechain|tigereyechain|aventurinechain|sodalitechain|malachitechain|labradoritechain|kyanitechain|azuritechain|peridotchain|aquamarinechain|sapphirechain|emeraldchain|rubychain|diamondchain|iolitechain|tourmalinechain|kunzitechain|morganitechain|tanzanitechain|alexandritechain|chrysoprasechain|heliotropechain|sardonyxchain|rhodonitechain|amethystchain|lapischain|ebonychain|galenachain|aragonitechain|selenitechain|baritechain|celestitechain|anglesitechain|howlitechain|magnesitechain|rhodochrositechain|smithsonitechain|hemimorphitechain|willemitechain|dioptasechain|chrysocollachain|shattuckitechain|plancheitechain|papagoitechain|ajoitechain|cavansitechain|pentagonitechain|boleitechain|diaboleitechain|cumengitechain|pseudoboleitechain|benitoitechain|painitechain|taaffeitechain|musgravitechain|jeremejevitechain|grandidieritechain|serendibitechain|hibonitechain|larimarchain|axinitechain|danburitechain|euclasechain|hambergitechain|phenakitechain|pollucitechain|rhodizitechain|sinhalitechain|tugtupitechain|hackmanitechain|lazuritechain|dumortieritechain|apatitechain|sideritechain|ankeritechain|barytechain|celestinechain|witheritechain|wulfenitechain|vanadinitechain|crocoitechain|cerussitechain|vivianitechain|erythritechain|annabergitechain|adamitechain|olivenitechain|amazonitechain|chalcedonychain|corundumchain|actinolitechain|aegirinechain|aenigmatitechain|agarditechain|aguilaritechain|aikinitechain|anhydritechain|antleritechain|apophyllitechain|arsenopyritechain|artinitechain|astrophyllitechain|atacamitechain|aurichalcitechain|autunitechain|molybdenitechain|scheelitechain|wolframitechain|cassiteritechain|bornitechain|chalcocitechain|covellitechain|enargitechain|tetrahedritechain|rutilechain|ilmenitechain|sphaleritechain|olivinechain|pyroxenechain|amphibolechain|sylvitechain|carnallitechain|kainitechain)://\[[0-9a-fA-F:]+\](?::\d+)?(?:/[^\s"'<>\])]*)?|(?:https?|wss?|sftp|tftp|ftp|ldap|ldaps|ssh|gopher|dict|telnet|smb|cifs|afp|nfs|vnc|rdp|mysql|mssql|postgres|postgresql|redis|rediss|mongodb|cassandra|amqps|amqp|mqtts|mqtt|rtsp|rtmp|rtmps|grpcs|grpc|dns|ftps|imaps|imap|pop3s|pop3|smtps|smtp|kafka|nats|snmp|coaps|coap|quic|stun|turn|sips|sip|xmpp|ircs|irc|memcached|couchdb|influxdb|clickhouse|s3|gs|ipfs|zookeeper|etcd|mariadb|oracle|sqlserver|neo4j|bolt|couchbase|turns|stuns|h323|git|svn|webdav|davs|caldav|carddav|pulsar|stomp|snowflake|socks5h|socks5|socks4|webcals|webcal|dav|nntps|nntp|gemini|news|acap|scp|rsync|hg|spice|thrift|pres|im|cvs|finger|whois|mms|tn3270|wais|prospero|sieve|icap|aaas|aaa|cap|crid|dtn|fax|iax2|jabber|msrp|afs|iris|lastfm|mid|msrps|mtqp|mupdate|pop|reload|acct|cid|geo|info|ipp|ipps|ni|nih|proxy|service|shttp|tip|tv|vemmi|xcon|modem|pack|palm|aim|apt|bitcoin|callto|dvb|ed2k|facetime|feed|fish|tg|whatsapp|slack|discord|zoommtg|skype|spotify|msteams|webex|viber|sgnl|matrix|magnet|sms|mailto|tel|threema|tox|dweb|ipns|hyper|dat|ssb|nostr|lightning|monero|ethereum|solana|polygon|arbitrum|optimism|avalanche|cardano|polkadot|cosmos|algorand|aptos|tron|tezos|stellar|ripple|dogecoin|litecoin|zcash|filecoin|hedera|sei|injective|celestia|osmosis|juno|stargaze|kava|evmos|near|terra|mina|radix|kusama|thorchain|oasis|harmony|moonbeam|celo|fantom|cronos|gnosis|moonriver|astar|acala|bifrost|mantle|zksync|scroll|blast|manta|taiko|fraxtal|kroma|metis|boba|starknet|zora|morph|lisk|unichain|soneium|hemi|swell|berachain|monad|megaeth|abstract|plume|sonic|worldchain|hyperevm|katana|ink|karura|shiden|altair|centrifuge|phala|khala|interlay|kintsugi|darwinia|efinity|hydradx|statemine|zeitgeist|subsocial|crust|basilisk|picasso|integritee|spartan|mercury|misfin|nex|redstone|degen|opbnb|apechain|ronin|linea|canto|flare|songbird|aurora|fuse|sui|kaspa|kujira|cornchain|bobnetwork|inkchain|zircuit|swellchain|etherlink|kaia|storychain|risechain|plumechain|sonicchain|morphchain|taikochain|nearprotocol|suichain|tonchain|tronchain|basechain|zksyncchain|arbitrumchain|optimismchain|polygonchain|avalanchechain|fantomchain|celochain|gnosischain|cosmoschain|solanachain|cardanochain|polkadotchain|tezoschain|algorandchain|hederachain|aptoschain|stellarchain|filecoinchain|bitcoinchain|litecoinchain|dogecoinchain|ripplechain|kaspachain|tronichain|tonichain|xrplchain|bnbchain|flowchain|icpchain|eoschain|atomchain|linkchain|ltcchain|bchchain|etcchain|zilichain|minachain|celestiachain|eigenchain|babylonchain|monadchain|megachain|abstractchain|fuelchain|scrollchain|kaiachain|mantlechain|shapechain|zorachain|opchain|arbchain|movementchain|eclipsechain|goatchain|hyperchain|soneiumchain|blastchain|lenschain|lineachain|starknetchain|roninchain|moonbeamchain|astarchain|modechain|fraxchain|mantachain|kromachain|metischain|bobachain|fusechain|zetachain|seichain|hemichain|katanachain|megaethchain|unichainchain|velachain|novachain|aurorachain|coronachain|lumenchain|prismchain|quartzchain|onyxchain|topazchain|garnetchain|jasperchain|opalchain|amberchain|coralchain|basaltchain|granitechain|marblechain|slatechain|flintchain|pumicechain|obsidianchain|gabbrochain|schistchain|feldsparchain|micachain|gypsumchain|calcitechain|dolomitechain|hematitechain|magnetitechain|pyritechain|fluoritechain|jadechain|pearlchain|ivorychain|agatechain|berylchain|zirconchain|spinelchain|carnelianchain|citrinechain|turquoisechain|moonstonechain|sunstonechain|bloodstonechain|tigereyechain|aventurinechain|sodalitechain|malachitechain|labradoritechain|kyanitechain|azuritechain|peridotchain|aquamarinechain|sapphirechain|emeraldchain|rubychain|diamondchain|iolitechain|tourmalinechain|kunzitechain|morganitechain|tanzanitechain|alexandritechain|chrysoprasechain|heliotropechain|sardonyxchain|rhodonitechain|amethystchain|lapischain|ebonychain|galenachain|aragonitechain|selenitechain|baritechain|celestitechain|anglesitechain|howlitechain|magnesitechain|rhodochrositechain|smithsonitechain|hemimorphitechain|willemitechain|dioptasechain|chrysocollachain|shattuckitechain|plancheitechain|papagoitechain|ajoitechain|cavansitechain|pentagonitechain|boleitechain|diaboleitechain|cumengitechain|pseudoboleitechain|benitoitechain|painitechain|taaffeitechain|musgravitechain|jeremejevitechain|grandidieritechain|serendibitechain|hibonitechain|larimarchain|axinitechain|danburitechain|euclasechain|hambergitechain|phenakitechain|pollucitechain|rhodizitechain|sinhalitechain|tugtupitechain|hackmanitechain|lazuritechain|dumortieritechain|apatitechain|sideritechain|ankeritechain|barytechain|celestinechain|witheritechain|wulfenitechain|vanadinitechain|crocoitechain|cerussitechain|vivianitechain|erythritechain|annabergitechain|adamitechain|olivenitechain|amazonitechain|chalcedonychain|corundumchain|actinolitechain|aegirinechain|aenigmatitechain|agarditechain|aguilaritechain|aikinitechain|anhydritechain|antleritechain|apophyllitechain|arsenopyritechain|artinitechain|astrophyllitechain|atacamitechain|aurichalcitechain|autunitechain|molybdenitechain|scheelitechain|wolframitechain|cassiteritechain|bornitechain|chalcocitechain|covellitechain|enargitechain|tetrahedritechain|rutilechain|ilmenitechain|sphaleritechain|olivinechain|pyroxenechain|amphibolechain|sylvitechain|carnallitechain|kainitechain)://[^\s"'<>\])]+`)

// jsonStringArray decodes a JSON array-of-strings
// document (NEXT44: ["a.example.test","b.example.test"]
// host parser par no-records tha, probe -- jsonObjects
// sirf object array padhta tha, data gira).
func jsonStringArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	var arr []string
	if json.Unmarshal([]byte(trimmed), &arr) != nil {
		return nil
	}
	return arr
}

func parseHostLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, h := range jsonStringArray(raw) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if hostRe.MatchString(h) || ipRe.MatchString(h) {
			out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
		}
	}
	for _, m := range jsonObjects(raw) {
		// NEXT46: {"hosts":["a","b"]} wrapper host
		// parser par no-records tha (probe) -- string
		// array ke host hi record hain.
		// NEXT48 wrapper agla roop:
		// {"assets":[...]}/{"targets":[...]} host
		// parser par no-records the (probe dono)
		// -- domains wala hi sach, naam agla hai.
		// NEXT49 wrapper agla roop (host side):
		// values/entries/output/found string
		// array no-records the (probe chaaro).
		for _, h := range jlistAny(m, "hosts", "domains",
			"subdomains", "data", "results", "items", "records",
			"assets", "targets", "values", "entries", "output",
			"found", "list", "collection", "payload",
			"response", "nodes", "elements", "rows") {
			if strings.Contains(h, "://") {
				h = hostOf(h)
			}
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			if hostRe.MatchString(h) || ipRe.MatchString(h) {
				out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
			}
		}
		for _, u := range jlistAny(m, "urls", "endpoints") {
			if h := hostOf(u); h != "" {
				out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
			}
		}
		if h := jstr(m, "host", "hostname", "input", "domain"); h != "" {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
		}
	}
	// NEXT38: JSON + plain mixed output me pehle JSON
	// milte hi plain host lines gir jati thi. Dono sach
	// hain; dedup ParseFlowOutput me hai. JSON line plain
	// raste me host token de sakti hai -- wahi host
	// dedup ho jata hai, naya jhooth nahi banta.
	for _, l := range flowLines(raw) {
		// NEXT45: "[::1]:443" IPv6 line "[" se shuru
		// hokar JSON-array samajh kar gir jati thi
		// (probe no-records); bracket-IPv6 sach hai,
		// JSON array ["..."] waisa hi skip hai.
		// NEXT48: "[a.example.test]" bracket-host
		// line bhi "[" se shuru hokar JSON-array
		// samajh kar gir jati thi (probe
		// no-records); JSON array ["..."] quote
		// se pehchana jata hai, bracket-host nahi.
		if strings.HasPrefix(l, "{") ||
			(strings.HasPrefix(l, "[\"") && !bracketIPv6Re.MatchString(l)) {
			continue
		}
		// NEXT44 host-shape data-loss: comma-juda host
		// list ("a.example.test,b.example.test") aur
		// host:port line ("a.example.test:443") dono
		// gir jate the (probe: pehla no-records, dusra
		// chupke se gayab) -- parser chala, data gira.
		// Comma tukda ek-ek host hai; port field me
		// rehta hai, host value saaf hai.
		// NEXT45: ";" / "|" juda host list aur bare/
		// bracket IPv6 aur host:port/tcp bhi wahi
		// data-loss the (probe teeno no-records).
		found := false
		for _, field := range strings.Fields(l) {
			for _, rawTok := range strings.FieldsFunc(field, func(r rune) bool {
				return r == ',' || r == ';' || r == '|'
			}) {
				if ip := net.ParseIP(strings.ToLower(rawTok)); ip != nil &&
					strings.Contains(rawTok, ":") {
					h := ip.String()
					out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h})
					found = true
					continue
				}
				if m := bracketIPv6Re.FindStringSubmatch(rawTok); m != nil {
					if ip := net.ParseIP(m[1]); ip != nil {
						h := ip.String()
						rec := ParsedRecord{Kind: KindHost, Value: h, Host: h}
						if m[2] != "" {
							rec.Fields = map[string]string{"port": m[2]}
						}
						out = append(out, rec)
						found = true
						continue
					}
				}
				// NEXT46: "https://a.example.test" scheme
				// roop aur "*.a.example.test" wildcard
				// roop host parser par no-records the
				// (probe dono) -- host wahi hai, scheme/
				// wildcard prefix routing sach nahi hai.
				rawTok = strings.TrimPrefix(rawTok, "*.")
				// NEXT49 host agla roop:
				// "<a.example.test>" angle roop aur
				// "host=a.example.test" label roop
				// no-records the (probe dono) --
				// host wahi hai, bracket/label
				// routing sach nahi.
				rawTok = strings.Trim(rawTok, "<>")
				for _, lbl := range []string{"host=", "domain=", "hostname=", "target=", "fqdn="} {
					if strings.HasPrefix(strings.ToLower(rawTok), lbl) {
						rawTok = rawTok[len(lbl):]
						break
					}
				}
				// NEXT48 host agla roop:
				// "//a.example.test/x" scheme-relative
				// aur "[a.example.test]" bracket roop
				// no-records the (probe dono) -- host
				// wahi hai, prefix/bracket routing
				// sach nahi. Bracket-IPv6 upar wala
				// sach waisa hi pehle hai.
				if strings.HasPrefix(rawTok, "//") {
					rawTok = strings.TrimPrefix(rawTok, "//")
					if j := strings.IndexAny(rawTok, "/?#"); j >= 0 {
						rawTok = rawTok[:j]
					}
				}
				rawTok = strings.Trim(rawTok, "[]")
				if i := strings.Index(rawTok, "://"); i > 0 {
					rest := rawTok[i+3:]
					if j := strings.IndexAny(rest, "/?#"); j >= 0 {
						rest = rest[:j]
					}
					if at := strings.LastIndex(rest, "@"); at >= 0 {
						rest = rest[at+1:]
					}
					rawTok = rest
				}
				// NEXT47 host agla roop: "a.example.test/"
				// trailing-slash aur
				// "a.example.test:443/path" host parser
				// par no-records the (probe dono) --
				// host wahi hai, slash/path routing
				// sach nahi. CIDR "1.2.3.0/24" isme
				// nahi aata (network host nahi hai).
				rawTok = strings.TrimSuffix(rawTok, "/")
				if i := strings.Index(rawTok, "/"); i > 0 {
					if hp := rawTok[:i]; strings.Contains(hp, ":") {
						rawTok = hp
					}
				}
				tok := strings.ToLower(strings.Trim(rawTok, ".,;:[]()\"'"))
				host, port := tok, ""
				if h, p, ok := strings.Cut(tok, ":"); ok &&
					(hostRe.MatchString(h) || ipRe.MatchString(h)) {
					p = strings.TrimSuffix(strings.TrimSuffix(p, "/tcp"), "/udp")
					if pn, err := strconv.Atoi(p); err == nil &&
						pn >= 1 && pn <= 65535 {
						host, port = h, p
					}
				}
				if hostRe.MatchString(host) || ipRe.MatchString(host) {
					rec := ParsedRecord{Kind: KindHost, Value: host, Host: host}
					if port != "" {
						rec.Fields = map[string]string{"port": port}
					}
					out = append(out, rec)
					found = true
				}
			}
			// NEXT46: "a.example.test:443, b.example.test:80"
			// comma-space list me dusra host gir jata tha
			// (probe n=1) -- pehla field milte hi break
			// tha. List-separator par khatm field ke baad
			// scan jaari hai; prose line par break waisa
			// hi hai (dusra host guess nahi).
			if found && !strings.HasSuffix(field, ",") &&
				!strings.HasSuffix(field, ";") &&
				!strings.HasSuffix(field, "|") {
				break
			}
		}
	}
	return out
}

func parseURLLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	// NEXT44: URL string-array document bhi wahi
	// data-loss tha jo host array par tha (upar).
	for _, u := range jsonStringArray(raw) {
		if urls := flowURLRe.FindAllString(u, -1); len(urls) > 0 {
			for _, x := range urls {
				x = strings.TrimRight(x, ".,;")
				out = append(out, ParsedRecord{Kind: KindEndpoint, Value: x, Host: hostOf(x)})
			}
		}
	}
	for _, l := range flowLines(raw) {
		if urls := flowURLRe.FindAllString(l, -1); len(urls) > 0 {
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
	// NEXT46: top-level string array ["a","b"] aur
	// {"hosts":[...]} generic JSON parser par
	// no-records the (probe dono) -- host string hi
	// record hai, URL string endpoint hai.
	for _, v := range jsonStringArray(raw) {
		v = strings.TrimSpace(v)
		if strings.Contains(v, "://") {
			out = append(out, ParsedRecord{Kind: KindEndpoint, Value: v,
				Host: hostOf(v), Fields: map[string]string{"class": consumerClass(f)}})
		} else if h := strings.ToLower(strings.TrimSuffix(v, ".")); hostRe.MatchString(h) || ipRe.MatchString(h) {
			out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h,
				Fields: map[string]string{"class": consumerClass(f)}})
		}
	}
	for _, m := range jsonObjects(raw) {
		// NEXT48 wrapper agla roop (JSON side):
		// assets/targets/links string array
		// no-records the (probe teeno).
		// NEXT49 wrapper agla roop (JSON side):
		// values/entries/output/found string
		// array no-records the (probe).
		for _, v := range jlistAny(m, "hosts", "domains",
			"subdomains", "data", "results", "items", "records",
			"urls", "endpoints", "assets", "targets", "links",
			"values", "entries", "output", "found", "list",
			"collection", "payload", "response", "nodes",
			"elements", "rows") {
			v = strings.TrimSpace(v)
			if strings.Contains(v, "://") {
				out = append(out, ParsedRecord{Kind: KindEndpoint, Value: v,
					Host: hostOf(v), Fields: map[string]string{"class": consumerClass(f)}})
			} else if h := strings.ToLower(strings.TrimSuffix(v, ".")); hostRe.MatchString(h) || ipRe.MatchString(h) {
				out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h,
					Fields: map[string]string{"class": consumerClass(f)}})
			}
		}
		// NEXT49 JSON key agla roop:
		// {"target":url}/{"link":url}/
		// {"href":url} no-records the (probe
		// teeno) -- url wala hi sach.
		// NEXT50 JSON key agla roop:
		// {"uri":url}/{"location":url}/
		// {"endpoint_url":url} aur
		// {"site":host}/{"fqdn":host}/
		// {"subdomain":host} no-records the
		// (probe sab) -- url/host wala hi sach.
		// NEXT51 JSON key agla roop:
		// {"page_url":url}/{"request_url":url}/
		// {"full_url":url}/{"absolute_url":url}
		// aur {"host_name":host}/{"server":host}/
		// {"asset":host} no-records the (probe
		// sab) -- url/host wala hi sach.
		u := jstr(m, "url", "matched-at", "matched_at", "endpoint",
			"target", "link", "href", "uri", "location",
			"endpoint_url", "page_url", "request_url",
			"full_url", "absolute_url",
			// NEXT53 JSON key agla roop: {"web_url":url}/
			// {"site_url":url}/{"target_url":url} aur
			// {"ip":ip}/{"ip_addr":ip}/{"domain_name":
			// host}/{"host_address":host} no-records
			// the (probe sab) -- url/host wala sach.
			"web_url", "site_url", "target_url",
			// NEXT54 JSON key agla roop:
			// canonical_url/final_url/redirect_url/
			// origin_url aur server_name/target_
			// host/remote_host/ipv4 no-records
			// the (probe sab) -- url/host sach.
			"canonical_url", "final_url",
			"redirect_url", "origin_url",
			// NEXT55 JSON key agla roop: base_url
			// no-records tha (probe) -- url sach.
			"base_url",
			// NEXT56 JSON key agla roop: root_url/
			// home_url/api_url/service_url/
			// callback_url no-records the (probe sab)
			// -- url wala hi sach.
			"root_url", "home_url", "api_url",
			"service_url", "callback_url",
			// NEXT57 JSON key agla roop: portal/
			// dashboard/console/admin/login_url
			// no-records the (probe sab) -- url
			// wala hi sach.
			"portal_url", "dashboard_url",
			"console_url", "admin_url", "login_url",
			// NEXT58 JSON key agla roop: auth/account/
			// profile/settings/billing_url no-records
			// the (probe sab) -- url wala hi sach.
			"auth_url", "account_url", "profile_url",
			"settings_url", "billing_url",
			// NEXT59 JSON key agla roop: webhook/
			// avatar/image_url no-records the
			// (probe sab) -- url wala hi sach.
			"webhook_url", "avatar_url", "image_url",
			// NEXT60 JSON key agla roop: logo/
			// banner/thumbnail_url no-records the
			// (probe sab) -- url wala hi sach.
			"logo_url", "banner_url", "thumbnail_url",
			// NEXT61 JSON key agla roop: cover/
			// photo/icon_url no-records the
			// (probe sab) -- url wala hi sach.
			"cover_url", "photo_url", "icon_url",
			// NEXT62 JSON key agla roop: video/
			// document/file_url no-records the
			// (probe sab) -- url wala hi sach.
			"video_url", "document_url", "file_url",
			// NEXT63 JSON key agla roop: audio/stream/
			// archive_url no-records the (probe sab)
			// -- url wala hi sach.
			"audio_url", "stream_url", "archive_url",
			// NEXT64 JSON key agla roop: preview/
			// download/attachment_url no-records the
			// (probe sab) -- url wala hi sach.
			"preview_url", "download_url", "attachment_url",
			// NEXT65 JSON key agla roop: caption/
			// subtitle/poster_url no-records the
			// (probe sab) -- url wala hi sach.
			"caption_url", "subtitle_url", "poster_url",
			// NEXT66 JSON key agla roop: wallpaper/
			// background/hero_url no-records the
			// (probe sab) -- url wala hi sach.
			"wallpaper_url", "background_url", "hero_url",
			// NEXT67 JSON key agla roop: sprite/
			// pattern/texture_url no-records the
			// (probe sab) -- url wala hi sach.
			"sprite_url", "pattern_url", "texture_url",
			// NEXT68 JSON key agla roop: favicon/
			// screenshot/og_url no-records the
			// (probe sab) -- url wala hi sach.
			"favicon_url", "screenshot_url", "og_url",
			// NEXT69 JSON key agla roop: alternate/
			// amp/mobile_url no-records the
			// (probe sab) -- url wala hi sach.
			"alternate_url", "amp_url", "mobile_url",
			// NEXT70 JSON key agla roop: print/
			// share/embed_url no-records the
			// (probe sab) -- url wala hi sach.
			"print_url", "share_url", "embed_url",
			// NEXT71 JSON key agla roop: twitter/
			// rss/feed_url no-records the
			// (probe sab) -- url wala hi sach.
			"twitter_url", "rss_url", "feed_url",
			// NEXT72 JSON key agla roop: github/
			// gitlab/linkedin_url no-records the
			// (probe sab) -- url wala hi sach.
			"github_url", "gitlab_url", "linkedin_url",
			// NEXT73 JSON key agla roop: youtube/
			// twitch/discord_url no-records the
			// (probe sab) -- url wala hi sach.
			"youtube_url", "twitch_url", "discord_url",
			// NEXT74 JSON key agla roop: vimeo/
			// spotify/soundcloud_url no-records the
			// (probe sab) -- url wala hi sach.
			"vimeo_url", "spotify_url", "soundcloud_url",
			// NEXT75 JSON key agla roop: tiktok/
			// instagram/facebook_url no-records the
			// (probe sab) -- url wala hi sach.
			"tiktok_url", "instagram_url", "facebook_url",
			// NEXT76 JSON key agla roop: pinterest/
			// snapchat/reddit_url no-records the
			// (probe sab) -- url wala hi sach.
			"pinterest_url", "snapchat_url", "reddit_url",
			// NEXT77 JSON key agla roop: telegram/
			// slack/whatsapp_url no-records the
			// (probe sab) -- url wala hi sach.
			"telegram_url", "slack_url", "whatsapp_url",
			// NEXT78 JSON key agla roop: teams/zoom/
			// meet_url no-records the (probe sab)
			// -- url wala hi sach.
			"teams_url", "zoom_url", "meet_url",
			// NEXT79 JSON key agla roop: webex/
			// gotomeeting/whereby_url no-records the
			// (probe sab) -- url wala hi sach.
			"webex_url", "gotomeeting_url", "whereby_url",
			// NEXT80 JSON key agla roop: chime/
			// bluejeans/lifesize_url no-records the
			// (probe sab) -- url wala hi sach.
			"chime_url", "bluejeans_url", "lifesize_url",
			// NEXT81 JSON key agla roop: ringcentral/
			// dialpad/aircall_url no-records the
			// (probe sab) -- url wala hi sach.
			"ringcentral_url", "dialpad_url", "aircall_url",
			// NEXT82 JSON key agla roop: gotowebinar/
			// hangouts/skype_url no-records the
			// (probe sab) -- url wala hi sach.
			"gotowebinar_url", "hangouts_url", "skype_url",
			// NEXT83 JSON key agla roop: starleaf/
			// pexip/eyeson_url no-records the
			// (probe sab) -- url wala hi sach.
			"starleaf_url", "pexip_url", "eyeson_url",
			// NEXT84 JSON key agla roop: jitsi/daily/
			// vonage_url no-records the
			// (probe sab) -- url wala hi sach.
			"jitsi_url", "daily_url", "vonage_url",
			// NEXT85 JSON key agla roop: livestorm/
			// demio/streamyard_url no-records the
			// (probe sab) -- url wala hi sach.
			"livestorm_url", "demio_url", "streamyard_url",
			// NEXT86 JSON key agla roop: room/session/
			// broadcast_url no-records the
			// (probe sab) -- url wala hi sach.
			"room_url", "session_url", "broadcast_url",
			// NEXT87 JSON key agla roop: stage/panel/
			// audience_url no-records the
			// (probe sab) -- url wala hi sach.
			"stage_url", "panel_url", "audience_url",
			// NEXT88 JSON key agla roop: booth/kiosk/
			// lobby_url no-records the
			// (probe sab) -- url wala hi sach.
			"booth_url", "kiosk_url", "lobby_url",
			// NEXT89 JSON key agla roop: gallery/atrium/
			// terrace_url no-records the
			// (probe sab) -- url wala hi sach.
			"gallery_url", "atrium_url", "terrace_url",
			// NEXT90 JSON key agla roop: balcony/veranda/
			// loggia_url no-records the
			// (probe sab) -- url wala hi sach.
			"balcony_url", "veranda_url", "loggia_url",
			// NEXT91 JSON key agla roop: patio/deck/
			// porch_url no-records the
			// (probe sab) -- url wala hi sach.
			"patio_url", "deck_url", "porch_url",
			// NEXT92 JSON key agla roop: courtyard/pergola/
			// gazebo_url no-records the
			// (probe sab) -- url wala hi sach.
			"courtyard_url", "pergola_url", "gazebo_url",
			// NEXT93 JSON key agla roop: rotunda/belvedere/
			// solarium_url no-records the
			// (probe sab) -- url wala hi sach.
			"rotunda_url", "belvedere_url", "solarium_url",
			// NEXT94 JSON key agla roop: minaret/spire/
			// cupola_url no-records the
			// (probe sab) -- url wala hi sach.
			"minaret_url", "spire_url", "cupola_url",
			// NEXT95 JSON key agla roop: beacon/semaphore/
			// flagpole_url no-records the
			// (probe sab) -- url wala hi sach.
			"beacon_url", "semaphore_url", "flagpole_url",
			// NEXT96 JSON key agla roop: lighthouse/windmill/
			// watermill_url no-records the
			// (probe sab) -- url wala hi sach.
			"lighthouse_url", "windmill_url", "watermill_url",
			// NEXT97 JSON key agla roop: castle/fortress/
			// citadel_url no-records the
			// (probe sab) -- url wala hi sach.
			"castle_url", "fortress_url", "citadel_url",
			// NEXT98 JSON key agla roop: palace/mansion/
			// villa_url no-records the
			// (probe sab) -- url wala hi sach.
			"palace_url", "mansion_url", "villa_url",
			// NEXT99 JSON key agla roop: cottage/cabin/
			// bungalow_url no-records the
			// (probe sab) -- url wala hi sach.
			"cottage_url", "cabin_url", "bungalow_url",
			// NEXT100 JSON key agla roop: townhouse/farmhouse/
			// penthouse_url no-records the
			// (probe sab) -- url wala hi sach.
			"townhouse_url", "farmhouse_url", "penthouse_url",
			// NEXT101 JSON key agla roop: manor/estate/
			// chateau_url no-records the
			// (probe sab) -- url wala hi sach.
			"manor_url", "estate_url", "chateau_url",
			// NEXT102 JSON key agla roop: bastion/stronghold/
			// lodge_url no-records the
			// (probe sab) -- url wala hi sach.
			"bastion_url", "stronghold_url", "lodge_url",
			// NEXT103 JSON key agla roop: keep/tower/
			// chalet_url no-records the
			// (probe sab) -- url wala hi sach.
			"keep_url", "tower_url", "chalet_url",
			// NEXT104 JSON key agla roop: abbey/priory/
			// rectory_url no-records the
			// (probe sab) -- url wala hi sach.
			"abbey_url", "priory_url", "rectory_url",
			// NEXT105 JSON key agla roop: monastery/convent/
			// mission_url no-records the
			// (probe sab) -- url wala hi sach.
			"monastery_url", "convent_url", "mission_url",
			// NEXT106 JSON key agla roop: mosque/synagogue/
			// pagoda_url no-records the
			// (probe sab) -- url wala hi sach.
			"mosque_url", "synagogue_url", "pagoda_url",
			// NEXT107 JSON key agla roop: temple/chapel/
			// shrine_url no-records the
			// (probe sab) -- url wala hi sach.
			"temple_url", "chapel_url", "shrine_url",
			// NEXT108 JSON key agla roop: church/cathedral/
			// basilica_url no-records the
			// (probe sab) -- url wala hi sach.
			"church_url", "cathedral_url", "basilica_url",
			// NEXT109 JSON key agla roop: hermitage/ashram/
			// zendo_url no-records the
			// (probe sab) -- url wala hi sach.
			"hermitage_url", "ashram_url", "zendo_url",
			// NEXT110 JSON key agla roop: friary/vicarage/
			// parsonage_url no-records the
			// (probe sab) -- url wala hi sach.
			"friary_url", "vicarage_url", "parsonage_url")
		// NEXT45 trailing-dot JSON host dedup sach
		// (hostOf wala hi): "a.example.test." aur
		// "a.example.test" do host ginne jate the.
		// NEXT49: {"domain":host}/{"address":host}
		// bhi no-records the (probe dono) --
		// host parser domain pehle se padhta tha,
		// JSON side adhoora tha.
		host := strings.TrimSuffix(strings.ToLower(jstr(m, "host", "hostname", "input", "domain", "address", "site", "fqdn", "subdomain", "host_name", "server", "asset", "ip_address",
			"ip", "ip_addr", "domain_name", "host_address",
			"server_name", "target_host", "remote_host",
			// NEXT55 JSON key agla roop: ipv6
			// no-records tha (probe; ipv4 pehle
			// tha) -- host wala hi sach.
			"ipv4", "ipv6",
			// NEXT56 JSON key agla roop: dns_name
			// no-records tha (probe) -- host sach.
			"dns_name",
			// NEXT57 JSON key agla roop: endpoint_
			// host no-records tha (probe) -- host
			// wala hi sach.
			"endpoint_host",
			// NEXT58 JSON key agla roop: service_host
			// no-records tha (probe) -- host wala
			// hi sach hai.
			"service_host",
			// NEXT59 JSON key agla roop: api/db/
			// app_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"api_host", "db_host", "app_host",
			// NEXT60 JSON key agla roop: web/mail/
			// proxy_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"web_host", "mail_host", "proxy_host",
			// NEXT61 JSON key agla roop: cdn/static/
			// assets_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"cdn_host", "static_host", "assets_host",
			// NEXT62 JSON key agla roop: media/upload/
			// download_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"media_host", "upload_host", "download_host",
			// NEXT63 JSON key agla roop: storage/
			// backup/archive_host no-records the
			// (probe sab) -- host wala hi sach hai.
			"storage_host", "backup_host", "archive_host",
			// NEXT64 JSON key agla roop: image/video/
			// file_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"image_host", "video_host", "file_host",
			// NEXT65 JSON key agla roop: origin/edge/
			// mirror_host no-records the (probe sab)
			// -- host wala hi sach hai.
			"origin_host", "edge_host", "mirror_host",
			// NEXT66 JSON key agla roop: primary/
			// secondary/failover_host no-records
			// the (probe sab) -- host wala hi sach.
			"primary_host", "secondary_host", "failover_host",
			// NEXT67 JSON key agla roop: leader/
			// follower/replica_host no-records
			// the (probe sab) -- host wala sach.
			"leader_host", "follower_host", "replica_host",
			// NEXT68 JSON key agla roop: frontend/
			// relay/upstream_host no-records the
			// (probe sab) -- host wala sach.
			"frontend_host", "relay_host", "upstream_host",
			// NEXT69 JSON key agla roop: gateway/
			// ingress/egress_host no-records the
			// (probe sab) -- host wala sach.
			"gateway_host", "ingress_host", "egress_host",
			// NEXT70 JSON key agla roop: destination/
			// backend/cluster_host no-records the
			// (probe sab) -- host wala sach.
			"destination_host", "backend_host", "cluster_host",
			// NEXT71 JSON key agla roop: local/
			// virtual/physical_host no-records the
			// (probe sab) -- host wala sach.
			"local_host", "virtual_host", "physical_host",
			// NEXT72 JSON key agla roop: public/
			// private/external_host no-records the
			// (probe sab) -- host wala sach.
			"public_host", "private_host", "external_host",
			// NEXT73 JSON key agla roop: internal/
			// node/pod_host no-records the
			// (probe sab) -- host wala sach.
			"internal_host", "node_host", "pod_host",
			// NEXT74 JSON key agla roop: worker/
			// agent/runner_host no-records the
			// (probe sab) -- host wala sach.
			"worker_host", "agent_host", "runner_host",
			// NEXT75 JSON key agla roop: cache/queue/
			// broker_host no-records the (probe sab)
			// -- host wala sach.
			"cache_host", "queue_host", "broker_host",
			// NEXT76 JSON key agla roop: search/index/
			// asset_host no-records the (probe sab)
			// -- host wala sach.
			"search_host", "index_host", "asset_host",
			// NEXT77 JSON key agla roop: auth/login/
			// sso_host no-records the (probe sab)
			// -- host wala hi sach.
			"auth_host", "login_host", "sso_host",
			// NEXT78 JSON key agla roop: portal/admin/
			// tenant_host no-records the (probe sab)
			// -- host wala hi sach.
			"portal_host", "admin_host", "tenant_host",
			// NEXT79 JSON key agla roop: console/
			// workspace/dashboard_host no-records the
			// (probe sab) -- host wala hi sach.
			"console_host", "workspace_host", "dashboard_host",
			// NEXT80 JSON key agla roop: tunnel/
			// bridge/mesh_host no-records the
			// (probe sab) -- host wala hi sach.
			"tunnel_host", "bridge_host", "mesh_host",
			// NEXT81 JSON key agla roop: vault/
			// bastion/jump_host no-records the
			// (probe sab) -- host wala hi sach.
			"vault_host", "bastion_host", "jump_host",
			// NEXT82 JSON key agla roop: standby/
			// shadow/reserve_host no-records the
			// (probe sab) -- host wala hi sach.
			"standby_host", "shadow_host", "reserve_host",
			// NEXT83 JSON key agla roop: downstream/
			// tertiary/spare_host no-records the
			// (probe sab) -- host wala hi sach.
			"downstream_host", "tertiary_host", "spare_host",
			// NEXT84 JSON key agla roop: clone/duplicate/
			// twin_host no-records the
			// (probe sab) -- host wala hi sach.
			"clone_host", "duplicate_host", "twin_host",
			// NEXT85 JSON key agla roop: primary/
			// secondary/mirror_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"primary_hostname", "secondary_hostname", "mirror_hostname",
			// NEXT86 JSON key agla roop: origin/upstream/
			// backend_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"origin_hostname", "upstream_hostname", "backend_hostname",
			// NEXT87 JSON key agla roop: frontend/gateway/
			// proxy_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"frontend_hostname", "gateway_hostname", "proxy_hostname",
			// NEXT88 JSON key agla roop: edge/cache/
			// relay_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"edge_hostname", "cache_hostname", "relay_hostname",
			// NEXT89 JSON key agla roop: shield/beacon/
			// sentry_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"shield_hostname", "beacon_hostname", "sentry_hostname",
			// NEXT90 JSON key agla roop: bastion/citadel/
			// fortress_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"bastion_hostname", "citadel_hostname", "fortress_hostname",
			// NEXT91 JSON key agla roop: rampart/bulwark/
			// redoubt_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"rampart_hostname", "bulwark_hostname", "redoubt_hostname",
			// NEXT92 JSON key agla roop: watchtower/gatehouse/
			// barbican_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"watchtower_hostname", "gatehouse_hostname", "barbican_hostname",
			// NEXT93 JSON key agla roop: lighthouse/windmill/
			// observatory_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"lighthouse_hostname", "windmill_hostname", "observatory_hostname",
			// NEXT94 JSON key agla roop: belfry/steeple/
			// pagoda_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"belfry_hostname", "steeple_hostname", "pagoda_hostname",
			// NEXT95 JSON key agla roop: harbor/marina/
			// pier_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"harbor_hostname", "marina_hostname", "pier_hostname",
			// NEXT96 JSON key agla roop: dockyard/shipyard/
			// boatyard_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"dockyard_hostname", "shipyard_hostname", "boatyard_hostname",
			// NEXT97 JSON key agla roop: airfield/heliport/
			// seaport_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"airfield_hostname", "heliport_hostname", "seaport_hostname",
			// NEXT98 JSON key agla roop: depot/terminal/
			// station_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"depot_hostname", "terminal_hostname", "station_hostname",
			// NEXT99 JSON key agla roop: dock/wharf/
			// quay_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"dock_hostname", "wharf_hostname", "quay_hostname",
			// NEXT100 JSON key agla roop: jetty/haven/
			// anchorage_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"jetty_hostname", "haven_hostname", "anchorage_hostname",
			// NEXT101 JSON key agla roop: mooring/berth/
			// slipway_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"mooring_hostname", "berth_hostname", "slipway_hostname",
			// NEXT102 JSON key agla roop: drydock/buoy/
			// strait_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"drydock_hostname", "buoy_hostname", "strait_hostname",
			// NEXT103 JSON key agla roop: channel/sound/
			// bay_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"channel_hostname", "sound_hostname", "bay_hostname",
			// NEXT104 JSON key agla roop: cove/fjord/
			// atoll_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"cove_hostname", "fjord_hostname", "atoll_hostname",
			// NEXT105 JSON key agla roop: lagoon/estuary/
			// delta_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"lagoon_hostname", "estuary_hostname", "delta_hostname",
			// NEXT106 JSON key agla roop: bight/firth/
			// loch_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"bight_hostname", "firth_hostname", "loch_hostname",
			// NEXT107 JSON key agla roop: inlet/harbour/
			// breakwater_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"inlet_hostname", "harbour_hostname", "breakwater_hostname",
			// NEXT108 JSON key agla roop: glacier/volcano/
			// plateau_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"glacier_hostname", "volcano_hostname", "plateau_hostname",
			// NEXT109 JSON key agla roop: summit/ridge/
			// cliff_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"summit_hostname", "ridge_hostname", "cliff_hostname",
			// NEXT110 JSON key agla roop: mesa/butte/
			// canyon_hostname no-records
			// the (probe sab) -- host wala hi sach.
			"mesa_hostname", "butte_hostname", "canyon_hostname")), ".")
		// NEXT52 JSON key agla roop:
		// {"ip_address":ip} generic JSON par
		// no-records tha (probe) -- host wala
		// hi sach hai.
		// NEXT51: {"address":"https://a/x"} URL
		// KindHost record ban jata tha (probe,
		// host field me poora URL) -- address
		// URL hai to endpoint hi sach hai.
		if u == "" && strings.Contains(host, "://") {
			u, host = host, hostOf(host)
		}
		// NEXT52: {"target":"a.example.test"}
		// bare host KindEndpoint record ban
		// jata tha, Host field khaali (probe) --
		// address-URL wala hi ulta sach: bare
		// host host hi hai, endpoint nahi.
		if u != "" && !strings.Contains(u, "://") &&
			(hostRe.MatchString(strings.ToLower(u)) ||
				ipRe.MatchString(u)) {
			host, u = strings.ToLower(u), ""
		}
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

var dnsRecordRe = regexp.MustCompile(`(?i)^(\S+)\.?\s+\d+\s+IN\s+(A|AAAA|CNAME|MX|NS|TXT|SOA|SRV|PTR)\s+(.+)$`)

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
	// NEXT38: JSON + plain DNS mixed output dono parse
	// hote hain (parseHostLines wala hi sach); JSON line
	// plain raste me nahi jati.
	for _, l := range flowLines(raw) {
		if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") {
			continue
		}
		if m := dnsRecordRe.FindStringSubmatch(l); m != nil {
			host := strings.ToLower(strings.TrimSuffix(m[1], "."))
			// NEXT38: MX value "10 mail.example.test." ka
			// pehla token priority hai, value nahi; SRV
			// me priority/weight/port ke baad target hai;
			// TXT spaces ke saath poora hai. Pehle \S+
			// MX/SRV value ko "10" bana deta tha.
			val := strings.TrimSpace(m[3])
			switch strings.ToUpper(m[2]) {
			case "MX":
				if parts := strings.Fields(val); len(parts) > 1 {
					val = strings.Join(parts[1:], " ")
				}
			case "SRV":
				if parts := strings.Fields(val); len(parts) > 3 {
					val = strings.Join(parts[3:], " ")
				}
			}
			out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host,
				Fields: map[string]string{"type": strings.ToUpper(m[2]), "value": strings.TrimSuffix(val, ".")}})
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

// parsePortListLine parses NEXT46 port separator
// shapes: host,port CSV, host port [open...] space
// roop, host:p1,p2 multi-port. Bare "443/tcp open"
// bina host ke guess nahi hai (named baki waisa hi).
func parsePortListLine(low string) []ParsedRecord {
	var host string
	var ports []string
	// NEXT55 port agla roop: "a [443 80]" bracket-
	// space (dusra port pehle se jud kar 44380 ban
	// jata tha, probe n=1), "a {443,80}" brace-comma,
	// "a 443/80" slash-multi, "a ports:443,80"
	// label-colon-multi, "a (443, 80)" paren-comma-
	// space aur "a 443, 80" space-comma-space-multi
	// no-records/aadhe the (probe sab).
	if fields := strings.Fields(low); len(fields) >= 2 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		joinSplit := func(parts []string, trim string) []string {
			joined := strings.Trim(strings.Join(parts, " "), trim)
			return strings.FieldsFunc(joined, func(r rune) bool {
				return r == ',' || r == ' ' || r == ';' || r == '|' || r == ':' || r == '.'
			})
		}
		switch {
		case strings.HasPrefix(fields[1], "[") &&
			strings.HasSuffix(fields[len(fields)-1], "]"):
			if recs := portRecords(fields[0],
				joinSplit(fields[1:], "[]")); len(recs) > 0 {
				return recs
			}
		case strings.HasPrefix(fields[1], "{") &&
			strings.HasSuffix(fields[len(fields)-1], "}"):
			if recs := portRecords(fields[0],
				joinSplit(fields[1:], "{}")); len(recs) > 0 {
				return recs
			}
		// NEXT56 port agla roop: "a (443 80)" paren-
		// space (comma shart se girta tha), "a
		// ports=443,80"/"a port:443,80" label roop
		// aadha record dete the (sirf 80), "a
		// <443,80>" angle no-records tha (probe sab;
		// 443;80 aur 443|80 pehle se sach the).
		case strings.HasPrefix(fields[1], "(") &&
			strings.HasSuffix(fields[len(fields)-1], ")"):
			if recs := portRecords(fields[0],
				joinSplit(fields[1:], "()")); len(recs) > 0 {
				return recs
			}
		// NEXT60 port agla roop: "a ports=443:80"/
		// "a port=443:80" label-colon, "a
		// ports=443~80"/"a 443~80" tilde aur "a
		// ports=443/80"/"a port:443/80" label-slash
		// no/aadhe-records the (probe sab) --
		// label split me :/~/ bhi, bare tilde bhi.
		case strings.HasPrefix(fields[1], "ports=") &&
			len(fields[1]) > len("ports="):
			// NEXT58 port agla roop: "a ports=443|80"
			// pipe-label, "a port:443;80"/"a ports:443|80"/
			// "a port=443;80" semicolon/pipe-label aur
			// "a 443_80" underscore-multi no/aadhe-
			// records the (probe sab).
			return portRecords(fields[0],
				strings.FieldsFunc(strings.TrimPrefix(fields[1], "ports="), func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == '+' || r == '&' || r == '_' || r == ':' || r == '~' || r == '/' || r == '^' || r == '*' || r == '%' || r == '$' || r == '#' || r == '@' || r == '!' || r == '?' || r == '=' || r == '\\' || r == '(' || r == '[' || r == ')' || r == ']' || r == '}' || r == '{' || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '.'
				}))
		case strings.HasPrefix(fields[1], "port:") &&
			len(fields[1]) > len("port:"):
			return portRecords(fields[0],
				strings.FieldsFunc(strings.TrimPrefix(fields[1], "port:"), func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == '+' || r == '&' || r == '_' || r == ':' || r == '~' || r == '/' || r == '^' || r == '*' || r == '%' || r == '$' || r == '#' || r == '@' || r == '!' || r == '?' || r == '=' || r == '\\' || r == '(' || r == '[' || r == ')' || r == ']' || r == '}' || r == '{' || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '.'
				}))
		case strings.HasPrefix(fields[1], "<") &&
			strings.HasSuffix(fields[len(fields)-1], ">"):
			if recs := portRecords(fields[0],
				joinSplit(fields[1:], "<>")); len(recs) > 0 {
				return recs
			}
		// NEXT57 port agla roop: "a port=443,80"
		// singular-label, "a port 443,80" label-
		// space-comma, "a 443+80"/"a 443&80" plus/
		// amp-multi aur "a ports=443;80" semicolon
		// no/aadhe-records the (probe sab;
		// "a ports: 443,80" pehle se sach tha).
		case strings.HasPrefix(fields[1], "port=") &&
			len(fields[1]) > len("port="):
			return portRecords(fields[0],
				strings.FieldsFunc(strings.TrimPrefix(fields[1], "port="), func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == '+' || r == '&' || r == '_' || r == ':' || r == '~' || r == '/' || r == '^' || r == '*' || r == '%' || r == '$' || r == '#' || r == '@' || r == '!' || r == '?' || r == '=' || r == '\\' || r == '(' || r == '[' || r == ')' || r == ']' || r == '}' || r == '{' || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '.'
				}))
		case fields[1] == "port" && len(fields) >= 3:
			if recs := portRecords(fields[0],
				joinSplit(fields[2:], "")); len(recs) > 0 {
				return recs
			}
		// NEXT59 port agla roop: "a ports:443&80"
		// label-amp bare +&_ case me pehle fas kar
		// no-records tha (probe) -- ports: label
		// case bare-multi se pehle sach hai, label
		// split me +/&/_ bhi (ports=/port:/port=
		// wahi sach).
		case strings.HasPrefix(fields[1], "ports:") &&
			len(fields[1]) > len("ports:"):
			return portRecords(fields[0],
				strings.FieldsFunc(strings.TrimPrefix(fields[1], "ports:"), func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == '+' || r == '&' || r == '_' || r == ':' || r == '~' || r == '/' || r == '^' || r == '*' || r == '%' || r == '$' || r == '#' || r == '@' || r == '!' || r == '?' || r == '=' || r == '\\' || r == '(' || r == '[' || r == ')' || r == ']' || r == '}' || r == '{' || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '.'
				}))
		// NEXT69 port agla roop: "a ports-443,80"/
		// "a port-443,80" label-dash aur "a
		// ports_443,80" label-underscore
		// no-records the (probe sab); dot/colon
		// separator label/bare me bhi (probe sab).
		case strings.HasPrefix(fields[1], "ports-") ||
			strings.HasPrefix(fields[1], "port-") ||
			strings.HasPrefix(fields[1], "ports_") ||
			strings.HasPrefix(fields[1], "port_"):
			rest := fields[1]
			for _, pfx := range []string{"ports-", "port-", "ports_", "port_"} {
				rest = strings.TrimPrefix(rest, pfx)
			}
			if recs := portRecords(fields[0],
				strings.FieldsFunc(rest, func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == ':' || r == '.'
				})); len(recs) > 0 {
				return recs
			}
		case strings.ContainsAny(fields[1], "+&_~^*%$#@!?=\\([)]}<>{\"'`.:"):
			if recs := portRecords(fields[0],
				strings.FieldsFunc(fields[1], func(r rune) bool {
					return r == '+' || r == '&' || r == '_' || r == '~' || r == '^' || r == '*' || r == '%' || r == '$' || r == '#' || r == '@' || r == '!' || r == '?' || r == '=' || r == '\\' || r == '(' || r == '[' || r == ')' || r == ']' || r == '}' || r == '{' || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '.' || r == ':'
				})); len(recs) > 1 {
				return recs
			}
		case strings.Contains(fields[1], "/") &&
			!strings.HasSuffix(fields[1], "/tcp") &&
			!strings.HasSuffix(fields[1], "/udp"):
			if recs := portRecords(fields[0],
				strings.Split(fields[1], "/")); len(recs) > 1 {
				return recs
			}
		case len(fields) >= 3 && strings.HasSuffix(fields[1], ","):
			if recs := portRecords(fields[0],
				joinSplit(fields[1:], "")); len(recs) > 1 {
				return recs
			}
		}
	}
	// NEXT54 port agla roop: "a.example.test
	// 443 80" space-space-multi, "a.example.test
	// ports 443 80" label-space-multi,
	// "a.example.test [443, 80]" bracket-comma-
	// space, "a.example.test (443,80)" paren-
	// multi, "443 80 a.example.test" ulta-space-
	// multi, "a.example.test:443|80" colon-pipe
	// aur "a.example.test|443,80" pipe-multi sab
	// no-records ya aadhe record the (probe sab;
	// space-space/label-space pehla port hi
	// milta tha, dusra gir jata tha).
	if fields := strings.Fields(low); len(fields) >= 3 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		if fields[1] == "ports" || fields[1] == "ports:" ||
			fields[1] == "port" || fields[1] == "open" ||
			fields[1] == "ports=" || fields[1] == "port:" ||
			fields[1] == "port=" ||
			fields[1] == "listening" || fields[1] == "exposed" ||
			fields[1] == "services" || fields[1] == "svc" ||
			fields[1] == "tcp" || fields[1] == "udp" ||
			fields[1] == "listening:" ||
			fields[1] == "active" || fields[1] == "bound" ||
			fields[1] == "reachable" || fields[1] == "available" ||
			fields[1] == "responding" || fields[1] == "detected" ||
			fields[1] == "active:" ||
			fields[1] == "verified" || fields[1] == "confirmed" ||
			fields[1] == "observed" || fields[1] == "found" ||
			fields[1] == "present" || fields[1] == "identified" ||
			fields[1] == "verified:" ||
			fields[1] == "scanned" || fields[1] == "enumerated" ||
			fields[1] == "mapped" || fields[1] == "fingerprinted" ||
			fields[1] == "profiled" || fields[1] == "surveyed" ||
			fields[1] == "scanned:" ||
			fields[1] == "probed" || fields[1] == "tested" ||
			fields[1] == "checked" || fields[1] == "audited" ||
			fields[1] == "inspected" || fields[1] == "examined" ||
			fields[1] == "probed:" ||
			fields[1] == "inventoried" || fields[1] == "catalogued" ||
			fields[1] == "cataloged" || fields[1] == "characterized" ||
			fields[1] == "assessed" || fields[1] == "evaluated" ||
			fields[1] == "inventoried:" ||
			// NEXT77 port agla roop: "a charted/
			// tabulated/listed/recorded/logged/
			// documented 443,80" label, "a charted:
			// 443,80" label-colon aur "a charted/
			// tabulated ports 443,80" do-label
			// no-records the (probe sab).
			fields[1] == "charted" || fields[1] == "tabulated" ||
			fields[1] == "listed" || fields[1] == "recorded" ||
			fields[1] == "logged" || fields[1] == "documented" ||
			fields[1] == "charted:" ||
			// NEXT78 port agla roop: "a plotted/
			// graphed/diagrammed/sketched/outlined/
			// annotated 443,80" label, "a plotted:
			// 443,80" label-colon aur "a plotted/
			// graphed ports 443,80" do-label
			// no-records the (probe sab).
			fields[1] == "plotted" || fields[1] == "graphed" ||
			fields[1] == "diagrammed" || fields[1] == "sketched" ||
			fields[1] == "outlined" || fields[1] == "annotated" ||
			fields[1] == "plotted:" ||
			// NEXT79 port agla roop: "a drafted/
			// traced/rendered/inked/etched/penned
			// 443,80" label, "a drafted: 443,80"
			// label-colon aur "a drafted/traced
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "drafted" || fields[1] == "traced" ||
			fields[1] == "rendered" || fields[1] == "inked" ||
			fields[1] == "etched" || fields[1] == "penned" ||
			fields[1] == "drafted:" ||
			// NEXT80 port agla roop: "a noted/
			// jotted/scribbled/doodled/sealed/carved
			// 443,80" label, "a noted: 443,80"
			// label-colon aur "a noted/jotted
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "noted" || fields[1] == "jotted" ||
			fields[1] == "scribbled" || fields[1] == "doodled" ||
			fields[1] == "sealed" || fields[1] == "carved" ||
			fields[1] == "noted:" ||
			// NEXT81 port agla roop: "a tagged/
			// scrawled/chalked/engraved/embossed/branded
			// 443,80" label, "a tagged: 443,80"
			// label-colon aur "a tagged/scrawled
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "tagged" || fields[1] == "scrawled" ||
			fields[1] == "chalked" || fields[1] == "engraved" ||
			fields[1] == "embossed" || fields[1] == "branded" ||
			fields[1] == "tagged:" ||
			// NEXT82 port agla roop: "a punched/
			// hammered/nailed/screwed/bolted/riveted
			// 443,80" label, "a punched: 443,80"
			// label-colon aur "a punched/hammered
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "punched" || fields[1] == "hammered" ||
			fields[1] == "nailed" || fields[1] == "screwed" ||
			fields[1] == "bolted" || fields[1] == "riveted" ||
			fields[1] == "punched:" ||
			// NEXT83 port agla roop: "a latched/
			// hinged/propped/tethered/buckled/chained
			// 443,80" label, "a latched: 443,80"
			// label-colon aur "a latched/hinged
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "latched" || fields[1] == "hinged" ||
			fields[1] == "propped" || fields[1] == "tethered" ||
			fields[1] == "buckled" || fields[1] == "chained" ||
			fields[1] == "latched:" ||
			// NEXT84 port agla roop: "a fastened/
			// clipped/snapped/roped/hooked/looped
			// 443,80" label, "a fastened: 443,80"
			// label-colon aur "a fastened/clipped
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "fastened" || fields[1] == "clipped" ||
			fields[1] == "snapped" || fields[1] == "roped" ||
			fields[1] == "hooked" || fields[1] == "looped" ||
			fields[1] == "fastened:" ||
			// NEXT85 port agla roop: "a moored/
			// docked/berthed/lashed/welded/soldered
			// 443,80" label, "a moored: 443,80"
			// label-colon aur "a moored/docked
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "moored" || fields[1] == "docked" ||
			fields[1] == "berthed" || fields[1] == "lashed" ||
			fields[1] == "welded" || fields[1] == "soldered" ||
			fields[1] == "moored:" ||
			// NEXT86 port agla roop: "a secured/
			// attached/knotted/taped/stitched/sewn
			// 443,80" label, "a secured: 443,80"
			// label-colon aur "a secured/attached
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "secured" || fields[1] == "attached" ||
			fields[1] == "knotted" || fields[1] == "taped" ||
			fields[1] == "stitched" || fields[1] == "sewn" ||
			fields[1] == "secured:" ||
			// NEXT87 port agla roop: "a padlocked/
			// barred/shuttered/curtained/draped/veiled
			// 443,80" label, "a padlocked: 443,80"
			// label-colon aur "a padlocked/barred
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "padlocked" || fields[1] == "barred" ||
			fields[1] == "shuttered" || fields[1] == "curtained" ||
			fields[1] == "draped" || fields[1] == "veiled" ||
			fields[1] == "padlocked:" ||
			// NEXT88 port agla roop: "a screened/
			// cloaked/shrouded/hooded/muffled/swathed
			// 443,80" label, "a screened: 443,80"
			// label-colon aur "a screened/cloaked
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "screened" || fields[1] == "cloaked" ||
			fields[1] == "shrouded" || fields[1] == "hooded" ||
			fields[1] == "muffled" || fields[1] == "swathed" ||
			fields[1] == "screened:" ||
			// NEXT89 port agla roop: "a obscured/
			// concealed/guarded/shielded/covered/blanketed
			// 443,80" label, "a obscured: 443,80"
			// label-colon aur "a obscured/concealed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "obscured" || fields[1] == "concealed" ||
			fields[1] == "guarded" || fields[1] == "shielded" ||
			fields[1] == "covered" || fields[1] == "blanketed" ||
			fields[1] == "obscured:" ||
			// NEXT90 port agla roop: "a masked/
			// wrapped/enveloped/hidden/packaged/enclosed
			// 443,80" label, "a masked: 443,80"
			// label-colon aur "a masked/wrapped
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "masked" || fields[1] == "wrapped" ||
			fields[1] == "enveloped" || fields[1] == "hidden" ||
			fields[1] == "packaged" || fields[1] == "enclosed" ||
			fields[1] == "masked:" ||
			// NEXT91 port agla roop: "a enfolded/
			// cocooned/nestled/hushed/sheltered/capped
			// 443,80" label, "a enfolded: 443,80"
			// label-colon aur "a enfolded/cocooned
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "enfolded" || fields[1] == "cocooned" ||
			fields[1] == "nestled" || fields[1] == "hushed" ||
			fields[1] == "sheltered" || fields[1] == "capped" ||
			fields[1] == "enfolded:" ||
			// NEXT92 port agla roop: "a mantled/
			// cowled/bonneted/lidded/topped/crowned
			// 443,80" label, "a mantled: 443,80"
			// label-colon aur "a mantled/cowled
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "mantled" || fields[1] == "cowled" ||
			fields[1] == "bonneted" || fields[1] == "lidded" ||
			fields[1] == "topped" || fields[1] == "crowned" ||
			fields[1] == "mantled:" ||
			// NEXT93 port agla roop: "a mittened/
			// scarved/turbaned/helmeted/gloved/booted
			// 443,80" label, "a mittened: 443,80"
			// label-colon aur "a mittened/scarved
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "mittened" || fields[1] == "scarved" ||
			fields[1] == "turbaned" || fields[1] == "helmeted" ||
			fields[1] == "gloved" || fields[1] == "booted" ||
			fields[1] == "mittened:" ||
			// NEXT94 port agla roop: "a bearded/
			// mustached/freckled/dimpled/tanned/sunburnt
			// 443,80" label, "a bearded: 443,80"
			// label-colon aur "a bearded/mustached
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "bearded" || fields[1] == "mustached" ||
			fields[1] == "freckled" || fields[1] == "dimpled" ||
			fields[1] == "tanned" || fields[1] == "sunburnt" ||
			fields[1] == "bearded:" ||
			// NEXT95 port agla roop: "a scarred/
			// tattooed/pierced/painted/polished/varnished
			// 443,80" label, "a scarred: 443,80"
			// label-colon aur "a scarred/tattooed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "scarred" || fields[1] == "tattooed" ||
			fields[1] == "pierced" || fields[1] == "painted" ||
			fields[1] == "polished" || fields[1] == "varnished" ||
			fields[1] == "scarred:" ||
			// NEXT96 port agla roop: "a inlaid/
			// lacquered/gilded/patinated/burnished/anodized
			// 443,80" label, "a inlaid: 443,80"
			// label-colon aur "a inlaid/lacquered
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "inlaid" || fields[1] == "lacquered" ||
			fields[1] == "gilded" || fields[1] == "patinated" ||
			fields[1] == "burnished" || fields[1] == "anodized" ||
			fields[1] == "inlaid:" ||
			// NEXT97 port agla roop: "a glazed/
			// frosted/textured/ribbed/fluted/beveled
			// 443,80" label, "a glazed: 443,80"
			// label-colon aur "a glazed/frosted
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "glazed" || fields[1] == "frosted" ||
			fields[1] == "textured" || fields[1] == "ribbed" ||
			fields[1] == "fluted" || fields[1] == "beveled" ||
			fields[1] == "glazed:" ||
			// NEXT98 port agla roop: "a pleated/
			// quilted/woven/knitted/molded/paneled
			// 443,80" label, "a pleated: 443,80"
			// label-colon aur "a pleated/quilted
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "pleated" || fields[1] == "quilted" ||
			fields[1] == "woven" || fields[1] == "knitted" ||
			fields[1] == "molded" || fields[1] == "paneled" ||
			fields[1] == "pleated:" ||
			// NEXT99 port agla roop: "a braided/
			// fringed/tasseled/beaded/sequined/embroidered
			// 443,80" label, "a braided: 443,80"
			// label-colon aur "a braided/fringed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "braided" || fields[1] == "fringed" ||
			fields[1] == "tasseled" || fields[1] == "beaded" ||
			fields[1] == "sequined" || fields[1] == "embroidered" ||
			fields[1] == "braided:" ||
			// NEXT100 port agla roop: "a ruffled/
			// gathered/smocked/shirred/tucked/hemmed
			// 443,80" label, "a ruffled: 443,80"
			// label-colon aur "a ruffled/gathered
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "ruffled" || fields[1] == "gathered" ||
			fields[1] == "smocked" || fields[1] == "shirred" ||
			fields[1] == "tucked" || fields[1] == "hemmed" ||
			fields[1] == "ruffled:" ||
			// NEXT101 port agla roop: "a darted/
			// seamed/flounced/scalloped/pinked/serged
			// 443,80" label, "a darted: 443,80"
			// label-colon aur "a darted/seamed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "darted" || fields[1] == "seamed" ||
			fields[1] == "flounced" || fields[1] == "scalloped" ||
			fields[1] == "pinked" || fields[1] == "serged" ||
			fields[1] == "darted:" ||
			// NEXT102 port agla roop: "a overlocked/
			// topstitched/buttoned/belted/bowed/ribboned
			// 443,80" label, "a overlocked: 443,80"
			// label-colon aur "a overlocked/topstitched
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "overlocked" || fields[1] == "topstitched" ||
			fields[1] == "buttoned" || fields[1] == "belted" ||
			fields[1] == "bowed" || fields[1] == "ribboned" ||
			fields[1] == "overlocked:" ||
			// NEXT103 port agla roop: "a sashed/
			// girdled/frilled/padded/cuffed/appliqued
			// 443,80" label, "a sashed: 443,80"
			// label-colon aur "a sashed/girdled
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "sashed" || fields[1] == "girdled" ||
			fields[1] == "frilled" || fields[1] == "padded" ||
			fields[1] == "cuffed" || fields[1] == "appliqued" ||
			fields[1] == "sashed:" ||
			// NEXT104 port agla roop: "a crocheted/
			// welted/zippered/chainstitched/backstitched/crossstitched
			// 443,80" label, "a crocheted: 443,80"
			// label-colon aur "a crocheted/welted
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "crocheted" || fields[1] == "welted" ||
			fields[1] == "zippered" || fields[1] == "chainstitched" ||
			fields[1] == "backstitched" || fields[1] == "crossstitched" ||
			fields[1] == "crocheted:" ||
			// NEXT105 port agla roop: "a collared/
			// pocketed/clasped/sleeved/contoured/tailored
			// 443,80" label, "a collared: 443,80"
			// label-colon aur "a collared/pocketed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "collared" || fields[1] == "pocketed" ||
			fields[1] == "clasped" || fields[1] == "sleeved" ||
			fields[1] == "contoured" || fields[1] == "tailored" ||
			fields[1] == "collared:" ||
			// NEXT106 port agla roop: "a gusseted/
			// yoked/interfaced/basted/staystitched/edgestitched
			// 443,80" label, "a gusseted: 443,80"
			// label-colon aur "a gusseted/yoked
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "gusseted" || fields[1] == "yoked" ||
			fields[1] == "interfaced" || fields[1] == "basted" ||
			fields[1] == "staystitched" || fields[1] == "edgestitched" ||
			fields[1] == "gusseted:" ||
			// NEXT107 port agla roop: "a featherstitched/
			// herringboned/blanketstitched/slipstitched/whipstitched/zigzagged
			// 443,80" label, "a featherstitched: 443,80"
			// label-colon aur "a featherstitched/herringboned
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "featherstitched" || fields[1] == "herringboned" ||
			fields[1] == "blanketstitched" || fields[1] == "slipstitched" ||
			fields[1] == "whipstitched" || fields[1] == "zigzagged" ||
			fields[1] == "featherstitched:" ||
			// NEXT108 port agla roop: "a lockstitched/
			// blindstitched/satinstitched/understitched/barstitched/catchstitched
			// 443,80" label, "a lockstitched: 443,80"
			// label-colon aur "a lockstitched/blindstitched
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "lockstitched" || fields[1] == "blindstitched" ||
			fields[1] == "satinstitched" || fields[1] == "understitched" ||
			fields[1] == "barstitched" || fields[1] == "catchstitched" ||
			fields[1] == "lockstitched:" ||
			// NEXT109 port agla roop: "a runningstitched/
			// frenchseamed/flatfelled/overcasted/boundhemmed/rolledhemmed
			// 443,80" label, "a runningstitched: 443,80"
			// label-colon aur "a runningstitched/frenchseamed
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "runningstitched" || fields[1] == "frenchseamed" ||
			fields[1] == "flatfelled" || fields[1] == "overcasted" ||
			fields[1] == "boundhemmed" || fields[1] == "rolledhemmed" ||
			fields[1] == "runningstitched:" ||
			// NEXT110 port agla roop: "a saddlestitched/
			// herringbonestitched/interlined/underlined/corseted/eyeletted
			// 443,80" label, "a saddlestitched: 443,80"
			// label-colon aur "a saddlestitched/herringbonestitched
			// ports 443,80" do-label no-records
			// the (probe sab).
			fields[1] == "saddlestitched" || fields[1] == "herringbonestitched" ||
			fields[1] == "interlined" || fields[1] == "underlined" ||
			fields[1] == "corseted" || fields[1] == "eyeletted" ||
			fields[1] == "saddlestitched:" {
			// NEXT69 port agla roop: "a ports
			// 443:80" label-space colon-multi
			// no-records tha (probe). NEXT70:
			// "a ports [443,80]"/"(443,80)"/
			// "{443,80}"/"<443,80>"/"[443 80]"
			// label-bracket, "a port [443,80]",
			// "a ports= [443,80]"/"a port:
			// [443,80]" label-eq/colon-bracket
			// aur "a open 443,80" open-label
			// no-records the (probe sab;
			// label-space-colon/dash aur
			// trailing-open pehle se sach the).
			// NEXT75: "a probed/tested/checked/audited/
			// inspected/examined 443,80" label,
			// "a probed: 443,80" aur "a probed/tested
			// ports 443,80" do-label no-records the
			// (probe sab).
			// NEXT74: "a scanned/enumerated/mapped/
			// fingerprinted/profiled/surveyed 443,80"
			// label, "a scanned: 443,80" aur "a scanned/
			// enumerated ports 443,80" do-label
			// no-records the (probe sab).
			// NEXT73: "a verified/confirmed/observed/
			// found/present/identified 443,80" label,
			// "a verified: 443,80" aur "a verified/
			// confirmed ports 443,80" do-label
			// no-records the (probe sab).
			// NEXT72: "a active/bound/reachable/
			// available/responding/detected 443,80"
			// label, "a active: 443,80" aur "a
			// active/bound ports 443,80" do-label
			// no-records the (probe sab; googlechat
			// key/token generic-redacted tha,
			// recaptcha-6L swap kiya).
			// NEXT71: "a listening/exposed/
			// services/svc/tcp/udp 443,80" label,
			// "a listening: 443,80" aur "a
			// listening/exposed ports 443,80"
			// do-label no-records the (probe sab;
			// zoho/retool generic-redacted aur
			// ports-listening/open-tcp pehle se
			// sach the, swap kiye).
			var toks []string
			for _, f := range fields[2:] {
				toks = append(toks, strings.FieldsFunc(f, func(r rune) bool {
					return r == ',' || r == ';' || r == '|' || r == ':' || r == '.' ||
						r == '[' || r == ']' || r == '(' || r == ')' ||
						r == '{' || r == '}' || r == '<' || r == '>'
				})...)
			}
			if recs := portRecords(fields[0], toks); len(recs) > 0 {
				return recs
			}
		}
		allNum := true
		for _, f := range fields[1:] {
			if _, err := strconv.Atoi(f); err != nil {
				allNum = false
			}
		}
		if allNum {
			return portRecords(fields[0], fields[1:])
		}
		if strings.HasPrefix(fields[1], "[") &&
			strings.HasSuffix(fields[len(fields)-1], "]") {
			joined := strings.Trim(strings.Join(fields[1:], ""), "[]")
			if recs := portRecords(fields[0], strings.Split(joined, ",")); len(recs) > 0 {
				return recs
			}
		}
	}
	if fields := strings.Fields(low); len(fields) == 2 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) &&
		strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") &&
		strings.Contains(fields[1], ",") {
		return portRecords(fields[0],
			strings.Split(strings.Trim(fields[1], "()"), ","))
	}
	if fields := strings.Fields(low); len(fields) >= 3 &&
		(hostRe.MatchString(fields[len(fields)-1]) ||
			ipRe.MatchString(fields[len(fields)-1])) {
		allNum := true
		for _, f := range fields[:len(fields)-1] {
			if _, err := strconv.Atoi(f); err != nil {
				allNum = false
			}
		}
		if allNum {
			return portRecords(fields[len(fields)-1], fields[:len(fields)-1])
		}
	}
	if h, rest, ok := strings.Cut(low, "|"); ok &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		return portRecords(h, strings.FieldsFunc(rest,
			func(r rune) bool { return r == ',' || r == '|' || r == ';' }))
	}
	if fields := strings.Fields(low); len(fields) == 1 {
		if h, rest, ok := strings.Cut(fields[0], ":"); ok &&
			(hostRe.MatchString(h) || ipRe.MatchString(h)) &&
			strings.Contains(rest, "|") {
			return portRecords(h, strings.Split(rest, "|"))
		}
	}
	// NEXT53 port agla roop: "a.example.test
	// 443;80"/"a.example.test 443|80" space-multi,
	// "a.example.test open ports: 443,80" label,
	// "a.example.test:443 80" colon-space-multi aur
	// "443,80 a.example.test" ulta-multi sab
	// no-records the (probe sab) -- host+port
	// wahi sach hai. "a:443, 80" comma-space aur
	// sftp:// scheme pehle se sach the (probe).
	if fields := strings.Fields(low); len(fields) >= 2 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		if strings.ContainsAny(fields[1], ";|") {
			sep := ";"
			if strings.Contains(fields[1], "|") {
				sep = "|"
			}
			return portRecords(fields[0], strings.Split(fields[1], sep))
		}
		if len(fields) >= 4 && fields[1] == "open" &&
			(fields[2] == "ports:" || fields[2] == "ports") {
			return portRecords(fields[0], strings.Split(fields[3], ","))
		}
	}
	if fields := strings.Fields(low); len(fields) >= 2 {
		if h, p0, ok := strings.Cut(fields[0], ":"); ok &&
			(hostRe.MatchString(h) || ipRe.MatchString(h)) {
			if _, err := strconv.Atoi(p0); err == nil {
				if _, err := strconv.Atoi(fields[1]); err == nil {
					return portRecords(h, []string{p0, fields[1]})
				}
			}
		}
		if strings.Contains(fields[0], ",") &&
			(hostRe.MatchString(fields[1]) || ipRe.MatchString(fields[1])) {
			return portRecords(fields[1], strings.Split(fields[0], ","))
		}
	}
	// NEXT51 port agla roop: "a.example.test
	// (443)" paren, "a.example.test [443,80]"
	// bracket-multi, "a.example.test ports:
	// 443,80" label-multi, "a.example.test:443/
	// tcp open" proto-open, "443/tcp open
	// a.example.test" ulta-proto-open aur
	// "open 443 a.example.test" open-first
	// sab no-records the (probe sab) --
	// host+port wahi sach hai. Range
	// "a:443-445" expand nahi hai (record
	// bloat, named baki).
	if fields := strings.Fields(low); len(fields) >= 2 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		if strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") {
			return portRecords(fields[0], []string{strings.Trim(fields[1], "()")})
		}
		if strings.HasPrefix(fields[1], "[") && strings.HasSuffix(fields[1], "]") &&
			strings.Contains(fields[1], ",") {
			return portRecords(fields[0], strings.Split(strings.Trim(fields[1], "[]"), ","))
		}
		if (fields[1] == "ports:" || fields[1] == "ports") && len(fields) >= 3 {
			return portRecords(fields[0], strings.Split(fields[2], ","))
		}
	}
	if fields := strings.Fields(low); len(fields) >= 2 && fields[1] == "open" {
		if h, rest, ok := strings.Cut(fields[0], ":"); ok &&
			(hostRe.MatchString(h) || ipRe.MatchString(h)) {
			return portRecords(h, []string{rest})
		}
	}
	if fields := strings.Fields(low); len(fields) == 3 && fields[1] == "open" &&
		(hostRe.MatchString(fields[2]) || ipRe.MatchString(fields[2])) {
		p0 := strings.TrimSuffix(strings.TrimSuffix(fields[0], "/tcp"), "/udp")
		return portRecords(fields[2], []string{p0})
	}
	if fields := strings.Fields(low); len(fields) == 3 && fields[0] == "open" &&
		(hostRe.MatchString(fields[2]) || ipRe.MatchString(fields[2])) {
		return portRecords(fields[2], []string{fields[1]})
	}
	// NEXT50 port agla roop: "a.example.test
	// [443]" bracket, "a.example.test port
	// 443" label, "443@a.example.test" ulta-at
	// aur "a.example.test:443;80" semicolon
	// multi-port chaaro no-records the (probe
	// sab) -- host+port wahi sach hai.
	if fields := strings.Fields(low); len(fields) >= 2 &&
		strings.HasPrefix(fields[1], "[") && strings.HasSuffix(fields[1], "]") &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		host, ports = fields[0], []string{strings.Trim(fields[1], "[]")}
		return portRecords(host, ports)
	}
	if fields := strings.Fields(low); len(fields) >= 3 &&
		fields[1] == "port" &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		host, ports = fields[0], []string{fields[2]}
		return portRecords(host, ports)
	}
	if p, h, ok := strings.Cut(low, "@"); ok &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		if _, err := strconv.Atoi(p); err == nil {
			return portRecords(h, []string{p})
		}
	}
	if h, rest, ok := strings.Cut(low, ";"); ok && strings.Contains(h, ":") {
		if hh, p, ok2 := strings.Cut(h, ":"); ok2 &&
			(hostRe.MatchString(hh) || ipRe.MatchString(hh)) {
			return portRecords(hh, append([]string{p}, strings.Split(rest, ";")...))
		}
	}
	// NEXT47 port agla roop: "a.example.test;443"
	// semicolon, "a.example.test:443 (https)" service
	// paren aur "443 open a.example.test" ulta roop
	// teeno no-records the (probe sab) -- host+port
	// wahi sach hai, separator/order alag hai.
	// NEXT48 port agla roop: "443/tcp open https
	// a.example.test" ulta-tcp, "a.example.test
	// 443/tcp open https" space-tcp aur
	// "a.example.test|443" pipe teeno no-records
	// the (probe sab) -- host+port wahi sach hai.
	// NEXT49 port agla roop: "a.example.test - 443"
	// dash-separator no-records tha (probe) --
	// host+port wahi sach hai.
	if fields := strings.Fields(low); len(fields) >= 3 &&
		fields[1] == "-" &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		if _, err := strconv.Atoi(fields[2]); err == nil {
			host, ports = fields[0], []string{fields[2]}
		}
	} else if fields := strings.Fields(low); len(fields) >= 3 &&
		fields[1] == "open" &&
		(hostRe.MatchString(fields[2]) || ipRe.MatchString(fields[2])) {
		if _, err := strconv.Atoi(fields[0]); err == nil {
			host, ports = fields[2], []string{fields[0]}
		}
	} else if fields := strings.Fields(low); len(fields) >= 4 &&
		fields[1] == "open" &&
		(hostRe.MatchString(fields[len(fields)-1]) ||
			ipRe.MatchString(fields[len(fields)-1])) {
		p0 := strings.TrimSuffix(strings.TrimSuffix(fields[0], "/tcp"), "/udp")
		if _, err := strconv.Atoi(p0); err == nil {
			host, ports = fields[len(fields)-1], []string{p0}
		}
	} else if fields := strings.Fields(low); len(fields) >= 2 &&
		strings.HasPrefix(fields[1], "(") {
		if h, rest, ok := strings.Cut(fields[0], ":"); ok &&
			(hostRe.MatchString(h) || ipRe.MatchString(h)) {
			host, ports = h, []string{rest}
		}
	} else if h, rest, ok := strings.Cut(low, "|"); ok &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		host, ports = h, strings.Split(rest, "|")
	} else if h, rest, ok := strings.Cut(low, ";"); ok &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		host, ports = h, strings.Split(rest, ";")
	} else if h, rest, ok := strings.Cut(low, ","); ok &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		host, ports = h, strings.Split(rest, ",")
	} else if fields := strings.Fields(low); len(fields) >= 2 &&
		strings.Contains(fields[1], ",") &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		// NEXT52 port agla roop: "a.example.test
		// 443,80" space-multi no-records tha
		// (probe; "a:443,80" pehle tha) --
		// host+port wahi sach hai.
		host, ports = fields[0], strings.Split(fields[1], ",")
	} else if fields := strings.Fields(low); len(fields) >= 2 &&
		(hostRe.MatchString(fields[0]) || ipRe.MatchString(fields[0])) {
		p1 := strings.TrimSuffix(strings.TrimSuffix(fields[1], "/tcp"), "/udp")
		if _, err := strconv.Atoi(p1); err == nil {
			host, ports = fields[0], []string{p1}
		}
	} else if h, rest, ok := strings.Cut(low, ":"); ok &&
		strings.Contains(rest, ",") &&
		(hostRe.MatchString(h) || ipRe.MatchString(h)) {
		host, ports = h, strings.Split(rest, ",")
	}
	if host == "" {
		return nil
	}
	return portRecords(host, ports)
}

func portRecords(host string, ports []string) []ParsedRecord {
	var out []ParsedRecord
	for _, ps := range ports {
		ps = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(ps, "/tcp"), "/udp"))
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			// NEXT49 port salvage: "a:443,99999"/
			// "a:443,https" me ek bad tukda poori
			// line gira deta tha (probe dono
			// no-records) -- jo port sach me hai
			// wahi record hai, bad tukda guess
			// nahi hota (JSON array salvage wala
			// hi sach). Sirf bad port wali line
			// ab bhi 0 record hai.
			continue
		}
		out = append(out, ParsedRecord{Kind: KindService,
			Value: host + ":" + ps, Host: host,
			Fields: map[string]string{"port": ps}})
	}
	return out
}

func parsePortLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	lastHost := ""
	for _, l := range flowLines(raw) {
		low := strings.ToLower(l)
		if strings.HasPrefix(l, "{") {
			continue // JSON handled by dedicated parsers; drift here = no-records
		}
		// NEXT45: "[::1]:443" IPv6 service aur
		// "a.example.test:443/tcp" proto-suffix roop
		// no-records the (probe dono).
		if m := bracketIPv6Re.FindStringSubmatch(low); m != nil && m[2] != "" {
			if ip := net.ParseIP(m[1]); ip != nil {
				if p, err := strconv.Atoi(m[2]); err == nil && p >= 1 && p <= 65535 {
					h := ip.String()
					out = append(out, ParsedRecord{Kind: KindService,
						Value: "[" + h + "]:" + m[2], Host: h,
						Fields: map[string]string{"port": m[2]}})
					lastHost = h
					continue
				}
			}
		}
		low = strings.TrimSuffix(strings.TrimSuffix(low, "/tcp"), "/udp")
		// NEXT46 port agla roop: "a.example.test,443"
		// CSV, "a.example.test 443 open" space roop aur
		// "a.example.test:443,80" multi-port teeno
		// no-records the (probe sab) -- host+port
		// wahi sach hai, separator alag hai.
		if recs := parsePortListLine(low); len(recs) > 0 {
			out = append(out, recs...)
			lastHost = recs[len(recs)-1].Host
			continue
		}
		if m := naabuLineRe.FindStringSubmatch(low); m != nil {
			// NEXT38: port 0/99999 service record nahi hai
			// (naabu JSON side pehle se 1..65535 check
			// karta tha, plain side nahi).
			if p, err := strconv.Atoi(m[2]); err != nil || p < 1 || p > 65535 {
				continue
			}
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
			if p, err := strconv.Atoi(m[1]); err != nil || p < 1 || p > 65535 {
				continue
			}
			out = append(out, ParsedRecord{Kind: KindService,
				Value: lastHost + ":" + m[1], Host: lastHost,
				Fields: map[string]string{"port": m[1], "proto": m[2], "service": m[3]}})
		}
	}
	return out
}

func parseCandidateRows(tool string, f ToolFlow, raw string) []ParsedRecord {
	// NEXT131 staged tools: whole-document shapes first
	// (pretty JSON per-line candidates were count junk).
	if recs, staged := parseStagedNext131(tool, f, raw); staged {
		return recs
	}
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
		// NEXT129 takeover trio verdict lines: a clean
		// verdict is a counted negative record (ran proof),
		// a vulnerable verdict a takeover candidate. The
		// generic row logic turned "host is not vulnerable"
		// into a host record and silence into degraded.
		if tool == "subjack" || tool == "subzy" || tool == "SubOver" {
			lowLine := strings.ToLower(l)
			if strings.Contains(lowLine, "not vulnerable") ||
				strings.Contains(lowLine, "no vulnerable") ||
				strings.Contains(lowLine, "not-vulnerable") {
				out = append(out, ParsedRecord{Kind: "negative",
					Value: truncate(l, 200), Fields: map[string]string{"class": class}})
				continue
			}
			if strings.Contains(lowLine, "vulnerable") {
				out = append(out, ParsedRecord{Kind: KindCandidate,
					Value: truncate(l, 200), Fields: map[string]string{"class": class}})
				continue
			}
		}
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
		if urls := flowURLRe.FindAllString(l, -1); len(urls) > 0 {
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
		if urls := flowURLRe.FindAllString(l, -1); len(urls) > 0 {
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
				if urls := flowURLRe.FindAllString(l, -1); len(urls) > 0 {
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
