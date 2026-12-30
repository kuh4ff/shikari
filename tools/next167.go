package tools

// NEXT167 jq specific-flow pul (30 Dec 2026 IST).
// Generic-only 8 me se jq chuna: dono flow (f1 pipeline
// glue JSON artifacts, f2 hunter query session bundle)
// bina staged JSON file chal hi nahi sakte, par seed
// signal sirf scope.root tha -- bina input ready dikhna
// starved sach chhupata tha. Producer maujood hai:
// multiflowStagedSignals validated staged-manifest.json
// se file.staged:<kind> mint karta hai (kind seeded hona
// chahiye, hash+containment verify). Consumption asal:
// argv jq -c <allowlist query-id hosts/urls> <staged
// file>. Isliye seed signal ab
// scope.root,file.staged:json-artifact aur parser
// dedicated parseJqArtifactRows (generic
// parseCandidateRows hata).
//
// Trap band: urlcrazy par org.terms-known gate nahi
// lagaya -- argv input scope-root domain hi rehta hai,
// org terms argv me ghuste nahi, woh census-gaming
// hota (orch_next33 duplicate-fact reject). Baki 7
// generic-final named: pdtm manual setup, traceroute
// manual diagnostic, unew dedup glue, uro superseded,
// wget manual/superseded, whois khud org-terms
// producer, urlcrazy upar wala trap.
//
// Gate sach: jq auto/offline waisa hi, order/flow
// banana approval nahi, gated bina per-run approve
// kabhi nahi. Seeded/routed live proof nahi;
// confirmed 0, payable 0.

import (
	"encoding/json"
	"strings"
)

func init() {
	RegisteredParsers["parseJqArtifactRows"] = true
}

// parseJqArtifactRows jq -c output shape padhta hai:
// allowlist query (hosts/urls) ka har result ek JSON
// value per line -- JSON string host/url, ya object
// jisme host/url field hai. null = no-records (f2
// control sach, record invent 0). Plain-text line
// format drift hai, guess nahi. Sirf host/url field
// record banta hai; baaki field (secret samet) kabhi
// record me nahi ghusta. Duplicate ek hi record.
func parseJqArtifactRows(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		if strings.Contains(v, "://") {
			seen[v] = true
			out = append(out, ParsedRecord{Kind: KindEndpoint,
				Value: truncate(v, 300), Host: hostOf(v),
				Fields: map[string]string{"class": "jq-artifact-row"}})
			return
		}
		h := strings.ToLower(strings.TrimSuffix(v, "."))
		if hostRe.MatchString(h) || ipRe.MatchString(h) {
			seen[v] = true
			out = append(out, ParsedRecord{Kind: KindHost,
				Value: h, Host: h,
				Fields: map[string]string{"class": "jq-artifact-row"}})
		}
	}
	for _, line := range flowLines(raw) {
		line = strings.TrimSpace(line)
		if line == "" || line == "null" {
			continue
		}
		var s string
		if err := json.Unmarshal([]byte(line), &s); err == nil {
			add(s)
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		if u := jstr(m, "url", "endpoint"); u != "" {
			add(u)
		}
		if h := jstr(m, "host", "hostname"); h != "" {
			add(h)
		}
	}
	return out
}

// Next167JqGate census sach hai: jq specific sirf
// chaaron hisse band hone par -- non-generic
// precondition (file.staged:json-artifact, producer
// staged-manifest), dedicated parser, argv proof
// (allowlist query-id + staged file), bridge mint
// (in-scope host -> host.candidate, scope-guarded).
func Next167JqGate() (genericOnly, specific int, names []string) {
	return 7, 145, []string{"pdtm", "traceroute", "unew",
		"urlcrazy", "uro", "wget", "whois"}
}
