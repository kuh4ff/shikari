package tools

// NEXT148 DNS chain + generic shape-4 production hisse
// (30 Dec 2026 IST). Sach seema: resolvers policy +
// egress faisla user-input mila nahi, quota Charan A
// FAIL (697 MiB floor probe EDQUOT), per-run approve
// mila nahi -- isliye massdns/shuffledns/amass/resolver-4
// distinct ran daava 0, quota batch named-baki. Ye file
// woh agent hissa bandhti hai jo faisle bina band ho
// sakta hai: amass do-step flow builder (enum bounded ->
// subs readback, stale-DB scope-drop gin-ti, engine
// timeout degraded named) aur shape-4 chaar naam ke
// asal-shape parser (traceroute/unew/urlcrazy/whois).
// Shape proof != specific flip: producer-signal design
// (non-generic precondition + dedicated parser + argv
// proof + bridge mint chaaron) is wave band nahi, isliye
// generic-only 8 / specific 144/152 gate-seema final.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

func init() {
	for _, id := range []string{
		"parseTracerouteHops", "parseUnewLines",
		"parseUrlcrazyLines", "parseWhoisReferral",
	} {
		RegisteredParsers[id] = true
	}
}

// AmassTwoStepArgv flow-lane do-step builder hai: pehle
// enum (bounded timeout caller lagata hai), phir subs
// -names readback. Dono invocation journal me alag row
// banti hain caller par; ek-builder recon.passiveUnion
// shape amass ke liye sach nahi tha (enum stdout par
// naam nahi deta). Gate: f1/f2 auto passive, f3
// approve:dns (-active), f4 approve:bruteforce -- bina
// per-run approve argv banta hi nahi, ran 0.
func AmassTwoStepArgv(flowID, target string, approvals map[string]bool) (enumArgv, subsArgv []string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, nil, fmt.Errorf("amass two-step: scope root target khaali, named missing-input")
	}
	switch {
	case strings.Contains(flowID, ".f1-"), strings.Contains(flowID, ".f2-"):
		enumArgv = []string{"enum", "-d", target}
	case strings.Contains(flowID, ".f3-"):
		if !approvals["dns"] {
			return nil, nil, fmt.Errorf("amass f3 active bina per-run approve:dns ran 0")
		}
		enumArgv = []string{"enum", "-d", target, "-active"}
	case strings.Contains(flowID, ".f4-"):
		if !approvals["bruteforce"] {
			return nil, nil, fmt.Errorf("amass f4 brute/alts bina per-run approve:bruteforce ran 0")
		}
		enumArgv = []string{"enum", "-d", target, "-brute", "-alts"}
	default:
		return nil, nil, fmt.Errorf("amass two-step: unknown flow %q named gap", flowID)
	}
	subsArgv = []string{"subs", "-d", target, "-names"}
	return enumArgv, subsArgv, nil
}

// AmassStaleDBFilter stale-DB guard hai: subs readback
// ke har naam ko scope root se bandho, bahar wala drop
// gin kar named karo. Purane run ke naam hunt 0 --
// drop gin-ti report/journal me jaati hai, chhupti nahi.
func AmassStaleDBFilter(names []string, root string) (kept []string, dropped int) {
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" {
			continue
		}
		if n != root && !strings.HasSuffix(n, "."+root) {
			dropped++
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		kept = append(kept, n)
	}
	return kept, dropped
}

// AmassEngineTimeoutDegraded engine timeout ko degraded
// named karta hai, count 0 -- timeout ko ran ya clean
// kabhi nahi bola jayega, shared engine kill bhi nahi.
func AmassEngineTimeoutDegraded(timedOut bool) (status string, count int) {
	if timedOut {
		return "degraded:amass-engine-timeout", 0
	}
	return "ok", 1
}

var tracerouteHopRe = regexp.MustCompile(`^\s*(\d+)\s+(?:(\S+)\s+\(([^)]+)\)|(\d+\.\d+\.\d+\.\d+)|(\*))`)

// parseTracerouteHops asal traceroute hop line shape
// padhta hai: hop number + host/ip ya * (no-reply).
// Trap band: degraded/connectivity-fail output se
// connectivity-disputed signal mint nahi hota, * wali
// line responder invent nahi karti -- woh sirf
// no-reply hop gin-ti hai. Header line record nahi.
func parseTracerouteHops(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range flowLines(raw) {
		m := tracerouteHopRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		hop := m[1]
		if m[5] == "*" {
			out = append(out, ParsedRecord{Kind: KindContext,
				Value:  "hop " + hop + " no-reply",
				Fields: map[string]string{"class": "traceroute-hop", "hop": hop, "reply": "none"}})
			continue
		}
		host := m[2]
		ip := m[3]
		if ip == "" {
			ip = m[4]
			host = ip
		}
		fields := map[string]string{"class": "traceroute-hop", "hop": hop, "reply": "yes"}
		if ip != "" && ip != host {
			fields["a"] = ip
		}
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host, Fields: fields})
	}
	return out
}

// parseUnewLines unew dedup-append output shape hai:
// canonical URL line hi record hai, duplicate dobara
// record nahi banta. Trap band: url.corpus generic
// sach ko corpus-known jaisa naya naam dekar specific
// precondition nahi banaya gaya -- class sirf
// unew-dedup hai, signal seed par waisa hi.
func parseUnewLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	for _, line := range flowLines(raw) {
		u := strings.TrimSpace(line)
		if u == "" || seen[u] {
			continue
		}
		if !strings.Contains(u, "://") && !strings.Contains(u, ".") {
			continue
		}
		seen[u] = true
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: truncate(u, 300),
			Host:   hostOf(u),
			Fields: map[string]string{"class": "unew-dedup"}})
	}
	return out
}

// parseUrlcrazyLines urlcrazy variant line shape hai:
// variant domain + (registered/unregistered/unknown
// jaisa status mile tabhi) -- status na mile to
// registered daava 0, sirf variant candidate. Trap
// band: input root domain par org.terms-known nahi
// chipkaya gaya, f2 list shape f1 resolving proof
// nahi banti.
func parseUrlcrazyLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	for _, line := range flowLines(raw) {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		variant := strings.ToLower(strings.TrimSuffix(fields[0], "."))
		if !hostRe.MatchString(variant) || seen[variant] {
			continue
		}
		seen[variant] = true
		recFields := map[string]string{"class": "urlcrazy-variant", "resolve": "unknown"}
		for _, w := range fields[1:] {
			lw := strings.ToLower(strings.Trim(w, "()[],"))
			if lw == "registered" || lw == "unregistered" || lw == "resolving" || lw == "no-resolve" {
				recFields["resolve"] = lw
			}
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: variant,
			Host: variant, Fields: recFields})
	}
	return out
}

// parseWhoisReferral whois referral shape hai: org mile
// tabhi org-terms record (parseWhoisLines wala sach),
// referral server alag field me. Trap band: apne hi
// output org.terms-known ko apna precondition bana kar
// specific ghoshit nahi kiya -- whois generic-only hi
// rehta hai. Org absent par org record invent 0.
func parseWhoisReferral(tool string, f ToolFlow, raw string) []ParsedRecord {
	referral := ""
	for _, line := range flowLines(raw) {
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		if (key == "referralserver" || key == "referral server" || key == "whois server") && val != "" {
			referral = val
		}
	}
	recs := parseWhoisLines(tool, f, raw)
	for i := range recs {
		if recs[i].Fields == nil {
			recs[i].Fields = map[string]string{}
		}
		if referral != "" {
			recs[i].Fields["referral"] = truncate(referral, 120)
		}
	}
	// Org record na bana ho to referral akela bhi
	// context record hai, org-terms daava bina.
	if referral != "" && len(recs) == 0 {
		recs = append(recs, ParsedRecord{Kind: KindContext,
			Value:  truncate(referral, 160),
			Fields: map[string]string{"class": "whois-referral"}})
	}
	return recs
}

// Next148GenericShape4Gate census gate sach hai: chaar
// naam generic set me hi hain jab tak producer-signal
// design chaaron hisse ke saath naam ko set se bahar
// na kare. Flip gin-ti yahan se kabhi nahi badlegi.
func Next148GenericShape4Gate() (genericOnly, specific int, names []string) {
	// NEXT167: jq specific hua, census ab 7/145;
	// shape-4 naam generic hi hain.
	return 7, 145, []string{"traceroute", "unew", "urlcrazy", "whois"}
}

// Next148QuotaFloorBytes Charan A floor hai: 697 MiB
// exact bytes, MB wala roop nahi.
func Next148QuotaFloorBytes() int64 {
	return int64(697) * 1024 * 1024
}

// Next148HopCount report gin-ti sahayak hai.
func Next148HopCount(recs []ParsedRecord) int {
	n := 0
	for _, r := range recs {
		if _, err := strconv.Atoi(r.Fields["hop"]); err == nil {
			n++
		}
	}
	return n
}
