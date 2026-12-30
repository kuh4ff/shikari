package tools

// NEXT149 bucket/org + passive naam-wala host + SMTP +
// cdncheck production hisse (30 Dec 2026 IST). Sach seema:
// asal-domain/egress faisla user-input (NEXT153 faisla 2,
// execution NEXT154), per-run approve mila nahi, asal
// cloud egress 0 -- isliye passive 9 / cloud-enum distinct
// ran daava 0, named-baki hi band hota hai. Jo asal journal
// +parse se band hua: dnsx twin zone resolve (+1, external
// 67 -> 68), cdncheck verdict asal JSONL shape, swaks f1
// EHLO typed record (NEXT147 overlap +0), s3scanner custom
// endpoint probe (config endpoint hai par 3.1.1 RootCAs bug
// se lab run band nahi, +0 named). s3enum UDP-only hai aur
// is sandbox me UDP reply EPERM hai -- stdout 0 timeout
// degraded named, distinct +0 (NEXT138 ran ke andar).

import (
	"regexp"
	"sort"
	"strings"
)

func init() {
	for _, id := range []string{
		"parseCdncheckVerdict", "parseSwaksFlow",
	} {
		RegisteredParsers[id] = true
	}
}

// BucketImpossible naam se woh sach hai jo lab me
// imaandaari se nahi banta. Endpoint probe saboot:
// s3scanner 3.1.1 --help me endpoint flag nahi, par
// -provider custom + config.yml providers.custom.
// endpoint_format asal override hai; lab http/https dono
// par binary "unable to add custom RootCAs HTTPClient"
// rc1 deta hai, isliye lab verdict teeno band nahi hue.
// cloud-enum binary absent (apt method), argv template me
// endpoint flag nahi, keyword third-party lease uncovered.
var BucketImpossible = []string{
	"s3scanner lab S3 verdict: custom endpoint config hai par 3.1.1 RootCAs bug se run rc1, public-list/403/404 verdict band nahi, distinct +0",
	"cloud-enum lab keyword: binary absent, endpoint flag template me nahi, keyword lease uncovered, asal cloud par lab keyword bhejna mana, distinct +0",
	"s3enum stdout candidate is sandbox me: UDP-only tool, UDP reply EPERM, timeout degraded named, distinct +0 (NEXT138 ran andar)",
}

// Next149EndpointFlagProbe help/config text me endpoint
// override ka saboot dhoondta hai. Sirf "endpoint" shabd
// kaafi nahi -- flag/config key shape chahiye, warna
// prose se +1 mint ho jayega.
func Next149EndpointFlagProbe(help string) bool {
	low := strings.ToLower(help)
	for _, marker := range []string{
		"-endpoint", "--endpoint", "endpoint_format",
		"endpoint-url", "endpoint_url",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

var orgTermRe = regexp.MustCompile(`[a-z0-9]+`)

// Next149OrgTerms whois org-terms record se s3enum
// wordlist terms banata hai. Org record na ho to terms
// khaali + starved named -- jhootha wordlist invent 0.
// Generic shabd (org/lab/seeded/inc/ltd) term nahi bante,
// pehla asal term hi chain ka saboot hai (twin).
func Next149OrgTerms(records []ParsedRecord) (terms []string, status string) {
	skip := map[string]bool{
		"org": true, "lab": true, "seeded": true,
		"inc": true, "ltd": true, "llc": true,
		"the": true, "and": true,
	}
	seen := map[string]bool{}
	for _, r := range records {
		if r.Fields["class"] != "org-terms" {
			continue
		}
		for _, tok := range orgTermRe.FindAllString(
			strings.ToLower(r.Value), -1) {
			if len(tok) < 3 || skip[tok] || seen[tok] {
				continue
			}
			seen[tok] = true
			terms = append(terms, tok)
		}
	}
	if len(terms) == 0 {
		return nil, "starved:org-terms-absent"
	}
	sort.Strings(terms)
	return terms, "ok"
}

// parseCdncheckVerdict asal cdncheck 1.4.0 JSONL shape
// padhta hai (30 Dec lab capture): {"input":"cdn.twin.lab",
// "ip":"","waf":true,"waf_name":"amazon"} -- host/cdn/cloud
// purana guess shape bhi sahayak hai par asal field
// input + *_name hain. parseDNSRecords ye verdict field
// gira deta tha. Clean host par cdncheck kuch emit hi
// nahi karta (rc0 khaali) -- woh record yahan invent nahi
// hota, Next149CdncheckCleanNegative journal ke saath
// counted negative bandhta hai.
func parseCdncheckVerdict(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, m := range jsonObjects(raw) {
		host := strings.ToLower(jstr(m,
			"input", "host", "hostname", "domain", "name"))
		if host == "" {
			continue
		}
		fields := map[string]string{"class": "cdncheck-verdict"}
		provider := ""
		for _, pair := range [][2]string{
			{"cdn", "cdn_name"}, {"waf", "waf_name"},
			{"cloud", "cloud_name"},
		} {
			name := jstr(m, pair[1])
			if name == "" {
				// Purana guess shape: {"cdn":"cloudflare"}
				if v, ok := m[pair[0]].(string); ok {
					name = v
				}
			}
			if name != "" {
				fields[pair[0]] = strings.ToLower(name)
				if provider == "" {
					provider = strings.ToLower(name)
				}
			}
		}
		if ip := jstr(m, "ip"); ip != "" {
			fields["a"] = ip
		}
		for _, k := range []string{"a", "aaaa", "cname"} {
			if vals := jlist(m, k); len(vals) > 0 {
				fields[k] = strings.Join(vals, ",")
			}
		}
		if provider != "" {
			fields["provider"] = provider
			fields["verdict"] = "provider-match"
		} else {
			fields["verdict"] = "clean-negative"
		}
		out = append(out, ParsedRecord{
			Kind: KindHost, Value: host, Host: host,
			Fields: fields,
		})
	}
	return out
}

// Next149CdncheckCleanNegative khaali rc0 output ko
// counted clean-negative record bandhta hai -- sirf tab
// jab journal me asal run (rc0) sabit ho. Bina journal
// saboot ke ye fake-clean hoga, isliye caller ko ran
// sach dena padta hai; ran=false par record 0.
func Next149CdncheckCleanNegative(host string, ran bool, raw string) []ParsedRecord {
	host = strings.ToLower(strings.TrimSpace(host))
	if !ran || host == "" || strings.TrimSpace(raw) != "" {
		return nil
	}
	return []ParsedRecord{{
		Kind: KindHost, Value: host, Host: host,
		Fields: map[string]string{
			"class":   "cdncheck-verdict",
			"verdict": "clean-negative",
		},
	}}
}

// parseSwaksFlow swaks transcript ka typed record hai:
// banner host, starttls true/false, auth advertised.
// Batch05 parseSwaksRecords candidate/context deta tha par
// flow seed generic parseCandidateRows par tha -- banner
// host + starttls field gir jate the. Non-SMTP transcript
// (220 banner hi nahi) par record 0, degraded upstream.
func parseSwaksFlow(tool string, f ToolFlow, raw string) []ParsedRecord {
	bannerHost, startTLS, ehlo := "", false, false
	var auth []string
	for _, line := range flowLines(raw) {
		l := strings.TrimSpace(line)
		l = strings.TrimSpace(strings.TrimPrefix(
			strings.TrimPrefix(l, "<-"), "->"))
		upper := strings.ToUpper(l)
		switch {
		case strings.HasPrefix(l, "220 "):
			parts := strings.Fields(l)
			if len(parts) > 1 {
				bannerHost = strings.ToLower(parts[1])
			}
		case strings.HasPrefix(l, "250"):
			ehlo = true
			if strings.Contains(upper, "STARTTLS") {
				startTLS = true
			}
			if strings.HasPrefix(upper, "250-AUTH") ||
				strings.HasPrefix(upper, "250 AUTH") {
				auth = append(auth, strings.Fields(l[8:])...)
			}
		}
	}
	if bannerHost == "" || !ehlo {
		return nil
	}
	st := "false"
	if startTLS {
		st = "true"
	}
	return []ParsedRecord{{
		Kind: KindContext, Value: "smtp " + bannerHost,
		Host: bannerHost,
		Fields: map[string]string{
			"class": "smtp-banner", "banner_host": bannerHost,
			"starttls": st, "auth": strings.Join(auth, ","),
		},
	}}
}

// Next149ScopeFilter passive parser records ko scope root
// se bandhta hai: in-scope host/endpoint hi bachta hai,
// out-of-scope + noise girta hai, email-count context
// (counted, stored 0) bachta hai. Parser proof ko ran
// proof nahi banata -- sirf scope sach hai.
func Next149ScopeFilter(records []ParsedRecord, root string) []ParsedRecord {
	root = strings.ToLower(strings.TrimSuffix(
		strings.TrimSpace(root), "."))
	var out []ParsedRecord
	for _, r := range records {
		if r.Fields["class"] == "email-count" {
			out = append(out, r)
			continue
		}
		host := strings.ToLower(r.Host)
		if host == "" {
			host = strings.ToLower(r.Value)
		}
		if host == root || strings.HasSuffix(host, "."+root) {
			out = append(out, r)
		}
	}
	return out
}

// Next149PassiveLabNameStatus lab-naam charan ka sach:
// asal record bina degraded/empty named, fake-clean 0,
// distinct +0. Rate-cap bina wale tool lease sach ke
// saath named hain, lease trap todkar chalana mana.
func Next149PassiveLabNameStatus(tool string, records int) string {
	if records > 0 {
		return "record"
	}
	switch tool {
	case "subfinder", "urlfinder":
		return "degraded:passive-lab-name-empty rate-capped -rl 5"
	case "assetfinder", "waybackurls", "paramspider",
		"theharvester", "urlcrazy", "sigsubs", "amass":
		return "named:passive-egress-lease-sach distinct +0"
	default:
		return "named:passive-lab-name distinct +0"
	}
}

// Next149DistinctLedger is wave ka distinct hisaab naam
// se hai, dedup pehle: external 67 (NEXT148 band) ->
// recount 67 -> naya 68, sirf dnsx +1 journal+parse par.
// Overlap sab +0: s3enum/cdncheck/whois NEXT138 ran andar,
// swaks NEXT147 ran, amass NEXT148 shape overlap,
// urlcrazy signal+generic+lease ek hi naam. s3scanner/
// cloud-enum endpoint shart band nahi, passive 9 asal
// record 0 -- har ek +0 named.
func Next149DistinctLedger() (before, recount, after int, delta map[string]int) {
	delta = map[string]int{
		"dnsx": 1, "s3enum": 0, "cdncheck": 0, "whois": 0,
		"swaks": 0, "amass": 0, "urlcrazy": 0,
		"s3scanner": 0, "cloud-enum": 0, "subfinder": 0,
		"assetfinder": 0, "sigsubs": 0, "waybackurls": 0,
		"urlfinder": 0, "paramspider": 0,
		"theharvester": 0,
	}
	return 67, 67, 68, delta
}
