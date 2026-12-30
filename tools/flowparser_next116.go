package tools

// NEXT116 P2 dedicated flow parsers (28 Dec 2026).
//
// Generic-only 19 ke P2 aath (waybackurls, urlfinder,
// massdns, cewl, assetfinder, findomain, sigsubs, subEX)
// family-generic parser par the: class/source/status kho
// jata tha, cewl word line ka record hi nahi banta tha,
// related-root host bridge me bina naam girta tha, scrape
// block empty jaisa dikhta tha. Seed signal producer proof
// ke saath badla hai (yield.thin / endpoint.param:any /
// host.candidate:permutation / scope.multi-root /
// key:findomain-sources env-presence se).
//
// Named seema: waybackurls/urlfinder/massdns/cewl binary
// bin/ me absent hai -- output shape fixture upstream/
// pipeline shape par hai, live verify nahi. Shape na mile
// to no-records, invent kabhi nahi, clean claim kabhi nahi.
// Candidate candidate hi rehta hai, confirmed kabhi nahi.

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func init() {
	for _, id := range []string{
		"parseArchiveURLLines", "parseMassdns", "parseCewlWords",
		"parseAssetfinderLines", "parseFindomainLines",
		"parseSigsubsLines", "parseSubEXLines",
	} {
		RegisteredParsers[id] = true
	}
}

var archiveSensitiveExt = []string{
	".bak", ".old", ".zip", ".sql", ".env", ".config",
	".tar", ".gz", ".backup", ".swp", ".orig",
}

// parseArchiveURLLines: waybackurls + urlfinder shared
// archive parser. Pehle parseURLLines har URL ek jaisa
// Endpoint banata tha -- param/js/backup/plain farak aur
// source provenance dono kho jate the. Class priority:
// sensitive extension > js > param > plain. Archived-
// sensitive sirf validation-queue candidate hai, live
// proof nahi.
func parseArchiveURLLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), ".,;")
		if u == "" || seen[u] {
			return
		}
		pu, err := url.Parse(u)
		if err != nil || pu.Hostname() == "" {
			return
		}
		seen[u] = true
		lp := strings.ToLower(pu.Path)
		class := "archived-plain"
		switch {
		case hasAnySuffix(lp, archiveSensitiveExt):
			class = "archived-sensitive"
		case strings.HasSuffix(lp, ".js"):
			class = "archived-js"
		case len(pu.Query()) > 0:
			class = "archived-param"
		}
		out = append(out, ParsedRecord{Kind: KindEndpoint, Value: u,
			Host: hostOf(u),
			Fields: map[string]string{
				"class": class, "source": tool,
			}})
	}
	for _, u := range jsonStringArray(raw) {
		for _, x := range flowURLRe.FindAllString(u, -1) {
			add(x)
		}
	}
	for _, l := range flowLines(raw) {
		for _, u := range flowURLRe.FindAllString(l, -1) {
			add(u)
		}
	}
	return out
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

// parseMassdns: massdns -o J nested data.answers/status
// aur -o S simple line, dono. Pehle parseDNSRecords JSON
// nested answers kho deta tha aur simple line par TTL+IN
// maangta tha. NXDOMAIN+CNAME dangling-cname class hai
// (bridge dns.cname-dangling mint karega, takeover
// candidate -- confirmed kabhi nahi). Binary absent hai,
// live shape verify nahi -- shape drift no-records hoga.
func parseMassdns(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range flowLines(raw) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			var r struct {
				Name   string `json:"name"`
				Status string `json:"status"`
				Data   struct {
					Answers []struct {
						Name string `json:"name"`
						Type string `json:"type"`
						Data string `json:"data"`
					} `json:"answers"`
				} `json:"data"`
			}
			if json.Unmarshal([]byte(line), &r) != nil {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
			if host == "" || !hostRe.MatchString(host) {
				continue
			}
			for _, a := range r.Data.Answers {
				val := strings.TrimSuffix(strings.TrimSpace(a.Data), ".")
				if val == "" {
					continue
				}
				fields := map[string]string{
					"source": "massdns", "status": strings.ToUpper(r.Status),
					"type": strings.ToUpper(a.Type),
				}
				switch strings.ToUpper(a.Type) {
				case "A", "AAAA":
					if net.ParseIP(val) == nil {
						continue
					}
					fields["a"] = val
					fields["class"] = "resolved"
				case "CNAME":
					fields["cname"] = strings.ToLower(val)
					if strings.EqualFold(r.Status, "NXDOMAIN") {
						fields["class"] = "dangling-cname"
					} else {
						fields["class"] = "cname"
					}
				default:
					fields["value"] = val
					fields["class"] = "dns-record"
				}
				out = append(out, ParsedRecord{Kind: KindHost,
					Value: host, Host: host, Fields: fields})
			}
			continue
		}
		// -o S simple: "host. A 1.2.3.4" / "host CNAME target."
		// aur classic "host. 300 IN A 1.2.3.4" dono.
		if m := dnsRecordRe.FindStringSubmatch(line); m != nil {
			host := strings.ToLower(strings.TrimSuffix(m[1], "."))
			val := strings.TrimSuffix(strings.TrimSpace(m[3]), ".")
			fields := map[string]string{
				"source": "massdns", "type": strings.ToUpper(m[2]),
			}
			switch strings.ToUpper(m[2]) {
			case "A", "AAAA":
				fields["a"] = val
				fields["class"] = "resolved"
			case "CNAME":
				fields["cname"] = strings.ToLower(val)
				fields["class"] = "cname"
			default:
				fields["value"] = val
				fields["class"] = "dns-record"
			}
			out = append(out, ParsedRecord{Kind: KindHost,
				Value: host, Host: host, Fields: fields})
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 3 {
			host := strings.ToLower(strings.TrimSuffix(parts[0], "."))
			typ := strings.ToUpper(parts[1])
			val := strings.TrimSuffix(parts[2], ".")
			if hostRe.MatchString(host) &&
				(typ == "A" || typ == "AAAA" || typ == "CNAME") {
				fields := map[string]string{
					"source": "massdns", "type": typ,
				}
				if typ == "CNAME" {
					fields["cname"] = strings.ToLower(val)
					fields["class"] = "cname"
				} else {
					if net.ParseIP(val) == nil {
						continue
					}
					fields["a"] = val
					fields["class"] = "resolved"
				}
				out = append(out, ParsedRecord{Kind: KindHost,
					Value: host, Host: host, Fields: fields})
			}
		}
	}
	return out
}

var cewlWordRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)

// parseCewlWords: cewl wordlist output ka ek summary
// record. Pehle parseCandidateRows asset-store consumer
// par plain word line ka record hi nahi banata tha --
// wordlist seed parser se ~0 record. Shabd khud artifact
// file me rehte hain (cewl -w); record count/min/max-len
// rakhta hai taaki bridge ek wordlist.target-derived
// mint kare, har shabd par consumer job na bane.
// Email-shaped line drop hai (f3 person-osint manual
// privacy waisa hi).
func parseCewlWords(tool string, f ToolFlow, raw string) []ParsedRecord {
	count, minLen, maxLen := 0, 0, 0
	seen := map[string]bool{}
	for _, l := range flowLines(raw) {
		w := strings.ToLower(strings.TrimSpace(l))
		if strings.Contains(w, "@") || !cewlWordRe.MatchString(w) || seen[w] {
			continue
		}
		seen[w] = true
		count++
		if minLen == 0 || len(w) < minLen {
			minLen = len(w)
		}
		if len(w) > maxLen {
			maxLen = len(w)
		}
	}
	if count == 0 {
		return nil
	}
	return []ParsedRecord{{Kind: KindContext,
		Value: "target-wordlist:" + strconv.Itoa(count),
		Fields: map[string]string{
			"class": "target-wordlist", "source": "cewl",
			"count":   strconv.Itoa(count),
			"min_len": strconv.Itoa(minLen),
			"max_len": strconv.Itoa(maxLen),
		}}}
}

// parseHostLinesClass: P2 host-line tools ka shared
// dedicated roop -- class+source provenance ke saath,
// banner/error line host nahi banti. Har tool ka apna
// parser id hai taaki pairing sach rahe.
func parseHostLinesClass(raw, class, source string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	for _, l := range flowLines(raw) {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(l), "."))
		if strings.Contains(h, " ") || strings.Contains(h, "@") {
			continue
		}
		if !hostRe.MatchString(h) && !ipRe.MatchString(h) {
			continue
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, ParsedRecord{Kind: KindHost, Value: h, Host: h,
			Fields: map[string]string{"class": class, "source": source}})
	}
	return out
}

// parseAssetfinderLines: f1 --subs-only, f2 bina flag
// related roots bhi laata hai. Parser root nahi jaanta,
// isliye class assetfinder-host hai; related vs in-scope
// farak bridge scope check se karta hai (related-root
// scope-decision queue, host.candidate kabhi nahi).
func parseAssetfinderLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	return parseHostLinesClass(raw, "assetfinder-host", "assetfinder")
}

// parseFindomainLines: -q output me fatal/not-found line
// phir bhi print hoti hai (pipelines note) -- wo host
// nahi banti, discovery normaliseEnumName wala hi sach.
func parseFindomainLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	return parseHostLinesClass(raw, "findomain-host", "findomain")
}

// parseSigsubsLines: -silent host line hi hai, source tag
// output me hai hi nahi -- class job-level provenance hai,
// parser source invent nahi karta. Banner/[INF] drop hai.
func parseSigsubsLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	return parseHostLinesClass(raw, "sigsubs-host", "sigsubs")
}

var subEXBlockRe = regexp.MustCompile(
	`(?i)captcha|blocked|rate.?limit|too many requests|\b429\b|access denied|unusual traffic`)

// parseSubEXLines: search-engine scrape host class ke
// saath; block shape scrape-blocked Context record hai
// -- empty != clean, degraded naam ke saath (bridge
// scrape.blocked mint karega).
func parseSubEXLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	out := parseHostLinesClass(raw, "search-engine-host", "subEX")
	if len(out) == 0 && subEXBlockRe.MatchString(raw) {
		return []ParsedRecord{{Kind: KindContext,
			Value: "scrape-blocked",
			Fields: map[string]string{
				"class": "scrape-blocked", "source": "subEX",
			}}}
	}
	return out
}
