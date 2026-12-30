package tools

// NEXT119 P3/P4 dedicated flow parsers (28 Dec 2026).
//
// Generic-only 11 ke teen (uncover, ncat, theharvester)
// family-generic parser par the: uncover JSON ip/port/
// source kho jata tha (bridge host.resolved/port.open mint
// hi nahi kar pata tha), ncat banner line record hi nahi
// banti thi (empty aur no-banner ek jaise), theharvester
// host:ip ka ip girta tha aur email-count record banta hi
// nahi tha. Seed signal producer proof ke saath badla hai
// (key:uncover engine-key presence se, port.login-service
// service row se, yield.thin seed-payload se).
//
// Named seema: teeno binary bin/ me absent hai -- output
// shape repo ke purane contract parser (uncover-jsonl
// host/ip/port/source, theharvester-json hosts host:ip +
// emails) aur banner line shape par hai, live verify nahi.
// Shape na mile to no-records, invent kabhi nahi, clean
// claim kabhi nahi. urlcrazy/whois shape sabit nahi isliye
// named generic final (parser guess nahi banaya).

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

func init() {
	for _, id := range []string{
		"parseUncoverJSON", "parseBannerLine", "parseHarvesterJSON",
	} {
		RegisteredParsers[id] = true
	}
}

// parseUncoverJSON: uncover -json JSONL (host/ip/port/
// source, contract parser uncover-jsonl wala hi shape).
// Pehle parseHostLines sirf host rakhta tha -- ip/port/
// engine gir jata tha, bridge host.resolved (a field) aur
// port.open mint kar hi nahi pata tha. Plain host line
// (-silent bina -json) bhi host record hai, ip/port
// invent nahi hota.
func parseUncoverJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	add := func(host string, fields map[string]string) {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || (!hostRe.MatchString(host) && !ipRe.MatchString(host)) {
			return
		}
		key := host + "|" + fields["port"] + "|" + fields["a"]
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ParsedRecord{Kind: KindHost, Value: host, Host: host,
			Fields: fields})
	}
	for _, m := range jsonObjects(raw) {
		host := jstr(m, "host", "hostname")
		if host == "" {
			host = hostOf(jstr(m, "url"))
		}
		ip := jstr(m, "ip")
		if host == "" {
			host = ip
		}
		fields := map[string]string{"class": "uncover-host"}
		if src := jstr(m, "source"); src != "" {
			fields["source"] = src
		} else {
			fields["source"] = "uncover"
		}
		if ip != "" && net.ParseIP(ip) != nil && ip != host {
			fields["a"] = ip
		}
		if p := jsonPort(m, "port"); p != "" {
			fields["port"] = p
		}
		if svc := jstr(m, "service"); svc != "" {
			fields["service"] = svc
		}
		add(host, fields)
	}
	if len(out) == 0 {
		for _, l := range flowLines(raw) {
			if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") {
				continue
			}
			add(l, map[string]string{
				"class": "uncover-host", "source": "uncover",
			})
		}
	}
	return out
}

// jsonPort reads a port field that may be a JSON number or
// a string; out-of-range is dropped, never guessed.
func jsonPort(m map[string]any, key string) string {
	var n int
	switch v := m[key].(type) {
	case float64:
		n = int(v)
	case string:
		n, _ = strconv.Atoi(strings.TrimSpace(v))
	}
	if n < 1 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}

var (
	// SSH-2.0-OpenSSH_9.6 / SSH-2.0-dropbear_2022.83
	sshBannerRe = regexp.MustCompile(`^SSH-[0-9.]+-([A-Za-z][A-Za-z0-9]*)[_/ ]?([0-9][0-9A-Za-z.]*)?`)
	// 220 (vsFTPd 3.0.5) / 220 ProFTPD 1.3.8 Server
	ftpBannerRe = regexp.MustCompile(`^220[ -].*?\b(vsFTPd|ProFTPD|Pure-FTPd|FileZilla)\b[ /]?([0-9][0-9A-Za-z.]*)?`)
)

// parseBannerLine: ncat --recv-only banner grab. Pehle
// parseCandidateRows evidence consumer par banner line
// (URL/host shape nahi) record hi nahi banata tha --
// banner gir jata tha. Ab ek service-banner Context
// record hai; product/version sirf jaane-pehchane banner
// shape se niklta hai, warna sirf banner text, version
// invent kabhi nahi. Bridge product+version par
// tech.version-known mint karega (exploitdb consumer).
func parseBannerLine(tool string, f ToolFlow, raw string) []ParsedRecord {
	for _, l := range flowLines(raw) {
		banner := strings.TrimSpace(l)
		if banner == "" {
			continue
		}
		fields := map[string]string{
			"class": "service-banner", "source": "ncat",
		}
		if m := sshBannerRe.FindStringSubmatch(banner); m != nil {
			fields["product"] = m[1]
			if m[2] != "" {
				fields["version"] = m[2]
			}
			fields["service"] = "ssh"
		} else if m := ftpBannerRe.FindStringSubmatch(banner); m != nil {
			fields["product"] = m[1]
			if m[2] != "" {
				fields["version"] = m[2]
			}
			fields["service"] = "ftp"
		}
		return []ParsedRecord{{Kind: KindContext,
			Value: truncate(banner, 200), Fields: fields}}
	}
	return nil
}

// parseHarvesterJSON: theHarvester -f JSON (hosts host:ip,
// emails list; contract parser theharvester-json wala hi
// shape, argv -b crtsh isliye source crtsh sach hai).
// Pehle parseHostLines ip suffix kho deta tha aur email
// count ka record banta hi nahi tha. Emails counted hai,
// stored kabhi nahi -- sirf count Context record.
func parseHarvesterJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	addHost := func(e string) {
		e = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(e, ".")))
		host, ip := e, ""
		if i := strings.LastIndex(e, ":"); i > 0 &&
			net.ParseIP(e[i+1:]) != nil {
			host, ip = e[:i], e[i+1:]
		}
		if host == "" || seen[host] ||
			(!hostRe.MatchString(host) && !ipRe.MatchString(host)) {
			return
		}
		seen[host] = true
		fields := map[string]string{
			"class": "harvester-host", "source": "crtsh",
		}
		if ip != "" && ip != host {
			fields["a"] = ip
		}
		out = append(out, ParsedRecord{Kind: KindHost,
			Value: host, Host: host, Fields: fields})
	}
	for _, m := range jsonObjects(raw) {
		for _, h := range jlistAny(m, "hosts", "hostnames", "subdomains") {
			addHost(h)
		}
		if emails := jlist(m, "emails"); len(emails) > 0 {
			out = append(out, ParsedRecord{Kind: KindContext,
				Value: "email-count:" + strconv.Itoa(len(emails)),
				Fields: map[string]string{
					"class": "email-count", "source": "theharvester",
					"count": strconv.Itoa(len(emails)),
				}})
		}
	}
	if len(out) == 0 {
		// Stdout fallback: bare host lines (contract parser
		// wala hi sach), ip invent nahi.
		for _, l := range flowLines(raw) {
			if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") ||
				strings.Contains(l, "@") || strings.Contains(l, " ") {
				continue
			}
			addHost(l)
		}
	}
	return out
}
