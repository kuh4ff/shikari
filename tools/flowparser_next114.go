package tools

// NEXT114 P1 dedicated flow parsers (28 Dec 2026).
//
// Generic-only 24 ke P1 paanch (getJS, cloudlist, corsy,
// feroxbuster, s3enum) seed flow me family-generic parser
// par the: class/status/provider/bucket signal raste me
// kho jata tha, bridge mint hi nahi kar pata tha. Ye file
// har ek ka dedicated parser hai; seed signal producer
// proof ke saath badla hai (surface.spa / key:cloud-provider
// / surface.api / tech.known+yield.thin / org.terms-known
// whois se). Candidate candidate hi rehta hai -- confirmed
// claim kabhi nahi, benign control consumer ka kaam hai.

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
		"parseGetJSLines", "parseCloudlistJSONL", "parseCorsyJSON",
		"parseFeroxJSONL", "parseS3EnumLines", "parseWhoisLines",
	} {
		RegisteredParsers[id] = true
	}
}

// parseGetJSLines: getJS output JS URL lines hai. Sirf .js
// path wala URL record banta hai (query chalega); .css/inline
// marker endpoint nahi banta -- pehle parseURLLines sab ko
// endpoint bana deta tha, js.bundle signal ganda hota tha.
func parseGetJSLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, l := range flowLines(raw) {
		for _, u := range flowURLRe.FindAllString(l, -1) {
			u = strings.TrimRight(u, ".,;")
			pu, err := url.Parse(u)
			if err != nil || !strings.HasSuffix(strings.ToLower(pu.Path), ".js") {
				continue
			}
			out = append(out, ParsedRecord{Kind: KindEndpoint, Value: u,
				Host:   hostOf(u),
				Fields: map[string]string{"class": "js-bundle"}})
		}
	}
	return out
}

// parseCloudlistJSONL: cloudlist -json JSONL (batch11 shape:
// provider/service/dns_name/public_ipv4/public). Bucket-shaped
// dns_name cloud-bucket-candidate hai (bridge cloud.bucket-
// candidate mint karega, s3scanner trigger); baaki asset
// context. Private/loopback IP drop hai -- batch11 comment
// ka daava tha, code me nahi tha; yahan sach hai.
func parseCloudlistJSONL(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range flowLines(raw) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r struct {
			Provider   string `json:"provider"`
			Service    string `json:"service"`
			DNSName    string `json:"dns_name"`
			PublicIPv4 string `json:"public_ipv4"`
			Public     bool   `json:"public"`
		}
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		val := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.DNSName), "."))
		if val == "" {
			val = strings.TrimSpace(r.PublicIPv4)
		}
		if val == "" {
			continue
		}
		if ip := net.ParseIP(val); ip != nil &&
			(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			continue
		}
		fields := map[string]string{
			"provider": r.Provider, "service": r.Service,
			"public": strconv.FormatBool(r.Public),
		}
		if isBucketShapedHost(val) {
			fields["class"] = "cloud-bucket-candidate"
			out = append(out, ParsedRecord{Kind: KindCandidate,
				Value: val, Fields: fields})
		} else {
			fields["class"] = "cloud-asset"
			out = append(out, ParsedRecord{Kind: KindContext,
				Value: val, Host: val, Fields: fields})
		}
	}
	return out
}

// isBucketShapedHost: S3/GCS/Azure bucket endpoint host shape.
// Bare bucket naam yahan nahi aata (wo s3enum ka kaam hai).
func isBucketShapedHost(h string) bool {
	for _, suf := range []string{
		".s3.amazonaws.com", ".s3-website", "storage.googleapis.com",
		".blob.core.windows.net", ".s3.", ".digitaloceanspaces.com",
	} {
		if strings.Contains(h, suf) {
			return true
		}
	}
	return false
}

// parseCorsyJSON: corsy JSON document {url: {class,
// description}} (upstream shape; NEXT137 live lab shape:
// clean target par {} document, stdout banner ke saath
// concatenated aata hai -- pehla JSON document nikaal kar
// padhta hai, banner par record 0 nahi girta). Shape-proven
// clean document = ek counted negative record; shape drift
// = no-records, kabhi fake clean nahi.
// Reflected/null-origin class high, wildcard low -- benign
// wildcard reflected ke barabar candidate nahi banta.
func parseCorsyJSON(tool string, f ToolFlow, raw string) []ParsedRecord {
	trim := strings.TrimSpace(raw)
	// NEXT137 live shape: clean target par corsy JSON file
	// likhta hi nahi, stdout par banner + ye line aati hai.
	// Yahi counted negative hai; line na ho to clean daava 0.
	if strings.Contains(trim, "No misconfigurations found") &&
		!strings.Contains(trim, `"class"`) {
		return []ParsedRecord{{Kind: "negative",
			Value:  "corsy: No misconfigurations found",
			Fields: map[string]string{"verdict": "clean-stdout"}}}
	}
	var doc any
	if json.Unmarshal([]byte(trim), &doc) != nil {
		// Mixed raw (banner + JSON file): pehle { se aakhri }
		// tak ka document try karo, phir bhi na mile to nil.
		i, j := strings.Index(trim, "{"), strings.LastIndex(trim, "}")
		if i < 0 || j <= i ||
			json.Unmarshal([]byte(trim[i:j+1]), &doc) != nil {
			return nil
		}
	}
	if _, isDoc := doc.(map[string]any); !isDoc {
		if _, isArr := doc.([]any); !isArr {
			return nil
		}
	}
	var out []ParsedRecord
	var walk func(v any, parentKey string)
	walk = func(v any, parentKey string) {
		switch x := v.(type) {
		case map[string]any:
			class, _ := x["class"].(string)
			u, _ := x["url"].(string)
			if u == "" && (strings.HasPrefix(parentKey, "http://") ||
				strings.HasPrefix(parentKey, "https://")) {
				u = parentKey
			}
			if class != "" && u != "" {
				sev := "medium"
				low := strings.ToLower(class)
				switch {
				case strings.Contains(low, "reflect") ||
					strings.Contains(low, "null origin"):
					sev = "high"
				case strings.Contains(low, "wildcard value"):
					sev = "low"
				}
				cred := "unknown"
				if c, ok := x["credentials"].(bool); ok {
					cred = strconv.FormatBool(c)
				}
				desc, _ := x["description"].(string)
				out = append(out, ParsedRecord{
					Kind: "candidate:cors", Value: u, Host: hostOf(u),
					Fields: map[string]string{
						"class": class, "severity": sev,
						"credentials": cred,
						"description": truncate(desc, 160),
					}})
				return
			}
			for k, vv := range x {
				walk(vv, k)
			}
		case []any:
			for _, vv := range x {
				walk(vv, parentKey)
			}
		}
	}
	walk(doc, "")
	if len(out) == 0 {
		// Shape-proven clean document ({} ya bina class wala
		// doc): counted negative, safe daava nahi.
		return []ParsedRecord{{Kind: "negative",
			Value:  "corsy: no CORS misconfiguration class in document",
			Fields: map[string]string{"verdict": "clean-document"}}}
	}
	return out
}

// parseFeroxJSONL: feroxbuster --json JSONL, type=response
// row hi candidate hai. Status class alag hai: 200-class
// exposed, 401/403 auth-wall, 3xx redirect -- pehle
// parseCandidateRows status/size/depth sab kho deta tha.
func parseFeroxJSONL(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range flowLines(raw) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["type"] != "response" {
			continue
		}
		u, _ := m["url"].(string)
		if u == "" {
			continue
		}
		status := 0
		if s, ok := m["status"].(float64); ok {
			status = int(s)
		}
		class := "other"
		switch {
		case status >= 200 && status < 300:
			class = "exposed"
		case status == 401 || status == 403:
			class = "auth-wall"
		case status >= 300 && status < 400:
			class = "redirect"
		}
		fields := map[string]string{
			"class": class, "status": strconv.Itoa(status),
		}
		if cl, ok := m["content_length"].(float64); ok {
			fields["content_length"] = strconv.Itoa(int(cl))
		}
		if d, ok := m["depth"].(float64); ok {
			fields["depth"] = strconv.Itoa(int(d))
		}
		out = append(out, ParsedRecord{
			Kind: "candidate:exposed-path", Value: u, Host: hostOf(u),
			Fields: fields})
	}
	return out
}

var s3BucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// parseS3EnumLines: s3enum bare bucket naam lines (DNS
// existence only, public-read nahi -- wo s3scanner ka kaam).
// Bucket host nahi hai: Host khaali rehta hai taaki bridge
// scope check me na gire aur host.candidate jhooth na bane;
// class par bridge cloud.bucket-candidate mint karta hai.
func parseS3EnumLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	var out []ParsedRecord
	for _, line := range flowLines(raw) {
		b := strings.ToLower(strings.TrimSpace(line))
		if !s3BucketNameRe.MatchString(b) || strings.Contains(b, "..") {
			continue
		}
		out = append(out, ParsedRecord{Kind: KindCandidate, Value: b,
			Fields: map[string]string{
				"class":     "s3-bucket-candidate",
				"existence": "dns-only",
			}})
	}
	return out
}

// parseWhoisLines: whois org field hi org.terms-known ka
// producer hai (s3enum wordlist org terms se banta hai).
// Org na mile to purana host-lines roop waisa hi -- record
// invent nahi hota. Whois khud generic-only hi rehta hai
// (signal scope.root), producer banna uska specific kaam hai
// par census signal uska apna nahi badla.
func parseWhoisLines(tool string, f ToolFlow, raw string) []ParsedRecord {
	org, registrar, expiry := "", "", ""
	for _, line := range flowLines(raw) {
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		if val == "" {
			continue
		}
		switch key {
		case "registrant organization", "orgname", "organisation",
			"organization", "registrant org":
			if org == "" {
				org = val
			}
		case "registrar":
			if registrar == "" {
				registrar = val
			}
		case "registry expiry date", "expiration date", "expiry date":
			if expiry == "" {
				expiry = val
			}
		}
	}
	if org == "" {
		return parseHostLines(tool, f, raw)
	}
	fields := map[string]string{"class": "org-terms"}
	if registrar != "" {
		fields["registrar"] = truncate(registrar, 120)
	}
	if expiry != "" {
		fields["expiry"] = expiry
	}
	return []ParsedRecord{{Kind: KindContext, Value: truncate(org, 160),
		Fields: fields}}
}
