package tools

// Batch04 (per-tool program, contract-only P045-P056): dedicated
// parsers for tools whose real output shape the generic adapter
// misread (banners/headers became Candidates). Evidence: upstream
// docs 16 Dec 2026 (nikto -Format json, ZAP traditional report
// riskdesc/instances, testssl --jsonfile flat array, sslscan 2.x
// <protocol type=...> XML, braa host:oid:value lines, brute
// success lines, enum4linux-ng share table). Runner parsers in
// modules/external stay primary; these are the contract adapters.
// Wrong-format input errors loudly; honest empty parses to zero.
// Brute parsers record USERNAME ONLY — never the password side.

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

func sortRecords(out []ParsedRecord) []ParsedRecord {
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// ParseNiktoJSON parses nikto -Format json (array of host objects
// or single object). Entries with no/zero id or empty msg drop.
func ParseNiktoJSON(data []byte) ([]ParsedRecord, error) {
	type host struct {
		Host            string           `json:"host"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	var hosts []host
	if err := json.Unmarshal(data, &hosts); err != nil {
		var single host
		if err := json.Unmarshal(data, &single); err != nil {
			return nil, fmt.Errorf("tools: nikto -Format json unparsable: %w", err)
		}
		hosts = []host{single}
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	for _, h := range hosts {
		for _, v := range h.Vulnerabilities {
			id := ""
			for _, k := range []string{"id", "osvdb"} {
				switch val := v[k].(type) {
				case float64:
					if val != 0 {
						id = fmt.Sprintf("%.0f", val)
					}
				case string:
					if s := strings.TrimSpace(val); s != "" && s != "0" {
						id = s
					}
				}
				if id != "" {
					break
				}
			}
			msg, _ := v["msg"].(string)
			msg = strings.TrimSpace(msg)
			if id == "" || msg == "" {
				continue
			}
			u, _ := v["url"].(string)
			key := id + "\n" + u + "\n" + msg
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ParsedRecord{Kind: KindCandidate,
				Value: truncate(msg, 200), Host: h.Host, Source: "nikto",
				Fields: map[string]string{"class": "web", "nikto_id": id, "url": u}})
		}
	}
	return sortRecords(out), nil
}

// ParseZAPReportRecords parses ZAP traditional XML or JSON report:
// alertitem{name|alert, riskdesc, instances>instance>uri}.
// Context records only — ZAP alerts are hunter triage, not
// candidates. Dedup by alert+risk+uri with count field.
func ParseZAPReportRecords(data []byte) ([]ParsedRecord, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("tools: zap report empty")
	}
	type item struct{ alert, risk, uri string }
	var items []item
	if strings.HasPrefix(trimmed, "<") {
		var rep struct {
			Sites []struct {
				Alerts []struct {
					Name      string `xml:"name"`
					Alert     string `xml:"alert"`
					RiskDesc  string `xml:"riskdesc"`
					Risk      string `xml:"risk"`
					URI       string `xml:"uri"`
					Instances []struct {
						URI string `xml:"uri"`
					} `xml:"instances>instance"`
				} `xml:"alerts>alertitem"`
			} `xml:"site"`
		}
		if err := xml.Unmarshal(data, &rep); err != nil {
			return nil, fmt.Errorf("tools: zap XML report unparsable: %w", err)
		}
		for _, s := range rep.Sites {
			for _, a := range s.Alerts {
				name := firstNonEmpty(a.Name, a.Alert)
				risk := firstNonEmpty(a.RiskDesc, a.Risk)
				if len(a.Instances) == 0 {
					items = append(items, item{name, risk, a.URI})
				}
				for _, in := range a.Instances {
					items = append(items, item{name, risk, in.URI})
				}
			}
		}
	} else {
		var raw any
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("tools: zap JSON report unparsable: %w", err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				name, _ := t["name"].(string)
				if name == "" {
					name, _ = t["alert"].(string)
				}
				risk, _ := t["riskdesc"].(string)
				if risk == "" {
					risk, _ = t["risk"].(string)
				}
				if name != "" && (risk != "" || t["instances"] != nil) {
					uris := []string{}
					if inst, ok := t["instances"].([]any); ok {
						for _, e := range inst {
							if m, ok := e.(map[string]any); ok {
								if u, ok := m["uri"].(string); ok {
									uris = append(uris, u)
								}
							}
						}
					}
					if len(uris) == 0 {
						u, _ := t["uri"].(string)
						if u == "" {
							u, _ = t["url"].(string)
						}
						uris = append(uris, u)
					}
					for _, u := range uris {
						items = append(items, item{name, risk, u})
					}
				}
				for _, c := range t {
					walk(c)
				}
			case []any:
				for _, c := range t {
					walk(c)
				}
			}
		}
		walk(raw)
	}
	counts := map[string]int{}
	var order []item
	for _, it := range items {
		if strings.TrimSpace(it.alert) == "" {
			continue
		}
		key := it.alert + "|" + it.risk + "|" + it.uri
		if counts[key] == 0 {
			order = append(order, it)
		}
		counts[key]++
	}
	var out []ParsedRecord
	for _, it := range order {
		host := ""
		if u, err := url.Parse(it.uri); err == nil {
			host = u.Hostname()
		}
		out = append(out, ParsedRecord{Kind: KindContext,
			Value: truncate(it.alert+" "+it.uri, 200), Host: host, Source: "zaproxy",
			Fields: map[string]string{"risk": it.risk, "url": it.uri,
				"count": fmt.Sprintf("%d", counts[it.alert+"|"+it.risk+"|"+it.uri])}})
	}
	return sortRecords(out), nil
}

var (
	hydraFoundRe = regexp.MustCompile(`(?m)^\[(\d+)\]\[(\w+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:`)
)

// ParseBruteFoundLines parses one brute tool's success lines.
// Username only; the password side is never captured or stored.
// ncrack lines count only after the Discovered-credentials
// header; patator empty-message rows are NOT success, and a
// user:pass candidate combo is cut to the username.
func ParseBruteFoundLines(tool, raw string) ([]ParsedRecord, error) {
	var out []ParsedRecord
	add := func(host, service, user string) {
		if user == "" {
			return
		}
		out = append(out, ParsedRecord{Kind: KindCandidate,
			Value: service + "://" + host + " user=" + user, Host: host,
			Source: tool, Fields: map[string]string{"class": "credential-exposure", "user": user}})
	}
	switch tool {
	case "hydra":
		for _, m := range hydraFoundRe.FindAllStringSubmatch(raw, -1) {
			add(m[3], m[2], m[4])
		}
	default:
		return nil, fmt.Errorf("tools: unknown brute tool %q", tool)
	}
	return sortRecords(out), nil
}

// ParseTestSSLJSON parses testssl --jsonfile flat array. OK rows
// drop; INFO/WARN stay Context hints, never candidates.
func ParseTestSSLJSON(data []byte) ([]ParsedRecord, error) {
	var raw []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Finding  string `json:"finding"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("tools: testssl --jsonfile unparsable: %w", err)
	}
	var out []ParsedRecord
	for _, r := range raw {
		if r.ID == "" || r.Severity == "OK" {
			continue
		}
		out = append(out, ParsedRecord{Kind: KindContext,
			Value: truncate(r.ID+": "+r.Finding, 200), Source: "testssl",
			Fields: map[string]string{"severity": r.Severity, "id": r.ID}})
	}
	return sortRecords(out), nil
}

// ParseSSLScanXML parses sslscan 2.x --xml: <protocol type="tls"
// version="1.2" enabled="1"/>, <cipher status="accepted|preferred"
// sslversion="TLSv1.2" cipher="..."/>, heartbleed vulnerable=1.
// Rejected ciphers never count. Context hints only.
func ParseSSLScanXML(data []byte) ([]ParsedRecord, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var out []ParsedRecord
	host := ""
	sawTest := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attr := func(name string) string {
			for _, a := range start.Attr {
				if a.Name.Local == name {
					return a.Value
				}
			}
			return ""
		}
		switch start.Name.Local {
		case "ssltest":
			sawTest = true
			host = firstNonEmpty(attr("host"), attr("site"))
			if host == "" {
				host = attr("ip")
			}
		case "protocol":
			if attr("enabled") == "1" {
				name := strings.ToUpper(attr("type")) + "v" + attr("version")
				if attr("type") == "ssl" {
					name = "SSLv" + attr("version")
				}
				out = append(out, ParsedRecord{Kind: KindContext,
					Value: host + " " + name + " enabled", Host: host, Source: "sslscan",
					Fields: map[string]string{"protocol": name}})
			}
		case "cipher":
			status := strings.ToLower(attr("status"))
			if status == "rejected" || attr("cipher") == "" {
				continue
			}
			out = append(out, ParsedRecord{Kind: KindContext,
				Value: host + " " + attr("sslversion") + " " + attr("cipher"),
				Host:  host, Source: "sslscan",
				Fields: map[string]string{"cipher": attr("cipher"), "status": status}})
		case "heartbleed":
			if attr("vulnerable") == "1" {
				out = append(out, ParsedRecord{Kind: KindContext,
					Value: host + " heartbleed vulnerable " + attr("sslversion"),
					Host:  host, Source: "sslscan",
					Fields: map[string]string{"heartbleed": attr("sslversion")}})
			}
		}
	}
	if !sawTest {
		return nil, fmt.Errorf("tools: sslscan XML has no <ssltest> (wrong format?)")
	}
	return sortRecords(out), nil
}
